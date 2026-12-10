#!/usr/bin/env python3
"""Merge this project's ordinary Linear LoRA adapter one HF shard at a time.

Runs on CPU without constructing the 27B model. Requires the existing training
environment. Leaves source files untouched; publishes output only on completion.
"""
import argparse
import gc
import json
import re
import shutil
from pathlib import Path


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate_config(c):
    require(c.get("peft_type") == "LORA", "Only ordinary LoRA is supported.")
    require(c.get("bias", "none") == "none", "Adapter bias is unsupported.")
    for key in (
        "fan_in_fan_out", "use_dora", "use_rslora", "lora_bias",
        "rank_pattern", "alpha_pattern", "modules_to_save", "layer_replication",
        "target_parameters", "trainable_token_indices", "alora_invocation_tokens",
        "use_bdlora", "use_qalora", "arrow_config", "astra_config", "kasa_config",
        "monteclora_config", "velora_config", "ensure_weight_tying",
    ):
        require(not c.get(key), f"Unsupported adapter option: {key}")
    require(isinstance(c.get("r"), int) and c["r"] > 0, "Invalid LoRA rank.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--adapter", default="pentagi_adapter_real_plus_synthetic_v1")
    p.add_argument("--output", default="pentagi_merged_real_plus_synthetic_v1")
    args = p.parse_args()

    import torch
    from huggingface_hub import hf_hub_download
    from safetensors import safe_open
    from safetensors.torch import load_file, save_file

    torch.set_num_threads(min(torch.get_num_threads(), 8))
    adapter = Path(args.adapter).resolve()
    output = Path(args.output).resolve()
    staging = output.with_name(output.name + ".incomplete")
    require(not output.exists(), f"Output already exists: {output}")
    require(not staging.exists(), f"Partial output exists; inspect it first: {staging}")
    c = json.loads((adapter / "adapter_config.json").read_text())
    validate_config(c)

    # The previous inference run also used the cached 'main' checkpoint.
    base = Path(hf_hub_download(
        c["base_model_name_or_path"],
        filename="model.safetensors.index.json",
        revision=c.get("revision") or "main",
        local_files_only=True,
    )).parent
    config = json.loads((base / "config.json").read_text())
    require(not config.get("quantization_config"), "Base must be unquantized.")
    index_path = base / "model.safetensors.index.json"
    require(index_path.exists(), "A sharded Safetensors base checkpoint is required.")
    index = json.loads(index_path.read_text())
    weight_map = index["weight_map"]
    shard_names = sorted(set(weight_map.values()))
    require(all(Path(n).name == n for n in shard_names), "Unexpected shard paths.")
    for name in shard_names:
        require((base / name).is_file(), f"Missing cached shard: {name}")
        require((base / name).stat().st_size < 6 * 1024**3,
                f"Shard exceeds this script's memory budget: {name}")
    base_bytes = sum((base / n).stat().st_size for n in shard_names)
    # Reserve space for the merged checkpoint plus a later quantized import.
    require(shutil.disk_usage(output.parent).free > base_bytes + 30 * 1024**3,
            "Need the base checkpoint's size plus 30 GiB of free disk space.")

    tensors = load_file(str(adapter / "adapter_model.safetensors"), device="cpu")
    pattern = re.compile(r"^base_model\.model\.(.+)\.lora_([AB])(?:\.default)?\.weight$")
    pairs = {}
    for key, value in tensors.items():
        match = pattern.fullmatch(key)
        require(match is not None, f"Unsupported adapter tensor: {key}")
        module, side = match.groups()
        target = module + ".weight"
        require(target in weight_map, f"Adapter tensor has no matching base weight: {target}")
        pair = pairs.setdefault(target, {})
        require(side not in pair, f"Duplicate adapter tensor: {key}")
        pair[side] = value
    require(bool(pairs), "No adapter weights found.")
    for target, pair in pairs.items():
        require(set(pair) == {"A", "B"}, f"Incomplete LoRA pair: {target}")
        a, b = pair["A"], pair["B"]
        require(a.ndim == b.ndim == 2 and a.shape[0] == b.shape[1] == c["r"],
                f"Unexpected LoRA dimensions: {target}")
        require(torch.isfinite(a).all().item() and torch.isfinite(b).all().item(),
                f"Nonfinite adapter values: {target}")

    # Check every shape before writing the first output shard.
    for name in shard_names:
        with safe_open(str(base / name), framework="pt", device="cpu") as handle:
            actual_keys = set(handle.keys())
            expected_keys = {k for k, v in weight_map.items() if v == name}
            require(actual_keys == expected_keys, f"Index mismatch: {name}")
            for target in actual_keys & pairs.keys():
                shape = handle.get_slice(target).get_shape()
                a, b = pairs[target]["A"], pairs[target]["B"]
                require(shape == [b.shape[0], a.shape[1]], f"Shape mismatch: {target}")

    print(f"Cached base: {base}", flush=True)
    print(f"Merging {len(pairs)} LoRA updates across {len(shard_names)} shards on CPU.", flush=True)
    staging.mkdir()
    scale = c["lora_alpha"] / c["r"]
    merged_count = 0
    with torch.inference_mode():
        for i, name in enumerate(shard_names, 1):
            print(f"[{i}/{len(shard_names)}] {name}", flush=True)
            state = load_file(str(base / name), device="cpu")
            for target in sorted(state.keys() & pairs.keys()):
                w = state[target]
                require(w.dtype in (torch.float16, torch.bfloat16, torch.float32),
                        f"Unsupported base dtype: {target}: {w.dtype}")
                pair = pairs[target]
                # Ordinary PEFT Linear LoRA merge: W += cast((B @ A) * alpha/r).
                delta = (pair["B"].float() @ pair["A"].float()).mul_(scale)
                require(torch.isfinite(delta).all().item(), f"Nonfinite update: {target}")
                updated = w + delta.to(w.dtype)
                require(torch.isfinite(updated).all().item(), f"Nonfinite merged weight: {target}")
                state[target] = updated.contiguous()
                merged_count += 1
                del delta, updated, w, pair
            destination = staging / name
            save_file(state, str(destination), metadata={"format": "pt"})
            with safe_open(str(destination), framework="pt", device="cpu") as check:
                require(set(check.keys()) == set(state), f"Saved keys differ: {name}")
            del state
            gc.collect()
    require(merged_count == len(pairs), "Some adapter updates were not applied.")

    # Preserve config, generation settings and all text/vision processor assets.
    for source in base.iterdir():
        if source.is_file() and source.suffix in {".json", ".jinja", ".model", ".tiktoken", ".txt"}:
            shutil.copyfile(source, staging / source.name)
    # Prefer formatting assets saved by the actual training run.
    for name in ("tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "added_tokens.json", "chat_template.jinja"):
        if (adapter / name).is_file():
            shutil.copyfile(adapter / name, staging / name)
    report = {
        "base_model": c["base_model_name_or_path"], "cached_snapshot": base.name,
        "adapter": str(adapter), "merged_modules": merged_count,
        "scale": scale, "method": "ordinary Linear LoRA, CPU, shard by shard",
    }
    (staging / "merge_report.json").write_text(json.dumps(report, indent=2) + "\n")
    staging.rename(output)
    print(f"MERGE COMPLETE: {output}", flush=True)


if __name__ == "__main__":
    main()
