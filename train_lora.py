#!/usr/bin/env python3
"""Text/tool-call SFT using TRL SFTTrainer + PEFT QLoRA.

This reads a local JSONL dataset. It never executes its tool calls and never
contacts an assessment target. The Hugging Face checkpoint is an explicit arg.
"""
import argparse
import importlib.metadata
import json
import sys
from pathlib import Path

from data_utils import read_examples, tokenize_example


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', default='huihui-ai/Huihui-Qwen3.8-27B-abliterated', help='Same-publisher HF family checkpoint or local checkpoint directory, not an Ollama tag/GGUF. Exact cached Ollama revision is not verified.')
    parser.add_argument('--revision', default='main', help='Prefer an immutable HF commit for reproducibility')
    parser.add_argument('--data', default=str(Path(__file__).with_name('train.jsonl')))
    parser.add_argument('--output', default='pentagi_adapter')
    parser.add_argument('--validate-only', action='store_true', help='Validate JSON and target tool schemas; no model or CUDA needed')
    parser.add_argument('--preflight-only', action='store_true', help='Load config/tokenizer, render native template and report lengths; no weights or GPU needed')
    parser.add_argument('--max-length', type=int, default=8192)
    parser.add_argument('--length-policy', choices=['error', 'skip'], default='error', help='Never truncate evidence or completions; skip requires explicit selection')
    parser.add_argument('--epochs', type=float, default=1.0)
    parser.add_argument('--max-steps', type=int, default=-1, help='Use 2 for the first GPU smoke test; -1 uses epochs')
    parser.add_argument('--learning-rate', type=float, default=1e-4)
    parser.add_argument('--rank', type=int, default=16)
    parser.add_argument('--gradient-accumulation', type=int, default=8)
    parser.add_argument('--seed', type=int, default=42)
    args = parser.parse_args()
    raw = read_examples(args.data)
    print(f'Validated {len(raw)} examples and every target tool schema.', flush=True)
    if args.validate_only:
        return
    if not args.model:
        parser.error('--model must identify the matching original Hugging Face checkpoint')
    if args.max_length < 1:
        parser.error('--max-length must be positive')

    import transformers
    from transformers import AutoConfig, AutoTokenizer
    config = AutoConfig.from_pretrained(args.model, revision=args.revision, trust_remote_code=False)
    resolved_revision = getattr(config, '_commit_hash', None) or args.revision
    tokenizer = AutoTokenizer.from_pretrained(args.model, revision=resolved_revision, trust_remote_code=False, use_fast=True)
    if not tokenizer.is_fast:
        raise RuntimeError('A fast tokenizer is required for explicit completion boundary masking')
    if not tokenizer.chat_template:
        raise RuntimeError('Checkpoint has no chat template; refusing to invent a serving format')
    if tokenizer.pad_token_id is None:
        if tokenizer.eos_token_id is None:
            raise RuntimeError('Tokenizer needs a valid padding or EOS token')
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = 'right'

    prepared, lengths, skipped = [], [], []
    for index, example in enumerate(raw):
        try:
            row = tokenize_example(tokenizer, example)
        except Exception as exc:
            raise RuntimeError(f'Chat template/tokenization failed at dataset line {index + 1}: {exc}') from exc
        length = len(row['input_ids'])
        lengths.append({'line_index': index, 'tokens': length, 'completion_tokens': sum(x != -100 for x in row['labels'])})
        if length > args.max_length:
            skipped.append(index)
        else:
            prepared.append(row)

    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    report = {'model': args.model, 'requested_revision': args.revision, 'resolved_commit': getattr(config, '_commit_hash', None),
              'architectures': config.architectures, 'model_type': config.model_type,
              'examples': len(raw), 'accepted': len(prepared), 'overlength': len(skipped), 'skipped_line_indices': skipped,
              'length_policy': args.length_policy, 'max_length': args.max_length, 'lengths': lengths,
              'note': 'No examples were truncated. No dataset commands were executed. All examples are from one assisted challenge; use separate challenges for evaluation.'}
    (out / 'preflight.json').write_text(json.dumps(report, indent=2))
    print(json.dumps({k: v for k, v in report.items() if k != 'lengths'}, indent=2), flush=True)
    if args.preflight_only:
        return
    if skipped and args.length_policy == 'error':
        raise RuntimeError('Overlength examples found. Inspect preflight.json; choose a feasible length or explicitly use --length-policy skip. Nothing was truncated.')
    if not prepared:
        raise RuntimeError('No examples fit --max-length; inspect preflight.json before changing settings')

    import torch
    import bitsandbytes as bnb
    from datasets import Dataset
    from transformers import AutoModelForCausalLM, BitsAndBytesConfig, set_seed
    from peft import LoraConfig, prepare_model_for_kbit_training
    from trl import SFTConfig, SFTTrainer
    if not torch.cuda.is_available():
        raise RuntimeError('This training recipe requires CUDA access from PyTorch')
    set_seed(args.seed)
    compute_dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
    quantization = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type='nf4',
                                    bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=compute_dtype)
    # Respect the model class declared by the real checkpoint. In particular,
    # Qwen-family text+vision checkpoints can declare a conditional-generation
    # class even though this dataset contains only text and tool calls.
    architecture = (config.architectures or [''])[0]
    model_class = getattr(transformers, architecture, None) if architecture else None
    if model_class is None and architecture:
        raise RuntimeError(f'This Transformers installation does not expose {architecture}. Install a version supporting the actual checkpoint; no different model class was substituted.')
    if model_class is None:
        model_class = AutoModelForCausalLM
    if not hasattr(model_class, 'from_pretrained'):
        raise RuntimeError(f'Unsupported checkpoint architecture: {architecture}')
    model = model_class.from_pretrained(args.model, revision=resolved_revision, trust_remote_code=False,
                                        quantization_config=quantization, device_map={'': 0},
                                        dtype=compute_dtype)
    model.config.use_cache = False
    if getattr(model.config, 'text_config', None) is not None:
        model.config.text_config.use_cache = False
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True,
                                            gradient_checkpointing_kwargs={'use_reentrant': False})
    # Explicit full module names keep the vision tower and multimodal projector
    # frozen. Do not assume projection names are identical across model families.
    targets = []
    for name, module in model.named_modules():
        lower = name.lower()
        if any(part in lower for part in ['visual', 'vision', 'projector', 'multi_modal', 'lm_head', 'embed_tokens']):
            continue
        if isinstance(module, (torch.nn.Linear, bnb.nn.Linear4bit)):
            targets.append(name)
    if not targets:
        raise RuntimeError('No text-side linear modules found; inspect the exact checkpoint before training')
    peft_config = LoraConfig(r=args.rank, lora_alpha=2 * args.rank, lora_dropout=0.05,
                             bias='none', task_type='CAUSAL_LM', target_modules=targets)

    class CompletionCollator:
        def __call__(self, features):
            width = max(len(item['input_ids']) for item in features)
            batch = {}
            for key, pad in [('input_ids', tokenizer.pad_token_id), ('attention_mask', 0), ('labels', -100)]:
                batch[key] = torch.tensor([list(item[key]) + [pad] * (width - len(item[key])) for item in features], dtype=torch.long)
            return batch

    training_args = SFTConfig(output_dir=str(out), per_device_train_batch_size=1,
                              gradient_accumulation_steps=args.gradient_accumulation,
                              num_train_epochs=args.epochs, max_steps=args.max_steps,
                              learning_rate=args.learning_rate, warmup_steps=0,
                              lr_scheduler_type='cosine', optim='paged_adamw_8bit',
                              bf16=compute_dtype == torch.bfloat16, fp16=compute_dtype == torch.float16,
                              gradient_checkpointing=True, gradient_checkpointing_kwargs={'use_reentrant': False},
                              logging_steps=1, save_strategy='epoch', save_total_limit=2,
                              report_to='none', seed=args.seed, packing=False,
                              max_length=None, completion_only_loss=False, assistant_only_loss=False,
                              dataset_kwargs={'skip_prepare_dataset': True}, remove_unused_columns=False)
    # Labels were explicitly prepared above: all prompt tokens are -100, and
    # only the desired completion contributes to loss. The custom collator
    # preserves these labels instead of reconstructing them from the input.
    trainer = SFTTrainer(model=model, args=training_args, train_dataset=Dataset.from_list(prepared),
                         processing_class=tokenizer, peft_config=peft_config,
                         data_collator=CompletionCollator())
    versions = {name: importlib.metadata.version(name) for name in ['torch', 'transformers', 'trl', 'peft', 'datasets', 'accelerate', 'bitsandbytes']}
    (out / 'run_config.json').write_text(json.dumps({'arguments': vars(args), 'versions': versions,
                                                    'resolved_commit': report['resolved_commit'], 'target_modules': targets}, indent=2))
    if hasattr(trainer.model, 'print_trainable_parameters'):
        trainer.model.print_trainable_parameters()
    print('Training adapter; the original checkpoint remains separate.', flush=True)
    trainer.train()
    trainer.save_model(str(out))
    tokenizer.save_pretrained(out)
    print(f'Adapter saved to {out}. This is an adapter, not a complete Ollama/GGUF model.', flush=True)


if __name__ == '__main__':
    main()
