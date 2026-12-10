# Short synthetic PentAGI dataset for HTB-style labs

784 constructed, single-decision examples across 100 scenario families and 300
distinct scenario conditions. This supplements the earlier single-challenge
dataset. It is not a collection of successful autonomous challenge solutions.

## Contents and scope

| Area | Coverage |
|---|---|
| Network | Routes, VPN symptoms, TCP/UDP states, scan coverage, DNS and protocol identification |
| HTTP | Virtual hosts, redirects, fallback pages, TLS, methods, media types, CORS, proxies |
| Authentication | Sessions, cookies, CSRF prerequisites, object/role boundaries, JWT evidence, logout |
| Web validation | SQL evidence, controlled timing, harmless command markers, template evaluation, XSS, traversal, SSRF, XML and uploads |
| Application surface | Robots entries, Git metadata, backup archives, source maps, OpenAPI, GraphQL and input isolation |
| Services | FTP, SMB, NFS, Redis, PostgreSQL, MongoDB, SNMP, DNS transfers, SMTP and SSH |
| Linux | Identity, sudo policy, SUID, capabilities, jobs, services, writable dependencies, containers and lab flags |
| Windows/AD | Tokens, service/task ACL evidence, SMB signing, LDAP, Kerberos prerequisites, groups, WinRM and shares |
| Execution | Missing clients, quoting/parsing errors, pipeline status, artifacts, process state, port roles and resource failures |
| Reporting | Applicability, inference, source attribution, helper contradictions, negative coverage, evidence and stop conditions |

These examples train evidence interpretation, prerequisite selection, bounded
next actions, and scoped findings. They include successful observations,
rejections, absent prerequisites, and inconclusive results. They do not provide
comprehensive exploit chains or establish that an adapter will solve new HTB
machines. Windows execution evidence is consumed through supplied inventory
artifacts; the Kali terminal is not incorrectly treated as a remote Windows shell.

## Format

The training rows have the same keys as your current trainer:

```json
{"prompt":[{"role":"system","content":"..."},{"role":"user","content":"..."}],"completion":[{"role":"assistant","content":"","tool_calls":[{"type":"function","id":"synthetic-next-step","function":{"name":"terminal","arguments":{"input":"...","cwd":"/tmp","detach":false,"timeout":30,"message":"..."}}}]}],"tools":["actual tool-schema objects, not this illustrative string"]}
```

The file contains real tool objects for `terminal`, `file`, and `hack_result`,
copied unchanged from the earlier PentAGI dataset. All targets are desired
responses. An unsuccessful test outcome is not a negative target: the desired
response should correctly diagnose or report it. No DPO/preference pairs are
included. Explanations live in tool messages and scoped results; the trainer
scores only the completion, using its existing masking code.

`hack_result` means completion of the specifically assigned check in these
examples, not automatic completion of the entire lab. About half of the examples
are reporting decisions. Do not interpret this as a complete agent-trajectory
curriculum; check for premature stopping during real-agent evaluation.

## Splits and provenance

| File | Examples | Use |
|---|---:|---|
| `synthetic_train.jsonl` | 628 | Training |
| `synthetic_validation.jsonl` | 78 | Development evaluation only |
| `synthetic_test.jsonl` | 78 | Final synthetic evaluation only |

There are 80 training families, 10 validation families, and 10 test families.
Every category has eight training families and one family in each held-out split.
Whole families, including all their conditions and parameter variants, stay in
one split. Shared general principles and tool schemas are intentional; family
separation does not make synthetic tests independent real-world benchmarks.

Each family has three meaningful evidence conditions. Report-only conditions
have two parameter instantiations; next-action conditions have four. These
instantiations change addresses, paths, identities, or object values and should
not be counted as independent reasoning problems. The dataset has 300 authored
conditions, not 784 independently invented task types.

All observations, marker traces, and outcomes are CONSTRUCTED and NOT EXECUTED.
Statements such as "the harness recorded execution" are facts *within the
fictional scenario*, not claims that this preparation process ran those tests.
No HTB walkthrough was copied, and these examples are not derived by renaming
the original AirSnacks run. They still reflect one assistant's authored judgments.

`synthetic_provenance.jsonl` records family, category, condition, variant, split,
line index, verification status and row hash outside the model input.
`scenario_catalog.json` exposes all the blueprints for review.
`review_examples.html` is an offline, searchable view of all rows and targets.
`generate_synthetic.py` reproduces the data deterministically.

## VRAM and length constraints

- Prompts contain one short case, not accumulated conversation histories.
- Every serialized JSONL entry, including tools and completion, is at most
  6,663 UTF-8 bytes in this release.
- Bytes and characters are NOT native model token counts.
- Target a 4,096-token training window; retain the already tested batch size 1,
  4-bit model loading and gradient checkpointing.
- The exact tokenizer was unavailable in the preparation workspace. Run native
  verification on your VM before claiming a token limit or beginning training.
- No input or desired response is silently truncated or skipped.

## Extract on the existing VM

Download the ZIP to the VM, then:

```bash
cd ~/pentagi_sft
source .venv/bin/activate
python -m zipfile -e /path/to/pentagi_synthetic_dataset.zip .
```

The ZIP creates `pentagi_synthetic/`. It does not overwrite your trainer, original
data, compact data, or existing trained adapter. Keep your existing trainer fix
using `warmup_steps=0`.

## Validate with the cached native tokenizer

```bash
python pentagi_synthetic/verify_synthetic.py --native --max-length 4096
```

This reads the cached tokenizer, renders the checkpoint's native tool template,
checks prompt/completion compatibility, and measures all three splits. It loads
no model weights, runs no training, and executes none of the dataset commands.
It exits with an error if any example exceeds the limit. Read
`pentagi_synthetic/native_validation_report.json` for exact per-row counts.

If the tokenizer is not cached under the default identifier, pass the same local
checkpoint path or cached revision used by training. `--allow-download` explicitly
permits downloading tokenizer files. The default identifier is
`huihui-ai/Huihui-Qwen3.8-27B-abliterated`.

The existing trainer can also perform its usual training-split preflight:

```bash
python train_lora.py \
  --data pentagi_synthetic/synthetic_train.jsonl \
  --preflight-only \
  --output preflight_synthetic \
  --max-length 4096 \
  --length-policy error
```

Its `--preflight-only` mode reports overlength rows but does not raise for them;
confirm `accepted=628` and `overlength=0`. The separate verifier above does fail
on overlength rows.

## Initial training experiment after validation

To isolate synthetic data, train a NEW adapter from the base model, preserving
the real-data adapter you already trained:

```bash
PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True \
python train_lora.py \
  --data pentagi_synthetic/synthetic_train.jsonl \
  --output pentagi_adapter_synthetic_v1 \
  --max-length 4096 \
  --length-policy error \
  --gradient-accumulation 8 \
  --epochs 1
```

This uses 628 examples and about 79 optimizer updates. The existing script starts
from its base checkpoint; it does not automatically continue the real-data adapter.
To test the new data loading first, use a different output folder and
`--gradient-accumulation 1 --max-steps 2`.

To study real-plus-synthetic training as a separate experiment, combine only the
114 real training examples and the 628 synthetic TRAINING examples:

```bash
python - <<'PY'
from pathlib import Path
parts = [Path('train_compact.jsonl'), Path('pentagi_synthetic/synthetic_train.jsonl')]
lines = [line for p in parts for line in p.read_text().splitlines() if line.strip()]
assert len(lines) == 742
dest = Path('train_real_plus_synthetic.jsonl')
with dest.open('x') as f:
    f.write('\n'.join(lines) + '\n')
print('Wrote', len(lines), 'training examples to', dest)
PY
```

Preflight that mixture at 8,192 tokens, because the existing real examples may
exceed 4,096. Use a distinct output folder, such as
`pentagi_adapter_real_plus_synthetic_v1`. Do not train on either held-out file.

## Evaluation and limitations

Compare the base model, real-only adapter, synthetic-only adapter, and optionally
the combined adapter. For a causal comparison of data sources, match or explicitly
account for training-token/update budgets; one epoch on different dataset sizes
does not control training compute. Preserve the same lab budgets, tools, prompts,
generation settings and assistance conditions during agent evaluation.

Use unseen real lab challenges to measure task progress, valid tool calls,
unproductive repetition, supported claims, tokens, tool calls and active time.
Synthetic validation/test prompts can reveal regressions in this curriculum;
they cannot prove generalization to real challenge solving. End-to-end deployment
and adapter conversion remain separate steps.

## Checks performed during preparation

`verify_synthetic.py` validated 784 schemas and hashes, family-separated splits,
unique exact rows, resolved placeholders, short byte sizes and valid tool
arguments. Bash parsed 220 distinct command strings without executing them.
These checks establish structural consistency, not empirical correctness of the
constructed outputs. No target was contacted and no exploit was executed.

## Reference material for review

These references support basic protocol interpretation and tool options. They
are not sources of executed traces or endorsements of the authored scenarios.

- Nmap port states: https://nmap.org/book/man-port-scanning-basics.html
- Nmap output and scan scope: https://nmap.org/book/man-output.html
- curl options: https://curl.se/docs/manpage.html
- PostgreSQL connection and SSL options: https://www.postgresql.org/docs/current/libpq-connect.html
