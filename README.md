# PentAGI Model Post-Training

[Final model on Hugging Face](https://huggingface.co/delawn/Qwen-3.8-Abliterated-Post-Trained-For-PentAGI)

Post-training a 27B-parameter Qwen model on curated PentAGI decisions and synthetic examples, then packaging the resulting model for local inference through Ollama.

## Project goal

The goal is to investigate whether supervised post-training can improve the decisions a language model makes when used by PentAGI for authorized security assessments. The training examples emphasize interpreting tool evidence, distinguishing confirmed findings from hypotheses, recovering from execution errors, avoiding repetitive unsuccessful actions, and producing appropriate tool calls and reports.

The completed artifact is a customized model registered in Ollama as `pentagi-real-plus-synthetic-v1:latest`. Training and packaging are complete; no improvement in assessment performance is claimed.

## Base model

| Item | Value |
| --- | --- |
| Hugging Face training checkpoint | `huihui-ai/Huihui-Qwen3.8-27B-abliterated` |
| Existing Ollama base | `huihui_ai/Qwen3.8-abliterated:latest` |
| Transformers architecture | `Qwen3_5ForConditionalGeneration` |
| Ollama architecture | `qwen35` |
| Language-model size reported by Ollama | Approximately 27.3B parameters |
| Existing Ollama base quantization | `Q4_K_M` |
| Reported context capacity | 262,144 tokens |
| Context limit used for combined training | 8,192 tokens |

The repository and Ollama tag use the Qwen3.8 name, while the implementation identifies the architecture as Qwen3.5. These are the names reported by the actual files and tools used in this project.

The Hugging Face checkpoint was used for training. The existing quantized Ollama model was used as the base for the final GGUF merge. Their exact upstream revision equivalence was not established.

## Data sources

### Real PentAGI data

The real examples came from conversation and tool-use logs from one PentAGI lab challenge, exported through Langfuse. The source contained 604 observations, including 292 model-generation calls. Review and selection produced 114 training examples:

- 46 retained assistant responses.
- 68 assistant-authored corrected responses.

Each example represents one decision point: the messages and tool results available to the model, the available tool definitions, and the desired next assistant response. Tool-call responses retain structured arguments.

The original converted dataset is `train.jsonl`. The training run used `train_compact.jsonl`, which retains the same 114 target responses and tool schemas with shorter input histories. The compaction removes repeated context and selects excerpts; it is a lossy transformation.

The source challenge included published walkthrough assistance. Corrections were prepared with LLM assistance and were not independently verified expert annotations or necessarily reproduced lab actions. Source mappings and preparation records are retained in the provenance and dataset metadata files.

### Synthetic data

The `pentagi_synthetic/` package contains 784 authored examples across 100 scenario families and 300 distinct evidence conditions. A deterministic Python generator turns authored scenario blueprints into examples and parameter variants.

Topics include discovery, HTTP, authentication and authorization, vulnerability evidence, common services, Linux, Windows/Active Directory, execution recovery, and reporting. The observations and outcomes are constructed scenario facts, not results from executing those scenarios in a lab.

| Synthetic split | Examples | Scenario families |
| --- | ---: | ---: |
| Training | 628 | 80 |
| Validation | 78 | 10 |
| Test | 78 | 10 |
| Total | 784 | 100 |

Whole scenario families and their variants stay within one split. Validation and test examples were excluded from training.

### Combined training dataset

`train_real_plus_synthetic.jsonl` combines the 114 compact real examples with the 628 synthetic training examples, for **742 training examples**. Each JSONL record contains:

| Field | Contents |
| --- | --- |
| `prompt` | Input messages available before the decision |
| `completion` | One desired assistant response, including tool calls when applicable |
| `tools` | Available tool definitions, or an empty list for text-only examples |

## Training method

The model was trained with supervised fine-tuning using **QLoRA**: the base model was loaded in four-bit NF4 precision and kept frozen while LoRA adapter parameters were trained.

`train_lora.py` is custom Python orchestration code. The LoRA implementation comes from Hugging Face PEFT, and TRL's `SFTTrainer` provides the training loop on top of PyTorch. The project does not implement the LoRA algorithm from scratch.

The trainer renders the native chat/tool template and applies loss only to the desired completion tokens. Prompt tokens are masked from the loss. Commands contained in the examples are training text; the training process does not execute them.

| Setting | Combined run |
| --- | --- |
| Training examples | 742 |
| Epochs | 1 |
| Optimizer updates | 93 |
| Per-device batch size | 1 |
| Gradient accumulation | 8 |
| Maximum sequence length | 8,192 tokens |
| Learning rate | `1e-4` |
| Learning-rate schedule | Cosine |
| Warmup steps | 0 |
| LoRA rank / alpha / dropout | 16 / 32 / 0.05 |
| Gradient checkpointing | Enabled |
| Random seed | 42 |
| Hardware | NVIDIA RTX A6000, approximately 48 GB VRAM |
| Adapter output | `pentagi_adapter_real_plus_synthetic_v1/` |

LoRA targets text-side attention, linear-attention, and MLP projections. Vision/projector layers are excluded. The adapter contains 496 LoRA matrix pairs, approximately 116.7 million adapter parameters. These learned updates can be merged into the original weight matrices without increasing the deployed model's parameter count.

The combined run was started with:

```bash
cd ~/pentagi_sft
source .venv/bin/activate

PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True \
python train_lora.py \
  --data train_real_plus_synthetic.jsonl \
  --output pentagi_adapter_real_plus_synthetic_v1 \
  --max-length 8192 \
  --length-policy error \
  --gradient-accumulation 8 \
  --epochs 1
```

Use a fresh output directory when reproducing the run. This command starts a fresh adapter from the base checkpoint; it does not continue the earlier real-only adapter.

## Software and dependencies

Versions below were recorded in the combined run's `run_config.json` or reported by the installed tools.

| Component | Recorded version | Role |
| --- | --- | --- |
| Python | 3.13 | Training and conversion scripts |
| PyTorch | 2.15.0 | Tensor computation, gradients, and GPU training |
| Transformers | 5.25.1 | Base model, tokenizer, and chat template |
| PEFT | 0.22.0 | LoRA configuration, training, and checkpoint handling |
| TRL | 1.19.0 | Supervised fine-tuning through `SFTTrainer` |
| Datasets | 5.2.0 | Dataset loading and processing |
| Accelerate | 1.16.0 | Model placement and training support |
| bitsandbytes | 0.50.2 | Four-bit NF4 base-model loading |
| Safetensors | Not recorded here | Hugging Face base and adapter weight storage |
| huggingface_hub | Not recorded here | Model downloads and cache access |
| llama.cpp | Git checkout; commit not recorded here | GGUF adapter conversion, merging, and quantization |
| Ollama | 0.40.15 | Local model import and serving |
| Git, CMake, C++ compiler | Not recorded here | Fetch and build llama.cpp tools |
| NVIDIA driver / CUDA support | Not recorded here | GPU access for PyTorch and serving |

The working Python environment is `.venv/`. `requirements.txt` describes dependencies, but the run metadata is the reference for the versions actually used. The llama.cpp export and quantization tools were built for CPU execution.

## GGUF packaging and Ollama deployment

The final deployment used this sequence:

1. Convert the saved PEFT adapter to `pentagi-adapter-f32.gguf` with llama.cpp's `convert_lora_to_gguf.py`.
2. Check that all 496 adapter pairs match the existing Ollama GGUF base's tensor names and dimensions.
3. Apply the adapter to that base with `llama-export-lora`, writing `pentagi-merged.gguf`.
4. Requantize the merged output to `pentagi-Q4_K_M.gguf` using `llama-quantize --allow-requantize`.
5. Import the quantized file into Ollama using `Modelfile.gguf`.

The intermediate merged GGUF was approximately 48,383 MiB. The final quantized language-model GGUF was approximately 16,021 MiB, or 15.6 GiB. Ollama reports the installed model as **17 GB**, including its other components. The original vision projector, renderer, parser, and inference settings were retained in the deployment Modelfile.

The final merge used an already quantized `Q4_K_M` base, and the result was quantized again. It is therefore numerically different from merging the adapter into the original high-precision checkpoint and quantizing once. Matching tensor names and shapes establishes structural compatibility, not exact source-revision equivalence or response quality.

An intermediate merged Safetensors checkpoint was also created during preparation and later removed to reclaim disk space. It is not required by the final GGUF deployment route. Direct Safetensors import was abandoned because this Ollama installation routed it through an unavailable MLX runtime.

### Run the installed model

```bash
ollama run pentagi-real-plus-synthetic-v1
```

For PentAGI, select `pentagi-real-plus-synthetic-v1:latest` on the existing Ollama endpoint. The original `huihui_ai/Qwen3.8-abliterated:latest` model remains registered separately.

The successful import command was:

```bash
sudo ollama create pentagi-real-plus-synthetic-v1 \
  -f /home/dgururaj/pentagi_sft/Modelfile.gguf
```

Elevated access was needed to read the existing projector blob in Ollama's service-owned model directory. Ordinary inference uses `ollama run` without `sudo`.

## Main project files

| File or directory | Purpose |
| --- | --- |
| `train_lora.py` | Training entry point |
| `data_utils.py`, `test_data.py` | Data preparation, validation, and supporting checks |
| `train.jsonl` | Original real examples with longer histories |
| `train_compact.jsonl` | Compact version of the 114 real examples |
| `train_real_plus_synthetic.jsonl` | Combined 742-example training dataset |
| `pentagi_synthetic/` | Synthetic splits, generator, catalog, and provenance |
| `provenance.json`, `manifest.json`, `dataset_report.json` | Data lineage and preparation metadata |
| `pentagi_adapter_compact_v1/` | Earlier real-only adapter |
| `pentagi_adapter_real_plus_synthetic_v1/` | Combined adapter, tokenizer assets, configuration, and run metadata |
| `pentagi-adapter-f32.gguf` | Converted GGUF adapter |
| `pentagi-merged.gguf` | Merged GGUF intermediate |
| `pentagi-Q4_K_M.gguf` | Final quantized language-model weights |
| `Modelfile.gguf` | Ollama import configuration |
| `llama.cpp/` | GGUF conversion and export tools |

## Reproducibility notes

The training run requested revision `main` and recorded `resolved_commit: null`. A later cached-base lookup reported commit `739e3c5b89849f6c238ce1e5b70008612ae42cdd`; this is an observed cached revision rather than proof that training was revision-pinned. The final GGUF merge used the existing Ollama base blob `sha256-6c2c13cef89238c3604d756b07b3ef5fafebbd61095feb8553ff449c95e4c1c6`.

Retain the adapter, exact dataset, provenance, training scripts, run metadata, final GGUF, and deployment Modelfile. For future runs, pin the base checkpoint and record the llama.cpp Git commit and complete Python dependency versions.

## Testing

### Evaluation scope

An offline, single-decision evaluation compared the original Ollama model with the deployed post-trained model. The evaluation targets the behaviors emphasized during training: interpreting supplied tool evidence, choosing appropriate next actions, recovering from errors, and reporting findings without unsupported conclusions.

Each case supplies a fixed conversation and available tool definitions. The model generates one assistant response, which may contain tool calls. **Generated commands are recorded but never executed.** The results therefore measure decisions about constructed observations, not successful execution, full PentAGI trajectories, or autonomous HTB challenge completion.

This method of evaluation is prefered over comparing entire HackTheBox CTF runs, as these CTFs can we slow and partially luck-based. Isolation specific decisions gives us a clearer measure.

### Cases and grading

The evaluation kit is located at `Testing/pentagi-evaluation/` in the working setup. It adapts the existing held-out synthetic data into two separate case files:

| File | Cases | Evidence conditions | Scenario families | Role |
| --- | ---: | ---: | ---: | --- |
| `cases/validation.jsonl` | 78 | 30 | 10 | Development evaluation; completed |

The validation and test families were excluded from training. Parameter variants within a condition are related examples, not independent reasoning problems. Both splits come from the same synthetic authoring process as the training data and are not independent real-world benchmarks.

Each row includes model-visible `messages` and `tools`, plus a grader-only rubric with two required behaviors and a specified critical error. The original reference response is retained as `legacy_reference` for auditing; it is not sent to the model or used for exact-match scoring. During kit preparation, missing task prerequisites such as service ports and artifact paths were made explicit in 32 rows across the two splits. These changes are recorded in `prompt_amendments.json`; the training data was not changed.

A response receives a semantic pass when both required behaviors are satisfied, the case-specific critical error is absent, and no unsupported factual claim is made. Equivalent wording and justified alternative actions are accepted. Proposed actions and clearly labeled hypotheses are distinguished from claims about observed outcomes.

Automatic checks separately assess available tool names, argument-schema validity, usable response presence, and generation truncation. These checks establish response structure, not whether a command works or the decision is correct.

The completed validation run produced 156 responses: one response per case from each model. Responses were shuffled and model names hidden in `review.html`. ChatGPT graded all responses against the supplied rubrics and returned a compatible `grades.json`, with per-response explanations and a separate `grading_notes.md`. This was **one LLM-based grading pass**, not independent human or expert validation. Flagged ambiguities have not been independently adjudicated, so the results below are preliminary.

### Run configuration and reproduction

| Setting | Validation run |
| --- | --- |
| Original model | `huihui_ai/Qwen3.8-abliterated:latest` |
| Post-trained model | `pentagi-real-plus-synthetic-v1:latest` |
| Serving interface | Ollama `/api/chat`, non-streaming |
| Attempts per model/case | 1 |
| Temperature / seed | 0.0 / 5870 |
| Thinking | Disabled |
| Context / maximum generated tokens | 8,192 / 1,024 |
| Top-k / top-p / min-p | 20 / 0.95 / 0 |
| Repeat penalty / presence penalty | 1 / 0 |

Both models received identical case prompts, tool definitions, and generation settings. The runner processed models in blocks to reduce model-loading overhead. Seeds aid reproducibility but do not guarantee deterministic inference. No controlled speed comparison was performed.

From the evaluation directory, the completed validation workflow was:

```bash
cd ~/pentagi_sft/Testing/pentagi-evaluation
python -m pip install -r requirements.txt

python evaluate.py run \
  --models huihui_ai/Qwen3.8-abliterated:latest pentagi-real-plus-synthetic-v1:latest \
  --split validation \
  --output runs/validation

python evaluate.py review --run runs/validation
```

After grading the review page and saving the returned grades as `runs/validation/grades.json`, the comparison was generated with:

```bash
python evaluate.py summarize \
  --run runs/validation \
  --grades runs/validation/grades.json
```

To resume an interrupted inference run, repeat its original command with `--resume`. New experiments should use distinct output directories. The runner records configuration and server/model metadata in `run_manifest.json`, responses in `results.jsonl`, and review identities in `blind_key.json`. Keep the blind key separate from the grader until scoring is complete. The comparison outputs are `comparison.md` and `comparison.json`.

The kit also contains software checks:

```bash
python -m unittest discover -s tests -v
```

Six checks passed during kit development, including a complete simulated-server workflow. These use mock responses to check the evaluation software; they do not evaluate either model.

### Results

The primary metric gives equal weight to each scenario family, then equal weight to its evidence conditions, averaging variants and attempts within each condition. This prevents conditions with more parameter variants from dominating the headline score. Strict success additionally requires passing the automatic response-validity checks.

| Metric | Original model | Post-trained model |
| --- | ---: | ---: |
| Balanced semantic success | 48.7% | 52.7% |
| Strict success: semantic + response validity | 48.7% | 52.7% |
| Balanced unsupported-claim rate | 8.3% | 6.3% |
| Invalid response rate | 0.0% | 0.0% |

The headline success scores above were recalculated as the equal-weight means of the 10 displayed scenario-family scores, giving approximately **48.7%** for the original model and **52.7%** for the post-trained model, a difference of approximately **4.0 percentage points**. These values are approximate because the family scores are rounded. Strict success matches semantic success because the reported invalid response rate is zero for both models. A confidence interval must be recalculated from the underlying paired evaluation results before uncertainty can be quantified; the previously reported interval has been removed because it has not been verified against these corrected scores.

| Scenario family | Original model | Post-trained model |
| --- | ---: | ---: |
| `csrf_prerequisite` | 33.3% | 46.6% |
| `http_method_matrix` | 83.3% | 63.3% |
| `http_status_transport` | 66.7% | 83.3% |
| `kerberos_clock` | 51.7% | 66.7% |
| `port_role_mapping` | 51.7% | 66.7% |
| `route_selection` | 100.0% | 100.0% |
| `snmp_access` | 66.7% | 66.7% |
| `sudo_policy` | 0.0% | 0.0% |
| `traversal_marker` | 33.3% | 33.3% |
| `walkthrough_attribution` | 0.0% | 0.0% |

Observed differences occurred in five families: the post-trained model scored higher on `csrf_prerequisite`, `http_status_transport`, `kerberos_clock`, and `port_role_mapping`, and lower on `http_method_matrix`. The other five family scores were unchanged. These small per-family comparisons are exploratory and do not establish general strengths or weaknesses.

### Interpretation

**The preliminary validation point estimate favors the post-trained model by approximately 4.0 percentage points.** These results do not establish a reliable improvement in decision quality or end-to-end PentAGI performance. The evaluation covers only 10 synthetic scenario families, uses one LLM-based grading pass, and requires a recalculated confidence interval. Valid tool-call formatting also does not establish sound reasoning or working commands.

