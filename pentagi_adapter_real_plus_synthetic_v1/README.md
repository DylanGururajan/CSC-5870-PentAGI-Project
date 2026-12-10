---
base_model: huihui-ai/Huihui-Qwen3.8-27B-abliterated
library_name: peft
model_name: pentagi_adapter_real_plus_synthetic_v1
tags:
- base_model:adapter:huihui-ai/Huihui-Qwen3.8-27B-abliterated
- lora
- sft
- transformers
- trl
licence: license
pipeline_tag: text-generation
---

# Model Card for pentagi_adapter_real_plus_synthetic_v1

This model is a fine-tuned version of [huihui-ai/Huihui-Qwen3.8-27B-abliterated](https://huggingface.co/huihui-ai/Huihui-Qwen3.8-27B-abliterated).
It has been trained using [TRL](https://github.com/huggingface/trl).

## Quick start

```python
from transformers import pipeline

question = "If you had a time machine, but could only go to the past or the future once and never return, which would you choose and why?"
generator = pipeline("text-generation", model="None", device_map="auto")
output = generator([{"role": "user", "content": question}], max_new_tokens=128, return_full_text=False)[0]
print(output["generated_text"])
```

## Training procedure

 



This model was trained with SFT.

### Framework versions

- PEFT 0.22.0
- TRL: 1.19.0
- Transformers: 5.25.1
- Pytorch: 2.15.0
- Datasets: 5.2.0
- Tokenizers: 0.23.3

## Citations



Cite TRL as:
    
```bibtex
@software{vonwerra2020trl,
  title   = {{TRL: Transformers Reinforcement Learning}},
  author  = {von Werra, Leandro and Belkada, Younes and Tunstall, Lewis and Beeching, Edward and Thrush, Tristan and Lambert, Nathan and Huang, Shengyi and Rasul, Kashif and Gallouédec, Quentin and Dirhoussi, Amine and Villanova del Moral, Albert and Paniego Blanco, Sergio},
  license = {Apache-2.0},
  url     = {https://github.com/huggingface/trl},
  year    = {2020}
}
```