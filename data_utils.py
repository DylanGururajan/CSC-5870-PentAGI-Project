"""Dataset validation and completion-only token preparation; no commands executed."""
import copy
import json
from pathlib import Path


def read_examples(path):
    examples = []
    for line_number, line in enumerate(Path(path).read_text(encoding='utf-8').splitlines(), 1):
        if not line.strip():
            continue
        example = json.loads(line)
        if not isinstance(example.get('prompt'), list) or not example['prompt']:
            raise ValueError(f'Line {line_number}: missing conversational prompt')
        if len(example.get('completion', [])) != 1:
            raise ValueError(f'Line {line_number}: expected one completion message')
        target = example['completion'][0]
        if target.get('role') != 'assistant' or not (target.get('content') or target.get('tool_calls')):
            raise ValueError(f'Line {line_number}: empty or invalid target')
        if not isinstance(example.get('tools'), list):
            raise ValueError(f'Line {line_number}: tools must be a list')
        if any(not isinstance(message.get('content'),str) for message in example['prompt']+example['completion']):
            raise ValueError(f'Line {line_number}: text-only message contents must be strings')
        schemas = {tool['function']['name']: tool['function']['parameters'] for tool in example['tools']}
        import jsonschema
        for call in target.get('tool_calls', []):
            function = call['function']
            if function['name'] not in schemas:
                raise ValueError(f'Line {line_number}: target invokes an unavailable tool')
            jsonschema.Draft202012Validator(schemas[function['name']]).validate(function['arguments'])
        examples.append(example)
    if not examples:
        raise ValueError('Dataset is empty')
    return examples


def tokenize_example(tokenizer, example):
    """Use the checkpoint's own chat template and mask every prompt token.

    Fail rather than guess if its generation prefix is incompatible with its
    completed-assistant rendering. No history truncation or execution occurs.
    """
    kwargs = {'tools': example['tools'] or None, 'tokenize': False, 'enable_thinking': False}
    messages = copy.deepcopy(example['prompt'])
    completion = copy.deepcopy(example['completion'])
    prefix = tokenizer.apply_chat_template(messages, add_generation_prompt=True, **kwargs)
    full = tokenizer.apply_chat_template(messages + completion, add_generation_prompt=False, **kwargs)
    if not full.startswith(prefix):
        raise ValueError(
            'Checkpoint chat template renders incompatible prompt and completion prefixes. '
            'Inspect the template before training; no fallback template was substituted.'
        )
    encoded = tokenizer(full, add_special_tokens=False, return_offsets_mapping=True)
    ids = list(encoded['input_ids'])
    offsets = encoded['offset_mapping']
    boundary = len(prefix)
    # An overlapping boundary token belongs to the completion. It may include
    # prefix whitespace, but no preceding token is supervised.
    labels = [token if end > boundary else -100 for token, (start, end) in zip(ids, offsets)]
    if not any(value != -100 for value in labels):
        raise ValueError('No completion tokens remain after masking')
    return {'input_ids': ids, 'attention_mask': [1] * len(ids), 'labels': labels}
