import copy
import json
import tempfile
import unittest
from pathlib import Path

from data_utils import read_examples, tokenize_example


class CharacterTokenizer:
    """A deterministic tokenizer fixture for loss-mask tests, not a model tokenizer."""
    def apply_chat_template(self, messages, add_generation_prompt=False, **kwargs):
        s=''.join(f"<{m['role']}>"+m.get('content','')+json.dumps(m.get('tool_calls',[]),ensure_ascii=False)+'</end>' for m in messages)
        return s+'<assistant>' if add_generation_prompt else s

    def __call__(self,text,**kwargs):
        return {'input_ids':[ord(c) for c in text], 'offset_mapping':[(i,i+1) for i in range(len(text))]}


class DatasetTests(unittest.TestCase):
    def test_all_actual_targets_and_tool_schemas(self):
        examples=read_examples(Path(__file__).with_name('train.jsonl'))
        self.assertEqual(len(examples),114)
        self.assertEqual(sum(bool(e['completion'][0].get('tool_calls')) for e in examples),100)

    def test_loss_masks_prompt_for_plain_text_and_tool_calls(self):
        tokenizer=CharacterTokenizer()
        examples=read_examples(Path(__file__).with_name('train.jsonl'))
        for e in examples:
            row=tokenize_example(tokenizer,e)
            first=next(i for i,x in enumerate(row['labels']) if x!=-100)
            prefix=tokenizer.apply_chat_template(e['prompt'],add_generation_prompt=True)
            self.assertEqual(first,len(prefix))
            self.assertTrue(all(x==-100 for x in row['labels'][:first]))
            self.assertEqual(row['labels'][first:],row['input_ids'][first:])

    def test_unavailable_tool_is_rejected(self):
        e={'prompt':[{'role':'user','content':'test'}], 'completion':[{'role':'assistant','content':'','tool_calls':[{'function':{'name':'invented','arguments':{}}}]}], 'tools':[]}
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.jsonl';p.write_text(json.dumps(e))
            with self.assertRaises(ValueError):read_examples(p)

    def test_incompatible_template_is_rejected(self):
        class Bad(CharacterTokenizer):
            def apply_chat_template(self,messages,add_generation_prompt=False,**kwargs):
                return 'prefix' if add_generation_prompt else 'unrelated'
        e={'prompt':[{'role':'user','content':'test'}], 'completion':[{'role':'assistant','content':'answer'}], 'tools':[]}
        with self.assertRaises(ValueError):tokenize_example(Bad(),e)

    def test_masking_keeps_unicode_answer(self):
        e={'prompt':[{'role':'user','content':'Evidence: timeout'}], 'completion':[{'role':'assistant','content':'Uncertain — verify connectivity.'}], 'tools':[]}
        result=tokenize_example(CharacterTokenizer(),e)
        text=''.join(chr(x) for x in result['labels'] if x!=-100)
        self.assertIn('Uncertain — verify connectivity.',text)
        self.assertNotIn('Evidence: timeout',text)


if __name__=='__main__':unittest.main()
