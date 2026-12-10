#!/usr/bin/env python3
"""Validate data and shell syntax. Never execute commands stored in examples."""
import argparse, collections, hashlib, json, re, subprocess, sys
from pathlib import Path
import jsonschema

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data-dir',default=str(Path(__file__).parent))
    p.add_argument('--native',action='store_true',help='Also measure with the cached model tokenizer')
    p.add_argument('--model',default='huihui-ai/Huihui-Qwen3.8-27B-abliterated')
    p.add_argument('--revision',default='main')
    p.add_argument('--max-length',type=int,default=4096)
    p.add_argument('--allow-download',action='store_true')
    a=p.parse_args();root=Path(a.data_dir)
    metadata=[json.loads(l) for l in (root/'synthetic_provenance.jsonl').read_text().splitlines()]
    meta={(m['split'],m['line_index']):m for m in metadata}
    family_sets={};seen=set();commands=set();records=[];counts={}
    for split in ['train','validation','test']:
        rows=[json.loads(l) for l in (root/f'synthetic_{split}.jsonl').read_text().splitlines()]
        counts[split]=len(rows);families=set()
        for i,row in enumerate(rows):
            m=meta[(split,i)];families.add(m['family'])
            blob=json.dumps(row,ensure_ascii=False,separators=(',',':'))
            digest=hashlib.sha256(blob.encode()).hexdigest()
            assert digest==m['sha256'],(split,i,'provenance hash mismatch')
            assert digest not in seen,(split,i,'exact duplicate')
            seen.add(digest)
            assert len(blob.encode())<=7600,(split,i,'byte sizing check')
            assert len(row['prompt'])==2 and len(row['completion'])==1
            assert row['prompt'][0]['role']=='system' and row['prompt'][1]['role']=='user'
            assert 'constructed scenario' in row['prompt'][0]['content']
            assert row['completion'][0]['role']=='assistant'
            assert not re.search(r'@[A-Z_]+@',blob),(split,i,'unresolved placeholder')
            assert m['verification']=='constructed_not_executed'
            schemas={t['function']['name']:t['function']['parameters'] for t in row['tools']}
            for call in row['completion'][0]['tool_calls']:
                f=call['function'];assert f['name'] in schemas
                jsonschema.Draft202012Validator(schemas[f['name']]).validate(f['arguments'])
                if f['name']=='terminal':
                    cmd=f['arguments']['input'];commands.add(cmd)
                    assert f['arguments']['detach'] is False and f['arguments']['timeout']==30
                    assert f['arguments']['cwd']=='/tmp'
                    assert not cmd.startswith('powershell'), 'Do not run Windows commands in the Kali terminal.'
            records.append((split,i,row,m))
        family_sets[split]=families
    assert not (family_sets['train']&family_sets['validation'])
    assert not (family_sets['train']&family_sets['test'])
    assert not (family_sets['validation']&family_sets['test'])
    assert len(set().union(*family_sets.values()))==100
    assert len({(m['family'],m['condition']) for m in metadata})==300
    assert sum(counts.values())==len(metadata)==784
    shell_checked=0
    import shutil
    if shutil.which('bash'):
        for command in commands:
            # Parsing only. No command, substitution, or network operation runs.
            result=subprocess.run(['bash','-n'],input=command,text=True,capture_output=True)
            assert result.returncode==0,(command,result.stderr)
            shell_checked+=1
    report={'structural_checks':'passed','examples':len(records),'split_examples':counts,
            'family_overlap_between_splits':0,'exact_duplicate_rows':0,
            'unique_terminal_commands_syntax_checked':shell_checked,
            'dataset_commands_executed':0,'max_serialized_utf8_bytes':max(m['serialized_utf8_bytes'] for m in metadata),
            'native_tokenizer_check':'not_requested','evidence_status':'All scenario observations are constructed, not lab executions.'}
    overlength=[]
    if a.native:
        from transformers import AutoTokenizer
        tokenizer=AutoTokenizer.from_pretrained(a.model,revision=a.revision,local_files_only=not a.allow_download,trust_remote_code=False,use_fast=True)
        assert tokenizer.chat_template and tokenizer.is_fast
        lengths=[]
        for split,i,row,m in records:
            kw={'tools':row['tools'],'tokenize':False,'enable_thinking':False}
            prefix=tokenizer.apply_chat_template(row['prompt'],add_generation_prompt=True,**kw)
            full=tokenizer.apply_chat_template(row['prompt']+row['completion'],add_generation_prompt=False,**kw)
            assert full.startswith(prefix),(split,i,'chat template completion boundary mismatch')
            encoded=tokenizer(full,add_special_tokens=False,return_offsets_mapping=True)
            n=len(encoded['input_ids'])
            completion_tokens=sum(end>len(prefix) for start,end in encoded['offset_mapping'])
            assert completion_tokens>0
            item={'split':split,'line_index':i,'id':m['id'],'tokens':n,'completion_tokens':completion_tokens}
            lengths.append(item)
            if n>a.max_length:overlength.append(item)
        report.update(native_tokenizer_check='passed' if not overlength else 'failed_overlength',model=a.model,
            revision=a.revision,max_length=a.max_length,max_observed_tokens=max(x['tokens'] for x in lengths),
            accepted=len(lengths)-len(overlength),overlength=len(overlength),lengths=lengths)
    (root/('native_validation_report.json' if a.native else 'validation_report.json')).write_text(json.dumps(report,indent=2))
    print(json.dumps({k:v for k,v in report.items() if k!='lengths'},indent=2))
    if overlength:
        print('Overlength examples:',json.dumps(overlength));raise SystemExit(1)

if __name__=='__main__':main()
