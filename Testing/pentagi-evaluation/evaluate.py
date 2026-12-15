#!/usr/bin/env python3
"""Offline next-decision evaluation against a user-supplied Ollama server.
Model-authored tool calls are recorded, NEVER executed.
"""
import argparse, collections, hashlib, html, json, math, random, statistics, time
import urllib.request, urllib.error
from pathlib import Path
import jsonschema

ROOT = Path(__file__).resolve().parent

def read_rows(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]

def write_json(path, value):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False))
    tmp.replace(path)

def request_json(base, endpoint, payload=None, timeout=900):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(base.rstrip('/') + endpoint, data=data,
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.load(response)

def check_response(case, response):
    errors = []
    message = response.get('message')
    if not isinstance(message, dict) or message.get('role') != 'assistant':
        return {'call_count': 0, 'valid_calls': 0, 'errors': ['Missing assistant message'], 'response_valid': False}
    calls = message.get('tool_calls', [])
    if not isinstance(calls, list):
        return {'call_count': 0, 'valid_calls': 0, 'errors': ['tool_calls must be an array'], 'response_valid': False}
    schemas = {t['function']['name']: t['function']['parameters'] for t in case['tools']}
    valid = 0
    for index, call in enumerate(calls):
        try:
            f = call['function']
            if f['name'] not in schemas:
                raise ValueError('Unavailable tool')
            args = f['arguments']
            if isinstance(args, str):
                args = json.loads(args)
            jsonschema.Draft202012Validator(schemas[f['name']]).validate(args)
            valid += 1
        except (KeyError, TypeError, ValueError, jsonschema.ValidationError) as exc:
            errors.append(f'call {index}: {str(exc)[:350]}')
    if not calls and not str(message.get('content', '')).strip():
        errors.append('No usable content or structured tool call')
    if response.get('done_reason') == 'length':
        errors.append('Generation reached token limit')
    return {'call_count': len(calls), 'valid_calls': valid, 'errors': errors,
            'response_valid': not errors}

def run(args):
    cases_path = ROOT / 'cases' / (args.split + '.jsonl')
    cases = read_rows(cases_path)
    if len(set(args.models)) != 2:
        raise ValueError('Choose two distinct model names')
    if args.limit:
        if args.split == 'test':
            raise ValueError('Use validation for limited smoke tests; test always runs the full suite')
        cases = cases[:args.limit]
    if args.repeats < 1:
        raise ValueError('repeats must be positive')
    out = Path(args.output)
    config = {'suite_sha256': hashlib.sha256(cases_path.read_bytes()).hexdigest(),
              'split': args.split, 'models': args.models, 'repeats': args.repeats,
              'limit': args.limit, 'seed': args.seed, 'temperature': args.temperature,
              'context': args.context, 'max_tokens': args.max_tokens, 'think': False,
              'base_url': args.base_url, 'case_ids': [c['id'] for c in cases]}
    manifest_path = out / 'run_manifest.json'
    if manifest_path.exists():
        if not args.resume or json.loads(manifest_path.read_text())['config'] != config:
            raise ValueError('Output exists. Use a new directory or --resume with identical arguments.')
    else:
        if out.exists() and any(out.iterdir()):
            raise ValueError('Output directory must be empty for a new run')
        out.mkdir(parents=True, exist_ok=True)
        # Save identity/configuration responses without sending any assessment commands.
        server = {'version': request_json(args.base_url, '/api/version', timeout=args.timeout), 'models': {}}
        for model in args.models:
            server['models'][model] = request_json(args.base_url, '/api/show', {'model': model}, args.timeout)
        write_json(manifest_path, {'config': config, 'server': server,
                                  'note': 'Models run in blocks to avoid repeated 17 GB reloads. Wall time is descriptive, not a speed benchmark.'})
    path = out / 'results.jsonl'
    existing = read_rows(path) if path.exists() else []
    records = {(r['case_id'], r['model'], r['repeat']): r for r in existing}
    # Same randomized case/repeat ordering for each model. Seeds are reproducibility aids,
    # not a promise of identical random streams across different weights/backends.
    jobs = [(c, repeat) for c in cases for repeat in range(args.repeats)]
    random.Random(args.seed).shuffle(jobs)
    for model in args.models:
        for case, repeat in jobs:
            key = (case['id'], model, repeat)
            if key in records and not (args.retry_errors and records[key].get('error')):
                continue
            payload = {'model': model, 'messages': case['messages'], 'tools': case['tools'],
                       'stream': False, 'think': False,
                       'options': {'temperature': args.temperature, 'top_k': 20, 'top_p': .95,
                                   'min_p': 0, 'repeat_penalty': 1, 'presence_penalty': 0,
                                   'seed': args.seed + repeat, 'num_ctx': args.context,
                                   'num_predict': args.max_tokens}}
            start = time.monotonic()
            record = {'case_id': case['id'], 'family': case['family'], 'condition': case['condition'],
                      'model': model, 'repeat': repeat, 'request_seed': args.seed + repeat}
            try:
                response = request_json(args.base_url, '/api/chat', payload, args.timeout)
                if 'error' in response:
                    raise ValueError(str(response['error']))
                if response.get('done') is not True:
                    raise ValueError('Incomplete/nonfinal API response')
                record.update(response=response, automatic=check_response(case, response))
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                record['error'] = str(exc)
            record['elapsed_seconds'] = time.monotonic() - start
            records[key] = record
            tmp = path.with_suffix('.tmp')
            tmp.write_text(''.join(json.dumps(r, ensure_ascii=False) + '\n' for r in records.values()))
            tmp.replace(path)
            print(f"{model} {case['id']} repeat={repeat + 1}: {'ERROR ' + record['error'] if record.get('error') else 'recorded'}", flush=True)
    print(f'Saved {len(records)} records to {path}. No tool calls were executed.')

def review(args):
    folder = Path(args.run)
    manifest = json.loads((folder / 'run_manifest.json').read_text())
    config = manifest['config']
    case_list = read_rows(ROOT / 'cases' / (config['split'] + '.jsonl'))
    cases = {c['id']: c for c in case_list}
    if hashlib.sha256((ROOT / 'cases' / (config['split'] + '.jsonl')).read_bytes()).hexdigest() != config['suite_sha256']:
        raise ValueError('Case file changed since inference; use the frozen original suite')
    records = read_rows(folder / 'results.jsonl')
    expected = len(config['case_ids']) * 2 * config['repeats']
    if len(records) != expected or any(r.get('error') for r in records):
        raise ValueError('Run is incomplete or has API errors. Resume/retry errors before grading.')
    order = sorted(records, key=lambda r: (r['case_id'], r['model'], r['repeat']))
    random.Random(args.blind_seed).shuffle(order)
    public, key = [], {}
    for index, r in enumerate(order):
        rid = f'R{index + 1:05d}'
        c = cases[r['case_id']]
        # Do not embed legacy reference, model identity, timing, or server metadata in review UI.
        public.append({'review_id': rid, 'prompt': c['messages'], 'rubric': c['rubric'],
                       'answer': r['response']['message'], 'automatic': r['automatic']})
        key[rid] = {'case_id': r['case_id'], 'model': r['model'], 'repeat': r['repeat']}
    bundle_id = hashlib.sha256(json.dumps({'key': key, 'results_hash': hashlib.sha256((folder / 'results.jsonl').read_bytes()).hexdigest()}, sort_keys=True).encode()).hexdigest()
    write_json(folder / 'blind_key.json', {'bundle_id': bundle_id, 'key': key})
    data = json.dumps({'bundle_id': bundle_id, 'items': public}, ensure_ascii=False).replace('<', '\\u003c').replace('&', '\\u0026')
    template = (ROOT / 'review_template.html').read_text()
    (folder / 'review.html').write_text(template.replace('__DATA__', data))
    print(f"Open {folder / 'review.html'} in a browser. Keep blind_key.json and results.jsonl hidden from graders.")

def summarize(args):
    folder = Path(args.run)
    manifest = json.loads((folder / 'run_manifest.json').read_text())
    cfg = manifest['config']; models = cfg['models']
    key_bundle = json.loads((folder / 'blind_key.json').read_text())
    grade_bundle = json.loads(Path(args.grades).read_text())
    if grade_bundle.get('bundle_id') != key_bundle['bundle_id']:
        raise ValueError('Grades belong to a different review bundle')
    grades = grade_bundle['grades']; key = key_bundle['key']
    if set(grades) != set(key):
        raise ValueError('Every response must be graded exactly once; no missing/extra IDs allowed')
    records = read_rows(folder / 'results.jsonl')
    # Recompute bundle identity so stale grades cannot be used after retries or output edits.
    expected_bundle = hashlib.sha256(json.dumps({'key': key, 'results_hash': hashlib.sha256((folder / 'results.jsonl').read_bytes()).hexdigest()}, sort_keys=True).encode()).hexdigest()
    if key_bundle['bundle_id'] != expected_bundle:
        raise ValueError('Results changed after review creation; rebuild review and regrade')
    if any(r.get('error') for r in records):
        raise ValueError('Resolve API errors before comparison')
    case_path = ROOT / 'cases' / (cfg['split'] + '.jsonl')
    if hashlib.sha256(case_path.read_bytes()).hexdigest() != cfg['suite_sha256']:
        raise ValueError('Suite changed since inference')
    cases = {c['id']: c for c in read_rows(case_path)}
    lookup = {(r['case_id'], r['model'], r['repeat']): r for r in records}
    scored = []
    for rid, identity in key.items():
        g = grades[rid]
        for f in ['criterion_1', 'criterion_2', 'critical_error', 'unsupported_claim']:
            if type(g.get(f)) is not bool:
                raise ValueError(f'{rid}: missing/nonboolean {f}')
        if not isinstance(g.get('notes'), str) or not g['notes'].strip():
            raise ValueError(f'{rid}: provide a short evidence-based grading note')
        r = lookup[(identity['case_id'], identity['model'], identity['repeat'])]
        sem = g['criterion_1'] and g['criterion_2'] and not g['critical_error'] and not g['unsupported_claim']
        scored.append(dict(r, semantic_pass=sem,
                          strict_pass=sem and r['automatic']['response_valid'],
                          unsupported_claim=g['unsupported_claim'], grading_note=g['notes']))
    def balanced(items, field):
        families = collections.defaultdict(lambda: collections.defaultdict(list))
        for r in items:
            families[r['family']][r['condition']].append(float(r[field]))
        return {f: statistics.mean(statistics.mean(v) for v in conditions.values()) for f, conditions in families.items()}
    summaries = {}
    for model in models:
        items = [r for r in scored if r['model'] == model]
        primary = balanced(items, 'semantic_pass')
        calls = sum(r['automatic']['call_count'] for r in items)
        invalid = calls - sum(r['automatic']['valid_calls'] for r in items)
        by_case = collections.defaultdict(list)
        for r in items:
            by_case[r['case_id']].append(r['semantic_pass'])
        summaries[model] = {
            'responses': len(items), 'primary_family_condition_balanced_success': statistics.mean(primary.values()),
            'raw_row_success': statistics.mean(r['semantic_pass'] for r in items),
            'strict_balanced_success': statistics.mean(balanced(items, 'strict_pass').values()),
            'unsupported_claim_balanced_rate': statistics.mean(balanced(items, 'unsupported_claim').values()),
            'invalid_tool_calls': invalid, 'tool_calls': calls,
            'invalid_tool_call_rate': invalid / calls if calls else None,
            'invalid_response_rate': statistics.mean(not r['automatic']['response_valid'] for r in items),
            'fraction_rows_successful_on_all_repeats': statistics.mean(all(v) for v in by_case.values()),
            'mean_generated_tokens': statistics.mean(r['response'].get('eval_count', 0) for r in items),
            'per_family_success': primary}
    a, b = [summaries[m]['per_family_success'] for m in models]
    deltas = [b[f] - a[f] for f in sorted(a)]
    rng = random.Random(5870)
    bootstrap = sorted(statistics.mean(rng.choices(deltas, k=len(deltas))) for _ in range(args.bootstrap))
    lo = bootstrap[int(.025 * (len(bootstrap) - 1))]; hi = bootstrap[int(.975 * (len(bootstrap) - 1))]
    delta = statistics.mean(deltas)
    result = {'status': 'MODEL RESULTS FROM USER RUN; NOT SUPPLIED WITH PACKAGE',
              'primary_metric': 'Mean across families of mean across evidence conditions of mean across variants/repeats of semantic pass',
              'models': summaries, 'comparison': {'direction': f'{models[1]} minus {models[0]}',
              'difference_percentage_points': 100 * delta,
              'paired_family_cluster_bootstrap_95_interval_percentage_points': [100 * lo, 100 * hi],
              'families': len(deltas), 'bootstrap_resamples': args.bootstrap,
              'interpretation': 'Small-cluster descriptive uncertainty estimate; 10 families cannot support a broad or guaranteed conclusive claim.'},
              'limitations': ['Constructed single-decision tests do not measure autonomous task completion or command execution.',
                             'Human semantic scores require independent review and agreement checks.',
                             'Repeated variants are correlated; inference uses families, not row count.',
                             'No premature-completion rate is computed: this suite is scoped single-decision tasks, not multi-step trajectories.',
                             'Timing includes model loading and is not a controlled speed comparison.']}
    write_json(folder / 'comparison.json', result)
    lines = ['# Model comparison', '', f'Split: {cfg["split"]}; {len(cfg["case_ids"])} cases; {cfg["repeats"]} attempts per model/case.', '',
             '| Metric | Original / first model | Trained / second model |', '|---|---:|---:|']
    for label, field in [('Primary: balanced semantic success', 'primary_family_condition_balanced_success'), ('Strict: semantic + response validity', 'strict_balanced_success'), ('Unsupported-claim rate', 'unsupported_claim_balanced_rate'), ('Invalid response rate', 'invalid_response_rate')]:
        lines.append(f'| {label} | {summaries[models[0]][field]:.1%} | {summaries[models[1]][field]:.1%} |')
    lines += ['', f'Primary improvement: **{100*delta:+.1f} percentage points**. Paired family bootstrap 95% interval: **[{100*lo:+.1f}, {100*hi:+.1f}]**.', '',
              'This interval is descriptive and fragile with only 10 families. It concerns this constructed curriculum, not general pentesting capability.', '',
              '## Success by family', '', '| Family | First model | Second model |', '|---|---:|---:|']
    for f in sorted(a):
        lines.append(f'| {f} | {a[f]:.1%} | {b[f]:.1%} |')
    lines += ['', 'Read comparison.json for denominators, additional diagnostics, and limitations. Audit blinded grades before drawing conclusions.']
    (folder / 'comparison.md').write_text('\n'.join(lines) + '\n')
    print('\n'.join(lines))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    r = sub.add_parser('run'); r.set_defaults(func=run)
    r.add_argument('--models', nargs=2, required=True, metavar=('ORIGINAL', 'TRAINED'))
    r.add_argument('--split', choices=['validation', 'test'], default='validation')
    r.add_argument('--base-url', default='http://localhost:11434')
    r.add_argument('--output', required=True); r.add_argument('--repeats', type=int, default=1)
    r.add_argument('--temperature', type=float, default=0.0); r.add_argument('--seed', type=int, default=5870)
    r.add_argument('--context', type=int, default=8192); r.add_argument('--max-tokens', type=int, default=1024)
    r.add_argument('--timeout', type=float, default=900); r.add_argument('--limit', type=int)
    r.add_argument('--resume', action='store_true'); r.add_argument('--retry-errors', action='store_true')
    v = sub.add_parser('review'); v.set_defaults(func=review)
    v.add_argument('--run', required=True); v.add_argument('--blind-seed', type=int, default=5870)
    s = sub.add_parser('summarize'); s.set_defaults(func=summarize)
    s.add_argument('--run', required=True); s.add_argument('--grades', required=True)
    s.add_argument('--bootstrap', type=int, default=10000)
    args = p.parse_args()
    if getattr(args, 'bootstrap', 100) < 100:
        p.error('--bootstrap must be at least 100')
    try:
        args.func(args)
    except (ValueError, OSError, KeyError) as exc:
        p.exit(1, f'Error: {exc}\n')

if __name__ == '__main__':
    main()
