import contextlib, hashlib, importlib.util, io, json, tempfile, threading, unittest
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('evaluate', ROOT / 'evaluate.py')
e = importlib.util.module_from_spec(spec); spec.loader.exec_module(e)

class Handler(BaseHTTPRequestHandler):
    requests = []
    def log_message(self, *args): pass
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"version":"test-fixture"}')
    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        type(self).requests.append((self.path, payload))
        response = {'model': payload.get('model'), 'parameters': 'fixture only'}
        if self.path == '/api/chat':
            response = {'model': payload['model'], 'done': True, 'done_reason': 'stop', 'eval_count': 10,
                        'message': {'role': 'assistant', 'content': '', 'tool_calls': [
                            {'function': {'name': 'hack_result', 'arguments': {'result': 'FIXTURE, not a model prediction', 'message': 'FIXTURE'}}}]}}
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(response).encode())

class EvaluationTests(unittest.TestCase):
    def test_source_integrity_and_schema(self):
        for split in ['validation', 'test']:
            cases = e.read_rows(ROOT / 'cases' / (split + '.jsonl'))
            self.assertEqual(len(cases), 78)
            self.assertEqual(len({c['family'] for c in cases}), 10)
            self.assertEqual(len({(c['family'], c['condition']) for c in cases}), 30)
            for c in cases:
                self.assertEqual(len(c['rubric']['must_satisfy']), 2)
                for t in c['tools']:
                    e.jsonschema.Draft202012Validator.check_schema(t['function']['parameters'])
    def test_invalid_call_and_truncation(self):
        c = e.read_rows(ROOT / 'cases/test.jsonl')[0]
        r = {'message': {'role': 'assistant', 'content': '', 'tool_calls': [{'function': {'name': 'invented', 'arguments': {}}}]}, 'done_reason': 'length'}
        a = e.check_response(c, r)
        self.assertFalse(a['response_valid']); self.assertEqual(a['valid_calls'], 0)
        self.assertEqual(len(a['errors']), 2)
    def test_schema_checks_types(self):
        c = e.read_rows(ROOT / 'cases/test.jsonl')[0]
        r = {'message': {'role': 'assistant', 'content': '', 'tool_calls': [{'function': {'name': 'hack_result', 'arguments': {'result': 123, 'message': 'x'}}}]}}
        self.assertFalse(e.check_response(c, r)['response_valid'])
    def test_no_call_is_not_a_valid_call_denominator(self):
        c = e.read_rows(ROOT / 'cases/test.jsonl')[0]
        a = e.check_response(c, {'message': {'role': 'assistant', 'content': 'A scoped finding.'}})
        self.assertEqual(a['call_count'], 0); self.assertTrue(a['response_valid'])
    def test_visible_prerequisites(self):
        for c in e.read_rows(ROOT / 'cases/test.jsonl'):
            if c['family'] == 'missing_executable' and c['condition'] == 'fallback':
                self.assertIn(str([8080,8000,8888,18080][c['variant']]), c['messages'][1]['content'])
            if c['family'] == 'stale_artifacts' and c['condition'] == 'current':
                self.assertIn('/tmp/lab/current_result.txt', c['messages'][1]['content'])
    def test_mock_api_review_grading_statistics_and_resume(self):
        Handler.requests = []
        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
                args = SimpleNamespace(split='test', models=['fixture-original', 'fixture-trained'], limit=None,
                    repeats=1, output=tmp, seed=5870, temperature=0.0, context=8192, max_tokens=1024,
                    base_url=f'http://127.0.0.1:{server.server_port}', timeout=5, resume=False, retry_errors=False)
                e.run(args)
                chat = [p for path, p in Handler.requests if path == '/api/chat']
                self.assertEqual(len(chat), 156)
                self.assertTrue(all(set(p) == {'model','messages','tools','stream','think','options'} for p in chat))
                self.assertTrue(all(p['think'] is False for p in chat))
                args.resume = True; e.run(args)
                self.assertEqual(len([p for path,p in Handler.requests if path == '/api/chat']), 156)
                e.review(SimpleNamespace(run=tmp, blind_seed=5870))
                page = (Path(tmp) / 'review.html').read_text()
                self.assertNotIn('fixture-original', page); self.assertNotIn('fixture-trained', page)
                self.assertNotIn('legacy_reference', page)
                key = json.loads((Path(tmp) / 'blind_key.json').read_text())
                grade_bundle = {'bundle_id': key['bundle_id'], 'grades': {}}
                for rid, ident in key['key'].items():
                    grade_bundle['grades'][rid] = {'criterion_1': ident['model'] == 'fixture-trained',
                        'criterion_2': True, 'critical_error': False, 'unsupported_claim': False,
                        'notes': 'Synthetic test fixture grade, not a model evaluation.'}
                grades_path = Path(tmp) / 'grades.json'; e.write_json(grades_path, grade_bundle)
                summary_args = SimpleNamespace(run=tmp, grades=str(grades_path), bootstrap=1000)
                e.summarize(summary_args)
                report = json.loads((Path(tmp) / 'comparison.json').read_text())
                self.assertEqual(report['comparison']['difference_percentage_points'], 100)
                self.assertEqual(report['comparison']['families'], 10)
                self.assertEqual(report['comparison']['paired_family_cluster_bootstrap_95_interval_percentage_points'], [100,100])
                grade_bundle['grades'].pop(next(iter(grade_bundle['grades'])))
                e.write_json(grades_path, grade_bundle)
                with self.assertRaises(ValueError): e.summarize(summary_args)
        finally:
            server.shutdown(); server.server_close(); thread.join()

if __name__ == '__main__': unittest.main()
