"""Large maps keep authorization paths conservative when guard analysis is skipped."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import auth_guards, core

ROOT = Path(__file__).resolve().parents[1]


class GuardBudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-guard-budget-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.source / 'app.py').write_text('''from flask import Flask, request
app = Flask(__name__)
@app.get('/direct')
def direct():
    eval('1')
    return 'ok'
@app.get('/via')
def via():
    if not request.user.is_authenticated:
        return 'no'
    worker()
    return 'ok'
def worker():
    eval('2')
''')
        self.extra = self.root / 'entries.json'
        self.extra.write_text(json.dumps({'language': 'py', 'authorization_entries': [
            {'label': '/direct', 'requirement': {'op': 'true'}},
            {'label': '/via', 'requirement': {'op': 'true'}}]}))

    def scan(self):
        return core.run(str(self.source), {'out': str(self.root / 'map.html'), 'return_data': True,
                                           'extra_profiles': [str(self.extra)],
                                           'log': lambda *args: None})['data']

    def test_at_budget_preserves_exact_guard_results(self):
        baseline = self.scan()
        with mock.patch.object(auth_guards, 'MAX_GUARD_BODIES', len(baseline['F'])):
            limited = self.scan()
        self.assertEqual(limited['auth'], baseline['auth'])
        via = next(i for i, fn in enumerate(limited['F']) if fn[0] == 'via')
        worker = next(i for i, fn in enumerate(limited['F']) if fn[0] == 'worker')
        edge = next(row for row in limited['auth']['edges'] if row['from'] == via and row['to'] == worker)
        self.assertEqual(edge['requirement'], {'op': 'authenticated'})
        self.assertNotIn('guardCoverage', limited['auth'])

    @unittest.skipUnless(shutil.which('node'), 'node not found')
    def test_over_budget_paths_and_direct_sink_are_unknown(self):
        with mock.patch.object(auth_guards, 'MAX_GUARD_BODIES', 1), \
             mock.patch.object(auth_guards, '_read_source', side_effect=AssertionError('guard source was read')):
            data = self.scan()
        auth = data['auth']
        self.assertEqual(auth['guardCoverage']['status'], 'skipped')
        self.assertEqual(auth['regions'], {})
        self.assertTrue(any('body budget' in reason for reason in auth['limitations']))
        direct = next(i for i, fn in enumerate(data['F']) if fn[0] == 'direct')
        via = next(i for i, fn in enumerate(data['F']) if fn[0] == 'via')
        worker = next(i for i, fn in enumerate(data['F']) if fn[0] == 'worker')
        sink_line = next(row['line'] for row in auth['targets'] if row['fid'] == direct)
        self.assertTrue(any(row['requirement']['op'] == 'unknown' for row in auth['entries']))
        self.assertTrue(any(row['requirement']['op'] == 'unknown' for row in auth['edges']
                            if row['from'] == via and row['to'] == worker))
        role = next(row['id'] for row in auth['roles'] if row['label'] == 'Anonymous')
        payload = {'auth': auth, 'role': role, 'direct': direct, 'worker': worker, 'line': sink_line}
        script = """const fs=require('fs'), A=require('./viewer/authorization.js');
const p=JSON.parse(fs.readFileSync(0,'utf8'));
const options={target:p.direct,targetLine:p.line};
console.log(JSON.stringify({directForward:A.forward(p.auth,[p.role],options),
  directBackward:A.backward(p.auth,p.direct,[p.role],{targetLine:p.line}),
  viaForward:A.forward(p.auth,[p.role],{target:p.worker}),
  viaBackward:A.backward(p.auth,p.worker,[p.role]),
  directRegion:A.regionRequirements(p.auth,p.direct,p.line)}));"""
        process = subprocess.run(['node', '-e', script], input=json.dumps(payload), cwd=ROOT,
                                 capture_output=True, text=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        result = json.loads(process.stdout)
        for key in ('directForward', 'directBackward', 'viaForward', 'viaBackward'):
            paths = result[key]['paths']
            self.assertTrue(paths, key)
            self.assertTrue(all(path['status'] == 'unknown' for path in paths), (key, paths))
        self.assertTrue(any(len(path['edges']) == 0 for path in result['directForward']['paths']))
        self.assertEqual(result['directRegion'][0]['condition']['op'], 'unknown')


if __name__ == '__main__':
    unittest.main()
