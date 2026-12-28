"""Large maps share records on disk and restore shared references in the viewer."""
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper.authorization_wire import pack

ROOT = Path(__file__).resolve().parents[1]


class AuthorizationWireTests(unittest.TestCase):
    def sample(self, count):
        evidence = [{'path': 'app.py', 'line': n, 'detail': 'Permission check ' + str(n)} for n in range(30)]
        rule = {'op': 'all', 'args': [{'op': 'permission', 'value': 'edit'},
                                    {'op': 'not', 'arg': {'op': 'context', 'value': 'locked'}}]}
        return {'version': 1, 'roles': [], 'entries': [],
                'edges': [{'from': n, 'to': n + 1, 'line': 7, 'kind': 'call',
                           'requirement': copy.deepcopy(rule), 'evidence': copy.deepcopy(evidence)} for n in range(count)],
                'regions': {'0': [{'start': 7, 'end': 10, 'condition': rule, 'evidence': evidence}]},
                'targets': [], 'coverage': [], 'limitations': []}

    def test_repeated_conditions_and_evidence_do_not_multiply_payload(self):
        original = self.sample(1000)
        before = json.dumps(original)
        packed = pack(original)
        self.assertLess(len(json.dumps(packed)), len(before) // 10)
        self.assertEqual(len(packed['conditions']), 4)
        self.assertEqual(len(packed['evidenceItems']), 30)
        self.assertEqual(len(packed['evidenceSets']), 1)
        self.assertEqual(json.dumps(original), before)

    @unittest.skipUnless(shutil.which('node'), 'node not found')
    def test_javascript_roundtrip_keeps_evidence_and_shared_references(self):
        original = self.sample(3)
        script = """const fs=require('fs'), assert=require('node:assert/strict');
const A=require('./viewer/authorization.js');
const data=A.unpack(JSON.parse(fs.readFileSync(0,'utf8')));
assert.equal(data.edges[0].requirement,data.edges[1].requirement);
assert.equal(data.edges[0].evidence,data.regions['0'][0].evidence);
assert.equal(A.unpack(data),data);
console.log(JSON.stringify(data));"""
        proc = subprocess.run(['node', '-e', script], input=json.dumps(pack(original)),
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), original)


if __name__ == '__main__':
    unittest.main()
