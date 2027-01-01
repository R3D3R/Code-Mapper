"""Typed property chains resolve only with class evidence; missing targets stay review observations."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from codemapper import core


class UnresolvedCallTests(unittest.TestCase):
    def scan(self, name, source):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / name).write_text(source)
            return core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'log': lambda *args: None})['data']

    @staticmethod
    def fid(data, name):
        return next(i for i, row in enumerate(data['F']) if row[0] == name)

    @staticmethod
    def targets(data, fid, key):
        return [data['F'][data[key][fid][i]][0] for i in range(0, len(data[key][fid]), 2)]

    def test_php_typed_property_chain_and_untyped_guess(self):
        data = self.scan('index.php', '''<?php
class Leaf { function run() {} }
class Mid { public Leaf $leaf; }
class Root { public Mid $mid; function go() {
    $this->mid->leaf->run();
    $this->unknown->run();
} }
''')
        fid = self.fid(data, 'go')
        self.assertEqual(self.targets(data, fid, 'C'), ['run'])
        self.assertEqual(self.targets(data, fid, 'Q'), ['run'])
        self.assertIn([fid, 6, '$this->unknown->run()', 'probable method', [self.fid(data, 'run')]],
                      data['unresolvedCalls'])

    def test_python_property_chain_and_typed_absent_method(self):
        data = self.scan('app.py', '''class Leaf:
 def run(self): pass
class Mid:
 leaf: Leaf
class Root:
 mid: Mid
 def go(self):
  self.mid.leaf.run()
  self.mid.absent()
''')
        fid = self.fid(data, 'go')
        self.assertEqual(self.targets(data, fid, 'C'), ['run'])
        self.assertEqual(data['Q'][fid], [])
        self.assertIn([fid, 9, 'self.mid.absent()', 'method absent on inferred receiver', []],
                      data['unresolvedCalls'])

    def test_csharp_property_chain(self):
        data = self.scan('App.cs', '''class Leaf { public void Run() {} }
class Mid { public Leaf leaf; }
class Root { public Mid mid; void Go() { this.mid.leaf.Run(); this.mid.Absent(); } }
''')
        fid = self.fid(data, 'Go')
        self.assertEqual(self.targets(data, fid, 'C'), ['Run'])
        self.assertIn([fid, 3, 'this.mid.Absent()', 'method absent on inferred receiver', []],
                      data['unresolvedCalls'])

    def test_ambiguous_and_unknown_receivers_have_no_traversable_edges(self):
        data = self.scan('index.php', '''<?php
class A { function run() {} }
class B { function run() {} }
function entry($object) { $object->run(); $object->absent(); }
''')
        fid = self.fid(data, 'entry')
        self.assertEqual(data['C'][fid], [])
        self.assertEqual(data['Q'][fid], [])
        rows = [r for r in data['unresolvedCalls'] if r[0] == fid]
        self.assertEqual(rows[0][3], 'ambiguous method')
        self.assertEqual([data['F'][i][4] for i in rows[0][4]],
                         [i for i, c in enumerate(data['classes']) if c[1] in ('A', 'B')])
        self.assertEqual(rows[1][3:], ['unknown receiver', []])

    def test_multiple_inferred_targets_are_marked_as_alternatives(self):
        data = self.scan('index.php', '''<?php
class A { function run() {} }
class B { function run() {} }
class Root { private $svc; function setup($flag) {
    if ($flag) $this->svc = new A(); else $this->svc = new B();
} function go() { $this->svc->run(); } }
''')
        fid = self.fid(data, 'go')
        targets = data['C'][fid][0::2]
        self.assertEqual(len(targets), 2)
        self.assertIn([fid, 6, '$this->svc->run()', 'multiple typed targets', targets],
                      data['unresolvedCalls'])

    def test_subclass_only_method_is_runtime_dependent(self):
        data = self.scan('index.php', '''<?php
class Base {}
class Child extends Base { function run() {} }
class Root { public Base $service; function go() { $this->service->run(); } }
''')
        fid = self.fid(data, 'go')
        target = self.fid(data, 'run')
        self.assertEqual(data['C'][fid], [])
        self.assertEqual(data['Q'][fid], [])
        self.assertEqual(data['O'][fid], [target, 4])
        self.assertIn([fid, 4, '$this->service->run()', 'subclass target uncertain', [target]],
                      data['unresolvedCalls'])
        self.assertIn(['Method calls with only subclass targets (runtime-dependent)', 1, 1,
                       'The inferred receiver type lacks this method, but one or more mapped subclasses implement it.'],
                      data['checks'])

    def test_unknown_call_result_does_not_guess_unique_method(self):
        data = self.scan('index.php', '''<?php
class Leaf { function run() {} }
function simple($object) { $object->run(); }
function chained($factory) { $factory->make()->run(); }
''')
        target = self.fid(data, 'run')
        simple = self.fid(data, 'simple')
        chained = self.fid(data, 'chained')
        self.assertIn(target, data['Q'][simple][0::2])
        self.assertNotIn(target, data['Q'][chained][0::2])
        self.assertIn([chained, 4, '$factory->make()->run()', 'unknown receiver', []],
                      data['unresolvedCalls'])

    def test_php_observation_expression_stops_at_receiver(self):
        data = self.scan('index.php', '''<?php
function go($object, $flag) {
    switch ($flag) { case 1: $value = strlen('x'); break; }
    $object->absent();
}
''')
        fid = self.fid(data, 'go')
        rows = [r for r in data['unresolvedCalls'] if r[0] == fid and r[3] == 'unknown receiver']
        self.assertIn('$object->absent()', [r[2] for r in rows])

    def test_asp_receiver_observation_preserves_expression(self):
        data = self.scan('app.asp', '''<%
Sub Go()
  thing.child.Absent()
End Sub
%>''')
        fid = self.fid(data, 'Go')
        self.assertIn([fid, 3, 'thing.child.Absent()', 'unknown receiver', []], data['unresolvedCalls'])

    def test_c_external_function_observation(self):
        data = self.scan('main.c', 'int entry(void) { helper(); return 0; }\n')
        fid = self.fid(data, 'entry')
        self.assertIn('external function', [r[3] for r in data['unresolvedCalls'] if r[0] == fid])

    def test_dynamic_php_callback_stays_reviewable(self):
        data = self.scan('index.php', '''<?php
/* Plugin Name: Callback probe */
function register($callback) { add_shortcode('demo', $callback); }
''')
        fid = self.fid(data, 'register')
        self.assertIn([fid, 3, '$callback', 'unresolved callback', []], data['unresolvedCalls'])

    def test_cap_prioritizes_indirect_calls_and_counts_omitted(self):
        src = '''def entry():
 missing1()
 missing2()
 missing3()
 missing4()
 unknown.absent()
'''
        with mock.patch('codemapper.model.UNRESOLVED_CALLS_LIMIT', 3):
            data = self.scan('app.py', src)
        self.assertEqual([r[2] for r in data['unresolvedCalls']],
                         ['unknown.absent()', 'missing1()', 'missing2()'])
        self.assertEqual(data['unresolvedCallsOmitted'], 2)


if __name__ == '__main__':
    unittest.main()
