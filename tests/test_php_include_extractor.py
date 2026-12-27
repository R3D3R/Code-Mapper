"""PHP include operands, path snapshots and taint facts without executing fixtures."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import profile

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('php'), 'php-cli not found')
class PhpIncludeExtractorTests(unittest.TestCase):
    def extract(self, source):
        with tempfile.TemporaryDirectory(prefix='codemap-php-include-facts-') as tmp:
            path = Path(tmp) / 'index.php'
            path.write_text(source)
            lint = subprocess.run(['php', '-l', str(path)], capture_output=True, text=True)
            self.assertEqual(lint.returncode, 0, lint.stdout + lint.stderr)
            proc = subprocess.run(
                ['php', str(ROOT / 'engine/php/extract.php'), tmp],
                input=json.dumps(profile.resolve('php', profile.available())),
                capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, '')
            rows = json.loads(proc.stdout)
            self.assertEqual(len(rows), 1)
            return rows[0]

    def facts(self, source, name='probe'):
        row = self.extract(source)
        return next(f['f'] for f in row['fn'] if f['n'] == name)

    @staticmethod
    def include_flows(facts):
        return [f for f in facts.get('fl', []) if f[0] == 'Dynamic include']

    def test_operand_boundaries_exclude_other_arguments_and_logical_operators(self):
        f = self.facts("""<?php
function probe() {
    consume(include __DIR__.'/one.php', $_GET['unrelated']);
    include __DIR__.'/two.php' or die($_GET['message']);
    require_once 'three.php' and after($_GET['next']);
    include_once 'four.php' xor false;
}
""")
        self.assertEqual([x[0] for x in f['inc']], [
            "__DIR__.'/one.php'", "__DIR__.'/two.php'", "'three.php'", "'four.php'",
        ])
        self.assertTrue(all(x[2] == 0 for x in f['inc']))
        self.assertEqual(self.include_flows(f), [])

    def test_php_close_tag_ends_operand(self):
        row = self.extract("<?php include 'one.php' ?>text<?php require 'two.php';")
        self.assertEqual([x[0] for x in row['top']['inc']], ["'one.php'", "'two.php'"])

    def test_ternary_include_sites_remain_distinct(self):
        f = self.facts("""<?php
function probe($choose) {
    $choose ? include 'one.php' : require 'two.php';
    include ($choose ? 'three.php' : 'four.php');
}
""")
        self.assertEqual([x[0] for x in f['inc']], [
            "'one.php'", "'two.php'", "($choose?'three.php':'four.php')",
        ])

    def test_long_and_interpolated_expressions_keep_full_text(self):
        tail = 'a' * 240 + ').php'
        f = self.facts("<?php function probe($name) { include __DIR__.'/' . '" + tail + "'; include \"part{$name};).php\"; }")
        self.assertEqual(f['inc'][0][0], "__DIR__.'/' . '".replace(' ', '') + tail + "'")
        self.assertEqual(f['inc'][1][0], '"part{$name};).php"')
        self.assertNotIn('…', f['inc'][0][0])

    def test_request_operands_reach_all_four_constructs(self):
        f = self.facts("""<?php
function probe() {
    include $_GET['a'];
    include_once $_POST['b'];
    require $_REQUEST['c'];
    require_once $_COOKIE['d'];
}
""")
        flows = self.include_flows(f)
        self.assertEqual([x[1] for x in flows], ['include', 'include_once', 'require', 'require_once'])
        self.assertEqual([x[3][0][1][0][0] for x in flows], [
            'Q|$_GET[a]', 'Q|$_POST[b]', 'Q|$_REQUEST[c]', 'Q|$_COOKIE[d]',
        ])

    def test_nested_include_sink_does_not_taint_its_return_value(self):
        f = self.facts("""<?php
function probe() {
    $result = include $_GET['a'];
    echo $result;
    consume(require $_GET['b'], $_GET['other']);
    return include_once $_GET['c'];
}
""")
        self.assertEqual(len(self.include_flows(f)), 3)
        self.assertFalse(f.get('ret'))
        self.assertFalse([x for x in f.get('fl', []) if x[0] == 'Output (echo/print)'])
        consume = next(x for x in f['ca'] if x[0] == 'consume')
        self.assertEqual([x[0] for x in consume[3]], [1])

    def test_parameter_and_helper_return_origins_reach_include(self):
        f = self.facts("""<?php
function get_path($path) { return $path; }
function probe($path) {
    require $path;
    include get_path($_GET['page']);
}
""")
        flows = self.include_flows(f)
        self.assertEqual(flows[0][3][0][1], [['P|0', []]])
        self.assertTrue(flows[1][3][0][1][0][0].startswith('R|get_path|'))
        self.assertEqual(next(x for x in f['ca'] if x[0] == 'get_path')[3][0][1], [['Q|$_GET[page]', []]])

    def test_helper_and_constant_runtime_paths_are_classified(self):
        f = self.facts("<?php function probe() { include get_template_path(); require TEMPLATE_PATH; }")
        self.assertTrue(all(x[2] for x in f['inc']))
        self.assertEqual(len([x for x in f['k'] if x[0] == 'Dynamic include']), 2)

    def test_local_aliases_snapshot_values_before_reassignment(self):
        f = self.facts("""<?php
function probe() {
    $path = __DIR__.'/first.php';
    $saved = $path;
    include $path;
    $path = __DIR__.'/second.php';
    include $path;
    include $saved;
}
""")
        paths = [x[3]['paths'] for x in f['inc']]
        self.assertIn('first.php', paths[0][0])
        self.assertIn('second.php', paths[1][0])
        self.assertIn('first.php', paths[2][0])
        self.assertNotIn('second.php', paths[2][0])

    def test_unknown_assignment_is_not_filled_by_a_later_write(self):
        f = self.facts("""<?php
function probe($unknown) {
    $saved = $unknown;
    $unknown = __DIR__.'/later.php';
    include $saved;
}
""")
        paths = f['inc'][0][3]['paths']
        self.assertTrue(any('null' in x for x in paths))
        self.assertFalse(any('later.php' in x for x in paths))

    def test_optional_assignments_preserve_unknown_and_previous_paths(self):
        for branch in ["if ($choose) { $path = 'second.php'; }", "if ($choose) $path = 'second.php';"]:
            with self.subTest(branch=branch):
                f = self.facts("<?php function probe($choose) { $path = 'first.php'; " + branch + " include $path; }")
                paths = f['inc'][0][3]['paths']
                self.assertEqual(len(paths), 2)
                self.assertTrue(any('first.php' in x for x in paths))
                self.assertTrue(any('second.php' in x for x in paths))
        f = self.facts("<?php function probe($choose) { if ($choose) $path = 'maybe.php'; include $path; }")
        self.assertTrue(any('null' in x for x in f['inc'][0][3]['paths']))

    def test_unsupported_writes_invalidate_known_paths(self):
        for mutation in ["unset($path);", "$alias =& $path;", "$path[0] = 'x';", "$path++;", "extract($values);", "$$name = 'changed.php';"]:
            with self.subTest(mutation=mutation):
                f = self.facts("<?php function probe($values, $name) { $path = 'stale.php'; " + mutation + " include $path; }")
                paths = f['inc'][0][3]['paths']
                self.assertFalse(any('stale.php' in x for x in paths))

    def test_scope_and_quoted_dollar_text_are_not_substituted(self):
        row = self.extract("""<?php
$path = 'outer.php';
function probe($path = 'default.php') {
    include $path;
    $path = 'local.php';
    $fn = function ($path) { include $path; $path = 'closure.php'; };
    include $path;
    include '$path';
}
include $path;
""")
        f = row['fn'][0]['f']
        self.assertEqual(f['inc'][0], ['$path', 4, 1])
        self.assertEqual(f['inc'][1], ['$path', 6, 1])
        self.assertTrue(all('local.php' in x for x in f['inc'][2][3]['paths']))
        self.assertEqual(f['inc'][3][0], "'$path'")
        self.assertTrue(all('outer.php' in x for x in row['top']['inc'][0][3]['paths']))

    def test_path_alternative_expansion_is_bounded_and_unknown(self):
        assignments = '\n'.join("if ($choose) $path = 'choice%d.php';" % i for i in range(20))
        f = self.facts("<?php function probe($choose) { " + assignments + " include $path; }")
        paths = f['inc'][0][3]['paths']
        self.assertLessEqual(len(paths), 16)
        self.assertTrue(any('null' in x for x in paths))

    def test_alternative_syntax_keeps_prebranch_path(self):
        bodies = [
            "if ($choose): $other = 1; $path = 'second.php'; endif;",
            "if ($choose): if ($other): $path = 'nested.php'; endif; $path = 'second.php'; endif;",
            "while ($choose): $other = 1; $path = 'second.php'; endwhile;",
            "for ($i = 0; $i < 2; $i++): $other = 1; $path = 'second.php'; endfor;",
        ]
        for body in bodies:
            with self.subTest(body=body):
                f = self.facts("<?php function probe($choose, $other) { $path = 'first.php'; " + body + " include $path; }")
                paths = f['inc'][0][3]['paths']
                self.assertTrue(any('first.php' in x for x in paths))
                self.assertTrue(any('second.php' in x for x in paths))

    def test_calls_can_invalidate_paths_via_reference_arguments(self):
        f = self.facts("""<?php
function change_path(&$path) { $path = 'changed.php'; }
function probe() {
    $path = 'stale.php';
    change_path($path);
    include $path;
}
""")
        self.assertFalse(any('stale.php' in x for x in f['inc'][0][3]['paths']))

    def test_closure_parameters_and_uncaptured_locals_do_not_inherit_taint(self):
        for expression in [
            "function($path) { include $path; }",
            "function() { include $path; }",
            "fn($path) => include $path",
        ]:
            with self.subTest(expression=expression):
                f = self.facts("<?php function probe() { $path = $_GET['outer']; $f = " + expression + "; }")
                self.assertEqual(self.include_flows(f), [])

    def test_closure_captures_local_sources_and_superglobals_reach_include(self):
        for expression, source in [
            ("function() use ($path) { include $path; }", 'outer'),
            ("fn() => include $path", 'outer'),
            ("function() { include $_GET['direct']; }", 'direct'),
            ("function() { $local = $_GET['local']; include $local; }", 'local'),
        ]:
            with self.subTest(expression=expression):
                f = self.facts("<?php function probe() { $path = $_GET['outer']; $f = " + expression + "; }")
                flows = self.include_flows(f)
                self.assertEqual(len(flows), 1)
                self.assertEqual(flows[0][3][0][1], [['Q|$_GET[' + source + ']', []]])

    def test_closure_assignments_do_not_escape_to_outer_include(self):
        f = self.facts("""<?php
function probe() {
    $path = 'safe.php';
    $f = function() { $path = $_GET['inner']; };
    include $path;
}
""")
        self.assertEqual(self.include_flows(f), [])
        self.assertTrue(any('safe.php' in x for x in f['inc'][0][3]['paths']))

    def test_top_level_flow_survives_named_declarations(self):
        row = self.extract("""<?php
function declared($path = 'default.php') { return 'fixed'; }
class Example { public function method($path) { include $path; } }
include $_GET['top'];
""")
        self.assertEqual(self.include_flows(row['top'])[0][3][0][1], [['Q|$_GET[top]', []]])


if __name__ == '__main__':
    unittest.main()
