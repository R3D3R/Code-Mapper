"""End-to-end include resolution, graph and flow coverage across PHP profiles."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core, profile


FIXTURE = Path(__file__).parent / 'fixtures' / 'php_includes'


def include_rows(data, name):
    return [row for row in data['includes'] if data['F'][row[0]][0] == name]


def targets(data, name):
    return {data['files'][row[2]][0] if row[2] >= 0 else None
            for row in include_rows(data, name)}


def include_flows(data, source=None, reader=None):
    return [row for row in data['flows']
            if data['sinks'][row[2]][2] == 'Dynamic include'
            and (source is None or row[0] == source)
            and (reader is None or data['F'][row[1]][0] == reader)]


@unittest.skipUnless(shutil.which('php'), 'php-cli not found')
class PhpIncludesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='codemap-php-includes-')
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.base = Path(cls.tmp.name)
        cls.source = cls.base / 'source'
        shutil.copytree(FIXTURE, cls.source)
        # A long expression must reach the resolver and viewer without truncation.
        cls.long_expr = "__DIR__ . '/parts/'" + " . './'" * 50 + " . 'a.php'"
        with (cls.source / 'index.php').open('a') as h:
            h.write('\nfunction long_path() { include ' + cls.long_expr + '; }\n')
        cls.data = cls.scan(cls.source)

    @classmethod
    def scan(cls, root, **opts):
        return core.run(str(root), dict({'out': str(cls.base / 'map.html'),
                                         'return_data': True}, **opts))['data']

    def test_static_paths_and_local_assignments_resolve(self):
        for name in ('literal_path', 'directory_path', 'constant_path', 'local_path',
                     'logical_tail', 'nested_argument', 'constant_control', 'long_path'):
            with self.subTest(function=name):
                self.assertEqual(targets(self.data, name), {'parts/a.php'})
                self.assertTrue(all(not row[5] for row in include_rows(self.data, name)))
        self.assertEqual(targets(self.data, 'reassigned_path'), {'parts/b.php'})
        self.assertEqual(targets(self.data, 'quoted_path'), {'parts/a)b.php'})
        self.assertEqual(targets(self.data, 'literal_dollar_path'), {'parts/$name.php'})
        self.assertGreater(len(include_rows(self.data, 'long_path')[0][3]), 200)
        self.assertTrue(include_rows(self.data, 'long_path')[0][3].endswith("'a.php'"))

    def test_conditional_targets_and_unknown_alternatives_survive(self):
        self.assertEqual(targets(self.data, 'conditional_path'), {'parts/a.php', 'parts/b.php'})
        self.assertTrue(all(row[5] for row in include_rows(self.data, 'conditional_path')))
        self.assertEqual(targets(self.data, 'partly_unknown_path'), {'parts/a.php', None})
        for row in include_rows(self.data, 'conditional_path'):
            owner, line, target = row[:3]
            linked = [self.data['F'][fid][1] for fid in self.data['IG'][owner][::2]]
            self.assertIn(target, linked)

    def test_unknown_runtime_paths_are_visible_and_classified(self):
        for name in ('helper_path', 'unknown_constant_path'):
            with self.subTest(function=name):
                rows = include_rows(self.data, name)
                self.assertEqual(targets(self.data, name), {None})
                self.assertTrue(all(row[4] for row in rows))
                self.assertIn('Dynamic include', [k[0] for k in self.data['K'][rows[0][0]]])

    def test_request_data_reaches_include_sinks(self):
        for source in ('$_GET[page]', '$_POST[fragment]', '$_GET[layout]',
                       '$_POST[template]', '$_GET[return_file]'):
            with self.subTest(source=source):
                self.assertTrue(include_flows(self.data, source), source)
        parameter_flows = include_flows(self.data, '$_GET[layout]', 'parameter_input')
        self.assertTrue(parameter_flows)
        self.assertTrue(all(self.data['F'][self.data['sinks'][row[2]][0]][0] == 'load_file'
                            for row in parameter_flows))

    def test_unrelated_arguments_and_static_paths_do_not_create_include_flows(self):
        self.assertFalse(include_flows(self.data, '$_GET[ignored]'))
        self.assertFalse(include_flows(self.data, '$_GET[context]'))
        self.assertFalse(include_flows(self.data, reader='constant_control'))
        self.assertFalse(include_rows(self.data, 'nested_argument')[0][4])
        self.assertFalse(include_rows(self.data, 'logical_tail')[0][4])

    def test_every_php_profile_uses_shared_include_support(self):
        available = profile.available()
        names = [name for name in available if profile.resolve(name, available).get('language') == 'php']
        self.assertGreaterEqual(len(names), 15)
        for name in names:
            with self.subTest(profile=name):
                data = self.scan(self.source, profiles=[name])
                self.assertEqual(targets(data, 'local_path'), {'parts/a.php'})
                self.assertEqual(targets(data, 'logical_tail'), {'parts/a.php'})
                self.assertEqual(targets(data, 'conditional_path'), {'parts/a.php', 'parts/b.php'})
                self.assertTrue(include_flows(data, '$_GET[page]'))
                self.assertTrue(include_flows(data, '$_GET[layout]'))

    def test_nested_root_preserves_include_targets_and_flows(self):
        wrapper = self.base / 'wrapper'
        nested = wrapper / 'release' / 'source'
        shutil.copytree(self.source, nested)
        data = self.scan(wrapper)
        for name in ('local_path', 'quoted_path', 'logical_tail', 'long_path'):
            with self.subTest(function=name):
                expected = {'release/source/' + target for target in targets(self.data, name)}
                self.assertEqual(targets(data, name), expected)
        self.assertEqual(len(include_flows(data)), len(include_flows(self.data)))

    def test_viewer_searches_resolved_and_unresolved_includes(self):
        if not shutil.which('node'):
            self.skipTest('node not found')
        self.scan(self.source)
        proc = subprocess.run(['node', str(Path(__file__).parent / 'viewer_smoke.cjs'),
                               str(self.base / 'map.html')], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == '__main__':
    unittest.main()
