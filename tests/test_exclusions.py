"""Exclusion regressions: CLI selection, directory pruning and PHP input selection."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import codemap
from codemapper import core


class ExclusionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-exclusions-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'source'
        self.paths = {
            'keep.py', 'skip.py', 'notes.txt', 'folder/a.py', 'folder/deep/b.py',
            'other/drop.py', 'other/keep.py', 'lookalike.py/child.txt',
            'nested/folder/c.py', 'nested/archive.tmp/d.py',
        }
        for rel in self.paths:
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('value = 1\n')

    def selected(self, **opts):
        return set(core.source_files(str(self.root), opts))

    def test_folder_exclusion_prunes_descendants_only_at_selected_path(self):
        self.assertEqual(self.selected(exclude_folders=['folder']),
                         self.paths - {'folder/a.py', 'folder/deep/b.py'})

    def test_folder_glob_does_not_exclude_files(self):
        self.assertEqual(self.selected(exclude_folders=['*.py']),
                         self.paths - {'lookalike.py/child.txt'})

    def test_folder_wildcard_preserves_root_files(self):
        self.assertEqual(self.selected(exclude_folders=['*']), {'keep.py', 'skip.py', 'notes.txt'})

    def test_file_exclusion_does_not_prune_same_named_directory(self):
        self.assertEqual(self.selected(exclude_files=['folder', 'lookalike.py']), self.paths)

    def test_file_glob_matches_relative_paths_without_pruning_directories(self):
        self.assertEqual(self.selected(exclude_files=['*.py']), {'notes.txt', 'lookalike.py/child.txt'})

    def test_combinations_and_legacy_rules(self):
        self.assertEqual(self.selected(exclude=['nested'], exclude_folders=['folder'],
                                       exclude_files=['skip.py', 'other/drop.py']),
                         {'keep.py', 'notes.txt', 'other/keep.py', 'lookalike.py/child.txt'})
        self.assertEqual(self.selected(exclude=['folder', 'skip.py']),
                         self.paths - {'folder/a.py', 'folder/deep/b.py', 'skip.py'})

    def test_typed_paths_support_absolute_dot_and_separator_normalization(self):
        self.assertEqual(self.selected(exclude_folders=[str(self.root / 'folder') + '/'],
                                       exclude_files=['./skip.py', 'other\\drop.py']),
                         self.paths - {'folder/a.py', 'folder/deep/b.py', 'skip.py', 'other/drop.py'})

    def test_typed_paths_reject_escape_from_source_root(self):
        for path in ('../outside', str(self.root.parent / 'outside'), 'C:\\outside', ''):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.selected(exclude_files=[path])

    def test_cli_multiple_values_repeated_flags_and_legacy_exclusions(self):
        with mock.patch.object(codemap.core, 'run', return_value={}) as run:
            self.assertEqual(codemap.main([
                str(self.root), '-q', '-eF', 'folder', 'nested', '-eF', 'other',
                '-ef', 'skip.py', 'notes.txt', '--exclude-file', 'keep.py',
                '-e', 'old-folder', '--exclude', 'old-file.py',
            ]), 0)
        opts = run.call_args.args[1]
        self.assertEqual(opts['exclude_folders'], ['folder', 'nested', 'other'])
        self.assertEqual(opts['exclude_files'], ['skip.py', 'notes.txt', 'keep.py'])
        self.assertEqual(opts['exclude'], ['old-folder', 'old-file.py'])

    def test_cli_retains_source_after_legacy_single_value_flag(self):
        with mock.patch.object(codemap.core, 'run', return_value={}) as run:
            self.assertEqual(codemap.main(['-e', 'folder', str(self.root), '-q']), 0)
        self.assertEqual(run.call_args.args[0], str(self.root))
        self.assertEqual(run.call_args.args[1]['exclude'], ['folder'])

    def test_cli_reports_outside_root_as_argument_error(self):
        with contextlib.redirect_stderr(io.StringIO()) as err, mock.patch.object(codemap.core, 'run') as run:
            with self.assertRaises(SystemExit) as raised:
                codemap.main([str(self.root), '-ef', '../outside.py'])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn('inside the source folder', err.getvalue())
        run.assert_not_called()

    def test_cli_fails_when_a_known_answer_is_missing(self):
        result = {'checks': [['Known-answer: expected route', 0, 1, '']]}
        with contextlib.redirect_stderr(io.StringIO()) as err, mock.patch.object(codemap.core, 'run', return_value=result):
            self.assertEqual(codemap.main([str(self.root), '-q']), 1)
        self.assertIn('known-answer check(s) failed', err.getvalue())

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_incomplete_drupal_source_returns_failure_after_writing_map(self):
        marker = self.root / 'core/lib/Drupal.php'
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text('<?php class Drupal {}\n')
        output = Path(self.tmp.name) / 'incomplete.html'
        process = subprocess.run([sys.executable, str(Path(codemap.__file__)), str(self.root),
                                  '-p', 'drupal', '-q', '-o', str(output)],
                                 capture_output=True, text=True, timeout=20)
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertTrue(output.is_file())
        self.assertIn('known-answer check(s) failed', process.stderr)

    def test_run_uses_selected_files_in_generated_map(self):
        out = Path(self.tmp.name) / 'map.html'
        result = core.run(str(self.root), {'out': str(out), 'return_data': True,
                                         'exclude_folders': ['folder', 'nested'],
                                         'exclude_files': ['skip.py', 'other/drop.py']})
        self.assertEqual({row[0] for row in result['data']['files']}, {'keep.py', 'other/keep.py'})

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'named pipes are unavailable')
    def test_named_pipe_is_not_selected_or_read(self):
        os.mkfifo(self.root / 'pipe.php')
        self.assertNotIn('pipe.php', self.selected())
        result = core.run(str(self.root), {'out': str(Path(self.tmp.name) / 'map.html'), 'return_data': True})
        self.assertNotIn('pipe.php', {row[0] for row in result['data']['files']})

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_php_extractor_honors_explicit_selection_and_empty_selection(self):
        for name in ('keep.php', 'excluded.php'):
            (self.root / name).write_text('<?php function ' + name.split('.')[0] + '() {}\n')
        for selection, expected in ((['keep.php'], ['keep.php']), ([], [])):
            with self.subTest(selection=selection):
                result = subprocess.run(['php', core.PHP_EXTRACTOR, str(self.root)],
                                        input=json.dumps({'_source_files': selection}),
                                        capture_output=True, text=True, timeout=10, check=True)
                self.assertEqual([row['p'] for row in json.loads(result.stdout)], expected)
        result = subprocess.run(['php', core.PHP_EXTRACTOR, str(self.root)], input='{}',
                                capture_output=True, text=True, timeout=10, check=True)
        self.assertEqual({row['p'] for row in json.loads(result.stdout)}, {'keep.php', 'excluded.php'})

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_run_passes_only_selected_php_files_to_extractor(self):
        (self.root / 'keep.php').write_text('<?php echo "keep";\n')
        (self.root / 'skip.php').write_text('<?php echo "skip";\n')
        extract = core._php_records
        payloads = []

        def capture(root, profile):
            payloads.append(profile)
            return extract(root, profile)

        with mock.patch.object(core, '_php_records', side_effect=capture):
            core.run(str(self.root), {'out': str(Path(self.tmp.name) / 'php.html'), 'exclude_files': ['skip.php']})
        self.assertEqual(len(payloads), 1)
        self.assertEqual(payloads[0]['_source_files'], ['keep.php'])


if __name__ == '__main__':
    unittest.main()
