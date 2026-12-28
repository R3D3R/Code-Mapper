"""PHP facts stream per file without changing selected-source analysis or hiding failures."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core, profile


@unittest.skipUnless(shutil.which('php'), 'php-cli not found')
class PhpStreamingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-php-stream-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.source = self.base / 'source'
        self.source.mkdir()
        self.profile = profile.resolve('php', profile.available())

    def stub(self, code):
        path = self.base / 'extractor.php'
        path.write_text('<?php\n' + code)
        return str(path)

    def tracked_process(self):
        processes = []
        popen = subprocess.Popen

        def capture(*args, **kwargs):
            process = popen(*args, **kwargs)
            processes.append(process)
            return process

        return processes, capture

    def test_jsonl_matches_default_json_with_order_exclusions_and_metadata(self):
        (self.source / 'z.php').write_text('''<?php
namespace Example;
use Other\\ParentType;
class Probe extends ParentType {
    public function load($name) { require __DIR__ . '/' . $name; }
}
file_put_contents(__DIR__ . '/executed.txt', 'not allowed');
''')
        (self.source / 'a.php').write_text('<?php function label() { return "Ελλάδα\\nline"; }')
        (self.source / 'excluded.php').write_text('<?php function excluded() {}')
        selected = dict(self.profile, _source_files=['z.php', 'a.php'])
        legacy = subprocess.run(['php', core.PHP_EXTRACTOR, str(self.source)],
                                input=json.dumps(selected), capture_output=True, text=True, timeout=10, check=True)
        expected = json.loads(legacy.stdout)
        actual = list(core._php_records(str(self.source), selected))
        self.assertEqual(actual, expected)
        self.assertEqual([row['p'] for row in actual], ['a.php', 'z.php'])
        self.assertEqual(actual[1]['ns'], 'Example')
        self.assertFalse((self.source / 'executed.txt').exists())
        self.assertNotIn('_output_format', selected)

    def test_empty_selection_emits_no_records(self):
        (self.source / 'unselected.php').write_text('<?php function unselected() {}')
        self.assertEqual(list(core._php_records(str(self.source), {'_source_files': []})), [])

    def test_many_file_records_fit_a_fixed_php_memory_budget(self):
        methods = '\n'.join('public function method_' + str(n) + '($value) { return $value; }' for n in range(50))
        for n in range(600):
            (self.source / ('class_' + str(n) + '.php')).write_text('<?php class Example' + str(n) + ' {\n' + methods + '\n}')
        with tempfile.TemporaryFile() as output:
            proc = subprocess.run(['php', '-d', 'memory_limit=32M', core.PHP_EXTRACTOR, str(self.source)],
                                  input=json.dumps(dict(self.profile, _output_format='jsonl')).encode(),
                                  stdout=output, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr.decode())
            output.seek(0)
            count = 0
            for line in output:
                row = json.loads(line)
                self.assertEqual(len(row['fn']), 50)
                count += 1
            self.assertEqual(count, 600)

    def test_first_record_arrives_before_exit_and_close_reaps_child(self):
        extractor = self.stub('fwrite(STDOUT, "{\\"p\\":\\"first.php\\"}\\n"); sleep(2);')
        processes, capture = self.tracked_process()
        with mock.patch.object(core, 'PHP_EXTRACTOR', extractor), mock.patch.object(core.subprocess, 'Popen', side_effect=capture):
            records = core._php_records(str(self.source), {})
            try:
                self.assertEqual(next(records), {'p': 'first.php'})
                self.assertIsNone(processes[0].poll())
            finally:
                records.close()
        self.assertIsNotNone(processes[0].poll())
        self.assertTrue(processes[0].stdout.closed)
        self.assertTrue(processes[0].stderr.closed)

    def test_late_failure_keeps_bounded_stderr_and_does_not_write_partial_map(self):
        (self.source / 'first.php').write_text('<?php function first() {}')
        extractor = self.stub('''stream_get_contents(STDIN);
fwrite(STDOUT, "{\\"p\\":\\"first.php\\"}\\n");
fwrite(STDERR, str_repeat('diagnostic ', 30000) . 'final-error-marker');
exit(7);
''')
        output = self.base / 'map.html'
        with mock.patch.object(core, 'PHP_EXTRACTOR', extractor), self.assertRaises(SystemExit) as error:
            core.run(str(self.source), {'out': str(output)})
        message = str(error.exception)
        self.assertIn('PHP extractor failed', message)
        self.assertIn('final-error-marker', message)
        self.assertLess(len(message), 4200)
        self.assertFalse(output.exists())

    def test_malformed_stream_is_rejected_and_child_is_reaped(self):
        for value in ('not json', '[]', '{}'):
            with self.subTest(value=value):
                extractor = self.stub('stream_get_contents(STDIN); fwrite(STDOUT, ' + json.dumps(value + '\n') + '); sleep(2);')
                processes, capture = self.tracked_process()
                with mock.patch.object(core, 'PHP_EXTRACTOR', extractor), mock.patch.object(core.subprocess, 'Popen', side_effect=capture):
                    with self.assertRaisesRegex(SystemExit, 'Invalid JSON file record'):
                        list(core._php_records(str(self.source), {}))
                self.assertIsNotNone(processes[0].poll())

    def test_early_failure_during_profile_write_keeps_diagnostic(self):
        extractor = self.stub('fwrite(STDERR, "early-error-marker"); exit(2);')
        with mock.patch.object(core, 'PHP_EXTRACTOR', extractor):
            with self.assertRaisesRegex(SystemExit, 'early-error-marker'):
                list(core._php_records(str(self.source), {'large': 'x' * 1000000}))


if __name__ == '__main__':
    unittest.main()
