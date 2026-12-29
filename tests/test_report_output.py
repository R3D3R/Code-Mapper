"""Report output preserves data while streaming searchable JSON lines."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core
from codemapper.authorization_wire import pack

ROOT = Path(__file__).resolve().parents[1]


class ReportOutputTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-report-output-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.source / 'app.py').write_text('def example():\n    return 1\n')
        self.output = self.root / 'map.html'

    def test_generated_report_preserves_payload_and_character_size(self):
        name = 'Unicode Ελληνικά 🧭 __DATA__ /*__AUTH_ENGINE__*/ </script>'
        result = core.run(str(self.source), {'name': name, 'out': str(self.output), 'return_data': True})
        data = result['data']
        payload = json.dumps(dict(data, auth=pack(data['auth'])), separators=(',', ':'), ensure_ascii=False).replace('<', '\\u003c')
        template = Path(core.TEMPLATE).read_text(encoding='utf-8')
        template = template.replace('/*__AUTH_ENGINE__*/', (ROOT / 'viewer/authorization.js').read_text(encoding='utf-8'))
        prefix, suffix = template.split('__DATA__')
        actual = self.output.read_text(encoding='utf-8')
        self.assertTrue(actual.startswith(prefix))
        self.assertTrue(actual.endswith(suffix))
        embedded = actual[len(prefix):-len(suffix)]
        self.assertEqual(embedded.replace('\n', ''), payload)
        self.assertEqual(result['size'], len(actual))
        self.assertGreater(self.output.stat().st_size, result['size'])
        self.assertEqual(json.loads(embedded)['name'], name)
        self.assertIn('\\u003c/script>', embedded)

    def test_streamed_json_is_searchable_by_short_lines(self):
        records = [{'label': 'find_record_' + str(index), 'value': 'x' * 40}
                   for index in range(2000)]
        payload = {'records': records, 'project_text': 'original \u2014 source bytes'}
        core._write_report(self.output, '<script id="data">__DATA__</script>', payload)
        embedded = self.output.read_text(encoding='utf-8').split('>', 1)[1].split('</script>', 1)[0]
        lines = embedded.splitlines()
        self.assertGreater(len(lines), 10)
        self.assertLess(max(map(len, lines)), 9 * 1024)
        matches = [line for line in lines if 'find_record_1234' in line]
        self.assertEqual(len(matches), 1)
        self.assertEqual(json.loads(embedded), payload)

    def test_source_and_analyzer_fingerprints_are_stable_and_distinct(self):
        first = core.run(str(self.source), {'out': str(self.output), 'return_data': True})['data']
        second = core.run(str(self.source), {'out': str(self.output), 'return_data': True})['data']
        self.assertEqual(first['sourceFingerprint'], second['sourceFingerprint'])
        self.assertEqual(first['analysisFingerprint'], second['analysisFingerprint'])
        (self.source / 'app.py').write_text('def example():\n    return 2\n')
        changed = core.run(str(self.source), {'out': str(self.output), 'return_data': True})['data']
        self.assertNotEqual(first['sourceFingerprint'], changed['sourceFingerprint'])
        self.assertEqual(first['analysisFingerprint'], changed['analysisFingerprint'])

    def test_source_fingerprint_rejects_symlink_substitution(self):
        if not hasattr(os, 'symlink'):
            self.skipTest('symlinks are unavailable')
        link = self.source / 'link.py'
        link.symlink_to(self.source / 'app.py')
        with self.assertRaisesRegex(OSError, 'symlink'):
            core._file_fingerprint(str(self.source), ['link.py'])

    def test_unavailable_fingerprint_keeps_report_with_review_limit(self):
        with mock.patch.object(core, '_file_fingerprint', side_effect=PermissionError('unreadable')):
            data = core.run(str(self.source), {'out': str(self.output), 'return_data': True})['data']
        self.assertEqual(data['sourceFingerprint'], '')
        self.assertEqual(data['analysisFingerprint'], '')
        self.assertTrue(any('saved path reviews cannot be reused' in note for note in data['limits']))
        self.assertTrue(self.output.is_file())

    def test_local_path_leak_preserves_existing_output(self):
        self.output.write_bytes(b'preserve existing report')
        with self.assertRaisesRegex(SystemExit, 'refusing to write'):
            core.run(str(self.source), {'name': str(self.source), 'out': str(self.output)})
        self.assertEqual(self.output.read_bytes(), b'preserve existing report')

    def test_path_leak_crossing_encoder_chunks_is_rejected(self):
        self.output.write_bytes(b'preserve existing report')
        secret = '/private/project'
        payload = {'values': ['x' * 65530 + secret]}
        with self.assertRaisesRegex(SystemExit, 'refusing to write'):
            core._write_report(self.output, 'BEFORE__DATA__AFTER', payload, {secret})
        self.assertEqual(self.output.read_bytes(), b'preserve existing report')

    def test_invalid_template_is_rejected_before_output_is_opened(self):
        for template in ('no marker', '__DATA__ plus __DATA__'):
            with self.subTest(template=template), self.assertRaises(ValueError):
                core._write_report(self.output, template, '{}')
        self.assertFalse(self.output.exists())

    def test_new_report_uses_normal_create_mode_and_existing_mode_is_preserved(self):
        comparison = self.root / 'comparison.html'
        comparison.write_text('ordinary create')
        core._write_report(self.output, 'BEFORE__DATA__AFTER', {'value': 'α'})
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode),
                         stat.S_IMODE(comparison.stat().st_mode))
        self.output.chmod(0o640)
        core._write_report(self.output, 'BEFORE__DATA__AFTER', {'value': 'β'})
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o640)
        self.assertEqual(self.output.read_text(), 'BEFORE{"value":"β"}AFTER')

    def test_existing_report_streams_when_parent_cannot_create_temp_file(self):
        self.output.write_text('old report')
        with mock.patch.object(core.tempfile, 'mkstemp', side_effect=PermissionError('directory is read-only')):
            size = core._write_report(self.output, 'BEFORE__DATA__AFTER', {'value': 'α'})
        expected = 'BEFORE{"value":"α"}AFTER'
        self.assertEqual(self.output.read_text(), expected)
        self.assertEqual(size, len(expected))
        self.assertEqual(self.output.stat().st_size, len(expected.encode('utf-8')))
        with mock.patch.object(core.tempfile, 'mkstemp', side_effect=PermissionError('directory is read-only')):
            with self.assertRaises(PermissionError):
                core._write_report(self.root / 'missing.html', 'BEFORE__DATA__AFTER', {})

    @unittest.skipUnless(os.name == 'posix', 'POSIX directory permissions')
    def test_existing_report_in_read_only_directory(self):
        directory = self.root / 'read-only'
        directory.mkdir()
        output = directory / 'existing.html'
        output.write_text('old report')
        directory.chmod(0o500)
        try:
            if os.access(directory, os.W_OK):
                self.skipTest('the process can create files despite directory mode')
            size = core._write_report(output, 'BEFORE__DATA__AFTER', {'value': 'α'})
            self.assertEqual(output.read_text(), 'BEFORE{"value":"α"}AFTER')
            self.assertEqual(size, len('BEFORE{"value":"α"}AFTER'))
        finally:
            directory.chmod(0o700)

    @unittest.skipUnless(sys.platform.startswith('linux') and Path('/proc/self/statm').is_file(), 'Linux address-space limit check')
    def test_chunked_unicode_write_succeeds_when_whole_write_exceeds_memory_limit(self):
        script = r'''
import json
import os
from pathlib import Path
import resource
import sys
from codemapper import core

count = 4 * 1024 * 1024
payload = '\U0001f9ed' * count
with open('/proc/self/statm') as handle:
    current = int(handle.read().split()[0]) * os.sysconf('SC_PAGE_SIZE')
limit = current + 2 * 1024 * 1024
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
whole_write_failed = False
try:
    with open(os.devnull, 'w', encoding='utf-8') as handle:
        handle.write(payload)
except MemoryError:
    whole_write_failed = True
if not whole_write_failed:
    raise AssertionError('The whole-write control did not exceed the address-space limit')
size = core._write_report(sys.argv[1], 'PREFIX__DATA__SUFFIX', payload)
assert size == count + 12
assert Path(sys.argv[1]).stat().st_size == count * 4 + 12
print(json.dumps({'whole_write_failed': whole_write_failed, 'chunked_write_succeeded': True}))
'''
        process = subprocess.run([sys.executable, '-c', script, str(self.output)], cwd=ROOT,
                                 capture_output=True, text=True, timeout=20)
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        self.assertEqual(json.loads(process.stdout), {'whole_write_failed': True, 'chunked_write_succeeded': True})


if __name__ == '__main__':
    unittest.main()
