"""Large-project QA reports must distinguish missing coverage from successful checks."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('node'), 'node not found')
class LargeProjectCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-large-check-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def inspect(self, html, max_mib='128'):
        proc = subprocess.run(['node', str(ROOT / 'tests/large_map_check.cjs'), str(html), max_mib],
                              capture_output=True, text=True, timeout=30)
        return proc, json.loads(proc.stdout)

    def test_database_only_roles_are_partial_with_both_searches_exercised(self):
        html = self.base / 'map.html'
        core.run(str(ROOT / 'tests/fixtures/flask_app'), {'out':str(html)})
        proc, report = self.inspect(html)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(report['roles']['declared'], 0)
        self.assertEqual(report['operational_checks']['forward_search'], 'exercised')
        self.assertEqual(report['operational_checks']['backward_search'], 'exercised')
        self.assertEqual(report['operational_checks']['entry_control'], 'passed')
        self.assertIn('no-declared-roles', {row['code'] for row in report['findings']})

    def test_missing_entry_handlers_cannot_be_reported_checked(self):
        source = self.base / 'source'
        source.mkdir()
        (source / 'library.py').write_text('def library_only():\n    return 1\n')
        html = self.base / 'map.html'
        core.run(str(source), {'out':str(html)})
        proc, report = self.inspect(html)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn('no-resolved-entries', {row['code'] for row in report['findings']})
        self.assertEqual(report['operational_checks']['forward_search'], 'not_run')

    def test_map_byte_limit_is_checked_before_json_loading(self):
        html = self.base / 'oversized.html'
        with html.open('wb') as stream:
            stream.truncate(2 * 1024 * 1024)
        proc, report = self.inspect(html, '1')
        self.assertEqual(proc.returncode, 1)
        self.assertIn('before loading', report['findings'][0]['message'])

    def test_hard_analysis_limits_remain_partial_after_successful_searches(self):
        html = self.base / 'map.html'
        core.run(str(ROOT / 'tests/fixtures/flask_app'), {'out':str(html)})
        text = html.read_text()
        marker = '<script type="application/json" id="data">'
        start = text.index(marker) + len(marker)
        end = text.index('</script>', start)
        data = json.loads(text[start:end])
        data['auth']['limitations'].append('Authorization graph edge limit reached; paths are incomplete.')
        html.write_text(text[:start] + json.dumps(data).replace('<', '\\u003c') + text[end:])
        proc, report = self.inspect(html)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn('analysis-coverage-truncated', {row['code'] for row in report['findings']})
        self.assertEqual(report['operational_checks']['forward_search'], 'exercised')
        self.assertEqual(report['operational_checks']['backward_search'], 'exercised')

    def test_runner_preserves_viewer_success_and_partial_role_coverage(self):
        output = self.base / 'qa'
        proc = subprocess.run([sys.executable, str(ROOT / 'tests/large_project_check.py'),
                               str(ROOT / 'tests/fixtures/flask_app'), '-p', 'flask',
                               '--output-dir', str(output), '--timeout', '30', '--check-timeout', '30'],
                              capture_output=True, text=True, timeout=45)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        report = json.loads((output / 'report.json').read_text())
        self.assertEqual(report['status'], 'partial')
        self.assertEqual(report['scan']['exit_code'], 0)
        self.assertEqual(report['viewer']['exit_code'], 0)
        self.assertTrue((output / 'map.html').is_file())
        self.assertNotIn(str(ROOT), (output / 'report.json').read_text())


if __name__ == '__main__':
    unittest.main()
