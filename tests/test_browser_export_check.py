"""The browser export checker rejects malformed downloads and preserves CSV data."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import browser_export_check as check


class BrowserExportFormatTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-export-format-')
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'download'

    def test_csv_quotes_newlines_and_unicode_without_changing_row_count(self):
        self.path.write_text(','.join(check.CSV_COLUMNS['nodes.csv']) + '\n'
                             '0,"name, ""quoted""\nsecond 🧭 line",function,,a.php,1,2,,entry,,\n', encoding='utf-8')
        result = check.validate_download('nodes.csv', self.path, {'nodes': 1})
        self.assertEqual(result['rows'], 1)
        self.path.write_text(','.join(check.CSV_COLUMNS['nodes.csv']) + '\n0,missing,columns\n')
        with self.assertRaisesRegex(ValueError, 'row width'):
            check.validate_download('nodes.csv', self.path, {'nodes': 1})

    def test_graphml_must_parse_and_match_counts(self):
        self.path.write_text('<?xml version="1.0"?><graphml><graph><node id="n0">'
                             '<data>]]&gt;</data></node><edge source="n0" target="n0"/>'
                             '</graph></graphml>', encoding='utf-8')
        self.assertEqual(check.validate_download('graph.graphml', self.path,
                                                 {'nodes': 1, 'edges': 1}),
                         {'nodes': 1, 'edges': 1})
        with self.assertRaisesRegex(ValueError, 'counts'):
            check.validate_download('graph.graphml', self.path, {'nodes': 2, 'edges': 1})

    def test_review_export_requires_matching_fingerprints_and_valid_records(self):
        expected = {'sourceFingerprint': 'a' * 64, 'analysisFingerprint': 'b' * 64,
                    'mapFingerprint': 'c' * 64}
        data = {'version': 2, **expected, 'records': [
            {'pathId': '0123456789abcdef', 'status': 'reviewed', 'note': ''}]}
        self.path.write_text(json.dumps(data), encoding='utf-8')
        self.assertEqual(check.validate_download('reviews.json', self.path, expected), {'records': 1})
        data['mapFingerprint'] = 'd' * 64
        self.path.write_text(json.dumps(data), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'fingerprint'):
            check.validate_download('reviews.json', self.path, expected)
        data['mapFingerprint'] = expected['mapFingerprint']
        data['records'][0]['pathId'] = 'wrong'
        self.path.write_text(json.dumps(data), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'invalid review record'):
            check.validate_download('reviews.json', self.path, expected)


if __name__ == '__main__':
    unittest.main()
