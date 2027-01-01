"""Coverage checks describe extraction success rather than file I/O alone."""
from pathlib import Path
import tempfile
import unittest

from codemapper import core


class CoverageCheckTests(unittest.TestCase):
    def test_python_syntax_error_is_reported_as_missing_extracted_records(self):
        with tempfile.TemporaryDirectory(prefix='codemap-coverage-') as tmp:
            root = Path(tmp)
            (root / 'good.py').write_text('def ready():\n    return 1\n')
            (root / 'bad.py').write_text('def broken(:\n')
            result = core.run(str(root), {'out': str(root / 'map.html'), 'log': lambda *args: None})
        check = next(row for row in result['checks'] if row[0] == 'Python files covered by Python AST parsing')
        self.assertEqual(check[1:3], [1, 2])
        self.assertIn('bad.py', check[3])
        self.assertIn('1 reported an extraction error', check[3])
        self.assertNotIn('could not be read', check[3])


if __name__ == '__main__':
    unittest.main()
