"""User profile overlays must contain portable JSON values."""
import tempfile
from pathlib import Path
import unittest

from codemapper import profile


class ProfileJsonTests(unittest.TestCase):
    def test_nonfinite_overlay_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'extra.json'
            for value in ('NaN', 'Infinity', '-Infinity', '1e309'):
                with self.subTest(value=value):
                    path.write_text('{"include_constants": {"ROOT": ' + value + '}}')
                    with self.assertRaisesRegex(ValueError, 'non-finite JSON value'):
                        profile.load_extra(path)


if __name__ == '__main__':
    unittest.main()
