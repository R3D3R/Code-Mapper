"""Compiler-style C options select explicit build branches without a project profile."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

from codemapper import core


class CBuildOptionTests(unittest.TestCase):
    def test_define_and_include_dir_validation(self):
        with tempfile.TemporaryDirectory(prefix='codemap-c-build-options-') as tmp:
            root = Path(tmp)
            (root / 'include').mkdir()
            definitions, directories = core.c_build_options(str(root), {
                'c_cli_defines': ['FEATURE', 'EMPTY=', 'FEATURE=8'],
                'c_cli_include_dirs': ['include', './include'],
            })
            self.assertEqual(definitions, {'FEATURE': '8', 'EMPTY': ''})
            self.assertEqual(directories, ['include'])
            for value in ('3BAD=1', 'A\nB=1', 'A\0B=1'):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    core.c_build_options(str(root), {'c_cli_defines': [value]})
            for value in ('../outside', '/tmp', 'missing'):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    core.c_build_options(str(root), {'c_cli_include_dirs': [value]})
            outside = root.parent / (root.name + '-outside')
            outside.mkdir()
            (root / 'escape').symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                core.c_build_options(str(root), {'c_cli_include_dirs': ['escape']})
            outside.rmdir()

    @unittest.skipUnless(all(importlib.util.find_spec(name) for name in ('pcpp', 'pycparser')),
                         'C parser dependencies are optional')
    def test_flags_select_branch_and_exact_header_without_profile(self):
        with tempfile.TemporaryDirectory(prefix='codemap-c-flags-map-') as tmp:
            root = Path(tmp)
            (root / 'include').mkdir()
            (root / 'include' / 'api.h').write_text('typedef int api_value;\n')
            (root / 'main.c').write_text('#include <api.h>\n#if FEATURE == 8\n'
                                         'api_value selected(void) { return 1; }\n#endif\n')
            result = core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                          'log': lambda *args: None,
                                          'c_cli_defines': ['FEATURE=8'],
                                          'c_cli_include_dirs': ['include']})
        data = result['data']
        self.assertIn('selected', {fn[0] for fn in data['F']})
        self.assertTrue(any(row[2] >= 0 and data['files'][row[2]][0] == 'include/api.h' and not row[5]
                            for row in data['includes']))
        self.assertEqual(result['frameworks'], [])
        self.assertTrue(any('C build flags supplied' in note for note in data['notes']))


if __name__ == '__main__':
    unittest.main()
