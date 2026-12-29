"""PHP include edges must come from executable source and real filesystem paths."""
from pathlib import Path
import shutil
import tempfile
import unittest

from codemapper import core


@unittest.skipUnless(shutil.which('php'), 'php-cli not found')
class IncludeEndToEndTests(unittest.TestCase):
    def test_commented_define_and_foreign_absolute_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'index.php').write_text(
                "<?php\n// define('ROOT', __DIR__ . '/fake/');\n"
                "define('ROOT', __DIR__ . '/real/');\n"
                "require ROOT . 'target.php';\n"
                "require '/foreign/target.php';\n")
            for name in ('fake', 'real', 'foreign'):
                folder = root / name
                folder.mkdir()
                (folder / 'target.php').write_text('<?php\n')
            data = core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'log': lambda *args: None})['data']
            targets = [(data['files'][row[2]][0] if row[2] >= 0 else None, row[5])
                       for row in data['includes']]
            self.assertEqual(targets, [('real/target.php', 0), (None, 0)])

    def test_global_const_and_mixed_case_define_resolve_without_scope_leaks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'index.php').write_text(
                "<?php DeFiNe('root', __DIR__ . '/real/');\n"
                "const ROOT = __DIR__ . '/real/';\n"
                "const OUTSIDE = '/foreign/';\n"
                "require root . 'first.php';\n"
                "require ROOT . 'second.php';\n"
                "require OUTSIDE . 'target.php';\n")
            (root / 'class.php').write_text("<?php class X { const GHOST = __DIR__ . '/fake/'; }\n")
            (root / 'namespaced.php').write_text("<?php namespace App; const GHOST = __DIR__ . '/other/';\n")
            for name in ('real', 'foreign', 'fake', 'other'):
                (root / name).mkdir()
            for name in ('first.php', 'second.php'):
                (root / 'real' / name).write_text('<?php\n')
            (root / 'foreign' / 'target.php').write_text('<?php\n')
            data = core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'log': lambda *args: None})['data']
            targets = [(data['files'][row[2]][0] if row[2] >= 0 else None, row[5])
                       for row in data['includes']]
            self.assertEqual(targets, [('real/first.php', 0), ('real/second.php', 0), (None, 0)])


if __name__ == '__main__':
    unittest.main()
