"""PHP interpreter C profile detection and explicit build assumptions."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core, profile


HAS_C = all(importlib.util.find_spec(name) for name in ('pcpp', 'pycparser'))
ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(HAS_C, 'optional C parser dependencies not installed')
class PhpSourceProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-php-source-profile-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def write(self, folder, files):
        source = self.base / folder
        for rel, text in files.items():
            path = source / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return source

    def scan(self, source, **options):
        opts = {'out': str(self.base / 'map.html'), 'return_data': True,
                'log': lambda *args: None}
        opts.update(options)
        return core.run(str(source), opts)['data']

    @staticmethod
    def source_files():
        return {
            'main/php.h': '#ifndef PHP_H\n#define PHP_H\n#include <zend.h>\n#endif\n',
            'Zend/zend.h': '#ifndef ZEND_H\n#define ZEND_H\ntypedef int zend_value;\n#endif\n',
            'main/entry.c': '#include "php.h"\n'
                            '#if SIZEOF_ZEND_LONG == 8\n'
                            'int selected_64(void) { return 64; }\n'
                            '#else\n'
                            'int selected_other(void) { return 0; }\n'
                            '#endif\n',
        }

    def test_auto_profile_requires_both_source_markers(self):
        profiles = profile.available()
        self.assertIn('php_src', profiles)
        self.assertNotIn('extends', profiles['php_src'])
        files = self.source_files()
        app = self.write('app', files)
        logs = []
        data = self.scan(app, log=lambda *parts: logs.append(' '.join(map(str, parts))))
        self.assertIn('PHP interpreter source', data['frameworks'])
        self.assertTrue(any('build configuration is not derived' in text for text in data['limits']))
        self.assertTrue(any('C build defines are missing' in text for text in logs))
        self.assertTrue(any('C build defines are missing' in text for text in data['limits']))
        generic = self.write('generic', {'main.c': 'int main(void) { return 0; }\n'})
        plain = self.scan(generic)
        self.assertNotIn('PHP interpreter source', plain['frameworks'])
        self.assertFalse(any('PHP interpreter C build configuration' in text for text in plain['limits']))
        partial = self.write('partial', {'Zend/zend.h': files['Zend/zend.h'],
                                         'main/entry.c': files['main/entry.c']})
        self.assertNotIn('PHP interpreter source', self.scan(partial)['frameworks'])

    def test_64_bit_overlay_is_explicit_and_selects_its_branch(self):
        app = self.write('app64', self.source_files())
        baseline = self.scan(app)
        self.assertIn('selected_other', {row[0] for row in baseline['F']})
        self.assertNotIn('selected_64', {row[0] for row in baseline['F']})
        overlay = ROOT / 'examples' / 'php-src-64-c.json'
        logs = []
        configured = self.scan(app, extra_profiles=[str(overlay)],
                               log=lambda *parts: logs.append(' '.join(map(str, parts))))
        names = {row[0] for row in configured['F']}
        self.assertIn('selected_64', names)
        self.assertNotIn('selected_other', names)
        self.assertTrue(any('8 bytes' in note for note in configured['notes']))
        self.assertTrue(any('not build-derived' in limit for limit in configured['limits']))
        self.assertFalse(any('C build defines are missing' in text for text in logs))

    def test_detected_header_directories_rebase_under_wrapper(self):
        app = self.write('wrapper/release', self.source_files())
        wrapper = app.parent
        data = self.scan(wrapper)
        self.assertIn('PHP interpreter source', data['frameworks'])
        guessed = []
        for owner, line, target, expr, dynamic, is_guess in data['includes']:
            if 'zend.h' in expr and target >= 0:
                guessed.append((data['files'][target][0], is_guess))
        self.assertIn(('release/Zend/zend.h', 0), guessed)


if __name__ == '__main__':
    unittest.main()
