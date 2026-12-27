"""Integration checks for shared application scopes and retained sibling files."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core

FIXTURES = Path(__file__).parent / 'fixtures'


class SharedRootTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-shared-roots-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def scan(self, root, **opts):
        return core.run(str(root), dict(out=str(self.base / 'map.html'), return_data=True, **opts))['data']

    def test_explicit_base_profiles_do_not_create_spurious_application_roots(self):
        for fixture, base, framework in (
            ('laravel_app', 'php', 'laravel'),
            ('flask_app', 'python', 'flask'),
            ('aspnet_app', 'csharp', 'aspnet'),
        ):
            if base == 'php' and not shutil.which('php'):
                continue
            with self.subTest(framework=framework):
                wrapper = self.base / fixture
                app = wrapper / 'bundle' / 'source'
                shutil.copytree(FIXTURES / fixture, app)
                normal = self.scan(wrapper, profiles=[framework])
                combined = self.scan(wrapper, profiles=[base, framework])
                self.assertEqual(normal['entries'], combined['entries'])
                self.assertEqual(normal['routes'], combined['routes'])

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_generic_sibling_file_remains_in_map(self):
        wrapper = self.base / 'wrapper'
        shutil.copytree(FIXTURES / 'laravel_app', wrapper / 'source')
        (wrapper / 'outside.php').write_text('<?php echo $_GET["q"];')
        data = self.scan(wrapper)
        self.assertIn('outside.php', {f[0] for f in data['files']})
        self.assertTrue(any(e[0] == 'Entry file' and e[1] == 'outside.php' for e in data['entries']))
        self.assertTrue(any(e[0] == 'Laravel route' for e in data['entries']))

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_profile_file_links_are_rebased_with_application(self):
        wrapper = self.base / 'wrapper'
        shutil.copytree(FIXTURES / 'laravel_app', wrapper / 'source')
        extra = self.base / 'extra.json'
        extra.write_text(json.dumps({'language': 'php', 'lanes': [
            ['Example', 'Route registration', [['Routes', 'file:routes/web.php:1']]]
        ]}))
        data = self.scan(wrapper, extra_profiles=[str(extra)])
        step = next(lane[2][0] for lane in data['lanes'] if lane[0] == 'Example')
        self.assertEqual(step[1], 'file:source/routes/web.php:1')
        self.assertGreaterEqual(step[2], 0)
        self.assertEqual(data['files'][step[2]][0], 'source/routes/web.php')

    def test_unrelated_server_config_does_not_invoke_missing_language_framework(self):
        root = self.base / 'source'
        root.mkdir()
        (root / 'Web.config').write_text('<configuration/>')
        (root / 'main.py').write_text('value = 1')
        data = self.scan(root)
        self.assertNotIn('ASP.NET', data['frameworks'])

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_profile_only_php_entry_rules_work_under_wrapper(self):
        from test_profile_roots import LAYOUTS, write_files
        for name in ('cakephp', 'codeigniter', 'magento', 'mediawiki', 'moodle',
                     'opencart', 'prestashop', 'symfony', 'yii'):
            with self.subTest(profile=name):
                wrapper = self.base / name
                prefix = 'tests/bundle/source/'
                app = wrapper / prefix
                files = dict(LAYOUTS[name])
                files['index.php'] = '<?php echo $_GET["q"];'
                attribute = "#[Route('/probe')] " if name == 'symfony' else ''
                files['controllers/ProbeController.php'] = (
                    '<?php class ProbeController { ' + attribute +
                    'public function index() { return $_GET["q"]; } }')
                write_files(app, files)
                direct, nested = self.scan(app), self.scan(wrapper)

                def entries(data, remove=''):
                    return sorted((e[0], e[1][len(remove):] if e[0] == 'Entry file' else e[1],
                                   e[2], e[5], data['F'][e[3]][0] if e[3] >= 0 else '')
                                  for e in data['entries'])

                self.assertGreater(len(direct['entries']), 0)
                self.assertEqual(direct['frameworks'], nested['frameworks'])
                self.assertEqual(entries(direct), entries(nested, prefix))

    def test_generic_language_entry_rules_work_under_wrapper(self):
        cases = {
            'php': ('controllers/Probe.php', '<?php class Probe { public function index() { echo "probe"; } }'),
            'py': ('views/probe.py', 'class Probe:\n    def index(self):\n        return "probe"\n'),
            'cs': ('Controllers/Probe.cs', 'public class Probe { public string Index() { return "probe"; } }'),
        }
        for language, (path, text) in cases.items():
            if language == 'php' and not shutil.which('php'):
                continue
            for name in ('tests', 'vendor', 'Pages'):
                with self.subTest(language=language, wrapper=name):
                    wrapper = self.base / language / name
                    prefix = name + '/bundle/source/'
                    app = wrapper / prefix
                    target = app / path
                    target.parent.mkdir(parents=True)
                    target.write_text(text)
                    direct, nested = self.scan(app), self.scan(wrapper)
                    expected = [(e[0], e[1], e[5]) for e in direct['entries']]
                    actual = [(e[0], e[1][len(prefix):] if e[0] == 'Entry file' else e[1], e[5])
                              for e in nested['entries']]
                    self.assertGreater(len(expected), 0)
                    self.assertEqual(expected, actual)
                    self.assertEqual(nested['frameworks'], [])


if __name__ == '__main__':
    unittest.main()
