"""Synthetic Joomla regressions for installations nested below the selected scan root."""
import collections
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


FILES = {
    'libraries/src/Version.php': r'''<?php
namespace Joomla\CMS;
class Version { const MAJOR_VERSION = 6; const MINOR_VERSION = 1; const PATCH_VERSION = 2; }
''',
    'libraries/src/MVC/Controller/BaseController.php': r'''<?php
namespace Joomla\CMS\MVC\Controller;
class BaseController {
    public function execute($task) { return $this->$task(); }
    public function display() { echo 'display'; }
}
''',
    'libraries/src/MVC/Controller/FormController.php': r'''<?php
namespace Joomla\CMS\MVC\Controller;
class FormController extends BaseController {
    public function save() { echo 'saved'; }
}
''',
    'libraries/src/Plugin/CMSPlugin.php': r'''<?php
namespace Joomla\CMS\Plugin;
class CMSPlugin {}
''',
    'administrator/components/com_content/src/Controller/ArticleController.php': r'''<?php
namespace Joomla\Component\Content\Administrator\Controller;
use Joomla\CMS\MVC\Controller\FormController;
class ArticleController extends FormController {
    protected function privateTask() {}
}
''',
    'components/com_content/src/Controller/ArticleController.php': r'''<?php
namespace Joomla\Component\Content\Site\Controller;
use Joomla\CMS\MVC\Controller\BaseController;
class ArticleController extends BaseController {
    public function view() { echo 'view'; }
}
''',
    'api/components/com_test/src/Controller/HealthController.php': r'''<?php
namespace Joomla\Component\Test\Api\Controller;
use Joomla\CMS\MVC\Controller\BaseController;
class HealthController extends BaseController {
    public function check() { echo 'healthy'; }
}
''',
    'plugins/webservices/test/src/Extension/Test.php': r'''<?php
namespace Joomla\Plugin\Webservices\Test\Extension;
use Joomla\CMS\Plugin\CMSPlugin;
class Test extends CMSPlugin {
    public function onBeforeApiRoute($router) {
        $routes = [new Route(['GET'], 'v1/joomlaupdate/healthcheck', 'health.check', [], ['component' => 'com_test', 'public' => true])];
    }
}
''',
    'plugins/ajax/probe/src/Extension/Probe.php': r'''<?php
namespace Joomla\Plugin\Ajax\Probe\Extension;
use Joomla\CMS\Plugin\CMSPlugin;
class Probe extends CMSPlugin {
    public function onAjaxProbe() { echo 'probe'; }
    public static function getSubscribedEvents() { return ['onAjaxSubscriber' => 'subscribed']; }
    public function subscribed() { echo 'subscriber'; }
}
''',
    'plugins/ajax/probe/probe.xml': '<extension type="plugin" group="ajax" />',
    'modules/mod_probe/src/Helper/ProbeHelper.php': r'''<?php
namespace Joomla\Module\Probe\Site\Helper;
class ProbeHelper {
    public function fetchAjax() { echo 'module'; }
}
''',
    'installation/sql/mysql/base.sql': '''INSERT INTO `#__usergroups` VALUES
(1, 0, 1, 6, 'Public'), (2, 1, 2, 3, 'Registered'), (8, 1, 4, 5, 'Super Users');
INSERT INTO `#__assets` VALUES (1, 0, 0, 1, 'root.1', 'Root Asset', '{"core.login.site":{"2":1},"core.admin":{"8":1}}');
''',
    'index.php': "<?php require JPATH_ROOT . '/includes/bootstrap.php';",
    'administrator/index.php': "<?php echo 'administrator';",
    'api/index.php': "<?php echo 'api';",
    'installation/index.php': "<?php echo 'installation';",
    'cli/joomla.php': "<?php echo 'cli';",
    'includes/bootstrap.php': "<?php defined('_JEXEC') or die; echo 'boot';",
}


def write_fixture(root, files=FILES):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


@unittest.skipUnless(shutil.which('php'), 'php-cli not found')
class JoomlaRootTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-joomla-roots-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.wrapper = self.base / 'bundle'
        self.prefix = 'release/deep/application/'
        self.source = self.wrapper / self.prefix
        write_fixture(self.source)

    def scan(self, root, **opts):
        return core.run(str(root), dict({'out': str(self.base / 'map.html'), 'return_data': True}, **opts))['data']

    def test_nested_root_preserves_tasks_routes_roles_and_includes(self):
        direct = self.scan(self.source)
        nested = self.scan(self.wrapper)
        self.assertIn('Joomla', nested['frameworks'])
        self.assertEqual(nested['version'], '6.1.2')
        self.assertEqual(nested['roles'], direct['roles'])
        kinds = collections.Counter(e[0] for e in nested['entries'])
        for kind in ('Administrator controller task', 'Site controller task', 'API route',
                     'com_ajax plugin', 'com_ajax module', 'Entry file'):
            self.assertGreater(kinds[kind], 0, kind)
        self.assertEqual(kinds['Entry file'], 5)
        self.assertEqual(kinds['com_ajax plugin'], 2)

        def signature(data, prefix=''):
            rows = []
            for entry in data['entries']:
                kind, label, method, handler = entry[:4]
                if kind == 'Entry file':
                    label = label[len(prefix):]
                function = data['F'][handler]
                rows.append((kind, label, method, entry[5], function[0],
                             data['files'][function[1]][0][len(prefix):]))
            return sorted(rows)

        self.assertEqual(signature(direct), signature(nested, self.prefix))
        self.assertTrue(all(f[0].startswith(self.prefix) for f in nested['files']))
        self.assertTrue(all(r['extra']['defined in'].startswith(self.prefix)
                            for r in nested['routes'] if 'defined in' in r.get('extra', {})))
        self.assertEqual(nested['totals']['Include edges'], direct['totals']['Include edges'])
        self.assertEqual(nested['totals']['Dispatcher edges'], direct['totals']['Dispatcher edges'])
        self.assertEqual([f[1] for f in nested['files']], [f[1] for f in direct['files']])
        checks = [c for c in nested['checks'] if c[0].startswith('Known-answer')]
        self.assertEqual(len(checks), 4)
        self.assertTrue(all(c[1] == c[2] for c in checks), checks)

    def test_administrator_tasks_keep_backend_login_requirement(self):
        data = self.scan(self.source)
        admin = [entry for entry in data['entries'] if entry[0] == 'Administrator controller task']
        site = [entry for entry in data['entries'] if entry[0] == 'Site controller task']
        self.assertTrue(admin)
        self.assertTrue(site)
        self.assertTrue(all(entry[5] == 'joomla-admin' for entry in admin))
        self.assertTrue(all(entry[5] == 'public' for entry in site))
        admin_ids = {entry[3] for entry in admin}
        requirements = [entry['requirement'] for entry in data['auth']['entries']
                        if entry['fid'] in admin_ids and entry['label'].startswith('administrator/')]
        self.assertTrue(requirements)
        self.assertTrue(all(requirement == {'op': 'all', 'args': [
            {'op': 'authenticated'}, {'op': 'permission', 'value': 'core.login.admin'},
            {'op': 'unknown', 'value': 'Component core.manage authorization depends on deployed asset'}]}
                            for requirement in requirements))

    def test_multiple_roots_are_explicitly_rejected(self):
        write_fixture(self.wrapper / 'second')
        with self.assertRaisesRegex(SystemExit, 'Multiple PHP application roots'):
            self.scan(self.wrapper)
        # Excluding the other tree makes the remaining root unambiguous.
        data = self.scan(self.wrapper, exclude=['second'])
        self.assertGreater(len(data['entries']), 0)

    def test_excluded_sql_and_version_are_not_read(self):
        data = self.scan(self.wrapper, exclude=[self.prefix + 'installation/sql/mysql/base.sql',
                                               self.prefix + 'libraries/src/Version.php'])
        self.assertEqual(data['roles'], [])
        self.assertEqual(data['version'], '')
        self.assertGreater(len(data['entries']), 0)

    def test_root_level_extension_without_core_markers_still_works(self):
        extension = self.base / 'extension'
        write_fixture(extension, {path: text for path, text in FILES.items() if path.startswith('plugins/ajax/')})
        data = self.scan(extension)
        self.assertIn('Joomla', data['frameworks'])
        self.assertEqual(sum(e[0] == 'com_ajax plugin' for e in data['entries']), 2)

    def test_excluding_all_core_markers_keeps_nested_discovery(self):
        # Users often omit the libraries and administrator trees to focus on
        # public-facing components and plugins. No core-root markers remain.
        excluded = ['libraries', 'administrator']
        direct = self.scan(self.source, exclude=excluded)
        nested = self.scan(self.wrapper, exclude=[self.prefix + x for x in excluded])
        kinds = collections.Counter(e[0] for e in nested['entries'])
        self.assertGreater(kinds['Site controller task'], 0)
        self.assertGreater(kinds['API route'], 0)
        self.assertGreater(kinds['com_ajax plugin'], 0)
        self.assertEqual(kinds, collections.Counter(e[0] for e in direct['entries']))
        direct_routes = sorted((e[0], e[1]) for e in direct['entries'] if e[0] != 'Entry file')
        nested_routes = sorted((e[0], e[1]) for e in nested['entries'] if e[0] != 'Entry file')
        self.assertEqual(direct_routes, nested_routes)


if __name__ == '__main__':
    unittest.main()
