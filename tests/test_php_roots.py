"""Known-answer PHP framework parity when an application is below a wrapper folder."""
import collections
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


WORDPRESS = {
    'wp-includes/version.php': "<?php $wp_version = '6.9.0';",
    'wp-load.php': "<?php require ABSPATH . 'wp-config.php';",
    'wp-literal.php': "<?php require 'wp-config.php';",
    'wp-config-sample.php': "<?php require ABSPATH . 'wp-settings.php';",
    'wp-settings.php': "<?php require ABSPATH . WPINC . '/plugin.php';",
    'wp-blog-header.php': "<?php require ABSPATH . 'wp-load.php';",
    'wp-includes/plugin.php': "<?php function add_action($name, $callback) {}",
    'wp-admin/admin-ajax.php': "<?php $core_actions_get = array('probe'); do_action('wp_ajax_' . $_GET['action']);",
    'wp-admin/includes/ajax-actions.php': "<?php function wp_ajax_probe() { echo 'core'; }",
    'wp-admin/includes/schema.php': """<?php
function populate_roles_probe() {
    $role = get_role('subscriber');
    $role->add_cap('read');
    $role->add_cap('level_0');
}
""",
    'wp-includes/class-wp-xmlrpc-server.php': """<?php
class wp_xmlrpc_server {
    public function __construct() {
        $this->methods = [
            'probe.public' => 'this:probe',
        ];
    }
    public function probe() { return 'probe'; }
    public function login() { return true; }
}
""",
    'wp-content/plugins/probe/probe.php': """<?php
/* Plugin Name: Root parity probe */
add_action('wp_ajax_nopriv_public_probe', 'public_probe');
function public_probe() { echo 'plugin'; }
""",
}

DRUPAL = {
    'core/lib/Drupal.php': "<?php class Drupal { const VERSION = '11.0.0'; }",
    'index.php': "<?php require DRUPAL_ROOT . '/autoload.php';",
    'autoload.php': "<?php echo 'autoload';",
    'core/includes/bootstrap.inc': "<?php function drupal_bootstrap_probe() {}",
    'core/profiles/standard/config/install/user.role.authenticated.yml': """id: authenticated
label: Authenticated user
weight: 1
permissions:
  - access content
""",
    'modules/probe/probe.info.yml': "name: Probe\ntype: module\ncore_version_requirement: ^11\n",
    'modules/probe/probe.routing.yml': """probe.show:
  path: /probe
  defaults:
    _controller: '\\Drupal\\probe\\Controller\\ProbeController::show'
  requirements:
    _permission: access content
""",
    'modules/probe/src/Controller/ProbeController.php': r"""<?php
namespace Drupal\probe\Controller;
class ProbeController { public function show() { return 'probe'; } }
""",
    'vendor/ignored.routing.yml': """dependency.fake:
  path: /must-not-be-a-route
  defaults:
    _controller: '\\Drupal\\probe\\Controller\\ProbeController::show'
  requirements:
    _access: 'TRUE'
""",
}

PHPBB = {
    'includes/constants.php': "<?php define('PHPBB_VERSION', '3.3.15');",
    'common.php': "<?php defined('IN_PHPBB') or die; echo 'common';",
    'index.php': "<?php require $phpbb_root_path . 'common.' . $phpEx;",
    'includes/acp/acp_probe.php': "<?php class acp_probe { public function main($id, $mode) { echo 'panel'; } }",
    'phpbb/controller/probe.php': r"<?php namespace phpbb\controller; class probe { public function show() { return 'route'; } }",
    'config/default/routing/probe.yml': """probe.show:
  path: /probe
  defaults:
    _controller: '\\phpbb\\controller\\probe::show'
""",
}


def write_files(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def entry_signature(data, prefix=''):
    def function(fid):
        if fid < 0:
            return ('', '', '', 0)
        row = data['F'][fid]
        path = data['files'][row[1]][0]
        return (path[len(prefix):] if path.startswith(prefix) else path,
                data['classes'][row[4]][1] if row[4] >= 0 else '', row[0], row[2])

    rows = []
    for e in data['entries']:
        label = e[1][len(prefix):] if e[0] == 'Entry file' and e[1].startswith(prefix) else e[1]
        rows.append((e[0], label, e[2], function(e[3]), e[5], function(e[6]), e[7]))
    return sorted(rows)


@unittest.skipUnless(shutil.which('php'), 'php-cli not found')
class PhpFrameworkRootTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-php-roots-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.wrapper = self.base / 'bundle'
        self.prefix = 'release/deep/application/'
        self.source = self.wrapper / self.prefix

    def scan(self, root, **opts):
        return core.run(str(root), dict({'out': str(self.base / 'map.html'), 'return_data': True}, **opts))['data']

    def assert_parity(self, direct, nested):
        self.assertEqual(direct['frameworks'], nested['frameworks'])
        self.assertEqual(entry_signature(direct), entry_signature(nested, self.prefix))
        self.assertEqual(direct['version'], nested['version'])
        self.assertEqual(direct['roles'], nested['roles'])
        self.assertEqual(direct['metacaps'], nested['metacaps'])
        self.assertEqual(direct['totals'].get('Include edges', 0), nested['totals'].get('Include edges', 0))
        self.assertEqual(direct['totals'].get('Dispatcher edges', 0), nested['totals'].get('Dispatcher edges', 0))
        self.assertEqual([f[1] for f in direct['files']], [f[1] for f in nested['files']])
        self.assertEqual(direct['extra'].get('bootstrap', []),
                         [p[len(self.prefix):] for p in nested['extra'].get('bootstrap', [])])
        self.assertTrue(all(f[0].startswith(self.prefix) for f in nested['files']))
        for route in nested['routes']:
            if route.get('file'):
                self.assertTrue(route['file'].startswith(self.prefix), route)

    def test_wordpress_core_entries_metadata_and_includes(self):
        write_files(self.source, WORDPRESS)
        direct, nested = self.scan(self.source), self.scan(self.wrapper)
        self.assert_parity(direct, nested)
        self.assertEqual(nested['version'], '6.9.0')
        kinds = collections.Counter(e[0] for e in nested['entries'])
        self.assertEqual(kinds['AJAX action'], 2)
        self.assertEqual(kinds['XML-RPC method'], 1)
        self.assertEqual(dict(nested['roles'])['subscriber'], ['level_0', 'read'])
        self.assertGreaterEqual(nested['totals']['Include edges'], 5)
        self.assertEqual(len(nested['extra']['bootstrap']), 3)

    def test_wordpress_bundled_plugin_layouts_remain_in_core_application(self):
        write_files(self.source, WORDPRESS)
        baseline = self.scan(self.source)
        bundled = {
            'wp-content/plugins/akismet/akismet.php': """<?php
/* Plugin Name: Bundled plugin fixture */
require_once __DIR__ . '/abilities/class-akismet-ability.php';
add_action('wp_ajax_nopriv_bundled_probe', 'bundled_probe');
function bundled_probe() { echo 'plugin'; }
""",
            'wp-content/plugins/akismet/abilities/class-akismet-ability.php': """<?php
class BundledAbility { public function run() { return 'ability'; } }
""",
            'wp-content/plugins/akismet/views/activate.php': "<?php echo $_GET['view'];",
            'wp-content/themes/bundled/style.css': '/* Theme Name: Bundled theme fixture */',
            'wp-content/themes/bundled/functions.php': """<?php
add_action('wp_ajax_nopriv_theme_probe', 'theme_probe');
function theme_probe() { echo 'theme'; }
""",
        }
        write_files(self.source, bundled)
        direct, nested = self.scan(self.source), self.scan(self.wrapper)
        self.assert_parity(direct, nested)
        self.assertEqual(direct['frameworks'], ['WordPress'])
        for key in ('version', 'roles', 'metacaps'):
            self.assertEqual(direct[key], baseline[key])
        self.assertEqual(direct['extra']['bootstrap'], baseline['extra']['bootstrap'])
        self.assertTrue(set(entry_signature(baseline)).issubset(entry_signature(direct)))
        expected_files = {rel for rel in bundled if rel.endswith('.php')}
        self.assertTrue(expected_files.issubset({f[0] for f in direct['files']}))
        self.assertTrue({self.prefix + rel for rel in expected_files}.issubset(
            {f[0] for f in nested['files']}))
        handlers = {direct['F'][e[3]][0] for e in direct['entries'] if e[3] >= 0}
        self.assertTrue({'bundled_probe', 'theme_probe'}.issubset(handlers))
        self.assertTrue(any(row[2] >= 0 and direct['files'][row[2]][0] ==
                            'wp-content/plugins/akismet/abilities/class-akismet-ability.php'
                            for row in direct['includes']))
        self.assertGreater(direct['totals']['Include edges'], baseline['totals']['Include edges'])

    def test_wordpress_with_canonical_nested_joomla_remains_multiple_applications(self):
        write_files(self.source, WORDPRESS)
        write_files(self.source / 'other-site', {
            'libraries/src/Factory.php': '<?php class Factory {}',
            'administrator/index.php': '<?php echo "admin";',
        })
        for root in (self.source, self.wrapper):
            with self.subTest(root=root):
                with self.assertRaisesRegex(SystemExit, 'Multiple PHP application roots were found:'):
                    self.scan(root)

    def test_sibling_php_registrations_do_not_become_wordpress_entries(self):
        write_files(self.source, WORDPRESS)
        expected = self.scan(self.source)
        write_files(self.wrapper, {'extra.php': """<?php
function outside_handler() { return 'outside'; }
register_rest_route('outside/v1', '/probe', [
    'methods' => 'GET', 'callback' => 'outside_handler', 'permission_callback' => '__return_true'
]);
add_action('wp_ajax_nopriv_outside', 'outside_handler');
add_action('admin_post_outside', 'outside_handler');
add_shortcode('outside', 'outside_handler');
add_action('outside_cron', 'outside_handler');
wp_schedule_event(time(), 'hourly', 'outside_cron');
"""})
        nested = self.scan(self.wrapper)
        kinds = {'REST route', 'AJAX action', 'admin-post action', 'Shortcode', 'Cron event', 'XML-RPC method'}
        self.assertEqual(sorted((e[0], e[1]) for e in expected['entries'] if e[0] in kinds),
                         sorted((e[0], e[1]) for e in nested['entries'] if e[0] in kinds))
        self.assertIn('extra.php', {f[0] for f in nested['files']})

    def test_drupal_routes_roles_and_bootstrap(self):
        write_files(self.source, DRUPAL)
        direct, nested = self.scan(self.source), self.scan(self.wrapper)
        self.assert_parity(direct, nested)
        self.assertEqual(nested['version'], '11.0.0')
        self.assertEqual(dict(nested['roles'])['Authenticated user'], ['access content'])
        routes = [e for e in nested['entries'] if e[0] == 'Drupal route']
        self.assertEqual([(e[1], e[5]) for e in routes], [('/probe', 'perm')])
        self.assertEqual(len(nested['extra']['bootstrap']), 3)

    def test_phpbb_panel_routes_version_and_includes(self):
        write_files(self.source, PHPBB)
        direct, nested = self.scan(self.source), self.scan(self.wrapper)
        self.assert_parity(direct, nested)
        self.assertEqual(nested['version'], '3.3.15')
        kinds = collections.Counter(e[0] for e in nested['entries'])
        self.assertEqual(kinds['ACP module'], 1)
        self.assertEqual(kinds['phpBB route'], 1)
        self.assertGreater(nested['totals']['Include edges'], 0)

    def test_phpbb_global_ucp_modes_keep_source_dispatch_and_runtime_conditions(self):
        files = dict(PHPBB)
        files['ucp.php'] = '''<?php
$module = new p_master();
switch ($mode) {
    case 'activate': $module->load('ucp', 'activate'); break;
    case 'resend_act': $module->load('ucp', 'resend'); break;
    case 'register': if ($user->data['is_registered']) { return; }
        $module->load('ucp', 'register'); break;
    case 'confirm': $module->load('ucp', 'confirm'); break;
}
if (!$default) { return true; }
if (!$user->data['is_registered']) { return false; }
'''
        files['includes/ucp/ucp_register.php'] = '<?php class ucp_register { public function main($id, $mode) { echo "register"; } }'
        for module in ('activate', 'resend', 'confirm'):
            files['includes/ucp/ucp_' + module + '.php'] = ('<?php class ucp_' + module +
                ' { public function main($id, $mode) { echo "global"; } }')
        files['includes/ucp/ucp_profile.php'] = '<?php class ucp_profile { public function main($id, $mode) { echo "profile"; } }'
        write_files(self.source, files)
        data = self.scan(self.source)
        modules = {entry[1]: entry for entry in data['entries'] if entry[0] == 'UCP module'}
        self.assertEqual(modules['ucp.php?mode=register'][5], 'phpbb-register')
        self.assertEqual(modules['ucp.php?i=profile&mode=…'][5], 'login')
        for mode in ('activate', 'resend_act', 'confirm'):
            label = 'ucp.php?mode=' + mode
            self.assertEqual(modules[label][5], 'phpbb-global')
            entry = next(entry for entry in data['auth']['entries'] if entry['label'] == label)
            self.assertEqual(entry['requirement'], {'op': 'unknown',
                'value': 'Global UCP mode depends on handler and request state'})
        register = next(entry for entry in data['auth']['entries']
                        if entry['label'] == 'ucp.php?mode=register')
        self.assertEqual(register['requirement'], {'op': 'all', 'args': [
            {'op': 'not', 'arg': {'op': 'authenticated'}},
            {'op': 'unknown', 'value': 'Registration enabled by board configuration'}]})

    def test_wrapper_names_do_not_trigger_application_vendor_or_test_filters(self):
        self.prefix = 'tests/vendor/application/'
        self.source = self.wrapper / self.prefix
        write_files(self.source, DRUPAL)
        direct, nested = self.scan(self.source), self.scan(self.wrapper)
        self.assert_parity(direct, nested)
        self.assertEqual(sum(e[0] == 'Drupal route' for e in nested['entries']), 1)

    def test_laravel_automatic_and_forced_nested_routes(self):
        shutil.copytree(Path(__file__).parent / 'fixtures' / 'laravel_app', self.source)
        direct = self.scan(self.source)
        self.assertEqual(sum(e[0] == 'Laravel route' for e in direct['entries']), 6)
        self.assert_parity(direct, self.scan(self.wrapper))
        self.assert_parity(direct, self.scan(self.wrapper, profiles=['laravel']))

    def test_version_and_role_files_are_not_reopened_after_exclusion(self):
        write_files(self.source, WORDPRESS)
        excluded = ['wp-includes/version.php', 'wp-admin/includes/schema.php']
        direct = self.scan(self.source, exclude_files=excluded)
        nested = self.scan(self.wrapper, exclude_files=[self.prefix + p for p in excluded])
        self.assert_parity(direct, nested)
        self.assertEqual(nested['version'], '')
        self.assertEqual(nested['roles'], [])
        self.assertEqual(sum(e[0] == 'AJAX action' for e in nested['entries']), 2)


if __name__ == '__main__':
    unittest.main()
