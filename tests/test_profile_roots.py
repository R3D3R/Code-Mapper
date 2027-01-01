"""Every built-in detector locates the same application below an arbitrary wrapper."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import profile


LAYOUTS = {
    'asp': {'index.asp': '<% Response.Write "hello" %>', 'admin/edit.asp': '<% Response.Write "edit" %>'},
    'aspnet': {'Web.config': '<configuration/>', 'Default.aspx': '<%@ Page Language="C#" %>'},
    'cakephp': {'composer.json': '{"require":{"cakephp/cakephp":"*"}}'},
    'codeigniter': {'system/core/CodeIgniter.php': '<?php // framework'},
    'django': {'manage.py': '# Django management entry'},
    'drupal': {'core/lib/Drupal.php': '<?php class Drupal {}'},
    'fastapi': {'main.py': 'from fastapi import FastAPI\napp = FastAPI()\n'},
    'flask': {'app.py': 'from flask import Flask\napp = Flask(__name__)\n'},
    'joomla': {'libraries/src/Factory.php': '<?php class Factory {}', 'administrator/index.php': '<?php echo 1;'},
    'laravel': {'artisan': '<?php // console'},
    'magento': {'bin/magento': '<?php // console'},
    'mediawiki': {'includes/MediaWiki.php': '<?php class MediaWiki {}'},
    'moodle': {'lib/moodlelib.php': '<?php // library', 'version.php': '<?php $version = 1;'},
    'opencart': {'system/engine/controller.php': '<?php abstract class Controller {}'},
    'php_src': {'main/php.h': '#define PHPAPI\n', 'Zend/zend.h': '#define ZEND_API\n'},
    'phpbb': {'includes/constants.php': '<?php define("IN_PHPBB", true);', 'common.php': '<?php // bootstrap'},
    'prestashop': {'classes/Tools.php': '<?php class ToolsCore {}'},
    'symfony': {'bin/console': '<?php // console', 'config/bundles.php': '<?php return [];'},
    'wordpress': {'wp-load.php': '<?php // bootstrap', 'wp-includes/version.php': '<?php $wp_version = "1";'},
    'yii': {'composer.json': '{"require":{"yiisoft/yii2":"*"}}'},
}


def write_files(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')


class ProfileRootTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-profile-roots-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.profiles = profile.available()

    def discover(self, root, excluded=(), selected=()):
        paths = sorted(p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file())
        retained = [p for p in paths if not any(p == e or p.startswith(e.rstrip('/') + '/') for e in excluded)]
        return profile.discover(str(root), self.profiles, retained, selected)

    def test_all_detectable_profiles_have_direct_and_nested_root_parity(self):
        self.assertEqual(set(LAYOUTS), {name for name, p in self.profiles.items() if p.get('detect')})
        for name, files in LAYOUTS.items():
            with self.subTest(profile=name):
                root = self.base / name
                source = root / 'arbitrary' / 'deep' / 'source'
                write_files(source, files)
                self.assertEqual(self.discover(source).get(name), [''])
                self.assertEqual(self.discover(root).get(name), ['arbitrary/deep/source/'])

    def test_wrapper_names_do_not_change_detection(self):
        for wrapper in ('tests', 'vendor', 'Pages'):
            for name in ('flask', 'fastapi', 'django', 'aspnet', 'asp', 'wordpress', 'joomla', 'laravel'):
                with self.subTest(wrapper=wrapper, profile=name):
                    root = self.base / wrapper / name
                    write_files(root / wrapper / 'source', LAYOUTS[name])
                    self.assertEqual(self.discover(root).get(name), [wrapper + '/source/'])

    def test_required_markers_must_belong_to_same_application(self):
        write_files(self.base, {'one/wp-load.php': '', 'two/wp-includes/version.php': ''})
        self.assertNotIn('wordpress', self.discover(self.base))

    def test_multiple_independent_roots_are_not_merged(self):
        for name in ('wordpress', 'laravel', 'joomla', 'aspnet', 'moodle', 'cakephp'):
            with self.subTest(profile=name):
                root = self.base / name
                write_files(root / 'first', LAYOUTS[name])
                write_files(root / 'second', LAYOUTS[name])
                self.assertEqual(self.discover(root).get(name), ['first/', 'second/'])
                self.assertEqual(self.discover(root, excluded=['second']).get(name), ['first/'])

    def test_dependency_hints_do_not_create_another_application(self):
        write_files(self.base, {
            'release/source/artisan': '<?php // actual Laravel application',
            'release/source/vendor/cakephp/cakephp/composer.json': '{"name":"cakephp/cakephp"}',
            'release/source/vendor/examples/artisan': '<?php // bundled example',
        })
        discovered = self.discover(self.base)
        self.assertEqual(discovered.get('laravel'), ['release/source/'])
        self.assertNotIn('cakephp', discovered)
        forced = self.discover(self.base, selected=['cakephp'])
        self.assertEqual(forced.get('cakephp'), ['release/source/vendor/cakephp/cakephp/'])

    def test_content_defined_app_also_owns_its_dependency_tree(self):
        write_files(self.base, {
            'source/composer.json': '{"require":{"cakephp/cakephp":"*"}}',
            'source/vendor/laravel/example/artisan': '<?php // dependency example',
        })
        self.assertEqual(self.discover(self.base), {'cakephp': ['source/']})

    def test_weak_enclosing_wordpress_hook_hint_yields_to_core_root(self):
        write_files(self.base / 'source', LAYOUTS['wordpress'])
        write_files(self.base, {'extra.php': '<?php add_action("init", "outside");'})
        self.assertEqual(self.discover(self.base)['wordpress'], ['source/'])
        write_files(self.base, {'extra.php': '<?php /* Plugin Name: Separate plugin */ add_action("init", "outside");'})
        self.assertEqual(self.discover(self.base)['wordpress'], ['', 'source/'])

    def test_content_reads_are_cached_and_never_reopen_excluded_files(self):
        write_files(self.base, {
            'source/composer.json': '{"require":{"cakephp/cakephp":"*","yiisoft/yii2":"*"}}',
            'excluded/composer.json': '{"require":{"cakephp/cakephp":"*"}}',
        })
        original_open = open
        opened = []

        def capture(path, *args, **kwargs):
            opened.append(Path(path))
            return original_open(path, *args, **kwargs)

        with mock.patch('builtins.open', side_effect=capture):
            found = self.discover(self.base, excluded=['excluded'])
        self.assertEqual(found['cakephp'], ['source/'])
        self.assertEqual(found['yii'], ['source/'])
        self.assertEqual(opened.count(self.base / 'source/composer.json'), 1)
        self.assertNotIn(self.base / 'excluded/composer.json', opened)

    def test_python_package_imports_share_application_root(self):
        write_files(self.base, {
            'wrapper/source/app/__init__.py': 'from flask import Flask\n',
            'wrapper/source/app/views.py': 'from flask import request\n',
            'wrapper/source/app/sub/__init__.py': '',
            'wrapper/source/app/sub/views.py': 'from flask import Blueprint\n',
        })
        self.assertEqual(self.discover(self.base)['flask'], ['wrapper/source/'])

    def test_aspnet_projects_outrank_solution_and_per_folder_config(self):
        write_files(self.base, {
            'wrapper/App.sln': '',
            'wrapper/application/App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>',
            'wrapper/application/Program.cs': '// startup',
            'wrapper/application/Views/Web.config': '<configuration/>',
        })
        self.assertEqual(self.discover(self.base)['aspnet'], ['wrapper/application/'])

    def test_supporting_csharp_libraries_are_not_web_application_roots(self):
        write_files(self.base, {
            'Web/App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>',
            'Web/Program.cs': 'var app = WebApplication.CreateBuilder(args).Build();',
            'Library/Library.csproj': '<Project Sdk="Microsoft.NET.Sdk"/>',
            'Library/Class.cs': 'public class Helper {}',
            'Console/Program.cs': 'Console.WriteLine("hello");',
        })
        self.assertEqual(self.discover(self.base)['aspnet'], ['Web/'])
        write_files(self.base, {'Other/Other.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>'})
        self.assertEqual(self.discover(self.base)['aspnet'], ['Other/', 'Web/'])

    def test_aspnet_package_references_do_not_turn_libraries_into_hosts(self):
        write_files(self.base, {
            'Web/App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>',
            'Core/Core.csproj': '<Project Sdk="Microsoft.NET.Sdk"><PackageReference Include="Microsoft.AspNetCore.Mvc"/></Project>',
            'Plugin/Plugin.csproj': '<Project Sdk="Microsoft.NET.Sdk"><PackageReference Include="Microsoft.AspNetCore.Authentication"/></Project>',
            'Legacy/Library.csproj': '<Project><Reference Include="System.Web"/></Project>',
        })
        self.assertEqual(self.discover(self.base)['aspnet'], ['Web/'])
        self.assertEqual(self.discover(self.base, selected=['aspnet'])['aspnet'], ['Web/'])
        write_files(self.base, {'LegacyHost/App.csproj': '<Project><Import Project="Microsoft.WebApplication.targets"/></Project>'})
        self.assertEqual(self.discover(self.base)['aspnet'], ['LegacyHost/', 'Web/'])

    def test_php_web_config_and_docroot_names_do_not_select_other_frameworks(self):
        for name in ('drupal', 'phpbb', 'wordpress', 'laravel'):
            for wrapper in ('web', 'public'):
                with self.subTest(profile=name, wrapper=wrapper):
                    root = self.base / name / wrapper
                    write_files(root / wrapper, dict(LAYOUTS[name], **{
                        'index.php': '<?php echo "entry";',
                        'libraries/Web.config': '<configuration><system.webServer/></configuration>',
                    }))
                    found = self.discover(root)
                    self.assertEqual(found[name], [wrapper + '/'])
                    self.assertNotIn('yii', found)
                    self.assertNotIn('aspnet', found)

    def test_joomla_layout_survives_excluding_all_core_markers(self):
        write_files(self.base, {
            'source/libraries/src/Version.php': '<?php class Version {}',
            'source/libraries/src/MVC/Controller/BaseController.php': '<?php class BaseController {}',
            'source/administrator/manifests/files/joomla.xml': '<extension/>',
            'source/components/com_probe/src/Controller/DisplayController.php': '<?php class DisplayController {}',
            'source/plugins/ajax/probe/src/Extension/Probe.php': '<?php class Probe {}',
        })
        self.assertEqual(self.discover(self.base, excluded=['source/libraries', 'source/administrator'])['joomla'], ['source/'])

    def test_bundled_plugin_layouts_do_not_identify_another_framework(self):
        for name in ('wordpress', 'drupal', 'laravel', 'phpbb', 'cakephp'):
            for prefix in ('', 'release/source/'):
                with self.subTest(profile=name, prefix=prefix):
                    root = self.base / name / ('nested' if prefix else 'direct')
                    write_files(root / prefix, dict(LAYOUTS[name], **{
                        'wp-content/plugins/akismet/akismet.php': '<?php /* Plugin Name: Akismet */',
                        'wp-content/plugins/akismet/views/activate.php': '<?php echo "view";',
                        'wp-content/plugins/akismet/abilities/class-akismet-ability.php': '<?php class ProbeAbility {}',
                    }))
                    found = self.discover(root)
                    self.assertEqual(found[name], [prefix])
                    self.assertNotIn('joomla', found)

    def test_standalone_wordpress_components_own_nested_layout_hints(self):
        for header in ('Plugin Name:', 'Theme Name:'):
            with self.subTest(header=header):
                root = self.base / header.split()[0]
                write_files(root, {
                    'component/main.php': '<?php /* ' + header + ' Probe */',
                    'component/lib/plugins/group/probe/probe.php': '<?php echo "library";',
                })
                self.assertEqual(self.discover(root), {'wordpress': ['component/']})

    def test_content_and_canonical_nested_apps_remain_independent(self):
        for nested in ('joomla', 'wordpress', 'cakephp', 'flask'):
            with self.subTest(nested=nested):
                root = self.base / nested
                write_files(root, LAYOUTS['wordpress'])
                write_files(root / 'separate', LAYOUTS[nested])
                found = self.discover(root)
                self.assertEqual(found['wordpress'], ['', 'separate/'] if nested == 'wordpress' else [''])
                if nested != 'wordpress':
                    self.assertEqual(found[nested], ['separate/'])

    def test_layout_only_siblings_and_explicit_profiles_are_retained(self):
        write_files(self.base / 'wordpress', LAYOUTS['wordpress'])
        write_files(self.base, {
            'wordpress/wp-content/plugins/akismet/views/activate.php': '<?php echo "view";',
            'other/plugins/ajax/probe/src/Extension/Probe.php': '<?php class Probe {}',
        })
        self.assertEqual(self.discover(self.base)['joomla'], ['other/'])
        self.assertEqual(self.discover(self.base, selected=['joomla'])['joomla'],
                         ['other/', 'wordpress/wp-content/'])

    def test_excluded_owner_markers_do_not_suppress_layout_fallback(self):
        write_files(self.base, dict(LAYOUTS['wordpress'], **{
            'extension/plugins/ajax/probe/src/Extension/Probe.php': '<?php class Probe {}',
        }))
        self.assertNotIn('joomla', self.discover(self.base))
        self.assertEqual(self.discover(self.base, excluded=list(LAYOUTS['wordpress']))['joomla'], ['extension/'])

    def test_explicit_profile_uses_layout_without_detector_markers(self):
        write_files(self.base, {
            'wrapper/source/routes/web.php': '<?php Route::get("/", "HomeController@index");',
            'wrapper/source/app/Http/Controllers/HomeController.php': '<?php class HomeController {}',
        })
        found = self.discover(self.base, selected=['laravel'])
        self.assertEqual(found['laravel'], ['wrapper/source/'])
        self.assertEqual(self.discover(self.base, selected=['php'])['php'], [''])

    def test_explicit_profile_can_locate_partial_marker_sets(self):
        write_files(self.base, {'wrapper/source/lib/moodlelib.php': '<?php // retained library'})
        self.assertNotIn('moodle', self.discover(self.base))
        self.assertEqual(self.discover(self.base, selected=['moodle'])['moodle'], ['wrapper/source/'])
        write_files(self.base, {'cs/Library.csproj': '<Project Sdk="Microsoft.NET.Sdk"/>'})
        self.assertNotIn('aspnet', self.discover(self.base))
        self.assertEqual(self.discover(self.base, selected=['aspnet'])['aspnet'], ['cs/'])

    def test_detect_compatibility_api_returns_discovered_names(self):
        write_files(self.base, LAYOUTS['wordpress'])
        files = sorted(LAYOUTS['wordpress'])
        self.assertEqual(profile.detect(str(self.base), self.profiles, files),
                         list(profile.discover(str(self.base), self.profiles, files)))

    def test_generic_language_roots_preserve_semantic_directories(self):
        cases = {
            'php': {'controllers/Probe.php': '<?php class Probe {}'},
            'py': {'views/probe.py': 'def probe(): pass'},
            'cs': {'Controllers/Probe.cs': 'public class Probe {}'},
        }
        for language, files in cases.items():
            for wrapper in ('', 'tests/bundle/source/', 'vendor/bundle/source/', 'Pages/bundle/source/'):
                with self.subTest(language=language, wrapper=wrapper):
                    paths = [wrapper + path for path in files]
                    actual = profile.infer_language_root(str(self.base), self.profiles, paths, language)
                    self.assertEqual(actual, wrapper)

    def test_generic_roots_use_retained_metadata_and_python_package_boundaries(self):
        cases = (
            ('php', ['source/composer.json', 'source/deep/nested/Only.php']),
            ('cs', ['source/Library.csproj', 'source/Services/Only.cs']),
            ('py', ['source/package/__init__.py', 'source/package/sub/__init__.py', 'source/package/sub/views.py']),
        )
        for language, paths in cases:
            with self.subTest(language=language):
                self.assertEqual(profile.infer_language_root(str(self.base), self.profiles, paths, language), 'source/')


if __name__ == '__main__':
    unittest.main()
