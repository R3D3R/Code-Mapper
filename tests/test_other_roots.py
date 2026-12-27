"""Application paths must not depend on the directory selected above the application."""
import collections
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


HERE = Path(__file__).resolve().parent
CASES = {
    'flask_app': ('flask', 4),
    'django_app': ('django', 11),
    'fastapi_app': ('fastapi', 2),
    'aspnet_app': ('aspnet', 7),
    'classic_asp': ('asp', 2),
}
LEGACY = {
    'Web.config': '<configuration><system.web /></configuration>',
    'Default.aspx': '<%@ Page Language="C#" Inherits="Legacy.DefaultPage" CodeBehind="Default.aspx.cs" %>',
    'Default.aspx.cs': '''namespace Legacy {
public class DefaultPage : System.Web.UI.Page {
    protected void Page_Load(object sender, System.EventArgs e) { }
}
}''',
    'Download.ashx': '<%@ WebHandler Language="C#" Class="Legacy.DownloadHandler" %>',
    'Download.ashx.cs': '''namespace Legacy {
public class DownloadHandler : System.Web.IHttpHandler {
    public void ProcessRequest(System.Web.HttpContext context) { }
}
}''',
    'Service.asmx': '<%@ WebService Language="C#" Class="Legacy.Service" %>',
    'Service.asmx.cs': '''namespace Legacy {
public class Service {
    [WebMethod]
    public string Echo(string text) { return text; }
}
}''',
}


def signature(data, prefix=''):
    def path(rel):
        return rel[len(prefix):] if prefix and rel.startswith(prefix) else rel

    def handler(fid):
        if fid < 0:
            return None
        function = data['F'][fid]
        cls = data['classes'][function[4]][1] if function[4] >= 0 else ''
        return path(data['files'][function[1]][0]), cls, function[0], function[2]

    return collections.Counter(
        (e[0], path(e[1]) if e[0] == 'Entry file' else e[1], e[2], handler(e[3]),
         e[5], handler(e[6]), e[7].replace(prefix, '') if prefix else e[7])
        for e in data['entries']
    )


class OtherFrameworkRootTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-other-roots-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def scan(self, root, **opts):
        return core.run(str(root), dict({'out': str(self.base / 'map.html'), 'return_data': True}, **opts))

    def nested(self, fixture, prefix, name='wrapped'):
        wrapper = self.base / name
        shutil.copytree(fixture, wrapper / prefix)
        return wrapper

    def test_existing_frameworks_preserve_entries_under_arbitrary_wrappers(self):
        for name, (framework, count) in CASES.items():
            fixture = HERE / 'fixtures' / name
            direct = self.scan(fixture)
            if framework == 'asp':
                self.assertIn('asp', direct['langs'])
            else:
                self.assertIn(framework, direct['frameworks'])
            self.assertEqual(len(direct['data']['entries']), count)
            for prefix in ('bundle/source/', 'tests/bundle/source/', 'vendor/bundle/source/', 'Pages/bundle/source/'):
                with self.subTest(fixture=name, prefix=prefix):
                    wrapper = self.nested(fixture, prefix, name + '-' + prefix.split('/')[0])
                    result = self.scan(wrapper)
                    if framework == 'asp':
                        self.assertIn('asp', result['langs'])
                    else:
                        self.assertIn(framework, result['frameworks'])
                    self.assertEqual(signature(direct['data']), signature(result['data'], prefix))
                    self.assertTrue(all(f[0].startswith(prefix) for f in result['data']['files']))
                    for route in result['data']['routes']:
                        if route.get('file'):
                            self.assertTrue(route['file'].startswith(prefix), route)

    def test_forced_profiles_preserve_entry_signatures(self):
        for name, (framework, _) in CASES.items():
            with self.subTest(framework=framework):
                fixture = HERE / 'fixtures' / name
                prefix = 'tests/deep/source/'
                wrapper = self.nested(fixture, prefix, name)
                direct = self.scan(fixture, profiles=[framework])
                result = self.scan(wrapper, profiles=[framework])
                self.assertEqual(signature(direct['data']), signature(result['data'], prefix))

    def legacy(self, root):
        for rel, text in LEGACY.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return root

    def test_web_config_only_discovers_nested_legacy_routes_without_wrapper_urls(self):
        fixture = self.legacy(self.base / 'legacy')
        direct = self.scan(fixture)
        self.assertIn('aspnet', direct['frameworks'])
        expected = {
            ('Web Forms page', '/Default.aspx'),
            ('HTTP handler (.ashx)', '/Download.ashx'),
            ('ASMX web method', '/Service.asmx/Echo'),
        }
        self.assertEqual({(e[0], e[1]) for e in direct['data']['entries']}, expected)
        for prefix in ('package/source/', 'Pages/tests/vendor/source/'):
            with self.subTest(prefix=prefix):
                wrapper = self.nested(fixture, prefix, prefix.split('/')[0])
                result = self.scan(wrapper)
                self.assertIn('aspnet', result['frameworks'])
                self.assertEqual(signature(direct['data']), signature(result['data'], prefix))
                self.assertTrue(all(not r['path'].startswith('/' + prefix) for r in result['data']['routes']))

    def test_file_exclusions_preserve_nested_route_selection(self):
        fixture = self.legacy(self.base / 'legacy')
        prefix = 'Pages/package/source/'
        wrapper = self.nested(fixture, prefix)
        direct = self.scan(fixture, exclude_files=['Default.aspx'])
        result = self.scan(wrapper, exclude_files=[prefix + 'Default.aspx'])
        self.assertEqual(signature(direct['data']), signature(result['data'], prefix))
        self.assertFalse(any(e[0] == 'Web Forms page' for e in result['data']['entries']))

    def test_fastapi_sibling_configuration_cannot_change_prefixes_or_dependencies(self):
        fixture = HERE / 'fixtures' / 'fastapi_app'
        direct = self.scan(fixture)
        wrapper = self.nested(fixture, 'source/')
        (wrapper / 'extra.py').write_text('''
app.include_router(router, prefix="/unrelated", dependencies=[Depends(admin_required)])
''')
        result = self.scan(wrapper)
        self.assertIn('extra.py', {f[0] for f in result['data']['files']})
        self.assertEqual(signature(direct['data']), signature(result['data'], 'source/'))

    def test_flask_sibling_configuration_cannot_register_or_reprefix_routes(self):
        fixture = HERE / 'fixtures' / 'flask_app'
        direct = self.scan(fixture)
        wrapper = self.nested(fixture, 'source/')
        sibling = wrapper / 'zz_sibling' / 'extra.py'
        sibling.parent.mkdir()
        sibling.write_text('''
app.register_blueprint(bp, url_prefix="/unrelated")
def unrelated():
    return "outside"
app.add_url_rule("/outside", view_func=unrelated)
''')
        result = self.scan(wrapper)
        self.assertIn('zz_sibling/extra.py', {f[0] for f in result['data']['files']})
        self.assertEqual(signature(direct['data']), signature(result['data'], 'source/'))

    def test_django_sibling_settings_cannot_change_permissions_or_root_urlconf(self):
        fixture = self.base / 'direct'
        shutil.copytree(HERE / 'fixtures' / 'django_app', fixture)
        views = fixture / 'shop' / 'views.py'
        views.write_text(views.read_text().replace('    permission_classes = [AllowAny]\n', ''))
        direct = self.scan(fixture)
        wrapper = self.nested(fixture, 'source/')
        (wrapper / 'settings.py').write_text('''
ROOT_URLCONF = "shop.urls"
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"]}
''')
        result = self.scan(wrapper)
        self.assertIn('settings.py', {f[0] for f in result['data']['files']})
        self.assertEqual(signature(direct['data']), signature(result['data'], 'source/'))
        self.assertTrue(any(e[0] == 'DRF viewset route' and e[5] == 'login' for e in result['data']['entries']))

    def test_python_function_and_class_lookup_does_not_bind_sibling_symbols(self):
        fixture = self.base / 'direct'
        shutil.copytree(HERE / 'fixtures' / 'flask_app', fixture)
        init = fixture / 'app' / '__init__.py'
        init.write_text(init.read_text() + '''
from external import remote_function, RemoteObject
app.add_url_rule("/external-function", view_func=remote_function)
app.add_url_rule("/external-class", view_func=RemoteObject.as_view("external"))
''')
        direct = self.scan(fixture)
        wrapper = self.nested(fixture, 'source/')
        (wrapper / 'external.py').write_text('''
def remote_function():
    return "outside"
class RemoteObject:
    def get(self):
        return "outside"
''')
        result = self.scan(wrapper)
        self.assertEqual(signature(direct['data']), signature(result['data'], 'source/'))
        unresolved = [e for e in result['data']['entries'] if e[1].startswith('/external-')]
        self.assertEqual(len(unresolved), 2)
        self.assertTrue(all(e[3] < 0 for e in unresolved))


if __name__ == '__main__':
    unittest.main()
