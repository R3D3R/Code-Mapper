"""Small route extraction regressions that affect authorization reachability."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


ROOT = Path(__file__).resolve().parents[1]


class FrameworkRouteRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-route-regressions-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def scan(self, profile, files):
        for name, source in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source)
        return core.run(str(self.root), {'profiles': [profile], 'out': str(self.root / 'map.html'),
                                         'return_data': True})['data']

    def test_django_only_uses_urlpatterns_registrations(self):
        data = self.scan('django', {'manage.py': '', 'project/settings.py': 'ROOT_URLCONF = "project.urls"\n',
            'project/urls.py': '''from django.urls import path
from . import views

def diagnostic():
    path("unused/", views.index)

other = [path("also-unused/", views.index)]
urlpatterns = [path("real/", views.index)]
urlpatterns.append(path("appended/", views.index))
urlpatterns += [path("added/", views.index)]
urlpatterns.extend([path("extended/", views.index)])
''', 'project/views.py': 'def index(request):\n    return None\n'})
        routes = [e[1] for e in data['entries'] if e[0] == 'Django route']
        self.assertEqual(routes, ['/real/', '/appended/', '/added/', '/extended/'])

    def test_django_dead_assignment_does_not_replace_live_urlpatterns(self):
        data = self.scan('django', {'urls.py': '''from django.urls import path
def live(request): return None
def ghost(request): return None
urlpatterns = [path("live/", live)]
if False:
    urlpatterns = [path("ghost/", ghost)]
'''})
        self.assertEqual([e[1] for e in data['entries'] if e[0] == 'Django route'], ['/live/'])

    def test_django_self_reference_keeps_earlier_routes(self):
        data = self.scan('django', {'urls.py': '''from django.urls import path
def live(request): return None
def extra(request): return None
urlpatterns = [path("live/", live)]
urlpatterns = urlpatterns + [path("extra/", extra)]
'''})
        self.assertEqual([e[1] for e in data['entries'] if e[0] == 'Django route'], ['/live/', '/extra/'])

    def test_django_unmounted_router_is_not_an_entry(self):
        data = self.scan('django', {'urls.py': '''from rest_framework.routers import DefaultRouter
from rest_framework import viewsets
class Ghost(viewsets.ViewSet):
    def list(self, request): pass
router = DefaultRouter()
router.register("ghost", Ghost)
urlpatterns = []
'''})
        self.assertFalse([e for e in data['entries'] if e[0] == 'DRF viewset route'])

    def test_aspnet_http_attributes_keep_each_template_with_its_verb(self):
        data = self.scan('aspnet', {'App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>',
            'Controllers/Items.cs': '''public class ItemsController : Controller {
    [HttpGet("one")]
    [HttpPost("two")]
    public string Handle() { return "ok"; }
}'''})
        routes = {(e[1], e[2]) for e in data['entries'] if e[0] == 'Controller action'}
        self.assertEqual(routes, {('/one', 'GET'), ('/two', 'POST')})

    def test_aspnet_comment_and_string_routes_are_ignored(self):
        data = self.scan('aspnet', {'App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>',
            'Program.cs': '''var app = WebApplication.Create();
// app.MapGet("/line", Real);
/* app.MapPost("/block", Real); */
var example = "app.MapDelete(\\"/string\\", Real)";
app.MapGet("/real", Real);
static string Real() => "https://example.test/ok";
'''})
        routes = [e[1] for e in data['entries'] if e[0] == 'Minimal API endpoint']
        self.assertEqual(routes, ['/real'])

    def test_aspnet_literal_dead_preprocessor_branch_is_not_routed(self):
        data = self.scan('aspnet', {'App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>',
            'Program.cs': '''var app = WebApplication.Create();
#if false
app.MapGet("/ghost", () => "no");
#else
app.MapGet("/else", () => "yes");
#endif
app.MapGet("/real", () => "yes");
'''})
        self.assertEqual([e[1] for e in data['entries'] if e[0] == 'Minimal API endpoint'],
                         ['/else', '/real'])

    def test_aspnet_symbol_conditional_route_has_no_definite_handler_edge(self):
        data = self.scan('aspnet', {'App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>',
            'Program.cs': '''var app = WebApplication.Create();
#if DEBUG
app.MapGet("/maybe", Ops.Handler);
#endif
public static class Ops { public static string Handler() { return "ok"; } }
'''})
        entry = next(e for e in data['entries'] if e[1] == '/maybe')
        self.assertEqual(entry[3], -1)
        self.assertEqual(entry[5], 'public?')
        self.assertIn('preprocessor condition', entry[10])

    def test_aspnet_named_handler_stays_linked(self):
        data = self.scan('aspnet', {'App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>',
            'Program.cs': '''var app = WebApplication.Create();
app.MapGet("/named", Handlers.Real);
public static class Handlers {
    public static string Real() { return "ok"; }
}
'''})
        entry = next(e for e in data['entries'] if e[0] == 'Minimal API endpoint')
        self.assertEqual(entry[1], '/named')
        self.assertGreaterEqual(entry[3], 0)
        self.assertEqual(data['F'][entry[3]][0], 'Real')

    def test_laravel_comment_and_string_routes_are_ignored(self):
        data = self.scan('laravel', {'artisan': '<?php\n',
            'routes/web.php': '''<?php
// Route::get('/line', fn () => 'no');
# Route::post('/hash', fn () => 'no');
/* Route::put('/block', fn () => 'no'); */
$example = "Route::delete('/string', fn () => 'no')";
Route::get('/real', fn () => 'yes');
'''})
        routes = [e[1] for e in data['entries'] if e[0] == 'Laravel route']
        self.assertEqual(routes, ['/real'])

    def test_laravel_line_comment_ends_at_php_close_tag(self):
        data = self.scan('laravel', {'artisan': '<?php\n',
            'routes/web.php': "<?php // Route::get('/ghost', fn () => 0); ?><?php Route::get('/real', fn () => 1);\n"})
        self.assertEqual([e[1] for e in data['entries'] if e[0] == 'Laravel route'], ['/real'])

    def test_laravel_inline_handlers_do_not_share_top_level_function(self):
        data = self.scan('laravel', {'artisan': '<?php\n',
            'routes/web.php': '''<?php
Route::get('/danger', fn () => dangerous());
Route::get('/safe', fn () => 'ok');
function dangerous() { return 'sensitive'; }
'''})
        entries = [e for e in data['entries'] if e[0] == 'Laravel route']
        self.assertEqual({e[1] for e in entries}, {'/danger', '/safe'})
        self.assertTrue(all(e[3] == -1 for e in entries))

    def test_flask_uncalled_factory_routes_are_not_definite(self):
        data = self.scan('flask', {'app.py': '''from flask import Flask
app = Flask(__name__)
def ghost(): return 1
def unused_factory():
    app.add_url_rule('/ghost', view_func=ghost)
    @app.route('/nested')
    def nested(): return 1
'''})
        self.assertFalse([e for e in data['entries'] if e[0] == 'Flask route'])
        self.assertTrue(any('route availability is unknown' in note for note in data['notes']))

    def test_flask_direct_factory_call_exposes_its_routes(self):
        data = self.scan('flask', {'app.py': '''from flask import Flask
app = Flask(__name__)
def real(): return 1
def factory():
    app.add_url_rule('/real', view_func=real)
    @app.route('/nested')
    def nested(): return 1
factory()
'''})
        self.assertEqual({e[1] for e in data['entries'] if e[0] == 'Flask route'}, {'/real', '/nested'})

    @unittest.skipUnless(shutil.which('node'), 'node not found')
    def test_minimal_api_inline_handlers_do_not_share_authorization_paths(self):
        data = self.scan('aspnet', {'App.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"/>',
            'Program.cs': '''var app = WebApplication.Create();
app.MapGet("/danger", () => Ops.Dangerous());
app.MapGet("/safe", () => "ok");
public static class Ops {
    public static string Dangerous() { return "sensitive"; }
}
'''})
        entries = [e for e in data['auth']['entries'] if e['label'] in ('/danger', '/safe')]
        self.assertEqual({e['label'] for e in entries}, {'/danger', '/safe'})
        self.assertTrue(all(e['fid'] == -1 for e in entries))
        target = next(i for i, f in enumerate(data['F']) if f[0] == 'Dangerous')
        top = next(i for i, f in enumerate(data['F']) if f[0] == '(top-level)' and f[1] == data['F'][target][1])
        self.assertTrue(any(e['from'] == top and e['to'] == target for e in data['auth']['edges']))
        script = """const fs=require('fs'), A=require('./viewer/authorization.js');
const p=JSON.parse(fs.readFileSync(0,'utf8'));
console.log(JSON.stringify(A.forward(p.auth,[p.role],{target:p.target})));"""
        role = next(r['id'] for r in data['auth']['roles'] if r['label'] == 'Authenticated user')
        proc = subprocess.run(['node', '-e', script], input=json.dumps({'auth': data['auth'],
                              'role': role, 'target': target}), cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        paths = json.loads(proc.stdout)['paths']
        self.assertFalse(any(p['entry']['label'] == '/safe' for p in paths), paths)


if __name__ == '__main__':
    unittest.main()
