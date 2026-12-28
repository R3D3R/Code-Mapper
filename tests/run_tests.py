#!/usr/bin/env python3
"""Known-answer tests: map every fixture in tests/fixtures and check entry points, gates and data flows.

  python3 tests/run_tests.py            # all fixtures (PHP fixtures need php-cli)
  python3 tests/run_tests.py flask_app  # one fixture
Also runs tests/viewer_smoke.cjs on each map when node is available.
"""
import os
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from codemapper import core  # noqa: E402


def fn(D, i):
    f = D['F'][i]
    return (D['classes'][f[4]][1] + '::' if f[4] >= 0 else '') + f[0]


def entry(D, kind, label, lvl=None, handler=None):
    for e in D['entries']:
        if e[0] == kind and e[1] == label and (lvl is None or e[5] == lvl) and (handler is None or (e[3] >= 0 and fn(D, e[3]).endswith(handler))):
            return True
    return False


def flow(D, src_prefix, sink_cat, in_fn=None, sanitised=None):
    for r in D['flows']:
        s = D['sinks'][r[2]]
        if not r[0].startswith(src_prefix) or s[2] != sink_cat:
            continue
        if in_fn and not fn(D, r[1]).endswith(in_fn):
            continue
        if sanitised is True and not D['sans'][r[3]]:
            continue
        if sanitised is False and D['sans'][r[3]]:
            continue
        return True
    return False


def has_k(D, cat, text_part=''):
    return any(k[0] == cat and text_part in k[3] for K in D['K'] for k in K)


def has_guard(D, name_part):
    return any(name_part in g[0] for G in D['G'] for g in G)


CASES = {
    'c_project': [
        ('main is a native process entry', lambda D: any(e[0] == 'C program entry' and e[5] == 'process' and fn(D, e[3]) == 'main' for e in D['entries'])),
        ('project header resolves exactly', lambda D: any(x[2] >= 0 and D['files'][x[2]][0] == 'include/app.h' for x in D['includes'])),
        ('argv reaches command execution through a helper', lambda D: flow(D, 'argv', 'Command execution', 'main')),
        ('input buffer reaches command execution', lambda D: flow(D, 'read', 'Command execution', 'read_command')),
        ('input format string is visible', lambda D: flow(D, 'argv', 'Format string', 'main')),
        ('literal commands do not invent input flows', lambda D: not flow(D, '', 'Command execution', 'literal_control')),
        ('unknown function pointer stays visible', lambda D: has_k(D, 'Dynamic call', 'handler')),
    ],
    'flask_app': [
        ('route /shop/item has no access rule', lambda D: entry(D, 'Flask route', '/shop/item', 'public?', 'item')),
        ('blueprint url_prefix applied to /shop/go', lambda D: entry(D, 'Flask route', '/shop/go', 'public?')),
        ('login_required makes /shop/admin/ping login-only', lambda D: entry(D, 'Flask route', '/shop/admin/ping', 'login')),
        ('request.args[id] reaches SQL through db.run_query unsanitised', lambda D: flow(D, 'request.args[id]', 'Raw SQL call', 'item', False)),
        ('int() is recorded as a sanitiser in safe_item', lambda D: flow(D, 'request.args[id]', 'Raw SQL call', 'safe_item', True)),
        ('request.args[next] reaches redirect', lambda D: flow(D, 'request.args[next]', 'Redirect', 'go')),
        ('request.form[host] reaches subprocess', lambda D: flow(D, 'request.form[host]', 'Command execution', 'ping')),
        ('render_template_string is a template-from-string sink', lambda D: flow(D, 'request.form[host]', 'Template from string', 'ping')),
    ],
    'django_app': [
        ('include() prefix applied: /shop/search/', lambda D: entry(D, 'Django route', '/shop/search/', 'public?', 'search')),
        ('login_required on profile view', lambda D: entry(D, 'Django route', '/shop/u/<str:username>/', 'login', 'profile')),
        ('class-based view expands to post()', lambda D: entry(D, 'Django route', '/shop/login/', None, 'LoginView::post')),
        ('DRF router expands viewset actions with AllowAny', lambda D: entry(D, 'DRF viewset route', '/shop/api/items/', 'public')),
        ('@action route found', lambda D: entry(D, 'DRF viewset route', '/shop/api/items/{pk}/restock/', 'public')),
        ('admin site listed', lambda D: any(e[0] == 'Django admin' for e in D['entries'])),
        ('request.GET[q] reaches cursor.execute', lambda D: flow(D, 'request.GET[q]', 'Raw SQL call', 'search', False)),
        ('request.GET[q] reaches HttpResponse', lambda D: flow(D, 'request.GET[q]', 'Output (response body)', 'search')),
        ('URL parameter username reaches HttpResponse', lambda D: flow(D, 'param[username]', 'Output (response body)', 'profile')),
        ('request.POST[next] reaches redirect', lambda D: flow(D, 'request.POST[next]', 'Redirect', 'post')),
    ],
    'fastapi_app': [
        ('APIRouter and include_router prefixes: /api/v1/fetch', lambda D: entry(D, 'FastAPI route', '/api/v1/fetch', 'public?', 'fetch')),
        ('Depends(get_current_user) makes /restore login-only', lambda D: entry(D, 'FastAPI route', '/api/v1/restore', 'login')),
        ('Query parameter reaches requests.get', lambda D: flow(D, 'query[url]', 'Outbound HTTP (unvalidated)', 'fetch')),
        ('body parameter reaches pickle.loads', lambda D: flow(D, 'param[blob]', 'Deserialisation', 'restore')),
    ],
    'aspnet_app': [
        ('attribute route with [controller] token', lambda D: entry(D, 'Controller action', '/api/Items/search', 'public?', 'Search')),
        ('[Authorize(Roles=...)] gives a permission gate', lambda D: entry(D, 'Controller action', '/api/Items/ping', 'perm', 'Ping')),
        ('Razor Page handler path from Pages/ folder', lambda D: entry(D, 'Razor Page handler', '/Account/Profile', None, 'OnGet')),
        ('minimal API with MapGroup prefix', lambda D: entry(D, 'Minimal API endpoint', '/v2/hello/{name}', 'public?')),
        ('RequireAuthorization("Admin") gives a permission gate', lambda D: entry(D, 'Minimal API endpoint', '/v2/admin/reset', 'perm')),
        ('model-bound q reaches SqlCommand through a repository', lambda D: flow(D, 'param[q]', 'Raw SQL call', 'Search', False)),
        ('int.Parse recorded as a sanitiser', lambda D: flow(D, 'param[id]', 'Raw SQL call', 'Safe', True)),
        ('[FromForm] host reaches Process.Start', lambda D: flow(D, 'form[host]', 'Command execution', 'Ping')),
        ('Request.Query[next] reaches Redirect', lambda D: flow(D, 'Request.Query[next]', 'Redirect', 'Go')),
        ('Html.Raw in a Razor view is listed', lambda D: has_k(D, 'Markup marked safe', 'Html.Raw')),
    ],
    'classic_asp': [
        ('every .asp page is an entry file', lambda D: entry(D, 'Entry file', 'user.asp') and entry(D, 'Entry file', 'admin.asp')),
        ('QueryString reaches conn.Execute through an included function', lambda D: flow(D, 'Request.QueryString[id]', 'Raw SQL call', None, False)),
        ('<%= Request("back") %> in an href is a URL-attribute output', lambda D: any(o[2] == 'URL attribute' for o in D['outx'])),
        ('Server.HTMLEncode is a sanitiser', lambda D: flow(D, 'Request.Form[note]', 'Output (echo/print)', None, True)),
        ('WScript.Shell Run reached from Request.Form', lambda D: flow(D, 'Request.Form[host]', 'Command execution')),
        ('Response.Redirect from QueryString', lambda D: flow(D, 'Request.QueryString[next]', 'Redirect')),
        ('CheckLogin and Session checks are recorded', lambda D: has_guard(D, 'CheckLogin') and has_guard(D, 'Session')),
    ],
    'laravel_app': [
        ('controller route', lambda D: entry(D, 'Laravel route', '/posts', 'public?', 'index')),
        ('group prefix + auth middleware', lambda D: entry(D, 'Laravel route', '/admin/posts/{id}/delete', 'login', 'destroy')),
        ('can: middleware gives a permission gate', lambda D: entry(D, 'Laravel route', '/admin/report', 'perm', 'report')),
        ('apiResource with only() and the api prefix', lambda D: entry(D, 'Laravel route', '/api/posts/{id}', None, 'show') and not any(e[1] == '/api/posts' and e[2] == 'POST' for e in D['entries'])),
        ('request input reaches ORDER BY', lambda D: any('ORDER BY' in x for s in D['sqlx'] for x in s[3])),
        ('(int) cast recorded on whereRaw', lambda D: flow(D, 'request[id]', 'Raw SQL call', 'show', True)),
        ('request() helper reaches redirect', lambda D: flow(D, 'request()[next]', 'Redirect')),
        ('Blade {!! !!} listed', lambda D: has_k(D, 'Markup marked safe', '{!!')),
    ],
    'php_generic': [
        ('include path with assigned variables resolves to inc/functions.php', lambda D: any(not x[5] and D['files'][x[2]][0] == 'inc/functions.php' for x in D['includes'] if x[2] >= 0)),
        ('file guarded with defined() or exit is internal', lambda D: entry(D, 'Entry file', 'inc/functions.php', 'internal')),
        ('$_GET[id] reaches mysqli query through get_item', lambda D: flow(D, '$_GET[id]', 'Raw SQL call', None, False)),
        ('$_GET[next] in header("Location: …") is a redirect', lambda D: flow(D, '$_GET[next]', 'Redirect')),
        ('$_GET[return] printed in an href attribute', lambda D: any(o[2] == 'URL attribute' for o in D['outx'])),
        ('$_POST[blob] reaches unserialize', lambda D: flow(D, '$_POST[blob]', 'Deserialisation')),
        ('session value written from request and read elsewhere', lambda D: flow(D, '$_GET[q]', 'Stored data write') and any(s[0] == 'session' and s[4] == 'r' for s in D['store'])),
        ('is_admin_user() recognised as a check', lambda D: has_guard(D, 'is_admin_user')),
    ],
    'php_includes': [
        ('local variable path resolves to parts/a.php', lambda D: any(fn(D, x[0]) == 'local_path' and x[2] >= 0 and D['files'][x[2]][0] == 'parts/a.php' and not x[5] for x in D['includes'])),
        ('both conditional include targets are retained', lambda D: {D['files'][x[2]][0] for x in D['includes'] if fn(D, x[0]) == 'conditional_path' and x[2] >= 0} == {'parts/a.php', 'parts/b.php'}),
        ('request path reaches include', lambda D: flow(D, '$_GET[page]', 'Dynamic include', 'direct_input', False)),
        ('caller input reaches require in a helper', lambda D: flow(D, '$_GET[layout]', 'Dynamic include', 'parameter_input', False)),
        ('helper return reaches include_once', lambda D: flow(D, '$_POST[template]', 'Dynamic include', 'returned_input', False)),
    ],
    'wp_plugin': [
        ('wp_ajax_nopriv_ action is public', lambda D: entry(D, 'AJAX action', 'admin-ajax.php?action=mp_lookup', 'public', 'mp_lookup')),
        ('wp_ajax_ action needs login', lambda D: entry(D, 'AJAX action', 'admin-ajax.php?action=mp_save', 'login')),
        ('REST route with __return_true is public', lambda D: entry(D, 'REST route', '/mp/v1/items/(?P<id>\\d+)', 'public', 'mp_rest_item')),
        ('$_POST[q] reaches $wpdb->get_results unsanitised', lambda D: flow(D, '$_POST[q]', 'Raw SQL call', 'mp_lookup', False)),
        ('nonce and capability checks recorded in mp_save', lambda D: has_guard(D, 'check_ajax_referer') and has_guard(D, 'current_user_can')),
        ('REST parameter passed through prepare() is not listed as SQL built from values', lambda D: not any(fn(D, s[0]) == 'mp_rest_item' for s in D['sqlx'])),
    ],
}


def main(argv):
    names = argv[1:] or sorted(CASES)
    has_php = shutil.which('php') is not None
    has_node = shutil.which('node') is not None
    has_c = all(importlib.util.find_spec(name) for name in ('pycparser', 'pcpp'))
    out_dir = tempfile.mkdtemp(prefix='codemap-tests-')
    failed = 0
    if len(argv) == 1:
        print('== regression tests')
        suite = unittest.defaultTestLoader.discover(HERE, pattern='test_*.py')
        result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
        failed += len(result.failures) + len(result.errors)
    for name in names:
        src = os.path.join(HERE, 'fixtures', name)
        needs_php = name in ('laravel_app', 'php_generic', 'php_includes', 'wp_plugin')
        if needs_php and not has_php:
            print('SKIP', name, '(php-cli not found)')
            continue
        if name == 'c_project' and not has_c:
            print('SKIP', name, '(install requirements-c.txt for C support)')
            continue
        out = os.path.join(out_dir, name + '.html')
        res = core.run(src, {'out': out, 'return_data': True})
        D = res['data']
        print('==', name, '(' + ', '.join(res['frameworks']) + ')')
        for desc, test in CASES[name]:
            try:
                ok = bool(test(D))
            except Exception as e:   # a broken test is a failure, with the reason
                ok = False
                desc += ' [' + type(e).__name__ + ': ' + str(e) + ']'
            print('  ' + ('ok  ' if ok else 'FAIL') + ' ' + desc)
            failed += not ok
        bad_checks = [c for c in res['checks'] if c[0].startswith('Known-answer') and c[1] != c[2]]
        for c in bad_checks:
            print('  FAIL', c[0])
            failed += 1
        if has_node:
            p = subprocess.run(['node', os.path.join(HERE, 'viewer_smoke.cjs'), out], capture_output=True, text=True)
            ok = p.returncode == 0
            print('  ' + ('ok  ' if ok else 'FAIL') + ' viewer smoke test')
            if not ok:
                print('\n'.join('    ' + x for x in (p.stdout + p.stderr).splitlines() if not x.startswith('OK')))
            failed += not ok
    shutil.rmtree(out_dir, ignore_errors=True)
    print('\n' + ('ALL PASSED' if not failed else str(failed) + ' FAILED'))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
