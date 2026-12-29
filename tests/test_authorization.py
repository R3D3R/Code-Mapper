"""Authorization assembly regressions using real source extraction and permission snapshots."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import authorization as AUTH, core
from codemapper.authorization_wire import pack

ROOT = Path(__file__).resolve().parents[1]


def atoms(expr):
    out = [(expr.get('op'), expr.get('value'))]
    for arg in expr.get('args', []):
        out.extend(atoms(arg))
    if 'arg' in expr:
        out.extend(atoms(expr['arg']))
    return out


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-auth-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / 'source'
        self.root.mkdir()

    def write(self, rel, text):
        target = self.root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        return target

    def scan(self, **opts):
        return core.run(str(self.root), dict(out=str(self.base / 'map.html'), return_data=True, **opts))['data']

    def test_custom_aspnet_attributes_remain_unknown_through_entry_extraction(self):
        self.write('App.csproj', '<Project Sdk="Microsoft.NET.Sdk.Web"/>')
        self.write('Controllers/Example.cs', '''
[AuthorizeAdmin]
public class BaseAdminController : Controller { }
public class ExampleController : BaseAdminController {
    [CheckPermission(Permissions.View)]
    public string List() { return "items"; }
    [AuthorizeAttribute]
    public string Standard() { return "items"; }
}
''')
        data = self.scan()
        entries = {data['F'][row['fid']][0]: row for row in data['auth']['entries'] if row['fid'] >= 0}
        custom = atoms(entries['List']['requirement'])
        self.assertNotIn(('authenticated', None), custom)
        self.assertTrue(any(op == 'unknown' and 'AuthorizeAdmin' in value for op, value in custom))
        self.assertTrue(any(op == 'unknown' and 'CheckPermission' in value for op, value in custom))
        self.assertIn(('authenticated', None), atoms(entries['Standard']['requirement']))

    def test_scanned_aspnet_policy_selection_keeps_claim_restrictions_unknown(self):
        self.write('App.csproj', '<Project Sdk="Microsoft.NET.Sdk.Web"/>')
        self.write('Program.cs', '''builder.Services.AddAuthorization(options => {
    options.DefaultPolicy = new AuthorizationPolicyBuilder().RequireClaim("team", "staff").Build();
    options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireClaim("region", "west").Build();
    options.AddPolicy("Writer", policy => policy.RequireRole("Editor"));
});
app.MapGet("/bare", () => "ok").RequireAuthorization();
app.MapGet("/fallback", () => "ok");
app.MapGet("/anonymous", () => "ok").AllowAnonymous();
app.MapGet("/named", () => "ok").RequireAuthorization("Writer");
''')
        data = self.scan()
        entries = {row['label']: row for row in data['auth']['entries'] if row['label'] in
                   ('/bare', '/fallback', '/anonymous', '/named')}
        self.assertEqual(len(entries), 4)
        self.assertIn(('unknown', 'ASP.NET custom DefaultPolicy'), atoms(entries['/bare']['requirement']))
        self.assertIn(('unknown', 'ASP.NET custom FallbackPolicy or global authorization policy'),
                      atoms(entries['/fallback']['requirement']))
        self.assertEqual(entries['/anonymous']['requirement'], {'op': 'true'})
        self.assertIn(('role', 'Editor'), atoms(entries['/named']['requirement']))
        self.assertNotIn(('unknown', 'ASP.NET custom DefaultPolicy'), atoms(entries['/named']['requirement']))

    def test_individual_plain_and_method_call_sites_survive_linking(self):
        self.write('app.py', '''def target():
    return 1
def caller(user):
    if user.has_perm("docs.edit"):
        target()
    target()
class Worker:
    def target(self):
        return 2
    def caller(self, user):
        if user.has_perm("docs.edit"):
            self.target()
        self.target()
''')
        data = self.scan()
        for caller in [i for i, f in enumerate(data['F']) if f[0] == 'caller']:
            edges = [e for e in data['auth']['edges'] if e['from'] == caller and e['kind'] == 'call']
            self.assertEqual(len(edges), 2)
            self.assertEqual(len({e['line'] for e in edges}), 2)
            guarded = [e for e in edges if ('permission', 'docs.edit') in atoms(e['requirement'])]
            self.assertEqual(len(guarded), 1)

    @unittest.skipUnless(shutil.which('node'), 'node not found')
    def test_scanned_sibling_guard_placement_in_both_path_directions(self):
        self.write('app.py', '''from flask import Flask
app = Flask(__name__)
@app.route("/x")
def route(user):
    if user.has_perm("branch"):
        if user.has_perm("edit"):
            yes_target()
    else:
        if user.has_perm("delete"):
            no_target()
    user.has_perm("ignored")
    after_target()
def yes_target(): pass
def no_target(): pass
def after_target(): pass
''')
        data = self.scan(profiles=['flask'])
        target = next(i for i, fn in enumerate(data['F']) if fn[0] == 'no_target')
        self.assertTrue(data['auth']['branches'])
        self.assertTrue(data['auth']['guardProofs'])
        script = '''const A=require('./viewer/authorization.js'), fs=require('fs');
const q=JSON.parse(fs.readFileSync(0,'utf8'));
const id=q.auth.roles.find(r=>r.id.endsWith('@authenticated')).id;
const select=r=>Object.fromEntries(r.guardPlacements.map(g=>[g.argument,g.placement]));
const forward=A.forward(q.auth,[id],{target:q.target}).paths[0];
const backward=A.backward(q.auth,q.target,[id]).paths[0];
console.log(JSON.stringify({forward:select(forward),backward:select(backward)}));'''
        process = subprocess.run(['node', '-e', script], input=json.dumps({'auth': pack(data['auth']), 'target': target}),
                                 text=True, capture_output=True, cwd=ROOT, check=True)
        placements = json.loads(process.stdout)
        expected = {'"branch"': 'on_path', '"edit"': 'another_branch',
                    '"delete"': 'on_path', '"ignored"': 'unknown'}
        self.assertEqual(placements, {'forward': expected, 'backward': expected})

    @unittest.skipUnless(shutil.which('node'), 'node not found')
    def test_scanned_opaque_control_flow_keeps_guard_placement_unknown(self):
        self.write('app.py', '''from flask import Flask
app = Flask(__name__)
@app.route("/x")
def route(user):
    try:
        if user.has_perm("edit"):
            maybe()
    except Exception:
        pass
    target()
def maybe(): pass
def target(): pass
''')
        data = self.scan(profiles=['flask'])
        target = next(i for i, fn in enumerate(data['F']) if fn[0] == 'target')
        self.assertFalse(data['auth']['guardProofs'])
        self.assertFalse(data['auth']['branches'])
        script = '''const A=require('./viewer/authorization.js'), fs=require('fs');
const q=JSON.parse(fs.readFileSync(0,'utf8'));
const id=q.auth.roles.find(r=>r.id.endsWith('@authenticated')).id;
const placement=r=>r.guardPlacements.find(g=>g.argument==='"edit"').placement;
console.log(JSON.stringify({forward:placement(A.forward(q.auth,[id],{target:q.target}).paths[0]),
 backward:placement(A.backward(q.auth,q.target,[id]).paths[0])}));'''
        process = subprocess.run(['node', '-e', script], input=json.dumps({'auth': pack(data['auth']), 'target': target}),
                                 text=True, capture_output=True, cwd=ROOT, check=True)
        self.assertEqual(json.loads(process.stdout), {'forward': 'unknown', 'backward': 'unknown'})

    def test_unknown_graph_edges_cannot_become_supported_paths(self):
        self.write('app.py', '''class Worker:
    def target(self):
        return 1
def caller(unknown):
    unknown.target()
''')
        data = self.scan()
        edges = [e for e in data['auth']['edges'] if e['kind'] == 'probable']
        self.assertTrue(edges)
        self.assertTrue(all(any(op == 'unknown' for op, _ in atoms(e['requirement'])) for e in edges))

    def test_role_snapshot_is_validated_and_sensitive_unknown_fields_rejected(self):
        snapshot = self.base / 'roles.json'
        good = {'label': 'Editor', 'scope': 'wordpress:', 'roles': ['editor'],
                'permissions': ['edit_posts'], 'authenticated': True, 'complete': True}
        snapshot.write_text(json.dumps({'version': 1, 'roles': [good]}))
        rows = AUTH.load_snapshot(str(snapshot), {'wordpress:'})
        self.assertEqual(rows[0]['source'], 'snapshot')
        self.assertEqual(rows[0]['id'], 'wordpress::Editor')
        self.assertNotIn(str(snapshot), str(rows))
        snapshot.write_text(json.dumps({'version': True, 'roles': [good]}))
        with self.assertRaisesRegex(ValueError, 'version'):
            AUTH.load_snapshot(str(snapshot), {'wordpress:'})
        for change in ({'scope': 'other:'}, {'authenticated': 'yes'}, {'complete': 'false'},
                       {'permissions': 'edit_posts'}, {'password': 'should-not-be-embedded'}):
            with self.subTest(change=change):
                snapshot.write_text(json.dumps({'version': 1, 'roles': [dict(good, **change)]}))
                with self.assertRaises(ValueError):
                    AUTH.load_snapshot(str(snapshot), {'wordpress:'})

    def test_snapshot_size_and_duplicate_ids_are_bounded(self):
        snapshot = self.base / 'roles.json'
        row = {'id': 'php::reader', 'scope': 'php:', 'label': 'Reader'}
        snapshot.write_text(json.dumps({'version': 1, 'roles': [row, row]}))
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            AUTH.load_snapshot(str(snapshot), {'php:'})
        with mock.patch.object(AUTH, 'MAX_SNAPSHOT_BYTES', 8):
            with self.assertRaisesRegex(ValueError, 'exceeds'):
                AUTH.load_snapshot(str(snapshot), {'php:'})

    def test_nonfinite_role_facts_and_requirement_values_are_rejected(self):
        snapshot = self.base / 'roles.json'
        for token in ('NaN', 'Infinity', '-Infinity'):
            with self.subTest(token=token):
                snapshot.write_text('{"version":1,"roles":[{"scope":"php:","label":"Reader",'
                                    '"context":{"quota":' + token + '}}]}')
                with self.assertRaisesRegex(ValueError, 'non-finite'):
                    AUTH.load_snapshot(str(snapshot), {'php:'})
        for key in ('claims', 'context'):
            with self.subTest(key=key):
                row = {'scope': 'php:', 'label': 'Reader', key: {'quota': [float('nan')]}}
                with self.assertRaisesRegex(ValueError, 'fact list'):
                    AUTH.imported_role(row, {'php:'}, source='profile')
        with self.assertRaisesRegex(ValueError, 'scalar value'):
            AUTH.validate_expression({'op': 'claim', 'value': 'quota', 'equals': float('inf')})

    def test_expression_validation_preserves_boolean_structure(self):
        expr = {'op': 'all', 'args': [{'op': 'authenticated'}, {'op': 'any', 'args': [
            {'op': 'permission', 'value': 'edit_any'}, {'op': 'all', 'args': [
                {'op': 'permission', 'value': 'edit_own'}, {'op': 'context', 'value': 'owns_resource'}]}]}]}
        self.assertEqual(AUTH.validate_expression(expr), expr)
        comparison = {'op': 'claim', 'value': 'department', 'equals': 'IT'}
        self.assertEqual(AUTH.validate_expression(comparison), comparison)
        for invalid in ({'op': 'eval', 'value': 'x'}, {'op': 'not'}, {'op': 'any', 'args': []},
                        {'op': 'permission', 'value': 'edit', 'unless': 'owner'},
                        {'op': 'context', 'value': 'owner', 'equals': {'invalid': True}}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                AUTH.validate_expression(invalid)

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_configured_roles_and_snapshot_replacement_do_not_union_grants(self):
        self.write('index.php', '<?php echo $_GET["message"];')
        profile = self.base / 'extra.json'
        profile.write_text(json.dumps({'language': 'php', 'authorization_roles': [{
            'label': 'Editor', 'roles': ['editor'], 'permissions': ['edit', 'delete'],
            'authenticated': True, 'complete': True}], 'authorization_entries': [{
                'file': 'index.php', 'requirement': {'op': 'permission', 'value': 'edit'}}]}))
        data = self.scan(extra_profiles=[str(profile)])
        original = next(r for r in data['auth']['roles'] if r['label'] == 'Editor')
        self.assertEqual(original['source'], 'profile')
        snapshot = self.base / 'roles.json'
        snapshot.write_text(json.dumps({'version': 1, 'roles': [dict(original, permissions=['edit'])]}))
        updated = self.scan(extra_profiles=[str(profile)], roles=str(snapshot))
        role = next(r for r in updated['auth']['roles'] if r['id'] == original['id'])
        self.assertEqual(role['permissions'], ['edit'])
        self.assertEqual(role['source'], 'snapshot')
        self.assertTrue(any(e['requirement'] == {'op': 'permission', 'value': 'edit'} for e in updated['auth']['entries']))

    def test_cli_snapshot_and_offline_engine_embedding(self):
        self.write('app.py', 'from flask import Flask\napp = Flask(__name__)\n@app.route("/hello")\ndef hello():\n    return "hello"\n')
        data = self.scan()
        scope = data['auth']['entries'][0]['scope']
        snapshot = self.base / 'roles.json'
        snapshot.write_text(json.dumps({'version': 1, 'roles': [{
            'scope': scope, 'label': 'Review user', 'authenticated': True, 'permissions': ['view']}]}))
        proc = subprocess.run([sys.executable, str(ROOT / 'codemap.py'), str(self.root), '--roles',
                               str(snapshot), '-o', str(self.base / 'cli.html'), '-q'], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        html = (self.base / 'cli.html').read_text()
        self.assertIn('CodeMapperAuth', html)
        self.assertIn('Review user', html)
        self.assertNotIn('/*__AUTH_ENGINE__*/', html)
        self.assertNotIn(str(self.root), html)
        self.assertNotIn('<script src=', html)

    def test_configured_entry_selectors_cannot_silently_drop_constraints(self):
        self.write('app.py', 'from flask import Flask\napp = Flask(__name__)\n@app.get("/hello")\ndef hello():\n    return "hello"\n')
        profile = self.base / 'extra.json'
        for selectors in ({'label': '/hello', 'methods': ['GET']},
                          {'label': '/hello', 'method': ['GET']}, {'label': '/hello', 'file': ''}):
            with self.subTest(selectors=selectors):
                profile.write_text(json.dumps({'language': 'py', 'authorization_entries': [
                    dict(selectors, requirement={'op': 'true'})]}))
                with self.assertRaisesRegex(SystemExit, 'selector'):
                    self.scan(extra_profiles=[str(profile)])

    def test_scanned_template_marker_is_preserved_as_data(self):
        self.write('app.py', 'from flask import Flask\napp = Flask(__name__)\n@app.get("/*__AUTH_ENGINE__*/")\ndef hello():\n    return "hello"\n')
        data = self.scan()
        html = (self.base / 'map.html').read_text()
        embedded = html.split('<script type="application/json" id="data">', 1)[1].split('</script>', 1)[0]
        self.assertEqual(json.loads(embedded), dict(data, auth=pack(data['auth'])))

    def test_edge_limit_is_reported_instead_of_silent_negative(self):
        self.write('app.py', 'def a():\n    b()\n    c()\ndef b():\n    pass\ndef c():\n    pass\n')
        with mock.patch.object(AUTH, 'MAX_EDGES', 1):
            data = self.scan()
        self.assertEqual(len(data['auth']['edges']), 1)
        self.assertTrue(any('edge limit' in s for s in data['auth']['limitations']))

    @unittest.skipUnless(shutil.which('node'), 'node not found')
    def test_real_source_forward_and_backward_keep_longer_permitted_path(self):
        self.write('app.py', '''from flask import Flask, request
app = Flask(__name__)
@app.get('/demo')
def entry():
    if current_user.has_perm('restricted'):
        destination()
    helper()
    return 'done'
def helper():
    destination()
def destination():
    return open(request.args['path'], 'w')
''')
        extra = self.base / 'extra.json'
        extra.write_text(json.dumps({'language': 'py', 'authorization_roles': [{
            'label': 'Reader', 'roles': ['reader'], 'permissions': [], 'denied': ['restricted'],
            'authenticated': True, 'complete': True}], 'authorization_entries': [{
                'label': '/demo', 'requirement': {'op': 'authenticated'}}]}))
        data = self.scan(extra_profiles=[str(extra)])
        ident = next(r['id'] for r in data['auth']['roles'] if r['label'] == 'Reader')
        target = next(i for i, f in enumerate(data['F']) if f[0] == 'destination')
        payload = {'auth': data['auth'], 'id': ident, 'target': target}
        script = """const fs=require('fs'), A=require('./viewer/authorization.js');
const p=JSON.parse(fs.readFileSync(0,'utf8'));
console.log(JSON.stringify({forward:A.forward(p.auth,[p.id],{target:p.target}),
backward:A.backward(p.auth,p.target,[p.id],{})}));"""
        proc = subprocess.run(['node', '-e', script], input=json.dumps(payload), cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        for direction in ('forward', 'backward'):
            paths = result[direction]['paths']
            self.assertTrue(any(p['status'] == 'allowed' and len(p['edges']) == 2 for p in paths), paths)
            self.assertTrue(any(p['status'] == 'denied' and len(p['edges']) == 1 for p in paths), paths)
            self.assertFalse(any(p['status'] == 'allowed' and len(p['edges']) == 1 for p in paths), paths)

    @unittest.skipUnless(shutil.which('node'), 'node not found')
    def test_authorization_search_engine(self):
        proc = subprocess.run(['node', str(ROOT / 'tests' / 'authorization_search.cjs')], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == '__main__':
    unittest.main()
