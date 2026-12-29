"""Authorization guards must control the target branch, not merely appear nearby."""
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import auth_guards
from codemapper.auth_guards import analyze, combine, Predicates, TRUE
from codemapper.extractors import csharp


def at(result, line, fid=0):
    return combine('all', *(row['condition'] for row in result['regions'].get(str(fid), [])
                            if row['start'] <= line <= row['end']))


class AuthorizationGuardTests(unittest.TestCase):
    def scan(self, source, language='php', profile=None, functions=None):
        path = 'source.' + {'php': 'php', 'py': 'py', 'cs': 'cs', 'asp': 'asp', 'c': 'c'}[language]
        lines = source.count('\n') + 1
        functions = functions or [['run', 0, 1, lines, -1]]
        B = SimpleNamespace(root='/synthetic', files=[[path, '', lines, language]],
                            source_paths={path}, profiles={language: profile or {}},
                            authorization_source_reader=lambda rel, limit: source[:limit],
                            m=SimpleNamespace(F=functions))
        return analyze(B)

    def test_php_early_denial_gates_later_call(self):
        result = self.scan('''<?php function run() {
if (!current_user_can('edit_posts')) {
    return;
}
save_post();
}''')
        self.assertEqual(at(result, 5), {'op': 'permission', 'value': 'edit_posts'})
        self.assertEqual(result['regions']['0'][-1]['evidence'][0]['line'], 2)

    def test_php_positive_branch_does_not_gate_sibling(self):
        result = self.scan('''<?php function run() {
if (current_user_can('edit_posts')) {
    inside();
}
outside();
}''')
        self.assertEqual(at(result, 3), {'op': 'permission', 'value': 'edit_posts'})
        self.assertEqual(at(result, 5), TRUE)

    def test_explicit_sibling_spans_and_single_guard_proofs(self):
        result = self.scan('''<?php function run() {
if (current_user_can('branch')) {
    if (current_user_can('edit')) { inside(); }
} else {
    if (current_user_can('delete')) { alternate(); }
}
outside();
}''')
        sibling = result['branches']['0'][0]
        self.assertEqual(sibling['line'], 2)
        self.assertLess(sibling['yes'][1], sibling['no'][0])
        self.assertTrue(sibling['yes'][0] <= 3 <= sibling['yes'][1])
        self.assertTrue(sibling['no'][0] <= 5 <= sibling['no'][1])
        self.assertEqual([row['start'] for row in result['guard_proofs']['0']], [2, 3, 5])
        no_else = self.scan('''<?php function run() {
if (current_user_can('edit')) { inside(); }
outside();
}''')
        self.assertFalse(no_else['branches'].get('0'))
        jumped = self.scan('''<?php function run() {
if (current_user_can('edit')) { inside(); }
else { alternate(); }
goto finish;
finish: outside();
}''')
        self.assertFalse(jumped['branches'].get('0'))
        self.assertFalse(jumped['guard_proofs'].get('0'))

    def test_ignored_and_late_checks_do_not_protect_target(self):
        result = self.scan('''<?php function run() {
current_user_can('edit_posts');
save_post();
if (!current_user_can('edit_posts')) { return; }
}''')
        self.assertEqual(at(result, 3), TRUE)

    def test_same_line_call_positions_remain_unknown(self):
        result = self.scan("<?php function run() { if (!current_user_can('edit_posts')) return; save_post(); }")
        self.assertEqual(at(result, 1)['op'], 'unknown')

    def test_and_or_and_else_polarity_are_preserved(self):
        result = self.scan('''<?php function run() {
if (current_user_can('edit_posts') && (current_user_can('upload_files') || current_user_can('manage_options'))) {
    selected();
} else {
    rejected();
}
}''')
        condition = at(result, 3)
        self.assertEqual(condition['op'], 'all')
        self.assertEqual(condition['args'][1]['op'], 'any')
        self.assertEqual(at(result, 5), {'op': 'not', 'arg': condition})

    def test_both_terminating_branches_make_later_code_unreachable(self):
        result = self.scan('''<?php function run() {
if (current_user_can('edit_posts')) {
    return;
} else {
    throw new Exception();
}
unreachable();
}''')
        self.assertEqual(at(result, 7), {'op': 'false'})

    def test_strings_comments_and_heredocs_do_not_create_checks(self):
        result = self.scan('''<?php function run() {
// if (!current_user_can('edit_posts')) return;
$s = "if (!current_user_can('edit_posts')) return;";
$text = <<<'TEXT'
if (!current_user_can('edit_posts')) return;
TEXT;
save_post();
}''')
        self.assertEqual(at(result, 7), TRUE)

    def test_standalone_fail_closed_guard_is_distinct_from_predicate(self):
        result = self.scan('''<?php function run() {
require_login();
save_post();
}''')
        self.assertEqual(at(result, 3), {'op': 'authenticated'})

    def test_resource_permission_is_conditional_not_primitive_grant(self):
        result = self.scan('''<?php function run() {
if (!current_user_can('edit_post', $post_id)) { return; }
save_post();
}''')
        self.assertEqual(at(result, 3)['op'], 'context')

    def test_caught_authorization_failure_does_not_become_a_guaranteed_gate(self):
        result = self.scan('''<?php function run() {
try { require_login(); } catch (Exception $e) { }
save_post();
}''')
        self.assertIn('unknown', str(at(result, 3)))
        self.assertNotEqual(at(result, 3), {'op': 'authenticated'})

    def test_python_early_raise_and_boolean_property(self):
        result = self.scan('''def run(request):
    if not request.user.is_authenticated:
        raise PermissionError()
    save_post()
''', 'py')
        self.assertEqual(at(result, 4), {'op': 'authenticated'})

    def test_python_permission_if_else_and_ignored_result(self):
        result = self.scan('''def run(request):
    request.user.has_perm("app.change_post")
    outside()
    if request.user.has_perm("app.change_post"):
        inside()
    else:
        alternative()
''', 'py')
        permission = {'op': 'permission', 'value': 'app.change_post'}
        self.assertEqual(at(result, 3), TRUE)
        self.assertEqual(at(result, 5), permission)
        self.assertEqual(at(result, 7), {'op': 'not', 'arg': permission})

    def test_csharp_roles_and_authentication(self):
        result = self.scan('''void Run() {
if (!User.Identity.IsAuthenticated || !User.IsInRole("Editor")) {
    return;
}
Save();
}''', 'cs')
        expected = {'op': 'not', 'arg': {'op': 'any', 'args': [
            {'op': 'not', 'arg': {'op': 'authenticated'}},
            {'op': 'not', 'arg': {'op': 'role', 'value': 'Editor'}}]}}
        self.assertEqual(at(result, 5), expected)

    def test_asp_multiline_denial(self):
        result = self.scan('''<%
Sub Run()
If Not User.IsInRole("Editor") Then
    Response.End
End If
SavePost()
End Sub
%>''', 'asp')
        self.assertEqual(at(result, 6), {'op': 'role', 'value': 'Editor'})

    def test_c_requires_explicit_custom_guard_semantics(self):
        source = '''void run(void) {
if (!can_edit("documents")) { return; }
save();
}'''
        unknown_result = self.scan(source, 'c')
        self.assertIn('unknown', str(at(unknown_result, 3)))
        configured = self.scan(source, 'c', {'authorization_guards': {'can_edit': {'op': 'permission', 'arg': 0}}})
        self.assertEqual(at(configured, 3), {'op': 'permission', 'value': 'documents'})

    def test_custom_fail_closed_call(self):
        result = self.scan('''void run(void) {
require_access("documents");
save();
}''', 'c', {'authorization_guards': {'require_access': {'op': 'permission', 'arg': 0, 'enforce': True}}})
        self.assertEqual(at(result, 3), {'op': 'permission', 'value': 'documents'})

    def test_helper_return_is_applied_only_when_its_result_controls_branch(self):
        result = self.scan('''<?php
function allowed() { return current_user_can('edit_posts'); }
function run() {
    allowed();
    unguarded();
    if (!allowed()) { return; }
    guarded();
}
''', functions=[['allowed', 0, 2, 2, -1], ['run', 0, 3, 8, -1]])
        self.assertEqual(result['returns']['0'], {'op': 'permission', 'value': 'edit_posts'})
        self.assertEqual(at(result, 5, 1), TRUE)
        self.assertEqual(at(result, 7, 1), {'op': 'permission', 'value': 'edit_posts'})

    def test_boolean_callback_return_preserves_branches(self):
        result = self.scan('''<?php function run() {
if (!is_user_logged_in()) { return false; }
return current_user_can('edit_posts');
}''')
        summary = result['returns']['0']
        self.assertEqual(summary, {'op': 'all', 'args': [
            {'op': 'authenticated'}, {'op': 'permission', 'value': 'edit_posts'}]})

    def test_returned_text_or_variable_does_not_invent_authentication(self):
        for expression in ('"request.user.is_authenticated"', 'some_boolean'):
            with self.subTest(expression=expression):
                result = self.scan('def run():\n    return ' + expression + '\n', 'py')
                self.assertEqual(result['returns']['0']['op'], 'unknown')

    def test_helper_in_another_file_does_not_supply_predicate_semantics(self):
        sources = {'helper.php': '<?php function allowed() { return true; }',
                   'caller.php': '<?php function run() {\nif (!allowed()) { return; }\nsave();\n}'}
        B = SimpleNamespace(root='/synthetic', files=[['helper.php', '', 1, 'php'], ['caller.php', '', 4, 'php']],
                            source_paths=set(sources), profiles={'php': {}},
                            authorization_source_reader=lambda rel, limit: sources[rel][:limit],
                            m=SimpleNamespace(F=[['allowed', 0, 1, 1, -1], ['run', 1, 1, 4, -1]]))
        self.assertIn('unknown', str(at(analyze(B), 3, 1)))

    def test_helper_in_another_class_does_not_supply_predicate_semantics(self):
        result = self.scan('''class First:
    def allowed(self):
        return True
class Second:
    def run(self):
        if not self.allowed():
            return
        save()
''', 'py', functions=[['allowed', 0, 2, 3, 0], ['run', 0, 5, 8, 1]])
        self.assertIn('unknown', str(at(result, 8, 1)))

    def test_c_helper_resolution_is_case_sensitive(self):
        result = self.scan('''int Allowed(void) { return 1; }
void run(void) {
if (!allowed()) { return; }
save();
}''', 'c', functions=[['Allowed', 0, 1, 1, -1], ['run', 0, 2, 5, -1]])
        self.assertIn('unknown', str(at(result, 4, 1)))

    def test_opencart_permission_keeps_action_and_route(self):
        predicate = Predicates({'cap_guards': {'haspermission': 1}}, 'php')
        expr = predicate.expression(csharp.lex("$this->user->hasPermission('modify', 'catalog/product')"))
        self.assertEqual(expr, {'op': 'permission', 'value': 'modify:catalog/product'})

    def test_unrecognized_branch_syntax_is_visible_as_incomplete(self):
        result = self.scan("<?php function run() { if (current_user_can('edit_posts')): save(); endif; }")
        self.assertTrue(result['limitations'])
        self.assertEqual(at(result, 1)['op'], 'unknown')

    def test_php_top_level_guards_skip_markup_and_function_bodies(self):
        source = '''<p>if (!current_user_can('fake')) return;</p>
<?php
function private_helper() {
    require_login();
}
if (!current_user_can('edit_posts')) { exit; }
save_post();
?>
'''
        result = self.scan(source, functions=[['(top-level)', 0, 1, 9, -1], ['private_helper', 0, 3, 5, -1]])
        self.assertEqual(at(result, 7), {'op': 'permission', 'value': 'edit_posts'})

    def test_asp_top_level_does_not_inherit_subroutine_checks(self):
        source = '''<%
Sub PrivateHelper()
If Not User.IsInRole("Editor") Then
Response.End
End If
End Sub
SavePost()
%>'''
        result = self.scan(source, 'asp', functions=[['(top-level)', 0, 1, 8, -1], ['PrivateHelper', 0, 2, 6, -1]])
        self.assertEqual(at(result, 7), TRUE)

    def test_goto_does_not_invent_unreachability(self):
        result = self.scan('''void run(void) {
goto finish;
finish: save();
}''', 'c')
        self.assertIn('unknown', str(at(result, 3)))
        self.assertNotEqual(at(result, 3), {'op': 'false'})

    def test_source_limit_is_checked_on_bounded_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'source.py'
            path.write_text('def run():\n    save()\n')
            B = SimpleNamespace(root=directory, files=[['source.py', '', 2, 'py']],
                                source_paths={'source.py'}, profiles={'py': {}},
                                m=SimpleNamespace(F=[['run', 0, 1, 2, -1]]))
            with mock.patch.object(auth_guards, 'MAX_SOURCE', 8):
                result = analyze(B)
            self.assertTrue(any('size limit' in text for text in result['limitations']))
            self.assertEqual(at(result, 2)['op'], 'unknown')

    def test_symlink_source_is_not_reopened(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'source'
            root.mkdir()
            outside = Path(directory) / 'outside.py'
            outside.write_text('def run():\n    require_login()\n    save()\n')
            (root / 'link.py').symlink_to(outside)
            B = SimpleNamespace(root=str(root), files=[['link.py', '', 3, 'py']],
                                source_paths={'link.py'}, profiles={'py': {}},
                                m=SimpleNamespace(F=[['run', 0, 1, 3, -1]]))
            result = analyze(B)
            self.assertTrue(any('retained regular files' in text for text in result['limitations']))
            self.assertNotIn('require_login', str(result))

    def test_another_principals_checks_do_not_use_selected_actor_facts(self):
        for expression, language in (('other_user.has_perm("docs.edit")', 'py'),
                                     ('other.IsInRole("Editor")', 'cs'),
                                     ('other.is_authenticated', 'py'),
                                     ("user_can($target_user, 'edit_posts')", 'php')):
            with self.subTest(expression=expression):
                result = Predicates({}, language).expression(csharp.lex(expression))
                self.assertIn(result['op'], ('context', 'unknown'))

    def test_staff_and_superuser_attributes_preserve_subject(self):
        for attribute in ('is_staff', 'is_superuser'):
            predicate = Predicates({}, 'py')
            current = predicate.expression(csharp.lex('request.user.' + attribute))
            other = predicate.expression(csharp.lex('other_user.' + attribute))
            self.assertEqual(current, {'op': 'context', 'value': attribute})
            self.assertNotEqual(other, current)
            self.assertIn('another or unresolved principal', other['value'])

    def test_explicit_subject_assumption_can_be_configured(self):
        predicate = Predicates({'authorization_guards': {'actor.has_perm': {'op': 'permission', 'arg': 0}}}, 'py')
        self.assertEqual(predicate.expression(csharp.lex('actor.has_perm("docs.edit")')),
                         {'op': 'permission', 'value': 'docs.edit'})

    def integration(self, sources):
        from codemapper import core
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / 'source'
        root.mkdir()
        for rel, text in sources.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return core.run(str(root), {'out': str(Path(temporary.name) / 'map.html'), 'return_data': True})['data']

    def requirement(self, data, caller, target):
        ids = {row[0]: fid for fid, row in enumerate(data['F']) if row[0] != '(top-level)'}
        return next(edge['requirement'] for edge in data['auth']['edges']
                    if edge['from'] == ids[caller] and edge['to'] == ids[target])

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_php_bodyless_declarations_preserve_concrete_guards_and_unknown_calls(self):
        data = self.integration({'index.php': '''<?php
interface Gate {
    public function allowed(): bool;
}
abstract class Base {
    abstract
    public function allowed(): bool;
    public function guarded() {
        if (!current_user_can('admin')) return;
        target();
    }
    public function caller() {
        $this->allowed();
        target();
    }
    public function predicate_caller() {
        if ($this->allowed()) {
            target();
        }
    }
}
trait MoreGates {
    abstract protected function another(): bool;
}
function target() {}
'''})
        self.assertFalse(any('coverage incomplete' in text for text in data['auth']['limitations']))
        self.assertEqual(self.requirement(data, 'guarded', 'target'), {'op': 'permission', 'value': 'admin'})
        for caller in ('caller', 'predicate_caller'):
            condition = self.requirement(data, caller, 'target')
            self.assertIn('Authorization implementation is not present', json.dumps(condition))
            self.assertNotEqual(condition, TRUE)
        for fid, fn in enumerate(data['F']):
            if fn[0] in ('allowed', 'another'):
                self.assertNotIn(str(fid), data['auth']['regions'])

    def test_csharp_bodyless_declarations_preserve_concrete_guards_and_unknown_calls(self):
        data = self.integration({'Base.cs': '''interface Gate {
    bool Allowed();
}
abstract class Base {
    public abstract
    bool Allowed();
    public void Guarded() {
        if (!User.IsInRole("Admin")) return;
        Target();
    }
    public void Caller() {
        Allowed();
        Target();
    }
    public void PredicateCaller() {
        if (Allowed()) {
            Target();
        }
    }
    private void Target() {}
}
'''})
        self.assertFalse(any('coverage incomplete' in text for text in data['auth']['limitations']))
        self.assertEqual(self.requirement(data, 'Guarded', 'Target'), {'op': 'role', 'value': 'Admin'})
        for caller in ('Caller', 'PredicateCaller'):
            condition = self.requirement(data, caller, 'Target')
            self.assertIn('Authorization implementation is not present', json.dumps(condition))
            self.assertNotEqual(condition, TRUE)
        for fid, fn in enumerate(data['F']):
            if fn[0] == 'Allowed':
                self.assertNotIn(str(fid), data['auth']['regions'])

    def test_missing_body_is_not_mistaken_for_a_valid_declaration(self):
        cases = [('cs', 'class Base {\n public bool Allowed();\n}\n'),
                 ('cs', 'interface Gate {\n bool Allowed()\n}\n'),
                 ('cs', 'abstract class Base {\n public abstract bool Allowed()\n}\n')]
        if shutil.which('php'):
            cases += [('php', '<?php class Base {\n public function allowed();\n}\n'),
                      ('php', '<?php interface Gate {\n public function allowed()\n}\n'),
                      ('php', '<?php abstract class Base {\n abstract public function allowed()\n}\n')]
        for language, source in cases:
            with self.subTest(language=language, source=source):
                # Supply malformed function records too: an extractor may omit these.
                path = 'source.' + language
                name = 'allowed' if language == 'php' else 'Allowed'
                kind = 'interface' if 'interface' in source else 'class'
                B = SimpleNamespace(root='/synthetic', files=[[path, '', 3, language]], source_paths={path},
                                    profiles={language: {}}, authorization_source_reader=lambda rel, limit: source[:limit],
                                    m=SimpleNamespace(F=[[name, 0, 2, 2, 0]],
                                                      classes=[[kind, 'Gate' if kind == 'interface' else 'Base', 0, 1, 3]],
                                                      VIS=['abstract public' if 'abstract' in source else 'public']))
                result = analyze(B)
                self.assertTrue(any('coverage incomplete' in text for text in result['limitations']))
                self.assertEqual(at(result, 2)['op'], 'unknown')

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_real_php_local_fail_closed_wrapper_protects_later_call(self):
        data = self.integration({'index.php': '''<?php
function require_edit() {
    if (!current_user_can('edit_posts')) { throw new Exception(); }
}
function target() {}
function caller() {
    require_edit();
    target();
}
'''})
        self.assertEqual(self.requirement(data, 'caller', 'target'), {'op': 'permission', 'value': 'edit_posts'})

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_real_php_return_from_wrapper_does_not_protect_caller(self):
        data = self.integration({'index.php': '''<?php
function check_edit() {
    if (!current_user_can('edit_posts')) { return; }
}
function target() {}
function caller() {
    check_edit();
    target();
}
'''})
        self.assertEqual(self.requirement(data, 'caller', 'target'), TRUE)

    @unittest.skipUnless(shutil.which('php'), 'php-cli not found')
    def test_real_php_auth_include_affects_subsequent_caller_paths(self):
        for stop in ('die;', 'return;'):
            with self.subTest(stop=stop):
                data = self.integration({
                    'auth.php': "<?php\nif (!current_user_can('edit_posts')) { " + stop + ' }\n',
                    'index.php': '''<?php
function target() {}
function caller() {
    require 'auth.php';
    target();
}
'''})
                expected = {'op': 'permission', 'value': 'edit_posts'} if stop == 'die;' else TRUE
                self.assertEqual(self.requirement(data, 'caller', 'target'), expected)

    def test_real_python_crossfile_enforcer_stays_unknown_after_call(self):
        data = self.integration({
            'guards.py': '''def check_access(user):
    if not user.has_perm("admin"):
        raise PermissionError()
''',
            'app.py': '''from guards import check_access
def target():
    pass
def caller(user):
    check_access(user)
    target()
''',
        })
        self.assertIn('unknown', str(self.requirement(data, 'caller', 'target')))

    def test_enforcer_chain_beyond_fixed_point_limit_remains_unknown(self):
        lines = ['def require_gate(user):', '    if not user.has_perm("admin"):', '        raise PermissionError()']
        for number in range(8):
            lines += ['def guard_' + str(number) + '(user):',
                      '    ' + ('require_gate' if number == 0 else 'guard_' + str(number - 1)) + '(user)']
        lines += ['def target():', '    pass', 'def caller(user):', '    guard_7(user)', '    target()']
        data = self.integration({'app.py': '\n'.join(lines) + '\n'})
        self.assertIn('unknown', str(self.requirement(data, 'caller', 'target')))

    def test_assignment_rhs_enforcer_affects_later_call(self):
        data = self.integration({'app.py': '''def check_access(user):
    if not user.has_perm("admin"):
        raise PermissionError()
    return True
def target():
    pass
def caller(user):
    accepted = check_access(user)
    target()
'''})
        self.assertNotEqual(self.requirement(data, 'caller', 'target'), TRUE)

    def test_short_circuit_enforcer_is_unknown_not_unconditional_permission(self):
        data = self.integration({'app.py': '''def check_access(user):
    if not user.has_perm("admin"):
        raise PermissionError()
    return True
def target():
    pass
def caller(user, skip):
    if skip or check_access(user):
        pass
    target()
'''})
        self.assertIn('unknown', str(self.requirement(data, 'caller', 'target')))

    def test_enforcer_nested_in_call_arguments_is_not_ignored(self):
        data = self.integration({'app.py': '''def check_access(user):
    if not user.has_perm("admin"):
        raise PermissionError()
    return True
def target():
    pass
def caller(user):
    print(check_access(user))
    target()
'''})
        self.assertIn('unknown', str(self.requirement(data, 'caller', 'target')))

    @unittest.skipUnless(shutil.which('node'), 'node not found')
    def test_helper_actual_subject_binding_in_forward_and_backward_searches(self):
        helpers = {
            'enforcer': ('def guard(user):\n    if not user.has_perm("admin"):\n        raise PermissionError()\n',
                         '    guard(SUBJECT)\n    target()\n'),
            'predicate': ('def guard(user):\n    return user.has_perm("admin")\n',
                          '    if guard(SUBJECT):\n        target()\n'),
            'staff': ('def guard(user):\n    return user.is_staff\n',
                      '    if guard(SUBJECT):\n        target()\n'),
        }
        root = Path(__file__).resolve().parents[1]
        script = """const fs=require('fs'), A=require('./viewer/authorization.js');
const p=JSON.parse(fs.readFileSync(0,'utf8'));
console.log(JSON.stringify({forward:A.forward(p.auth,[p.role],{target:p.target}),
backward:A.backward(p.auth,p.target,[p.role],{})}));"""
        for kind, (helper, calls) in helpers.items():
            for subject in ('other_user', 'current_user'):
                with self.subTest(kind=kind, subject=subject):
                    source = ('from flask import Flask\nfrom flask_login import current_user\napp = Flask(__name__)\n' +
                              helper + 'def target():\n    pass\n@app.get("/demo")\ndef entry(other_user):\n' +
                              calls.replace('SUBJECT', subject))
                    data = self.integration({'app.py': source})
                    target = next(i for i, row in enumerate(data['F']) if row[0] == 'target')
                    entry = next(i for i, row in enumerate(data['F']) if row[0] == 'entry')
                    auth = data['auth']
                    auth['entries'] = [row for row in auth['entries'] if row['fid'] == entry]
                    self.assertTrue(auth['entries'])
                    scope = auth['entries'][0]['scope']
                    for row in auth['entries']:
                        row['requirement'] = {'op': 'true'}
                    role = scope + ':subject-test'
                    auth['roles'].append({'id': role, 'scope': scope, 'label': 'Admin', 'roles': ['Admin'],
                                          'permissions': ['admin'], 'denied': [], 'authenticated': True,
                                          'complete': True, 'source': 'snapshot', 'context': {'is_staff': True}})
                    proc = subprocess.run(['node', '-e', script], cwd=root, capture_output=True, text=True,
                                          input=json.dumps({'auth': auth, 'target': target, 'role': role}))
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    for direction in json.loads(proc.stdout).values():
                        paths = direction['paths']
                        self.assertTrue(paths)
                        allowed = [path for path in paths if path['status'] == 'allowed']
                        if subject == 'other_user':
                            self.assertFalse(allowed, paths)
                        else:
                            self.assertTrue(allowed, paths)

    def test_boolean_comparison_and_ignored_string_literal(self):
        predicate = Predicates({}, 'php')
        expected = {'op': 'permission', 'value': 'edit_posts'}
        self.assertEqual(predicate.expression(csharp.lex("current_user_can('edit_posts') === true")), expected)
        self.assertEqual(predicate.expression(csharp.lex("current_user_can('edit_posts') !== false")), expected)
        self.assertEqual(predicate.expression(csharp.lex('"current_user_can"'))['op'], 'unknown')

    def test_rejoining_branches_keep_output_linear_and_evidence_relevant(self):
        sizes = []
        for count in (100, 400):
            source = ("<?php function run() {\nif (!current_user_can('edit_posts')) return;\n" +
                      ''.join(f'if ($item_{i}) {{\n process_item();\n}}\n' for i in range(count)) +
                      'save_post();\n}')
            result = self.scan(source)
            sizes.append(len(json.dumps(result)))
            self.assertEqual(at(result, 3 * count + 3), {'op': 'permission', 'value': 'edit_posts'})
            rows = result['regions']['0']
            self.assertLessEqual(max(len(row['evidence']) for row in rows), 2)
            self.assertEqual([item['line'] for item in rows[-1]['evidence']], [2])
        self.assertLess(sizes[1], sizes[0] * 4.1)
        self.assertLess(sizes[1], 300000)

    def test_evidence_limit_preserves_every_access_condition(self):
        count = auth_guards.MAX_EVIDENCE * 2
        source = ("<?php function run() {\n" +
                  ''.join(f"if (!current_user_can('cap_{i}')) return;\n" for i in range(count)) +
                  'save_post();\n}')
        result = self.scan(source)
        condition = at(result, count + 2)
        self.assertEqual(condition, {'op': 'all', 'args': [
            {'op': 'permission', 'value': f'cap_{i}'} for i in range(count)]})
        rows = result['regions']['0']
        self.assertLessEqual(max(len(row['evidence']) for row in rows), auth_guards.MAX_EVIDENCE)
        self.assertIn('conditions retained', rows[-1]['evidence'][-1]['detail'])
        self.assertTrue(any('evidence abbreviated' in item for item in result['limitations']))

    def test_large_conditions_stay_bounded_and_unknowns_remain_distinct(self):
        first = {'op': 'permission', 'value': 'a' * (auth_guards.MAX_EXPRESSION_TEXT + 1)}
        second = {'op': 'permission', 'value': 'b' * (auth_guards.MAX_EXPRESSION_TEXT + 1)}
        left, right = (combine('all', TRUE, value) for value in (first, second))
        self.assertEqual(left['op'], 'unknown')
        self.assertEqual(right['op'], 'unknown')
        self.assertNotEqual(left, right)
        self.assertEqual(combine('all', left, auth_guards.negate(right))['op'], 'all')
        self.assertEqual(auth_guards.negate(first)['op'], 'unknown')
        source = ("<?php function run() {\n" +
                  ''.join(f"if (!current_user_can('cap_{i}')) return;\n" for i in range(300)) +
                  'save_post();\n}')
        result = self.scan(source)
        final = at(result, 302)
        self.assertIn('Authorization condition expansion limit reached', json.dumps(final))
        self.assertNotEqual(final, TRUE)
        for row in result['regions']['0']:
            self.assertLessEqual(json.dumps(row['condition']).count('"op"'), auth_guards.MAX_EXPRESSION)
            self.assertLess(len(json.dumps(row['condition'])), 8000)
            self.assertLessEqual(len(row['evidence']), auth_guards.MAX_EVIDENCE)


if __name__ == '__main__':
    unittest.main()
