"""Framework authorization declarations are read as data, never executed."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import profile as PR
from codemapper.role_adapters import Collector, FRAMEWORKS, collect


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-role-adapters-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def build(self, framework, sources, attrs=(), gate='', level='perm', route=None, prefix='', roles=()):
        for path, text in sources.items():
            target = self.root / (prefix + path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        language = FRAMEWORKS[framework]
        paths = [prefix + path for path in sources]
        extension = {'php': '.php', 'py': '.py', 'cs': '.cs'}[language]
        first = next((p for p in paths if p.endswith(extension)), paths[0])
        paths = [first] + [p for p in paths if p != first]
        files = [[p, '', 1, language] for p in paths]
        model = SimpleNamespace(F=[['handler', 0, 1, 10, -1, '', '']], ATTRS=[list(attrs)],
                                lang=lambda _fid: language)
        routes = [dict(route or {}, attrs=list(attrs))]
        build = SimpleNamespace(root=str(self.root), source_paths=set(paths), application_roots={language: prefix},
                                frameworks=[framework], files=files, m=model, routes=routes, roles=list(roles),
                                auth_guards={}, entries=[[framework + ' route', '/items', 'POST', 0, '', level, -1, gate, 0, 1, '', 0]])
        return build

    @staticmethod
    def leaves(expression):
        result = {(expression['op'], expression.get('value'))}
        for child in expression.get('args', []):
            result |= AdapterTests.leaves(child)
        if 'arg' in expression:
            result |= AdapterTests.leaves(expression['arg'])
        return result

    def test_each_supported_framework_has_real_declaration_coverage(self):
        samples = {
            'wordpress': ({'plugin.php': "<?php add_role('editor', 'Editor', ['edit_docs'=>true, 'delete_docs'=>false]);"}, 'editor', 'edit_docs'),
            'joomla': ({'installation/sql/mysql/base.sql': "INSERT INTO `#__usergroups` VALUES (1,0,1,4,'Public'),(2,1,2,3,'Editor');\nINSERT INTO `#__assets` VALUES (1,0,0,0,0,'root.1','Root Asset','{\"core.edit\":{\"2\":1}}');"}, 'Editor', 'core.edit'),
            'drupal': ({'config/sync/user.role.editor.yml': 'id: editor\nlabel: Editor\npermissions:\n  - edit docs\n'}, 'editor', 'edit docs'),
            'laravel': ({'composer.json': '{"require":{"spatie/laravel-permission":"*"}}', 'seed.php': "<?php $r=Role::create(['name'=>'editor']); $r->givePermissionTo('edit docs');"}, 'editor', 'edit docs'),
            'symfony': ({'config/packages/security.yaml': 'security:\n  role_hierarchy:\n    ROLE_EDITOR: ROLE_USER\n'}, 'ROLE_EDITOR', None),
            'django': ({'accounts/fixtures/groups.json': '[{"model":"auth.group","fields":{"name":"editor","permissions":[["change_doc","docs","doc"]]}}]'}, 'editor', 'docs.change_doc'),
            'flask': ({'app.py': 'ROLES = {"editor": ["edit_docs"]}\n'}, 'editor', 'edit_docs'),
            'fastapi': ({'app.py': 'ROLE_PERMISSIONS = {"editor": ["edit_docs"]}\n'}, 'editor', 'edit_docs'),
            'aspnet': ({'Startup.cs': 'new IdentityRole("Editor");'}, 'Editor', None),
            'moodle': ({'mod/example/db/access.php': "<?php $capabilities = ['mod/example:edit' => ['archetypes'=>['editingteacher'=>CAP_ALLOW]]];"}, 'editingteacher', 'mod/example:edit'),
            'mediawiki': ({'LocalSettings.php': "<?php $wgGroupPermissions['editor']['edit'] = true;"}, 'editor', 'edit'),
            'phpbb': ({'install/schema.sql': "INSERT INTO phpbb_acl_roles (role_id,role_name) VALUES (1,'ROLE_EDITOR'); INSERT INTO phpbb_acl_options (auth_option_id,auth_option) VALUES (2,'f_edit'); INSERT INTO phpbb_acl_roles_data (role_id,auth_option_id,auth_setting) VALUES (1,2,1);"}, 'ROLE_EDITOR', 'f_edit'),
            'magento': ({'install.sql': "INSERT INTO authorization_role (role_id,role_name) VALUES (1,'Editor'); INSERT INTO authorization_rule (role_id,resource_id,permission) VALUES (1,'Vendor_Module::edit','allow');"}, 'Editor', 'Vendor_Module::edit'),
            'prestashop': ({'install.sql': "INSERT INTO ps_profile_lang (id_profile,name) VALUES (2,'Editor'); INSERT INTO ps_authorization_role (id_authorization_role,slug) VALUES (4,'ROLE_MOD_TAB_EDIT'); INSERT INTO ps_access (id_profile,id_authorization_role) VALUES (2,4);"}, 'Editor', 'ROLE_MOD_TAB_EDIT'),
            'opencart': ({'install.sql': "INSERT INTO oc_user_group (user_group_id,name,permission) VALUES (2,'Editor','{\"access\":[\"catalog/product\"],\"modify\":[\"catalog/product\"]}');"}, 'Editor', 'modify:catalog/product'),
            'yii': ({'rbac.php': "<?php $r=$auth->createRole('editor'); $p=$auth->createPermission('editDoc'); $auth->addChild($r,$p);"}, 'editor', 'editDoc'),
            'cakephp': ({'src/Policy/DocPolicy.php': "<?php return $user->role === 'editor';"}, 'editor', None),
            'codeigniter': ({'app/Config/AuthGroups.php': "<?php public array $groups=['editor'=>['title'=>'Editor']]; public array $matrix=['editor'=>['docs.edit']];"}, 'editor', 'docs.edit'),
        }
        self.assertEqual(set(samples), set(FRAMEWORKS))
        self.assertEqual(set(FRAMEWORKS), {name for name, profile in PR.available().items() if profile.get('extends')})
        for framework, (sources, name, permission) in samples.items():
            with self.subTest(framework=framework):
                result = collect(self.build(framework, sources, prefix=framework + '/'))
                rows = [r for r in result['roles'] if name in r['roles']]
                self.assertTrue(rows, result)
                if permission:
                    self.assertIn(permission, rows[0]['permissions'])
                self.assertEqual(result['coverage'][0]['framework'], framework)
                self.assertEqual(result['entry_scopes']['0'], framework + ':' + framework)
                self.assertTrue(rows[0]['evidence'][0]['path'].startswith(framework + '/'))

    def test_joomla_inherited_denial_is_not_union_of_allow_grants(self):
        source = "INSERT INTO `#__usergroups` VALUES (1,0,1,6,'Public'),(2,1,2,5,'Writer'),(3,2,3,4,'Editor');\nINSERT INTO `#__assets` VALUES (1,0,0,0,0,'root.1','Root Asset','{\"core.edit\":{\"2\":0,\"3\":1},\"core.login.site\":{\"1\":1}}');"
        result = collect(self.build('joomla', {'installation/sql/mysql/base.sql': source}))
        editor = next(r for r in result['roles'] if r['label'] == 'Editor')
        self.assertIn('core.edit', editor['denied'])
        self.assertNotIn('core.edit', editor['permissions'])
        self.assertIn('core.login.site', editor['permissions'])
        self.assertEqual(set(editor['roles']), {'Public', 'Writer', 'Editor'})

    def test_wordpress_comments_strings_and_dynamic_arguments_do_not_create_roles(self):
        source = '''<?php
// add_role('commented', 'Comment', ['edit'=>true]);
$text = "add_role('string', 'String', ['edit'=>true])";
add_role($runtime, 'Unknown', ['edit'=>true]);
add_role('real', 'Real', ['edit'=>true]);
'''
        result = collect(self.build('wordpress', {'plugin.php': source}))
        self.assertEqual([r['label'] for r in result['roles']], ['real'])

    def test_plugin_only_wordpress_does_not_invent_default_roles(self):
        result = collect(self.build('wordpress', {'plugin.php': '<?php function handler() {}'}, roles=[['administrator', ['manage_options']]]))
        self.assertEqual(result['roles'], [])

    def test_custom_wp_permission_callback_uses_guard_return_expression(self):
        build = self.build('wordpress', {'plugin.php': '<?php function handler() {}'})
        build.entries[0][6] = 2
        build.auth_guards = {'returns': {'2': {'op': 'permission', 'value': 'edit_posts'}}}
        self.assertEqual(collect(build)['entry_requirements']['0'], {'op': 'permission', 'value': 'edit_posts'})

    def test_drupal_role_and_permission_boolean_requirements(self):
        build = self.build('drupal', {'handler.php': '<?php'}, route={'reqs': '_role: editor+manager; _permission: edit docs,upload files'})
        expr = collect(build)['entry_requirements']['0']
        self.assertEqual(expr['op'], 'all')
        self.assertEqual(expr['args'][0]['op'], 'any')
        self.assertEqual(expr['args'][1]['op'], 'all')

    def test_laravel_role_alias_requires_recognized_package(self):
        for package in (False, True):
            sources = {'routes/web.php': '<?php'}
            if package:
                sources['composer.json'] = '{"require":{"spatie/laravel-permission":"*"}}'
            result = collect(self.build('laravel', sources, gate='role:editor|manager', route={'middleware': 'web, auth, role:editor|manager'}))
            leaves = self.leaves(result['entry_requirements']['0'])
            self.assertIn(('authenticated', None), leaves)
            self.assertEqual(('role', 'editor') in leaves, package)

    def test_symfony_hierarchy_and_first_matching_access_rule(self):
        source = '''security:
  role_hierarchy:
    ROLE_EDITOR: ROLE_USER
    ROLE_ADMIN: [ROLE_EDITOR]
  access_control:
    - {path: '^/items', roles: ROLE_EDITOR}
    - {path: '^/', roles: ROLE_ADMIN}
'''
        result = collect(self.build('symfony', {'config/packages/security.yaml': source}, route={'path': '/items'}))
        self.assertEqual(result['entry_requirements']['0'], {'op': 'role', 'value': 'ROLE_EDITOR'})
        admin = next(r for r in result['roles'] if r['label'] == 'ROLE_ADMIN')
        self.assertEqual(set(admin['roles']), {'ROLE_ADMIN', 'ROLE_EDITOR', 'ROLE_USER'})

    def test_context_matching_symfony_rule_does_not_fall_through_as_public(self):
        source = "security:\n  access_control:\n    - {path: '^/items', ips: [127.0.0.1], roles: PUBLIC_ACCESS}\n    - {path: '^/', roles: ROLE_ADMIN}\n"
        expr = collect(self.build('symfony', {'security.yaml': source}, route={'path': '/items'}))['entry_requirements']['0']
        self.assertEqual(expr['op'], 'unknown')

    def test_aspnet_role_or_attribute_and_combined_and_policy(self):
        source = 'services.AddAuthorization(o => o.AddPolicy("Writer", p => p.RequireRole("Editor", "Manager").RequireAuthenticatedUser()));'
        result = collect(self.build('aspnet', {'Program.cs': source}, attrs=['Authorize(Roles="Auditor,Manager")', 'Authorize(Policy="Writer")']))
        expr = result['entry_requirements']['0']
        leaves = self.leaves(expr)
        self.assertEqual(expr['op'], 'all')
        self.assertTrue({('role', 'Auditor'), ('role', 'Manager'), ('role', 'Editor'), ('authenticated', None)} <= leaves)
        self.assertIn('any', json.dumps(expr))

    def test_aspnet_allow_anonymous_overrides_authorize(self):
        expr = collect(self.build('aspnet', {'Api.cs': ''}, attrs=['Authorize(Roles="Admin")', 'AllowAnonymous']))['entry_requirements']['0']
        self.assertEqual(expr, {'op': 'true'})

    def test_aspnet_combined_roles_policy_and_authentication_scheme(self):
        source = 'services.AddAuthorization(o => o.AddPolicy("restricted", p => p.RequireRole("Manager")));'
        for policy, expected in [('restricted', ('role', 'Manager')), ('runtime', ('unknown', 'ASP.NET policy: runtime'))]:
            with self.subTest(policy=policy):
                attrs = ['Authorize(Roles="Editor", Policy="' + policy + '", AuthenticationSchemes="Bearer")']
                expr = collect(self.build('aspnet', {'Program.cs': source}, attrs=attrs))['entry_requirements']['0']
                self.assertEqual(expr['op'], 'all')
                self.assertTrue({('role', 'Editor'), expected, ('context', 'ASP.NET authentication schemes: Bearer')} <= self.leaves(expr))

    def test_aspnet_combined_literal_roles_and_dynamic_policy_remains_unknown(self):
        attrs = ['Authorize(Roles="Editor", Policy=Policies.Runtime)']
        expr = collect(self.build('aspnet', {'Api.cs': ''}, attrs=attrs))['entry_requirements']['0']
        self.assertIn(('role', 'Editor'), self.leaves(expr))
        self.assertIn(('unknown', 'Unresolved ASP.NET authorization arguments'), self.leaves(expr))

    def test_python_roles_permissions_and_security_scope_requirements(self):
        cases = [('django', ['permission_required("docs.change_doc")'], ('permission', 'docs.change_doc')),
                 ('flask', ['roles_accepted("editor", "manager")'], ('role', 'editor')),
                 ('fastapi', ['Security(get_user, scopes=["docs:write"])'], ('scope', 'docs:write'))]
        for framework, attrs, expected in cases:
            with self.subTest(framework=framework):
                leaves = self.leaves(collect(self.build(framework, {'app.py': ''}, attrs=attrs))['entry_requirements']['0'])
                self.assertIn(expected, leaves)
                if framework == 'fastapi':
                    self.assertIn(('unknown', 'Security dependency enforcement'), leaves)

    def test_drf_allow_any_does_not_cancel_other_permission_classes(self):
        build = self.build('django', {'views.py': ''}, attrs=['permission_classes([AllowAny, IsAdminUser])'])
        expr = collect(build)['entry_requirements']['0']
        self.assertIn(('context', 'is_staff'), self.leaves(expr))
        self.assertNotEqual(expr, {'op': 'true'})

    def test_drf_read_only_permission_preserves_mixed_method_condition(self):
        build = self.build('django', {'views.py': ''}, attrs=['permission_classes([IsAuthenticatedOrReadOnly])'])
        build.entries[0][2] = 'GET, POST'
        expr = collect(build)['entry_requirements']['0']
        self.assertIn(('context', 'safe HTTP method or authenticated'), self.leaves(expr))

    def test_drf_known_permission_does_not_drop_additional_custom_class(self):
        for known in ('IsAuthenticated', 'IsAdminUser', 'AllowAny'):
            for custom in ('CustomPermission', 'custom.ObjectGate'):
                with self.subTest(known=known, custom=custom):
                    attrs = ['permission_classes([' + known + ', ' + custom + '])']
                    expr = collect(self.build('django', {'views.py': ''}, attrs=attrs))['entry_requirements']['0']
                    self.assertIn(('unknown', 'Custom permission class'), self.leaves(expr))
                    if known == 'IsAuthenticated':
                        self.assertIn(('authenticated', None), self.leaves(expr))

    def test_drf_read_only_and_authenticated_classes_both_apply(self):
        build = self.build('django', {'views.py': ''}, attrs=['permission_classes([IsAuthenticatedOrReadOnly, IsAuthenticated])'])
        build.entries[0][2] = 'GET'
        self.assertIn(('authenticated', None), self.leaves(collect(build)['entry_requirements']['0']))

    def test_composed_drf_permissions_do_not_invent_conjunctive_denial(self):
        for expression in ('IsAuthenticated | CustomPermission', '~IsAuthenticated',
                           'IsAuthenticated & CustomPermission'):
            with self.subTest(expression=expression):
                attrs = ['permission_classes([' + expression + '])']
                expr = collect(self.build('django', {'views.py': ''}, attrs=attrs))['entry_requirements']['0']
                self.assertEqual(expr['op'], 'unknown')

    def test_custom_flask_role_decorator_is_not_assumed_to_enforce_roles(self):
        expr = collect(self.build('flask', {'app.py': ''}, attrs=['roles_required("editor")']))['entry_requirements']['0']
        self.assertIn(('unknown', 'Custom Flask authorization decorator: roles_required'), self.leaves(expr))

    def test_conflicting_symfony_environment_rules_remain_unknown(self):
        sources = {'config/packages/security.yaml': "security:\n  access_control:\n    - {path: '^/', roles: ROLE_ADMIN}\n",
                   'config/packages/dev/security.yaml': "security:\n  access_control:\n    - {path: '^/', roles: PUBLIC_ACCESS}\n"}
        expr = collect(self.build('symfony', sources))['entry_requirements']['0']
        self.assertEqual(expr['op'], 'unknown')

    def test_magento_controller_resource_and_revocation(self):
        sources = {'Controller/Save.php': "<?php class Save { const ADMIN_RESOURCE = 'Vendor_Module::save'; }",
                   'seed.sql': "INSERT INTO authorization_role (role_id,role_name) VALUES (1,'Editor'); INSERT INTO authorization_rule (role_id,resource_id,permission) VALUES (1,'Vendor_Module::save','deny');"}
        result = collect(self.build('magento', sources))
        self.assertIn(('permission', 'Vendor_Module::save'), self.leaves(result['entry_requirements']['0']))
        self.assertIn('Vendor_Module::save', result['roles'][0]['denied'])

    def test_excluded_metadata_and_other_roots_do_not_leak_roles(self):
        build = self.build('drupal', {'config/user.role.editor.yml': 'id: editor\npermissions: [edit]\n'}, prefix='app/')
        (self.root / 'outside.json').write_text('{"roles": {"admin": ["*"]}}')
        build.source_paths.remove('app/config/user.role.editor.yml')
        self.assertEqual(collect(build)['roles'], [])

    def test_dynamic_configuration_values_remain_unknown_without_crashing(self):
        cases = [('moodle', {'mod/example/db/access.php': "<?php $capabilities=['mod/example:edit'=>['archetypes'=>RUNTIME_ROLES]];"}),
                 ('symfony', {'security.yaml': 'security:\n  role_hierarchy: dynamic_provider\n'}),
                 ('mediawiki', {'extension.json': '{"GroupPermissions": "dynamic"}'})]
        for framework, sources in cases:
            with self.subTest(framework=framework):
                self.assertEqual(collect(self.build(framework, sources))['roles'], [])

    def test_application_role_named_guest_is_still_authenticated(self):
        build = self.build('django', {'groups.py': 'ROLES = {"Guest": ["docs.read"]}\n'})
        guest = next(row for row in collect(build)['roles'] if row['label'] == 'Guest')
        self.assertTrue(guest['authenticated'])

    def test_joomla_public_group_does_not_assert_anonymous_identity(self):
        source = "INSERT INTO `#__usergroups` VALUES (1,0,1,4,'Public'),(2,1,2,3,'Registered');\nINSERT INTO `#__assets` VALUES (1,0,0,0,0,'root.1','Root Asset','{}');"
        rows = collect(self.build('joomla', {'installation/sql/mysql/base.sql': source}))['roles']
        public = next(r for r in rows if r['label'] == 'Public')
        registered = next(r for r in rows if r['label'] == 'Registered')
        self.assertIsNone(public['authenticated'])
        self.assertTrue(registered['authenticated'])
        self.assertIn('Public', registered['roles'])

    def test_complex_project_regex_is_not_executed(self):
        source = "security:\n  access_control:\n    - {path: '^/(a+)+$', roles: ROLE_ADMIN}\n"
        build = self.build('symfony', {'security.yaml': source}, route={'path': '/' + 'a' * 100 + '!'})
        import codemapper.role_adapters as adapters
        original = adapters.re.search
        def guarded(pattern, *args, **kwargs):
            self.assertNotEqual(pattern, '^/(a+)+$')
            return original(pattern, *args, **kwargs)
        with mock.patch.object(adapters.re, 'search', side_effect=guarded):
            expr = collect(build)['entry_requirements']['0']
        self.assertEqual(expr['op'], 'unknown')


if __name__ == '__main__':
    unittest.main()
