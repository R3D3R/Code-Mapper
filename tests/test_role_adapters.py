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

    def test_phpbb_auto_id_role_rows_remain_distinct_without_invented_grants(self):
        source = """INSERT INTO phpbb_acl_roles (role_name, role_description, role_type, role_order) VALUES
('ROLE_ADMIN_STANDARD', 'Admin template', 'a_', 1),
('ROLE_USER_STANDARD', 'User template', 'u_', 1);
INSERT INTO phpbb_acl_roles (role_name, role_description, role_type, role_order) VALUES ('ROLE_FORUM_NEW_MEMBER', 'Forum template', 'f_', 10);
INSERT INTO phpbb_acl_options (auth_option, is_global) VALUES ('a_board', 1);
INSERT INTO phpbb_acl_roles_data (role_id, auth_option_id, auth_setting) VALUES (1, 1, 1);
INSERT INTO phpbb_acl_roles_data (auth_setting) VALUES (1);
"""
        result = collect(self.build('phpbb', {'install/schemas/schema_data.sql': source}))
        self.assertEqual({row['label'] for row in result['roles']}, {'ROLE_ADMIN_STANDARD', 'ROLE_USER_STANDARD', 'ROLE_FORUM_NEW_MEMBER'})
        for row in result['roles']:
            self.assertEqual(row['permissions'], [])
            self.assertFalse(row['complete'])
            self.assertEqual(row['source'], 'default')
            self.assertEqual(row['evidence'][0]['path'], 'install/schemas/schema_data.sql')
            self.assertGreater(row['evidence'][0]['line'], 0)
        self.assertTrue(any('without explicit IDs' in limit for limit in result['limitations']))

    def test_phpbb_explicit_ids_join_only_matching_role_and_permission(self):
        source = """INSERT INTO phpbb_acl_roles (role_id, role_name) VALUES (10, 'ROLE_ADMIN_STANDARD'), (20, 'ROLE_USER_STANDARD');
INSERT INTO phpbb_acl_options (auth_option_id, auth_option) VALUES (40, 'a_board'), (50, 'u_readpm');
INSERT INTO phpbb_acl_options (auth_option) VALUES ('unresolved_option');
INSERT INTO phpbb_acl_roles_data (role_id, auth_option_id, auth_setting) VALUES (10, 40, 1), (20, 50, 1), (20, 40, 0);
INSERT INTO phpbb_acl_roles_data (role_id, auth_setting) VALUES (20, 1);
"""
        rows = {row['label']: row for row in collect(self.build('phpbb', {'install/schema.sql': source}))['roles']}
        self.assertEqual(rows['ROLE_ADMIN_STANDARD']['permissions'], ['a_board'])
        self.assertEqual(rows['ROLE_USER_STANDARD']['permissions'], ['u_readpm'])

    def test_mediawiki_modern_schema_defaults_keep_runtime_provenance(self):
        source = """<?php namespace MediaWiki;
class MainConfigSchema {
    public const GroupPermissions = [
        'type' => 'map', 'mergeStrategy' => 'array_plus_2d',
        'default' => ['*' => ['read' => true], 'user' => ['upload' => true],
            'sysop' => ['delete' => true, 'disabled' => false, 'dynamic' => RUNTIME_PERMISSION]],
    ];
    public const RevokePermissions = ['default' => ['restricted' => ['upload' => true]], 'type' => 'map'];
}
"""
        rows = {row['label']: row for row in collect(self.build('mediawiki', {'includes/MainConfigSchema.php': source}))['roles']}
        self.assertEqual(rows['sysop']['permissions'], ['delete'])
        self.assertEqual(rows['restricted']['denied'], ['upload'])
        self.assertIsNone(rows['*']['authenticated'])
        for row in rows.values():
            self.assertEqual(row['source'], 'default')
            self.assertFalse(row['complete'])
            self.assertEqual(row['evidence'][0]['line'], 3 if row['label'] != 'restricted' else 8)

    def test_mediawiki_configuration_can_remove_schema_default_without_global_deny(self):
        schema = "<?php public const GroupPermissions = ['default' => ['sysop' => ['delete'=>true, 'protect'=>true, 'read'=>true]]];"
        settings = "<?php $wgGroupPermissions['sysop']['delete'] = false; $wgGroupPermissions['sysop']['protect'] = $runtime; $wgRevokePermissions['sysop']['read'] = true;"
        result = collect(self.build('mediawiki', {'includes/MainConfigSchema.php': schema, 'LocalSettings.php': settings}))
        sysop = next(row for row in result['roles'] if row['label'] == 'sysop')
        self.assertEqual(sysop['permissions'], [])
        self.assertEqual(sysop['denied'], ['read'])

    @staticmethod
    def prestashop_xml_sources():
        base = 'install-dev/data/xml/'
        return {
            base + 'profile.xml': '<entity_profile><fields id="name" class="Profile" sql="a.id_profile = 1"/><entities><profile id="SuperAdmin"><name>SuperAdmin</name></profile><profile id="editor"><name>Editor</name></profile></entities></entity_profile>',
            base + 'authorization_role.xml': '<entity_authorization_role><entities><authorization_role id="TAB_READ" slug="ROLE_MOD_TAB_READ"/><authorization_role id="TAB_WRITE" slug="ROLE_MOD_TAB_WRITE"/></entities></entity_authorization_role>',
            base + 'access.xml': '<entity_access><entities><access id_profile="SuperAdmin" id_authorization_role="TAB_READ"/><access id_profile="editor" id_authorization_role="TAB_WRITE"/><access id_profile="unknown" id_authorization_role="TAB_WRITE"/><access id_profile="SuperAdmin" id_authorization_role="unknown"/></entities></entity_access>',
        }

    def test_prestashop_installer_xml_joins_literal_ids_with_default_provenance(self):
        sources = self.prestashop_xml_sources()
        rows = {row['label']: row for row in collect(self.build('prestashop', sources))['roles']}
        self.assertEqual(rows['SuperAdmin']['permissions'], ['ROLE_MOD_TAB_READ'])
        self.assertEqual(rows['Editor']['permissions'], ['ROLE_MOD_TAB_WRITE'])
        for row in rows.values():
            self.assertEqual(row['source'], 'default')
            self.assertFalse(row['complete'])
            self.assertEqual({e['path'] for e in row['evidence']}, set(sources))

    def test_prestashop_excluded_xml_join_metadata_cannot_supply_grants(self):
        for excluded in ('profile', 'authorization_role', 'access'):
            with self.subTest(excluded=excluded):
                build = self.build('prestashop', self.prestashop_xml_sources())
                build.source_paths.remove('install-dev/data/xml/' + excluded + '.xml')
                rows = collect(build)['roles']
                self.assertFalse(any(row['permissions'] for row in rows))
                if excluded == 'profile':
                    self.assertEqual(rows, [])

    def test_prestashop_optional_fixture_dataset_does_not_widen_base_permissions(self):
        sources = self.prestashop_xml_sources()
        sources.update({path.replace('install-dev/data/xml/', 'install-dev/fixtures/fashion/data/xml/'): text.replace('ROLE_MOD_TAB_READ', 'FASHION_ONLY')
                        for path, text in self.prestashop_xml_sources().items()})
        sources['install-dev/fixtures/fashion/roles.sql'] = "INSERT INTO ps_profile_lang (id_profile,name) VALUES (9,'FashionAdmin');"
        rows = {row['label']: row for row in collect(self.build('prestashop', sources))['roles']}
        self.assertEqual(set(rows), {'SuperAdmin', 'Editor'})
        self.assertEqual(rows['SuperAdmin']['permissions'], ['ROLE_MOD_TAB_READ'])

    def test_prestashop_missing_symbolic_ids_are_not_assigned_implicit_values(self):
        sources = self.prestashop_xml_sources()
        sources['install-dev/data/xml/profile.xml'] = '<entity_profile><entities><profile><name>SuperAdmin</name></profile></entities></entity_profile>'
        sources['install-dev/data/xml/authorization_role.xml'] = '<entity_authorization_role><entities><authorization_role slug="ROLE_MOD_TAB_WRITE"/></entities></entity_authorization_role>'
        sources['install-dev/data/xml/access.xml'] = '<entity_access><entities><access/><access id_profile="1" id_authorization_role="1"/></entities></entity_access>'
        rows = collect(self.build('prestashop', sources))['roles']
        self.assertEqual([row['label'] for row in rows], ['SuperAdmin'])
        self.assertEqual(rows[0]['permissions'], [])

    def test_prestashop_xml_dtd_entities_are_rejected_before_parsing(self):
        sources = self.prestashop_xml_sources()
        sources['install-dev/data/xml/profile.xml'] = '<!DOCTYPE entity_profile [<!ENTITY remote SYSTEM "file:///not-read">]><entity_profile><entities><profile id="p"><name>&remote;</name></profile></entities></entity_profile>'
        result = collect(self.build('prestashop', sources))
        self.assertEqual(result['roles'], [])
        self.assertTrue(any('DTD/entity' in item for item in result['limitations']))

    def test_prestashop_three_metadata_files_fit_before_general_source_budget(self):
        sources = self.prestashop_xml_sources()
        budget = sum(len(source.encode()) for source in sources.values())
        sources['a-large.php'] = '<?php\n' + ' ' * budget
        build = self.build('prestashop', sources)
        with mock.patch('codemapper.role_adapters.MAX_TOTAL', budget):
            collector = Collector(build, 'prestashop')
            rows = collector.collect()
        self.assertEqual(sum(len(source.encode()) for source in collector.sources.values()), budget)
        self.assertNotIn('a-large.php', collector.sources)
        self.assertEqual(next(row['permissions'] for row in rows if row['label'] == 'SuperAdmin'), ['ROLE_MOD_TAB_READ'])
        self.assertTrue(any('retained-source budget' in item for item in collector.limits))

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

    def test_drupal_install_profiles_and_recipes_do_not_union_runtime_grants(self):
        sources = {
            'core/modules/user/config/install/user.role.authenticated.yml': 'id: authenticated\npermissions: []\n',
            'core/profiles/standard/config/install/user.role.authenticated.yml': 'id: authenticated\npermissions: [delete own files]\n',
            'core/profiles/demo_umami/config/install/user.role.authenticated.yml': 'id: authenticated\npermissions: [view media]\n',
            'core/recipes/administrator_role/config/user.role.administrator.yml': 'id: administrator\nis_admin: true\npermissions: []\n',
        }
        result = collect(self.build('drupal', sources))
        rows = {row['label']: row for row in result['roles']}
        self.assertEqual(set(rows), {'authenticated', 'administrator'})
        for row in rows.values():
            self.assertEqual(row['permissions'], [])
            self.assertFalse(row['complete'])
            self.assertEqual(row['source'], 'default')
        self.assertEqual(len(rows['authenticated']['evidence']), 3)
        self.assertTrue(any('permission catalogue is unknown' in item for item in result['limitations']))

    def test_drupal_export_takes_precedence_over_installation_candidates(self):
        sources = {'core/recipes/administrator_role/config/user.role.editor.yml': 'id: editor\nis_admin: true\npermissions: []\n',
                   'config/sync/user.role.editor.yml': 'id: editor\nlabel: Editor\npermissions: [edit own docs]\n'}
        row = collect(self.build('drupal', sources))['roles'][0]
        self.assertEqual(row['permissions'], ['edit own docs'])
        self.assertTrue(row['complete'])
        self.assertEqual(row['source'], 'application')

    def test_drupal_conflicting_application_exports_remain_incomplete(self):
        sources = {'config/sync/user.role.editor.yml': 'id: editor\npermissions: [edit own docs]\n',
                   'sites/other/config/sync/user.role.editor.yml': 'id: editor\nis_admin: true\npermissions: []\n'}
        result = collect(self.build('drupal', sources))
        row = result['roles'][0]
        self.assertEqual(row['permissions'], [])
        self.assertFalse(row['complete'])
        self.assertTrue(any('Conflicting Drupal role configurations' in item for item in result['limitations']))

    def test_drupal_identical_exports_keep_both_evidence_locations(self):
        source = 'id: editor\npermissions: [edit own docs]\n'
        row = collect(self.build('drupal', {'config/sync/user.role.editor.yml': source, 'config/copy/user.role.editor.yml': source}))['roles'][0]
        self.assertEqual(row['permissions'], ['edit own docs'])
        self.assertTrue(row['complete'])
        self.assertEqual(len(row['evidence']), 2)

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

    def test_symfony_complex_rule_can_reject_only_a_guaranteed_literal_prefix(self):
        source = "security:\n  access_control:\n    - {path: '^/api/(doc|version|info|user)', roles: ROLE_API}\n    - {path: '^/login', roles: IS_AUTHENTICATED_ANONYMOUSLY}\n    - {path: '^/register', role: IS_AUTHENTICATED_ANONYMOUSLY}\n"
        for path, expected in [('/login', 'true'), ('/register', 'true'), ('/api/doc', 'unknown')]:
            with self.subTest(path=path):
                result = collect(self.build('symfony', {'app/config/security.yml': source}, route={'path': path}))
                self.assertEqual(result['entry_requirements']['0']['op'], expected)
                self.assertFalse(any(row['label'].startswith('IS_AUTHENTICATED') for row in result['roles']))

    def test_symfony_nonanchored_xml_rule_cannot_hide_literal_users_rule(self):
        source = "security:\n  access_control:\n    - {path: '/(unread|starred|archive).xml$', roles: PUBLIC_ACCESS}\n    - {path: '/tags/(.*).xml$', roles: PUBLIC_ACCESS}\n    - {path: '^/users', roles: ROLE_SUPER_ADMIN}\n    - {path: '^/', roles: ROLE_USER}\n"
        for path, expected in (('/users/new', {'op': 'role', 'value': 'ROLE_SUPER_ADMIN'}),
                               ('/users/new.xml', {'op': 'unknown', 'value': 'Unsupported access_control path pattern'})):
            with self.subTest(path=path):
                result = collect(self.build('symfony', {'app/config/security.yml': source}, route={'path': path}))
                self.assertEqual(result['entry_requirements']['0'], expected)

    def test_symfony_method_specific_rule_does_not_allow_mixed_verb_entry(self):
        source = "security:\n  access_control:\n    - {path: '^/users', methods: [GET], roles: ROLE_SUPER_ADMIN}\n    - {path: '^/', roles: ROLE_USER}\n"
        for verb, expected in (('GET', {'op': 'role', 'value': 'ROLE_SUPER_ADMIN'}),
                               ('POST', {'op': 'role', 'value': 'ROLE_USER'}),
                               ('GET, POST', {'op': 'unknown', 'value': 'Symfony access rules differ across entry methods'}),
                               ('ANY', {'op': 'unknown', 'value': 'Symfony access rule method coverage is unresolved'})):
            with self.subTest(verb=verb):
                build = self.build('symfony', {'app/config/security.yml': source}, route={'path': '/users/new'})
                build.entries[0][2] = verb
                self.assertEqual(collect(build)['entry_requirements']['0'], expected)

    def test_symfony_prefix_rejection_preserves_alternatives_and_optional_literals(self):
        from codemapper.role_adapters import _path_matches
        cases = [
            ('^/api/(doc|info)', '/login', False),
            ('^/api(?:/doc|/info)', '/login', False),
            ('^/api|/login', '/login', None),
            ('^/api(.*)|/login', '/login', None),
            ('^/api?/(doc|info)', '/ap/doc', None),
            ('^/api*/(doc|info)', '/ap/doc', None),
            ('^/api{0,2}/(doc|info)', '/ap/doc', None),
            ('^/api(?i:doc)', '/API/doc', None),
            ('/api/(doc|info)', '/login', None),
            ('/(unread|starred).xml$', '/users/new', False),
            ('/tags/(.*).xml$', '/users/new.xml', None),
            ('/foo.xml$|/users', '/users/new', None),
            ('/foo.xml?$', '/users/new', None),
            (r'/foo\x6d$', '/foom', None),
        ]
        for pattern, path, expected in cases:
            with self.subTest(pattern=pattern):
                self.assertIs(_path_matches(pattern, path), expected)

    def test_symfony_authentication_attributes_do_not_create_named_roles(self):
        cases = [('PUBLIC_ACCESS', 'true'), ('IS_AUTHENTICATED_ANONYMOUSLY', 'true'),
                 ('IS_AUTHENTICATED', 'authenticated'), ('IS_AUTHENTICATED_REMEMBERED', 'authenticated'),
                 ('IS_AUTHENTICATED_FULLY', 'all'), ('IS_REMEMBERED', 'all'),
                 ('IS_AUTHENTICATED_2FA_IN_PROGRESS', 'unknown')]
        for attribute, expected in cases:
            for key in ('roles', 'role'):
                with self.subTest(attribute=attribute, key=key):
                    source = "security:\n  access_control:\n    - {path: '^/items', " + key + ': ' + attribute + '}\n'
                    result = collect(self.build('symfony', {'security.yml': source}, route={'path': '/items'}))
                    expr = result['entry_requirements']['0']
                    self.assertEqual(expr['op'], expected)
                    self.assertEqual(result['roles'], [])
                    if expected == 'all':
                        self.assertIn(('authenticated', None), self.leaves(expr))
                        self.assertIn(('context', 'Symfony authentication state: ' + attribute), self.leaves(expr))

    def test_symfony_is_granted_uses_authentication_state_semantics(self):
        for attribute, expected in [('IS_AUTHENTICATED_REMEMBERED', 'authenticated'), ('IS_AUTHENTICATED_2FA_IN_PROGRESS', 'unknown')]:
            with self.subTest(attribute=attribute):
                build = self.build('symfony', {'Controller.php': '<?php'}, attrs=['IsGranted("' + attribute + '")'])
                build.routes[0]['attrs'] = []
                result = collect(build)
                self.assertEqual(result['entry_requirements']['0']['op'], expected)
                self.assertEqual(result['roles'], [])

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

    def test_aspnet_custom_default_and_fallback_policies_remain_unknown(self):
        source = '''services.AddAuthorization(o => {
    o.DefaultPolicy = new AuthorizationPolicyBuilder().RequireClaim("team", "staff").Build();
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireClaim("region", "west").Build();
    o.AddPolicy("Writer", p => p.RequireRole("Editor"));
});'''
        cases = [(['Authorize'], 'Authorize', 'ASP.NET custom DefaultPolicy'),
                 ([], 'fallback policy (Program.cs)', 'ASP.NET custom FallbackPolicy or global authorization policy')]
        for attrs, gate, expected in cases:
            with self.subTest(gate=gate):
                expr = collect(self.build('aspnet', {'Program.cs': source}, attrs=attrs, gate=gate, level='login'))['entry_requirements']['0']
                self.assertIn(('unknown', expected), self.leaves(expr))
                self.assertNotIn(('authenticated', None), self.leaves(expr))
        named = collect(self.build('aspnet', {'Program.cs': source}, attrs=['Authorize(Policy="Writer")']))['entry_requirements']['0']
        self.assertIn(('role', 'Editor'), self.leaves(named))
        self.assertNotIn(('unknown', 'ASP.NET custom DefaultPolicy'), self.leaves(named))
        for marker in ('AllowAnonymous', 'AllowAnonymousAttribute', 'AllowAnonymous()'):
            with self.subTest(marker=marker):
                anonymous = collect(self.build('aspnet', {'Program.cs': source}, attrs=['Authorize', marker]))['entry_requirements']['0']
                self.assertEqual(anonymous, {'op': 'true'})

    def test_aspnet_builder_policy_setters_and_scheme_only_authorize(self):
        source = '''builder.Services.AddAuthorizationBuilder()
    .SetDefaultPolicy(new AuthorizationPolicyBuilder().RequireClaim("team", "staff").Build())
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireClaim("team", "staff").Build());'''
        expr = collect(self.build('aspnet', {'Program.cs': source}, attrs=['Authorize(AuthenticationSchemes="Bearer")']))['entry_requirements']['0']
        self.assertIn(('unknown', 'ASP.NET custom DefaultPolicy'), self.leaves(expr))
        self.assertIn(('context', 'ASP.NET authentication schemes: Bearer'), self.leaves(expr))

    def test_aspnet_named_policy_keeps_unparsed_requirements(self):
        source = '''services.AddAuthorization(o => o.AddPolicy("Writer", p =>
            p.RequireRole("Editor").AddRequirements(new CustomRequirement())));'''
        expr = collect(self.build('aspnet', {'Program.cs': source}, attrs=['Authorize(Policy="Writer")']))['entry_requirements']['0']
        self.assertIn(('role', 'Editor'), self.leaves(expr))
        self.assertIn(('unknown', 'Additional ASP.NET policy requirements'), self.leaves(expr))

    def test_custom_aspnet_filters_are_not_plain_authentication(self):
        cases = [(['AuthorizeAdmin', 'CheckPermission(Permissions.View)'], False),
                 (['Authorize(Roles="Editor")', 'CheckPermission(Permissions.View)'], True),
                 (['AllowAnonymous', 'CheckPermission(Permissions.View)'], False)]
        for attrs, has_role in cases:
            with self.subTest(attrs=attrs):
                expr = collect(self.build('aspnet', {'Api.cs': ''}, attrs=attrs))['entry_requirements']['0']
                leaves = self.leaves(expr)
                self.assertIn(('unknown', 'Custom ASP.NET authorization attribute: CheckPermission'), leaves)
                self.assertEqual(('role', 'Editor') in leaves, has_role)
                if not has_role:
                    self.assertNotIn(('authenticated', None), leaves)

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

    def test_django_entry_evidence_separates_registration_and_handler_lines(self):
        build = self.build('django', {'views.py': 'def handler(): pass\n', 'urls.py': 'urlpatterns = []\n'},
                           attrs=['roles_required("Editor")'],
                           route={'path': '^graphql/$', 'file': 'urls.py', 'line': 18})
        build.entries[0][9] = 18
        build.m.F[0][2] = 1
        result = collect(build)
        evidence = result['entry_evidence']['0']
        self.assertEqual([(item['path'], item['line']) for item in evidence], [('urls.py', 18), ('views.py', 1)])
        editor = next(role for role in result['roles'] if role['label'] == 'Editor')
        self.assertIn({'path': 'views.py', 'line': 1,
                       'detail': 'Role required by an entry or policy; assignment is not known'}, editor['evidence'])
        build.routes[0]['file'] = 'excluded.py'
        self.assertEqual(collect(build)['entry_evidence']['0'][0]['line'], 1)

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

    def test_role_metadata_precedes_large_source_within_unchanged_budget(self):
        cases = [
            ('wordpress', 'wp-admin/includes/schema.php', "<?php add_role('editor', 'Editor', ['edit'=>true]);", 'editor'),
            ('joomla', 'installation/sql/mysql/base.sql', "INSERT INTO `#__usergroups` VALUES (1,0,1,2,'Public');", 'Public'),
            ('drupal', 'config/user.role.editor.yml', 'id: editor\npermissions: [edit]\n', 'editor'),
            ('symfony', 'config/packages/security.yaml', 'security:\n  role_hierarchy:\n    ROLE_EDITOR: ROLE_USER\n', 'ROLE_EDITOR'),
            ('phpbb', 'install/schemas/schema_data.sql', "INSERT INTO phpbb_acl_roles (role_name) VALUES ('ROLE_EDITOR');", 'ROLE_EDITOR'),
            ('moodle', 'mod/example/db/access.php', "<?php $capabilities=['mod/example:edit'=>['archetypes'=>['editor'=>CAP_ALLOW]]];", 'editor'),
            ('mediawiki', 'includes/MainConfigSchema.php', "<?php public const GroupPermissions = ['default'=>['editor'=>['edit'=>true]]];", 'editor'),
            ('codeigniter', 'app/Config/AuthGroups.php', "<?php public array $groups=['editor'=>['title'=>'Editor']];", 'editor'),
            ('aspnet', 'Startup.cs', 'new IdentityRole("Editor");', 'Editor'),
            ('django', 'accounts/fixtures/groups.json', '[{"model":"auth.group","fields":{"name":"editor","permissions":[]}}]', 'editor'),
        ]
        for framework, path, source, role in cases:
            with self.subTest(framework=framework):
                budget = len(source.encode()) + 32
                build = self.build(framework, {path: source, 'a-large.php': '<?php\n' + ' ' * budget,
                                              'z-helper.php': '<?php\n'}, prefix='app/')
                with mock.patch('codemapper.role_adapters.MAX_TOTAL', budget):
                    collector = Collector(build, framework)
                    rows = collector.collect()
                self.assertIn(role, [row['label'] for row in rows])
                self.assertIn('app/' + path, collector.sources)
                self.assertNotIn('app/a-large.php', collector.sources)
                self.assertLessEqual(sum(len(value.encode()) for value in collector.sources.values()), budget)
                self.assertTrue(any('retained-source budget' in limit for limit in collector.limits))

    def test_retained_composer_lock_can_identify_role_package(self):
        sources = {'composer.lock': '{"packages":[{"name":"spatie/laravel-permission"}]}',
                   'database/seeders/Roles.php': "<?php Role::create(['name'=>'editor']);"}
        rows = collect(self.build('laravel', sources))['roles']
        self.assertIn('editor', [row['label'] for row in rows])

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
