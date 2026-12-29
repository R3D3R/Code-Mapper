"""Bounded source excerpts stay separate from proven flows and guards."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core, source_context


class SourceContextTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='codemap-context-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.model = 'administrator/components/com_example/src/Model/ClientsModel.php'
        self.parent = 'libraries/src/MVC/Model/ListModel.php'
        self.template = 'administrator/components/com_example/tmpl/clients/default.php'
        self.form = 'administrator/components/com_example/forms/client.xml'
        self.unrelated = 'other/src/Unrelated.php'
        self._write(self.model, [
            '<?php', 'class ClientsModel extends ListModel {',
            "  $config['filter_fields'] = [", "    'contact', 'a.contact',", '  ];',
            '  function getList() {', '    $query = makeQuery();', '    $db = database();',
            '    // Sort the list.',
            "    $query->order($this->getState('list.ordering', 'a.name'));",
            '  }', '}',
        ])
        self._write(self.parent, [
            '<?php', 'class ListModel {',
            "  $value = $app->getUserStateFromRequest('ordercol', 'filter_order', $ordering);",
            '  if (!in_array($value, $this->filter_fields)) { $value = $ordering; }',
            "  $this->setState('list.ordering', $value);", '}',
        ])
        self._write(self.template, [
            '<?php', '<script>const text = "</script> Ελληνικά 🧭\u2028";</script>',
            '<?php echo $item->contact; ?>', 'after',
        ])
        self._write(self.form, [
            '<form>', '  <field', '    name="contact"', '    type="text"',
            '    required="true"', '  />', '</form>',
        ])
        self._write(self.unrelated, [
            '<?php', "setState('list.ordering', $unsafe);", '<field name="contact" />',
        ])
        self.files = [[self.model, '', 12, 'php'], [self.parent, '', 6, 'php'],
                      [self.template, '', 4, 'php']]
        self.functions = [['getList', 0, 6, 11, 0, '', ''],
                          ['(top-level)', 2, 1, 4, -1, '', '']]
        self.classes = [['class', 'ClientsModel', 0], ['class', 'ListModel', 1]]
        self.parents = [1, -1]
        self.sqlx = [[0, 10, 'Raw SQL call', []]]
        self.outx = [[1, 3, 'HTML', [], 'echo']]
        self.paths = {self.model, self.parent, self.template, self.form, self.unrelated}

    def _write(self, rel, lines):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('\n'.join(lines) + '\n', encoding='utf-8')

    def _collect(self, **kw):
        return source_context.collect(str(self.root), self.files, self.functions,
                                      self.classes, self.parents, self.sqlx,
                                      self.outx, self.paths, **kw)

    def test_exact_sites_and_scoped_unlinked_candidates(self):
        snippets, references, omitted, ref_omitted = self._collect()
        self.assertEqual((omitted, ref_omitted), (0, 0))
        self.assertEqual({(row[0], row[1]) for row in snippets}, {(0, 10), (1, 3)})
        self.assertIn("getState('list.ordering'", '\n'.join(snippets[0][3]))
        self.assertIn('<?php echo $item->contact; ?>', '\n'.join(snippets[1][3]))
        refs = {tuple(row[:2]): row[2] for row in references}
        self.assertIn(self.model, [ref[0] for ref in refs[(0, 10)]])
        self.assertIn(self.parent, [ref[0] for ref in refs[(0, 10)]])
        self.assertIn(self.form, [ref[0] for ref in refs[(1, 3)]])
        self.assertFalse(any(ref[0] == self.unrelated for row in references for ref in row[2]))
        self.assertTrue(all(ref[3].startswith('Unlinked ') for row in references for ref in row[2]))

    def test_script_text_and_unicode_are_safe_in_report_json(self):
        snippets, references, *_ = self._collect()
        output = self.root / 'map.html'
        core._write_report(output, '<script>__DATA__</script>',
                           {'sourceSnips': snippets, 'sourceRefs': references})
        html = output.read_text(encoding='utf-8')
        self.assertEqual(html.count('</script>'), 1)
        self.assertIn('\\u003c/script>', html)
        embedded = html[len('<script>'):-len('</script>')]
        self.assertIn('Ελληνικά 🧭', json.loads(embedded)['sourceSnips'][1][3][1])

    def test_budget_omissions_and_serialized_size(self):
        self._write(self.template, ['<?php echo $item->contact; ?>' for _ in range(40)])
        self.outx = [[1, line, 'HTML', [], 'echo'] for line in range(1, 41)]
        snippets, references, omitted, ref_omitted = self._collect(byte_limit=600)
        self.assertGreater(omitted, 0)
        self.assertEqual(len(snippets) + omitted, 41)  # 40 output sites and one SQL site.
        payload = {'sourceSnips': snippets, 'sourceRefs': references,
                   'sourceSnipsOmitted': omitted, 'sourceRefsOmitted': ref_omitted}
        encoded = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).replace('<', '\\u003c')
        self.assertLessEqual(len(encoded.encode('utf-8')), 600)

    def test_context_file_change_changes_review_fingerprint(self):
        _, references, *_ = self._collect()
        context_paths = {ref[0] for row in references for ref in row[2]}
        self.assertIn(self.form, context_paths)
        selected = {row[0] for row in self.files} | context_paths
        first = core._file_fingerprint(str(self.root), selected)
        (self.root / self.form).write_text('<form><field name="contact" /></form>\n')
        self.assertNotEqual(first, core._file_fingerprint(str(self.root), selected))

    def test_map_fingerprint_tracks_external_roles_and_profile(self):
        self.assertEqual(core._map_fingerprint({'value': 1, 'generated': 'one'}),
                         core._map_fingerprint({'value': 1, 'generated': 'two'}))
        source = self.root / 'python-app'
        source.mkdir()
        (source / 'app.py').write_text('from flask import Flask\napp = Flask(__name__)\n'
                                       '@app.get("/hello")\ndef hello():\n    return "hello"\n')
        output = self.root / 'python-map.html'
        profile = self.root / 'extra.json'
        profile.write_text(json.dumps({'language': 'py', 'texts': {'review': 'one'}}))

        def scan(**options):
            return core.run(str(source), dict(out=str(output), return_data=True,
                                              extra_profiles=[str(profile)], **options))['data']

        first = scan()
        self.assertRegex(first['mapFingerprint'], r'^[a-f0-9]{64}$')
        self.assertEqual(first['mapFingerprint'], scan()['mapFingerprint'])
        profile.write_text(json.dumps({'language': 'py', 'texts': {'review': 'two'}}))
        changed_profile = scan()
        self.assertEqual(first['sourceFingerprint'], changed_profile['sourceFingerprint'])
        self.assertEqual(first['analysisFingerprint'], changed_profile['analysisFingerprint'])
        self.assertNotEqual(first['mapFingerprint'], changed_profile['mapFingerprint'])

        scope = changed_profile['auth']['roles'][0]['scope']
        snapshot = self.root / 'roles.json'
        role = {'scope': scope, 'label': 'Review user', 'authenticated': True, 'permissions': ['view']}
        snapshot.write_text(json.dumps({'version': 1, 'roles': [role]}))
        first_role = scan(roles=str(snapshot))
        role['permissions'] = ['view', 'edit']
        snapshot.write_text(json.dumps({'version': 1, 'roles': [role]}))
        changed_role = scan(roles=str(snapshot))
        self.assertEqual(first_role['sourceFingerprint'], changed_role['sourceFingerprint'])
        self.assertEqual(first_role['analysisFingerprint'], changed_role['analysisFingerprint'])
        self.assertNotEqual(first_role['mapFingerprint'], changed_role['mapFingerprint'])


if __name__ == '__main__':
    unittest.main()
