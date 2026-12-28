"""C syntax/preprocessor regressions; fixture programs are never compiled or executed."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper.extractors import c_ast

HAS_C = all(importlib.util.find_spec(name) for name in ('pcpp', 'pycparser'))


@unittest.skipUnless(HAS_C, 'optional C parser dependencies not installed')
class CExtractorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-c-parser-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def extract(self, files, profile=None, retained=None, analyzer=None):
        for rel, source in files.items():
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(source)
        # Parser tests isolate structural facts from the separate taint analyzer.
        stub = types.ModuleType('codemapper.extractors.c_flow')
        stub.analyze = analyzer or (lambda *args, **kwargs: {})
        with mock.patch.dict(sys.modules, {'codemapper.extractors.c_flow': stub}):
            rows = c_ast.extract(str(self.root), retained or list(files), profile or {})
        return {row['p']: row for row in rows}

    def test_functions_types_case_and_static_linkage(self):
        rows = self.extract({'src/main.c': '''static int helper(char *p) { return 1; }
int Parse(int value) { return value; }
int parse(void) { return 0; }
int main(int argc, char **argv) { return helper(argv[1]); }
'''})
        functions = {f['n']: f for f in rows['src/main.c']['fn']}
        self.assertEqual(set(functions), {'helper', 'Parse', 'parse', 'main'})
        self.assertEqual(functions['helper']['vis'], 'static')
        self.assertEqual(functions['helper']['q'], 'src/main.c::helper')
        self.assertEqual(functions['Parse']['q'], 'Parse')
        self.assertEqual(functions['main']['pn'], ['argc', 'argv'])
        self.assertEqual(functions['main']['l'], 4)
        self.assertEqual(functions['main']['tu'], ['src/main.c'])

    def test_prior_static_declarations_keep_definitions_file_local(self):
        rows = self.extract({'one.c': '''static int helper(void);
int helper(void) { return 1; }
static int another(void);
extern int another(void) { return 2; }
''', 'two.c': 'int helper(void) { return 3; }\n'})
        self.assertTrue(all(f['vis'] == 'static' for f in rows['one.c']['fn']))
        self.assertEqual(rows['two.c']['fn'][0]['vis'], '')

    def test_legacy_parameters_and_closing_braces_keep_correct_locations(self):
        rows = self.extract({'old.c': '''int helper(value, count)
char *value;
int count;
{
    if (count) { return value[0]; }
    return 0;
}
'''})
        fn = rows['old.c']['fn'][0]
        self.assertEqual(fn['pn'], ['value', 'count'])
        self.assertEqual(fn['pt'], {'value': 'char *', 'count': 'int'})
        self.assertEqual(fn['e'], 7)

    def test_recursive_local_headers_keep_source_coordinates_and_include_edges(self):
        rows = self.extract({
            'src/main.c': '#include "../include/api.h"\nint main(void) { return inner(); }\n',
            'include/api.h': '#include "detail.h"\n',
            'include/detail.h': '#pragma once\nstatic int inner(void) { return 1; }\n',
        })
        self.assertEqual(rows['src/main.c']['top']['inc'][0][3]['target'], 'include/api.h')
        self.assertEqual(rows['include/api.h']['top']['inc'][0][3]['target'], 'include/detail.h')
        fn = rows['include/detail.h']['fn'][0]
        self.assertEqual((fn['n'], fn['l'], fn['tu']), ('inner', 2, ['src/main.c']))
        self.assertNotIn(str(self.root), str(rows))

    def test_function_and_include_macros_expand_in_active_configuration(self):
        rows = self.extract({
            'main.c': '#define HEADER "api.h"\n#define FN(name) int name(void) { return 1; }\n#include HEADER\nFN(generated)\n#if ENABLED\nFN(selected)\n#else\nFN(other)\n#endif\n',
            'api.h': 'typedef int my_int;\n',
        }, {'c_defines': {'ENABLED': 1}})
        self.assertEqual({f['n'] for f in rows['main.c']['fn']}, {'generated', 'selected'})
        inc = rows['main.c']['top']['inc'][0]
        self.assertEqual(inc[:3], ['HEADER', 3, 1])
        self.assertEqual(inc[3]['target'], 'api.h')

    def test_inactive_include_is_not_followed(self):
        rows = self.extract({'main.c': '#if 0\n#include "missing.h"\n#endif\nint main(void){return 0;}\n'})
        self.assertNotIn('inc', rows['main.c']['top'])
        self.assertFalse(rows['main.c']['limits'])

    def test_configured_include_directories_resolve_angle_headers(self):
        rows = self.extract({'src/main.c': '#include <api.h>\nint main(void){return HELPER;}\n',
                             'public/api.h': '#define HELPER 1\n'}, {'c_include_dirs': ['public']})
        self.assertNotIn('err', rows['src/main.c'])
        self.assertEqual(rows['src/main.c']['top']['inc'][0][3]['target'], 'public/api.h')

    def test_system_header_shims_are_explicit_and_never_file_guesses(self):
        rows = self.extract({'main.c': '#include <stdio.h>\n#include <stdlib.h>\nint main(void){FILE *f; size_t n; return 0;}\n',
                             'unrelated/stdio.h': 'int unrelated(void) { return 1; }\n'})
        self.assertNotIn('err', rows['main.c'])
        self.assertTrue(all(x[3]['target'] is None for x in rows['main.c']['top']['inc']))
        self.assertTrue(any('minimal parser declarations' in x for x in rows['main.c']['limits']))

    def test_quoted_system_headers_and_inttypes_formats_use_explicit_shims(self):
        rows = self.extract({'main.c': '''#include "stdio.h"
#include <inttypes.h>
FILE *stream(void) { return 0; }
int report(uint64_t value) {
    printf("%" PRIu64 " %" PRIdMAX, value, value);
    return scanf("%" SCNu64, &value);
}
'''})
        self.assertNotIn('err', rows['main.c'])
        self.assertEqual({fn['n'] for fn in rows['main.c']['fn']}, {'stream', 'report'})
        self.assertTrue(any('minimal parser declarations' in text for text in rows['main.c']['limits']))
        self.assertTrue(all(row[3]['target'] is None for row in rows['main.c']['top']['inc']))

    def test_line_and_pragma_directives_keep_physical_locations(self):
        rows = self.extract({'main.c': '''#pragma
#pragma pack(push, 1)
struct item { char value; int number; };
#pragma pack(pop)
#line 500 "/external/generated.c"
int main(void) { return 0; }
'''})
        self.assertNotIn('err', rows['main.c'])
        self.assertEqual(rows['main.c']['fn'][0]['l'], 6)
        self.assertEqual(rows['main.c']['fn'][0]['e'], 6)
        self.assertTrue(any('#pragma directive is ignored' in text for text in rows['main.c']['limits']))
        self.assertTrue(any('#line directive is ignored' in text for text in rows['main.c']['limits']))

    def test_excluded_headers_are_not_reopened(self):
        rows = self.extract({'main.c': '#include "excluded.h"\nint main(void){return 0;}\n',
                             'excluded.h': '#error MUST_NOT_BE_READ\n'}, retained=['main.c'])
        self.assertNotIn('excluded.h', rows)
        self.assertNotIn('err', rows['main.c'])
        self.assertIsNone(rows['main.c']['top']['inc'][0][3]['target'])
        self.assertTrue(any('outside the retained files' in x for x in rows['main.c']['limits']))
        self.assertNotIn('MUST_NOT_BE_READ', str(rows))

    def test_external_and_symlink_includes_are_never_read(self):
        outside = self.root / 'outside.h'
        outside.write_text('#error EXTERNAL_CONTENT\n')
        project = self.root / 'project'
        project.mkdir()
        (project / 'link.h').symlink_to(outside)
        (project / 'main.c').write_text('#include "../outside.h"\n#include "link.h"\nint main(void){return 0;}\n')
        stub = types.ModuleType('codemapper.extractors.c_flow')
        stub.analyze = lambda *args, **kwargs: {}
        with mock.patch.dict(sys.modules, {'codemapper.extractors.c_flow': stub}):
            rows = {r['p']: r for r in c_ast.extract(str(project), ['main.c', 'link.h'], {})}
        self.assertIn('err', rows['link.h'])
        self.assertTrue(all(x[3]['target'] is None for x in rows['main.c']['top']['inc']))
        self.assertNotIn('EXTERNAL_CONTENT', str(rows))

    def test_header_only_projects_and_duplicate_tu_headers(self):
        rows = self.extract({'api.h': '#ifndef API_H\n#define API_H\nstatic int helper(void){return 1;}\n#endif\n'})
        self.assertEqual(rows['api.h']['fn'][0]['tu'], ['api.h'])
        rows = self.extract({'one.c': '#include "api.h"\nint one(void){return helper();}\n',
                             'two.c': '#include "api.h"\nint two(void){return helper();}\n',
                             'api.h': '#pragma once\nstatic int helper(void){return 1;}\n'})
        self.assertEqual(len(rows['api.h']['fn']), 1)
        self.assertEqual(rows['api.h']['fn'][0]['tu'], ['one.c', 'two.c'])

    def test_parse_errors_and_unknown_headers_are_visible(self):
        rows = self.extract({'bad.c': 'int broken( {\n', 'missing.c': '#include "missing.h"\nunknown_type value;\n'})
        self.assertIn('err', rows['bad.c'])
        self.assertIn('err', rows['missing.c'])
        self.assertTrue(any('C parse failed' in x for x in rows['bad.c']['limits']))
        self.assertTrue(any('include is outside' in x for x in rows['missing.c']['limits']))

    def test_header_variants_preserve_context_and_merge_facts(self):
        def analyze(fn, *args, **kwargs):
            return {'c': [[fn.body.block_items[0].expr.name.name, fn.coord.line]]}
        rows = self.extract({'one.c': '#define TARGET left\n#include "api.h"\n',
                             'two.c': '#define TARGET right\n#include "api.h"\n',
                             'three.c': '#define TARGET left\n#include "api.h"\n',
                             'api.h': 'static int helper(void) { return TARGET(); }\n'}, analyzer=analyze)
        fn = rows['api.h']['fn'][0]
        self.assertEqual({row[0] for row in fn['f']['c']}, {'left', 'right'})
        self.assertEqual(len(fn['contexts']), 2)
        self.assertEqual(sorted(len(ctx['tu']) for ctx in fn['contexts']), [1, 2])
        self.assertTrue(any('separate translation-unit' in text for text in rows['api.h']['notes']))

    def test_function_recursion_limits_do_not_drop_structural_records(self):
        def analyze(*args, **kwargs):
            raise RecursionError('nested initializer')
        rows = self.extract({'main.c': 'int main(void){return 0;}\n'}, analyzer=analyze)
        self.assertNotIn('err', rows['main.c'])
        self.assertEqual(rows['main.c']['fn'][0]['n'], 'main')
        self.assertTrue(any('nesting limit' in text for text in rows['main.c']['limits']))

    def test_absolute_include_diagnostics_do_not_export_local_scan_root(self):
        rows = self.extract({'main.c': '#include "%s/secret.h"\nint main(void){return 0;}\n' % self.root})
        self.assertNotIn(str(self.root), str(rows))
        self.assertIn('(source root)', str(rows['main.c']['limits']))

    def test_preprocessing_limits_stop_unbounded_includes(self):
        with mock.patch.object(c_ast, 'MAX_INCLUDE_DEPTH', 4):
            rows = self.extract({'main.c': '#include "a.h"\n', 'a.h': '#include "a.h"\n'})
        self.assertTrue(any('nesting limit' in str(row) for row in rows.values()))

    def test_repeated_empty_includes_and_source_sizes_are_bounded(self):
        with mock.patch.object(c_ast, 'MAX_INCLUDE_FILES', 3):
            rows = self.extract({'main.c': '#include "empty.h"\n' * 8, 'empty.h': ''})
        self.assertTrue(any('repeated include work limit' in text for text in rows['main.c']['limits']))
        with mock.patch.object(c_ast, 'MAX_SOURCE_BYTES', 8):
            rows = self.extract({'large.c': 'int main(void){return 0;}\n'})
        self.assertIn('source size limit', rows['large.c']['err'])
        with mock.patch.object(c_ast, 'MAX_TOTAL_SOURCE_BYTES', 8):
            rows = self.extract({'one.c': 'int a;\n', 'two.c': 'int b;\n'})
        self.assertIn('total size limit', rows['two.c']['err'])

    def test_profiles_cannot_inject_directives_or_external_include_paths(self):
        for profile in ({'c_include_dirs': ['/tmp']}, {'c_include_dirs': ['../outside']},
                        {'c_include_dirs': '/tmp'}, {'c_defines': []}, {'c_defines': {'X': []}},
                        {'c_defines': {'X': '1\n#include "secret.h"'}}):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                self.extract({'main.c': 'int main(void){return 0;}\n'}, profile)


if __name__ == '__main__':
    unittest.main()
