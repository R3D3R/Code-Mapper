"""C syntax/preprocessor regressions; fixture programs are never compiled or executed."""
import builtins
import importlib.util
import os
from pathlib import Path
import signal
import sys
import tempfile
import threading
import time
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

    def extract(self, files, profile=None, retained=None, analyzer=None, progress=None):
        for rel, source in files.items():
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(source)
        # Parser tests isolate structural facts from the separate taint analyzer.
        stub = types.ModuleType('codemapper.extractors.c_flow')
        stub.analyze = analyzer or (lambda *args, **kwargs: {})
        with mock.patch.dict(sys.modules, {'codemapper.extractors.c_flow': stub}):
            rows = c_ast.extract(str(self.root), retained or list(files), profile or {}, progress=progress)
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
        self.assertFalse(rows['src/main.c']['top']['inc'][0][3]['guessed'])

    def test_unique_retained_include_suffix_is_a_guess(self):
        rows = self.extract({'src/main.c': '#include "api/detail.h"\nint main(void){return helper();}\n',
                             'vendor/api/detail.h': 'static int helper(void){return 1;}\n'})
        inc = rows['src/main.c']['top']['inc'][0][3]
        self.assertEqual(inc['target'], 'vendor/api/detail.h')
        self.assertTrue(inc['guessed'])
        self.assertNotIn('err', rows['src/main.c'])
        self.assertEqual(rows['vendor/api/detail.h']['fn'][0]['tu'], ['src/main.c'])
        self.assertTrue(any('unique retained path as a guess' in note for note in rows['src/main.c']['limits']))
        self.assertEqual(sum('guessed include paths' in note for note in rows['src/main.c']['limits']), 1)

    def test_angle_system_header_does_not_guess_unrelated_project_suffix(self):
        rows = self.extract({'src/main.c': '#include <syslog.h>\nint main(void){return 0;}\n',
                             'win32/syslog.h': 'int windows_only(void);\n'})
        inc = rows['src/main.c']['top']['inc'][0][3]
        self.assertIsNone(inc['target'])
        self.assertFalse(inc['guessed'])
        self.assertNotIn('err', rows['src/main.c'])
        self.assertTrue(any('include is outside the retained files' in note for note in rows['src/main.c']['limits']))

    def test_repeated_quoted_evidence_infers_angle_header_as_guess(self):
        files = {'public/api.h': '#define API_VALUE 7\n',
                 'src/angle.c': '#include <api.h>\nint angle(void){return API_VALUE;}\n'}
        files.update({'src/owner%d.c' % n: '#include "api.h"\nint owner%d(void){return API_VALUE;}\n' % n
                      for n in range(8)})
        rows = self.extract(files)
        inc = rows['src/angle.c']['top']['inc'][0][3]
        self.assertEqual(inc['target'], 'public/api.h')
        self.assertTrue(inc['guessed'])
        self.assertNotIn('err', rows['src/angle.c'])
        self.assertTrue(any('repeated quoted include evidence as a guess' in note
                            for note in rows['src/angle.c']['limits']))

    def test_multiple_header_spellings_can_establish_an_include_directory(self):
        files = {'include/api%d.h' % n: '#define VALUE_%d %d\n' % (n, n) for n in range(4)}
        files['src/angle.c'] = '#include <api0.h>\nint angle(void){return VALUE_0;}\n'
        files.update({'src/owner%d.c' % n: '#include "api%d.h"\nint owner%d(void){return VALUE_%d;}\n' % (n, n, n)
                      for n in range(4)})
        rows = self.extract(files)
        inc = rows['src/angle.c']['top']['inc'][0][3]
        self.assertEqual(inc['target'], 'include/api0.h')
        self.assertTrue(inc['guessed'])

    def test_weak_or_ambiguous_evidence_does_not_resolve_angle_header(self):
        weak = self.extract({'src/angle.c': '#include <api.h>\nint angle(void){return 0;}\n',
                             'src/owner.c': '#include "api.h"\nint owner(void){return 0;}\n',
                             'public/api.h': '#define API_VALUE 7\n'})
        self.assertIsNone(weak['src/angle.c']['top']['inc'][0][3]['target'])
        ambiguous_files = {'src/angle.c': '#include <api.h>\nint angle(void){return 0;}\n',
                           'public/api.h': '#define API_VALUE 7\n',
                           'other/api.h': '#define API_VALUE 8\n'}
        ambiguous_files.update({'src/owner%d.c' % n: '#include "api.h"\nint owner%d(void){return 0;}\n' % n
                                for n in range(8)})
        ambiguous = self.extract(ambiguous_files)
        self.assertIsNone(ambiguous['src/angle.c']['top']['inc'][0][3]['target'])

    def test_inferred_header_evidence_is_scoped_and_exclusions_are_respected(self):
        files = {'shared/api.h': '#define API_VALUE 7\n',
                 'other/main.c': '#include <api.h>\nint main(void){return 0;}\n'}
        files.update({'first/owner%d.c' % n: '#include "api.h"\nint owner%d(void){return 0;}\n' % n
                      for n in range(8)})
        rows = self.extract(files)
        self.assertIsNone(rows['other/main.c']['top']['inc'][0][3]['target'])
        retained = ['other/main.c', 'shared/api.h']
        excluded = self.extract(files, retained=retained)
        self.assertIsNone(excluded['other/main.c']['top']['inc'][0][3]['target'])
        self.assertTrue(all('first/' not in str(row) for row in excluded.values()))

    def test_system_and_platform_header_shadows_are_not_inferred(self):
        files = {'win32/syslog.h': '#define SYSLOG_VALUE 1\n',
                 'win32/time.h': '#define TIME_VALUE 1\n',
                 'src/main.c': '#include <syslog.h>\n#include <time.h>\nint main(void){return 0;}\n'}
        files.update({'src/owner%d.c' % n: '#include "syslog.h"\n#include "time.h"\nint owner%d(void){return 0;}\n' % n
                      for n in range(8)})
        rows = self.extract(files)
        includes = rows['src/main.c']['top']['inc']
        self.assertEqual([row[3]['target'] for row in includes], [None, None])
        self.assertTrue(all(not row[3]['guessed'] for row in includes))

    def test_inference_evidence_limit_is_reported_without_forcing_a_target(self):
        files = {'include/api.h': '#define API_VALUE 1\n',
                 'src/angle.c': '#include <api.h>\nint angle(void){return 0;}\n'}
        files.update({'src/owner%d.c' % n: '#include "api.h"\nint owner%d(void){return 0;}\n' % n
                      for n in range(8)})
        with mock.patch.object(c_ast, 'MAX_INFERRED_INCLUDE_EVIDENCE', 2):
            rows = self.extract(files)
        self.assertIsNone(rows['src/angle.c']['top']['inc'][0][3]['target'])
        self.assertTrue(any('inference stopped' in note
                            for row in rows.values() for note in row['limits']))

    def test_commented_out_directives_do_not_infer_include_directories(self):
        files = {'include/api.h': '#define API_VALUE 1\n',
                 'src/angle.c': '#include <api.h>\nint angle(void){return 0;}\n'}
        files.update({'src/owner%d.c' % n: '/*\n#include "api.h"\n*/\n// #include "api.h"\nint owner%d(void){return 0;}\n' % n
                      for n in range(8)})
        rows = self.extract(files)
        self.assertIsNone(rows['src/angle.c']['top']['inc'][0][3]['target'])

    def test_literal_inactive_blocks_and_continuations_are_not_include_evidence(self):
        files = {'include/api.h': '#define API_VALUE 1\n',
                 'src/angle.c': '#include <api.h>\nint angle(void){return 0;}\n'}
        files.update({'src/owner%d.c' % n: '#if 0\n#include "api.h"\n#endif\nint owner%d(void){return 0;}\n' % n
                      for n in range(8)})
        rows = self.extract(files)
        self.assertIsNone(rows['src/angle.c']['top']['inc'][0][3]['target'])
        self.assertEqual(list(c_ast._literal_quoted_includes('#define X \\\n#include "api.h"\n')),
                         [])

    def test_local_include_wins_and_ambiguous_suffix_is_not_followed(self):
        rows = self.extract({'src/main.c': '#include "api.h"\nint main(void){return helper();}\n',
                             'src/api.h': 'static int helper(void){return 1;}\n',
                             'elsewhere/api.h': 'static int other(void){return 2;}\n'})
        inc = rows['src/main.c']['top']['inc'][0][3]
        self.assertEqual(inc['target'], 'src/api.h')
        self.assertFalse(inc['guessed'])
        rows = self.extract({'app/main.c': '#include "api.h"\nint main(void){return 0;}\n',
                             'left/api.h': 'int left(void);\n', 'right/api.h': 'int right(void);\n'})
        inc = rows['app/main.c']['top']['inc'][0][3]
        self.assertIsNone(inc['target'])
        self.assertFalse(inc['guessed'])
        self.assertTrue(any('ambiguous retained paths' in note for note in rows['app/main.c']['limits']))

    def test_parse_progress_reports_bounded_relative_paths_and_failures(self):
        events = []
        rows = self.extract({'src/good.c': 'int good(void){return 1;}\n', 'src/bad.c': 'int bad( {\n'},
                            progress=events.append)
        self.assertIn('err', rows['src/bad.c'])
        self.assertEqual([event['phase'] for event in events], ['start', 'done', 'start', 'done'])
        self.assertEqual([event['attempted'] for event in events], [0, 1, 1, 2])
        self.assertEqual(events[-1]['total_units'], 2)
        self.assertEqual(events[-1]['parsed'], 1)
        self.assertEqual(events[-1]['failed'], 1)
        self.assertEqual(events[-1]['covered'], 1)
        self.assertEqual(events[-1]['total_files'], 2)
        self.assertTrue(all(event['unit_kind'] == 'translation unit' and event['current'].startswith('src/')
                            and str(self.root) not in str(event) for event in events))

    def test_warning_directive_records_diagnostic_without_dropping_functions(self):
        rows = self.extract({'main.c': '#warning review this build configuration\nint main(void){return 0;}\n'})
        self.assertNotIn('err', rows['main.c'])
        self.assertEqual([fn['n'] for fn in rows['main.c']['fn']], ['main'])
        self.assertTrue(any('#warning directive recorded' in note for note in rows['main.c']['limits']))

    def test_active_error_directive_reports_configuration_failure(self):
        rows = self.extract({'main.c': '#if 0\n#error inactive\n#endif\n#error active\nint main(void){return 0;}\n'})
        self.assertIn('err', rows['main.c'])
        self.assertEqual(rows['main.c']['fn'], [])
        self.assertTrue(any('main.c:4: Active C #error directive (selected build configuration may be incomplete)' == note
                            for note in rows['main.c']['limits']))
        self.assertFalse(any('inactive' in note or 'Unsupported preprocessor directive #error' in note
                             for note in rows['main.c']['limits']))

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

    def test_posix_setjmp_shim_parses_sigjmp_buf_declarations(self):
        rows = self.extract({'main.c': '#include <setjmp.h>\nstatic sigjmp_buf state;\nint main(void){return sigsetjmp(state, 1);}\n'})
        self.assertNotIn('err', rows['main.c'])
        self.assertEqual([fn['n'] for fn in rows['main.c']['fn']], ['main'])
        self.assertTrue(any('minimal parser declarations' in text for text in rows['main.c']['limits']))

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
        with mock.patch.object(c_ast, 'MAX_TOTAL_SOURCE_BYTES', 14):
            rows = self.extract({'a.c': 'int a;\n', 'b.c': 'int blocked;\n', 'c.c': 'int c;\n'})
        self.assertIn('total size limit', rows['b.c']['err'])
        self.assertNotIn('err', rows['c.c'])

    def test_profiles_cannot_inject_directives_or_external_include_paths(self):
        for profile in ({'c_include_dirs': ['/tmp']}, {'c_include_dirs': ['../outside']},
                        {'c_include_dirs': '/tmp'}, {'c_defines': []}, {'c_defines': {'X': []}},
                        {'c_defines': {'X': '1\n#include "secret.h"'}},
                        {'c_parse_timeout_seconds': 0}, {'c_parse_timeout_seconds': 301},
                        {'c_parse_timeout_seconds': None},
                        {'c_parse_timeout_seconds': True}, {'c_parse_timeout_seconds': '30'},
                        {'c_parse_timeout_seconds': float('nan')}):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                self.extract({'main.c': 'int main(void){return 0;}\n'}, profile)

    def test_parse_timeout_is_opt_in(self):
        with mock.patch.object(c_ast, '_parse_deadline', side_effect=AssertionError('unexpected deadline')):
            rows = self.extract({'main.c': 'int main(void){return 0;}\n'})
        self.assertNotIn('err', rows['main.c'])

    def test_worker_count_validation(self):
        target = self.root / 'main.c'
        target.write_text('int main(void){return 0;}\n')
        for value in (0, 5, True, 1.5, '2'):
            with self.subTest(workers=value), self.assertRaises(ValueError):
                c_ast.extract(str(self.root), ['main.c'], {}, workers=value)

    def test_auto_workers_fall_back_without_importable_main(self):
        files = {'%02d.c' % i: 'int fn_%s(void){return 1;}\n' % i for i in range(32)}
        with mock.patch.object(c_ast, '_can_spawn_workers', return_value=False), \
             mock.patch.object(c_ast.concurrent.futures, 'ProcessPoolExecutor', side_effect=AssertionError('unexpected pool')):
            rows = self.extract(files)
            with self.assertRaisesRegex(ValueError, 'importable Python entry script'):
                c_ast.extract(str(self.root), list(files), {}, workers=2)
        self.assertEqual(sum(len(row['fn']) for row in rows.values()), 32)

    def test_parallel_records_match_sequential_header_variants(self):
        files = {
            'src/a.c': '#define TARGET left\n#include "../include/api.h"\nint left(int v){return v+1;}\nint first(int v){return helper(v);}\n',
            'src/b.c': '#define TARGET right\n#include "../include/api.h"\nint right(int v){return v+2;}\nint second(int v){return helper(v);}\n',
            'src/bad.c': 'int broken( {\n',
            'include/api.h': 'static int helper(int v){return TARGET(v);}\n',
        }
        for rel, source in files.items():
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(source)
        rels = list(files)
        sequential = c_ast.extract(str(self.root), rels, {}, workers=1)
        events = []
        parallel = c_ast.extract(str(self.root), rels, {}, progress=events.append, workers=2)
        self.assertEqual(parallel, sequential)
        header = next(row for row in parallel if row['p'] == 'include/api.h')
        self.assertEqual(header['fn'][0]['tu'], ['src/a.c', 'src/b.c'])
        self.assertEqual(len(header['fn'][0]['contexts']), 2)
        done = [event for event in events if event['phase'] == 'done' and event['unit_kind'] == 'translation unit']
        self.assertEqual(len(done), 3)
        self.assertEqual(done[-1]['unit_done'], 3)
        self.assertEqual(done[-1]['unit_total'], 3)
        self.assertEqual(done[-1]['failed'], 1)
        self.assertEqual(done[-1]['header_total'], 0)
        self.assertTrue(all(len(event['active']) <= 8 and str(self.root) not in str(event) for event in events))
        self.assertTrue(all(event['active_kind'] == 'in_flight' for event in events))

    def test_out_of_order_worker_completion_still_merges_in_source_order(self):
        rels = ['%02d.c' % i for i in range(20)]
        for i, name in enumerate(rels):
            (self.root / name).write_text('int fn_%s(void){return 1;}\n' % i)
        expected = c_ast.extract(str(self.root), rels, {}, workers=1)
        state = {'submitted': [], 'before_first': 0, 'spooled': 0}

        class FakePool:
            def __init__(self, **kwargs):
                self.context = kwargs['initargs']

            def submit(self, _fn, tu):
                future = c_ast.concurrent.futures.Future()
                future.tu = tu
                future.set_result(c_ast._parse_unit(tu, *self.context))
                state['submitted'].append(tu)
                return future

            def shutdown(self, **_kwargs):
                pass

        def reverse_wait(pending, **_kwargs):
            latest = max(pending, key=lambda future: future.tu)
            if latest.tu == rels[0]:
                state['before_first'] = len(state['submitted'])
            return {latest}, set(pending) - {latest}

        original_dumps = c_ast.pickle.dumps
        def count_spool(value, **kwargs):
            state['spooled'] += 1
            return original_dumps(value, **kwargs)

        events = []
        with mock.patch.object(c_ast.concurrent.futures, 'ProcessPoolExecutor', FakePool), \
             mock.patch.object(c_ast.concurrent.futures, 'wait', side_effect=reverse_wait), \
             mock.patch.object(c_ast.pickle, 'dumps', side_effect=count_spool):
            actual = c_ast.extract(str(self.root), rels, {}, progress=events.append, workers=2)
        self.assertEqual(actual, expected)
        self.assertEqual([event['current'] for event in events if event['phase'] == 'done'][-1], rels[0])
        self.assertEqual(state['before_first'], len(rels))
        self.assertGreater(state['spooled'], 0)
        capped_events = []
        with mock.patch.object(c_ast.concurrent.futures, 'ProcessPoolExecutor', FakePool), \
             mock.patch.object(c_ast.concurrent.futures, 'wait', side_effect=reverse_wait), \
             mock.patch.object(c_ast, 'MAX_PARALLEL_SPOOL_BYTES', 1):
            capped = c_ast.extract(str(self.root), rels, {}, progress=capped_events.append, workers=2)
        self.assertEqual(capped, expected)
        self.assertTrue(any(event['backpressure'] == 'spool_limit' for event in capped_events))
        self.assertTrue(any(event['phase'] == 'state' and not event['backpressure'] for event in capped_events))

    def test_progress_counts_unvisited_headers_after_c_units(self):
        (self.root / 'main.c').write_text('int main(void){return 0;}\n')
        (self.root / 'extra.h').write_text('static int helper(void){return 1;}\n')
        events = []
        rows = c_ast.extract(str(self.root), ['main.c', 'extra.h'], {}, progress=events.append, workers=1)
        self.assertEqual(len(next(row for row in rows if row['p'] == 'extra.h')['fn']), 1)
        header_done = [event for event in events if event['unit_kind'] == 'header' and event['phase'] == 'done']
        self.assertEqual(len(header_done), 1)
        self.assertEqual((header_done[0]['header_done'], header_done[0]['header_total']), (1, 1))

    def test_spool_write_error_pauses_and_keeps_results(self):
        rels = ['%02d.c' % i for i in range(3)]
        for i, name in enumerate(rels):
            (self.root / name).write_text('int fn_%s(void){return 1;}\n' % i)
        expected = c_ast.extract(str(self.root), rels, {}, workers=1)

        class FakePool:
            def __init__(self, **kwargs):
                self.context = kwargs['initargs']

            def submit(self, _fn, tu):
                future = c_ast.concurrent.futures.Future()
                future.tu = tu
                future.set_result(c_ast._parse_unit(tu, *self.context))
                return future

            def shutdown(self, **_kwargs):
                pass

        def reverse_wait(pending, **_kwargs):
            latest = max(pending, key=lambda future: future.tu)
            return {latest}, set(pending) - {latest}

        original_open = builtins.open
        partial_paths = []

        class PartialWriter:
            def __init__(self, raw):
                self.raw = raw

            def __enter__(self):
                self.raw.__enter__()
                return self

            def write(self, blob):
                self.raw.write(blob[:8])
                raise OSError('disk full')

            def __exit__(self, *args):
                return self.raw.__exit__(*args)

        def fail_spool(path, mode='r', *args, **kwargs):
            if 'codemap-c-results-' in str(path) and mode == 'wb':
                partial_paths.append(Path(path))
                return PartialWriter(original_open(path, mode, *args, **kwargs))
            return original_open(path, mode, *args, **kwargs)

        events = []
        with mock.patch.object(c_ast.concurrent.futures, 'ProcessPoolExecutor', FakePool), \
             mock.patch.object(c_ast.concurrent.futures, 'wait', side_effect=reverse_wait), \
             mock.patch.object(builtins, 'open', side_effect=fail_spool):
            actual = c_ast.extract(str(self.root), rels, {}, progress=events.append, workers=2)
        self.assertEqual(actual, expected)
        self.assertTrue(partial_paths)
        self.assertTrue(all(not path.exists() for path in partial_paths))
        self.assertTrue(any(event['backpressure'] == 'spool_unavailable' for event in events))
        self.assertTrue(any(event['phase'] == 'state' and not event['backpressure'] for event in events))

    def test_worker_failure_terminates_pool(self):
        (self.root / 'main.c').write_text('int main(void){return 0;}\n')
        state = {'terminated': False}

        class FailingPool:
            def __init__(self, **_kwargs):
                pass

            def submit(self, _fn, _tu):
                future = c_ast.concurrent.futures.Future()
                future.set_exception(RuntimeError('worker failed'))
                return future

            def terminate_workers(self):
                state['terminated'] = True

        with mock.patch.object(c_ast.concurrent.futures, 'ProcessPoolExecutor', FailingPool):
            with self.assertRaisesRegex(RuntimeError, 'worker failed'):
                c_ast.extract(str(self.root), ['main.c'], {}, workers=2)
        self.assertTrue(state['terminated'])

    def test_older_python_pool_cleanup_terminates_active_children(self):
        class FakeProcess:
            alive = True
            terminated = False
            joined = False

            def is_alive(self):
                return self.alive

            def terminate(self):
                self.terminated = True
                self.alive = False

            def join(self, **_kwargs):
                self.joined = True

        process = FakeProcess()
        pool = types.SimpleNamespace(_processes={1: process}, shutdown=mock.Mock())
        c_ast._terminate_pool(pool)
        pool.shutdown.assert_called_once_with(wait=False, cancel_futures=True)
        self.assertTrue(process.terminated and process.joined)

    def test_unavailable_result_spool_has_actionable_error(self):
        with mock.patch.object(c_ast.tempfile, 'TemporaryDirectory', side_effect=OSError('disk full')):
            with self.assertRaisesRegex(OSError, 'use one C worker'):
                c_ast._result_spool()

    @unittest.skipUnless(hasattr(signal, 'setitimer') and hasattr(signal, 'ITIMER_REAL'), 'POSIX alarm required')
    def test_slow_translation_unit_times_out_and_next_unit_parses(self):
        if any(signal.getitimer(signal.ITIMER_REAL)):
            self.skipTest('process already has an active alarm')
        original_handler = signal.getsignal(signal.SIGALRM)
        original_preprocessor = c_ast._preprocessor

        class SlowPreprocessor:
            def __init__(self, base):
                self.base = base

            def __getattr__(self, name):
                return getattr(self.base, name)

            def parse(self, text, source=None):
                if source.endswith('/a_slow.c'):
                    time.sleep(2)
                return self.base.parse(text, source=source)

        def slowed(*args, **kwargs):
            return SlowPreprocessor(original_preprocessor(*args, **kwargs))

        with mock.patch.object(c_ast, '_preprocessor', side_effect=slowed):
            rows = self.extract({'a_slow.c': 'int slow(void){return 1;}\n',
                                 'z_good.c': 'int good(void){return 1;}\n'},
                                {'c_parse_timeout_seconds': 1})
        self.assertIn('time limit reached', rows['a_slow.c']['err'])
        self.assertEqual([fn['n'] for fn in rows['z_good.c']['fn']], ['good'])
        self.assertIs(signal.getsignal(signal.SIGALRM), original_handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0)

    @unittest.skipUnless(hasattr(signal, 'setitimer') and hasattr(signal, 'ITIMER_REAL'), 'POSIX alarm required')
    def test_existing_process_alarm_is_not_replaced(self):
        if any(signal.getitimer(signal.ITIMER_REAL)):
            self.skipTest('process already has an active alarm')
        original_handler = signal.getsignal(signal.SIGALRM)
        alarm_handler = lambda _signum, _frame: None
        try:
            signal.signal(signal.SIGALRM, alarm_handler)
            signal.setitimer(signal.ITIMER_REAL, 10)
            rows = self.extract({'main.c': 'int main(void){return 0;}\n'},
                                {'c_parse_timeout_seconds': 1})
            self.assertNotIn('err', rows['main.c'])
            self.assertIs(signal.getsignal(signal.SIGALRM), alarm_handler)
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0], 8)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, original_handler)

    def test_cooperative_deadline_checks_in_non_main_thread(self):
        errors = []

        def work():
            try:
                with c_ast._parse_deadline(0.01):
                    time.sleep(0.02)
            except c_ast.PreprocessLimit as exc:
                errors.append(str(exc))

        thread = threading.Thread(target=work)
        thread.start()
        thread.join()
        self.assertEqual(len(errors), 1)
        self.assertIn('time limit reached', errors[0])


if __name__ == '__main__':
    unittest.main()
