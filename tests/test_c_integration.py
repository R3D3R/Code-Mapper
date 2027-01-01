"""Known-answer C maps across translation units, headers and input flows."""
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core, profile


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / 'tests' / 'fixtures' / 'c_project'
C_AVAILABLE = all(importlib.util.find_spec(name) for name in ('pycparser', 'pcpp'))


def function_ids(data, name):
    return [i for i, row in enumerate(data['F']) if row[0] == name]


def called_names(data, name):
    return {data['F'][target][0] for fid in function_ids(data, name)
            for target in data['C'][fid][::2]}


def flows_in(data, reader, category, source_prefix=None):
    return [row for row in data['flows']
            if data['F'][row[1]][0] == reader
            and data['sinks'][row[2]][2] == category
            and (source_prefix is None or row[0].startswith(source_prefix))]


class CProfileTests(unittest.TestCase):
    def test_profile_is_an_explicit_base_language(self):
        profiles = profile.available()
        self.assertIn('c', profiles)
        resolved = profile.resolve('c', profiles)
        self.assertEqual(resolved['language'], 'c')
        self.assertFalse(resolved.get('detect'))
        self.assertIn('main', resolved['c_entry_functions'])

    def test_c_extensions_are_separate_from_csharp_and_cpp(self):
        extensions = set(profile.available()['php']['php_extensions'])
        for path in ('main.c', 'include/api.h'):
            self.assertEqual(core.classify(path, extensions, False), 'c')
        self.assertEqual(core.classify('Program.cs', extensions, False), 'cs')
        for path in ('main.cpp', 'include/api.hpp', 'main.cc', 'main.cxx', 'main.C'):
            self.assertIsNone(core.classify(path, extensions, False))


@unittest.skipUnless(C_AVAILABLE, 'C support requires pycparser and pcpp (requirements-c.txt)')
class CIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='codemap-c-integration-')
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.base = Path(cls.tmp.name)
        cls.source = cls.base / 'source'
        shutil.copytree(FIXTURE, cls.source)
        cls.data = cls.scan(cls.source)

    @classmethod
    def scan(cls, root, **opts):
        options = {'out': str(cls.base / 'map.html'), 'return_data': True}
        options.update(opts)
        return core.run(str(root), options)['data']

    def write_source(self, name, files):
        root = self.base / name
        root.mkdir(exist_ok=True)
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return root

    def test_main_entry_headers_macros_and_conditional_code(self):
        data = self.data
        self.assertIn('C', data['langs'])
        self.assertIn('include/app.h', {row[0] for row in data['files']})
        entries = [e for e in data['entries'] if e[0] == 'C program entry']
        self.assertEqual([data['F'][e[3]][0] for e in entries], ['main'])
        self.assertEqual(entries[0][5], 'process')
        self.assertIn('run_command', called_names(data, 'main'))
        self.assertIn('header_value', called_names(data, 'main'))
        self.assertFalse(function_ids(data, 'inactive_branch'))
        self.assertFalse(function_ids(data, 'configured_branch'))
        self.assertTrue(any(row[2] >= 0 and data['files'][row[2]][0] == 'include/app.h'
                            for row in data['includes']))

    def test_input_reaches_command_sinks_through_helpers_and_returns(self):
        for reader in ('main', 'read_command', 'receive_command', 'stream_command',
                       'environment_command', 'returned_command', 'copied_command'):
            with self.subTest(reader=reader):
                self.assertTrue(flows_in(self.data, reader, 'Command execution'))
        self.assertTrue(flows_in(self.data, 'main', 'Command execution', 'argv'))
        self.assertFalse(flows_in(self.data, 'literal_control', 'Command execution'))

    def test_copy_and_format_candidates_preserve_input_flows(self):
        self.assertTrue(flows_in(self.data, 'main', 'Unbounded copy', 'argv'))
        self.assertTrue(flows_in(self.data, 'main', 'Format string', 'argv'))
        categories = {fact[0] for fid in function_ids(self.data, 'main') for fact in self.data['K'][fid]}
        self.assertIn('Unbounded copy', categories)
        self.assertIn('Format string', categories)

    def test_file_local_functions_do_not_cross_translation_units(self):
        data = self.data
        self.assertEqual(len(function_ids(data, 'helper')), 2)
        for caller, path in (('first_private', 'src/commands.c'), ('second_private', 'src/other.c')):
            with self.subTest(caller=caller):
                fid = function_ids(data, caller)[0]
                helpers = [i for i in data['C'][fid][::2] if data['F'][i][0] == 'helper']
                self.assertEqual([data['files'][data['F'][i][1]][0] for i in helpers], [path])

    def test_header_macro_variants_keep_translation_unit_call_paths(self):
        root = self.write_source('header-variants', {
            'shared.h': 'static void dispatch(char *text) { TARGET(text); }\n',
            'one.c': '''#include <stdlib.h>
static void dangerous(char *text) { system(text); }
#define TARGET dangerous
#include "shared.h"
void dangerous_caller(void) { dispatch(getenv("COMMAND")); }
''',
            'two.c': '''#include <stdio.h>
static void safe(char *text) { puts(text); }
#define TARGET safe
#include "shared.h"
int main(int argc, char **argv) { dispatch(argv[1]); return 0; }
''',
        })
        data = self.scan(root)
        variants = function_ids(data, 'dispatch')
        self.assertEqual(len(variants), 2)
        self.assertTrue(all(data['files'][data['F'][i][1]][0] == 'shared.h' for i in variants))
        selected = {}
        for caller, target in (('dangerous_caller', 'dangerous'), ('main', 'safe')):
            with self.subTest(caller=caller):
                fid = function_ids(data, caller)[0]
                selected[caller] = [i for i in data['C'][fid][::2] if i in variants]
                self.assertEqual(len(selected[caller]), 1)
                variant = selected[caller][0]
                self.assertEqual({data['F'][i][0] for i in data['C'][variant][::2]}, {target})
                self.assertFalse(data['Q'][fid])
        self.assertNotEqual(selected['dangerous_caller'], selected['main'])
        self.assertTrue(flows_in(data, 'dangerous_caller', 'Command execution'))
        self.assertFalse(flows_in(data, 'main', 'Command execution', 'argv'))
        self.assertEqual(data['cTu'][str(selected['dangerous_caller'][0])], ['one.c'])
        self.assertEqual(data['cTu'][str(selected['main'][0])], ['two.c'])
        if shutil.which('node'):
            proc = subprocess.run(['node', str(ROOT / 'tests' / 'viewer_smoke.cjs'),
                                   str(self.base / 'map.html')], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_c_function_names_remain_case_sensitive(self):
        data = self.data
        self.assertEqual(len(function_ids(data, 'CaseSink')), 1)
        self.assertEqual(len(function_ids(data, 'casesink')), 1)
        names = called_names(data, 'main')
        self.assertIn('CaseSink', names)
        self.assertIn('casesink', names)
        self.assertFalse(flows_in(data, 'casesink', 'Command execution'))
        self.assertTrue(flows_in(data, 'upper_case_only', 'Command execution'))
        self.assertFalse(flows_in(data, 'lower_case_only', 'Command execution'))

    def test_unknown_pointer_calls_remain_visible(self):
        fid = function_ids(self.data, 'unknown_callback')[0]
        self.assertIn('Dynamic call', [row[0] for row in self.data['K'][fid]])
        self.assertFalse(self.data['C'][fid])

    def test_known_function_pointer_call_has_a_call_edge_and_flow(self):
        root = self.write_source('pointer', {
            'pointer.c': '''#include <stdlib.h>
void target(const char *text) { system(text); }
int main(int argc, char **argv) {
    void (*callback)(const char *) = target;
    callback(argv[1]);
    return 0;
}
''',
        })
        data = self.scan(root)
        self.assertEqual(called_names(data, 'main'), {'target'})
        self.assertTrue(flows_in(data, 'main', 'Command execution', 'argv'))

    def test_extra_profile_controls_defines_and_header_search(self):
        root = self.write_source('configuration', {
            'src/main.c': '#include <api.h>\n#ifdef ENABLE_EXTRA\nint configured(void) { return VALUE; }\n#endif\nint main(void) { return 0; }\n',
            'headers/api.h': '#define VALUE 11\n',
        })
        extra = self.base / 'c-extra.json'
        extra.write_text(json.dumps({'language': 'c', 'c_defines': {'ENABLE_EXTRA': '1'},
                                     'c_include_dirs': ['headers']}))
        data = self.scan(root, extra_profiles=[str(extra)])
        self.assertTrue(function_ids(data, 'configured'))
        self.assertTrue(any(row[2] >= 0 and data['files'][row[2]][0] == 'headers/api.h'
                            for row in data['includes']))

    def test_oversized_c_sources_are_not_reopened_for_line_counts(self):
        from codemapper.extractors import c_ast
        root = self.write_source('source-limit', {'large.c': 'int main(void) { return 0; }\n'})
        with mock.patch.object(c_ast, 'MAX_SOURCE_BYTES', 8):
            data = self.scan(root)
        self.assertEqual(data['files'][0][2], 0)
        self.assertFalse(function_ids(data, 'main'))
        self.assertTrue(any('source size limit' in message for message in data['limits']))

    def test_variadic_process_calls_track_later_input_arguments(self):
        root = self.write_source('variadic-process', {
            'main.c': '''#include <stdlib.h>
#include <unistd.h>
void late_execl(void) { execl("fixed", "fixed", "fixed", getenv("ARGUMENT"), 0); }
void late_execlp(void) { execlp("fixed", "fixed", "fixed", getenv("ARGUMENT"), 0); }
void late_execle(void) { execle("fixed", "fixed", "fixed", getenv("ARGUMENT"), 0, 0); }
''',
        })
        data = self.scan(root)
        for reader in ('late_execl', 'late_execlp', 'late_execle'):
            with self.subTest(reader=reader):
                self.assertTrue(flows_in(data, reader, 'Command execution'))

    def test_literal_format_preserves_data_flow_without_format_candidate(self):
        root = self.write_source('literal-format', {
            'main.c': '''#include <stdlib.h>
#include <stdio.h>
int main(int argc, char **argv) {
    char buffer[128];
    snprintf(buffer, sizeof(buffer), "%s", argv[1]);
    system(buffer);
    return 0;
}
''',
        })
        data = self.scan(root)
        self.assertTrue(flows_in(data, 'main', 'Command execution', 'argv'))
        main = function_ids(data, 'main')[0]
        self.assertNotIn('Format string', [row[0] for row in data['K'][main]])

    def test_library_functions_are_candidates_without_web_access_claims(self):
        root = self.write_source('library', {'lib.c': 'static int helper(void) { return 1; }\nint exported_api(void) { return helper(); }\n'})
        data = self.scan(root)
        entries = [e for e in data['entries'] if e[0] == 'C library API (candidate)']
        self.assertEqual([data['F'][e[3]][0] for e in entries], ['exported_api'])
        self.assertTrue(all(e[5] == 'library' for e in entries))

    def test_prior_static_declaration_keeps_definition_private(self):
        source = '#include <stdlib.h>\nstatic void hidden(char *);\nvoid hidden(char *text) { system(text); }\n'
        library = self.scan(self.write_source('inherited-private-library', {'private.c': source}))
        self.assertFalse(library['entries'])
        root = self.write_source('inherited-private-call', {
            'private.c': source,
            'main.c': 'void hidden(char *);\nint main(int argc, char **argv) { hidden(argv[1]); return 0; }\n',
        })
        data = self.scan(root)
        main = function_ids(data, 'main')[0]
        self.assertFalse(data['C'][main])
        self.assertFalse(data['Q'][main])
        self.assertFalse(flows_in(data, 'main', 'Command execution'))

    def test_excluded_files_and_unsupported_cpp_do_not_enter_the_c_map(self):
        root = self.write_source('exclusions', {
            'main.c': 'int main(void) { return 0; }\n',
            'excluded/secret.c': 'int excluded_function(void) { return 1; }\n',
            'module.cpp': 'class CppOnly {};\n',
            'module.hpp': 'class CppHeader {};\n',
            'module.C': 'class UppercaseCppOnly {};\n',
        })
        data = self.scan(root, exclude_folders=['excluded'])
        self.assertEqual({row[0] for row in data['files']}, {'main.c'})
        self.assertFalse(function_ids(data, 'excluded_function'))

    def test_mixed_language_map_keeps_c_and_python_symbols_separate(self):
        root = self.write_source('mixed', {
            'main.c': 'int shared(void) { return 1; }\nint main(void) { return shared(); }\n',
            'helper.py': 'def shared():\n    return 2\n',
        })
        data = self.scan(root)
        self.assertTrue({'C', 'Python'}.issubset(data['langs']))
        main = function_ids(data, 'main')[0]
        self.assertEqual([data['files'][data['F'][i][1]][3] for i in data['C'][main][::2]], ['c'])

    @unittest.skipUnless(shutil.which('php'), 'PHP tokenizer requires php-cli')
    def test_c_php_and_python_share_one_generic_map(self):
        root = self.write_source('mixed-three', {
            'main.c': 'int shared(void) { return 1; }\nint main(void) { return shared(); }\n',
            'handler.php': '<?php function shared() { return 3; } echo shared();\n',
            'helper.py': 'def shared():\n    return 2\n',
        })
        data = self.scan(root)
        self.assertEqual(set(data['langs']), {'C', 'PHP', 'Python'})
        self.assertFalse(data['frameworks'])
        symbols = {(row[0], data['files'][row[1]][3]) for row in data['F']}
        self.assertTrue({('shared', 'c'), ('shared', 'php'), ('shared', 'py')}.issubset(symbols))
        main = function_ids(data, 'main')[0]
        self.assertEqual([data['files'][data['F'][i][1]][3] for i in data['C'][main][::2]], ['c'])

    def test_php_like_c_layout_does_not_need_a_source_profile(self):
        root = self.write_source('php-like-c', {
            'main/php.h': 'static int php_ready(void) { return 1; }\n',
            'Zend/zend.h': 'typedef int zend_value;\n',
            'main/entry.c': '#include "php.h"\nint main(void) { return php_ready(); }\n',
        })
        data = self.scan(root)
        self.assertEqual(data['frameworks'], [])
        self.assertIn('C', data['langs'])
        self.assertIn('php_ready', called_names(data, 'main'))

    def test_ambiguous_c_targets_are_visible_without_automatic_flows(self):
        cases = {
            'call': {
                'main.c': 'void target(char *);\nint main(int argc, char **argv) { target(argv[1]); return 0; }\n',
                'one.c': '#include <stdlib.h>\nvoid target(char *text) { system(text); }\n',
                'two.c': '#include <stdio.h>\nvoid target(char *text) { puts(text); }\n',
            },
            'return': {
                'main.c': '#include <stdlib.h>\nchar *target(char *);\nint main(int argc, char **argv) { system(target(argv[1])); return 0; }\n',
                'one.c': 'char *target(char *text) { return text; }\n',
                'two.c': 'char *target(char *text) { return "fixed"; }\n',
            },
        }
        for kind, sources in cases.items():
            with self.subTest(kind=kind):
                data = self.scan(self.write_source('ambiguous-' + kind, sources))
                main = function_ids(data, 'main')[0]
                candidates = data['Q'][main][::2]
                self.assertEqual({data['files'][data['F'][i][1]][0] for i in candidates},
                                 {'one.c', 'two.c'})
                self.assertFalse(data['C'][main])
                self.assertFalse(flows_in(data, 'main', 'Command execution'))
                self.assertTrue(any('ambig' in note.lower() for note in data['limits']))

    def test_wrapped_source_keeps_c_entry_and_call_graph(self):
        wrapper = self.base / 'wrapped'
        shutil.copytree(FIXTURE, wrapper / 'release' / 'source')
        data = self.scan(wrapper)
        self.assertEqual(called_names(data, 'main'), called_names(self.data, 'main'))
        self.assertTrue(all(row[0].startswith('release/source/') for row in data['files']))
        self.assertTrue(flows_in(data, 'main', 'Command execution', 'argv'))

    def test_c_map_viewer_and_exports(self):
        if not shutil.which('node'):
            self.skipTest('node not found')
        self.scan(self.source)
        proc = subprocess.run(['node', str(ROOT / 'tests' / 'viewer_smoke.cjs'),
                               str(self.base / 'map.html')], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == '__main__':
    unittest.main()
