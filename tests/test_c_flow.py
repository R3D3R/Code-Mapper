"""Focused C AST regressions; fixture programs are parsed, never executed."""
import copy
import json
from pathlib import Path
import unittest

try:
    from pycparser import c_ast, c_parser
    from codemapper.extractors.c_flow import analyze
except ImportError:
    c_parser = None


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipIf(c_parser is None, 'optional C parser dependencies are not installed')
class CFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profile = json.loads((ROOT / 'profiles/c.json').read_text())

    def facts(self, source, name='test', profile=None):
        tree = c_parser.CParser().parse(source, filename='example.c')
        fn = next(node for node in tree.ext if isinstance(node, c_ast.FuncDef) and node.decl.name == name)
        return analyze(fn, profile or self.profile, 'example.c', tree.ext)

    @staticmethod
    def origins(facts, sink='system'):
        return {origin for _cat, name, _line, args, _extra in facts.get('fl', [])
                if name == sink for _index, values in args for origin, _sanitizers in values}

    @staticmethod
    def calls(facts):
        return {name for name, _line in facts.get('c', [])}

    def test_main_arguments_are_sources(self):
        facts = self.facts('int main(int argc, char **argv) { system(argv[1]); return 0; }', 'main')
        self.assertIn('Q|argv[1]', self.origins(facts))
        self.assertIn('P|1', self.origins(facts))

    def test_environment_return_and_buffer_sources(self):
        bodies = {
            'getenv': 'char *buf = getenv("COMMAND");',
            'read': 'char buf[64]; read(0, buf, 64);',
            'recv': 'char buf[64]; recv(1, buf, 64, 0);',
            'fgets': 'char buf[64]; fgets(buf, 64, stream);',
            'fread': 'char buf[64]; fread(buf, 1, 64, stream);',
            'getline': 'char *buf; int size; getline(&buf, &size, stream);',
            'scanf': 'char buf[64]; scanf("%s", buf);',
            'fscanf': 'char buf[64]; fscanf(stream, "%s", buf);',
        }
        for name, body in bodies.items():
            with self.subTest(source=name):
                facts = self.facts('void test(void) { ' + body + ' system(buf); }')
                self.assertTrue(any(origin.startswith('Q|') for origin in self.origins(facts)))
                self.assertIn(name, self.calls(facts))

    def test_input_return_count_does_not_inherit_the_buffer(self):
        facts = self.facts('void test(void) { char buf[64]; int count = read(0, buf, 64); system(count); }')
        self.assertFalse(self.origins(facts))

    def test_input_pointer_return_is_tracked(self):
        facts = self.facts('void test(void) { char buf[64]; system(fgets(buf, 64, stream)); }')
        self.assertIn('Q|stream[buf]', self.origins(facts))

    def test_literal_only_controls_do_not_have_input_flows(self):
        facts = self.facts('void test(void) { char buf[64] = "safe"; strcpy(buf, "fixed"); system(buf); printf("%s", "fixed"); }')
        self.assertFalse(facts.get('fl'))
        self.assertFalse(facts.get('src'))
        self.assertFalse(any(row[0] == 'Format string' for row in facts.get('k', [])))

    def test_variable_format_and_constant_format_arguments(self):
        facts = self.facts('void test(char *input) { printf("%s", input); printf(input); }')
        flows = [row for row in facts.get('fl', []) if row[0] == 'Format string']
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0][3], [[0, [['P|0', []]]]])

    def test_copies_and_formatting_write_to_destination(self):
        for expression in ['strcpy(buf, input)', 'memcpy(buf, input, 64)', 'snprintf(buf, 64, "%s", input)']:
            with self.subTest(expression=expression):
                facts = self.facts('void test(char *input) { char buf[64]; ' + expression + '; system(buf); }')
                self.assertIn('P|0', self.origins(facts))

    def test_simple_buffer_aliases(self):
        facts = self.facts('void test(void) { char buf[64]; char *alias = buf; read(0, alias, 64); system(buf); }')
        self.assertIn('Q|read[alias]', self.origins(facts))
        facts = self.facts('void test(char *input) { char buf[64]; char *alias = buf; alias[0] = input[0]; system(buf); }')
        self.assertIn('P|0', self.origins(facts))

    def test_struct_field_and_array_assignments(self):
        facts = self.facts('struct Data { char *command; }; void test(char *input) { struct Data d; d.command = input; system(d.command); }')
        self.assertIn('P|0', self.origins(facts))
        facts = self.facts('void test(char *input) { char *values[2]; values[0] = input; system(values[0]); }')
        self.assertIn('P|0', self.origins(facts))

    def test_parameters_and_call_result_occurrences_are_exported(self):
        facts = self.facts('char *identity(char *value) { return value; }', 'identity')
        self.assertEqual(facts['ret'], [['P|0', []]])
        facts = self.facts('char *identity(char *value); void test(char *input) { identity("safe"); system(identity(input)); }')
        self.assertIn('R|identity|1|2', self.origins(facts))
        identity_calls = [row for row in facts['ca'] if row[0] == 'identity']
        self.assertEqual([row[2] for row in identity_calls], [1, 2])
        self.assertEqual(identity_calls[1][3], [[0, [['P|0', []]]]])

    def test_legacy_parameter_declarations(self):
        facts = self.facts('void test(input) char *input; { system(input); }')
        self.assertIn('P|0', self.origins(facts))

    def test_pointer_initializers_assignments_and_typedefs(self):
        facts = self.facts('typedef void (*Action)(char *); void target(char *); void test(char *input) { Action callback = &target; Action alias = callback; (*alias)(input); }')
        self.assertIn('target', self.calls(facts))
        self.assertNotIn('alias', self.calls(facts))
        call = next(row for row in facts['ca'] if row[0] == 'target')
        self.assertEqual(call[3], [[0, [['P|0', []]]]])
        self.assertTrue(any(row[0] == 'Dynamic call' for row in facts['k']))

    def test_global_and_designated_struct_pointer_initializers(self):
        facts = self.facts('void target(char *); void (*handler)(char *) = target; struct Ops { void (*run)(char *); }; struct Ops ops = {.run = target}; void test(char *input) { handler(input); ops.run(input); }')
        self.assertEqual([row[0] for row in facts['ca']], ['target', 'target'])

    def test_branch_snapshots_keep_global_writes_aliases_and_pointer_targets(self):
        globals_ = ''.join('int unused_%d;\n' % index for index in range(200))
        source = globals_ + '''void first(char *); void second(char *);
void (*handler)(char *) = first; char *global_buffer;
void test(char *input, int flag) {
  char *alias = global_buffer;
  if (flag) { handler = second; alias = input; }
  else { read(0, alias, 2); }
  handler(input);
  system(global_buffer);
}
'''
        facts = self.facts(source)
        self.assertTrue({'first', 'second'}.issubset(self.calls(facts)))
        self.assertIn('Q|read[alias]', self.origins(facts))
        self.assertNotIn('P|0', self.origins(facts))

    def test_function_pointer_arrays_keep_bounded_candidates(self):
        facts = self.facts('void first(char *); void second(char *); void test(int index, char *input) { void (*callbacks[])(char *) = {first, second}; callbacks[index](input); }')
        self.assertEqual(self.calls(facts), {'first', 'second'})

    def test_pointer_reassignment_and_branch_candidates(self):
        source = 'void first(char *); void second(char *); void test(int flag, char *input) { void (*cb)(char *) = first; if (flag) cb = second; cb(input); }'
        facts = self.facts(source)
        self.assertEqual(self.calls(facts), {'first', 'second'})
        facts = self.facts(source.replace('if (flag) cb = second;', 'cb = second;'))
        self.assertEqual(self.calls(facts), {'second'})

    def test_switch_pointer_candidates(self):
        facts = self.facts('void first(char *); void second(char *); void test(int choice, char *input) { void (*cb)(char *); switch(choice) { case 0: cb = first; break; default: cb = second; break; } cb(input); }')
        self.assertEqual(self.calls(facts), {'first', 'second'})
        facts = self.facts('void test(int choice, char *input) { char *value = "fixed"; switch(choice) { case 0: value = input; case 1: system(value); } }')
        self.assertIn('P|1', self.origins(facts))

    def test_switch_break_prevents_cross_case_flow(self):
        source = ('void test(int choice, char *input) { char *value = "fixed"; '
                  'switch(choice) { case 0: value = input; break; '
                  'case 1: system(value); break; } }')
        self.assertNotIn('P|1', self.origins(self.facts(source)))
        self.assertIn('P|1', self.origins(self.facts(source.replace('value = input; break;', 'value = input;'))))

    def test_nested_loop_break_does_not_exit_switch(self):
        source = ('void test(int choice, char *input) { char *value = "fixed"; '
                  'switch(choice) { case 0: while (choice) { break; } value = input; '
                  'case 1: system(value); break; } }')
        self.assertIn('P|1', self.origins(self.facts(source)))

    def test_conditional_switch_break_keeps_only_fallthrough_at_next_case(self):
        source = ('void test(int choice, int stop, char *input) { char *value = "fixed"; '
                  'switch(choice) { case 0: value = input; if (stop) break; '
                  'case 1: system(value); break; } }')
        self.assertIn('P|2', self.origins(self.facts(source)))
        stopped = source.replace('if (stop) break;', 'break;')
        self.assertNotIn('P|2', self.origins(self.facts(stopped)))

    def test_unresolved_pointers_remain_dynamic(self):
        facts = self.facts('void test(void (*unknown)(char *), char *input) { unknown(input); }')
        self.assertFalse(self.calls(facts))
        self.assertTrue(any(row[0] == 'Dynamic call' for row in facts['k']))
        self.assertTrue(facts.get('limits'))

    def test_names_are_case_sensitive_and_shadowing_is_respected(self):
        facts = self.facts('void CaseSink(char *); void casesink(char *); void test(char *input) { CaseSink(input); casesink(input); System(input); }')
        self.assertEqual(self.calls(facts), {'CaseSink', 'casesink', 'System'})
        self.assertFalse(facts.get('k'))
        facts = self.facts('void test(void (*system)(char *), char *input) { system(input); }')
        self.assertNotIn('system', self.calls(facts))
        self.assertFalse(any(row[0] == 'Command execution' for row in facts.get('k', [])))

    def test_block_pointer_shadow_is_restored(self):
        facts = self.facts('void first(char *); void second(char *); void test(char *input) { void (*cb)(char *) = first; { void (*cb)(char *) = second; cb(input); } cb(input); }')
        self.assertEqual([row[0] for row in facts['ca']], ['second', 'first'])

    def test_for_declaration_scope_is_restored(self):
        facts = self.facts('void first(char *); void second(char *); void test(char *input) { void (*cb)(char *) = first; for (void (*cb)(char *) = second; input; ) { cb(input); break; } cb(input); }')
        self.assertEqual([row[0] for row in facts['ca']], ['second', 'first'])

    def test_callback_references_do_not_become_direct_calls(self):
        facts = self.facts('void target(char *); void install(void (*cb)(char *)); void test(void) { install(target); }')
        self.assertEqual(self.calls(facts), {'install'})
        self.assertEqual(facts['refs'], [['target', 1]])

    def test_branches_loops_and_overwrites(self):
        facts = self.facts('void test(int flag, char *input) { char *value = "fixed"; while(flag) { value = input; } system(value); value = "safe"; system(value); }')
        self.assertEqual(len(facts['fl']), 1)
        self.assertIn('P|1', self.origins(facts))
        facts = self.facts('void test(int flag, char *input) { if (flag) { input = "safe"; return; } system(input); }')
        self.assertIn('P|1', self.origins(facts))

    def test_sizeof_and_unreachable_code_do_not_emit_calls(self):
        facts = self.facts('void test(char *input) { int size = sizeof(system(input)); return; system(input); }')
        self.assertFalse(self.calls(facts))

    def test_configured_sanitizers_merge_conservatively(self):
        profile = copy.deepcopy(self.profile)
        profile['sanitizers'] = ['clean']
        facts = self.facts('void test(char *input, int flag) { char *value = clean(input); if (flag) value = input; system(value); }', profile=profile)
        system = next(row for row in facts['fl'] if row[1] == 'system')
        self.assertEqual(system[3], [[0, [['P|0', []]]]])

    def test_variadic_exec_arguments_are_sinks(self):
        facts = self.facts('void test(char *input) { execl("/bin/sh", "sh", "-c", input, 0); }')
        self.assertIn('P|0', self.origins(facts, 'execl'))


if __name__ == '__main__':
    unittest.main()
