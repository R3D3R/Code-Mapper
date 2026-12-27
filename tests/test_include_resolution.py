"""PHP include paths keep conditional and unresolved targets visible."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import includes


class IncludeResolutionTests(unittest.TestCase):
    def setUp(self):
        self.ev = includes.Evaluator({}, {}, {})
        paths = ['app/index.php', 'app/inc/one.php', 'app/inc/two.php',
                 'app/inc/a)b.php', "app/inc/a'b).php", 'app/inc/a??b:c.php',
                 'other/inc/one.php', 'app/inc/x-one.php', 'app/inc/x-two.php']
        self.files = {p: i for i, p in enumerate(paths)}

    def resolve(self, expression, **kwargs):
        rows = includes.resolve_all(expression, 'app/index.php', self.ev,
                                    self.files, list(self.files), **kwargs)
        paths = list(self.files)
        return [(paths[i] if i >= 0 else None, guessed) for i, guessed in rows]

    def test_literal_magic_constants_and_parentheses(self):
        for expression in ["__DIR__ . '/inc/one.php'", "((__DIR__ . '/inc/one.php'))",
                           "dirname(__FILE__) . '/inc/one.php'", "\\dirname(__FILE__) . '/inc/one.php'",
                           "'inc/one.php'", "'/app/inc/one.php'"]:
            with self.subTest(expression=expression):
                self.assertEqual(self.resolve(expression), [('app/inc/one.php', 0)])

    def test_parentheses_and_operator_symbols_inside_strings(self):
        for expression, target in [
            ("(__DIR__ . '/inc/a)b.php')", 'app/inc/a)b.php'),
            ('(__DIR__ . "/inc/a)b.php")', 'app/inc/a)b.php'),
            ("__DIR__ . '/inc/a\\'b).php'", "app/inc/a'b).php"),
            ("__DIR__ . '/inc/a??b:c.php'", 'app/inc/a??b:c.php'),
        ]:
            with self.subTest(expression=expression):
                self.assertEqual(self.resolve(expression), [(target, 0)])

    def test_long_expression_is_not_truncated(self):
        path = 'app/' + ('nested/' * 40) + 'target.php'
        self.files[path] = len(self.files)
        expression = "__DIR__ . '/" + ('nested/' * 40) + "target.php'"
        self.assertGreater(len(expression), 200)
        self.assertEqual(self.resolve(expression), [(path, 0)])

    def test_escaped_dollar_is_literal_and_real_interpolation_is_unknown(self):
        path = 'app/inc/$template.php'
        self.files[path] = len(self.files)
        self.ev.vars['$template'] = 'one'
        self.assertEqual(self.resolve(r'__DIR__ . "/inc/\$template.php"'), [(path, 0)])
        self.assertEqual(self.resolve(r'__DIR__ . "/inc/$template.php"'), [('app/inc/one.php', 0)])
        self.assertEqual(self.resolve(r'__DIR__ . "/inc/{$template}.php"'), [('app/inc/one.php', 0)])
        self.assertEqual(self.resolve(r'__DIR__ . "/inc/\x6fne.php"'), [('app/inc/one.php', 0)])
        self.assertEqual(self.resolve(r'__DIR__ . "/inc/\157ne.php"'), [('app/inc/one.php', 0)])
        self.ev.vars.clear()
        self.assertEqual(self.resolve(r'"$template"'), [(None, 0)])

    def test_both_ternary_targets_are_preserved(self):
        expression = "$flag ? __DIR__.'/inc/one.php' : __DIR__.'/inc/two.php'"
        self.assertEqual(self.resolve(expression), [('app/inc/one.php', 1), ('app/inc/two.php', 1)])

    def test_nested_choice_in_concatenation(self):
        expression = "__DIR__ . '/inc/' . ($a ? ($b ? 'one' : 'two') : 'a)b') . '.php'"
        self.assertEqual(self.resolve(expression), [
            ('app/inc/one.php', 1), ('app/inc/two.php', 1), ('app/inc/a)b.php', 1)])

    def test_choices_in_supported_helper_arguments(self):
        self.ev.funcs['plugin_dir_path'] = 'dir_of_arg'
        expression = "plugin_dir_path($flag ? __FILE__ : '/other/index.php') . 'inc/one.php'"
        self.assertEqual(self.resolve(expression), [('app/inc/one.php', 1), ('other/inc/one.php', 1)])

    def test_coalesce_and_short_ternary_retain_unknown_branch(self):
        for expression in ["$path ?? __DIR__.'/inc/one.php'", "$path ?: __DIR__.'/inc/one.php'"]:
            with self.subTest(expression=expression):
                self.assertEqual(self.resolve(expression), [(None, 0), ('app/inc/one.php', 1)])

    def test_missing_conditional_target_stays_unresolved(self):
        expression = "$flag ? __DIR__.'/inc/one.php' : __DIR__.'/missing.php'"
        self.assertEqual(self.resolve(expression), [('app/inc/one.php', 1), (None, 0)])

    def test_identical_choices_do_not_duplicate_edges(self):
        expression = "$flag ? __DIR__.'/inc/one.php' : __DIR__.'/inc/one.php'"
        self.assertEqual(self.resolve(expression), [('app/inc/one.php', 0)])

    def test_unknown_expressions_never_pick_an_arbitrary_file(self):
        for expression in ['$path', '$$path', 'RUNTIME_TEMPLATE', 'find_template()', '$obj?->path()',
                           "dirname(__FILE__, $level) . '/inc/one.php'"]:
            with self.subTest(expression=expression):
                if expression.startswith('dirname'):
                    self.assertTrue(all(guessed for path, guessed in self.resolve(expression) if path))
                else:
                    self.assertEqual(self.resolve(expression), [(None, 0)])

    def test_multiple_partial_matches_are_all_guessed(self):
        self.assertEqual(self.resolve("$root . 'inc/one.php'"), [
            ('app/inc/one.php', 1), ('other/inc/one.php', 1)])

    def test_profile_constants_variables_helpers_and_aliases(self):
        self.ev = includes.Evaluator({'APP_ROOT': '/app/'}, {'$root': '/app/'},
                                     {'root_path': '/app/', 'trailingslashit': 'trailing'})
        for expression in ["APP_ROOT . 'inc/one.php'", "$root . 'inc/one.php'",
                           "root_path() . 'inc/one.php'", "trailingslashit('/app') . 'inc/one.php'"]:
            with self.subTest(expression=expression):
                self.assertEqual(self.resolve(expression), [('app/inc/one.php', 0)])
        self.assertEqual(self.resolve("'/app/config.php'", aliases={'app/config.php': 'app/inc/one.php'}),
                         [('app/inc/one.php', 0)])
        self.assertEqual(self.resolve("'one.php'", fallback_dirs=['app/inc']), [('app/inc/one.php', 0)])

    def test_empty_profile_root_is_known(self):
        self.ev.funcs['root_path'] = ''
        self.assertEqual(self.resolve("root_path() . 'app/inc/one.php'"), [('app/inc/one.php', 0)])

    def test_conditional_constant_is_not_collapsed_to_one_value(self):
        text = "<?php define('APP_ROOT', $flag ? '/app/' : '/other/');"
        includes.collect_defines(lambda _: text, ['app/index.php'], self.ev)
        self.assertNotIn('APP_ROOT', self.ev.consts)

    def test_alternative_expansion_is_bounded_and_keeps_unknown(self):
        expression = " . ".join("($c%d ? 'a' : 'b')" % i for i in range(7))
        paths = self.ev.alternatives(expression, 'app', 'app/index.php')
        self.assertLessEqual(len(paths), includes.MAX_PATHS)
        self.assertTrue(any(includes.WILD in p for p in paths))
        for i in range(includes.MAX_PATHS + 2):
            self.files['app/plugins/p%d.php' % i] = len(self.files)
        rows = self.resolve("__DIR__.'/plugins/' . $plugin . '.php'")
        self.assertLessEqual(len(rows), includes.MAX_PATHS)
        self.assertIn((None, 0), rows)
        self.assertTrue(all(guess for path, guess in rows if path))

    def test_non_php_resolution_keeps_relative_semantics(self):
        self.assertEqual(self.resolve('inc/one.php', lang='asp'), [('app/inc/one.php', 0)])
        self.assertEqual(self.resolve('missing.inc', lang='asp'), [(None, 0)])


if __name__ == '__main__':
    unittest.main()
