"""Large files keep exact guard regions without rescanning all tokens per function."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import auth_guards


class CountedTokens(list):
    def __init__(self, values):
        super().__init__(values)
        self.full_passes = 0

    def __iter__(self):
        self.full_passes += 1
        if self.full_passes > 3:
            raise AssertionError('whole-file tokens were scanned once per function')
        return super().__iter__()

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, end, step = index.indices(len(self))
            if step == 1 and end - start > 100:
                raise AssertionError('whole-file tokens were copied for a function')
        return super().__getitem__(index)


class AuthorizationScaleTests(unittest.TestCase):
    def test_many_sibling_functions_keep_only_their_own_guards(self):
        lines, functions = ['<?php'], [['(top-level)', 0, 1, 0, -1]]
        for i in range(400):
            line = len(lines) + 1
            lines.append('function helper_%d() { return true; }' % i)
            functions.append(['helper_%d' % i, 0, line, line, -1])
        start = len(lines) + 1
        lines.extend(["function target() {", "if (!current_user_can('edit_posts')) { return; }",
                      'save_post();', '}'])
        target = len(functions)
        functions.append(['target', 0, start, len(lines), -1])
        tail_line = len(lines) + 1
        lines.append('function tail() { save_post(); }')
        functions.append(['tail', 0, tail_line, tail_line, -1])
        functions[0][3] = len(lines)
        source = '\n'.join(lines) + '\n'
        rel = 'many.php'
        model = SimpleNamespace(F=functions)
        base = SimpleNamespace(root='/synthetic', files=[[rel, '', len(lines), 'php']],
                               source_paths={rel}, profiles={'php': {}},
                               authorization_source_reader=lambda path, limit: source[:limit], m=model)
        original_lex = auth_guards._lex
        tokens = CountedTokens(original_lex(source, 'php'))
        with mock.patch.object(auth_guards, '_lex', return_value=tokens):
            result = auth_guards.analyze(base)

        def condition(fid, line):
            return auth_guards.combine('all', *(row['condition'] for row in result['regions'].get(str(fid), [])
                                                if row['start'] <= line <= row['end']))

        self.assertEqual(condition(target, start + 2), {'op': 'permission', 'value': 'edit_posts'})
        self.assertEqual(condition(target + 1, tail_line), {'op': 'true'})
        self.assertEqual(condition(0, tail_line), {'op': 'true'})
        self.assertFalse(result['limitations'])
        self.assertLessEqual(tokens.full_passes, 3)


if __name__ == '__main__':
    unittest.main()
