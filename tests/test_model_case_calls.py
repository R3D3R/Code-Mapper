"""Python and C# names are case-sensitive at call and class resolution sites."""
from pathlib import Path
import tempfile
import unittest

from codemapper import core


class ModelCaseCallsTests(unittest.TestCase):
    def scan(self, name, source):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / name).write_text(source)
            return core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'log': lambda *args: None})['data']

    @staticmethod
    def calls(data, caller):
        functions = data['F']
        owner = next(i for i, row in enumerate(functions) if row[0] == caller)
        return [functions[data['C'][owner][i]][0] for i in range(0, len(data['C'][owner]), 2)]

    def test_python_function_and_method_case(self):
        data = self.scan('app.py',
                         'def Safe(v): return v\n'
                         'def safe(v): return v\n'
                         'class Upper:\n def Run(self): return 1\n def run(self): return 2\n'
                         "def handler():\n Safe('fixed')\n obj=Upper(); obj.Run()\n")
        self.assertEqual(self.calls(data, 'handler'), ['Safe', 'Run'])

    def test_python_class_case(self):
        data = self.scan('app.py',
                         'class Upper:\n def read(self): return 1\n'
                         'class upper:\n def read(self): return 2\n'
                         'def handler():\n obj=Upper(); obj.read()\n')
        functions = data['F']
        owner = next(i for i, row in enumerate(functions) if row[0] == 'handler')
        targets = [functions[data['C'][owner][i]][4] for i in range(0, len(data['C'][owner]), 2)
                   if functions[data['C'][owner][i]][0] == 'read']
        self.assertEqual([data['classes'][ci][1] for ci in targets], ['Upper'])

    def test_csharp_method_case(self):
        data = self.scan('App.cs', 'class Demo { void Run() {} void run() {} void Handler() { Run(); } }')
        self.assertEqual(self.calls(data, 'Handler'), ['Run'])

    def test_python_imports_from_case_distinct_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'foo.py').write_text('def Safe(value): return value\n')
            (root / 'FOO.py').write_text('def Safe(value): return value\n')
            (root / 'main.py').write_text('from FOO import Safe as Select\n'
                                          'from foo import Safe as select\n'
                                          'def handler():\n Select(1)\n')
            data = core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'log': lambda *args: None})['data']
        functions = data['F']
        owner = next(i for i, row in enumerate(functions) if row[0] == 'handler')
        targets = [data['files'][functions[data['C'][owner][i]][1]][0]
                   for i in range(0, len(data['C'][owner]), 2)]
        self.assertEqual(targets, ['FOO.py'])

    def test_python_import_does_not_fall_back_to_unrelated_function(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'other.py').write_text('def Safe(value): return value\n')
            (root / 'main.py').write_text('from absent import Safe\n'
                                          'def handler():\n Safe(1)\n')
            data = core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'log': lambda *args: None})['data']
        self.assertEqual(self.calls(data, 'handler'), [])

    def test_python_qualified_call_does_not_fall_back_to_unrelated_function(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'BAR.py').write_text('def Safe(value): return value\n')
            (root / 'main.py').write_text('import FOO\n'
                                          'def handler():\n FOO.Safe(1)\n')
            data = core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'log': lambda *args: None})['data']
            self.assertEqual(self.calls(data, 'handler'), [])
            (root / 'FOO.py').write_text('def Safe(value): return value\n')
            data = core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'log': lambda *args: None})['data']
        self.assertEqual(self.calls(data, 'handler'), ['Safe'])


if __name__ == '__main__':
    unittest.main()
