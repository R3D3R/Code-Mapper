"""A tainted call reaches only the function selected at that source site."""
from pathlib import Path
import tempfile
import unittest

from codemapper import core


class FlowCallSiteTests(unittest.TestCase):
    def scan(self, name, source):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / name).write_text(source)
            return core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True,
                                        'log': lambda *args: None})['data']['flows']

    def test_php_same_named_methods_on_one_line(self):
        prefix = ('<?php\nclass A { function run($v) { return $v; } }\n'
                  'class B { function run($v) { system($v); } }\n')
        safe = "function entry() { $a = new A(); $b = new B(); $a->run($_GET['cmd']); $b->run('safe'); }\n"
        unsafe = "function entry() { $a = new A(); $b = new B(); $a->run('safe'); $b->run($_GET['cmd']); }\n"
        self.assertFalse(self.scan('index.php', prefix + safe))
        self.assertTrue(self.scan('index.php', prefix + unsafe))

    def test_python_case_distinct_functions_on_one_line(self):
        prefix = ('from flask import request\nimport os\n'
                  'def Safe(value): return value\n'
                  'def safe(value): os.system(value)\n')
        safe = "def handler():\n Safe(request.args.get('cmd')); safe('fixed')\n"
        unsafe = "def handler():\n Safe('fixed'); safe(request.args.get('cmd'))\n"
        self.assertFalse(self.scan('app.py', prefix + safe))
        self.assertTrue(self.scan('app.py', prefix + unsafe))

    def test_nested_php_methods_use_completion_order(self):
        prefix = ('<?php\nclass A { function run($v) { return \'fixed\'; } }\n'
                  'class B { function run($v) { system($v); } }\n')
        base = 'function entry() { $a = new A(); $b = new B(); %s }\n'
        self.assertFalse(self.scan('index.php', prefix + base % "$b->run($a->run($_GET['cmd']));"))
        self.assertFalse(self.scan('index.php', prefix + base % "$b->run(strval($a->run($_GET['cmd'])));"))
        self.assertTrue(self.scan('index.php', prefix + base % "$a->run($b->run($_GET['cmd']));"))
        passthrough = prefix.replace("return 'fixed'", 'return $v')
        self.assertTrue(self.scan('index.php', passthrough + base % "$b->run($a->run($_GET['cmd']));"))

    def test_nested_python_methods_keep_inner_call_first(self):
        source = ("from flask import request\nimport os\n"
                  "class A:\n def run(self, value): return 'fixed'\n"
                  "class B:\n def run(self, value): os.system(value)\n"
                  "def entry():\n a=A(); b=B(); b.run(a.run(request.args.get('cmd')))\n")
        self.assertFalse(self.scan('app.py', source))
        self.assertTrue(self.scan('app.py', source.replace("return 'fixed'", 'return value')))

    def test_nested_csharp_methods_keep_inner_call_first(self):
        source = ('using System.Diagnostics; class A { public string Run(string value) { return "fixed"; } } '
                  'class B { public string Run(string value) { Process.Start(value); return "fixed"; } } '
                  'class C { void Entry() { var a=new A(); var b=new B(); b.Run(a.Run(Request.Query["cmd"])); } }')
        self.assertFalse(self.scan('App.cs', source))
        self.assertTrue(self.scan('App.cs', source.replace('return "fixed";', 'return value;', 1)))


if __name__ == '__main__':
    unittest.main()
