"""Blueprint prefixes must follow a file's symbols, never another file's spelling."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


class FlaskScopeTests(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory(prefix='codemap-flask-scope-') as tmp:
            root = Path(tmp) / 'source'
            root.mkdir()
            (root / 'requirements.txt').write_text('Flask\n')
            for name, source in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source)
            return core.run(str(root), {'profiles': ['flask'], 'out': str(Path(tmp) / 'map.html'), 'return_data': True})['data']

    def test_same_blueprint_variable_in_distinct_modules(self):
        data = self.scan({
            'first.py': 'from flask import Blueprint\nbp = Blueprint("one", __name__, url_prefix="/one")\n@bp.get("/view")\ndef first(): return "one"\n',
            'second.py': 'from flask import Blueprint\nbp = Blueprint("two", __name__, url_prefix="/two")\n@bp.get("/view")\ndef second(): return "two"\n',
            'main.py': 'from flask import Flask\nfrom first import bp as first\nfrom second import bp as second\napp = Flask(__name__)\napp.register_blueprint(first)\napp.register_blueprint(second)\n',
        })
        self.assertEqual({e[1] for e in data['entries']}, {'/one/view', '/two/view'})

    def test_import_alias_registration_overrides_only_its_blueprint(self):
        for binding, receiver in [('from pkg.views import bp as imported', 'imported'),
                                  ('import pkg.views as views', 'views.bp')]:
            with self.subTest(binding=binding):
                data = self.scan({
                    'pkg/__init__.py': '',
                    'pkg/views.py': 'from flask import Blueprint\nbp = Blueprint("one", __name__, url_prefix="/local")\n@bp.get("/view")\ndef view(): return "one"\n',
                    'other.py': 'from flask import Blueprint\nbp = Blueprint("two", __name__, url_prefix="/other")\n@bp.get("/view")\ndef other(): return "two"\n',
                    'main.py': f'from flask import Flask\nfrom other import bp as other\n{binding}\napp = Flask(__name__)\napp.register_blueprint({receiver}, url_prefix="/mounted")\napp.register_blueprint(other)\n',
                })
                self.assertEqual({e[1] for e in data['entries']}, {'/mounted/view', '/other/view'})

    def test_relative_imported_decorator_and_add_url_rule(self):
        data = self.scan({
            'pkg/__init__.py': 'from flask import Flask\nfrom .base import bp\napp = Flask(__name__)\napp.register_blueprint(bp, url_prefix="/mounted")\n',
            'pkg/base.py': 'from flask import Blueprint\nbp = Blueprint("one", __name__)\n',
            'pkg/views.py': 'from .base import bp as routes\n@routes.get("/decorator")\ndef decorated(): return "one"\ndef explicit(): return "two"\nroutes.add_url_rule("/explicit", view_func=explicit)\n',
        })
        self.assertEqual({e[1] for e in data['entries']}, {'/mounted/decorator', '/mounted/explicit'})

    def test_custom_constructor_default_never_inherits_unrelated_prefix(self):
        data = self.scan({
            'custom.py': 'from flask import Blueprint\nclass Module(Blueprint):\n def __init__(self, name, **kwargs):\n  kwargs.setdefault("url_prefix", "/" + name)\n  super().__init__(name, __name__, **kwargs)\nblueprint = Module("users")\n@blueprint.get("/user/")\ndef users(): return "user"\n',
            'other.py': 'from flask import Blueprint, Flask\nblueprint = Blueprint("mfa", __name__, url_prefix="/mfa")\n@blueprint.get("/login/")\ndef login(): return "login"\napp = Flask(__name__)\napp.register_blueprint(blueprint)\n',
        })
        self.assertEqual({e[1] for e in data['entries']}, {'/user/', '/mfa/login/'})
        self.assertIn('URL prefix unresolved', next(e[10] for e in data['entries'] if e[1] == '/user/'))

    def test_function_local_import_does_not_replace_module_blueprint(self):
        data = self.scan({
            'main.py': 'from flask import Blueprint, Flask\nbp = Blueprint("main", __name__, url_prefix="/main")\ndef factory():\n from other import bp\n return bp\n@bp.get("/view")\ndef view(): return "main"\napp = Flask(__name__)\napp.register_blueprint(bp)\n',
            'other.py': 'from flask import Blueprint\nbp = Blueprint("other", __name__, url_prefix="/other")\n',
        })
        self.assertEqual([e[1] for e in data['entries']], ['/main/view'])

    def test_unmounted_dead_mount_and_commented_registration_are_not_entries(self):
        data = self.scan({'main.py':
            'from flask import Flask, Blueprint\napp = Flask(__name__)\n'
            'orphan = Blueprint("orphan", __name__, url_prefix="/orphan")\n@orphan.get("/secret")\ndef secret(): return 1\n'
            'dead = Blueprint("dead", __name__, url_prefix="/dead")\n@dead.get("/secret")\ndef dead_secret(): return 2\n'
            'if False:\n app.register_blueprint(dead, url_prefix="/never")\n'
            'if False:\n @app.get("/also-dead")\n def also_dead(): return 4\n'
            'def live(): return 3\n# app.add_url_rule("/fake", view_func=live)\n'
            'app.add_url_rule("/live", view_func=live)\n'})
        self.assertEqual([e[1] for e in data['entries']], ['/live'])


if __name__ == '__main__':
    unittest.main()
