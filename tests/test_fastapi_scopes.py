"""Router imports, subclasses and dependencies retain their module scope."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


class FastAPIScopeTests(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory(prefix='codemap-fastapi-scope-') as tmp:
            root = Path(tmp) / 'source'
            root.mkdir()
            (root / 'requirements.txt').write_text('fastapi\n')
            for name, source in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source)
            return core.run(str(root), {'profiles': ['fastapi'], 'out': str(Path(tmp) / 'map.html'), 'return_data': True})['data']

    def test_router_prefix_and_dependency_do_not_leak_between_modules(self):
        data = self.scan({
            'private.py': 'from fastapi import APIRouter, Depends\nrouter = APIRouter(prefix="/private", dependencies=[Depends(current_user)])\n@router.get("/view")\ndef private(): return "one"\n',
            'public.py': 'from fastapi import APIRouter\nrouter = APIRouter(prefix="/public")\n@router.get("/view")\ndef public(): return "two"\n',
            'main.py': 'from fastapi import FastAPI\nfrom private import router as private\nfrom public import router as public\napp = FastAPI()\napp.include_router(private)\napp.include_router(public)\n',
        })
        entries = {e[1]: e for e in data['entries']}
        self.assertEqual(set(entries), {'/private/view', '/public/view'})
        self.assertEqual(entries['/private/view'][5], 'login')
        self.assertNotIn('current_user', entries['/public/view'][7])

    def test_shared_handler_uses_each_decorators_router_dependencies(self):
        decorators = ['@public.get("/shared")', '@private.get("/shared")']
        for order in (decorators, decorators[::-1]):
            with self.subTest(order=order):
                data = self.scan({'main.py': 'from fastapi import APIRouter, FastAPI, Security\n'
                    'public = APIRouter(prefix="/public")\n'
                    'private = APIRouter(prefix="/private", dependencies=[Security(check, scopes=["admin"])])\n'
                    + '\n'.join(order) + '\ndef shared(): return {}\napp = FastAPI()\napp.include_router(public)\napp.include_router(private)\n'})
                entries = {e[1]: e for e in data['entries']}
                self.assertNotIn('admin', entries['/public/shared'][7])
                self.assertIn('admin', entries['/private/shared'][7])
                self.assertEqual(data['routes'][entries['/public/shared'][11]]['receiver'], 'public')
                self.assertEqual(data['routes'][entries['/private/shared'][11]]['receiver'], 'private')
                auth_entries = {e['label']: e for e in data['auth']['entries']}
                self.assertNotIn('admin', str(auth_entries['/public/shared']['requirement']))
                self.assertIn("'value': 'admin'", str(auth_entries['/private/shared']['requirement']))

    def test_shared_handler_keeps_direct_route_dependencies_separate(self):
        decorators = ['@public.get("/shared")',
                      '@private.get("/shared", dependencies=[Security(check, scopes=["admin"])])']
        for order in (decorators, decorators[::-1]):
            with self.subTest(order=order):
                data = self.scan({'main.py': 'from fastapi import APIRouter, FastAPI, Depends, Security\n'
                    'public = APIRouter(prefix="/public")\nprivate = APIRouter(prefix="/private")\n'
                    + '\n'.join(order) + '\ndef shared(user=Depends(current_user)): return {}\napp = FastAPI()\napp.include_router(public)\napp.include_router(private)\n'})
                entries = {e[1]: e for e in data['entries']}
                self.assertNotIn('admin', entries['/public/shared'][7])
                self.assertIn('admin', entries['/private/shared'][7])
                for entry in entries.values():
                    route = data['routes'][entry[11]]
                    self.assertIn('current_user', ' '.join(route['attrs']))
                    self.assertTrue(route['attrs_complete'])
                auth_entries = {e['label']: e for e in data['auth']['entries']}
                self.assertNotIn('admin', str(auth_entries['/public/shared']['requirement']))
                self.assertIn("'value': 'admin'", str(auth_entries['/private/shared']['requirement']))

    def test_import_alias_mount_prefix_and_dependencies(self):
        for binding, receiver in [('from pkg.views import router as routes', 'routes'),
                                  ('import pkg.views as views', 'views.router')]:
            with self.subTest(binding=binding):
                data = self.scan({
                    'pkg/__init__.py': '',
                    'pkg/views.py': 'from fastapi import APIRouter\nrouter: APIRouter = APIRouter(prefix="/items")\n@router.get("/")\ndef items(): return []\n',
                    'main.py': f'from fastapi import FastAPI, Depends\n{binding}\napp = FastAPI()\napp.include_router({receiver}, prefix="/api", dependencies=[Depends(current_user)])\n',
                })
                self.assertEqual([e[1] for e in data['entries']], ['/api/items/'])
                self.assertIn('current_user', data['entries'][0][7])

    def test_annotated_imported_subclass_with_transparent_constructor(self):
        data = self.scan({
            'utilities/__init__.py': '',
            'utilities/router.py': 'from fastapi import APIRouter\nclass CustomRouter(APIRouter):\n def __init__(self, **kwargs):\n  kwargs.setdefault("route_class", CustomRoute)\n  super().__init__(**kwargs)\n',
            'api.py': 'from fastapi import FastAPI\nfrom outer.server.utilities.router import CustomRouter\nrouter: CustomRouter = CustomRouter(prefix="/flows")\n@router.post("/")\ndef create(): return {}\napp = FastAPI()\napp.include_router(router)\n',
        })
        self.assertEqual([e[1] for e in data['entries']], ['/flows/'])

    def test_changed_constructor_prefix_is_explicitly_unresolved(self):
        data = self.scan({
            'main.py': 'from fastapi import APIRouter\nclass Changed(APIRouter):\n def __init__(self, **kwargs):\n  kwargs.setdefault("prefix", "/changed")\n  super().__init__(**kwargs)\nrouter = Changed(prefix="/requested")\n@router.get("/item")\ndef item(): return {}\n',
        })
        self.assertEqual(data['entries'][0][1], '/item')
        self.assertIn('URL prefix unresolved', data['entries'][0][10])

    def test_multiple_mounts_are_unresolved_instead_of_one_arbitrary_path(self):
        data = self.scan({
            'main.py': 'from fastapi import APIRouter, FastAPI\napp = FastAPI()\nrouter = APIRouter(prefix="/items")\n@router.get("/")\ndef items(): return []\napp.include_router(router, prefix="/one")\napp.include_router(router, prefix="/two")\n',
        })
        self.assertEqual(data['entries'][0][1], '/')
        self.assertIn('URL prefix unresolved', data['entries'][0][10])

    def test_unmounted_or_literal_false_router_is_not_an_entry(self):
        data = self.scan({'main.py':
            'from fastapi import FastAPI, APIRouter\napp = FastAPI()\n'
            'orphan = APIRouter(prefix="/orphan")\n@orphan.get("/secret")\ndef secret(): return 1\n'
            'dead = APIRouter(prefix="/dead")\n@dead.get("/secret")\ndef dead_secret(): return 2\n'
            'if False:\n app.include_router(dead, prefix="/never")\n'
            'if False:\n @app.get("/also-dead")\n def also_dead(): return 4\n'
            '@app.get("/live")\ndef live(): return 3\n'})
        self.assertEqual([e[1] for e in data['entries']], ['/live'])


if __name__ == '__main__':
    unittest.main()
