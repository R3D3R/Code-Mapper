"""Literal router collections in FastAPI factories expose only mounted routes."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


class FastAPIRouterEntryTests(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory(prefix='codemap-fastapi-collection-') as tmp:
            root = Path(tmp) / 'source'
            root.mkdir()
            (root / 'requirements.txt').write_text('fastapi\n')
            for name, source in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source)
            return core.run(str(root), {'profiles': ['fastapi'], 'out': str(Path(tmp) / 'map.html'), 'return_data': True})['data']

    def test_imported_subclass_routers_in_literal_collection_are_mounted(self):
        data = self.scan({
            'pkg/__init__.py': '',
            'pkg/api/__init__.py': 'from . import flows, tasks\n',
            'pkg/utilities/__init__.py': '',
            'pkg/utilities/router.py': 'from fastapi import APIRouter\n'
                'class CustomRouter(APIRouter):\n'
                ' def __init__(self, **kwargs):\n'
                '  kwargs.setdefault("route_class", CustomRoute)\n'
                '  super().__init__(**kwargs)\n',
            'pkg/api/flows.py': 'from pkg.utilities.router import CustomRouter\n'
                'router: CustomRouter = CustomRouter(prefix="/flows")\n'
                '@router.post("/")\ndef create(): return {}\n',
            'pkg/api/tasks.py': 'from fastapi import APIRouter, Depends\n'
                'router = APIRouter(prefix="/tasks", dependencies=[Depends(current_user)])\n'
                '@router.get("/{id}")\ndef read(id: int): return {}\n',
            'pkg/api/orphan.py': 'from fastapi import APIRouter\n'
                'router = APIRouter(prefix="/orphan")\n'
                '@router.get("/secret")\ndef secret(): return {}\n',
            'main.py': 'from fastapi import FastAPI\nimport pkg.api as api\n'
                'ROUTERS = (api.flows.router, api.tasks.router)\n'
                'def create_api_app():\n'
                ' app = FastAPI()\n'
                ' for router in ROUTERS:\n'
                '  app.include_router(router, prefix="/v1")\n'
                ' return app\n'
                'def create_app():\n'
                ' app = FastAPI()\n'
                ' api_app = create_api_app()\n'
                ' app.mount("/api", app=api_app)\n'
                ' return app\n'
                'app = create_app()\n',
        })
        entries = {entry[1]: entry for entry in data['entries']}
        self.assertEqual(set(entries), {'/api/v1/flows/', '/api/v1/tasks/{id}'})
        self.assertEqual(entries['/api/v1/flows/'][2], 'POST')
        self.assertEqual(entries['/api/v1/tasks/{id}'][5], 'login')

    def test_unused_factory_does_not_expose_its_router_collection(self):
        data = self.scan({
            'api.py': 'from fastapi import APIRouter\n'
                'router = APIRouter(prefix="/hidden")\n'
                '@router.get("/secret")\ndef secret(): return {}\n',
            'main.py': 'from fastapi import FastAPI\nimport api\n'
                'ROUTERS = (api.router,)\n'
                'def unused_factory():\n'
                ' private_app = FastAPI()\n'
                ' for item in ROUTERS:\n'
                '  private_app.include_router(item)\n'
                ' return private_app\n'
                'app = FastAPI()\n'
                '@app.get("/live")\ndef live(): return {}\n',
        })
        self.assertEqual([entry[1] for entry in data['entries']], ['/live'])

    def test_dynamic_parent_mount_keeps_known_router_path_with_warning(self):
        data = self.scan({
            'api.py': 'from fastapi import APIRouter\n'
                'router = APIRouter(prefix="/items")\n'
                '@router.get("/{id}")\ndef read(id: int): return {}\n',
            'main.py': 'from fastapi import FastAPI\nimport api\n'
                'ROUTERS = (api.router,)\n'
                'def create_api_app():\n'
                ' api_app = FastAPI()\n'
                ' for router in ROUTERS:\n'
                '  api_app.include_router(router)\n'
                ' return api_app\n'
                'def create_app():\n'
                ' app = FastAPI()\n'
                ' api_app = create_api_app()\n'
                ' if dynamic:\n'
                '  app.mount(prefix, app=api_app)\n'
                ' else:\n'
                '  app.mount("/api", app=api_app)\n'
                ' return app\n',
        })
        self.assertEqual([entry[1] for entry in data['entries']], ['/items/{id}'])
        self.assertIn('App mount prefix unresolved', data['entries'][0][10])

    def test_dynamic_mount_dependency_keeps_login_path_unknown(self):
        for collection in (False, True):
            with self.subTest(collection=collection):
                mount = ('ROUTERS = (api.router,)\n'
                         'def create_app():\n'
                         ' app = FastAPI()\n'
                         ' for router in ROUTERS:\n'
                         '  app.include_router(router, dependencies=dynamic_policy)\n'
                         ' return app\n'
                         'app = create_app()\n') if collection else (
                         'app = FastAPI()\n'
                         'app.include_router(api.router, dependencies=dynamic_policy)\n')
                data = self.scan({
                    'api.py': 'from fastapi import APIRouter\n'
                        'router = APIRouter(prefix="/private")\n'
                        '@router.get("/view")\n'
                        '@login_required\n'
                        'def view(): return {}\n',
                    'main.py': 'from fastapi import FastAPI\nimport api\n' + mount,
                })
                entry = next(row for row in data['auth']['entries'] if row['label'] == '/private/view')
                self.assertIn("'op': 'unknown'", str(entry['requirement']))

    def test_unmounted_or_unreachable_collection_remains_absent(self):
        data = self.scan({
            'main.py': 'from fastapi import APIRouter, FastAPI\n'
                'app = FastAPI()\n'
                'router = APIRouter(prefix="/unused")\n'
                '@router.get("/secret")\ndef secret(): return {}\n'
                'ROUTERS = (router,)\n'
                'def create_app():\n'
                ' local_app = FastAPI()\n'
                ' if False:\n'
                '  for item in ROUTERS:\n'
                '   local_app.include_router(item)\n'
                ' return local_app\n',
        })
        self.assertEqual(data['entries'], [])


if __name__ == '__main__':
    unittest.main()
