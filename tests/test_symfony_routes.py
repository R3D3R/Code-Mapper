"""Source-backed legacy Symfony route registration checks."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


@unittest.skipUnless(shutil.which('php'), 'php-cli not found')
class SymfonyAnnotationRoutes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='codemap-symfony-routes-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        sources = {
            'bin/console': '<?php // console',
            'config/bundles.php': '<?php return [];',
            'app/AppKernel.php': '<?php class AppKernel { public function registerBundles() { return [\n    new Wallabag\\UserBundle\\WallabagUserBundle(),\n]; } }',
            'app/config/routing.yml': 'wallabag_user:\n  resource: "@WallabagUserBundle/Controller/"\n  type: annotation\n  prefix: /users\n',
            'app/config/security.yml': "security:\n  role_hierarchy:\n    ROLE_SUPER_ADMIN: ROLE_USER\n  access_control:\n    - {path: '/(unread|starred).xml$', roles: PUBLIC_ACCESS}\n    - {path: '^/users', roles: ROLE_SUPER_ADMIN}\n    - {path: '^/', roles: ROLE_USER}\n",
            'src/Wallabag/UserBundle/WallabagUserBundle.php': '<?php\nnamespace Wallabag\\UserBundle;\nclass WallabagUserBundle extends Bundle {}',
            'src/Fake/UserBundle/WallabagUserBundle.php': '<?php\nnamespace Fake\\UserBundle;\nclass WallabagUserBundle extends Bundle {}',
            'src/Fake/UserBundle/Controller/FakeController.php': '''<?php
namespace Fake\\UserBundle\\Controller;
class FakeController {
    /** @Route("/fake") */
    public function fakeAction() { return 1; }
}
''',
            'src/Wallabag/UserBundle/Controller/ManageController.php': '''<?php
namespace Wallabag\\UserBundle\\Controller;
class ManageController {
    /** @Route("/new", name="user_new", methods={"GET", "POST"}) */
    public function newAction() { return 1; }
    /** Example: @Route("/helper") is documentation, not a declaration. */
    public function helperAction() { return 2; }
}
''',
        }
        for rel, source in sources.items():
            file = self.root / rel
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(source)

    def scan(self):
        return core.run(str(self.root), {'profiles': ['symfony'], 'out': str(self.root / 'map.html'),
                                         'return_data': True})['data']

    def test_registered_annotation_has_full_path_and_others_remain_guessed(self):
        data = self.scan()
        routes = [e for e in data['entries'] if e[0] == 'Route (annotation)']
        self.assertEqual([(e[1], e[2], e[5]) for e in routes], [('/users/new', 'GET, POST', 'public?')])
        self.assertEqual(data['routes'][routes[0][11]]['path'], '/users/new')
        self.assertFalse(any(e[1] == 'ManageController::newAction' for e in data['entries']))
        self.assertFalse(any(e[0] == 'Route (annotation)' and e[1] == '/users/fake' for e in data['entries']))
        self.assertTrue(any(e[0] == 'Controller action (guessed)' and e[1] == 'ManageController::helperAction'
                            for e in data['entries']))

    def test_missing_import_or_bundle_registration_does_not_promote_guess(self):
        for rel in ('app/config/routing.yml', 'app/AppKernel.php'):
            with self.subTest(missing=rel):
                original = (self.root / rel).read_text()
                (self.root / rel).write_text('')
                data = self.scan()
                self.assertFalse(any(e[0] == 'Route (annotation)' for e in data['entries']))
                self.assertTrue(any(e[0] == 'Controller action (guessed)' and e[1] == 'ManageController::newAction'
                                    for e in data['entries']))
                (self.root / rel).write_text(original)

    def test_ambiguous_or_comment_only_bundle_registration_stays_guessed(self):
        kernel = self.root / 'app/AppKernel.php'
        original = kernel.read_text()
        for source in ('<?php\n/*\n new Wallabag\\UserBundle\\WallabagUserBundle()\n*/\n',
                       '<?php\nnew WallabagUserBundle();\n',
                       '<?php\nnew Wallabag\\UserBundle\\WallabagUserBundle();\nnew Fake\\UserBundle\\WallabagUserBundle();\n'):
            with self.subTest(source=source):
                kernel.write_text(source)
                data = self.scan()
                self.assertFalse(any(e[0] == 'Route (annotation)' for e in data['entries']))
                self.assertTrue(any(e[0] == 'Controller action (guessed)' and e[1] == 'ManageController::newAction'
                                    for e in data['entries']))
        kernel.write_text(original)


if __name__ == '__main__':
    unittest.main()
