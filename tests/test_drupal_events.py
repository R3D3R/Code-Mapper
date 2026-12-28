"""Known-answer checks preserve events when source archives omit vendor definitions."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core


@unittest.skipUnless(shutil.which('php'), 'php-cli not found')
class DrupalEventChecks(unittest.TestCase):
    def test_external_and_retained_event_constants_have_distinct_checks(self):
        for definition in (False, True):
            with self.subTest(definition=definition), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / 'source'
                sources = {
                    'core/lib/Drupal.php': '<?php class Drupal {}',
                    'core/lib/Drupal/Core/EventSubscriber/RedirectResponseSubscriber.php': '''<?php
namespace Drupal\\Core\\EventSubscriber;
use Symfony\\Component\\HttpKernel\\KernelEvents;
class RedirectResponseSubscriber {
  public static function getSubscribedEvents() {
    $events[KernelEvents::RESPONSE][] = ['checkRedirectUrl'];
    return $events;
  }
  public function checkRedirectUrl($event) {}
}
'''}
                if definition:
                    sources['vendor/symfony/http-kernel/KernelEvents.php'] = '''<?php
namespace Symfony\\Component\\HttpKernel;
final class KernelEvents { public const RESPONSE = 'kernel.response'; }
'''
                for name, text in sources.items():
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text)
                data = core.run(str(root), {'profiles': ['drupal'], 'return_data': True,
                                            'out': str(Path(tmp) / 'map.html')})['data']
                check = next(row for row in data['checks'] if row[0].startswith('Known-answer: KernelEvents::RESPONSE'))
                self.assertEqual(check[1:3], [1, 1])
                key = 'kernel.response' if definition else '{KernelEvents::RESPONSE}'
                self.assertTrue(any(row[0] == key for row in data['hooks']))
                self.assertEqual('symbolic' in check[0], not definition)


if __name__ == '__main__':
    unittest.main()
