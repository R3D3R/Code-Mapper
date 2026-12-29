"""Repeated late-binding lookups preserve hierarchy order and stay bounded."""
import collections
import unittest

from codemapper.model import Model


class ModelHierarchyTests(unittest.TestCase):
    def test_descendants_and_overrides_follow_each_branch_once(self):
        model = object.__new__(Model)
        model.files = [['example.php', '', 1, 'php']]
        model.classes = [['class', str(i), 0] for i in range(4)]
        model.children = collections.defaultdict(list, {0: [1, 3], 1: [2], 2: [0]})
        model.meth = {(1, 'run'): 10, (2, 'run'): 11, (3, 'run'): 12}
        model._descendant_cache, model._override_cache = {}, {}
        self.assertEqual(model.descendants(0), [1, 2, 0, 3])
        self.assertEqual(model.overrides(0, 'RUN'), [10, 11, 12])
        self.assertEqual(model.overrides(0, 'run'), [10, 11, 12])
        self.assertEqual(model.descendants(0, [99]), [99, 1, 2, 0, 3])
        self.assertEqual(len(model._override_cache), 1)


if __name__ == '__main__':
    unittest.main()
