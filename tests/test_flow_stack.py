"""Large maps can start flow analysis under a bounded address-space limit."""
import unittest
from unittest import mock

from codemapper.flows import Flows


class FlowStackTests(unittest.TestCase):
    def test_worker_reservation_falls_back_to_smaller_stack(self):
        analysis = object.__new__(Flows)
        completed = []
        analysis.run = lambda: completed.append('run')
        analysis.package = lambda: completed.append('package')
        attempts = []

        class Worker:
            def __init__(self, target):
                self.target = target

            def start(self):
                attempts.append('start')
                if len(attempts) == 1:
                    raise RuntimeError('address space exhausted')
                self.target()

            def join(self):
                pass

        with mock.patch('codemapper.flows.threading.Thread', Worker), \
             mock.patch('codemapper.flows.threading.stack_size') as stack_size:
            analysis.run_threaded()
        self.assertEqual(completed, ['run', 'package'])
        self.assertEqual([call.args[0] for call in stack_size.call_args_list],
                         [64 * 1024 * 1024, 16 * 1024 * 1024])


if __name__ == '__main__':
    unittest.main()
