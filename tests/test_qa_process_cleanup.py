"""QA cancellation must reap owned process groups without swallowing the interrupt."""
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests import browser_map_check, large_project_check


class QAProcessCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='codemap-process-cleanup-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_scanner_interrupt_reaps_group_and_propagates_original_exception(self):
        for error in (KeyboardInterrupt(), SystemExit(3), RuntimeError('wait failed')):
            with self.subTest(error=type(error).__name__):
                process = Mock(pid=4242)
                process.wait.side_effect = [error, -signal.SIGKILL]
                with patch.object(large_project_check.subprocess, 'Popen', return_value=process), patch.object(large_project_check.os, 'killpg') as kill:
                    with self.assertRaises(type(error)) as raised:
                        large_project_check.run_stage(['unused'], self.root / 'out.log', self.root / 'err.log', 1, None)
                self.assertIs(raised.exception, error)
                kill.assert_called_once_with(4242, signal.SIGKILL)
                self.assertEqual(process.wait.call_count, 2)

    def test_browser_interrupt_reaps_group_and_propagates_original_exception(self):
        for error in (KeyboardInterrupt(), SystemExit(3), RuntimeError('wait failed')):
            with self.subTest(error=type(error).__name__):
                process = Mock(pid=4243)
                process.wait.side_effect = [error, -signal.SIGKILL]
                with patch.object(browser_map_check.subprocess, 'Popen', return_value=process), patch.object(browser_map_check.os, 'killpg') as kill:
                    with self.assertRaises(type(error)) as raised:
                        browser_map_check.check_view('unused', self.root / 'map.html', 'roles', 1)
                self.assertIs(raised.exception, error)
                kill.assert_called_once_with(4243, signal.SIGKILL)
                self.assertEqual(process.wait.call_count, 2)

    def test_scanner_timeout_reaps_after_process_exits_before_group_kill(self):
        process = Mock(pid=4244)
        process.wait.side_effect = [subprocess.TimeoutExpired('unused', 1), -signal.SIGKILL]
        with patch.object(large_project_check.subprocess, 'Popen', return_value=process), patch.object(large_project_check.os, 'killpg', side_effect=ProcessLookupError):
            result = large_project_check.run_stage(['unused'], self.root / 'out.log', self.root / 'err.log', 1, None)
        self.assertTrue(result['timed_out'])
        self.assertEqual(result['exit_code'], -signal.SIGKILL)
        self.assertEqual(process.wait.call_count, 2)

    def test_browser_timeout_reaps_after_process_exits_before_group_kill(self):
        process = Mock(pid=4245)
        process.wait.side_effect = [subprocess.TimeoutExpired('unused', 1), -signal.SIGKILL]
        with patch.object(browser_map_check.subprocess, 'Popen', return_value=process), patch.object(browser_map_check.os, 'killpg', side_effect=ProcessLookupError):
            result = browser_map_check.check_view('unused', self.root / 'map.html', 'overview', 1)
        self.assertEqual(result['error'], 'browser_timeout')
        self.assertEqual(process.wait.call_count, 2)


if __name__ == '__main__':
    unittest.main()
