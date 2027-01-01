"""The CLI redraws one live line and keeps redirected logs concise."""
import contextlib
import io
import tempfile
import unittest
from unittest import mock

import codemap
from codemapper.terminal import TerminalStatus


class TTYBuffer(io.StringIO):
    def isatty(self):
        return True


def progress(**changes):
    state = {'kind': 'translation unit', 'done': 0, 'total': 4, 'parsed': 0, 'failed': 0,
             'covered': 0, 'total_files': 6, 'eta': '', 'backpressure': '', 'idle_seconds': 0}
    state.update(changes)
    return state


class TerminalStatusTests(unittest.TestCase):
    def test_tty_redraws_filled_bar_and_animated_working_state(self):
        now = [0.0]
        output = TTYBuffer()
        status = TerminalStatus('/tmp/example', ['--c-workers', '4', '-D', 'TOKEN=secret-value',
                                                  '-DSIZEOF_LONG=8', '-I', 'include', '/tmp/example'],
                                stream=output, clock=lambda: now[0], columns=lambda: 80, tick_seconds=0)
        status.begin()
        status.log('languages:', 'C, PHP, Python', '| frameworks:', 'none (generic)')
        status.log('C: preprocessing and parsing', 6, 'files')
        status.progress(progress())
        now[0] = 1.25
        status.progress(progress(done=2, parsed=1, failed=1, covered=3, eta='rough ETA 2s'))
        status.close()
        text = output.getvalue()
        self.assertIn('Flags: --c-workers 4 -D', text)
        self.assertIn('TOKEN=<set>', text)
        self.assertIn('SIZEOF_LONG=<set>', text)
        self.assertNotIn('secret-value', text)
        self.assertIn('Languages: C, PHP, Python', text)
        self.assertIn('Frameworks: none', text)
        self.assertIn('\r\x1b[2K', text)
        self.assertIn('\r\x1b[2K/ C units', text)
        self.assertIn('C units [████', text)
        self.assertIn('░░░░]', text)
        self.assertIn('50%', text)
        self.assertIn('ETA ~2s', text)

    def test_tty_narrow_width_keeps_entire_progress_bar(self):
        now = [0.0]
        output = TTYBuffer()
        status = TerminalStatus('/tmp/example', ['/tmp/example'], stream=output,
                                clock=lambda: now[0], columns=lambda: 21, tick_seconds=0)
        status.begin()
        now[0] = .25
        status.progress(progress(done=2, total=4))
        status.close()
        self.assertIn('[███░░░] 50%', output.getvalue())

    def test_slow_header_shows_file_and_replaces_stale_eta(self):
        now = [0.0]
        output = TTYBuffer()
        status = TerminalStatus('/tmp/example', ['/tmp/example'], stream=output,
                                clock=lambda: now[0], columns=lambda: 120, tick_seconds=0)
        status.begin()
        status.progress(progress(kind='header', done=12, total=100,
                                 active=['Zend/zend_vm_execute.h'], last_done_at=0,
                                 eta='rough ETA 10s'))
        now[0] = 65.0
        status._render(force=True)
        status.close()
        text = output.getvalue()
        last_live = text.split('\r\x1b[2K')[-2]
        self.assertIn('C headers [', last_live)
        self.assertIn('ETA uncertain', last_live)
        self.assertNotIn('ETA ~10s', last_live)
        self.assertIn('parsing Zend/zend_vm_execute.h', last_live)

    def test_parallel_active_path_is_labeled_queued_or_running(self):
        now = [0.0]
        output = TTYBuffer()
        status = TerminalStatus('/tmp/example', ['/tmp/example'], stream=output,
                                clock=lambda: now[0], columns=lambda: 120, tick_seconds=0)
        status.begin()
        now[0] = .25
        status.progress(progress(active=['src/slow.c'], last_done_at=0))
        status.close()
        self.assertIn('queued/running src/slow.c', output.getvalue())

    def test_redirected_output_has_no_control_sequences_or_repeated_heartbeats(self):
        now = [0.0]
        output = io.StringIO()
        status = TerminalStatus('/tmp/example', ['--c-workers', '2', '/tmp/example'],
                                stream=output, clock=lambda: now[0], tick_seconds=0)
        status.begin()
        status.log('languages:', 'C, PHP', '| frameworks:', 'none (generic)')
        status.progress(progress())
        for done in range(1, 5):
            now[0] += 1
            status.progress(progress(done=done, parsed=done, covered=done))
            status.progress(progress(done=done, parsed=done, covered=done))
        status.progress(progress(done=4, parsed=4, covered=6, finished=True))
        status.close()
        text = output.getvalue()
        self.assertNotIn('\r', text)
        self.assertNotIn('\x1b', text)
        self.assertEqual(text.count('C units:'), 5)
        self.assertIn('25% (1/4)', text)
        self.assertIn('C parsing complete: 6/6 files covered', text)

    def test_redirected_output_reports_submilestone_progress_and_slow_file(self):
        now = [0.0]
        output = io.StringIO()
        status = TerminalStatus('/tmp/example', ['/tmp/example'], stream=output,
                                clock=lambda: now[0], tick_seconds=0)
        status.begin()
        status.progress(progress(total=100))
        now[0] = 30
        status.progress(progress(done=2, total=100, parsed=2))
        self.assertEqual(output.getvalue().count('C units:'), 1)
        now[0] = 61
        status.progress(progress(done=5, total=100, parsed=5))
        self.assertIn('C units: 5% (5/100)', output.getvalue())
        now[0] = 122
        status.progress(progress(done=5, total=100, parsed=5, idle_seconds=61,
                                 active=['src/slow.c']))
        status.close()
        self.assertIn('still working at 5/100; waiting 1m01s on src/slow.c', output.getvalue())
        self.assertNotIn('\x1b', output.getvalue())

    def test_cli_footer_is_compact_and_flags_partial_c_coverage(self):
        result = {'out': '/tmp/map.html', 'size': 1000000, 'totals': {'Files': 2},
                  'checks': [['C files covered by C parsing', 1, 2, 'one missing']],
                  'unresolved_steps': []}
        with tempfile.TemporaryDirectory(prefix='codemap-cli-footer-') as source:
            output, errors = io.StringIO(), io.StringIO()
            with mock.patch.object(codemap.core, 'run', return_value=result), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                self.assertEqual(codemap.main([source, '-o', '/tmp/map.html']), 0)
            self.assertIn('C coverage is partial', output.getvalue())
            self.assertNotIn('\nChecks:\n', output.getvalue())
            self.assertIn('Flags: -o /tmp/map.html', errors.getvalue())


if __name__ == '__main__':
    unittest.main()
