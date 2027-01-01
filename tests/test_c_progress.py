"""C progress updates remain useful during slow parses and stop cleanly."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from codemapper import core
import codemap


def event(**changes):
    row = {'phase': 'start', 'current': 'src/main.c', 'unit_kind': 'translation unit',
           'attempted': 0, 'total_units': 2, 'parsed': 0, 'failed': 0,
           'covered': 0, 'total_files': 3, 'unit_done': 0, 'unit_total': 2,
           'header_done': 0, 'header_total': 0, 'active': [], 'active_kind': 'in_flight'}
    row.update(changes)
    return row


class CProgressTests(unittest.TestCase):
    def test_phase_bars_cover_zero_middle_and_complete(self):
        self.assertEqual(core._CProgress._bar(0, 10), '[--------------------] 0%')
        self.assertEqual(core._CProgress._bar(5, 10), '[##########----------] 50%')
        self.assertEqual(core._CProgress._bar(10, 10), '[####################] 100%')
        self.assertEqual(core._CProgress._bar(0, 0), '[####################] 100%')

    def test_rough_eta_waits_for_three_completed_units(self):
        now = [0.0]
        reporter = core._CProgress(lambda *_: None, heartbeat_seconds=30, clock=lambda: now[0])
        try:
            reporter.update(event(unit_total=10, total_units=10))
            now[0] = 4.0
            reporter.update(event(phase='done', unit_done=2, unit_total=10, total_units=10))
            self.assertNotIn('rough ETA', reporter._progress_line(reporter.state, now[0]))
            now[0] = 6.0
            reporter.update(event(phase='done', unit_done=3, unit_total=10, total_units=10))
            self.assertIn('rough ETA 14s', reporter._progress_line(reporter.state, now[0]))
            now[0] = 20.0
            reporter.update(event(phase='done', unit_done=10, unit_total=10, total_units=10))
            self.assertNotIn('rough ETA', reporter._progress_line(reporter.state, now[0]))
        finally:
            reporter.close(completed=True)

    def test_eta_becomes_uncertain_during_stall_and_resets_after_slow_unit(self):
        now = [0.0]
        reporter = core._CProgress(lambda *_: None, heartbeat_seconds=30, clock=lambda: now[0])
        try:
            reporter.update(event(unit_total=10, total_units=10))
            now[0] = 6.0
            reporter.update(event(phase='done', unit_done=3, unit_total=10, total_units=10))
            self.assertIn('rough ETA 14s', reporter._progress_line(reporter.state, now[0]))
            now[0] = 67.0
            stalled = reporter._progress_line(reporter.state, now[0])
            self.assertIn('ETA uncertain (no completed units for 1m01s)', stalled)
            self.assertNotIn('rough ETA', stalled)
            now[0] = 70.0
            reporter.update(event(phase='done', unit_done=4, unit_total=10, total_units=10))
            self.assertNotIn('rough ETA', reporter._progress_line(reporter.state, now[0]))
            now[0] = 73.0
            reporter.update(event(phase='done', unit_done=7, unit_total=10, total_units=10))
            self.assertIn('rough ETA 3s', reporter._progress_line(reporter.state, now[0]))
        finally:
            reporter.close(completed=True)

    def test_result_spool_backpressure_pauses_numeric_eta_until_resumed(self):
        now = [0.0]
        reporter = core._CProgress(lambda *_: None, heartbeat_seconds=30, clock=lambda: now[0])
        try:
            reporter.update(event(unit_total=10, total_units=10))
            now[0] = 6.0
            reporter.update(event(phase='done', unit_done=3, unit_total=10, total_units=10))
            self.assertIn('rough ETA', reporter._progress_line(reporter.state, now[0]))
            now[0] = 7.0
            reporter.update(event(phase='state', unit_done=3, unit_total=10, total_units=10,
                                  backpressure='spool_limit'))
            paused = reporter._progress_line(reporter.state, now[0])
            self.assertIn('submissions paused at 512 MiB result spool cap', paused)
            self.assertIn('ETA uncertain', paused)
            self.assertNotIn('rough ETA', paused)
            now[0] = 8.0
            reporter.update(event(phase='state', unit_done=3, unit_total=10, total_units=10,
                                  backpressure='spool_unavailable'))
            unavailable = reporter._progress_line(reporter.state, now[0])
            self.assertIn('disk result spool unavailable', unavailable)
            self.assertIn('bounded memory fallback', unavailable)
            self.assertNotIn('rough ETA', unavailable)
            now[0] = 9.0
            reporter.update(event(phase='state', unit_done=3, unit_total=10, total_units=10,
                                  backpressure=''))
            resumed = reporter._progress_line(reporter.state, now[0])
            self.assertNotIn('submissions paused', resumed)
            self.assertIn('rough ETA', resumed)
        finally:
            reporter.close(completed=True)

    def test_header_phase_and_attempts_exceed_translation_unit_count(self):
        now = [0.0]
        reporter = core._CProgress(lambda *_: None, heartbeat_seconds=30, clock=lambda: now[0])
        try:
            reporter.update(event(unit_done=2, unit_total=2, attempted=2))
            now[0] = 10.0
            reporter.update(event(unit_kind='header', current='include/api.h', unit_done=2, unit_total=2,
                                  header_done=0, header_total=4, attempted=2))
            now[0] = 12.0
            reporter.update(event(unit_kind='header', current='include/api.h', phase='done', unit_done=2,
                                  unit_total=2, header_done=2, header_total=4, attempted=4))
            line = reporter._progress_line(reporter.state, now[0])
            self.assertIn('headers [##########----------] 50% 2/4 settled', line)
            reporter.update(event(unit_kind='header', current='include/final.h', phase='done', unit_done=2,
                                  unit_total=2, header_done=4, header_total=4, attempted=6))
            self.assertIn('6 parse attempts', reporter._progress_line(reporter.state, now[0]))
            self.assertNotIn('6/2', reporter._progress_line(reporter.state, now[0]))
        finally:
            reporter.close(completed=True)

    def test_active_file_duration_uses_active_list(self):
        now = [0.0]
        reporter = core._CProgress(lambda *_: None, heartbeat_seconds=30, clock=lambda: now[0])
        try:
            reporter.update(event(active=['src/slow.c', 'src/next.c']))
            now[0] = 130.0
            line = reporter._progress_line(reporter.state, now[0])
            self.assertIn('2 in flight (queued or running):', line)
            self.assertIn('src/slow.c since submission 2m10s', line)
            self.assertIn('src/next.c since submission 2m10s', line)
            self.assertNotIn('parsing src/slow.c', line)
        finally:
            reporter.close(completed=False)

    def test_in_flight_count_is_not_limited_to_displayed_paths(self):
        reporter = core._CProgress(lambda *_: None, heartbeat_seconds=30, clock=lambda: 0.0)
        try:
            reporter.update(event(active=['src/file' + str(i) + '.c' for i in range(9)]))
            line = reporter._progress_line(reporter.state, 0.0)
            self.assertIn('9 in flight (queued or running):', line)
            self.assertEqual(line.count('since submission'), 2)
        finally:
            reporter.close(completed=False)

    def test_heartbeat_reports_current_file_and_stops(self):
        messages, pulsed = [], threading.Event()

        def log(message):
            messages.append(message)
            if 'parse attempts' in message:
                pulsed.set()

        reporter = core._CProgress(log, heartbeat_seconds=.01)
        try:
            reporter.update(event())
            self.assertTrue(pulsed.wait(.5), messages)
            reporter.update(event(phase='done', attempted=1, parsed=1, covered=2))
        finally:
            reporter.close(completed=True)
        self.assertIn('src/main.c', messages[0])
        self.assertIn('1 parse attempts; 1 succeeded, 0 failed; 2/3 C files covered', messages[-1])
        count = len(messages)
        time.sleep(.03)
        self.assertEqual(len(messages), count)

    def test_bad_path_and_logger_failure_do_not_abort(self):
        messages = []
        reporter = core._CProgress(messages.append, heartbeat_seconds=30)
        try:
            reporter.update(event(current='/private/source.c'))
            reporter.update(event(current='../other.c', phase='done'))
            reporter.update(None)
        finally:
            reporter.close()
        self.assertNotIn('/private', '\n'.join(messages))
        self.assertNotIn('../other', '\n'.join(messages))
        broken = core._CProgress(lambda _: (_ for _ in ()).throw(RuntimeError('log failed')), heartbeat_seconds=30)
        broken.update(event())
        broken.close()

    def test_no_callback_still_stops_monitor(self):
        messages = []
        reporter = core._CProgress(messages.append, heartbeat_seconds=.01)
        reporter.close(completed=False)
        self.assertFalse(reporter.thread.is_alive())
        self.assertEqual(messages, [])

    @unittest.skipUnless(all(importlib.util.find_spec(name) for name in ('pcpp', 'pycparser')),
                         'C parser dependencies are optional')
    def test_small_map_reports_real_parser_events(self):
        with tempfile.TemporaryDirectory(prefix='codemap-c-progress-') as tmp:
            root = Path(tmp)
            (root / 'main.c').write_text('int main(void) { return 0; }\n')
            messages = []
            core.run(str(root), {'out': str(root / 'map.html'), 'log': lambda *parts: messages.append(' '.join(map(str, parts)))})
        self.assertTrue(any('C: scheduled translation unit main.c' in line for line in messages), messages)
        self.assertTrue(any('C: parsing finished:' in line and '1/1 C files covered' in line for line in messages), messages)

    @unittest.skipUnless(all(importlib.util.find_spec(name) for name in ('pcpp', 'pycparser')),
                         'C parser dependencies are optional')
    def test_c_coverage_check_describes_parse_failures(self):
        with tempfile.TemporaryDirectory(prefix='codemap-c-coverage-') as tmp:
            root = Path(tmp)
            (root / 'good.c').write_text('int good(void) { return 1; }\n')
            (root / 'bad.c').write_text('int bad( {\n')
            result = core.run(str(root), {'out': str(root / 'map.html'), 'log': lambda *args: None})
        check = next(row for row in result['checks'] if row[0] == 'C files covered by C parsing')
        self.assertEqual(check[1:3], [1, 2])
        self.assertIn('Files without extracted records', check[3])
        self.assertIn('bad.c', check[3])

    @unittest.skipUnless(all(importlib.util.find_spec(name) for name in ('pcpp', 'pycparser')),
                         'C parser dependencies are optional')
    def test_quiet_cli_suppresses_progress(self):
        with tempfile.TemporaryDirectory(prefix='codemap-c-quiet-') as tmp:
            root = Path(tmp)
            (root / 'main.c').write_text('int main(void) { return 0; }\n')
            output, errors = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                result = codemap.main([str(root), '-q', '-o', str(root / 'map.html')])
        self.assertEqual(result, 0)
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(errors.getvalue(), '')

    def test_cli_passes_worker_count_and_rejects_out_of_range(self):
        with tempfile.TemporaryDirectory(prefix='codemap-c-workers-cli-') as tmp:
            with mock.patch.object(codemap.core, 'run', return_value={'checks': []}) as run:
                self.assertEqual(codemap.main([tmp, '-q', '--c-workers', '3', '-D', 'SIZE=8', '-I', 'include']), 0)
            self.assertEqual(run.call_args.args[1]['c_workers'], 3)
            self.assertEqual(run.call_args.args[1]['c_cli_defines'], ['SIZE=8'])
            self.assertEqual(run.call_args.args[1]['c_cli_include_dirs'], ['include'])
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as invalid:
                    codemap.main([tmp, '--c-workers', '5'])
            self.assertEqual(invalid.exception.code, 2)

    @unittest.skipUnless(all(importlib.util.find_spec(name) for name in ('pcpp', 'pycparser')),
                         'C parser dependencies are optional')
    def test_suffix_matched_c_include_is_marked_guessed(self):
        with tempfile.TemporaryDirectory(prefix='codemap-c-include-') as tmp:
            root = Path(tmp)
            (root / 'src').mkdir()
            (root / 'lib' / 'detail').mkdir(parents=True)
            (root / 'src' / 'main.c').write_text('#include "detail/api.h"\nint main(void) { return helper(); }\n')
            (root / 'lib' / 'detail' / 'api.h').write_text('static int helper(void) { return 1; }\n')
            data = core.run(str(root), {'out': str(root / 'map.html'), 'return_data': True})['data']
        includes = [row for row in data['includes'] if row[3] == '"detail/api.h"']
        self.assertEqual(len(includes), 1)
        self.assertEqual(data['files'][includes[0][2]][0], 'lib/detail/api.h')
        self.assertEqual(includes[0][5], 1)

    @unittest.skipUnless(all(importlib.util.find_spec(name) for name in ('pcpp', 'pycparser')),
                         'C parser dependencies are optional')
    def test_parser_exception_stops_monitor(self):
        with tempfile.TemporaryDirectory(prefix='codemap-c-progress-fail-') as tmp:
            root = Path(tmp)
            (root / 'main.c').write_text('int main(void) { return 0; }\n')
            closed = []
            original = core._CProgress.close

            def close(reporter, completed=False):
                closed.append(completed)
                return original(reporter, completed)

            with mock.patch.object(core._CProgress, 'close', close), \
                    mock.patch('codemapper.extractors.c_ast.extract', side_effect=ValueError('bad profile')):
                with self.assertRaisesRegex(SystemExit, 'C analysis could not start: bad profile'):
                    core.run(str(root), {'out': str(root / 'map.html')})
        self.assertEqual(closed, [False])


if __name__ == '__main__':
    unittest.main()
