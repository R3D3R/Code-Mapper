"""Compact CLI status display; terminal redraws never enter generated maps."""
import os
import shlex
import shutil
import sys
import threading
import time


def _duration(seconds):
    seconds = max(0, int(seconds))
    if seconds < 60:
        return str(seconds) + 's'
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return '%dm%02ds' % (minutes, seconds)
    hours, minutes = divmod(minutes, 60)
    return '%dh%02dm' % (hours, minutes)


def _clip(value, width):
    value = _safe_text(value)
    if len(value) <= width:
        return value
    return value[:max(0, width - 1)] + '…'


def _safe_text(value):
    return ''.join(char if ord(char) >= 32 and ord(char) != 127 else ' ' for char in str(value))


def _redacted_flags(tokens):
    result = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == '-D' and index + 1 < len(tokens):
            value = tokens[index + 1]
            result.extend(('-D', value.split('=', 1)[0] + '=<set>' if '=' in value else value))
            index += 2
            continue
        if token.startswith('-D') and len(token) > 2:
            value = token[2:]
            result.append('-D' + (value.split('=', 1)[0] + '=<set>' if '=' in value else value))
        else:
            result.append(token)
        index += 1
    return result


class TerminalStatus:
    """Show one live status line on a TTY, or sparse milestones in a log."""

    def __init__(self, source, argv, stream=None, tty=None, clock=None, columns=None, tick_seconds=.25):
        self.source = os.path.abspath(source)
        self.argv = list(argv)
        self.stream = stream or sys.stderr
        self.tty = self.stream.isatty() if tty is None else bool(tty)
        self.clock = clock or time.monotonic
        self.columns = columns or self._terminal_columns
        self.tick_seconds = tick_seconds
        self.started = self.clock()
        self.stage = None
        self.cstate = None
        self.last_milestone = None
        self.last_liveness = self.started
        self.last_print_done = 0
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.thread = None
        self.drawn = False
        self.last_draw_at = float('-inf')
        self.closed = False

    def _terminal_columns(self):
        try:
            return os.get_terminal_size(self.stream.fileno()).columns
        except (AttributeError, OSError, ValueError):
            return shutil.get_terminal_size((100, 24)).columns

    def begin(self):
        with self.lock:
            name = os.path.basename(self.source.rstrip(os.sep)) or self.source
            self._line('Code-Mapper  |  ' + name)
            self._line('Source: ' + self.source)
            flags = list(self.argv)
            if self.source in flags:
                flags.remove(self.source)
            else:
                try:
                    flags.remove(next(x for x in flags if os.path.abspath(x) == self.source))
                except StopIteration:
                    pass
            flags = _redacted_flags(flags)
            self._line('Flags: ' + (shlex.join(flags) if flags else '(defaults)'))
            if self.tty:
                self.stage = 'Finding source files'
                self._render(force=True)
        if self.tty and self.tick_seconds:
            self.thread = threading.Thread(target=self._animate, name='codemap-terminal', daemon=True)
            self.thread.start()

    def _line(self, message):
        if self.tty and self.drawn:
            self.stream.write('\r\x1b[2K')
            self.drawn = False
        self.stream.write(_safe_text(message) + '\n')
        self.stream.flush()

    def _animate(self):
        while not self.stop.wait(self.tick_seconds):
            with self.lock:
                if not self.closed:
                    self._render()

    def _render(self, force=False):
        if not self.tty or not self.stage or self.closed:
            return
        width = max(20, self.columns() - 1)
        now = self.clock()
        if not force and now - self.last_draw_at < .15:
            return
        spinner = '|/-\\'[int(now * 4) % 4]
        state = self.cstate
        if state:
            short = 'C units' if state['kind'] == 'translation unit' else 'C headers'
            done, total = state['done'], state['total']
            pct = 100 if not total else min(100, 100 * min(done, total) // total)
            eta = state.get('eta') or ''
            idle = (max(0, now - state['last_done_at']) if isinstance(state.get('last_done_at'), (int, float))
                    else state.get('idle_seconds', 0))
            eta = ('ETA uncertain' if idle >= 60 or state.get('backpressure') else
                   'ETA ~' + eta[len('rough ETA '):] if eta.startswith('rough ETA ') else
                   'ETA uncertain' if eta else '')
            details = ['%d/%d covered' % (state['covered'], state['total_files'])]
            if state['failed']:
                details.append('%d failed' % state['failed'])
            if eta:
                details.append(eta)
            if state.get('backpressure'):
                details.append('spool paused')
            elif idle >= 60:
                details.append('waiting ' + _duration(idle))
            else:
                details.append(_duration(now - self.started))
            extra = '  ' + '  '.join(details)
            fixed = '%s %s [] %3d%% %d/%d' % (spinner, short, pct, done, total)
            active = (state.get('active') or [None])[0]
            reserve = min(44, width // 3) if active and width >= 90 else 0
            bar_width = max(6, min(24, width - len(fixed) - len(extra) - reserve))
            filled = bar_width if not total else bar_width * min(done, total) // total
            bar = '█' * filled + '░' * (bar_width - filled)
            base = ('%s [%s] %d%%' % (spinner, bar, pct) if width < 32 else
                    '%s %s [%s] %3d%% %d/%d' % (spinner, short, bar, pct, done, total))
            value = base + (extra if width >= 32 else '')
            if active and width >= 90:
                prefix = '  parsing ' if state['kind'] == 'header' else '  queued/running '
                space = width - len(value) - len(prefix)
                if space >= 6:
                    value += prefix + _clip(active, space)
        else:
            bar_width = max(6, min(16, width - 30))
            marks = ['░'] * bar_width
            at = int(now * 4) % max(1, bar_width - 1)
            marks[at:at + 2] = ['█', '█']
            value = ('%s [%s] %s' % (spinner, ''.join(marks), _duration(now - self.started)) if width < 32 else
                     '%s %s [%s] %s' % (spinner, self.stage, ''.join(marks), _duration(now - self.started)))
        self.stream.write('\r\x1b[2K' + _clip(value, width))
        self.stream.flush()
        self.drawn = True
        self.last_draw_at = now

    def _set_stage(self, stage):
        self.stage = stage
        self.cstate = None
        if self.tty:
            self._render(force=True)
        else:
            self._line(stage)

    def log(self, *parts):
        message = ' '.join(map(str, parts)).strip()
        if not message:
            return
        with self.lock:
            if message.startswith('languages:') and ' | frameworks:' in message:
                langs, frameworks = message.split(' | frameworks:', 1)
                self._line('Languages: ' + langs[len('languages:'):].strip())
                value = frameworks.strip().replace('none (generic)', 'none')
                self._line('Frameworks: ' + value)
                return
            if message.startswith('C: ') and ('missing:' in message or 'warning' in message.lower()):
                self._line('Warning: ' + message[3:])
                if self.tty:
                    self._render(force=True)
                return
            if message.startswith('C: preprocessing and parsing'):
                self._set_stage(message.replace('preprocessing and parsing', 'parsing'))
                return
            if message.startswith(('PHP: tokenizing', 'Python: parsing', 'C#/.NET: lexing', 'Classic ASP: lexing')):
                self._set_stage(message)
                return
            if message.startswith('framework '):
                self._set_stage('Preparing ' + message[len('framework '):].replace(' : prepare', ''))
                return
            if message in ('linking calls', 'entry points', 'data flow', 'roles and authorization paths'):
                labels = {'linking calls': 'Linking calls', 'entry points': 'Finding entry points',
                          'data flow': 'Tracing data flows', 'roles and authorization paths': 'Checking roles and paths'}
                self._set_stage(labels[message])
                return
            self._line(message)
            if self.tty:
                self._render(force=True)

    def progress(self, snapshot):
        if not isinstance(snapshot, dict):
            return
        with self.lock:
            kind = snapshot.get('kind', 'translation unit')
            phase = 'C units' if kind == 'translation unit' else 'C headers'
            if snapshot.get('finished') is not None:
                if self.tty:
                    self.stage, self.cstate = phase, snapshot
                    self._render(force=True)
                self.cstate = None
                self.stage = None
                word = 'complete' if snapshot['finished'] else 'stopped'
                self._line('C parsing %s: %d/%d files covered; %d succeeded, %d failed' %
                           (word, snapshot['covered'], snapshot['total_files'], snapshot['parsed'], snapshot['failed']))
                return
            first = self.cstate is None or self.cstate.get('kind') != kind
            self.stage = phase
            self.cstate = snapshot
            if self.tty:
                self._render(force=first or snapshot['done'] >= snapshot['total'])
                return
            done, total = snapshot['done'], snapshot['total']
            milestone = 10 if not total else min(10, 10 * done // total)
            key = (kind, milestone)
            now = self.clock()
            if key != self.last_milestone or now - self.last_liveness >= 60 and done > self.last_print_done:
                self.last_milestone = key
                self.last_liveness = now
                self.last_print_done = done
                percent = 100 if not total else 100 * min(done, total) // total
                self._line('%s: %d%% (%d/%d); %d parsed, %d failed; %d/%d C files covered' %
                           (phase, percent, done, total, snapshot['parsed'], snapshot['failed'],
                            snapshot['covered'], snapshot['total_files']))
            elif now - self.last_liveness >= 60 and snapshot.get('idle_seconds', 0) >= 60:
                self.last_liveness = now
                path = (snapshot.get('active') or [snapshot.get('current') or ''])[0]
                self._line('%s: still working at %d/%d; waiting %s%s' %
                           (phase, done, total, _duration(snapshot['idle_seconds']),
                            (' on ' + _clip(path, 70)) if path else ''))

    def close(self):
        self.stop.set()
        if self.thread is not None:
            self.thread.join()
        with self.lock:
            self.closed = True
            if self.tty and self.drawn:
                self.stream.write('\r\x1b[2K')
                self.stream.flush()
                self.drawn = False
