"""Build the map: walk the source tree, run the language extractors, link everything, run framework modules,
compute data flows and checks, and write one self-contained HTML file.
"""
import collections
import datetime
import fnmatch
import hashlib
import importlib
import json
import os
import stat
import posixpath
import re
import secrets
import subprocess
import tempfile
import threading
import time

from . import includes as INC
from . import profile as PR
from .flows import Flows
from .model import Model

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
TEMPLATE = os.path.join(BASE, 'viewer', 'template.html')
PHP_EXTRACTOR = os.path.join(BASE, 'engine', 'php', 'extract.php')

LANG_EXT = {
    'c': ['c', 'h'],
    'py': ['py', 'pyw'],
    'cs': ['cs', 'cshtml', 'razor', 'aspx', 'ascx', 'master', 'asmx', 'ashx', 'asax', 'svc'],
    'asp': ['asp', 'asa'],
    'js': ['js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'vue', 'svelte'],
}
LANG_NAMES = {'c': 'C', 'php': 'PHP', 'py': 'Python', 'cs': 'C# / .NET', 'asp': 'Classic ASP', 'js': 'JavaScript / TypeScript'}
BASE_PROFILE = {'c': 'c', 'php': 'php', 'py': 'python', 'cs': 'csharp', 'asp': 'asp'}


class Build:
    """Shared state handed to framework modules."""

    def __init__(self, root, opts):
        self.root = os.path.abspath(root)
        self.opts = opts
        self.log = opts.get('log') or (lambda *a: None)
        self.entries = []      # [kind, label, method, handlerFid, handlerText, lvl, gateFid, gateText, ownerFid, line, note, routeIdx]
        self.routes = []       # dicts shown in the route panel
        self.X, self.X_NOTE = None, {}  # Dispatcher edges: [target fid, line, ...] per source fid.
        self.roles, self.metacaps = [], {}
        self.cap_guards = {}   # guard name -> index of the capability argument
        self.cap_prefix = {}   # capability prefix -> label
        self.notes = []        # extra "how it was built" lines
        self.limits = []       # extra "known limits" lines
        self.kat = []          # [description, ok]
        self.checks_extra = []
        self.client = {}       # extra client-side data (framework specific)
        self.extra = {}        # extra data for the viewer
        self.schema = {}
        self.routes_declared = set()   # languages whose routes a framework module read from config/registrations
        self.version = opts.get('version') or ''
        self.include_aliases = {}
        self.include_fallback = []
        self.application_roots = {}  # Language -> scan-relative prefix, empty or ending in '/'.
        self.base_profiles = {}  # Language rules for files outside a detected application.

    # ---- helpers for framework modules
    def app_path(self, rel, lang='php'):
        """Application-local path -> path relative to the selected scan root."""
        prefix = self.application_roots.get(lang, '')
        return prefix + rel if rel else prefix.rstrip('/')

    def local_path(self, rel, lang='php'):
        """Scan-relative path -> application-local path, or None outside that application."""
        prefix = self.application_roots.get(lang, '')
        return rel[len(prefix):] if rel.startswith(prefix) else None

    def app_root(self, lang='php'):
        """Absolute application directory; self.root remains the user's scan directory."""
        return os.path.join(self.root, self.application_roots.get(lang, ''))

    def has_app_file(self, rel, lang='php'):
        """Check retained files, so excluded metadata cannot affect discovery."""
        return self.app_path(rel, lang) in self.source_paths

    def read_app(self, rel, lang='php'):
        """Read application metadata only when it survived the source exclusions."""
        path = self.app_path(rel, lang)
        if path not in self.source_paths:
            raise FileNotFoundError('Application file was excluded or does not exist: ' + path)
        return self.read(path)

    def file_profile(self, rel, lang):
        """Use base-language rules for retained files outside a detected application."""
        local = self.local_path(rel, lang)
        if local is None:
            return self.base_profiles.get(lang, {}), rel
        return self.profiles.get(lang, {}), local

    def add_entry(self, kind, label, handler, handler_text='', lvl='file', gate=-1, gate_text='', owner=-1, line=0, note='', method='', route=None):
        """Register an entry and optional route using existing function IDs."""
        ri = -1
        if route is not None:
            ri = len(self.routes)
            self.routes.append(route)
        self.entries.append([kind, label, method, handler if handler is not None else -1, handler_text, lvl, gate if gate is not None else -1, gate_text, owner, line, note, ri])
        return ri

    def add_dispatch(self, src, targets, line, note):
        """Link a framework dispatcher to its possible handlers without duplicate edges."""
        if src is None or src < 0:
            return
        seen = set(self.X[src][0::2])
        for t in targets:
            if t is not None and t >= 0 and t != src and t not in seen:
                seen.add(t)
                self.X[src] += [t, line]
        self.X_NOTE[src] = note

    def add_listener(self, hook, cb_fid, cb_text, owner, line, priority='', kind='listener'):
        """Queue a framework listener for the model's later hook-linking pass."""
        self.m.extra_listeners.append([hook, cb_fid, cb_text, owner, line, priority, kind])

    def first_dyn_line(self, fid, default=None):
        """Choose a representative source line for a dynamic dispatcher."""
        ls = [l for cat, what, l, txt in self.m.K[fid] if cat == 'Dynamic call']
        return ls[0] if ls else (default or self.m.F[fid][2])

    def files_matching(self, pattern):
        rx = re.compile(fnmatch.translate(pattern))
        return [f for f in self.all_files if rx.match(f)]

    def read(self, rel):
        with open(os.path.join(self.root, rel), encoding='utf-8', errors='replace') as h:
            return h.read()

    def method_fids(self, ci, public_only=True):
        """Select candidate action methods, excluding constructors and private-style names."""
        out = []
        for fid in self.m.METHODS_OF.get(ci, []):
            vis = self.m.VIS[fid]
            name = self.m.F[fid][0]
            if public_only and ('private' in vis or 'protected' in vis or 'static' in vis):
                continue
            if name.startswith('_') or name.lower() in ('__construct', '__destruct', 'init', 'initialize'):
                continue
            out.append(fid)
        return out

    def class_and_ancestors(self, ci):
        out = []
        while ci is not None and ci >= 0 and ci not in out:
            out.append(ci)
            ci = self.m.PARENT[ci]
        return out

    def extends_any(self, ci, names):
        names = {n.lower() for n in names}
        for c in self.class_and_ancestors(ci):
            if self.m.classes[c][1].lower() in names:
                return True
        # unresolved parent named directly
        return bool(self.m.classes[ci][5]) and self.m.classes[ci][5].split('\\')[-1].split('.')[-1].lower() in names


def classify(rel, php_ext, has_asp):
    """Return a language kind, distinguishing minified JS; None means unsupported."""
    if rel.endswith('.C'):  # Uppercase .C conventionally denotes C++.
        return None
    ext = rel.rsplit('.', 1)[-1].lower() if '.' in rel.rsplit('/', 1)[-1] else ''
    if ext == 'inc' and has_asp and 'inc' not in php_ext:
        return 'asp'
    if ext in php_ext:
        return 'php'
    for lang, exts in LANG_EXT.items():
        if ext in exts:
            if lang == 'js':
                return 'minjs' if re.search(r'[.-]min\.js$|\.bundle\.js$', rel) else 'js'
            return lang
    return None


def subsystem_auto(rel):
    parts = rel.split('/')
    if re.search(r'(^|/)(vendor|third_party|thirdparty|lib/external|bower_components|packages/[^/]+/node_modules)/', rel):
        return 'Third-party libraries'
    if 'node_modules' in parts:
        return 'node_modules'
    if re.search(r'(^|/)(tests?|spec|__tests__|fixtures)/', rel) or re.search(r'(_test|Test|Tests|\.spec|\.test)\.\w+$', rel):
        return 'Tests'
    if re.search(r'\.(js|mjs|cjs|jsx|ts|tsx|vue|svelte)$', rel):
        return 'Client-side code'
    if len(parts) == 1:
        return '(root files)'
    return parts[0] + '/'


def normalize_exclusions(root, values):
    """Normalize typed exclusion paths/globs, requiring them to stay inside the source root."""
    root = os.path.abspath(root)
    patterns = []
    for value in values:
        if not value:
            raise ValueError('exclusion path must not be empty')
        pattern = value.replace('\\', '/')
        if os.path.isabs(pattern):
            pattern = os.path.relpath(pattern, root).replace(os.sep, '/')
        pattern = posixpath.normpath(pattern)
        if pattern == '..' or pattern.startswith('../') or re.match(r'^[A-Za-z]:/', pattern):
            raise ValueError('exclusion must be inside the source folder: %r' % value)
        patterns.append(pattern)
    return patterns


def c_build_options(root, opts):
    """Validate compiler-style C flags without reading outside the selected source."""
    raw_definitions = opts.get('c_cli_defines') or []
    raw_directories = opts.get('c_cli_include_dirs') or []
    if not isinstance(raw_definitions, (list, tuple)) or not isinstance(raw_directories, (list, tuple)):
        raise ValueError('C -D and -I options must be repeatable strings')
    definitions = {}
    for raw in raw_definitions:
        if not isinstance(raw, str) or not raw or len(raw) > 4096 or any(ch in raw for ch in '\r\n\0'):
            raise ValueError('C -D requires a single-line NAME[=VALUE]')
        name, separator, value = raw.partition('=')
        if not re.fullmatch(r'[A-Za-z_]\w*', name):
            raise ValueError('C -D requires a macro name followed by an optional =VALUE')
        definitions[name] = value if separator else '1'
    directories = []
    source_root = os.path.realpath(root)
    for raw in raw_directories:
        if not isinstance(raw, str) or not raw or len(raw) > 4096 or any(ch in raw for ch in '\r\n\0'):
            raise ValueError('C -I requires a directory relative to the source root')
        rel = posixpath.normpath(raw.replace('\\', '/'))
        if rel == '..' or rel.startswith(('../', '/')) or re.match(r'^[A-Za-z]:', rel):
            raise ValueError('C -I directory must be relative to the source root: %r' % raw)
        path = os.path.abspath(os.path.join(root, rel))
        if os.path.commonpath((source_root, os.path.realpath(path))) != source_root or not os.path.isdir(path):
            raise ValueError('C -I directory must exist inside the source root: %r' % raw)
        if rel not in directories:
            directories.append(rel)
    return definitions, directories


def source_files(root, opts):
    """Walk source files with legacy, directory-only and file-only exclusion rules."""
    root = os.path.abspath(root)
    all_files = []
    skip_rx = re.compile(r'(^|/)(\.git|\.svn|\.hg|node_modules|\.idea|\.vscode|__pycache__|\.venv|venv|env|bin/Debug|bin/Release|obj)(/|$)')
    excl = [x.strip('/') for x in (opts.get('exclude') or [])]
    folders = normalize_exclusions(root, opts.get('exclude_folders') or [])
    files = normalize_exclusions(root, opts.get('exclude_files') or [])

    def excluded(rel):
        return any(fnmatch.fnmatch(rel, x) or rel == x or rel.startswith(x + '/') for x in excl)

    def matches(rel, patterns):
        return any(fnmatch.fnmatch(rel, pattern) for pattern in patterns)

    if '.' in folders:
        return all_files
    for dp, dn, fn in os.walk(root):
        kept_dirs = []
        for d in sorted(dn):
            rel = os.path.relpath(os.path.join(dp, d), root).replace(os.sep, '/')
            if not skip_rx.search(rel + '/') and not excluded(rel) and not matches(rel, folders):
                kept_dirs.append(d)
        dn[:] = kept_dirs
        for f in sorted(fn):
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, root).replace(os.sep, '/')
            if os.path.islink(p) or excluded(rel) or matches(rel, files):
                continue
            try:
                if not stat.S_ISREG(os.stat(p, follow_symlinks=False).st_mode):
                    continue
            except OSError:
                continue
            all_files.append(rel)
    return all_files


def _file_fingerprint(root, paths):
    """Hash selected regular files by relative name and raw bytes without retaining them."""
    digest = hashlib.sha256(b'codemap-files-v1\0')
    for rel in sorted(paths):
        path = os.path.join(root, rel)
        if os.path.islink(path):
            raise OSError('selected file became a symlink: ' + rel)
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        with os.fdopen(fd, 'rb') as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise OSError('selected file is no longer regular: ' + rel)
            name = rel.encode('utf-8', 'surrogateescape')
            digest.update(len(name).to_bytes(8, 'big'))
            digest.update(name)
            digest.update(str(before.st_size).encode('ascii') + b'\0')
            size = 0
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
            after = os.fstat(source.fileno())
            if size != before.st_size or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
                raise OSError('selected file changed during fingerprinting: ' + rel)
    return digest.hexdigest()


def _analysis_fingerprint():
    """Identify the analyzer semantics separately from viewer copy and styling."""
    paths = []
    for directory, suffix in (('codemapper', '.py'), ('profiles', '.json')):
        for parent, _dirs, names in os.walk(os.path.join(BASE, directory)):
            paths.extend(os.path.relpath(os.path.join(parent, name), BASE).replace(os.sep, '/')
                         for name in names if name.endswith(suffix))
    paths += ['engine/php/extract.php', 'viewer/authorization.js']
    return _file_fingerprint(BASE, paths)


def _map_fingerprint(payload):
    """Hash stable report evidence, including external roles and profile effects."""
    digest = hashlib.sha256(b'codemap-map-v1\0')
    stable = {key: value for key, value in payload.items() if key not in ('generated', 'mapFingerprint')}
    encoder = json.JSONEncoder(separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    for piece in encoder.iterencode(stable):
        digest.update(piece.encode('utf-8'))
    return digest.hexdigest()


def rebase_include_values(profile, prefix):
    """Rebase declared application-root values without changing fragments such as WPINC."""
    if not prefix:
        return
    for kind, names in profile.get('include_root_values', {}).items():
        values = profile.get('include_' + kind, {})
        for name in names:
            value = values.get(name)
            if isinstance(value, str) and not re.match(r'^/|^[A-Za-z]:', value):
                values[name] = prefix + value


def _php_records(root, profile):
    """Consume one file's facts at a time and retain only a bounded diagnostic tail."""
    diagnostics = bytearray()

    def drain_stderr(stream):
        while chunk := stream.read(4096):
            diagnostics.extend(chunk)
            del diagnostics[:-4000]

    command = ['php', '-d', 'memory_limit=4G', '-d', 'error_reporting=E_ALL&~E_DEPRECATED', PHP_EXTRACTOR, root]
    payload = json.dumps(dict(profile, _output_format='jsonl')).encode('utf-8')
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        reader = threading.Thread(target=drain_stderr, args=(process.stderr,), name='php-extractor-stderr', daemon=True)
        reader.start()
        failure = None
        try:
            try:
                process.stdin.write(payload)
                process.stdin.close()
            except BrokenPipeError:
                failure = 'Extractor closed its input before receiving the file selection.'
            if failure is None:
                for number, line in enumerate(process.stdout, 1):
                    try:
                        record = json.loads(line)
                        if not isinstance(record, dict) or not isinstance(record.get('p'), str):
                            raise ValueError('expected a file record')
                    except ValueError:
                        failure = 'Invalid JSON file record on extractor output line ' + str(number) + '.'
                        break
                    yield record
                if failure is None:
                    process.wait()
        finally:
            # A failed decoder or a closed consumer must not leave the tokenizer running.
            if process.poll() is None:
                process.kill()
            process.wait()
            reader.join()
        if failure is not None or process.returncode:
            detail = diagnostics.decode('utf-8', errors='replace')
            raise SystemExit('PHP extractor failed:\n' + (failure + '\n' if failure else '') + detail)


class _CProgress:
    """Report bounded C parse progress while a translation unit is still running."""

    def __init__(self, log, heartbeat_seconds=30, clock=None, sink=None):
        self.log = log
        self.sink = sink
        self.heartbeat_seconds = heartbeat_seconds
        self.clock = clock or time.monotonic
        self.state = None
        self.active_since = {}
        self.phase_started = {}
        self.phase_base_done = {}
        self.phase_last_done = {}
        self.phase_last_at = {}
        self.lock = threading.Lock()
        self.print_lock = threading.Lock()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._heartbeat, name='c-parser-progress', daemon=True)
        self.thread.start()

    def _emit(self, message):
        # Progress output must never abort source analysis.
        try:
            with self.print_lock:
                self.log(message)
        except Exception:
            pass

    def _send(self, snapshot):
        try:
            self.sink(snapshot)
        except Exception:
            pass

    @staticmethod
    def _safe_path(path):
        current = str(path or '').replace('\\', '/').replace('\n', '?').replace('\r', '?')
        if not current or current.startswith('/') or current == '..' or current.startswith('../') or '/..' in current:
            current = '(source file)'
        return current

    @classmethod
    def _safe_state(cls, event):
        if not isinstance(event, dict):
            return None
        def count(key):
            try:
                return max(0, int(event.get(key, 0)))
            except (TypeError, ValueError):
                return 0
        active = event.get('active') or []
        if not isinstance(active, (list, tuple)):
            active = []
        unit_total = count('unit_total') if 'unit_total' in event else count('total_units')
        unit_done = count('unit_done') if 'unit_done' in event else min(count('attempted'), unit_total)
        return {'phase': event.get('phase'), 'current': cls._safe_path(event.get('current')),
                'unit_kind': 'header' if event.get('unit_kind') == 'header' else 'translation unit',
                'active_kind': 'in_flight' if event.get('active_kind') == 'in_flight' else 'unknown',
                'backpressure': event.get('backpressure') if event.get('backpressure') in ('spool_limit', 'spool_unavailable') else '',
                'active_count': len(active), 'active': [cls._safe_path(path) for path in active[:64]],
                'unit_done': unit_done, 'unit_total': unit_total,
                **{key: count(key) for key in ('attempted', 'parsed', 'failed', 'covered', 'total_files', 'header_done', 'header_total')}}

    def update(self, event):
        state = self._safe_state(event)
        if state is None:
            return
        now = self.clock()
        with self.lock:
            first = self.state is None
            self.state = state
            phase = state['unit_kind']
            done = state['header_done'] if phase == 'header' else state['unit_done']
            if phase not in self.phase_started:
                self.phase_started[phase] = now
                self.phase_base_done[phase] = done
                self.phase_last_done[phase] = done
                self.phase_last_at[phase] = now
            elif done > self.phase_last_done[phase]:
                if now - self.phase_last_at[phase] >= 60:
                    self.phase_started[phase] = now
                    self.phase_base_done[phase] = done
                self.phase_last_done[phase] = done
                self.phase_last_at[phase] = now
            self.active_since = {path: self.active_since.get(path, now) for path in state['active']}
            line = self._progress_line(state, now)
            snapshot = self._snapshot(state, now) if self.sink else None
        if self.sink:
            self._send(snapshot)
        elif first:
            self._emit('C: scheduled ' + state['unit_kind'] + ' ' + state['current'] +
                       ' (' + str(state['unit_total']) + ' translation units; ' +
                       str(state['total_files']) + ' selected C files); ' + line)

    @staticmethod
    def _bar(done, total):
        filled = 20 if total == 0 else min(20, 20 * min(done, total) // total)
        percent = 100 if total == 0 else min(100, 100 * min(done, total) // total)
        return '[' + '#' * filled + '-' * (20 - filled) + '] ' + str(percent) + '%'

    @staticmethod
    def _duration(seconds):
        seconds = max(0, int(seconds + .5))
        if seconds < 60:
            return str(seconds) + 's'
        minutes, seconds = divmod(seconds, 60)
        if minutes < 60:
            return str(minutes) + 'm' + str(seconds).zfill(2) + 's'
        hours, minutes = divmod(minutes, 60)
        return str(hours) + 'h' + str(minutes).zfill(2) + 'm'

    def _eta(self, state, now):
        header = state['unit_kind'] == 'header'
        done = state['header_done'] if header else state['unit_done']
        total = state['header_total'] if header else state['unit_total']
        started = self.phase_started.get(state['unit_kind'])
        last_at = self.phase_last_at.get(state['unit_kind'])
        if state['backpressure'] == 'spool_limit':
            return 'submissions paused at 512 MiB result spool cap; ETA uncertain (waiting for ordered merge)'
        if state['backpressure'] == 'spool_unavailable':
            return 'submissions paused: disk result spool unavailable; ETA uncertain (bounded memory fallback)'
        if done < total and last_at is not None and now - last_at >= 60:
            return 'ETA uncertain (no completed units for ' + self._duration(now - last_at) + ')'
        if done < total and started is not None and now > started:
            observed = done - self.phase_base_done.get(state['unit_kind'], done)
            if observed >= 3:
                return 'rough ETA ' + self._duration((now - started) * (total - done) / observed)
        return ''

    def _snapshot(self, state, now):
        header = state['unit_kind'] == 'header'
        last_at = self.phase_last_at.get(state['unit_kind'], now)
        return {'kind': state['unit_kind'], 'done': state['header_done'] if header else state['unit_done'],
                'total': state['header_total'] if header else state['unit_total'],
                'attempted': state['attempted'], 'parsed': state['parsed'], 'failed': state['failed'],
                'covered': state['covered'], 'total_files': state['total_files'],
                'current': state['current'], 'active': state['active'][:2],
                'active_count': state['active_count'], 'active_kind': state['active_kind'],
                'backpressure': state['backpressure'], 'last_done_at': last_at,
                'idle_seconds': max(0, now - last_at), 'eta': self._eta(state, now)}

    def _progress_line(self, state, now):
        header = state['unit_kind'] == 'header'
        done = state['header_done'] if header else state['unit_done']
        total = state['header_total'] if header else state['unit_total']
        phase = 'headers' if header else 'units'
        line = (phase + ' ' + self._bar(done, total) + ' ' + str(done) + '/' + str(total) +
                (' settled' if header else ' completed') + '; ' + self._summary(state))
        eta = self._eta(state, now)
        if eta:
            line += '; ' + eta
        if state['active']:
            ordered = sorted(state['active'], key=lambda path: self.active_since.get(path, now))
            shown = [path + ' since submission ' + self._duration(now - self.active_since.get(path, now)) for path in ordered[:2]]
            kind = 'in flight (queued or running)' if state['active_kind'] == 'in_flight' else 'reported pending'
            line += '; ' + str(state['active_count']) + ' ' + kind + ': ' + ', '.join(shown)
        elif state['phase'] == 'start':
            line += '; latest submitted ' + state['current']
        return line

    @staticmethod
    def _summary(state):
        return (str(state['attempted']) + ' parse attempts; ' + str(state['parsed']) + ' succeeded, ' +
                str(state['failed']) + ' failed; ' + str(state['covered']) + '/' +
                str(state['total_files']) + ' C files covered')

    def _heartbeat(self):
        while not self.stop.wait(self.heartbeat_seconds):
            with self.lock:
                state = dict(self.state) if self.state is not None else None
                now = self.clock()
                line = self._progress_line(state, now) if state is not None else None
                snapshot = self._snapshot(state, now) if state is not None and self.sink else None
            if state is not None:
                if self.sink:
                    self._send(snapshot)
                else:
                    self._emit('C: ' + line)

    def close(self, completed=False):
        self.stop.set()
        self.thread.join()
        with self.lock:
            state = dict(self.state) if self.state is not None else None
            now = self.clock()
            line = self._progress_line(state, now) if state is not None else None
            snapshot = self._snapshot(state, now) if state is not None and self.sink else None
        if state is not None:
            if self.sink:
                snapshot['finished'] = completed
                self._send(snapshot)
            else:
                self._emit('C: parsing ' + ('finished' if completed else 'stopped') + ': ' + line)


def run(root, opts):
    """Build the HTML report and return its counts, checks, and optional graph data."""
    B = Build(root, opts)
    log = B.log
    profiles_all = PR.available()

    # ------------------------------------------------------------ files
    all_files = source_files(B.root, opts)
    B.all_files = all_files
    B.source_paths = set(all_files)

    # ------------------------------------------------------------ frameworks and profiles
    chosen = [x for x in (opts.get('profiles') or []) if x and x != 'auto']
    discovered = PR.discover(B.root, profiles_all, all_files, selected=chosen)
    detected = list(discovered) if not chosen or opts.get('auto') else []
    names = chosen + [d for d in detected if d not in chosen]
    has_asp = any(f.lower().endswith(('.asp', '.asa')) for f in all_files)
    php_ext = set(profiles_all['php'].get('php_extensions', ['php']))
    langs = sorted({classify(f, php_ext, has_asp) for f in all_files} - {None, 'js', 'minjs'})
    try:
        c_cli_defines, c_cli_dirs = c_build_options(B.root, opts)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if (c_cli_defines or c_cli_dirs) and 'c' not in langs:
        raise SystemExit('C -D/-I flags were supplied, but no C source files were selected.')
    for lang in langs:
        roots = {prefix for name in names if name in profiles_all
                 and (profiles_all[name].get('detect') or name not in BASE_PROFILE.values())
                 and PR.resolve(name, profiles_all).get('language') == lang
                 for prefix in discovered.get(name, [''])}
        if len(roots) > 1:
            raise SystemExit('Multiple ' + LANG_NAMES.get(lang, lang) + ' application roots were found: ' +
                             ', '.join(sorted(prefix.rstrip('/') or '.' for prefix in roots)) +
                             '. Map each application directory separately, or exclude the others.')
        B.application_roots[lang] = (next(iter(roots)) if roots else
                                     PR.infer_language_root(B.root, profiles_all, all_files, lang))
        if B.application_roots[lang]:
            B.notes.append(LANG_NAMES.get(lang, lang) + ' application root: ' + B.application_roots[lang] +
                           ' (file paths remain relative to the selected source folder).')
    merged = {}
    for lang in langs:
        base = BASE_PROFILE.get(lang)
        if not base or base not in profiles_all:
            continue
        p = PR.resolve(base, profiles_all)
        B.base_profiles[lang] = json.loads(json.dumps(p))
        done = set()
        for n in names:
            if n in profiles_all and PR.resolve(n, profiles_all).get('language') == lang and n != base:
                # a framework profile that extends another framework profile brings that one first
                chain, par = [], n
                while par and par != base and par in profiles_all and par not in chain:
                    chain.append(par)
                    par = profiles_all[par].get('extends')
                for x in reversed(chain):
                    if x not in done:
                        done.add(x)
                        p = PR.merge_into(p, json.loads(json.dumps(profiles_all[x])))
        for extra in opts.get('extra_profiles') or []:
            x = PR.load_extra(extra)
            if x.get('language', lang) == lang:
                p = PR.merge_into(p, x)
        if lang == 'c' and (c_cli_defines or c_cli_dirs):
            p.setdefault('c_defines', {}).update(c_cli_defines)
            p['c_include_dirs'] = list(dict.fromkeys(c_cli_dirs + p.get('c_include_dirs', [])))
            details = []
            if c_cli_defines:
                details.append('defines: ' + ', '.join(sorted(c_cli_defines)))
            if c_cli_dirs:
                details.append('include directories: ' + ', '.join(c_cli_dirs))
            B.notes.append('C build flags supplied (' + '; '.join(details) + ').')
            B.limits.append('C build flags select preprocessor branches and include paths; verify them against the intended build.')
        merged[lang] = p
        rebase_include_values(p, B.application_roots.get(lang, ''))
    frameworks = [n for n in names if n in profiles_all and n not in BASE_PROFILE.values()
                  and PR.resolve(n, profiles_all).get('language') in langs]
    B.frameworks = frameworks
    B.profiles = merged
    log('languages:', ', '.join(LANG_NAMES.get(l, l) for l in langs) or 'none', '| frameworks:', ', '.join(frameworks) or 'none (generic)')
    for lang, p in merged.items():
        php_ext |= set(p.get('php_extensions', [])) if lang == 'php' else set()

    files, fidx = [], {}
    sub_rules = [(lang, [(n, re.compile(rx)) for n, rx in p.get('subsystems', [])])
                 for lang, p in merged.items()]
    for rel in all_files:
        kind = classify(rel, php_ext, has_asp)
        if not kind:
            continue
        sub = None
        for lang, rules in sub_rules:
            local = B.local_path(rel, lang)
            if local is not None:
                sub = next((n for n, rx in rules if rx.search(local)), None)
                if sub:
                    break
        local = B.local_path(rel, kind)
        if kind in ('js', 'minjs'):
            prefixes = [prefix for prefix in B.application_roots.values() if rel.startswith(prefix)]
            local = rel[len(max(prefixes, key=len)):] if prefixes else rel
        sub = sub or subsystem_auto(rel if local is None else local)
        fidx[rel] = len(files)
        files.append([rel, sub, 0, kind])

    # ------------------------------------------------------------ extractors
    records = []
    if 'c' in merged:
        c_workers = opts.get('c_workers')
        if c_workers is not None and (isinstance(c_workers, bool) or not isinstance(c_workers, int) or not 1 <= c_workers <= 4):
            raise SystemExit('C parser workers must be an integer from 1 to 4.')
        try:
            from .extractors import c_ast
            import pycparser
            import pcpp
        except ImportError as e:
            raise SystemExit('C analysis needs pycparser and pcpp. Install the optional dependencies with '
                             'python -m pip install -r ' + os.path.join(BASE, 'requirements-c.txt') +
                             ', or run with the Python environment where they are installed.') from e
        log('C: preprocessing and parsing', sum(f[3] == 'c' for f in files), 'files')
        progress = _CProgress(log, sink=opts.get('progress'))
        completed = False
        try:
            c_records = c_ast.extract(B.root, [f[0] for f in files if f[3] == 'c'], merged['c'],
                                      progress=progress.update, workers=c_workers)
            completed = True
        except ValueError as e:
            raise SystemExit('C analysis could not start: ' + str(e)) from e
        finally:
            progress.close(completed)
        for record in c_records:
            files[fidx[record['p']]][2] = record.get('n', 0)
            B.notes.extend(record.get('notes', []))
            B.limits.extend(record.get('limits', []))
            if record.get('err'):
                B.limits.append('C parse failure in ' + record['p'] + ': ' + record['err'])
        records += c_records
        c_records = None
        record = None
    if 'php' in merged:
        import shutil
        if not shutil.which('php'):
            raise SystemExit('PHP files were found but php-cli is not on the PATH. Install PHP 8.0 or later (with the tokenizer extension), '
                             'or leave the PHP files out with --exclude.')
        log('PHP: tokenizing', sum(1 for f in files if f[3] == 'php'), 'files')
        prof = dict(merged['php'])
        prof['php_extensions'] = sorted(php_ext)
        prof['_source_files'] = [f[0] for f in files if f[3] == 'php']
        for r in _php_records(B.root, prof):
            r['lang'] = 'php'
            if r['p'] in fidx:
                records.append(r)
    if 'py' in merged:
        from .extractors import python_ast
        log('Python: parsing', sum(1 for f in files if f[3] == 'py'), 'files')
        records += python_ast.extract(B.root, [f[0] for f in files if f[3] == 'py'], merged['py'])
    if 'cs' in merged:
        from .extractors import csharp
        log('C#/.NET: lexing', sum(1 for f in files if f[3] == 'cs'), 'files')
        records += csharp.extract(B.root, [f[0] for f in files if f[3] == 'cs'], merged['cs'])
    if 'asp' in merged:
        from .extractors import asp
        log('Classic ASP: lexing', sum(1 for f in files if f[3] == 'asp'), 'files')
        records += asp.extract(B.root, [f[0] for f in files if f[3] == 'asp'], merged['asp'])
    parse_errors = [r['p'] for r in records if 'err' in r]
    records = [r for r in records if 'err' not in r]
    for r in records:
        files[fidx[r['p']]][2] = r.get('n', 0)
    for row in files:
        if row[3] == 'c':  # Do not reopen C files rejected by the parser's resource limits.
            continue
        if row[3] in ('js', 'minjs') or not row[2]:
            try:
                with open(os.path.join(B.root, row[0]), encoding='utf-8', errors='replace') as h:
                    row[2] = h.read().count('\n') + 1
            except OSError:
                pass

    record_count = len(records)
    m = Model(B.root, records, files, fidx, merged)
    m.records = None  # The graph keeps the indexed facts; raw extractor records are no longer needed.
    records = None
    B.m = m
    B.files, B.fidx = files, fidx
    mods = []
    for n in frameworks:
        try:
            mods.append((n, importlib.import_module('codemapper.frameworks.' + n.replace('-', '_'))))
        except ModuleNotFoundError:
            mods.append((n, None))
    from .frameworks import generic as GEN
    B.version = B.version or next((v for n, mod in mods if mod and hasattr(mod, 'version') for v in [mod.version(B)] if v), '')

    for n, mod in mods:
        if mod and hasattr(mod, 'prepare'):
            log('framework', n, ': prepare')
            mod.prepare(B)
    log('linking calls')
    m.build_edges()
    if any(m.Q[i] for i in range(len(m.F)) if m.lang(i) == 'c'):
        B.limits.append('Ambiguous C function definitions are shown as probable call alternatives in Connections; '
                        'automatic data-flow chains omit these edges and their return values. Select the intended build sources to resolve them.')
    m.build_hooks()
    B.X = [[] for _ in m.F]

    # ------------------------------------------------------------ includes
    INCLUDES = []
    php_paths = [f[0] for f in files if f[3] == 'php']
    consts, vars_, funcs = {}, {}, {}
    for p in merged.values():
        consts.update(p.get('include_constants') or {})
        vars_.update(p.get('include_vars') or {})
        funcs.update(p.get('include_functions') or {})
    ev = INC.Evaluator(consts, vars_, funcs)
    if php_paths and any(m.INCS):
        INC.collect_defines(m.read, php_paths, ev)
    for owner, line, expr, dyn, paths, metadata in m.INCS:
        lang = m.lang(owner)
        if lang == 'c':
            # The preprocessor already resolved this directive against retained headers only.
            target = fidx.get(metadata.get('target'), -1)
            INCLUDES.append([owner, line, target, expr, dyn, int(target >= 0 and bool(metadata.get('guessed')))])
            continue
        expressions = paths or [expr]
        targets = {}
        for path_expr in expressions:
            for target, guessed in INC.resolve_all(path_expr, files[m.F[owner][1]][0], ev, fidx,
                                                   php_paths if lang == 'php' else [f[0] for f in files if f[3] == lang],
                                                   B.include_fallback, B.include_aliases, lang, B.root):
                guessed = int(target >= 0 and (guessed or len(expressions) > 1))
                targets[target] = min(targets.get(target, guessed), guessed)
        # Keep the original expression and unresolved alternatives available to Search.
        for target, guessed in targets.items():
            INCLUDES.append([owner, line, target, expr, dyn, guessed])
    I = [[] for _ in m.F]
    IG = [[] for _ in m.F]
    for owner, line, target, _, _, guessed in INCLUDES:
        if target >= 0 and target in m.top_of and m.top_of[target] != owner:
            (IG if guessed else I)[owner] += [m.top_of[target], line]
    B.I, B.INCLUDES = I, INCLUDES

    # ------------------------------------------------------------ entry points
    log('entry points')
    for n, mod in mods:
        if mod and hasattr(mod, 'entries'):
            mod.entries(B)
    GEN.entries(B)

    # ------------------------------------------------------------ data flow
    log('data flow')
    fl = Flows(m)
    fl.run_threaded()
    B.fl = fl
    SINKS, SANS = fl.SINKS, fl.SANS

    # ------------------------------------------------------------ bug-class lists
    sql_ok = set()
    ign = []
    for p in merged.values():
        sql_ok |= set(p.get('sql_safe') or [])
        if p.get('sql_ignore_var_regex'):
            ign.append(re.compile(p['sql_ignore_var_regex']))
    SQLX = []
    for u in range(len(m.F)):
        for cat, name, line, args, extra in fl.FL[u]:
            if cat not in ('Raw SQL call', 'SQL prepare() format'):
                continue
            t = {o: frozenset(s) for o, s in args[0][1]} if args and args[0][0] == 0 else {}
            issues = []
            for o, s in t.items():
                if o.startswith('#'):
                    issues.append(o[1:] + ' built from a value')
                    continue
                if s & sql_ok or any(r.match(o) for r in ign):
                    continue
                if o[0] == 'R':
                    ex = fl.expand_R(u, o)
                    bad = [x for x, s2 in ex.items() if not ((s2 | s) & sql_ok) and not x.startswith('#')]
                    issues += [x[1:] + ' built from a value' for x in ex if x.startswith('#')]
                    if bad:
                        issues += ['from ' + o.split('|')[1] + '(): ' + ', '.join(sorted(b[2:] if b[0] in 'QS' else 'param ' + b[2:] for b in bad)[:3])]
                    elif not ex:
                        issues.append('result of ' + o.split('|')[1] + '()')
                elif o[0] == 'V':
                    issues.append('variable ' + o[2:])
                elif o[0] == 'P':
                    issues.append('parameter ' + o[2:])
                else:
                    issues.append(o[2:])
            if issues:
                SQLX.append([u, line, name if cat == 'Raw SQL call' else '->prepare() format', sorted(set(issues))[:6]])
    OUTX = []
    for u in range(len(m.F)):
        for line, ctx, labels, txt in m.FACTS[u].get('o', []):
            OUTX.append([u, line, ctx, ['R|' + o.split('|')[1].lstrip('->') + '()' if o[0] == 'R' else o for o in labels], txt[:80]])
    STORE = [[kind, key, u, line, op] for u in range(len(m.F)) for kind, key, line, op in m.FACTS[u].get('st', [])]
    LOOSE = [[u, line, txt] for u in range(len(m.F)) for line, txt in m.FACTS[u].get('lc', [])]
    CHANGED = {}
    if B.version:
        for i in range(len(m.F)):
            ch = [c for c in m.CH[i] if str(c[0]).startswith(B.version)]
            if ch:
                CHANGED[str(i)] = ch
    MAGIC_NAMES = {'php': {'__wakeup', '__unserialize', '__destruct', '__tostring', '__get', '__set', '__isset', '__unset', '__call', '__callstatic', '__invoke', 'offsetget', 'offsetset', 'offsetexists', 'offsetunset', 'getiterator', '__serialize', '__sleep', '__set_state', '__debuginfo', '__clone'},
                   'py': {'__reduce__', '__reduce_ex__', '__setstate__', '__getattr__', '__getattribute__', '__del__', '__call__', '__init_subclass__', '__class_getitem__', '__getstate__'},
                   'cs': {'ondeserialized', 'ondeserializing', 'getobjectdata', 'readxml', 'finalize', 'dispose', 'readobject'}}
    MAGIC_OUT = []
    for i, f in enumerate(m.F):
        if f[4] >= 0 and f[0].lower() in MAGIC_NAMES.get(m.lang(i), ()):
            MAGIC_OUT.append([i, 1 if re.search(r'\bthrow\s+new\b|\braise\b', m.body(i)) else 0])

    # ------------------------------------------------------------ JavaScript
    JSK, JSR, JSM = [], [], []
    JS_SINKS = [
        ('innerHTML / outerHTML write', re.compile(r'\.(?:inner|outer)HTML\s*\+?=(?!=)')),
        ('insertAdjacentHTML', re.compile(r'\.insertAdjacentHTML\s*\(')),
        ('document.write', re.compile(r'\bdocument\.write(?:ln)?\s*\(')),
        ('eval / new Function', re.compile(r'(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(')),
        ('dangerouslySetInnerHTML / v-html', re.compile(r'dangerouslySetInnerHTML|\bv-html\s*=|\[innerHTML\]|bypassSecurityTrust\w+')),
        ('jQuery .html() / DOM from string', re.compile(r'\.html\(\s*[^)\s]|\$\(\s*[\'"`]\s*<|\.(?:append|prepend|after|before|replaceWith)\(\s*[\'"`]\s*<')),
        ('String timer', re.compile(r'\bset(?:Timeout|Interval)\s*\(\s*[\'"`]')),
        ('postMessage listener', re.compile(r'addEventListener\(\s*[\'"]message[\'"]|\bonmessage\s*=')),
        ('postMessage send', re.compile(r'\.postMessage\s*\(')),
        ('Navigation / open', re.compile(r'\blocation(?:\.href)?\s*=(?!=)|\blocation\.(?:assign|replace)\s*\(|\bwindow\.open\s*\(')),
        ('Prototype pollution pattern', re.compile(r'__proto__|constructor\s*\[\s*[\'"]prototype|\[\s*\w+\s*\]\s*\[\s*\w+\s*\]\s*=(?!=)')),
        ('Storage of secrets', re.compile(r'(?:localStorage|sessionStorage)\.setItem\(\s*[\'"`][^\'"`]*(?:token|secret|password|jwt|key)', re.I)),
    ]
    js_ep = []
    for p in merged.values():
        if p.get('js_endpoint_regex'):
            js_ep.append(re.compile(p['js_endpoint_regex']))
    js_ep.append(re.compile(r'''[\'"`](/(?:api|rest|graphql|ajax|v\d+)/[\w\-/.{}:$()?<>\[\]\\+*]*)'''))
    RX_MSG = re.compile(r'addEventListener\(\s*[\'"]message[\'"]|\bonmessage\s*=(?!=)')
    for i, (rel, sub, n, kind) in enumerate(files):
        if kind != 'js':
            continue
        try:
            with open(os.path.join(B.root, rel), encoding='utf-8', errors='replace') as h:
                L = h.read().split('\n')
        except OSError:
            continue
        for ln, s in enumerate(L, 1):
            st = s.strip()
            if st.startswith(('//', '*', '/*')) or len(s) > 2000:
                continue
            for cat, rx in JS_SINKS:
                if rx.search(s):
                    JSK.append([cat, i, ln, st[:150]])
            for rx in js_ep:
                for mm in rx.finditer(s):
                    JSR.append([mm.group(1)[:120], i, ln])
            if RX_MSG.search(s):
                win = '\n'.join(L[ln - 1:ln + 25])
                JSM.append([i, ln, 1 if re.search(r'\.origin\b', win) else 0, st[:140]])
    B.JSK = JSK
    for n, mod in mods:
        if mod and hasattr(mod, 'after_flows'):
            mod.after_flows(B)

    # ------------------------------------------------------------ checks
    CHECKS, fn_diff = GEN.checks(B, parse_errors, INCLUDES, fl)
    CHECKS += B.checks_extra
    CHECKS += [['Known-answer: ' + n, int(bool(ok)), 1, 'Expected from reading the code; recomputed on every build.'] for n, ok in B.kat]
    fl.release_intermediates()
    m.FACTS = None  # Output tables and checks already retain the extracted facts they need.
    m._override_cache.clear()
    m._descendant_cache.clear()

    # ------------------------------------------------------------ lanes (profile data)
    LANES, unresolved_steps = [], []
    for lang, p in merged.items():
        for title, desc, steps in p.get('lanes', []):
            row = []
            for label, anchor in steps:
                row.append(_step(B, label, anchor, unresolved_steps, lang))
            LANES.append([title, desc, row])

    # ------------------------------------------------------------ output
    subs = collections.OrderedDict()
    for row in files:
        subs.setdefault(row[1], [0, 0, 0])
        subs[row[1]][0] += 1
        subs[row[1]][1] += row[2]
    for x in m.F:
        if x[0] != '(top-level)':
            subs[files[x[1]][1]][2] += 1
    SUBOUT = [[n, *v] for n, v in subs.items() if v[0]]
    capcfg = {'guards': {}, 'nonceRx': '', 'loginRx': '', 'prefix': {}}
    for p in merged.values():
        capcfg['nonceRx'] = capcfg['nonceRx'] or p.get('nonce_guard_regex', '')
        capcfg['loginRx'] = capcfg['loginRx'] or p.get('login_guard_regex', '')
        capcfg['guards'].update(p.get('cap_guards') or {})
        capcfg['prefix'].update(p.get('cap_prefix_labels') or {})
    capcfg['guards'].update(B.cap_guards)
    capcfg['prefix'].update(B.cap_prefix)
    texts, ref = {}, None
    key_fns, key_hooks, redir_hooks, hooks_label = [], [], [], 'Hooks & events'
    for p in merged.values():
        texts.update(p.get('texts') or {})
        ref = ref or p.get('ref')
        key_fns += p.get('key_functions') or []
        key_hooks += p.get('key_hooks') or []
        redir_hooks += p.get('redirect_hooks') or []
        hooks_label = p.get('hooks_label', hooks_label)
    if not key_fns:
        krx = re.compile(next((p.get('key_function_regex') for p in merged.values() if p.get('key_function_regex')), r'(token|nonce|csrf|passw|secret|signature|hmac|crypt|session|cookie)'), re.I)
        key_fns = sorted({(m.classes[x[4]][1] + '::' if x[4] >= 0 else '') + x[0] for i, x in enumerate(m.F)
                          if x[0] != '(top-level)' and krx.search(x[0]) and not re.search(r'(^|/)(tests?|vendor)/', files[x[1]][0])})[:80]
    name = opts.get('name') or os.path.basename(B.root.rstrip('/')) or 'project'
    from . import authorization
    log('roles and authorization paths')
    try:
        auth = authorization.build(B, IG)
    except (ValueError, OSError) as exc:
        raise SystemExit('Authorization analysis could not start: ' + str(exc)) from exc
    from . import source_context
    SOURCE_SNIPS, SOURCE_REFS, SNIPS_OMITTED, REFS_OMITTED = source_context.collect(
        B.root, files, m.F, m.classes, m.PARENT, SQLX, OUTX, B.source_paths, SINKS)
    # Form/config references outside indexed code are also review evidence.
    context_paths = {ref[0] for row in SOURCE_REFS for ref in row[2]}
    try:
        source_fingerprint = _file_fingerprint(B.root, {row[0] for row in files} | context_paths)
    except OSError as exc:
        log('source fingerprint unavailable:', exc)
        B.limits.append('Source fingerprint unavailable; saved path reviews cannot be reused across maps.')
        source_fingerprint = ''
    try:
        analysis_fingerprint = _analysis_fingerprint()
    except OSError as exc:
        log('analysis fingerprint unavailable:', exc)
        B.limits.append('Analyzer fingerprint unavailable; saved path reviews cannot be reused across maps.')
        analysis_fingerprint = ''
    DATA = {
        'name': name, 'version': B.version, 'generated': datetime.date.today().isoformat(),
        'sourceFingerprint': source_fingerprint, 'analysisFingerprint': analysis_fingerprint,
        'frameworks': [PR.resolve(n, profiles_all).get('name', n) for n in frameworks], 'langs': [LANG_NAMES.get(l, l) for l in langs] + (['JavaScript / TypeScript'] if any(f[3] in ('js', 'minjs') for f in files) else []),
        'files': files, 'classes': m.classes, 'F': m.F, 'C': m.C, 'Q': m.Q, 'A': m.A, 'R': m.R, 'O': m.O, 'G': m.G, 'S': m.S, 'K': m.K,
        'unresolvedCalls': m.UNRESOLVED_CALLS, 'unresolvedCallsOmitted': m.UNRESOLVED_CALLS_OMITTED,
        'I': I, 'IG': IG, 'X': B.X, 'xNote': B.X_NOTE, 'PN': m.PN, 'vis': m.VIS, 'attrs': m.ATTRS,
        'cTu': {str(i): sorted(m.C_TUS[i]) for i in range(len(m.F)) if m.lang(i) == 'c'},
        'sinks': SINKS, 'sans': SANS, 'flows': fl.FLOW_OUT, 'ps': fl.PS, 'psum': fl.PSUM, 'sqlx': SQLX, 'outx': OUTX, 'store': STORE, 'loose': LOOSE,
        'sourceSnips': SOURCE_SNIPS, 'sourceRefs': SOURCE_REFS,
        'sourceSnipsOmitted': SNIPS_OMITTED, 'sourceRefsOmitted': REFS_OMITTED,
        'roles': B.roles, 'metacaps': B.metacaps, 'capcfg': capcfg, 'schema': B.schema, 'changed': CHANGED, 'magic': MAGIC_OUT,
        'auth': auth,
        'jsm': JSM, 'jsk': JSK, 'jsr': JSR, 'client': B.client,
        'hooks': m.HOOKS, 'hooksLabel': hooks_label, 'entries': B.entries, 'routes': B.routes, 'includes': INCLUDES, 'lanes': LANES, 'subs': SUBOUT,
        'checks': CHECKS, 'fnDiff': fn_diff,
        'notes': list(dict.fromkeys(B.notes + [x for p in merged.values() for x in p.get('notes', [])])),
        'limits': list(dict.fromkeys(B.limits + [x for p in merged.values() for x in p.get('limits', [])])),
        'texts': texts, 'ref': ref, 'keyFns': key_fns, 'keyHooks': key_hooks, 'redirectHooks': redir_hooks, 'extra': B.extra,
        'totals': collections.OrderedDict([
            ('Files', len(files)), ('Lines', sum(r[2] for r in files if r[3] not in ('minjs',))),
            ('Functions & methods', len(m.F) - record_count), ('Classes', len(m.classes)), ('Call edges', sum(len(c) // 2 for c in m.C)),
            ('Include edges', sum(len(i) // 2 for i in I) + sum(len(i) // 2 for i in IG)), ('Dispatcher edges', sum(len(x) // 2 for x in B.X)),
            ('Hooks & events', len(m.HOOKS)), ('Entry points', len(B.entries)), ('Input reads', sum(len(s) for s in m.S)),
            ('Security-relevant calls', sum(len(k) for k in m.K)), ('JS sink sites', len(JSK)), ('Source → sink data flows', len(fl.FLOW_OUT)),
            ('Stored data reads/writes', len(STORE))]),
    }
    DATA['totals'] = {k: v for k, v in DATA['totals'].items() if v or k in ('Files', 'Functions & methods', 'Entry points')}
    from .authorization_wire import pack as pack_authorization
    payload = dict(DATA, auth=pack_authorization(auth))
    DATA['mapFingerprint'] = payload['mapFingerprint'] = _map_fingerprint(payload)
    with open(TEMPLATE, encoding='utf-8') as h:
        html = h.read()
    engine_path = os.path.join(BASE, 'viewer', 'authorization.js')
    with open(engine_path, encoding='utf-8') as h:
        html = html.replace('/*__AUTH_ENGINE__*/', h.read())
    out = opts.get('out') or os.path.join(os.getcwd(), re.sub(r'[^\w.-]+', '-', name) + (('-' + B.version) if B.version else '') + '-code-map.html')
    secrets = {B.root, os.path.dirname(B.root), os.path.expanduser('~')} - {'', '/'}
    size = _write_report(out, html, payload, secrets, B.root, files)
    return {'out': out, 'size': size, 'totals': DATA['totals'], 'checks': CHECKS, 'unresolved_steps': unresolved_steps,
            'frameworks': frameworks, 'langs': langs, 'fn_diff': len(fn_diff), 'data': DATA if opts.get('return_data') else None}


def _new_output_mode(directory):
    """Read the effective create mode without exposing the private report temp file."""
    for _ in range(5):
        probe = os.path.join(directory, '.codemap-mode-' + secrets.token_hex(8))
        try:
            fd = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666)
        except FileExistsError:
            continue
        try:
            return stat.S_IMODE(os.fstat(fd).st_mode)
        finally:
            os.close(fd)
            os.unlink(probe)
    raise FileExistsError('could not create a unique report mode probe')


def _write_report(path, template, data, secrets=(), source_root=None, files=()):
    """Stream JSON and replace the report only after the output passes path checks."""
    prefix, marker, suffix = template.partition('__DATA__')
    if not marker or '__DATA__' in suffix:
        raise ValueError('Viewer template must contain exactly one __DATA__ placeholder')
    encoder = (json.JSONEncoder(separators=(',', ':'), ensure_ascii=False, allow_nan=False).iterencode(data)
               if not isinstance(data, str) else (data,))
    forbidden = [secret for secret in secrets if secret and len(secret) > 3]
    overlap = max((len(secret) for secret in forbidden), default=1) - 1
    temp_path = None
    size, byte_size, carry = 0, 0, ''
    json_line_size = 0
    direct = False
    try:
        try:
            fd, temp_path = tempfile.mkstemp(prefix='.codemap-', suffix='.html',
                                             dir=os.path.dirname(os.path.abspath(path)))
        except PermissionError:
            if not os.path.exists(path):
                raise
            direct = True
            handle = open(path, 'w', encoding='utf-8')
        else:
            handle = os.fdopen(fd, 'w', encoding='utf-8')
        with handle:
            def emit(piece):
                nonlocal size, byte_size
                if handle.write(piece) != len(piece):
                    raise OSError('incomplete report write')
                size += len(piece)
                if direct:
                    byte_size += len(piece.encode('utf-8'))

            for start in range(0, len(prefix), 64 * 1024):
                emit(prefix[start:start + 64 * 1024])
            for part in encoder:
                # Encoder comma tokens are safe JSON whitespace boundaries.
                if not isinstance(data, str) and part.startswith(',') and json_line_size >= 8 * 1024:
                    emit('\n')
                    json_line_size = 0
                for start in range(0, len(part), 64 * 1024):
                    chunk = part[start:start + 64 * 1024]
                    if not isinstance(data, str):
                        chunk = chunk.replace('<', '\\u003c')
                    probe = carry + chunk
                    for secret in forbidden:
                        if secret in probe:
                            where = []
                            for rel, _group, lines, _language in files:
                                if lines < 200000:
                                    with open(os.path.join(source_root, rel), encoding='utf-8', errors='replace') as src:
                                        if secret in src.read():
                                            where.append(rel)
                                if len(where) == 5:
                                    break
                            raise SystemExit('refusing to write: an absolute local path (' + secret + ') would leak into the map. It appears in: '
                                             + (', '.join(where) or 'unknown') + '. Remove it or leave those paths out with --exclude.')
                    carry = probe[-overlap:] if overlap else ''
                    emit(chunk)
                    if not isinstance(data, str):
                        json_line_size += len(chunk)
            for start in range(0, len(suffix), 64 * 1024):
                emit(suffix[start:start + 64 * 1024])
        if direct:
            if os.stat(path).st_size != byte_size:
                raise OSError('incomplete report write')
            return size
        mode = (stat.S_IMODE(os.stat(path).st_mode) if os.path.exists(path)
                else _new_output_mode(os.path.dirname(os.path.abspath(path))))
        os.chmod(temp_path, mode)
        os.replace(temp_path, path)
        return size
    finally:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)


def _step(B, label, anchor, unresolved, lang='php'):
    """Resolve a profile flowchart anchor to the shared file and function IDs."""
    m = B.m
    if anchor.startswith('file:'):
        rel = anchor[5:]
        line = 1
        if ':' in rel:
            rel, line = rel.rsplit(':', 1)
            line = int(line)
        rel = B.app_path(rel, lang)
        anchor = 'file:' + rel + (':' + str(line) if ':' in anchor[5:] else '')
        if rel not in B.fidx:
            unresolved.append(anchor)
            return [label, anchor, -1, -1, 0]
        fi = B.fidx[rel]
        fid = m.top_of.get(fi, -1)
        for i, x in enumerate(m.F):
            if x[1] == fi and x[0] != '(top-level)' and x[2] <= line <= x[3]:
                fid = i
        return [label, anchor, fi, fid, line]
    t = m.fn_by_name(anchor)
    if t < 0:
        unresolved.append(anchor)
        return [label, anchor, -1, -1, 0]
    return [label, anchor, m.F[t][1], t, m.F[t][2]]
