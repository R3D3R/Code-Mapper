"""C syntax trees with bounded, in-memory preprocessing of retained project files."""
import collections
import concurrent.futures
import contextlib
import copy
import io
import math
import multiprocessing
import os
import pickle
import posixpath
import re
import signal
import tempfile
import threading
import time

MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 128 * 1024 * 1024
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_MACRO_WORK = 2000000
MAX_INCLUDE_DEPTH = 64
MAX_INCLUDE_FILES = 10000
MAX_PREPROCESS_BYTES = 64 * 1024 * 1024
MAX_PARSE_TIMEOUT_SECONDS = 300
MAX_PARALLEL_SPOOL_BYTES = 512 * 1024 * 1024
_VIRTUAL = '/__codemap_c__/'

# Parser declarations only: these do not model platform ABI, library bodies or sizes.
_SYSTEM_HEADERS = set('''assert.h ctype.h errno.h fcntl.h float.h inttypes.h limits.h locale.h
math.h setjmp.h signal.h stdalign.h stdarg.h stdatomic.h stdbool.h stddef.h stdint.h stdio.h
stdlib.h string.h strings.h time.h uchar.h unistd.h wchar.h wctype.h dirent.h getopt.h
pthread.h regex.h poll.h sys/types.h sys/stat.h sys/socket.h sys/select.h sys/time.h
sys/wait.h sys/mman.h sys/ioctl.h netinet/in.h arpa/inet.h netdb.h'''.split())
_EXTERNAL_ANGLE_HEADERS = {'syslog.h', 'dlfcn.h', 'sys/un.h', 'sys/param.h', 'sys/resource.h'}
_PLATFORM_DIRS = {'win32', 'windows', 'linux', 'darwin', 'macos', 'freebsd', 'android', 'ios'}
_QUOTED_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"([^"\r\n]+)"')
_IF_ZERO = re.compile(r'^[ \t]*#[ \t]*if[ \t]+0(?:[ \t]|$)')
_IF_START = re.compile(r'^[ \t]*#[ \t]*if(?:def|ndef)?\b')
_ENDIF = re.compile(r'^[ \t]*#[ \t]*endif\b')
MAX_INFERRED_INCLUDE_EVIDENCE = 100000
_SHIM = '''
#ifndef __CODEMAP_PARSER_TYPES
#define __CODEMAP_PARSER_TYPES
#define NULL ((void *)0)
#define EOF (-1)
#define true 1
#define false 0
#define CHAR_BIT 8
#define offsetof(T, member) 0
#define va_start(ap, last) ((void)0)
#define va_end(ap) ((void)0)
#define va_arg(ap, T) (*(T *)0)
#define va_copy(dst, src) ((void)0)
typedef unsigned long size_t;
typedef long ssize_t;
typedef long ptrdiff_t;
typedef long intptr_t;
typedef unsigned long uintptr_t;
typedef signed char int8_t;
typedef unsigned char uint8_t;
typedef short int16_t;
typedef unsigned short uint16_t;
typedef int int32_t;
typedef unsigned int uint32_t;
typedef long long int64_t;
typedef unsigned long long uint64_t;
typedef long long intmax_t;
typedef unsigned long long uintmax_t;
typedef int wchar_t;
typedef unsigned int wint_t;
typedef _Bool bool;
typedef void *va_list;
typedef void *__builtin_va_list;
typedef struct __codemap_FILE FILE;
typedef struct __codemap_DIR DIR;
typedef struct __codemap_regex regex_t;
typedef struct __codemap_fdset fd_set;
typedef long time_t;
typedef long clock_t;
typedef long off_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned int mode_t;
typedef unsigned int socklen_t;
typedef unsigned long pthread_t;
typedef struct __codemap_mutex pthread_mutex_t;
typedef struct __codemap_cond pthread_cond_t;
typedef struct __codemap_attr pthread_attr_t;
typedef int jmp_buf[16];
typedef int sigjmp_buf[16];
''' + ''.join('#define %s%s%s "%s"\n' % (prefix, letter, width, letter)
              for prefix, letters in (('PRI', 'diouxX'), ('SCN', 'dioux'))
              for letter in letters
              for width in ('8', '16', '32', '64', 'LEAST8', 'LEAST16', 'LEAST32', 'LEAST64',
                            'FAST8', 'FAST16', 'FAST32', 'FAST64', 'MAX', 'PTR')) + '#endif\n'


class PreprocessLimit(Exception):
    pass


@contextlib.contextmanager
def _parse_deadline(seconds):
    """Interrupt a slow parse when safe; leave an existing process alarm untouched."""
    expires = time.monotonic() + seconds
    message = 'C preprocessing or syntax parse time limit reached (%s seconds)' % seconds

    def check():
        if time.monotonic() >= expires:
            raise PreprocessLimit(message)

    interrupt = (hasattr(signal, 'setitimer') and hasattr(signal, 'ITIMER_REAL')
                 and threading.current_thread() is threading.main_thread())
    if interrupt:
        try:
            existing = signal.getitimer(signal.ITIMER_REAL)
            interrupt = not any(existing)
        except (OSError, ValueError):
            interrupt = False
    if not interrupt:
        yield check
        check()
        return

    previous_handler = signal.getsignal(signal.SIGALRM)
    def interrupt_parse(_signum, _frame):
        raise PreprocessLimit(message)
    try:
        signal.signal(signal.SIGALRM, interrupt_parse)
    except (OSError, ValueError):
        yield check
        check()
        return
    timer_started = False
    try:
        timer_started = True
        try:
            signal.setitimer(signal.ITIMER_REAL, seconds)
        except (OSError, ValueError):
            timer_started = False
        yield check
        check()
    finally:
        try:
            if timer_started:
                signal.setitimer(signal.ITIMER_REAL, 0)
        finally:
            signal.signal(signal.SIGALRM, previous_handler)


def _relative(path):
    path = str(path or '').replace('\\', '/')
    if path.startswith(_VIRTUAL):
        path = path[len(_VIRTUAL):]
    path = posixpath.normpath(path)
    if path.startswith('/') or path == '..' or path.startswith('../') or re.match(r'^[A-Za-z]:', path):
        return None
    return path


def _dependencies():
    try:
        import pcpp
        from pycparser import c_ast, c_generator, c_parser
    except ImportError as exc:
        raise SystemExit('C analysis requires optional dependencies. Install them with '
                         'python -m pip install -r requirements-c.txt.') from exc
    return pcpp, c_ast, c_generator, c_parser


def _literal_quoted_includes(source):
    """Find include directives outside comments, continuations and literal #if 0 blocks."""
    in_block = False
    inactive_depth = 0
    continued = False
    for line in source.splitlines():
        if continued:
            continued = line.rstrip().endswith('\\')
            continue
        continued = line.rstrip().endswith('\\')
        if not in_block and '/*' not in line and '//' not in line:
            visible = line
        else:
            visible_parts = []
            quoted = None
            index = 0
            while index < len(line):
                if in_block:
                    end = line.find('*/', index)
                    if end < 0:
                        break
                    in_block = False
                    index = end + 2
                    visible_parts.append(' ')
                elif quoted:
                    char = line[index]
                    visible_parts.append(char)
                    if char == '\\' and index + 1 < len(line):
                        index += 1
                        visible_parts.append(line[index])
                    elif char == quoted:
                        quoted = None
                    index += 1
                elif line.startswith('/*', index):
                    in_block = True
                    visible_parts.append(' ')
                    index += 2
                elif line.startswith('//', index):
                    break
                else:
                    char = line[index]
                    if char in ('"', "'"):
                        quoted = char
                    visible_parts.append(char)
                    index += 1
            visible = ''.join(visible_parts)
        if inactive_depth:
            if _IF_START.match(visible):
                inactive_depth += 1
            elif _ENDIF.match(visible):
                inactive_depth -= 1
            continue
        if _IF_ZERO.match(visible):
            inactive_depth = 1
            continue
        match = _QUOTED_INCLUDE.match(visible)
        if match:
            yield match.group(1)


def _inferred_angle_targets(sources, suffix_index):
    """Use repeated unambiguous quoted includes to suggest local angle-header paths."""
    by_dir = collections.defaultdict(lambda: [set(), set()])
    by_group_spelling = collections.defaultdict(set)
    seen = 0
    limited = False
    for owner in sorted(sources):
        for raw_spelling in _literal_quoted_includes(sources[owner]):
            seen += 1
            if seen > MAX_INFERRED_INCLUDE_EVIDENCE:
                limited = True
                break
            spelling = _relative(raw_spelling)
            if not spelling or spelling in _SYSTEM_HEADERS or spelling in _EXTERNAL_ANGLE_HEADERS:
                continue
            candidates = suffix_index.get(spelling, ())
            if len(candidates) != 1:
                continue
            target = candidates[0]
            local = _relative(posixpath.join(posixpath.dirname(owner), spelling))
            if target in (local, spelling):
                continue
            directory = target[:-len(spelling)].rstrip('/')
            if not directory or _PLATFORM_DIRS.intersection(directory.lower().split('/')):
                continue
            by_dir[directory][0].add(owner)
            by_dir[directory][1].add(spelling)
            by_group_spelling[(owner.split('/', 1)[0] if '/' in owner else '', spelling)].add((directory, target))
        if limited:
            break
    strong = {directory for directory, (owners, spellings) in by_dir.items()
              if len(owners) >= 8 or (len(owners) >= 4 and len(spellings) >= 4)}
    inferred = {}
    for key, candidates in by_group_spelling.items():
        targets = {target for directory, target in candidates if directory in strong}
        if len(targets) == 1:
            inferred[key] = next(iter(targets))
    return inferred, limited


def _preprocessor(pcpp, sources, profile, root='', suffix_index=None, check_deadline=None, inferred=None):
    class ProjectPreprocessor(pcpp.Preprocessor):
        def __init__(self):
            self.work = 0
            super().__init__()
            self.rewrite_paths = [(r'^/__codemap_c__/(.*)$', r'\1')]
            self.edges = collections.defaultdict(list)
            self.diagnostics = []
            self.shims = set()
            self.visited = set()
            self.guessed_includes = 0
            self.check_deadline = check_deadline or (lambda: None)
            self.tokens_seen = 0
            self.input_work = self.include_count = 0
            self.braces, self.block_ends = [], {}
            self.include_dirs = []
            self.inferred = inferred or {}
            include_dirs = profile.get('c_include_dirs', [])
            defines = profile.get('c_defines', {})
            if not isinstance(include_dirs, list) or not all(isinstance(d, str) for d in include_dirs):
                raise ValueError('c_include_dirs must be a list of source-relative directory strings')
            if not isinstance(defines, dict):
                raise ValueError('c_defines must be an object of macro names and values')
            for directory in include_dirs:
                normalized = _relative(directory)
                if normalized is None:
                    raise ValueError('C include directories must be relative to the source root')
                self.include_dirs.append(normalized)
            for name, value in defines.items():
                if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z_]\w*', name) or not isinstance(value, (str, int, float)) or '\n' in str(value) or '\r' in str(value):
                    raise ValueError('C macro definitions must use identifier names and single-line values')
                self.define(name + ' ' + (str(int(value)) if isinstance(value, bool) else str(value)))

        def on_file_open(self, is_system_include, includepath):
            # Inclusion is handled below; pcpp must never open the host filesystem.
            raise IOError('Only retained project sources are available')

        def expand_macros(self, tokens, *args, **kwargs):
            self.check_deadline()
            self.work += len(tokens)
            if self.work > MAX_MACRO_WORK:
                raise PreprocessLimit('C macro expansion work limit reached')
            result = super().expand_macros(tokens, *args, **kwargs)
            if len(result) > MAX_MACRO_WORK:
                raise PreprocessLimit('C macro expansion output limit reached')
            return result

        def parsegen(self, text, source=None, abssource=None):
            self.check_deadline()
            if self.include_depth >= MAX_INCLUDE_DEPTH:
                raise PreprocessLimit('C include nesting limit reached')
            self.input_work += len(text)
            self.include_count += 1
            if self.include_count > MAX_INCLUDE_FILES or self.input_work > MAX_PREPROCESS_BYTES:
                raise PreprocessLimit('C repeated include work limit reached')
            relative = _relative(abssource or source)
            if relative in sources:
                self.visited.add(relative)
            yield from super().parsegen(text, source, abssource)

        def token(self):
            self.tokens_seen += 1
            if self.tokens_seen % 1024 == 0:
                self.check_deadline()
            tok = super().token()
            if tok is not None:
                source = _relative(tok.source)
                if tok.value == '{':
                    self.braces.append((source, tok.lineno))
                elif tok.value == '}' and self.braces:
                    start = self.braces.pop()
                    if start[0] == source:
                        self.block_ends[start] = max(tok.lineno, self.block_ends.get(start, 0))
            return tok

        def on_error(self, file, line, msg):
            relative = _relative(file) or '(external source)'
            self.diagnostics.append('%s:%s: %s' % (relative, line, str(msg).replace(_VIRTUAL, '')))
            self.return_code += 1

        def on_directive_unknown(self, directive, toks, ifpassthru, precedingtoks):
            if directive.value in ('pragma', 'line'):
                self.diagnostics.append('%s:%s: C #%s directive is ignored; physical source locations and parser declarations are retained' %
                                        (_relative(directive.source), directive.lineno, directive.value))
                raise pcpp.OutputDirective(pcpp.Action.IgnoreAndRemove)
            if directive.value == 'warning':
                self.diagnostics.append('%s:%s: C #warning directive recorded without stopping parsing' %
                                        (_relative(directive.source), directive.lineno))
                raise pcpp.OutputDirective(pcpp.Action.IgnoreAndRemove)
            if directive.value == 'error':
                self.on_error(directive.source, directive.lineno,
                              'Active C #error directive (selected build configuration may be incomplete)')
                raise pcpp.OutputDirective(pcpp.Action.IgnoreAndRemove)
            self.on_error(directive.source, directive.lineno,
                          'Unsupported preprocessor directive #' + directive.value)
            raise pcpp.OutputDirective(pcpp.Action.IgnoreAndRemove)

        def on_directive_handle(self, directive, toks, ifpassthru, precedingtoks):
            # pcpp indexes the first pragma argument, including for a valid empty pragma.
            if directive.value == 'pragma' and not toks:
                raise pcpp.OutputDirective(pcpp.Action.IgnoreAndRemove)
            return True

        def include(self, tokens, original_line):
            owner = _relative(original_line[0].source) if original_line else None
            line = original_line[0].lineno if original_line else 1
            raw = ''.join(t.value for t in original_line)
            raw = re.sub(r'^\s*#\s*include\s*', '', raw).strip()
            spelling = ''.join(t.value for t in tokens).strip()
            match = re.fullmatch(r'"([^"\n]+)"|<([^>\n]+)>', spelling)
            target = None
            guessed = False
            inferred_guess = False
            ambiguous = False
            filename = (match.group(1) or match.group(2)) if match else ''
            dirs = ([] if match and match.group(2) else [posixpath.dirname(owner or '')]) + self.include_dirs + ['']
            if filename and not filename.startswith(('/', '\\')) and not re.match(r'^[A-Za-z]:', filename):
                for directory in dirs:
                    candidate = _relative(posixpath.join(directory, filename))
                    if candidate in sources:
                        target = candidate
                        break
                if target is None and match and match.group(2) and filename not in _SYSTEM_HEADERS and filename not in _EXTERNAL_ANGLE_HEADERS:
                    key = (owner.split('/', 1)[0] if owner and '/' in owner else '', _relative(filename))
                    target = self.inferred.get(key)
                    guessed = inferred_guess = target is not None
                # A unique retained suffix is useful when build include dirs are unavailable.
                if target is None and match and match.group(1) and filename not in _SYSTEM_HEADERS:
                    suffix = _relative(filename)
                    candidates = (suffix_index or {}).get(suffix, ()) if suffix is not None else ()
                    if len(candidates) == 1:
                        target, guessed = candidates[0], True
                    else:
                        ambiguous = len(candidates) > 1
            displayed = (raw or spelling).replace(root, '(source root)') if root else (raw or spelling)
            row = [displayed, line, int(not raw.startswith(('"', '<'))),
                   {'c_include': True, 'target': target, 'guessed': guessed}]
            if owner in sources and row not in self.edges[owner]:
                self.edges[owner].append(row)
            if target is not None:
                if guessed:
                    self.guessed_includes += 1
                    reason = ('repeated quoted include evidence' if inferred_guess else 'a unique retained path')
                    self.diagnostics.append('%s:%s: C include matched %s as a guess: %s -> %s' %
                                            (owner or '(source)', line, reason, displayed, target))
                virtual = _VIRTUAL + target
                if virtual not in self.include_once:
                    yield from self.parsegen(sources[target], target, virtual)
            elif filename in _SYSTEM_HEADERS and match:
                self.shims.add(filename)
                yield from self.parsegen(_SHIM, '(system headers)', _VIRTUAL + '(system headers)')
            else:
                self.diagnostics.append('%s:%s: C include %s: %s' %
                                        (owner or '(source)', line,
                                         'has ambiguous retained paths' if ambiguous else 'is outside the retained files or unavailable', displayed))

    return ProjectPreprocessor()


class _BoundedOutput(io.StringIO):
    def write(self, text):
        if self.tell() + len(text) > MAX_OUTPUT_BYTES:
            raise PreprocessLimit('C preprocessed output size limit reached')
        return super().write(text)


def _last_line(node, rel):
    line, pending = 1, [node]
    while pending:
        current = pending.pop()
        if current.coord and current.coord.file == rel:
            line = max(line, current.coord.line)
        pending.extend(child for _, child in current.children())
    return line


def _function_record(node, rel, tu, profile, declarations, generator, c_ast, block_ends):
    from .c_flow import analyze
    args = node.decl.type.args.params if node.decl.type.args else []
    legacy = {param.name: param for param in (node.param_decls or [])}
    params = [legacy.get(arg.name, arg) if isinstance(arg, c_ast.ID) else arg
              for arg in args if isinstance(arg, (c_ast.Decl, c_ast.ID))]
    name = node.decl.name
    try:
        facts = analyze(node, profile, rel, global_decls=declarations)
    except RecursionError:
        facts = {'limits': ['C function analysis exceeded the nesting limit: ' + name]}
    notes = facts.pop('notes', [])
    limits = facts.pop('limits', [])
    def type_text(node):
        try:
            return generator.visit(node)
        except RecursionError:
            limits.append('C type rendering exceeded the nesting limit: ' + name)
            return '(nested type)'
    static = 'static' in (node.decl.storage or [])
    for previous in declarations:
        if previous is node:
            break
        if isinstance(previous, c_ast.Decl) and previous.name == name and 'static' in (previous.storage or []):
            static = True
    end = max(_last_line(node, rel), block_ends.get((rel, node.body.coord.line), 0))
    return {'n': name, 'c': '', 'l': node.decl.coord.line, 'e': end,
            'q': rel + '::' + name if static else name, 'vis': 'static' if static else '',
            'pn': [p.name for p in params], 'pt': {p.name: type_text(p.type) if hasattr(p, 'type') else 'int' for p in params},
            'rt': type_text(node.decl.type.type), 'f': facts, 'tu': [tu]}, notes, limits


def _context(fn):
    return {key: copy.deepcopy(fn[key]) for key in ('pn', 'pt', 'rt', 'vis', 'q', 'e', 'f')}


_WORKER_CONTEXT = None


def _init_worker(sources, profile, suffix_index, root, timeout, inferred):
    global _WORKER_CONTEXT
    _WORKER_CONTEXT = (sources, profile, suffix_index, root, timeout, inferred)


def _parse_worker(tu):
    return _parse_unit(tu, *_WORKER_CONTEXT)


def _can_spawn_workers():
    import __main__
    path = getattr(__main__, '__file__', None)
    return bool(path and os.path.isfile(path))


def _result_spool():
    try:
        return tempfile.TemporaryDirectory(prefix='codemap-c-results-')
    except OSError as exc:
        raise OSError('C parallel result spool could not be created; use one C worker') from exc


def _terminate_pool(pool):
    if hasattr(pool, 'terminate_workers'):
        pool.terminate_workers()
        return
    # Older Python lacks terminate_workers(); stop active children after cancelling queued work.
    processes = list((getattr(pool, '_processes', None) or {}).values())
    pool.shutdown(wait=False, cancel_futures=True)
    for process in processes:
        if process.is_alive():
            process.terminate()
    for process in processes:
        process.join(timeout=1)
        if process.is_alive():
            process.kill()
            process.join(timeout=1)


def _parse_unit(tu, sources, profile, suffix_index, root, timeout, inferred):
    """Return one TU's facts without mutating the shared project records."""
    pcpp, c_ast, c_generator, c_parser = _dependencies()
    parser, generator = c_parser.CParser(), c_generator.CGenerator()
    pp = _preprocessor(pcpp, sources, profile, root, suffix_index, inferred=inferred)
    error = None
    try:
        deadline = _parse_deadline(timeout) if timeout is not None else contextlib.nullcontext(lambda: None)
        with deadline as check_deadline:
            pp.check_deadline = check_deadline
            pp.parse(sources[tu], source=_VIRTUAL + tu)
            check_deadline()
            output = _BoundedOutput()
            pp.write(output)
            check_deadline()
            tree = parser.parse(output.getvalue(), filename=tu)
            check_deadline()
            if pp.return_code:
                raise ValueError('C preprocessing reported errors')
    except Exception as exc:
        error = str(exc).replace(root, '(source root)').replace(_VIRTUAL, '')
        tree = None
    functions = []
    if tree is not None:
        for node in tree.ext:
            if not isinstance(node, c_ast.FuncDef):
                continue
            rel = _relative(node.decl.coord.file)
            if rel not in sources:
                continue
            fn, notes, limits = _function_record(node, rel, tu, profile, tree.ext, generator, c_ast, pp.block_ends)
            functions.append((rel, fn, notes, limits))
    return {'tu': tu, 'error': error, 'diagnostics': pp.diagnostics, 'shims': sorted(pp.shims),
            'guessed_includes': pp.guessed_includes, 'edges': dict(pp.edges),
            'visited': sorted(pp.visited) if tree is not None else [], 'functions': functions}


def extract(root, rels, profile, progress=None, workers=None):
    """Parse each translation unit once and merge facts at their original source locations."""
    _dependencies()
    timeout = profile.get('c_parse_timeout_seconds')
    if 'c_parse_timeout_seconds' in profile and (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                                                  or not math.isfinite(timeout) or not 1 <= timeout <= MAX_PARSE_TIMEOUT_SECONDS):
        raise ValueError('c_parse_timeout_seconds must be a number from 1 to %s' % MAX_PARSE_TIMEOUT_SECONDS)
    if workers is not None and (isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= 4):
        raise ValueError('C workers must be an integer from 1 to 4')
    root = os.path.realpath(root)
    sources, records = {}, {}
    source_bytes = 0
    for rel in sorted(set(rels)):
        record = {'p': rel, 'n': 0, 'lang': 'c', 'ns': '', 'use': {}, 'cl': [], 'fn': [], 'top': {},
                  'notes': [], 'limits': []}
        records[rel] = record
        normalized = _relative(rel)
        path = os.path.join(root, rel)
        if normalized != rel or os.path.realpath(path) != path or not os.path.isfile(path):
            record['err'] = 'C source is not a retained regular path inside the source root'
            continue
        try:
            with open(path, 'rb') as source:
                text = source.read(MAX_SOURCE_BYTES + 1)
            if len(text) > MAX_SOURCE_BYTES:
                raise PreprocessLimit('C source size limit reached')
            if source_bytes + len(text) > MAX_TOTAL_SOURCE_BYTES:
                raise PreprocessLimit('C retained source total size limit reached')
            source_bytes += len(text)
            text = text.decode('utf-8', errors='replace')
            sources[rel] = text
            record['n'] = text.count('\n') + 1
        except (OSError, PreprocessLimit) as exc:
            record['err'] = str(exc).replace(root, '(source root)')
    completed, failed, definitions = set(), {}, {}
    suffix_index = collections.defaultdict(list)
    for rel in sources:
        parts = rel.split('/')
        for offset in range(len(parts)):
            suffix_index['/'.join(parts[offset:])].append(rel)
    inferred, inference_limited = _inferred_angle_targets(sources, suffix_index)
    if inference_limited and sources:
        records[min(sources)]['limits'].append('C include-directory inference stopped at the static quoted-include evidence limit.')
    units = [rel for rel in sources if rel.lower().endswith('.c')]
    unit_set = set(units)
    worker_count = workers if workers is not None else (2 if len(units) >= 32 else 1)
    if worker_count > 1 and not _can_spawn_workers():
        if workers is not None:
            raise ValueError('C parallel workers require an importable Python entry script; use one worker here')
        worker_count = 1
    attempted = parsed = failures = unit_done = header_done = header_total = 0
    backpressure = ''
    progress_covered, active = set(), set()

    def report(phase, current, unit_kind):
        if progress is not None:
            progress({'phase': phase, 'current': current, 'unit_kind': unit_kind,
                      'attempted': attempted, 'total_units': len(units), 'parsed': parsed,
                      'failed': failures, 'covered': len(progress_covered), 'total_files': len(records),
                      'unit_done': unit_done, 'unit_total': len(units),
                      'header_done': header_done, 'header_total': header_total,
                      'active': sorted(active), 'active_kind': 'in_flight',
                      'backpressure': backpressure})

    def merge(result):
        tu = result['tu']
        if result['error'] is not None:
            failed[tu] = result['error']
            records[tu]['limits'].append('C parse failed for %s: %s' % (tu, result['error']))
        records[tu]['limits'].extend(result['diagnostics'])
        if result['guessed_includes']:
            records[tu]['limits'].append('C preprocessing followed %s guessed include paths; parsed function facts may depend on unverified build include paths.' % result['guessed_includes'])
        if result['shims']:
            records[tu]['limits'].append('C system headers use minimal parser declarations, without ABI or library bodies: ' + ', '.join(result['shims']))
        for rel, rows in result['edges'].items():
            incs = records[rel]['top'].setdefault('inc', [])
            incs.extend(row for row in rows if row not in incs)
        if result['error'] is not None:
            return
        completed.update(result['visited'])
        completed.add(tu)
        for rel in result['visited']:
            records[rel].setdefault('tu', []).append(tu)
        for rel, fn, notes, limits in result['functions']:
            records[rel]['notes'].extend(notes)
            records[rel]['limits'].extend(limits)
            key = (rel, fn['n'], fn['l'])
            if key not in definitions:
                definitions[key] = fn
                records[rel]['fn'].append(fn)
            else:
                existing = definitions[key]
                context = _context(fn)
                if existing.get('contexts') or context != _context(existing):
                    # Preserve variants before unioning facts from differently configured TUs.
                    contexts = existing.setdefault('contexts', [{**_context(existing), 'tu': list(existing['tu'])}])
                    matching = next((c for c in contexts if {k: v for k, v in c.items() if k != 'tu'} == context), None)
                    if matching is None:
                        contexts.append({**context, 'tu': [tu]})
                    elif tu not in matching['tu']:
                        matching['tu'].append(tu)
                    records[rel]['notes'].append('C header function variants retain separate translation-unit configurations: ' + fn['n'])
                if tu not in existing['tu']:
                    existing['tu'].append(tu)
                if existing['f'] != fn['f']:
                    for kind, values in fn['f'].items():
                        existing['f'].setdefault(kind, [])
                        existing['f'][kind].extend(value for value in values if value not in existing['f'][kind])

    def finish(result, unit_kind, headers=None):
        nonlocal attempted, parsed, failures, unit_done, header_done
        tu = result['tu']
        active.discard(tu)
        attempted += 1
        if result['error'] is None:
            parsed += 1
            progress_covered.update(result['visited'])
            progress_covered.add(tu)
        else:
            failures += 1
        if unit_kind == 'translation unit':
            unit_done += 1
        elif headers is not None:
            header_done = len(headers & (completed | set(failed)))
        report('done', tu, unit_kind)

    if worker_count == 1:
        for tu in units:
            active.add(tu)
            report('start', tu, 'translation unit')
            result = _parse_unit(tu, sources, profile, suffix_index, root, timeout, inferred)
            merge(result)
            finish(result, 'translation unit')
    else:
        with _result_spool() as spool_dir:
            pool = concurrent.futures.ProcessPoolExecutor(
                max_workers=worker_count, mp_context=multiprocessing.get_context('spawn'),
                initializer=_init_worker, initargs=(sources, profile, suffix_index, root, timeout, inferred))
            try:
                pending, ready = {}, {}
                submitted = merged = spool_bytes = 0
                window = 4 * worker_count
                while merged < len(units):
                    while submitted < len(units) and len(pending) < window and not backpressure:
                        tu = units[submitted]
                        pending[pool.submit(_parse_worker, tu)] = submitted
                        submitted += 1
                        active.add(tu)
                        report('start', tu, 'translation unit')
                    done, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
                    for future in done:
                        index = pending.pop(future)
                        result = future.result()
                        finish(result, 'translation unit')
                        if index == merged:
                            ready[index] = ('memory', result, '')
                            continue
                        blob = pickle.dumps(result, protocol=pickle.HIGHEST_PROTOCOL)
                        if spool_bytes + len(blob) <= MAX_PARALLEL_SPOOL_BYTES:
                            path = os.path.join(spool_dir, str(index))
                            try:
                                with open(path, 'wb') as output:
                                    output.write(blob)
                            except OSError:
                                with contextlib.suppress(OSError):
                                    os.unlink(path)
                                ready[index] = ('memory', result, 'spool_unavailable')
                            else:
                                ready[index] = ('file', path, len(blob))
                                spool_bytes += len(blob)
                        else:
                            # Keep at most the current in-flight window in memory until the gap closes.
                            ready[index] = ('memory', result, 'spool_limit')
                    while merged in ready:
                        item = ready.pop(merged)
                        if item[0] == 'file':
                            with open(item[1], 'rb') as stored:
                                result = pickle.load(stored)
                            os.unlink(item[1])
                            spool_bytes -= item[2]
                        else:
                            result = item[1]
                        merge(result)
                        merged += 1
                    reasons = {item[2] for item in ready.values() if item[0] == 'memory' and item[2]}
                    next_backpressure = ('spool_unavailable' if 'spool_unavailable' in reasons else
                                         'spool_limit' if 'spool_limit' in reasons else '')
                    if next_backpressure != backpressure:
                        backpressure = next_backpressure
                        report('state', units[merged] if merged < len(units) else '', 'translation unit')
            except BaseException:
                with contextlib.suppress(Exception):
                    _terminate_pool(pool)
                raise
            else:
                pool.shutdown(wait=True)

    # C translation units may run in parallel; remaining standalone headers parse sequentially.
    headers = set(sources) - completed - set(failed) - unit_set
    header_total = len(headers)
    while headers - completed - set(failed):
        tu = min(headers - completed - set(failed))
        active.add(tu)
        report('start', tu, 'header')
        result = _parse_unit(tu, sources, profile, suffix_index, root, timeout, inferred)
        merge(result)
        finish(result, 'header', headers)
    for rel, record in records.items():
        if rel in failed and rel not in completed:
            record['err'] = failed[rel]
        record['notes'] = list(dict.fromkeys(record['notes']))
        record['limits'] = list(dict.fromkeys(record['limits']))
    return list(records.values())
