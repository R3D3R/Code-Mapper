"""C syntax trees with bounded, in-memory preprocessing of retained project files."""
import collections
import copy
import io
import os
import posixpath
import re

MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 128 * 1024 * 1024
MAX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_MACRO_WORK = 2000000
MAX_INCLUDE_DEPTH = 64
MAX_INCLUDE_FILES = 10000
MAX_PREPROCESS_BYTES = 64 * 1024 * 1024
_VIRTUAL = '/__codemap_c__/'

# Parser declarations only: these do not model platform ABI, library bodies or sizes.
_SYSTEM_HEADERS = set('''assert.h ctype.h errno.h fcntl.h float.h inttypes.h limits.h locale.h
math.h setjmp.h signal.h stdalign.h stdarg.h stdatomic.h stdbool.h stddef.h stdint.h stdio.h
stdlib.h string.h strings.h time.h uchar.h unistd.h wchar.h wctype.h dirent.h getopt.h
pthread.h regex.h poll.h sys/types.h sys/stat.h sys/socket.h sys/select.h sys/time.h
sys/wait.h sys/mman.h sys/ioctl.h netinet/in.h arpa/inet.h netdb.h'''.split())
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
''' + ''.join('#define %s%s%s "%s"\n' % (prefix, letter, width, letter)
              for prefix, letters in (('PRI', 'diouxX'), ('SCN', 'dioux'))
              for letter in letters
              for width in ('8', '16', '32', '64', 'LEAST8', 'LEAST16', 'LEAST32', 'LEAST64',
                            'FAST8', 'FAST16', 'FAST32', 'FAST64', 'MAX', 'PTR')) + '#endif\n'


class PreprocessLimit(Exception):
    pass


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


def _preprocessor(pcpp, sources, profile, root=''):
    class ProjectPreprocessor(pcpp.Preprocessor):
        def __init__(self):
            self.work = 0
            super().__init__()
            self.rewrite_paths = [(r'^/__codemap_c__/(.*)$', r'\1')]
            self.edges = collections.defaultdict(list)
            self.diagnostics = []
            self.shims = set()
            self.visited = set()
            self.input_work = self.include_count = 0
            self.braces, self.block_ends = [], {}
            self.include_dirs = []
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
            self.work += len(tokens)
            if self.work > MAX_MACRO_WORK:
                raise PreprocessLimit('C macro expansion work limit reached')
            result = super().expand_macros(tokens, *args, **kwargs)
            if len(result) > MAX_MACRO_WORK:
                raise PreprocessLimit('C macro expansion output limit reached')
            return result

        def parsegen(self, text, source=None, abssource=None):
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
            filename = (match.group(1) or match.group(2)) if match else ''
            dirs = ([] if match and match.group(2) else [posixpath.dirname(owner or '')]) + self.include_dirs + ['']
            if filename and not filename.startswith(('/', '\\')) and not re.match(r'^[A-Za-z]:', filename):
                for directory in dirs:
                    candidate = _relative(posixpath.join(directory, filename))
                    if candidate in sources:
                        target = candidate
                        break
            displayed = (raw or spelling).replace(root, '(source root)') if root else (raw or spelling)
            row = [displayed, line, int(not raw.startswith(('"', '<'))),
                   {'c_include': True, 'target': target}]
            if owner in sources and row not in self.edges[owner]:
                self.edges[owner].append(row)
            if target is not None:
                virtual = _VIRTUAL + target
                if virtual not in self.include_once:
                    yield from self.parsegen(sources[target], target, virtual)
            elif filename in _SYSTEM_HEADERS and match:
                self.shims.add(filename)
                yield from self.parsegen(_SHIM, '(system headers)', _VIRTUAL + '(system headers)')
            else:
                self.diagnostics.append('%s:%s: C include is outside the retained files or unavailable: %s' %
                                        (owner or '(source)', line, displayed))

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


def extract(root, rels, profile):
    """Parse each translation unit once and merge facts at their original source locations."""
    pcpp, c_ast, c_generator, c_parser = _dependencies()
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
            source_bytes += len(text)
            if source_bytes > MAX_TOTAL_SOURCE_BYTES:
                raise PreprocessLimit('C retained source total size limit reached')
            text = text.decode('utf-8', errors='replace')
            sources[rel] = text
            record['n'] = text.count('\n') + 1
        except (OSError, PreprocessLimit) as exc:
            record['err'] = str(exc).replace(root, '(source root)')
    parser, generator = c_parser.CParser(), c_generator.CGenerator()
    completed, failed, definitions = set(), {}, {}
    units = [rel for rel in sources if rel.lower().endswith('.c')]
    pending = list(units)
    while pending or set(sources) - completed - set(failed):
        tu = pending.pop(0) if pending else sorted(set(sources) - completed - set(failed))[0]
        if tu in completed and tu not in units:
            continue
        pp = _preprocessor(pcpp, sources, profile, root)
        try:
            pp.parse(sources[tu], source=_VIRTUAL + tu)
            output = _BoundedOutput()
            pp.write(output)
            tree = parser.parse(output.getvalue(), filename=tu)
            if pp.return_code:
                raise ValueError('C preprocessing reported errors')
        except Exception as exc:
            detail = str(exc).replace(root, '(source root)').replace(_VIRTUAL, '')
            failed[tu] = detail
            records[tu]['limits'].append('C parse failed for %s: %s' % (tu, detail))
            tree = None
        records[tu]['limits'].extend(pp.diagnostics)
        if pp.shims:
            records[tu]['limits'].append('C system headers use minimal parser declarations, without ABI or library bodies: ' + ', '.join(sorted(pp.shims)))
        for rel, rows in pp.edges.items():
            incs = records[rel]['top'].setdefault('inc', [])
            incs.extend(row for row in rows if row not in incs)
        if tree is None:
            continue
        completed.update(pp.visited)
        completed.add(tu)
        for rel in pp.visited:
            records[rel].setdefault('tu', []).append(tu)
        for node in tree.ext:
            if not isinstance(node, c_ast.FuncDef):
                continue
            rel = _relative(node.decl.coord.file)
            if rel not in sources:
                continue
            fn, notes, limits = _function_record(node, rel, tu, profile, tree.ext, generator, c_ast, pp.block_ends)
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
    for rel, record in records.items():
        if rel in failed and rel not in completed:
            record['err'] = failed[rel]
        record['notes'] = list(dict.fromkeys(record['notes']))
        record['limits'] = list(dict.fromkeys(record['limits']))
    return list(records.values())
