"""Resolve include/require (and other languages' import/include) targets to files.

A path expression is evaluated piece by piece: string literals, __DIR__, __FILE__, dirname(), constants
defined with define() anywhere in the code (when their value can itself be evaluated), constants and
variables named in the profile, and helper functions named in the profile. Pieces that cannot be known
become wildcards; if the rest still names a file (for example $root_path . 'includes/functions.' . $phpEx)
the include is matched against the real files and marked "guessed".
"""
import os
import posixpath
import re

WILD = None  # Unknown fragment of a path expression; never treated as literal text.
MAX_PATHS = 32  # Keep branch expansion bounded and retain an unknown path if it overflows.


class PhysicalPath(str):
    """An absolute filesystem path supplied literally in PHP source."""


class RootPath(str):
    """A configured application root, including its empty root-relative form."""


def _is_physical(pieces):
    first = next((piece for piece in pieces if piece or isinstance(piece, RootPath)), None)
    return isinstance(first, PhysicalPath)


def unquoted(e):
    """Yield character positions outside PHP string literals."""
    q, i = None, 0
    while i < len(e):
        ch = e[i]
        if q:
            if ch == '\\':
                i += 1
            elif ch == q:
                q = None
        elif ch in '\'"':
            q = ch
        else:
            yield i, ch
        i += 1


def split_top(e, sep):
    """Split an expression outside quoted strings and nested parentheses/brackets."""
    parts, cur, depth, q, i = [], '', 0, None, 0
    while i < len(e):
        ch = e[i]
        if q:
            cur += ch
            if ch == '\\' and i + 1 < len(e):
                cur += e[i + 1]
                i += 1
            elif ch == q:
                q = None
        elif ch in '\'"':
            q = ch
            cur += ch
        elif ch in '([':
            depth += 1
            cur += ch
        elif ch in ')]':
            depth -= 1
            cur += ch
        elif ch == sep and depth == 0:
            parts.append(cur)
            cur = ''
        else:
            cur += ch
        i += 1
    parts.append(cur)
    return [x.strip() for x in parts]


def balanced(e):
    """Keep only the balanced include expression (drops trailing code the extractor captured)."""
    e = e.strip()
    depth = 0
    for i, ch in unquoted(e):
        depth += ch == '('
        depth -= ch == ')'
        if depth < 0:
            e = e[:i]
            break
    e = e.strip()
    while e.startswith('(') and e.endswith(')') and _wraps(e):
        e = e[1:-1].strip()
    return e


def _wraps(e):
    """Whether the outer parentheses enclose the entire expression."""
    d = 0
    for i, ch in unquoted(e):
        d += ch == '('
        d -= ch == ')'
        if d == 0 and i < len(e) - 1:
            return False
    return d == 0


def choice_arms(e):
    """Return top-level ternary/coalesce alternatives without treating their condition as a path."""
    top, depth = [], 0
    for i, ch in unquoted(e):
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        elif depth == 0:
            top.append((i, ch))
    start, nested = None, 0
    for i, ch in top:
        if ch == '?' and not (e[i:i + 2] in ('??', '?-') or e[i - 1:i] == '?'):
            if start is None:
                start = i
            else:
                nested += 1
        elif ch == ':' and e[i - 1:i] != ':' and e[i + 1:i + 2] != ':' and start is not None:
            if nested:
                nested -= 1
            else:
                return [e[start + 1:i].strip() or e[:start], e[i + 1:]]
    for i, ch in top:
        if ch == '?' and e[i:i + 2] == '??':
            return [e[:i], e[i + 2:]]
    return None


def bounded_paths(paths):
    out, seen = [], set()
    for path in paths:
        key = tuple((piece, type(piece)) for piece in path)
        if key in seen:
            continue
        if len(out) >= MAX_PATHS:
            return out if any(q == [WILD] for q in out) else out[:-1] + [[WILD]]
        seen.add(key)
        out.append(path)
    return out


def interpolated(e, variables):
    """Decode a double-quoted PHP path without expanding escaped dollar signs."""
    out, literal, i = [], '', 0
    escapes = {'n': '\n', 'r': '\r', 't': '\t', 'v': '\v', 'e': '\x1b', 'f': '\f',
               '\\': '\\', '$': '$', '"': '"'}
    while i < len(e):
        if e[i] == '\\' and i + 1 < len(e):
            code = e[i + 1]
            m = re.match(r'x([0-9a-fA-F]{1,2})|([0-7]{1,3})', e[i + 1:])
            if m:
                literal += chr(int(m.group(1), 16) if m.group(1) else int(m.group(2), 8) % 256)
                i += 1 + len(m.group(0))
            else:
                literal += escapes.get(code, '\\' + code)
                i += 2
            continue
        m = re.match(r'\{(\$\w+(?:->\w+|\[[^\]]*\])*)\}|(\$\w+(?:->\w+|\[[^\]]*\])*)|\$\{(\w+)\}', e[i:])
        if m:
            if literal:
                out.append(literal)
                literal = ''
            key = m.group(1) or m.group(2) or '$' + m.group(3)
            out.append(variables.get(key, WILD))
            i += len(m.group(0))
        else:
            literal += e[i]
            i += 1
    if literal or not out:
        out.append(literal)
    return out


class Evaluator:
    def __init__(self, consts, variables, functions):
        self.consts = {k: RootPath(v) if v == '' else v for k, v in consts.items()}  # NAME -> path text.
        self.physical_consts = set()
        self.vars = {k: RootPath(v) if v == '' else v for k, v in variables.items()}
        self.funcs = {k: RootPath(v) if v == '' else v for k, v in functions.items()}

    def pieces(self, e, here, file_rel, depth=0):
        """List of literal strings and WILD for the expression e evaluated in directory `here` (root-relative)."""
        paths = self.alternatives(e, here, file_rel, depth)
        return paths[0] if len(paths) == 1 else [WILD]

    def alternatives(self, e, here, file_rel, depth=0):
        """Possible path fragments; uncertain branches stay distinct until target resolution."""
        if depth > 12:
            return [[WILD]]
        e = balanced(e)
        arms = choice_arms(e)
        if arms:
            return bounded_paths(p for arm in arms for p in self.alternatives(arm, here, file_rel, depth + 1))
        parts = split_top(e, '.')
        if len(parts) > 1:
            out = [[]]
            for p in parts:
                suffixes = self.alternatives(p, here, file_rel, depth + 1)
                out = bounded_paths(a + b for a in out for b in suffixes)
            return out
        if not e:
            return [[]]
        if len(e) >= 2 and e[0] == "'" and e[-1] == "'":
            value = re.sub(r"\\([\\'])", r'\1', e[1:-1])
            return [[PhysicalPath(value) if value.startswith('/') else value]]
        if len(e) >= 2 and e[0] == '"' and e[-1] == '"':
            pieces = interpolated(e[1:-1], self.vars)
            if e[1:2] not in ('$', '{') and pieces and pieces[0] is not WILD and pieces[0].startswith('/'):
                pieces[0] = PhysicalPath(pieces[0])
            return [pieces]
        if e in ('__DIR__',):
            return [['/' + here if here else '/']]
        if e == '__FILE__':
            return [['/' + file_rel]]
        m = re.fullmatch(r'(\\?[A-Za-z_][\w\\]*)\s*\((.*)\)', e, re.S)
        if m:
            fn = m.group(1).lstrip('\\').lower()
            args = split_top(m.group(2), ',')
            if fn == 'dirname' and args:
                inners = self.alternatives(args[0], here, file_rel, depth + 1)
                if len(args) > 1 and not args[1].strip().isdigit():
                    return [[WILD]]
                n = int(args[1]) if len(args) > 1 else 1
                if not 1 <= n <= 256:
                    return [[WILD]]
                out = []
                for inner in inners:
                    if WILD in inner:
                        out.append([WILD])
                        continue
                    p = ''.join(inner)
                    for _ in range(n):
                        p = posixpath.dirname(p.rstrip('/')) or '/'
                    out.append([PhysicalPath(p) if _is_physical(inner) else RootPath(p) if inner and isinstance(inner[0], RootPath) else p])
                return bounded_paths(out)
            if fn in ('realpath', 'rtrim', 'ltrim', 'trim', 'str_replace') and args:
                inners = self.alternatives(args[0] if fn != 'str_replace' else args[-1], here, file_rel, depth + 1)
                if fn in ('rtrim', 'trim'):
                    for inner in inners:
                        if inner and inner[-1] is not WILD:
                            value = inner[-1].rstrip('/\\')
                            inner[-1] = type(inner[-1])(value) if isinstance(inner[-1], (PhysicalPath, RootPath)) else value
                return inners
            if fn in self.funcs:
                how = self.funcs[fn]
                if how in ('arg', 'dir_of_arg', 'trailing') and args:
                    inners = self.alternatives(args[0], here, file_rel, depth + 1)
                    if how == 'dir_of_arg':
                        return bounded_paths([WILD] if WILD in p else [
                            PhysicalPath(posixpath.dirname(''.join(p)) + '/') if _is_physical(p)
                            else posixpath.dirname(''.join(p)) + '/'] for p in inners)
                    if how == 'trailing' or fn == 'trailingslashit':
                        return [p + ['/'] for p in inners]
                    return inners
                return [[how]] if how is not None else [[WILD]]
            return [[WILD]]
        if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', e):
            return [[PhysicalPath(self.consts[e]) if e in self.physical_consts else self.consts[e]]] if e in self.consts else [[WILD]]
        if re.fullmatch(r'\$\w+', e):
            return [[self.vars[e]]] if e in self.vars else [[WILD]]
        return [[WILD]]


def _php_code_views(src):
    """Keep offsets while hiding comments and strings from define-call discovery."""
    code = list(src)
    without_comments = list(src)
    in_php = '<?' not in src
    i = 0

    def hide(start, end, comments=False):
        for pos in range(start, end):
            if src[pos] not in '\r\n':
                code[pos] = ' '
                if comments:
                    without_comments[pos] = ' '

    while i < len(src):
        if not in_php:
            end = src.find('<?', i)
            if end < 0:
                hide(i, len(src), True)
                break
            hide(i, end, True)
            tag = re.match(r'<\?(?:php\b|=)?', src[end:], re.I)
            i = end + len(tag.group(0))
            hide(end, i, True)
            in_php = True
            continue
        if src.startswith('?>', i):
            hide(i, i + 2, True)
            i += 2
            in_php = False
            continue
        if src.startswith('//', i) or (src[i] == '#' and src[i:i + 2] != '#['):
            end = src.find('\n', i)
            end = len(src) if end < 0 else end
            php_close = src.find('?>', i, end)
            if php_close >= 0:
                end = php_close
            hide(i, end, True)
            i = end
            continue
        if src.startswith('/*', i):
            end = src.find('*/', i + 2)
            end = len(src) if end < 0 else end + 2
            hide(i, end, True)
            i = end
            continue
        heredoc = re.match(r"<<<[ \t]*(?:['\"]([A-Za-z_]\w*)['\"]|([A-Za-z_]\w*))", src[i:]) if src.startswith('<<<', i) else None
        if heredoc:
            label = heredoc.group(1) or heredoc.group(2)
            close = re.search(r'^[ \t]*' + re.escape(label) + r'(?=\W|$)', src[i + heredoc.end():], re.M)
            end = i + heredoc.end() + close.end() if close else len(src)
            hide(i, end)
            i = end
            continue
        if src[i] in "'\"`":
            quote, end = src[i], i + 1
            while end < len(src):
                if src[end] == '\\':
                    end += 2
                elif src[end] == quote:
                    end += 1
                    break
                else:
                    end += 1
            hide(i, min(end, len(src)))
            i = end
            continue
        i += 1
    return ''.join(code), ''.join(without_comments)


def collect_defines(read, php_files, evaluator, rounds=4):
    """Learn path constants from PHP define calls and unnamespaced top-level const declarations."""
    raw = []
    rx = re.compile(r"\bdefine\s*\(", re.I)
    define_word = re.compile(r"\bdefine\b", re.I)
    const_word = re.compile(r"\bconst\b", re.I)
    const_rx = re.compile(r"\bconst\s+([A-Za-z_]\w*)\s*=", re.I)
    for rel in php_files:
        src = read(rel)
        if not (define_word.search(src) or const_word.search(src)):
            continue
        code, without_comments = _php_code_views(src)
        for m in rx.finditer(code):
            previous = m.start() - 1
            while previous >= 0 and code[previous].isspace():
                previous -= 1
            if code[previous - 1:previous + 1] in ('::', '->'):
                continue
            name = re.match(r"\s*(['\"])([A-Za-z_]\w*)\1\s*,", without_comments[m.end():])
            if not name:
                continue
            # value: up to the matching ')' of define(
            depth, j = 1, m.end() + name.end()
            while j < len(code) and depth:
                ch = code[j]
                if ch == '(':
                    depth += 1
                elif ch == ')':
                    depth -= 1
                j += 1
            if depth:
                continue
            val = split_top(without_comments[m.end() + name.end():j - 1], ',')[0]
            raw.append((name.group(2), val, posixpath.dirname(rel), rel))
        # A namespace declaration changes the meaning of bare const names; keep those unresolved.
        if re.search(r'\bnamespace(?:\s+[A-Za-z_]|\s*\{)', code, re.I):
            continue
        depth, cursor = 0, 0
        for m in const_rx.finditer(code):
            for ch in code[cursor:m.start()]:
                depth += (ch == '{') - (ch == '}')
            cursor = m.start()
            if depth != 0:
                continue
            end = code.find(';', m.end())
            if end < 0:
                continue
            value = split_top(without_comments[m.end():end], ',')[0]
            raw.append((m.group(1), value, posixpath.dirname(rel), rel))
    found = {}
    for _ in range(rounds):
        changed = False
        for name, val, here, rel in raw:
            if name in evaluator.consts:
                continue
            if not re.search(r"__DIR__|__FILE__|dirname|['\"]/|/['\"]|PATH|DIR|ROOT|BASE", val):
                continue
            p = evaluator.pieces(val, here, rel)
            if p and WILD not in p:
                v = ''.join(p)
                if '/' in v or v == '':
                    found.setdefault(name, set()).add((v, _is_physical(p)))
        for name, vals in found.items():
            # Learn a new constant only when all discovered definitions agree.
            if name not in evaluator.consts and len(vals) == 1:
                value, physical = next(iter(vals))
                evaluator.consts[name] = value
                if physical:
                    evaluator.physical_consts.add(name)
                changed = True
        if not changed:
            break
    return {k: evaluator.consts[k] for k in found if k in evaluator.consts}


def resolve(expr, owner_rel, evaluator, fidx, php_paths, fallback_dirs=(), aliases=None, lang='php', source_root=None):
    """(target file index or -1, guessed flag) for an include expression in file owner_rel."""
    return resolve_all(expr, owner_rel, evaluator, fidx, php_paths, fallback_dirs, aliases, lang, source_root)[0]


def resolve_all(expr, owner_rel, evaluator, fidx, php_paths, fallback_dirs=(), aliases=None, lang='php', source_root=None):
    """All bounded candidate targets, retaining an unresolved row for unknown alternatives."""
    here = posixpath.dirname(owner_rel)
    if lang != 'php':
        path = posixpath.normpath(posixpath.join(here, expr)) if not expr.startswith('/') else expr.lstrip('/')
        for cand in (path, expr.lstrip('/'), posixpath.normpath(expr)):
            if cand in fidx:
                return [(fidx[cand], 0)]
        return [(-1, 0)]
    paths = evaluator.alternatives(expr, here, owner_rel)
    targets = {}
    for p in paths:
        for target, guessed in _resolve_parts(p, owner_rel, fidx, php_paths, fallback_dirs, aliases, source_root):
            guess = int(bool(guessed or len(paths) > 1)) if target >= 0 else 0
            targets[target] = max(targets.get(target, 0), guess)
            if len(targets) > MAX_PATHS:
                kept = list(targets.items())[:MAX_PATHS - 1]
                return [(target, 1) for target, _ in kept if target >= 0] + [(-1, 0)]
    return list(targets.items()) or [(-1, 0)]


def _resolve_parts(p, owner_rel, fidx, php_paths, fallback_dirs, aliases, source_root):
    here = posixpath.dirname(owner_rel)
    if not p:
        return [(-1, 0)]
    if WILD not in p:
        path = ''.join(p)
        physical = bool(source_root and _is_physical(p))
        if physical:
            root = os.path.abspath(source_root)
            absolute = os.path.abspath(path)
            if os.path.commonpath((root, absolute)) != root:
                return [(-1, 0)]
            path = os.path.relpath(absolute, root).replace(os.sep, '/')
            return [(fidx[path], 0)] if path in fidx else [(-1, 0)]
        rooted = physical or path.startswith('/')
        path = posixpath.normpath(path).lstrip('/') if path else path
        if aliases and path in aliases and path not in fidx:
            path = aliases[path]
        cands = [path] + [posixpath.normpath(posixpath.join(d, path)) for d in fallback_dirs] + ([] if rooted else [posixpath.normpath(posixpath.join(here, path))])
        for c in cands:
            if c in fidx:
                return [(fidx[c], 0)]
        return [(-1, 0)]
    # partly known: match the literal tail against real files
    lit = ''.join(x for x in p if x)
    tail = [x for x in p]
    while tail and tail[0] is WILD:
        tail = tail[1:]
    if not tail or len(re.sub(r'[^\w]', '', ''.join(x for x in tail if x))) < 4 or not re.search(r'[./]', lit):
        return [(-1, 0)]
    rx = '(?:^|/)' + ''.join('[^/]*' if x is WILD else re.escape(x.lstrip('/') if i == 0 else x) for i, x in enumerate(tail)) + '$'
    try:
        r = re.compile(rx)
    except re.error:
        return [(-1, 0)]
    hits = [x for x in php_paths if r.search(x)]
    if not hits:
        return [(-1, 0)]

    def closeness(x):
        a, b = x.split('/'), owner_rel.split('/')
        n = 0
        while n < min(len(a), len(b)) - 1 and a[n] == b[n]:
            n += 1
        return (-n, len(x))
    # Nearby candidates appear first; a wildcard never proves only one target is possible.
    hits.sort(key=closeness)
    rows = [(fidx[path], 1) for path in hits[:MAX_PATHS]]
    return rows if len(hits) <= MAX_PATHS else rows[:MAX_PATHS - 1] + [(-1, 0)]
