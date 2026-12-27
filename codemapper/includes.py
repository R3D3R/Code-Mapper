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
        key = tuple(path)
        if key in seen:
            continue
        if len(out) >= MAX_PATHS:
            return out if (WILD,) in seen else out[:-1] + [[WILD]]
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
        self.consts = dict(consts)       # NAME -> path text ('' = root)
        self.vars = dict(variables)      # $name -> path text
        self.funcs = dict(functions)     # name -> 'arg' | 'dir_of_arg' | literal text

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
            return [[re.sub(r"\\([\\'])", r'\1', e[1:-1])]]
        if len(e) >= 2 and e[0] == '"' and e[-1] == '"':
            return [interpolated(e[1:-1], self.vars)]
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
                    out.append([p])
                return bounded_paths(out)
            if fn in ('realpath', 'rtrim', 'ltrim', 'trim', 'str_replace') and args:
                inners = self.alternatives(args[0] if fn != 'str_replace' else args[-1], here, file_rel, depth + 1)
                if fn in ('rtrim', 'trim'):
                    for inner in inners:
                        if inner and inner[-1] is not WILD:
                            inner[-1] = inner[-1].rstrip('/\\')
                return inners
            if fn in self.funcs:
                how = self.funcs[fn]
                if how in ('arg', 'dir_of_arg', 'trailing') and args:
                    inners = self.alternatives(args[0], here, file_rel, depth + 1)
                    if how == 'dir_of_arg':
                        return bounded_paths([WILD] if WILD in p else [posixpath.dirname(''.join(p)) + '/'] for p in inners)
                    if how == 'trailing' or fn == 'trailingslashit':
                        return [p + ['/'] for p in inners]
                    return inners
                return [[how]] if how is not None else [[WILD]]
            return [[WILD]]
        if re.fullmatch(r'[A-Z_][A-Z0-9_]*', e):
            return [[self.consts[e]]] if e in self.consts else [[WILD]]
        if re.fullmatch(r'\$\w+', e):
            return [[self.vars[e]]] if e in self.vars else [[WILD]]
        return [[WILD]]


def collect_defines(read, php_files, evaluator, rounds=4):
    """define( 'NAME', expr ) anywhere in the code, evaluated to a literal path where possible."""
    raw = []
    rx = re.compile(r"\bdefine\s*\(\s*['\"]([A-Za-z_]\w*)['\"]\s*,")
    for rel in php_files:
        src = read(rel)
        if 'define' not in src:
            continue
        for m in rx.finditer(src):
            # value: up to the matching ')' of define(
            depth, j, q = 1, m.end(), None
            while j < len(src) and depth:
                ch = src[j]
                if q:
                    if ch == '\\':
                        j += 1
                    elif ch == q:
                        q = None
                elif ch in '\'"':
                    q = ch
                elif ch == '(':
                    depth += 1
                elif ch == ')':
                    depth -= 1
                j += 1
            val = split_top(src[m.end():j - 1], ',')[0]
            raw.append((m.group(1), val, posixpath.dirname(rel), rel))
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
                    found.setdefault(name, set()).add(v)
        for name, vals in found.items():
            # Learn a new constant only when all discovered definitions agree.
            if name not in evaluator.consts and len(vals) == 1:
                evaluator.consts[name] = next(iter(vals))
                changed = True
        if not changed:
            break
    return {k: evaluator.consts[k] for k in found if k in evaluator.consts}


def resolve(expr, owner_rel, evaluator, fidx, php_paths, fallback_dirs=(), aliases=None, lang='php'):
    """(target file index or -1, guessed flag) for an include expression in file owner_rel."""
    return resolve_all(expr, owner_rel, evaluator, fidx, php_paths, fallback_dirs, aliases, lang)[0]


def resolve_all(expr, owner_rel, evaluator, fidx, php_paths, fallback_dirs=(), aliases=None, lang='php'):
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
        for target, guessed in _resolve_parts(p, owner_rel, fidx, php_paths, fallback_dirs, aliases):
            guess = int(bool(guessed or len(paths) > 1)) if target >= 0 else 0
            targets[target] = max(targets.get(target, 0), guess)
            if len(targets) > MAX_PATHS:
                kept = list(targets.items())[:MAX_PATHS - 1]
                return [(target, 1) for target, _ in kept if target >= 0] + [(-1, 0)]
    return list(targets.items()) or [(-1, 0)]


def _resolve_parts(p, owner_rel, fidx, php_paths, fallback_dirs, aliases):
    here = posixpath.dirname(owner_rel)
    if not p:
        return [(-1, 0)]
    if WILD not in p:
        path = ''.join(p)
        rooted = path.startswith('/')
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
