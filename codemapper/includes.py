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
    for i, ch in enumerate(e):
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
    for i, ch in enumerate(e):
        d += ch == '('
        d -= ch == ')'
        if d == 0 and i < len(e) - 1:
            return False
    return True


class Evaluator:
    def __init__(self, consts, variables, functions):
        self.consts = dict(consts)       # NAME -> path text ('' = root)
        self.vars = dict(variables)      # $name -> path text
        self.funcs = dict(functions)     # name -> 'arg' | 'dir_of_arg' | literal text

    def pieces(self, e, here, file_rel, depth=0):
        """List of literal strings and WILD for the expression e evaluated in directory `here` (root-relative)."""
        if depth > 12:
            return [WILD]
        e = balanced(e)
        parts = split_top(e, '.')
        if len(parts) > 1:
            out = []
            for p in parts:
                out += self.pieces(p, here, file_rel, depth + 1)
            return out
        if not e:
            return []
        if len(e) >= 2 and e[0] == "'" and e[-1] == "'":
            return [re.sub(r"\\([\\'])", r'\1', e[1:-1])]
        if len(e) >= 2 and e[0] == '"' and e[-1] == '"':
            out = []
            for seg in re.split(r'(\{?\$[\w]+(?:->\w+|\[[^\]]*\])*\}?)', e[1:-1]):
                if not seg:
                    continue
                if seg.startswith(('$', '{$')):
                    v = seg.strip('{}')
                    out.append(self.vars[v] if v in self.vars else WILD)
                else:
                    out.append(seg)
            return out
        if e in ('__DIR__',):
            return ['/' + here if here else '/']
        if e == '__FILE__':
            return ['/' + file_rel]
        m = re.fullmatch(r'dirname\s*\((.*)\)', e, re.S)
        if m:
            args = split_top(m.group(1), ',')
            inner = self.pieces(args[0], here, file_rel, depth + 1)
            if WILD in inner:
                return [WILD]
            n = int(args[1]) if len(args) > 1 and args[1].strip().isdigit() else 1
            p = ''.join(inner)
            for _ in range(n):
                p = posixpath.dirname(p.rstrip('/')) or '/'
            return [p]
        m = re.fullmatch(r'(\\?[A-Za-z_][\w\\]*)\s*\((.*)\)', e, re.S)
        if m:
            fn = m.group(1).lstrip('\\').lower()
            args = split_top(m.group(2), ',')
            if fn in ('realpath', 'rtrim', 'ltrim', 'trim', 'str_replace') and args:
                inner = self.pieces(args[0] if fn != 'str_replace' else args[-1], here, file_rel, depth + 1)
                if fn in ('rtrim', 'trim') and inner and inner[-1] not in (WILD, None):
                    inner[-1] = inner[-1].rstrip('/\\')
                return inner
            if fn in self.funcs:
                how = self.funcs[fn]
                if how in ('arg', 'dir_of_arg', 'trailing') and args:
                    inner = self.pieces(args[0], here, file_rel, depth + 1)
                    if how == 'dir_of_arg':
                        if WILD in inner:
                            return [WILD]
                        return [posixpath.dirname(''.join(inner)) + '/']
                    if how == 'trailing' or fn == 'trailingslashit':
                        return inner + ['/']
                    return inner
                return [how] if how else [WILD]
            return [WILD]
        if re.fullmatch(r'[A-Z_][A-Z0-9_]*', e):
            return [self.consts[e]] if e in self.consts else [WILD]
        if e.startswith('$'):
            v = re.match(r'\$\w+', e).group(0)
            return [self.vars[v]] if v in self.vars and v == e else [WILD]
        return [WILD]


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
    here = posixpath.dirname(owner_rel)
    if lang != 'php':
        path = posixpath.normpath(posixpath.join(here, expr)) if not expr.startswith('/') else expr.lstrip('/')
        for cand in (path, expr.lstrip('/'), posixpath.normpath(expr)):
            if cand in fidx:
                return fidx[cand], 0
        return -1, 0
    p = evaluator.pieces(expr, here, owner_rel)
    if not p:
        return -1, 0
    if WILD not in p:
        path = ''.join(p)
        rooted = path.startswith('/')
        path = posixpath.normpath(path).lstrip('/') if path else path
        if aliases and path in aliases and path not in fidx:
            path = aliases[path]
        cands = [path] + [posixpath.normpath(posixpath.join(d, path)) for d in fallback_dirs] + ([] if rooted else [posixpath.normpath(posixpath.join(here, path))])
        for c in cands:
            if c in fidx:
                return fidx[c], 0
        return -1, 0
    # partly known: match the literal tail against real files
    lit = ''.join(x for x in p if x)
    tail = [x for x in p]
    while tail and tail[0] is WILD:
        tail = tail[1:]
    if not tail or len(re.sub(r'[^\w]', '', ''.join(x for x in tail if x))) < 4 or not re.search(r'[./]', lit):
        return -1, 0
    rx = '(?:^|/)' + ''.join('[^/]*' if x is WILD else re.escape(x.lstrip('/') if i == 0 else x) for i, x in enumerate(tail)) + '$'
    try:
        r = re.compile(rx)
    except re.error:
        return -1, 0
    hits = [x for x in php_paths if r.search(x)]
    if not hits:
        return -1, 0

    def closeness(x):
        a, b = x.split('/'), owner_rel.split('/')
        n = 0
        while n < min(len(a), len(b)) - 1 and a[n] == b[n]:
            n += 1
        return (-n, len(x))
    # Prefer a nearby include target when an unknown prefix matches several files.
    hits.sort(key=closeness)
    return fidx[hits[0]], 1
