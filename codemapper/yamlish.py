"""A small YAML reader for the configuration files frameworks keep routes and services in
(Drupal *.routing.yml / *.permissions.yml / *.services.yml, Symfony and phpBB routing/services).

It understands block mappings, block sequences ("- item"), inline flow lists/maps ([a, b], {k: v}),
quoted and plain scalars, and comments. Anchors, tags, multi-document streams and block scalars
(| and >) are read as plain text. It never executes anything. Use it for config, not as a general parser.
"""
import re


def _scalar(s):
    """Convert a supported YAML scalar or inline collection to a Python value."""
    s = s.strip()
    if not s:
        return None
    if s[0] in '"\'' and s[-1] == s[0] and len(s) >= 2:
        body = s[1:-1]
        return body.replace("''", "'") if s[0] == "'" else body.encode('utf-8').decode('unicode_escape', 'ignore') if '\\' in body else body
    if s[0] in '[{':
        return _flow(s)
    low = s.lower()
    if low in ('true', 'yes', 'on'):
        return True
    if low in ('false', 'no', 'off'):
        return False
    if low in ('null', '~'):
        return None
    if re.fullmatch(r'-?\d+', s):
        return int(s)
    return s


def _split_flow(s):
    """Split inline collection items without splitting quoted or nested commas."""
    out, cur, depth, q = [], '', 0, None
    for ch in s:
        if q:
            cur += ch
            if ch == q:
                q = None
            continue
        if ch in '"\'':
            q = ch
        elif ch in '[{':
            depth += 1
        elif ch in ']}':
            depth -= 1
        elif ch == ',' and depth == 0:
            out.append(cur)
            cur = ''
            continue
        cur += ch
    if cur.strip():
        out.append(cur)
    return out


def _flow(s):
    s = s.strip()
    if s.startswith('['):
        return [_scalar(x) for x in _split_flow(s[1:-1] if s.endswith(']') else s[1:])]
    if s.startswith('{'):
        d = {}
        for item in _split_flow(s[1:-1] if s.endswith('}') else s[1:]):
            k, _, v = _kv(item)
            if k is not None:
                d[k] = _scalar(v)
        return d
    return _scalar(s)


def _kv(line):
    """'key: value' -> (key, ':', value) honouring quoted keys; (None, '', line) if not a mapping entry."""
    m = re.match(r'''\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^:#\[\]{}"'][^:#]*?|[^:#]+?)\s*:(?:\s+|$)(.*)$''', line)
    if not m:
        return None, '', line
    k = m.group(1).strip()
    if k[:1] in '"\'':
        k = k[1:-1]
    return k, ':', m.group(2)


def _strip_comment(line):
    """Remove a trailing YAML comment while preserving hashes inside quotes."""
    out, q = '', None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in '"\'':
            q = ch
        elif ch == '#' and (i == 0 or line[i - 1] in ' \t'):
            break
        out += ch
    return out.rstrip()


def loads(text):
    """Parse the supported YAML subset into plain Python values."""
    lines = []  # Significant lines as (indentation, stripped content).
    for raw in text.replace('\t', '    ').split('\n'):
        if raw.strip() in ('---', '...'):
            continue
        s = _strip_comment(raw)
        if s.strip():
            lines.append((len(s) - len(s.lstrip()), s.strip()))
    pos = [0]  # Shared cursor lets recursive blocks consume the same line stream.

    def block(indent):
        """Consume one mapping or sequence at the given indentation."""
        if pos[0] >= len(lines):
            return None
        ind, s = lines[pos[0]]
        if s.startswith('- ') or s == '-':
            out = []
            while pos[0] < len(lines):
                ind, s = lines[pos[0]]
                if ind != indent or not (s.startswith('- ') or s == '-'):
                    break
                pos[0] += 1
                rest = s[1:].strip()
                if not rest:
                    out.append(block(lines[pos[0]][0]) if pos[0] < len(lines) and lines[pos[0]][0] > indent else None)
                    continue
                k, colon, v = _kv(rest)
                if colon and not rest.startswith(('[', '{', '"', "'")):
                    # "- key: value" starts a mapping whose other keys are indented past the dash
                    item = {}
                    sub_indent = indent + 2
                    item[k] = _value(v, sub_indent)
                    while pos[0] < len(lines) and lines[pos[0]][0] >= sub_indent and lines[pos[0]][0] > indent:
                        more = block(lines[pos[0]][0])
                        if isinstance(more, dict):
                            item.update(more)
                        else:
                            break
                    out.append(item)
                else:
                    out.append(_scalar(rest))
            return out
        out = {}
        while pos[0] < len(lines):
            ind, s = lines[pos[0]]
            if ind != indent or s.startswith('- '):
                break
            k, colon, v = _kv(s)
            pos[0] += 1
            if not colon:
                continue
            out[k] = _value(v, indent)
        return out

    def _value(v, indent):
        """Read an inline value or consume its indented continuation."""
        v = v.strip()
        if v and v not in ('|', '>', '|-', '>-', '|+', '>+'):
            if v[0] in '[{' and not _balanced(v):
                while pos[0] < len(lines) and not _balanced(v):
                    v += ' ' + lines[pos[0]][1]
                    pos[0] += 1
            return _scalar(v)
        if pos[0] < len(lines) and lines[pos[0]][0] > indent:
            if v.startswith(('|', '>')):
                parts = []
                while pos[0] < len(lines) and lines[pos[0]][0] > indent:
                    parts.append(lines[pos[0]][1])
                    pos[0] += 1
                return '\n'.join(parts)
            return block(lines[pos[0]][0])
        if pos[0] < len(lines) and lines[pos[0]][0] == indent and lines[pos[0]][1].startswith('- '):
            return block(indent)
        return None

    def _balanced(v):
        d, q = 0, None
        for ch in v:
            if q:
                if ch == q:
                    q = None
            elif ch in '"\'':
                q = ch
            elif ch in '[{':
                d += 1
            elif ch in ']}':
                d -= 1
        return d <= 0

    if not lines:
        return None
    return block(lines[0][0])


def load(path):
    with open(path, encoding='utf-8', errors='replace') as h:
        return loads(h.read())
