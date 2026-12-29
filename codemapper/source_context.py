"""Small, unlinked source excerpts beside flagged SQL and output sites.

These excerpts are search hints. A shared spelling or a nearby declaration does
not establish a data flow, a sanitizer, or a guard on the flagged path.
"""

import collections
import json
import os
import re


MAX_CONTEXT_BYTES = 3_000_000
MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_FILE_BYTES = 1 * 1024 * 1024
MAX_LINE_CHARS = 160
MAX_SITES = 10000

_KEY = re.compile(r"['\"]([A-Za-z_][A-Za-z0-9_.-]{2,80})['\"]")
_MEMBER = re.compile(r'->([A-Za-z_][A-Za-z0-9_]*)\b(?!\s*\()')


def _short(line):
    line = line.rstrip('\r\n')
    return line if len(line) <= MAX_LINE_CHARS else line[:MAX_LINE_CHARS - 3] + '...'


def _json_size(value):
    # The report writer escapes '<' before embedding JSON in a script tag.
    return len(json.dumps(value, ensure_ascii=False, separators=(',', ':')).replace('<', '\\u003c').encode('utf-8'))


def _window(lines, line, before=2, after=2):
    start = max(1, line - before)
    end = min(len(lines), line + after)
    return start, [_short(text) for text in lines[start - 1:end]]


class _Reader:
    """Bound aggregate and per-file reads; missing or changed files are skipped."""

    def __init__(self, root):
        self.root = root
        self.remaining = MAX_SCAN_BYTES
        self.cache = collections.OrderedDict()

    def lines(self, rel):
        if rel in self.cache:
            self.cache.move_to_end(rel)
            return self.cache[rel]
        if self.remaining <= 0:
            return []
        limit = min(MAX_FILE_BYTES, self.remaining)
        try:
            with open(os.path.join(self.root, rel), 'rb') as handle:
                raw = handle.read(limit + 1)
        except OSError:
            return []
        truncated = len(raw) > limit
        raw = raw[:limit]
        self.remaining -= len(raw)
        if truncated and not raw.endswith((b'\n', b'\r')):
            raw = raw.rsplit(b'\n', 1)[0]
        decoded = raw.decode('utf-8', errors='replace')
        lines = decoded.split('\n') if decoded else []
        if decoded.endswith('\n'):
            lines.pop()
        self.cache[rel] = lines
        if len(self.cache) > 24:
            self.cache.popitem(last=False)
        return lines


def _sites(sqlx, outx, sinks):
    sql = [(fid, line, 'sql') for fid, line, *_ in sqlx if isinstance(line, int) and line > 0]
    sql += [(fid, line, 'sql') for fid, line, category, *_ in sinks
            if category in ('Raw SQL call', 'SQL prepare() format') and isinstance(line, int) and line > 0]
    output = [(fid, line, 'out') for fid, line, *_ in outx if isinstance(line, int) and line > 0]
    # Alternate categories so a large SQL list cannot consume every excerpt.
    seen = set()
    for i in range(max(len(sql), len(output))):
        for rows in (sql, output):
            if i < len(rows):
                fid, line, kind = rows[i]
                if (fid, line) not in seen:
                    seen.add((fid, line))
                    yield fid, line, kind


def _form_index(source_paths):
    by_prefix = collections.defaultdict(list)
    for rel in sorted(source_paths):
        parts = rel.split('/')
        if 'forms' not in parts[:-1] or not rel.lower().endswith('.xml'):
            continue
        for depth in range(2, min(len(parts), 6)):
            by_prefix['/'.join(parts[:depth])].append(rel)
    return by_prefix


def _candidate_refs(reader, rel, lines, site_line, kind, owner_class, classes, parents, files, form_index):
    """Search only this class, resolved parents, and nearby form declarations."""
    start, local = _window(lines, site_line)
    source = '\n'.join(local)
    keys = [key for key in dict.fromkeys(_KEY.findall(source)) if '.' in key or '_' in key][:3]
    members = [name for name in dict.fromkeys(_MEMBER.findall(source)) if len(name) > 2][:3]
    ranked = []

    if kind == 'sql' and owner_class >= 0:
        # A same-class field list can help locate ordering configuration.
        if any('order' in key.lower() or 'sort' in key.lower() for key in keys):
            for index, text in enumerate(lines[:min(site_line, 300)], 1):
                if re.search(r'\b(?:filter_fields|allowed_fields|sortable|allowlist)\b', text, re.I):
                    first, excerpt = _window(lines, index, 0, 6)
                    ranked.append((8, [rel, first, excerpt, 'Unlinked same-class configuration candidate']))
                    break
        parent = parents[owner_class] if owner_class < len(parents) else -1
        depth = 0
        while parent >= 0 and depth < 3:
            path = files[classes[parent][2]][0]
            parent_lines = reader.lines(path)
            for index, text in enumerate(parent_lines, 1):
                if not any(key in text for key in keys):
                    continue
                first, excerpt = _window(parent_lines, index, 7, 1)
                nearby = '\n'.join(excerpt).lower()
                score = 2 + 3 * ('filter_fields' in nearby or 'allowed_fields' in nearby)
                score += 2 * ('filter_order' in nearby or 'sort' in nearby)
                score += int('setstate' in nearby)
                ranked.append((score, [path, first, excerpt, 'Unlinked same-key candidate']))
            parent = parents[parent] if parent < len(parents) else -1
            depth += 1

    if kind == 'out' and members:
        parts = rel.split('/')
        possible = []
        for depth in range(min(len(parts) - 1, 5), 1, -1):
            match = form_index.get('/'.join(parts[:depth]), [])
            if match and len(match) <= 24:
                possible = match
                break
        stem = parts[-2].rstrip('s') if len(parts) > 1 else ''
        for path in sorted(possible, key=lambda p: (0 if os.path.basename(p).split('.')[0] == stem else 1, p))[:12]:
            form_lines = reader.lines(path)
            for index, text in enumerate(form_lines, 1):
                if any(re.search(r'\bname\s*=\s*[\'\"]' + re.escape(member) + r'[\'\"]', text) for member in members):
                    first, excerpt = _window(form_lines, index, 0, 5)
                    ranked.append((5, [path, first, excerpt, 'Unlinked same-name form declaration']))
                    break

    selected, seen = [], set()
    for _, ref in sorted(ranked, key=lambda row: (-row[0], row[1][0], row[1][1])):
        identity = (ref[0], ref[1])
        if identity not in seen:
            seen.add(identity)
            selected.append(ref)
        if len(selected) == 3:
            break
    return selected


def collect(root, files, functions, classes, parents, sqlx, outx, source_paths,
            sinks=(), byte_limit=MAX_CONTEXT_BYTES):
    """Return compact snippets, candidate references, and omission counts."""
    byte_limit = max(0, min(int(byte_limit), MAX_CONTEXT_BYTES))
    payload_budget = max(0, byte_limit - 128)  # Leave room for keys and omission counters.
    snippet_budget = payload_budget * 4 // 5
    ref_budget = payload_budget - snippet_budget
    reader = _Reader(root)
    forms = _form_index(source_paths)
    snippets, references = [], []
    snippet_size = ref_size = 2  # JSON array brackets.
    snip_omitted = ref_omitted = 0
    # Keep sites from one file together so a bounded reader does not reopen it.
    sites = sorted(_sites(sqlx, outx, sinks),
                   key=lambda row: (files[functions[row[0]][1]][0], row[1])
                   if 0 <= row[0] < len(functions) else ('', row[1]))
    for number, (fid, line, kind) in enumerate(sites):
        if fid < 0 or fid >= len(functions) or number >= MAX_SITES:
            snip_omitted += 1
            continue
        rel = files[functions[fid][1]][0]
        lines = reader.lines(rel)
        if line > len(lines):
            snip_omitted += 1
            continue
        first, excerpt = _window(lines, line)
        row = [fid, line, first, excerpt]
        cost = _json_size(row) + (1 if snippets else 0)
        if snippet_size + cost > snippet_budget:
            snip_omitted += 1
            continue
        snippets.append(row)
        snippet_size += cost
        owner_class = functions[fid][4]
        refs = _candidate_refs(reader, rel, lines, line, kind, owner_class, classes, parents, files, forms)
        if refs:
            record = [fid, line, refs]
            cost = _json_size(record) + (1 if references else 0)
            if ref_size + cost > ref_budget:
                ref_omitted += len(refs)
            else:
                references.append(record)
                ref_size += cost
    return snippets, references, snip_omitted, ref_omitted
