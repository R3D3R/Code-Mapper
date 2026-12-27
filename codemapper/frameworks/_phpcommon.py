"""Helpers shared by PHP framework modules (Symfony, Drupal, Laravel, phpBB ...)."""
import os
import re

from .. import yamlish


def const_value(B, cls, const, fi=None):
    """String value of Class::CONST if it is a literal in the analysed code, else None."""
    m = B.m
    ci = m.class_index(cls, fi)
    seen = set()
    while ci >= 0 and ci not in seen:
        seen.add(ci)
        mm = re.search(r"\bconst\s+(?:string\s+)?" + re.escape(const) + r"\s*=\s*['\"]([^'\"]+)['\"]", m.class_body(ci))
        if mm:
            return mm.group(1)
        ci = m.PARENT[ci]
    return None


def alias_constant_hooks(B):
    """Event names written as Class::CONST resolve to the constant's string, so both spellings link."""
    m = B.m
    for fid, fa in enumerate(m.FACTS):
        if B.local_path(B.files[m.F[fid][1]][0]) is None:
            continue
        rows = fa.get('hf')
        if not rows:
            continue
        for r in rows:
            mc = re.fullmatch(r'\{\\?([\w\\]+)::class\}', r[0])
            if mc:
                r[0] = mc.group(1).split('\\')[-1]
                continue
            mm = re.fullmatch(r'\{([\w\\]+)::([A-Z_][A-Z0-9_]*)\}', r[0])
            if mm:
                v = const_value(B, mm.group(1), mm.group(2), m.F[fid][1])
                if v:
                    r[0] = v


def event_key(B, text, fi):
    """Resolve literal, constant and class event names into the shared hook key."""
    text = text.strip()
    if text[:1] in '\'"':
        return text[1:-1]
    mm = re.fullmatch(r'\\?([\w\\]+)::([A-Z_][A-Z0-9_]*)', text)
    if mm:
        return const_value(B, mm.group(1), mm.group(2), fi) or '{' + mm.group(1).split('\\')[-1] + '::' + mm.group(2) + '}'
    if text.endswith('::class'):
        return text[:-7].lstrip('\\').split('\\')[-1]
    return '{' + text + '}'


RX_EVT = re.compile(r"""(?:^|[\[,\s])((?:'[^']+'|"[^"]+"|\\?[\w\\]+::[A-Z_][A-Z0-9_]*|\\?[\w\\]+::class))\s*\]?\s*(?:\[\s*\])?\s*=>?\s*(\[\s*\[.*?\]\s*\]|\[[^\[\]]*\]|'[^']+'|"[^"]+")""", re.S)
RX_EVT_ASSIGN = re.compile(r"""\$events\s*\[\s*([^\]]+?)\s*\]\s*(?:\[\s*\])?\s*=\s*(\[\s*\[.*?\]\s*\]|\[[^\[\]]*\]|'[^']+'|"[^"]+")\s*;""", re.S)


def subscribers(B, path_rx=None):
    """getSubscribedEvents() maps -> listeners. Returns the number added."""
    m = B.m
    n = 0
    for ci, c in enumerate(m.classes):
        gse = m.meth.get((ci, 'getsubscribedevents'))
        if gse is None:
            continue
        rel = B.local_path(B.files[c[2]][0])
        if rel is None or (path_rx and not re.search(path_rx, rel)):
            continue
        body = m.body(gse)
        pairs = [(mm.group(1), mm.group(2), mm.start()) for mm in RX_EVT_ASSIGN.finditer(body)]
        if not pairs:
            ret = body[body.find('return'):] if 'return' in body else body
            pairs = [(mm.group(1), mm.group(2), mm.start() + body.find('return')) for mm in RX_EVT.finditer(ret)]
        for key, val, pos in pairs:
            ev = event_key(B, key, c[2])
            for meth in re.findall(r"""['"](\w+)['"]""", val):
                t = m.resolve_method(ci, meth)
                if t is not None:
                    B.add_listener(ev, t, c[1] + '::' + meth, gse, m.F[gse][2] + body[:max(pos, 0)].count('\n'), '', 'event subscriber')
                    n += 1
    return n


def load_services(B, pattern_rx=r'\.services\.ya?ml$|(^|/)services\.ya?ml$'):
    """service id -> class name from services YAML files."""
    out = {}
    for rel in B.all_files:
        local = B.local_path(rel)
        if local is None or not re.search(pattern_rx, local) or '/tests/' in '/' + local or local.startswith('vendor/'):
            continue
        try:
            d = yamlish.load(os.path.join(B.root, rel)) or {}
        except Exception:
            continue
        for sid, spec in ((d.get('services') or {}) if isinstance(d, dict) else {}).items():
            if isinstance(spec, dict) and spec.get('class'):
                out[sid] = str(spec['class'])
            elif spec is None or (isinstance(spec, dict) and not spec.get('alias')):
                out.setdefault(sid, sid)   # id is the class name (autowiring)
            elif isinstance(spec, dict) and spec.get('alias'):
                out[sid] = '@' + str(spec['alias'])
            elif isinstance(spec, str) and spec.startswith('@'):
                out[sid] = spec
    for k, v in list(out.items()):
        hops = 0
        while isinstance(v, str) and v.startswith('@') and hops < 5:
            v = out.get(v[1:], v)
            hops += 1
        out[k] = v
    return out


def controller_fid(B, spec, services, fi=None, default_method='__invoke'):
    """'Class::method', 'service.id:method', 'Class' (invokable) -> (fid or -1, display text)."""
    m = B.m
    s = str(spec).strip().strip('\'"')
    if '::' in s:
        cls, meth = s.split('::', 1)
    elif re.fullmatch(r'[\w.\\]+:\w+', s):
        sid, meth = s.split(':', 1)
        cls = services.get(sid, sid)
    else:
        cls, meth = s, default_method
    ci = m.class_index(cls.lstrip('\\'), fi) if cls else -1
    if ci < 0:
        ci = m.cls_fq['php'].get(cls.lstrip('\\').lower(), -1)
    t = m.resolve_method(ci, meth) if ci >= 0 else None
    return (-1 if t is None else t), s
