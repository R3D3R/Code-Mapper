"""The language-independent model: files, classes, functions, call edges, hooks and type inference.

Every extractor (C, PHP, Python, C#, classic ASP) produces the same per-file record:
  {p: path, n: lines, lang, ns, use: {alias: qualified}, cl: [class rows], fn: [function records], top: facts}
and this module links them into one graph. Names are looked up per language.
"""
import collections
import os
import re

SEP = {'c': '::', 'php': '\\', 'py': '.', 'cs': '.', 'asp': '.'}
CTOR = {'php': ['__construct'], 'py': ['__init__'], 'cs': [], 'asp': ['class_initialize']}
SCALARS = {'string', 'int', 'integer', 'float', 'bool', 'boolean', 'array', 'mixed', 'null', 'void', 'false', 'true', 'callable',
           'iterable', 'object', 'resource', 'never', 'int[]', 'string[]', 'str', 'dict', 'list', 'tuple', 'set', 'bytes', 'none',
           'any', 'optional', 'var', 'dynamic', 'long', 'double', 'decimal', 'char', 'byte', 'short', 'uint', 'ulong', 'task',
           'iactionresult', 'actionresult'}
UNRESOLVED_CALLS_LIMIT = 10000
UNRESOLVED_CANDIDATES_LIMIT = 16


class _SiteEdges(dict):
    """Keep every call site while retaining the compact legacy adjacency tables."""

    def __init__(self, kind, sites):
        super().__init__()
        self.kind, self.sites = kind, sites

    def setdefault(self, target, line):
        self.sites.add((target, line, self.kind))
        return super().setdefault(target, line)


class Model:
    """Shared graph tables; file, class and function IDs are stable list indices."""

    def __init__(self, root, records, files, fidx, profiles):
        self.root = root
        self.files = files            # [rel, subsystem, lines, kind]
        self.fidx = fidx
        self.profiles = profiles      # lang -> merged profile
        self.records = records
        self.stat = collections.Counter()
        self.builtin_calls = collections.Counter()
        self.global_objects = {}
        for lang, p in profiles.items():
            for k, v in (p.get('global_objects') or {}).items():
                if v:
                    self.global_objects[(lang, k)] = v
        self.extra_listeners = []     # added by framework modules: [hook, cbFid, cbText, ownerFid, line, priority, kind]
        self.extra_refs = []          # [fromFid, toFid, line]
        self.hook_alias = {}          # fired/registered hook name -> canonical name
        self._descendant_cache = {}
        self._override_cache = {}
        self._load()

    # ------------------------------------------------------------------ loading
    def lang_of_file(self, fi):
        k = self.files[fi][3]
        return {'php': 'php', 'py': 'py', 'cs': 'cs', 'asp': 'asp'}.get(k, k)

    def _load(self):
        """Index extractor records before resolving calls and hooks."""
        files, fidx = self.files, self.fidx
        self.classes, self.CPROPS = [], []
        self.cls_short = collections.defaultdict(lambda: collections.defaultdict(list))
        self.cls_fq = collections.defaultdict(dict)
        self.cls_short_exact = collections.defaultdict(lambda: collections.defaultdict(list))
        self.cls_fq_exact = collections.defaultdict(dict)
        self.file_ns, self.file_use, self.file_use_exact = {}, {}, {}
        for r in self.records:
            fi = fidx[r['p']]
            lang = r.get('lang', 'php')
            self.file_ns[fi] = r.get('ns', '') or ''
            self.file_use[fi] = {k.lower(): v for k, v in (r.get('use') or {}).items()}
            self.file_use_exact[fi] = r.get('use') or {}
            for row in r.get('cl', []):
                k, n, l, e, ext, impl, traits, doc, props = row[:9]
                attrs = row[9] if len(row) > 9 else []
                fq = row[10] if len(row) > 10 else n
                ci = len(self.classes)
                self.cls_short[lang][n.lower()].append(ci)
                self.cls_fq[lang].setdefault(fq.lower().lstrip('\\.'), ci)
                if lang in ('py', 'cs'):
                    self.cls_short_exact[lang][n].append(ci)
                    self.cls_fq_exact[lang].setdefault(fq.lstrip('\\.'), ci)
                self.classes.append([k, n, fi, l, e, ext, impl, traits, doc[0], doc[1], attrs, fq])
                self.CPROPS.append(props or {})
        # parents (resolved) and children
        self.PARENT = [-1] * len(self.classes)
        self.children = collections.defaultdict(list)
        for ci, c in enumerate(self.classes):
            if c[5]:
                p = self.class_index(c[5], c[2])
                if p >= 0 and p != ci:
                    self.PARENT[ci] = p
                    self.children[p].append(ci)
        # Function-indexed tables; F rows are [name, fileId, start, end, classId, summary, since].
        # PN/CH hold parameter names/changelog; META holds (parameter types, return type).
        self.F, self.PN, self.CH, self.FACTS, self.META, self.VIS, self.ATTRS = [], [], [], [], [], [], []
        self.C_TUS = []  # Translation units that contain each C definition (including header functions).
        self.top_of = {}
        self.func_by = collections.defaultdict(lambda: collections.defaultdict(list))
        self.func_q = collections.defaultdict(lambda: collections.defaultdict(list))
        self.func_q_exact = collections.defaultdict(lambda: collections.defaultdict(list))
        self.meth = {}
        self.meth_by = collections.defaultdict(lambda: collections.defaultdict(list))
        for r in self.records:
            fi = fidx[r['p']]
            lang = r.get('lang', 'php')
            self.top_of[fi] = len(self.F)
            self.F.append(['(top-level)', fi, 1, r.get('n', 1), -1, '', ''])
            self.PN.append([])
            self.CH.append([])
            self.FACTS.append(r.get('top') or {})
            self.META.append(({}, ''))
            self.VIS.append('')
            self.ATTRS.append([])
            self.C_TUS.append(set(r.get('tu') or [r['p']]))
            functions = []
            for fn in r.get('fn', []):
                # A header body can expand differently in each translation unit.
                variants = fn.get('contexts') if lang == 'c' else None
                if variants:
                    functions.extend(dict(fn, **context) for context in variants)
                else:
                    functions.append(fn)
            for x in functions:
                ci = self.class_in_file(x['c'], fi, lang) if x['c'] else -1
                fid = len(self.F)
                self.F.append([x['n'], fi, x['l'], x['e'], ci, x.get('d', ''), x.get('v', '')])
                self.PN.append(x.get('pn') or [])
                self.CH.append(x.get('ch') or [])
                self.FACTS.append(x['f'] or {})
                self.META.append((x.get('pt') or {}, x.get('rt') or ''))
                self.VIS.append(x.get('vis', ''))
                self.ATTRS.append(x.get('at') or [])
                self.C_TUS.append(set(x.get('tu') or [r['p']]))
                if ci >= 0:
                    self.meth.setdefault((ci, x['n'] if lang in ('py', 'cs') else x['n'].lower()), fid)
                    self.meth_by[lang][x['n'].lower()].append(fid)
                else:
                    self.func_by[lang][x['n'] if lang == 'c' else x['n'].lower()].append(fid)
                    q = x.get('q') or ((self.file_ns[fi] + SEP.get(lang, '\\') + x['n']) if self.file_ns[fi] else x['n'])
                    self.func_q[lang][q if lang == 'c' else q.lower()].append(fid)
                    if lang in ('py', 'cs'):
                        self.func_q_exact[lang][q].append(fid)
        self.METHODS_OF = collections.defaultdict(list)
        for i, x in enumerate(self.F):
            if x[4] >= 0:
                self.METHODS_OF[x[4]].append(i)

    # ------------------------------------------------------------------ names
    def lang(self, fid):
        return self.lang_of_file(self.F[fid][1])

    def qualify(self, name, fi):
        """Fully qualified class name as written in file fi (imports and namespace applied)."""
        lang = self.lang_of_file(fi)
        sep = SEP.get(lang, '\\')
        n = name.strip()
        if lang == 'php':
            if n.startswith('\\'):
                return n.lstrip('\\')
            first, _, rest = n.partition('\\')
            u = self.file_use.get(fi, {}).get(first.lower())
            if u:
                return u + ('\\' + rest if rest else '')
            ns = self.file_ns.get(fi, '')
            return (ns + '\\' + n) if ns else n
        first, _, rest = n.partition(sep)
        u = (self.file_use_exact.get(fi, {}).get(first) if lang in ('py', 'cs')
             else self.file_use.get(fi, {}).get(first.lower()))
        if u:
            return u + (sep + rest if rest else '')
        return n

    def class_in_file(self, name, fi, lang):
        c = (self.cls_short_exact[lang].get(name, []) if lang in ('py', 'cs')
             else self.cls_short[lang].get(name.lower(), []))
        for i in c:
            if self.classes[i][2] == fi:
                return i
        return c[0] if c else -1

    def class_index(self, name, fi=None, lang=None):
        """Class index for a name as written (in file fi), or -1."""
        if not name:
            return -1
        if isinstance(name, int):
            return name
        lang = lang or (self.lang_of_file(fi) if fi is not None else 'php')
        sep = SEP.get(lang, '\\')
        if lang in ('py', 'cs'):
            if fi is not None:
                q = self.qualify(name, fi).lstrip('\\.')
                if q in self.cls_fq_exact[lang]:
                    return self.cls_fq_exact[lang][q]
                if lang == 'cs':
                    for ns in self.file_use.get(fi, {}).get('*', '').split(';'):
                        if ns and ns + '.' + name in self.cls_fq_exact[lang]:
                            return self.cls_fq_exact[lang][ns + '.' + name]
                    ns = self.file_ns.get(fi, '')
                    while ns:
                        qualified = ns + '.' + name
                        if qualified in self.cls_fq_exact[lang]:
                            return self.cls_fq_exact[lang][qualified]
                        ns = ns.rpartition('.')[0]
            short = name.lstrip('\\.').replace('\\', sep).split(sep)[-1]
            candidates = self.cls_short_exact[lang].get(short, [])
            if fi is not None:
                for candidate in candidates:
                    if self.classes[candidate][2] == fi:
                        return candidate
            return candidates[0] if candidates else -1
        if fi is not None:
            q = self.qualify(name, fi).lower().lstrip('\\.')
            if q in self.cls_fq[lang]:
                return self.cls_fq[lang][q]
            # C#: any "using" namespace of the file
            if lang == 'cs':
                for ns in self.file_use.get(fi, {}).get('*', '').split(';'):
                    if ns and (ns + '.' + name).lower() in self.cls_fq[lang]:
                        return self.cls_fq[lang][(ns + '.' + name).lower()]
                ns = self.file_ns.get(fi, '')
                while ns:
                    k = (ns + '.' + name).lower()
                    if k in self.cls_fq[lang]:
                        return self.cls_fq[lang][k]
                    ns = ns.rpartition('.')[0]
        short = name.lstrip('\\.').replace('\\', sep).split(sep)[-1].lower()
        c = self.cls_short[lang].get(short, [])
        if not c:
            return -1
        if fi is not None:
            for i in c:
                if self.classes[i][2] == fi:
                    return i
        return c[0]

    def cls_name(self, fid):
        ci = self.F[fid][4]
        return self.classes[ci][1] if ci >= 0 else ''

    def resolve_method(self, cls, m, seen=None):
        """Method m on class cls (index or name) following traits then the parent chain."""
        ci = cls if isinstance(cls, int) else self.class_index(cls)
        seen = seen or set()
        if ci < 0 or ci in seen:
            return None
        seen.add(ci)
        lang = self.lang_of_file(self.classes[ci][2])
        t = self.meth.get((ci, m if lang in ('py', 'cs') else m.lower()))
        if t is not None:
            return t
        for tr in self.classes[ci][7]:
            r = self.resolve_method(self.class_index(tr, self.classes[ci][2]), m, seen)
            if r is not None:
                return r
        return self.resolve_method(self.PARENT[ci], m, seen) if self.PARENT[ci] >= 0 else None

    def descendants(self, ci, out=None):
        if ci not in self._descendant_cache:
            found, seen = [], set()
            pending = list(reversed(self.children.get(ci, [])))
            while pending:
                child = pending.pop()
                if child in seen:
                    continue
                seen.add(child)
                found.append(child)
                pending.extend(reversed(self.children.get(child, [])))
            if len(self._descendant_cache) < 4096:
                self._descendant_cache[ci] = tuple(found)
        else:
            found = self._descendant_cache[ci]
        if out is None:
            return list(found)
        present = set(out)
        for child in found:
            if child not in present:
                out.append(child)
                present.add(child)
        return out

    def overrides(self, ci, m):
        lang = self.lang_of_file(self.classes[ci][2])
        key = (ci, m if lang in ('py', 'cs') else m.lower())
        if key not in self._override_cache:
            result = tuple(t for d in self.descendants(ci) if (t := self.meth.get((d, key[1]))) is not None)
            if len(self._override_cache) < 32768:
                self._override_cache[key] = result
        else:
            result = self._override_cache[key]
        return list(result)

    def functions_named(self, name, fid):
        """Plain (non-method) functions a call to `name` from fid can reach."""
        lang = self.lang(fid)
        fi = self.F[fid][1]
        if lang == 'c':
            ids = self.func_q[lang].get(name, []) if '::' in name else self.func_by[lang].get(name, [])
            local = [i for i in ids if 'static' in self.VIS[i].split() and self.C_TUS[i] & self.C_TUS[fid]]
            if local:
                return local
            external = [i for i in ids if 'static' not in self.VIS[i].split()]
            same_unit = [i for i in external if self.C_TUS[i] & self.C_TUS[fid]]
            return same_unit or external
        sep = SEP.get(lang, '\\')
        n = name.lstrip('\\')
        if sep in n or (lang == 'php' and '\\' in n):
            q = self.qualify(name, fi) if lang != 'php' or not name.startswith('\\') else n
            ids = ((self.func_q_exact[lang].get(q) or self.func_q_exact[lang].get(n)) if lang in ('py', 'cs')
                   else (self.func_q[lang].get(q.lower()) or self.func_q[lang].get(n.lower())))
            if ids and lang in ('py', 'cs'):
                short = n.replace('\\', sep).split(sep)[-1]
                ids = [i for i in ids if self.F[i][0] == short]
            if ids:
                return ids
            if lang in ('py', 'cs'):
                return []
            n = n.replace('\\', sep).split(sep)[-1]
        ids = self.func_by[lang].get(n.lower(), [])
        if lang in ('py', 'cs'):
            ids = [i for i in ids if self.F[i][0] == n]
            same = [i for i in ids if self.F[i][1] == fi]
            if same:
                return same
            imported = self.file_use_exact.get(fi, {}).get(n)
            if imported:
                return self.func_q_exact[lang].get(imported, [])
            return ids if len(ids) <= 1 else []
        if lang == 'php' or len(ids) <= 1:
            if lang == 'php' and len(ids) > 1 and self.file_ns.get(fi):
                q = (self.file_ns[fi] + '\\' + n).lower()
                if q in self.func_q[lang]:
                    return self.func_q[lang][q]
            return ids
        same = [i for i in ids if self.F[i][1] == fi]
        if same:
            return same
        u = (self.file_use_exact.get(fi, {}).get(n) if lang in ('py', 'cs')
             else self.file_use.get(fi, {}).get(n.lower()))
        if u:
            hit = self.func_q_exact[lang].get(u) if lang in ('py', 'cs') else self.func_q[lang].get(u.lower())
            if hit:
                return hit
        return []

    def fid_of(self, cname, m):
        """Find a method declared on a class, without searching its ancestors."""
        ci = cname if isinstance(cname, int) else self.class_index(cname)
        lang = self.lang_of_file(self.classes[ci][2]) if ci >= 0 else ''
        t = self.meth.get((ci, m if lang in ('py', 'cs') else m.lower())) if ci >= 0 else None
        return -1 if t is None else t

    def resolve_callback(self, cb, owner, as_class=None):
        """cb from an extractor -> (function id or -1, display text)."""
        kind = cb[0]
        fi = self.F[owner][1]
        lang = self.lang(owner)
        if kind == 'f':
            ids = self.functions_named(cb[1], owner)
            return (ids[0] if ids else -1), cb[1]
        if kind == 'tm':
            c = as_class if as_class is not None else self.F[owner][4]
            r = self.resolve_method(c, cb[1]) if (c is not None and c != -1 and c != '') else None
            return (r if r is not None else -1), '$this->' + cb[1]
        if kind == 'sm':
            r = self.resolve_method(self.class_index(cb[1], fi), cb[2])
            return (r if r is not None else -1), cb[1] + '::' + cb[2]
        if kind == 'pm':
            c = as_class if as_class is not None else self.F[owner][4]
            for t in (self.prop_types(c, cb[1]) if c is not None and c != -1 else []):
                r = self.resolve_method(t, cb[2])
                if r is not None:
                    return r, '$this->' + cb[1] + '->' + cb[2]
            cands = self.meth_by[lang].get(cb[2].lower(), [])
            if lang in ('py', 'cs'):
                cands = [i for i in cands if self.F[i][0] == cb[2]]
            return (cands[0] if len(cands) == 1 else -1), '$this->' + cb[1] + '->' + cb[2]
        if kind == 'om':
            for t in self.local_types(owner, cb[2]) if cb[2].startswith('$') else []:
                r = self.resolve_method(t, cb[1])
                if r is not None:
                    return r, cb[2] + '->' + cb[1]
            cands = self.meth_by[lang].get(cb[1].lower(), [])
            if lang in ('py', 'cs'):
                cands = [i for i in cands if self.F[i][0] == cb[1]]
            return (cands[0] if len(cands) == 1 else -1), cb[2] + '->' + cb[1]
        if kind == 'cl':
            return owner, 'closure in ' + (self.F[owner][0] if self.F[owner][0] != '(top-level)' else self.files[fi][0])
        return -1, cb[1] if len(cb) > 1 else ''

    # ------------------------------------------------------------------ type inference (class indices)
    def types_from(self, tstr, ctx_ci, fi):
        """Translate type hints into possible class IDs, ignoring scalar and unknown types."""
        out = []
        lang = self.lang_of_file(fi)
        for t in re.split(r'[|&,]', (tstr or '').replace('?', '').replace('(', '').replace(')', '')):
            t = t.strip()
            t = re.sub(r'<.*$', '', t)
            if not t or t.lower() in SCALARS or t.endswith('[]'):
                continue
            if t.lower() in ('self', 'static', '$this', 'this'):
                if ctx_ci is not None and ctx_ci >= 0 and ctx_ci not in out:
                    out.append(ctx_ci)
                continue
            ci = self.class_index(t, fi, lang)
            if ci >= 0 and ci not in out:
                out.append(ci)
        return out

    def method_return(self, ci, m, depth):
        t = self.resolve_method(ci, m)
        if t is None:
            return []
        return self.types_from(self.META[t][1], self.F[t][4] if self.F[t][4] >= 0 else ci, self.F[t][1])

    _prop_cache = None

    def prop_types(self, ci, prop, depth=0):
        """Infer a property's classes from declarations, assignments and parent classes."""
        if self._prop_cache is None:
            self._prop_cache = {}
        ci = ci if isinstance(ci, int) else self.class_index(ci)
        key = (ci, prop)
        if key in self._prop_cache:
            return self._prop_cache[key]
        self._prop_cache[key] = []  # Break cycles through self-referential property assignments.
        out, cur, seen = [], ci, set()
        while cur >= 0 and cur not in seen:
            seen.add(cur)
            out += [t for t in self.types_from(self.CPROPS[cur].get(prop, ''), cur, self.classes[cur][2]) if t not in out]
            if not out and depth < 2:
                for fid in self.METHODS_OF.get(cur, []):
                    for lhs, kind, a, b, line in self.FACTS[fid].get('as', []):
                        if lhs in ('$this->' + prop, 'self.' + prop, 'this.' + prop, prop):
                            out += [t for t in self.assign_types(fid, kind, a, b, depth + 1) if t not in out]
            if out:
                break
            cur = self.PARENT[cur]
        self._prop_cache[key] = out
        return out

    def assign_types(self, fid, kind, a, b, depth):
        """Decode an extractor assignment record into possible value classes."""
        ctx = self.F[fid][4]
        fi = self.F[fid][1]
        if kind == 'new':
            return self.types_from(a, ctx, fi)
        if kind == 'call':
            ids = self.functions_named(a, fid)
            if ids:
                return self.types_from(self.META[ids[0]][1], -1, self.F[ids[0]][1])
            ci = self.class_index(a, fi) if self.lang(fid) in ('py',) else -1   # Python: Class() is construction
            return [ci] if ci >= 0 else []
        if kind == 'static':
            if a.lower() in ('self', 'static'):
                c = ctx
            elif a.lower() == 'parent':
                c = self.PARENT[ctx] if ctx >= 0 else -1
            else:
                c = self.class_index(a, fi)
            return self.method_return(c, b, depth) if c >= 0 else []
        if kind == 'vm' and depth < 3:
            out = []
            for t in self.local_types(fid, a, depth + 1):
                out += [x for x in self.method_return(t, b, depth + 1) if x not in out]
            return out
        if kind == 'var' and depth < 3:
            return self.local_types(fid, a, depth + 1)
        return []

    def local_types(self, fid, var, depth=0):
        """Infer receiver classes from local hints, assignments, fields or profile globals."""
        ctx = self.F[fid][4]
        fi = self.F[fid][1]
        if var in ('$this', 'self', 'this'):
            return [ctx] if ctx >= 0 else []
        out = self.types_from(self.META[fid][0].get(var, ''), ctx, fi)
        if not out and depth < 3:
            for lhs, kind, a, b, line in self.FACTS[fid].get('as', []):
                if lhs == var:
                    out += [t for t in self.assign_types(fid, kind, a, b, depth + 1) if t not in out]
        if not out and ctx >= 0 and self.lang(fid) == 'cs' and not var.startswith('$'):   # C# field used without this.
            out = self.prop_types(ctx, var)
        if not out:
            g = self.global_objects.get((self.lang(fid), var))
            if g:
                ci = self.class_index(g, fi)
                out = [ci] if ci >= 0 else []
        return out

    def recv_types(self, fid, rs):
        """Resolve an extractor's compact receiver description to possible class IDs."""
        k = rs[0] if rs else '?'
        ctx = self.F[fid][4]
        fi = self.F[fid][1]
        if k == 'v':
            return self.local_types(fid, rs[1])
        if k == 'p':
            return self.prop_types(ctx, rs[1]) if ctx >= 0 else []
        if k == 'c':
            ids = self.functions_named(rs[1], fid)
            return self.types_from(self.META[ids[0]][1], -1, self.F[ids[0]][1]) if ids else []
        if k == 's':
            return self.assign_types(fid, 'static', rs[1], rs[2], 0)
        if k == 'vm':
            return self.assign_types(fid, 'vm', rs[1], rs[2], 0)
        if k == 'n':
            return self.types_from(rs[1], ctx, fi)
        if k == 't':   # typed receiver given directly by the extractor (C# / Python annotations)
            return self.types_from(rs[1], ctx, fi)
        if k == 'chain':
            # Only follow properties when each preceding receiver has class evidence.
            if len(rs) < 3 or len(rs[2]) > 6:
                return []
            owners = self.recv_types(fid, rs[1])
            for prop in rs[2]:
                owners = list(dict.fromkeys(t for ci in owners for t in self.prop_types(ci, prop)))
                if not owners:
                    break
            return owners
        return []

    # ------------------------------------------------------------------ edges
    def build_edges(self):
        """Resolve calls and collect security facts, registrations and include expressions."""
        F, FACTS = self.F, self.FACTS
        # C/Q/A/R/O: resolved calls, probable calls, ambiguous names, references, overrides.
        # Edge rows alternate target IDs and source lines; A uses unresolved names instead.
        self.C, self.Q, self.A, self.R, self.O = [], [], [], [], []
        self.CALL_SITES = []  # Per caller: (target, line, edge kind), without target-only deduplication.
        important_unresolved, ordinary_unresolved = [], []
        unresolved_total = 0

        def observe(fid, line, expression, reason, candidates=(), important=True):
            """Retain bounded review observations without adding traversable edges."""
            nonlocal unresolved_total
            unresolved_total += 1
            bucket = important_unresolved if important else ordinary_unresolved
            if len(bucket) < UNRESOLVED_CALLS_LIMIT:
                bucket.append([fid, line, expression[:160], reason,
                               list(candidates[:UNRESOLVED_CANDIDATES_LIMIT])])
        # G/S/K are per-function guards, request sources and security-relevant calls.
        self.G, self.S, self.K = [], [], []
        self.HF = collections.defaultdict(list)
        self.HL = collections.defaultdict(list)
        self.INCS = []
        self.REST_RAW, self.SHORT, self.CRON = [], [], []
        stat = self.stat
        extra_refs = collections.defaultdict(list)
        for a, b, l in self.extra_refs:
            extra_refs[a].append((b, l))
        for fid, fa in enumerate(FACTS):
            lang = self.lang(fid)
            fi = F[fid][1]
            myc = F[fid][4]
            sites = set()
            calls, prob, refs, ovr = [_SiteEdges(kind, sites) for kind in ('call', 'probable', 'ref', 'override')]
            amb = {}
            for name, line in fa.get('c', []):
                ids = self.functions_named(name, fid)
                if ids:
                    stat['plain_resolved'] += 1
                    for i in ids:
                        (prob if lang == 'c' and len(ids) > 1 else calls).setdefault(i, line)
                    if lang == 'c' and len(ids) > 1:
                        observe(fid, line, name + '()', 'ambiguous function', ids)
                else:
                    if lang in ('cs', 'asp') and myc >= 0:   # C#: unqualified call to a method of the class
                        t = self.resolve_method(myc, name)
                        if t is not None:
                            stat['method_resolved'] += 1
                            calls.setdefault(t, line)
                            continue
                    ci = self.class_index(name, fi) if lang in ('py',) else -1
                    if ci >= 0:   # Python: calling a class constructs it
                        stat['plain_resolved'] += 1
                        for ct in CTOR.get(lang, []):
                            t = self.resolve_method(ci, ct)
                            if t is not None:
                                calls.setdefault(t, line)
                        continue
                    stat['plain_builtin'] += 1
                    self.builtin_calls[name.lower()] += 1
                    observe(fid, line, name + '()', 'external function', important=False)
            for row in fa.get('m', []):
                name, recv, line = row[0], row[1], row[2]
                rs = row[3] if len(row) > 3 else ['?']
                expr = row[4] if len(row) > 4 else recv + ('.' if lang in ('py', 'cs', 'asp') else '->') + name + '()'
                targets = []
                typed = [myc] if (recv in ('$this', 'self', 'this') and myc >= 0) else self.recv_types(fid, rs)
                typed_missing = False
                for t in typed:
                    r = self.resolve_method(t, name)
                    if r is not None and r not in targets:
                        targets.append(r)
                    elif r is None:
                        typed_missing = True
                if targets:
                    stat['method_resolved' if recv in ('$this', 'self', 'this') else 'method_typed'] += 1
                    for r in targets:
                        calls.setdefault(r, line)
                    for t in typed:
                        for o in self.overrides(t, name):
                            if o not in targets:
                                ovr.setdefault(o, line)
                                stat['override_edges'] += 1
                    if typed_missing:
                        observe(fid, line, expr, 'partial typed resolution', targets)
                    elif len(targets) > 1:
                        observe(fid, line, expr, 'multiple typed targets', targets)
                    continue
                if typed:
                    subclass_targets = list(dict.fromkeys(r for t in typed for r in self.overrides(t, name)))
                    if subclass_targets:
                        stat['method_subclass'] += 1
                        for r in subclass_targets:
                            ovr.setdefault(r, line)
                            stat['override_edges'] += 1
                        observe(fid, line, expr, 'subclass target uncertain', subclass_targets)
                    else:
                        stat['method_external'] += 1
                        observe(fid, line, expr, 'method absent on inferred receiver')
                    continue
                if rs[0] in ('?', 'c', 's', 'vm', 'n'):
                    # A call result without a return type cannot inherit a same-name method guess.
                    stat['method_external'] += 1
                    observe(fid, line, expr, 'unknown receiver')
                    continue
                cands = self.meth_by[lang].get(name.lower(), [])
                if lang in ('py', 'cs'):
                    cands = [i for i in cands if F[i][0] == name]
                if len(cands) == 1:
                    stat['method_unique'] += 1
                    prob.setdefault(cands[0], line)
                    observe(fid, line, expr, 'probable method', cands)
                elif cands:
                    stat['method_ambiguous'] += 1
                    amb.setdefault(name, line)
                    observe(fid, line, expr, 'ambiguous method', cands)
                else:
                    stat['method_external'] += 1
                    observe(fid, line, expr, 'unknown receiver')
            for cname, name, line in fa.get('s', []):
                lc = cname.lower()
                if lc in ('self', 'static'):
                    target = self.resolve_method(myc, name) if myc >= 0 else None
                elif lc == 'parent':
                    target = self.resolve_method(self.PARENT[myc], name) if myc >= 0 and self.PARENT[myc] >= 0 else None
                else:
                    target = self.resolve_method(self.class_index(cname, fi), name)
                if target is not None:
                    stat['static_resolved'] += 1
                    calls.setdefault(target, line)
                    if lc in ('self', 'static') and myc >= 0:
                        for o in self.overrides(myc, name):
                            ovr.setdefault(o, line)
                            stat['override_edges'] += 1
                else:
                    stat['static_unresolved'] += 1
                    observe(fid, line, cname + '::' + name + '()', 'unresolved static')
            for cname, line in fa.get('n', []):
                ci = self.class_index(cname, fi)
                if ci < 0:
                    observe(fid, line, 'new ' + cname + '()', 'unresolved constructor')
                for ct in CTOR.get(lang, []) + ([self.classes[ci][1]] if ci >= 0 and lang == 'cs' else []):
                    target = self.resolve_method(ci, ct) if ci >= 0 else None
                    if target is not None:
                        calls.setdefault(target, line)
                        break
            for name, line in fa.get('tm', []):
                if myc >= 0:
                    t = self.resolve_method(myc, name)
                    if t is not None:
                        refs.setdefault(t, line)
            for s, line in fa.get('str', []):
                if '::' in s:
                    c, m = s.split('::', 1)
                    t = self.resolve_method(self.class_index(c, fi), m)
                    if t is not None:
                        refs.setdefault(t, line)
                elif '_' in s or lang != 'php':
                    for i in self.func_by[lang].get(s.lower(), []):
                        if i not in calls:
                            refs.setdefault(i, line)
            for b, l in extra_refs.get(fid, []):
                if b not in calls:
                    refs.setdefault(b, l)
            for name, line in fa.get('refs', []):
                for target in self.functions_named(name, fid):
                    refs.setdefault(target, line)
            flat = lambda d: [v for k, l in d.items() for v in (k, l)]
            self.C.append(flat(calls))
            self.Q.append(flat(prob))
            self.A.append([v for k, l in amb.items() for v in (k, l)])
            self.R.append(flat(refs))
            self.O.append(flat(ovr))
            self.CALL_SITES.append(sorted(sites, key=lambda row: (row[1], row[0], row[2])))
            self.G.append([[g, a, l] for g, a, l in fa.get('g', [])])
            self.S.append([[k, key, l] for k, key, l in fa.get('src', [])])
            self.K.append([[cat, what, l, txt] for cat, what, l, txt in fa.get('k', [])])
            for cat, what, line, txt in fa.get('k', []):
                if cat == 'Dynamic call':
                    observe(fid, line, txt or what, 'dynamic call')
            for name, kind, line, dyn, summ, since in fa.get('hf', []):
                self.HF[self.hook_alias.get(name, name)].append([fid, line, kind, dyn, summ, since])
            for name, cb, line, pri, kind, dyn in fa.get('ha', []):
                cbid, cbtxt = self.resolve_callback(cb, fid)
                self.HL[self.hook_alias.get(name, name)].append([fid, cbid, cbtxt, line, pri, kind, dyn])
                if cbid < 0:
                    observe(fid, line, cbtxt, 'unresolved callback')
            for tag, cb, line in fa.get('sc', []):
                cbid, cbtxt = self.resolve_callback(cb, fid)
                self.SHORT.append([tag, cbid, cbtxt, fid, line])
                if cbid < 0:
                    observe(fid, line, cbtxt, 'unresolved callback')
            for row in fa.get('rr', []):
                self.REST_RAW.append((fid, row))
            for hook, line in fa.get('cron', []):
                self.CRON.append([hook, fid, line])
            for row in fa.get('inc', []):
                expr, line, dyn = row[:3]
                metadata = row[3] if len(row) > 3 else {}
                self.INCS.append([fid, line, expr, dyn, metadata.get('paths'), metadata])
        for hook, cbid, cbtxt, owner, line, pri, kind in self.extra_listeners:
            self.HL[hook].append([owner, cbid, cbtxt, line, pri, kind, 0])
        remaining = max(0, UNRESOLVED_CALLS_LIMIT - len(important_unresolved))
        self.UNRESOLVED_CALLS = important_unresolved + ordinary_unresolved[:remaining]
        self.UNRESOLVED_CALLS_OMITTED = unresolved_total - len(self.UNRESOLVED_CALLS)

    def build_hooks(self):
        """Link literal hook names with compatible dynamically constructed names."""
        names = sorted(set(self.HF) | set(self.HL))
        self.hidx = {h: i for i, h in enumerate(names)}

        def pattern(name):
            lit = re.sub(r'\{[^}]*\}', '', name)
            if '{' not in name or len(lit) < 3:
                return None
            return re.compile('^' + ''.join('.+' if p.startswith('{') else re.escape(p) for p in re.split(r'(\{[^}]*\})', name) if p) + '$')

        literal = [h for h in names if '{' not in h]
        matches = collections.defaultdict(set)
        for h in names:
            rx = pattern(h)
            if rx:
                for lit in literal:
                    if rx.match(lit):
                        matches[h].add(self.hidx[lit])
                        matches[lit].add(self.hidx[h])
        self.HOOKS = []  # [name, dynamic, fires, listeners, matchingHookIds, summary, since]
        for h in names:
            fires = self.HF.get(h, [])
            doc = next(((r[4], r[5]) for r in fires if r[4] and 'documented in' not in r[4]), ('', ''))
            self.HOOKS.append([h, int('{' in h), [r[:4] for r in fires], self.HL.get(h, []), sorted(matches.get(h, [])), doc[0], doc[1]])

    def hook_listener_fids(self, name):
        hi = self.hidx.get(name)
        if hi is None:
            return []
        out = []
        for j in [hi] + self.HOOKS[hi][4]:
            for l in self.HOOKS[j][3]:
                if l[1] >= 0 and l[1] not in out:
                    out.append(l[1])
        return out

    def read(self, rel):
        with open(os.path.join(self.root, rel), encoding='utf-8', errors='replace') as h:
            return h.read()

    def body(self, fid):
        f = self.F[fid]
        return '\n'.join(self.read(self.files[f[1]][0]).split('\n')[f[2] - 1:f[3]])

    def class_body(self, ci):
        c = self.classes[ci]
        return '\n'.join(self.read(self.files[c[2]][0]).split('\n')[c[3] - 1:c[4]])

    def fn_by_name(self, name, lang=None):
        """'Class::method' or 'function' -> fid or -1 (for profiles and framework modules)."""
        langs = [lang] if lang else list(self.profiles) or ['php']
        for lg in langs:
            if lg == 'c':
                ids = self.func_q[lg].get(name) or self.func_by[lg].get(name)
                if ids:
                    return ids[0]
                continue
            if '::' in name:
                c, m = name.split('::', 1)
                ci = self.class_index(c, lang=lg)
                t = self.resolve_method(ci, m) if ci >= 0 else None
                if t is not None:
                    return t
            else:
                ids = self.func_by[lg].get(name.lower())
                if ids:
                    return ids[0]
        return -1
