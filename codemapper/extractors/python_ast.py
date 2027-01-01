"""Python fact extractor, built on the standard library's ast module (the code is parsed, never imported or run).

Produces the same per-file record as the PHP extractor (see codemapper.model). Names of called functions are
canonicalised through the file's imports (import subprocess as sp; sp.call() -> subprocess.call), so profile
sink and sanitiser names are written as dotted module paths.
"""
import ast
import os
import re

TOKEN_RX = re.compile(r'(hash|token|nonce|secret|signature|hmac|passw|api_key|apikey|auth_key|cookie|otp|digest|\bsig\b)', re.I)
SQL_CLAUSE = re.compile(r'\b(ORDER\s+BY|GROUP\s+BY|LIMIT|OFFSET|IN\s*\()\s*[`\'"(]?\s*$', re.I)


def module_name(rel):
    """Convert a source-relative filename to its dotted module or package name."""
    p = rel[:-3] if rel.endswith('.py') else rel.rsplit('.', 1)[0]
    parts = p.split('/')
    if parts[-1] == '__init__':
        parts = parts[:-1]
    return '.'.join(parts)


def dotted(node):
    """a.b.c for Name/Attribute chains (with call results written as name()), else None."""
    parts = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            return '.'.join(reversed(parts))
        elif isinstance(node, ast.Call):
            inner = dotted(node.func)
            if inner is None:
                return None
            parts.append(inner + '()')
            return '.'.join(reversed(parts))
        else:
            return None


def src_text(node, src, n=160):
    try:
        s = ast.get_source_segment(src, node) or ''
    except Exception:
        s = ''
    s = re.sub(r'\s+', ' ', s)
    return s[:n] + ('…' if len(s) > n else '')


def lit(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float)):
        return str(node.value)
    return None


class Ctx:
    """File-level imports, declarations and compiled profile rules."""

    def __init__(self, P, rel, src, tree):
        self.P = P
        self.rel = rel
        self.src = src
        self.mod = module_name(rel)
        self.imports = {}       # local name -> dotted target (module or object)
        self.mod_aliases = set()  # local names bound to modules
        self.classes = []
        self.funcs = []
        self.top = {}
        self.uses = {}
        self.pkg = self.mod if rel.endswith('__init__.py') else self.mod.rpartition('.')[0]
        self._collect_imports(tree)
        lower = lambda xs: {x.lower() for x in xs}
        self.sinks = {k.lower(): v for k, v in (P.get('sinks') or {}).items() if v}
        self.sink_methods = {k.lower(): v for k, v in (P.get('sink_methods') or {}).items() if v}
        self.sanitizers = lower(P.get('sanitizers') or [])
        self.san_methods = lower(P.get('sanitizer_methods') or [])
        self.kill = lower(P.get('kill_funcs') or [])
        self.guards = lower(P.get('guards') or [])
        self.guard_methods = lower(P.get('guard_methods') or [])
        self.guard_rx = re.compile(P['guard_regex'], re.I) if P.get('guard_regex') else None
        self.guard_attr_rx = re.compile(P['guard_attr_regex'], re.I) if P.get('guard_attr_regex') else None
        self.req_rx = re.compile(P['request_attr_regex']) if P.get('request_attr_regex') else None
        self.req_funcs = {k.lower(): v for k, v in (P.get('request_functions') or {}).items()}
        self.req_getters = lower(P.get('request_getters') or ['get', 'getlist', 'get_json', 'get_data', 'getvalue', 'getfirst', 'getall', 'json', 'body', 'form', 'query_params', 'path_params', 'stream', 'read'])
        self.req_casts = {k.lower(): v for k, v in (P.get('request_casts') or {}).items()}
        self.route_dec_rx = re.compile(P['route_decorator_regex']) if P.get('route_decorator_regex') else None
        self.view_param_rx = re.compile(P['view_param_regex']) if P.get('view_param_regex') else None
        self.no_taint_params = lower(P.get('untainted_params') or ['self', 'cls', 'request', 'req', 'db', 'session', 'background_tasks', 'response'])
        self.store_read = {k.lower(): v for k, v in (P.get('store_read') or {}).items()}
        self.store_write = {k.lower(): v for k, v in (P.get('store_write') or {}).items()}
        self.store_names = P.get('store_subscript_regex') and re.compile(P['store_subscript_regex'])
        self.sink_args = P.get('sink_args') or {}
        self.out_esc = lower(P.get('output_escapers') or [])
        self.new_sinks = {k.lower(): v for k, v in (P.get('new_sinks') or {}).items()}

    def _collect_imports(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    local = a.asname or a.name.split('.')[0]
                    self.imports[local] = a.name if a.asname else a.name.split('.')[0]
                    self.mod_aliases.add(local)
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ''
                if node.level:
                    pk = self.pkg.split('.') if self.pkg else []
                    pk = pk[:len(pk) - (node.level - 1)] if node.level > 1 else pk
                    base = '.'.join(pk + ([base] if base else []))
                for a in node.names:
                    if a.name == '*':
                        continue
                    self.imports[a.asname or a.name] = (base + '.' + a.name) if base else a.name

    def canon(self, name):
        """Dotted call name with its first part replaced through the imports."""
        if not name:
            return name
        first, _, rest = name.partition('.')
        if first in self.imports:
            return self.imports[first] + ('.' + rest if rest else '')
        return name

    def is_guard(self, name, method=False):
        ln = name.lower()
        short = ln.rsplit('.', 1)[-1]
        if (short in self.guard_methods) if method else (ln in self.guards or short in self.guards):
            return True
        return bool(self.guard_rx and self.guard_rx.search(short))


class FnWalker:
    """Facts and data flow for one function (or a module's top-level code)."""

    def __init__(self, cx, params, class_name=None, bound=None):
        self.cx = cx
        self.f = {}
        self.env = {}            # variable/property -> {origin: applied sanitisers}
        self.depth = 0           # control-flow nesting; assignments merge inside it
        self.occ = {}            # (call name, line) -> occurrence number
        self.ret = {}            # taint merged from return expressions
        self.class_name = class_name
        for i, p in enumerate(params):
            self.env[p] = {'P|' + str(i): []}
        for p, lab in (bound or {}).items():
            self.env.setdefault(p, {})['Q|' + lab] = []

    def add(self, k, row):
        self.f.setdefault(k, []).append(row)

    # ---------------------------------------------------------------- taint helpers
    @staticmethod
    def merge(t, u):
        """Keep only sanitisers common to every merged path for an origin."""
        for o, s in u.items():
            t[o] = [x for x in t[o] if x in s] if o in t else list(s)

    @staticmethod
    def san(t, label):
        return {o: (s if label in s or o.startswith('#') else s + [label]) for o, s in t.items()}

    @staticmethod
    def enc(t, keep_v=False):
        return [[o, s] for o, s in t.items() if keep_v or not o.startswith('V|')]

    def sink(self, cat, name, line, targs, keep_v=False, extra=''):
        allowed = self.cx.sink_args.get(cat)
        row = []
        for i, t in targs:
            if allowed is not None and i not in allowed:
                continue
            e = self.enc(t, keep_v)
            if e:
                row.append([i, e])
        if row:
            self.add('fl', [cat, name, line, row, extra])

    def callsite(self, name, line, targs):
        """Record argument taint and identify the call result for later linking."""
        k = self.occ[(name, line)] = self.occ.get((name, line), 0) + 1
        row = [[i, self.enc(t)] for i, t in targs if self.enc(t)]
        if row:
            self.add('ca', [name, line, k, row])
        return 'R|' + name + '|' + str(line) + '|' + str(k)

    # ---------------------------------------------------------------- expressions
    def request_source(self, node):
        """Label if node (an attribute chain) is request data, e.g. request.args / self.request.GET."""
        cx = self.cx
        d = dotted(node)
        if d is None or not cx.req_rx:
            return None
        if cx.req_rx.search(d):
            return re.sub(r'^self\.', '', d)
        return None

    def tx(self, node):
        """Return expression taint while collecting nested calls, sources and sinks."""
        cx = self.cx
        if node is None:
            return {}
        if isinstance(node, ast.Constant):
            return {}
        if isinstance(node, ast.Name):
            if node.id in self.env:
                return dict(self.env[node.id])
            if node.id in cx.imports or node.id[:1].isupper() or node.id in ('None', 'True', 'False'):
                return {}
            return {'V|' + node.id: []}
        if isinstance(node, ast.Attribute):
            lab = self.request_source(node)
            if lab:
                self.add('src', [lab, '', node.lineno])
                return {'Q|' + lab: []}
            d = dotted(node)
            if d and d in self.env:
                return dict(self.env[d])
            if cx.guard_attr_rx and cx.guard_attr_rx.search(node.attr):
                self.add('g', [d or node.attr, '', node.lineno])
                return {}
            if d and d.startswith('self.'):
                return {'V|' + d: []}
            if isinstance(node.value, ast.Call):
                return self.tx(node.value)
            return self.tx(node.value) if not (d and d.split('.')[0] in cx.mod_aliases) else {}
        if isinstance(node, ast.Subscript):
            base = self.tx(node.value)
            key = lit(node.slice) if isinstance(node.slice, ast.Constant) else None
            st = self.store_of(node.value)
            if st:
                self.f.setdefault('st', []).append([st, key or '*', node.lineno, 'r'])
                return {'S|' + st + '|' + (key or '*'): []}
            out = {}
            for o, s in base.items():
                if o.startswith('Q|') and key is not None and '[' not in o:
                    out[o + '[' + key + ']'] = s
                else:
                    out[o] = s
            self.tx(node.slice)
            return out
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, (ast.BinOp,)):
            t = {}
            left_lit = self.literal_text(node.left)
            self.merge(t, self.tx(node.left))
            r = self.tx(node.right)
            if isinstance(node.op, ast.Add) and r and left_lit and SQL_CLAUSE.search(left_lit):
                r['#' + SQL_CLAUSE.search(left_lit).group(1).upper()] = []
            if isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
                if SQL_CLAUSE.search(node.left.value.split('%')[0] if '%' in node.left.value else ''):
                    r['#' + SQL_CLAUSE.search(node.left.value.split('%')[0]).group(1).upper()] = []
            self.merge(t, r)
            return t
        if isinstance(node, ast.JoinedStr):
            t, before = {}, ''
            for v in node.values:
                if isinstance(v, ast.Constant):
                    before += str(v.value)
                elif isinstance(v, ast.FormattedValue):
                    vt = self.tx(v.value)
                    if vt and SQL_CLAUSE.search(before):
                        vt['#' + SQL_CLAUSE.search(before).group(1).upper()] = []
                    self.merge(t, vt)
                    before += 'x'
            return t
        if isinstance(node, (ast.BoolOp,)):
            t = {}
            for v in node.values:
                self.merge(t, self.tx(v))
            return t
        if isinstance(node, ast.IfExp):
            self.tx(node.test)
            t = self.tx(node.body)
            self.merge(t, self.tx(node.orelse))
            return t
        if isinstance(node, ast.Compare):
            self.tx(node.left)
            for c in node.comparators:
                self.tx(c)
            if any(isinstance(o, (ast.Eq, ast.NotEq)) for o in node.ops):
                txt = src_text(node, cx.src, 120)
                if TOKEN_RX.search(txt) and not re.search(r'\b(None|True|False)\b|==\s*(""|\'\'|0)\b', txt):
                    self.add('lc', [node.lineno, txt])
            return {}
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            t = {}
            for e in node.elts:
                self.merge(t, self.tx(e))
            return t
        if isinstance(node, ast.Dict):
            t = {}
            for k, v in zip(node.keys, node.values):
                self.tx(k)
                self.merge(t, self.tx(v))
            return t
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            for g in node.generators:
                it = self.tx(g.iter)
                self.bind(g.target, it, True)
            return self.tx(node.elt)
        if isinstance(node, ast.DictComp):
            for g in node.generators:
                self.bind(g.target, self.tx(g.iter), True)
            t = self.tx(node.key)
            self.merge(t, self.tx(node.value))
            return t
        if isinstance(node, (ast.Await, ast.Starred, ast.FormattedValue, ast.UnaryOp)):
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                self.tx(node.operand)
                return {}
            return self.tx(getattr(node, 'value', None) or getattr(node, 'operand', None))
        if isinstance(node, ast.NamedExpr):
            t = self.tx(node.value)
            self.bind(node.target, t, False)
            return t
        if isinstance(node, ast.Lambda):
            return {}
        return {}

    def literal_text(self, node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return (self.literal_text(node.left) or '') + 'x'
        if isinstance(node, ast.JoinedStr):
            return ''.join(str(v.value) if isinstance(v, ast.Constant) else 'x' for v in node.values)
        return None

    def store_of(self, node):
        d = dotted(node)
        if d and self.cx.store_names and self.cx.store_names.search(d):
            return d.split('.')[-1]
        return None

    def call(self, node):
        cx = self.cx
        fn = node.func
        line = node.lineno
        args = [(i, a) for i, a in enumerate(node.args)]
        for kw in node.keywords:
            idx = 0 if kw.arg in ('url', 'sql', 'query', 'cmd', 'args', 'command', 'path', 'file', 'filename', 'name', 'template', 'source', 'data', 'stream', 's', 'string', 'location', 'to', 'next', 'redirect_to', 'statement', 'text', 'expression') else 100 + len(args)
            if kw.arg is None:
                idx = 100 + len(args)
            args.append((idx, kw.value))
        kwnames = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        # method call on an object
        if isinstance(fn, ast.Attribute) and not (dotted(fn.value) or '').split('.')[0] in cx.mod_aliases:
            name = fn.attr
            lname = name.lower()
            recv = fn.value
            recv_d = dotted(recv) or ''
            # request getters: request.args.get('x'), request.get_json(), self.request.GET.get('x')
            lab = self.request_source(recv) if isinstance(recv, (ast.Attribute, ast.Name)) else None
            if lab is None and isinstance(recv, (ast.Name, ast.Attribute)) and cx.req_rx and cx.req_rx.search(recv_d + '.' + name):
                lab = re.sub(r'^self\.', '', recv_d + '.' + name)
                key = lit(node.args[0]) if node.args else None
                self.add('src', [lab, key or '', line])
                for _, a in args:
                    self.tx(a)
                out = {'Q|' + lab + ('[' + key + ']' if key else ''): []}
                cast = cx.req_casts.get(lname)
                return self.san(out, cast) if cast else out
            if lab is not None and lname in cx.req_getters:
                key = lit(node.args[0]) if node.args else None
                self.add('src', [lab, key or (name + '()'), line])
                for _, a in args:
                    self.tx(a)
                out = {'Q|' + lab + ('[' + key + ']' if key else ''): []}
                tk = kwnames.get('type')
                if isinstance(tk, ast.Name) and tk.id in ('int', 'float', 'bool'):
                    out = self.san(out, 'int cast')
                return out
            st = self.store_of(recv)
            if st and lname in ('get', 'pop', 'setdefault'):
                key = lit(node.args[0]) if node.args else None
                self.f.setdefault('st', []).append([st, key or '*', line, 'r'])
                return {'S|' + st + '|' + (key or '*'): []}
            rt = self.tx(recv)
            targs = [(i, self.tx(a)) for i, a in args]
            if lname in cx.san_methods:
                return self.san(targs[0][1] if targs else rt, '->' + lname)
            self.add('m', [name, recv_d.split('.')[-1] if recv_d else '?', line, self.recv_shape(recv),
                           (recv_d + '.' if recv_d else '') + name + '()'])
            if cx.is_guard(name, True):
                self.add('g', ['->' + name, ', '.join(src_text(a, cx.src, 60) for _, a in args), line])
            if lname in cx.sink_methods:
                cat, need = cx.sink_methods[lname]
                if not need or re.search(need, recv_d, re.I):
                    self.add('k', [cat, '->' + name, line, src_text(node, cx.src, 140)])
                    self.sink(cat, '->' + name, line, targs, cat == 'Raw SQL call')
            if lname in ('format', 'join', 'replace', 'strip', 'lower', 'upper', 'encode', 'decode', 'split', 'rstrip', 'lstrip', 'title', 'capitalize', 'removeprefix', 'removesuffix', 'copy', 'items', 'values', 'keys'):
                t = dict(rt)
                for _, a in targs:
                    self.merge(t, a)
                if lname == 'format' and isinstance(recv, ast.Constant) and isinstance(recv.value, str) and SQL_CLAUSE.search(recv.value.split('{')[0]):
                    t['#' + SQL_CLAUSE.search(recv.value.split('{')[0]).group(1).upper()] = []
                return t
            return {self.callsite('->' + name, line, targs): []}
        # plain / module-qualified call
        raw = dotted(fn)
        if raw is None:
            for _, a in args:
                self.tx(a)
            self.tx(fn)
            return {}
        canon = cx.canon(raw)
        cl = canon.lower()
        short = cl.rsplit('.', 1)[-1]
        if cl in cx.req_funcs or raw.lower() in cx.req_funcs:
            for _, a in args:
                self.tx(a)
            k = lit(node.args[0]) if node.args else None
            lab = cx.req_funcs.get(cl) or cx.req_funcs.get(raw.lower())
            self.add('src', [lab, k or '', line])
            return {'Q|' + lab + ('[' + k + ']' if k else ''): []}
        targs = [(i, self.tx(a)) for i, a in args]
        if short in ('len', 'isinstance', 'bool', 'hasattr', 'callable', 'id', 'type', 'issubclass', 'any', 'all') or cl in cx.kill:
            return {}
        if short in ('int', 'float', 'abs', 'round', 'uuid', 'decimal'):
            return self.san(targs[0][1], 'int cast') if targs else {}
        unq = '.' not in raw or raw.split('.')[0] not in cx.mod_aliases   # not qualified by a known module
        if cl in cx.sanitizers or (unq and short in cx.sanitizers):
            return self.san(targs[0][1] if targs else {}, cl if cl in cx.sanitizers else short)
        st = None
        if cl in cx.store_read:
            kind, ka = cx.store_read[cl]
            key = lit(node.args[ka]) if len(node.args) > ka else None
            self.f.setdefault('st', []).append([kind, key or '*', line, 'r'])
            return {'S|' + kind + '|' + (key or '*'): []}
        if cl in cx.store_write:
            kind, ka, va = cx.store_write[cl]
            key = lit(node.args[ka]) if len(node.args) > ka else None
            self.f.setdefault('st', []).append([kind, key or '*', line, 'w'])
            self.sink('Stored data write', kind + ':' + (key or '*'), line, [(0, dict(targs[va][1]))] if len(targs) > va else [])
        self.add('c', [raw if '.' not in raw or raw.split('.')[0] not in cx.mod_aliases else canon, line])
        if cx.is_guard(canon):
            self.add('g', [canon.rsplit('.', 1)[-1], ', '.join(src_text(a, cx.src, 60) for _, a in args), line])
        cat = cx.sinks.get(cl) or (cx.sinks.get(short) if unq and '.' not in cl else None) or cx.new_sinks.get(short)
        if cat:
            extra = ''
            sh = kwnames.get('shell')
            if isinstance(sh, ast.Constant) and sh.value is True:
                extra = 'shell=True'
            if cat == 'Deserialisation' and short == 'load' and 'yaml' in cl and 'Loader' in kwnames and 'Safe' in src_text(kwnames['Loader'], cx.src):
                cat = 'Deserialisation (safe loader)'
            self.add('k', [cat, canon, line, src_text(node, cx.src, 140)])
            self.sink(cat, canon, line, targs, cat == 'Raw SQL call', extra)
        return {self.callsite(canon if canon.split('.')[0] != raw.split('.')[0] or '.' in raw else raw, line, targs): []}

    def recv_shape(self, recv):
        """Encode a method receiver for the model's later type-resolution pass."""
        if isinstance(recv, ast.Name):
            return ['v', recv.id]
        if isinstance(recv, ast.Attribute) and isinstance(recv.value, ast.Name) and recv.value.id == 'self':
            return ['p', recv.attr]
        if isinstance(recv, ast.Attribute):
            props = []
            while isinstance(recv, ast.Attribute) and len(props) <= 6:
                props.insert(0, recv.attr)
                recv = recv.value
            if len(props) <= 6:
                return ['chain', self.recv_shape(recv), props]
        if isinstance(recv, ast.Call):
            d = dotted(recv.func)
            if d:
                if d == 'super':
                    return ['s', 'parent', '']
                if '.' in d:
                    base, _, m = d.rpartition('.')
                    if base.split('.')[0] in self.cx.mod_aliases:
                        return ['c', self.cx.canon(d)]
                    return ['vm', base.split('.')[-1], m]
                return ['c', d] if not d[:1].isupper() else ['n', d]
        return ['?']

    # ---------------------------------------------------------------- statements
    def bind(self, target, t, weak):
        """Assign taint; weak writes retain possible earlier values."""
        if isinstance(target, ast.Name):
            if weak and target.id in self.env:
                self.merge(self.env[target.id], t)
            else:
                self.env[target.id] = dict(t)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                self.bind(e, t, True)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, t, True)
        elif isinstance(target, ast.Attribute):
            d = dotted(target)
            if d:
                self.env[d] = dict(t)
            self.tx(target.value)
        elif isinstance(target, ast.Subscript):
            st = self.store_of(target.value)
            if st:
                key = lit(target.slice) if isinstance(target.slice, ast.Constant) else None
                self.f.setdefault('st', []).append([st, key or '*', target.lineno, 'w'])
                self.sink('Stored data write', st + ':' + (key or '*'), target.lineno, [(0, t)])
                return
            base = target.value
            while isinstance(base, ast.Subscript):
                base = base.value
            d = dotted(base)
            if d:
                self.env.setdefault(d, {})
                self.merge(self.env[d], t) if self.env[d] else self.env.__setitem__(d, dict(t))

    def assign_type_fact(self, target, value, line):
        if not isinstance(target, (ast.Name, ast.Attribute)):
            return
        lhs = dotted(target)
        if not lhs:
            return
        if isinstance(value, ast.Call):
            d = dotted(value.func)
            if d is None:
                return
            if isinstance(value.func, ast.Attribute) and isinstance(value.func.value, ast.Name) and value.func.value.id not in self.cx.mod_aliases:
                self.add('as', [lhs, 'vm', value.func.value.id, value.func.attr, line])
            else:
                c = self.cx.canon(d)
                self.add('as', [lhs, 'call', c.rsplit('.', 1)[-1] if c[:1].isupper() or c.rsplit('.', 1)[-1][:1].isupper() else c, '', line])
        elif isinstance(value, ast.Name):
            self.add('as', [lhs, 'var', value.id, '', line])

    def stmts(self, body):
        for st in body:
            self.stmt(st)

    def stmt(self, st):
        cx = self.cx
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return   # nested definitions are separate functions / classes
        if isinstance(st, ast.Assign):
            t = self.tx(st.value)
            for tg in st.targets:
                self.bind(tg, t, self.depth > 0)
                self.assign_type_fact(tg, st.value, st.lineno)
            return
        if isinstance(st, ast.AnnAssign):
            if st.value is not None:
                t = self.tx(st.value)
                self.bind(st.target, t, self.depth > 0)
                self.assign_type_fact(st.target, st.value, st.lineno)
            return
        if isinstance(st, ast.AugAssign):
            t = self.tx(st.value)
            self.bind(st.target, t, True)
            return
        if isinstance(st, ast.Return):
            self.merge(self.ret, self.tx(st.value)) if self.ret else self.ret.update(self.tx(st.value))
            return
        if isinstance(st, ast.Expr):
            self.tx(st.value)
            return
        if isinstance(st, (ast.For, ast.AsyncFor)):
            self.bind(st.target, self.tx(st.iter), True)
            self.depth += 1
            self.stmts(st.body)
            self.stmts(st.orelse)
            self.depth -= 1
            return
        if isinstance(st, (ast.While, ast.If)):
            self.tx(st.test)
            self.depth += 1
            self.stmts(st.body)
            self.stmts(st.orelse)
            self.depth -= 1
            return
        if isinstance(st, (ast.With, ast.AsyncWith)):
            for it in st.items:
                t = self.tx(it.context_expr)
                if it.optional_vars is not None:
                    self.bind(it.optional_vars, t, False)
            self.stmts(st.body)
            return
        if isinstance(st, ast.Try) or type(st).__name__ == 'TryStar':
            self.depth += 1
            self.stmts(st.body)
            for h in st.handlers:
                self.stmts(h.body)
            self.stmts(st.orelse)
            self.stmts(st.finalbody)
            self.depth -= 1
            return
        if type(st).__name__ == 'Match':
            self.tx(st.subject)
            self.depth += 1
            for c in st.cases:
                self.stmts(c.body)
            self.depth -= 1
            return
        if isinstance(st, ast.Raise):
            self.tx(st.exc)
            return
        if isinstance(st, ast.Assert):
            self.tx(st.test)
            return
        if isinstance(st, ast.Delete):
            return
        for ch in ast.iter_child_nodes(st):
            if isinstance(ch, ast.expr):
                self.tx(ch)

    def finish(self):
        if self.ret:
            self.f['ret'] = self.enc(self.ret)
        return self.f


def decorator_text(d, src):
    return src_text(d, src, 300)


def extract_file(rel, src, P):
    """Parse one file into declarations and function-level facts, or a parse error."""
    try:
        tree = ast.parse(src, filename=rel)
    except (SyntaxError, ValueError) as e:
        return {'p': rel, 'err': str(e)[:200]}
    cx = Ctx(P, rel, src, tree)
    rec = {'p': rel, 'n': src.count('\n') + 1, 'lang': 'py', 'ns': cx.mod, 'use': dict(cx.imports), 'cl': [], 'fn': []}

    def doc(node):
        try:
            d = ast.get_docstring(node) or ''
        except Exception:
            d = ''
        return d.strip().split('\n')[0][:200]

    def ann(a):
        return src_text(a, src, 80) if a is not None else ''

    def do_func(node, cls_name, qual):
        decs = [decorator_text(d, src) for d in node.decorator_list]
        params = [a.arg for a in node.args.posonlyargs + node.args.args] + ([node.args.vararg.arg] if node.args.vararg else []) + [a.arg for a in node.args.kwonlyargs] + ([node.args.kwarg.arg] if node.args.kwarg else [])
        is_static = any(re.match(r'(\w+\.)?staticmethod$', x) for x in decs)
        if cls_name and not is_static and params and params[0] in ('self', 'cls'):
            params = params[1:]
        pt = {}
        for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            if a.annotation is not None:
                pt[a.arg] = ann(a.annotation)
        bound = {}
        route = cx.route_dec_rx and any(cx.route_dec_rx.search(x) for x in decs)
        defaults = {}
        allargs = node.args.posonlyargs + node.args.args
        for a, dflt in zip(allargs[len(allargs) - len(node.args.defaults):], node.args.defaults):
            defaults[a.arg] = src_text(dflt, src, 80)
        for a, dflt in zip(node.args.kwonlyargs, node.args.kw_defaults):
            if dflt is not None:
                defaults[a.arg] = src_text(dflt, src, 80)
        for p, dv in defaults.items():
            if re.match(r'(\w+\.)?(Depends|Security)\(', dv):
                decs.append('param:' + p + '=' + dv)
        view_like = cx.view_param_rx and params and re.match(cx.view_param_rx, (([a.arg for a in node.args.posonlyargs + node.args.args] or [''])[0]))
        for p in params:
            dv = defaults.get(p, '')
            if p.lower() in cx.no_taint_params or re.match(r'(\w+\.)?(Depends|Security)\(', dv):
                continue
            ptxt = pt.get(p, '')
            if re.search(r'\b(Query|Path|Body|Form|File|UploadFile|Header|Cookie)\b', dv + ' ' + ptxt) or route or (view_like and p not in ('self', 'cls')):
                kind = (re.search(r'\b(Query|Path|Body|Form|File|UploadFile|Header|Cookie)\b', dv + ' ' + ptxt) or [None, 'param'])[1]
                bound[p] = kind.lower() + '[' + p + ']'
        w = FnWalker(cx, params, cls_name, bound)
        for x in decs:
            name = re.match(r'@?([\w.]+)', x)
            if name and (cx.is_guard(cx.canon(name.group(1))) or re.search(P.get('guard_decorator_regex') or r'$^', x)):
                w.add('g', [x[:120], '', node.lineno])
        w.stmts(node.body)
        f = w.finish()
        vis = ' '.join(v for v in ['static' if is_static else '', 'private' if node.name.startswith('_') and not node.name.startswith('__') else '', 'async' if isinstance(node, ast.AsyncFunctionDef) else ''] if v)
        rec['fn'].append({'n': node.name, 'c': cls_name or '', 'l': node.lineno, 'e': getattr(node, 'end_lineno', node.lineno), 'd': doc(node), 'v': '',
                          'pt': pt, 'rt': ann(node.returns), 'pn': params, 'ch': [], 'f': f, 'vis': vis, 'at': decs, 'q': qual})

    def walk_defs(body, cls_name, prefix):
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                do_func(st, cls_name, prefix + '.' + st.name)
                walk_defs([x for x in ast.walk(st) if x is not st and isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)) and _direct_child(st, x)], cls_name, prefix + '.' + st.name)
            elif isinstance(st, ast.ClassDef):
                bases = [cx.canon(dotted(b) or src_text(b, src, 60)) for b in st.bases]
                props = {}
                for x in st.body:
                    if isinstance(x, ast.AnnAssign) and isinstance(x.target, ast.Name):
                        props[x.target.id] = ann(x.annotation)
                decs = [decorator_text(d, src) for d in st.decorator_list]
                cattrs = decs + [src_text(x, src, 300) for x in st.body if isinstance(x, ast.Assign) and any(isinstance(t, ast.Name) and re.search(r'permission|authentication|throttle|login|required|http_method|queryset|serializer_class|lookup|csrf', t.id) for t in x.targets)]
                rec['cl'].append(['class', st.name, st.lineno, getattr(st, 'end_lineno', st.lineno), bases[0] if bases else '', bases[1:], [], [doc(st), ''], props, cattrs, prefix + '.' + st.name])
                walk_defs(st.body, st.name, prefix + '.' + st.name)

    walk_defs(tree.body, None, cx.mod)
    top = FnWalker(cx, [])
    top.stmts([s for s in tree.body])
    rec['top'] = top.finish()
    # imports of modules inside the project run their top-level code: record as includes
    incs = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                incs.append([a.name.replace('.', '/') + '.py', node.lineno, 0])
                incs.append([a.name.replace('.', '/') + '/__init__.py', node.lineno, 0])
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ''
            if node.level:
                pk = cx.pkg.split('.') if cx.pkg else []
                pk = pk[:len(pk) - (node.level - 1)] if node.level > 1 else pk
                base = '.'.join(pk + ([base] if base else []))
            if base:
                incs.append([base.replace('.', '/') + '.py', node.lineno, 0])
                incs.append([base.replace('.', '/') + '/__init__.py', node.lineno, 0])
    if incs:
        rec['top'].setdefault('pyimp', incs)
    return rec


def _direct_child(parent, node):
    """node is a def nested in parent without another def in between."""
    for ch in ast.iter_child_nodes(parent):
        if ch is node:
            return True
        if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if _direct_child(ch, node):
            return True
    return False


def extract(root, rels, P):
    out = []
    all_rel = set(rels)
    for rel in rels:
        try:
            with open(os.path.join(root, rel), encoding='utf-8', errors='replace') as h:
                src = h.read()
        except OSError as e:
            out.append({'p': rel, 'err': str(e)})
            continue
        r = extract_file(rel, src, P)
        if 'err' not in r:
            incs = r['top'].pop('pyimp', [])
            seen = set()
            rows = []
            for path, line, dyn in incs:
                # project-relative module path: try from the root, then from each parent folder of the file
                cands = [path] + ['/'.join(rel.split('/')[:k]) + '/' + path for k in range(rel.count('/'), 0, -1)]
                hit = next((c for c in cands if c in all_rel), None)
                if hit and hit not in seen and hit != rel:
                    seen.add(hit)
                    rows.append([hit, line, 0])
            if rows:
                r['top']['inc'] = rows
        out.append(r)
    return out
