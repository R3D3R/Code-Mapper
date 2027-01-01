"""C# / ASP.NET fact extractor: a lexer plus a structural parser (no compiler, nothing is run).

.cs files: namespaces (block and file-scoped), using directives and aliases, classes / structs / records /
interfaces with base types and attributes, methods, constructors, local functions and lambdas (attributed to
the enclosing method), fields and auto-properties (types for inference). Method bodies are analysed at token
level for calls, assignments, request sources, sinks, sanitisers, checks and data flow.
.cshtml / .razor / .aspx / .ascx / .master: Html.Raw / MarkupString / <%= %> output, request reads, and the
page's code-behind class (Inherits= / @model / @page) recorded for the framework module.
"""
import os
import re

KEYWORDS = {'if', 'else', 'for', 'foreach', 'while', 'do', 'switch', 'case', 'default', 'break', 'continue', 'return', 'throw', 'try', 'catch',
            'finally', 'using', 'lock', 'new', 'typeof', 'sizeof', 'nameof', 'is', 'as', 'in', 'out', 'ref', 'var', 'await', 'yield', 'goto',
            'checked', 'unchecked', 'fixed', 'unsafe', 'base', 'this', 'null', 'true', 'false', 'default', 'when', 'where', 'select', 'from',
            'let', 'orderby', 'group', 'into', 'join', 'on', 'equals', 'by', 'ascending', 'descending', 'stackalloc', 'with', 'not', 'and', 'or'}
MODIFIERS = {'public', 'private', 'protected', 'internal', 'static', 'virtual', 'override', 'abstract', 'sealed', 'async', 'extern', 'unsafe',
             'new', 'readonly', 'partial', 'const', 'volatile', 'required', 'file'}
TYPE_KW = {'class', 'struct', 'interface', 'record', 'enum'}
TOKEN_RX = re.compile(r'(hash|token|nonce|secret|signature|hmac|passw|apikey|api_key|cookie|otp|digest)', re.I)
SQL_CLAUSE = re.compile(r'\b(ORDER\s+BY|GROUP\s+BY|TOP|LIMIT|OFFSET|IN\s*\()\s*[\[\'"(]?\s*$', re.I)


class T:
    """Lexer token; holes holds token lists for interpolated-string expressions."""

    __slots__ = ('k', 'v', 'line', 'holes')

    def __init__(self, k, v, line, holes=None):
        self.k, self.v, self.line, self.holes = k, v, line, holes

    def __repr__(self):
        return '%s:%r' % (self.k, self.v)


def lex(src):
    """Tokens: id, num, str, chr, op. Interpolated strings keep their hole expressions (re-lexed)."""
    out = []
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        if c == '\n':
            line += 1
            i += 1
            continue
        if c in ' \t\r\f\v\ufeff':
            i += 1
            continue
        if src.startswith('//', i):
            j = src.find('\n', i)
            i = n if j < 0 else j
            continue
        if src.startswith('/*', i):
            j = src.find('*/', i + 2)
            j = n if j < 0 else j + 2
            line += src.count('\n', i, j)
            i = j
            continue
        if c == '#' and (not out or out[-1].line != line):
            j = src.find('\n', i)
            i = n if j < 0 else j
            continue
        # strings: raw """…""", verbatim @"…", interpolated $"…", $@"…", @$"…"
        m = re.match(r'(\$*)(@?)(\$*)("""+|")', src[i:i + 12]) if c in '$@"' else None
        if m and (m.group(4) or m.group(1) or m.group(3)):
            interp = bool(m.group(1) or m.group(3))
            verb = bool(m.group(2))
            q = m.group(4)
            j = i + len(m.group(0))
            start_line = line
            body, holes = [], []
            if len(q) >= 3:   # raw string literal
                k = src.find(q, j)
                k = n if k < 0 else k
                text = src[j:k]
                line += text.count('\n')
                i = k + len(q)
                if interp:
                    for hm in re.finditer(r'\{([^{}]+)\}', text):
                        holes.append(lex(hm.group(1)))
                out.append(T('str', re.sub(r'\{[^{}]*\}', 'x', text) if interp else text, start_line, holes))
                continue
            depth = 0
            hole = ''
            while j < n:
                ch = src[j]
                if ch == '\n':
                    line += 1
                if interp and depth == 0 and ch == '{':
                    if src.startswith('{{', j):
                        body.append('{')
                        j += 2
                        continue
                    depth = 1
                    hole = ''
                    j += 1
                    continue
                if interp and depth > 0:
                    if ch == '{':
                        depth += 1
                    elif ch == '}':
                        depth -= 1
                        if depth == 0:
                            holes.append(lex(re.split(r'(?<![:?]):(?!:)|,(?![^()]*\))', hole, 1)[0] if ':' in hole or ',' in hole else hole))
                            body.append('x')
                            j += 1
                            continue
                    elif ch == '"' and not verb:
                        k = j + 1
                        while k < n and src[k] != '"':
                            k += 2 if src[k] == '\\' else 1
                        hole += src[j:k + 1]
                        j = k + 1
                        continue
                    hole += ch
                    j += 1
                    continue
                if verb:
                    if ch == '"':
                        if src.startswith('""', j):
                            body.append('"')
                            j += 2
                            continue
                        j += 1
                        break
                else:
                    if ch == '\\':
                        body.append(src[j:j + 2])
                        j += 2
                        continue
                    if ch == '"':
                        j += 1
                        break
                    if ch == '\n':
                        break
                if interp and ch == '}' and src.startswith('}}', j):
                    body.append('}')
                    j += 2
                    continue
                body.append(ch)
                j += 1
            out.append(T('str', ''.join(body), start_line, holes))
            i = j
            continue
        if c == "'":
            j = i + 1
            while j < n and src[j] != "'" and src[j] != '\n':
                j += 2 if src[j] == '\\' else 1
            out.append(T('chr', src[i + 1:j], line))
            i = j + 1
            continue
        if c.isalpha() or c == '_' or (c == '@' and i + 1 < n and (src[i + 1].isalpha() or src[i + 1] == '_')):
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == '_'):
                j += 1
            out.append(T('id', src[i:j].lstrip('@'), line))
            i = j
            continue
        if c.isdigit() or (c == '.' and i + 1 < n and src[i + 1].isdigit()):
            m = re.match(r'0[xX][\da-fA-F_]+[uUlL]*|0[bB][01_]+[uUlL]*|[\d_]*\.?[\d_]+(?:[eE][+-]?\d+)?[fFdDmMuUlL]*', src[i:])
            j = i + max(1, len(m.group(0)))
            out.append(T('num', src[i:j], line))
            i = j
            continue
        for op in ('??=', '>>=', '<<=', '...', '?.', '??', '=>', '==', '!=', '<=', '>=', '&&', '||', '++', '--', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '::', '->'):
            if src.startswith(op, i):
                out.append(T('op', op, line))
                i += len(op)
                break
        else:
            out.append(T('op', c, line))
            i += 1
    return out


def match_brackets(toks):
    """Map each delimiter index to its partner for skipping nested token ranges."""
    M = {}
    st = []
    for i, t in enumerate(toks):
        if t.k == 'op' and t.v in '({[':
            st.append(i)
        elif t.k == 'op' and t.v in ')}]' and st:
            o = st.pop()
            M[o] = i
            M[i] = o
    return M


def text(toks, a, b, mx=160):
    s = ''
    prev = None
    for t in toks[a:b]:
        v = '"' + t.v + '"' if t.k == 'str' else ("'" + t.v + "'" if t.k == 'chr' else t.v)
        if prev is not None and re.match(r'\w', v) and re.search(r'\w$', prev):
            s += ' '
        s += v
        prev = v
        if len(s) > mx:
            return s[:mx] + '…'
    return s


def gen_close(toks, i):
    """Index after a <...> generic argument list starting at i (toks[i].v == '<'), or i if it is not one."""
    d = 0
    j = i
    while j < len(toks):
        t = toks[j]
        if t.k == 'op' and t.v == '<':
            d += 1
        elif t.k == 'op' and t.v == '>':
            d -= 1
            if d == 0:
                return j + 1
        elif t.k == 'op' and t.v == '>>':
            d -= 2
            if d <= 0:
                return j + 1
        elif not (t.k == 'id' or (t.k == 'op' and t.v in (',', '.', '?', '[', ']', '(', ')', '::'))):
            return i
        j += 1
    return i


class Profile:
    """Precompiled profile rules shared by source files and embedded view code."""

    def __init__(self, P):
        lo = lambda xs: {x.lower() for x in xs}
        self.P = P
        self.sinks = {k.lower(): v for k, v in (P.get('sinks') or {}).items() if v}
        self.sink_methods = {k.lower(): v for k, v in (P.get('sink_methods') or {}).items() if v}
        self.new_sinks = {k.lower(): v for k, v in (P.get('new_sinks') or {}).items() if v}
        self.sanitizers = lo(P.get('sanitizers') or [])
        self.san_methods = lo(P.get('sanitizer_methods') or [])
        self.kill = lo(P.get('kill_funcs') or [])
        self.guards = lo(P.get('guards') or [])
        self.guard_methods = lo(P.get('guard_methods') or [])
        self.guard_rx = re.compile(P['guard_regex']) if P.get('guard_regex') else None   # PascalCase names: case-sensitive
        self.req_rx = re.compile(P['request_member_regex'], re.I) if P.get('request_member_regex') else None
        self.bind_attr_rx = re.compile(P['request_param_attr_regex'], re.I) if P.get('request_param_attr_regex') else None
        self.sink_args = P.get('sink_args') or {}
        self.out_esc = lo(P.get('output_escapers') or [])
        self.store_rx = re.compile(P['store_member_regex'], re.I) if P.get('store_member_regex') else None
        self.ctrl_base_rx = re.compile(P.get('controller_base_regex') or r'(Controller|ControllerBase|ApiController|PageModel|Hub|Page|WebService|IHttpHandler)$')


class Body:
    """Token-level analysis of one method body (or a whole view)."""

    def __init__(self, pr, toks, M, params, bound, cls):
        self.pr, self.t, self.M = pr, toks, M
        self.f = {}
        self.env = {}            # variable/property -> {origin: applied sanitisers}
        self.ret = {}            # taint merged from return expressions
        self.occ = {}            # (call name, line) -> occurrence number
        self.cls = cls
        for i, p in enumerate(params):
            self.env[p] = {'P|' + str(i): []}
        for p, lab in bound.items():
            self.env.setdefault(p, {})['Q|' + lab] = []

    def add(self, k, row):
        self.f.setdefault(k, []).append(row)

    @staticmethod
    def merge(t, u):
        """Keep only sanitisers common to every merged path for an origin."""
        for o, s in u.items():
            t[o] = [x for x in t[o] if x in s] if o in t else list(s)

    @staticmethod
    def san(t, lab):
        return {o: (s if lab in s or o.startswith('#') else s + [lab]) for o, s in t.items()}

    @staticmethod
    def enc(t, keep=False):
        return [[o, s] for o, s in t.items() if keep or not o.startswith('V|')]

    def sink(self, cat, name, line, targs, keep=False, extra=''):
        allowed = self.pr.sink_args.get(cat)
        row = [[i, self.enc(t, keep)] for i, t in targs if (allowed is None or i in allowed) and self.enc(t, keep)]
        if row:
            self.add('fl', [cat, name, line, row, extra])

    def callsite(self, name, line, targs):
        """Record argument taint and identify the call result for later linking."""
        k = self.occ[(name, line)] = self.occ.get((name, line), 0) + 1
        row = [[i, self.enc(t)] for i, t in targs if self.enc(t)]
        if row:
            self.add('ca', [name, line, k, row])
        return 'R|' + name + '|' + str(line) + '|' + str(k)

    def args(self, o, c):
        """Argument ranges inside ( … ) at o..c."""
        out, s, j = [], o + 1, o + 1
        while j < c:
            t = self.t[j]
            if t.k == 'op' and t.v in '({[' and j in self.M:
                j = self.M[j] + 1
                continue
            if t.k == 'op' and t.v == ',':
                out.append((s, j))
                s = j + 1
            j += 1
        if s < c:
            out.append((s, c))
        # named arguments "name: value" -> value range
        res = []
        for a, b in out:
            if b - a >= 3 and self.t[a].k == 'id' and self.t[a + 1].k == 'op' and self.t[a + 1].v == ':':
                a += 2
            while a < b and self.t[a].k == 'id' and self.t[a].v in ('ref', 'out', 'in', 'params'):
                a += 1
            res.append((a, b))
        return res

    # ---------------------------------------------------------------- expressions
    def tx(self, a, b):
        """Propagate taint through expression tokens [a, b)."""
        t = {}
        lit = ''
        i = a
        cast = None
        while i < b:
            tk = self.t[i]
            if tk.k == 'str':
                if tk.holes:
                    for h in tk.holes:
                        sub = Body(self.pr, h, match_brackets(h), [], {}, self.cls)
                        sub.env = self.env
                        ht = sub.tx(0, len(h))
                        for k2, v2 in sub.f.items():
                            self.f.setdefault(k2, []).extend(v2)
                        if ht and SQL_CLAUSE.search(lit + tk.v.split('x')[0]):
                            ht['#' + SQL_CLAUSE.search(lit + tk.v.split('x')[0]).group(1).upper()] = []
                        self.merge(t, ht)
                lit += tk.v
                i += 1
                continue
            if tk.k in ('num', 'chr'):
                i += 1
                continue
            if tk.k == 'op' and tk.v == '(' and i in self.M:
                c = self.M[i]
                # cast: (int)x, (long)x
                if c == i + 2 and self.t[i + 1].k == 'id' and self.t[i + 1].v in ('int', 'long', 'short', 'byte', 'uint', 'ulong', 'double', 'float', 'decimal', 'bool', 'Guid'):
                    cast = 'int cast'
                    i = c + 1
                    continue
                inner = self.tx(i + 1, c)
                i = c + 1
                inner, i = self.chain_after(inner, i, b, text(self.t, a, i, 60))
                self.put(t, inner, cast, lit)
                cast, lit = None, ''
                continue
            if tk.k == 'op' and tk.v == '=>':
                # lambda body: analysed for facts, value does not flow
                self.tx(i + 1, b)
                break
            if tk.k == 'id' and tk.v == 'new':
                ot, i = self.new_expr(i, b)
                self.put(t, ot, cast, lit)
                cast, lit = None, ''
                continue
            if tk.k == 'id' and tk.v in ('typeof', 'nameof', 'sizeof', 'default') and i + 1 < b and self.t[i + 1].v == '(':
                i = self.M.get(i + 1, i + 1) + 1
                continue
            if tk.k == 'id' and tk.v not in KEYWORDS or (tk.k == 'id' and tk.v in ('this', 'base')):
                ot, i = self.operand(i, b)
                self.put(t, ot, cast, lit)
                cast, lit = None, ''
                continue
            if tk.k == 'op' and tk.v in ('==', '!='):
                w = text(self.t, max(a, i - 4), min(b, i + 5), 120)
                if TOKEN_RX.search(w) and not re.search(r'\b(null|true|false|0)\b', w):
                    self.add('lc', [tk.line, w])
            if tk.k == 'op' and tk.v in ('?', ':', '&&', '||', '==', '!=', '<', '>', '<=', '>=') and tk.v not in ('?',):
                pass
            i += 1
        return t

    def put(self, t, ot, cast, lit):
        if cast:
            ot = self.san(ot, cast)
        if ot and SQL_CLAUSE.search(lit):
            ot['#' + SQL_CLAUSE.search(lit).group(1).upper()] = []
        self.merge(t, ot)

    def new_expr(self, i, b):
        j = i + 1
        names = []
        while j < b and (self.t[j].k == 'id' or (self.t[j].k == 'op' and self.t[j].v == '.')):
            names.append(self.t[j].v)
            j += 1
        if j < b and self.t[j].v == '<':
            j = gen_close(self.t, j)
        cname = ''.join(names)
        ot = {}
        line = self.t[i].line
        if j < b and self.t[j].v == '(' and j in self.M:
            c = self.M[j]
            ar = self.args(j, c)
            targs = [(k, self.tx(x, y)) for k, (x, y) in enumerate(ar)]
            short = cname.split('.')[-1].lower()
            if short:
                self.add('n', [cname, line])
            cat = self.pr.new_sinks.get(short)
            if cat:
                self.add('k', [cat, 'new ' + cname, line, 'new ' + cname + '(' + text(self.t, j + 1, c, 110) + ')'])
                self.sink(cat, 'new ' + cname, line, targs, cat == 'Raw SQL call')
            if short in self.pr.sanitizers:
                ot = self.san(targs[0][1] if targs else {}, short)
            else:
                for _, x in targs:
                    self.merge(ot, x)
            j = c + 1
        if j < b and self.t[j].v == '{' and j in self.M:   # object / collection initialiser
            self.merge(ot, self.tx(j + 1, self.M[j]))
            j = self.M[j] + 1
        if j < b and self.t[j].v == '[' and j in self.M:
            j = self.M[j] + 1
        return self.chain_after(ot, j, b, 'new ' + cname)

    def operand(self, i, b):
        """Identifier chain starting at i: a.b.c(args)[x].d(...)."""
        tk = self.t
        start = i
        name = tk[i].v
        line = tk[i].line
        j = i + 1
        if j < b and tk[j].v == '<' and tk[j].k == 'op':
            g = gen_close(tk, j)
            if g > j and g < b and tk[g].v in ('(', '.'):
                j = g
        # plain call foo(...)
        if j < b and tk[j].v == '(' and j in self.M and name not in ('this', 'base'):
            c = self.M[j]
            ot = self.call(None, name, j, c, line, name)
            return self.chain_after(ot, c + 1, b, name + '()')
        # variable / type / namespace chain
        chain = [name]
        if name in self.env:
            t = dict(self.env[name])
        elif name in ('this', 'base'):
            t = {}
        elif name[:1].isupper():
            t = {}
        else:
            t = {'V|' + name: []}
        while j < b:
            if tk[j].k == 'op' and tk[j].v in ('.', '?.') and j + 1 < b and tk[j + 1].k == 'id':
                mname = tk[j + 1].v
                k = j + 2
                if k < b and tk[k].v == '<' and tk[k].k == 'op':
                    g = gen_close(tk, k)
                    if g > k and g < b and tk[g].v == '(':
                        k = g
                if k < b and tk[k].v == '(' and k in self.M:
                    c = self.M[k]
                    recv = '.'.join(chain)
                    t = self.call(t, mname, k, c, tk[j + 1].line, recv, chain)
                    chain = [recv + '.' + mname + '()']
                    j = c + 1
                    continue
                chain.append(mname)
                full = '.'.join(chain)
                if self.pr.req_rx and self.pr.req_rx.search(full) and not (k < b and tk[k].v in ('.', '?.') and self.pr.req_rx.search(full + '.' + (tk[k + 1].v if k + 1 < b else ''))):
                    key = None
                    if k < b and tk[k].v == '[' and k in self.M and self.M[k] == k + 2 and tk[k + 1].k == 'str':
                        key = tk[k + 1].v
                    lab = re.sub(r'^(this\.|HttpContext\.|Context\.|context\.|httpContext\.|base\.)+', '', full)
                    self.add('src', [lab, key or '', tk[j + 1].line])
                    t = {'Q|' + lab + ('[' + key + ']' if key else ''): []}
                elif self.pr.store_rx and self.pr.store_rx.search(full) and k < b and tk[k].v == '[':
                    key = tk[k + 1].v if self.M.get(k) == k + 2 and tk[k + 1].k == 'str' else '*'
                    self.f.setdefault('st', []).append([chain[-1].lower(), key, tk[j + 1].line, 'r'])
                    t = {'S|' + chain[-1].lower() + '|' + key: []}
                elif full in self.env:
                    t = dict(self.env[full])
                elif chain[0] == 'this' and len(chain) == 2:
                    t = {'V|this.' + mname: []}
                elif self.pr.guard_rx and self.pr.guard_rx.search(mname) and re.match(r'(Is|Has)', mname):
                    self.add('g', [full, '', tk[j + 1].line])
                    t = {}
                j = k
                continue
            if tk[j].v == '[' and j in self.M:
                c = self.M[j]
                key = tk[j + 1].v if c == j + 2 and tk[j + 1].k == 'str' else None
                full = '.'.join(chain)
                if self.pr.req_rx and self.pr.req_rx.search(full + '[]'):
                    lab = re.sub(r'^(this\.|HttpContext\.|Context\.|context\.)+', '', full)
                    if not any(o.startswith('Q|' + lab) for o in t):
                        self.add('src', [lab, key or '', tk[j].line])
                    t = {'Q|' + lab + ('[' + key + ']' if key else ''): []}
                else:
                    self.tx(j + 1, c)
                    nt = {}
                    for o, s in t.items():
                        nt[o + '[' + key + ']' if key and o.startswith('Q|') and '[' not in o else o] = s
                    t = nt
                j = c + 1
                continue
            if tk[j].v == '!' and tk[j].k == 'op' and j + 1 < b and tk[j + 1].v in ('.', '?.', '['):
                j += 1
                continue
            break
        return t, j

    def chain_after(self, t, j, b, recv):
        tk = self.t
        while j < b and tk[j].k == 'op' and tk[j].v in ('.', '?.') and j + 1 < b and tk[j + 1].k == 'id':
            mname = tk[j + 1].v
            k = j + 2
            if k < b and tk[k].v == '<':
                g = gen_close(tk, k)
                if g > k:
                    k = g
            if k < b and tk[k].v == '(' and k in self.M:
                c = self.M[k]
                t = self.call(t, mname, k, c, tk[j + 1].line, recv, [recv])
                recv = recv + '.' + mname + '()'
                j = c + 1
                continue
            j = k
        return t, j

    def call(self, recv_t, name, o, c, line, recv_text, chain=None):
        pr = self.pr
        ar = self.args(o, c)
        targs = [(k, self.tx(x, y)) for k, (x, y) in enumerate(ar)]
        ln = name.lower()
        full = (recv_text + '.' + name) if recv_t is not None else name
        short2 = (re.sub(r'\(\)$', '', recv_text.split('.')[-1]) + '.' + name).lower() if recv_t is not None else ln
        args_txt = text(self.t, o + 1, c, 110)
        # request getters: Request.Query.TryGetValue / Request.Form.Get / Request.ReadFormAsync / GetValue
        if recv_t is not None and pr.req_rx and pr.req_rx.search(recv_text + '.' + name + '()'):
            key = self.t[ar[0][0]].v if ar and self.t[ar[0][0]].k == 'str' and ar[0][1] == ar[0][0] + 1 else None
            lab = re.sub(r'^(this\.|HttpContext\.|Context\.|context\.)+', '', recv_text + '.' + name)
            self.add('src', [lab, key or '', line])
            return {'Q|' + lab + ('[' + key + ']' if key else ''): []}
        if ln in ('isnullorempty', 'isnullorwhitespace', 'equals', 'contains', 'startswith', 'endswith', 'any', 'count', 'exists', 'tryparse', 'isvalid', 'gethashcode', 'compareto') or short2 in pr.kill or ln in pr.kill:
            return {}
        if short2 in pr.sanitizers or ln in pr.sanitizers or full.lower() in pr.sanitizers:
            src = targs[0][1] if targs else (recv_t or {})
            return self.san(src, short2 if short2 in pr.sanitizers else ln)
        if recv_t is not None and ln in pr.san_methods:
            return self.san(targs[0][1] if targs else recv_t, '->' + ln)
        if ln in ('parse', 'toint32', 'toint64', 'toint16', 'todouble', 'todecimal', 'toboolean', 'tryparse') and recv_text.split('.')[-1] in ('int', 'long', 'short', 'Int32', 'Int64', 'Convert', 'Guid', 'double', 'decimal', 'bool', 'Boolean', 'DateTime', 'Uri'):
            return self.san(targs[0][1] if targs else {}, 'int cast')
        # guards
        if (recv_t is not None and ln in pr.guard_methods) or (recv_t is None and ln in pr.guards) or (pr.guard_rx and pr.guard_rx.search(name)):
            self.add('g', [(name if recv_t is None else '->' + name), args_txt[:90], line])
        # sinks
        cat = pr.sinks.get(short2) or pr.sinks.get(full.lower()) or (pr.sinks.get(ln) if recv_t is None else None)
        if cat is None and recv_t is not None and ln in pr.sink_methods:
            c2, need = pr.sink_methods[ln]
            if not need or re.search(need, recv_text, re.I):
                cat = c2
        if cat:
            self.add('k', [cat, full if recv_t is None else '->' + name, line, (recv_text + '.' if recv_t is not None else '') + name + '(' + args_txt + ')'])
            self.sink(cat, full if recv_t is None else '->' + name, line, targs if recv_t is None or cat not in ('Raw SQL call',) or targs else [(0, recv_t)], cat == 'Raw SQL call')
        # facts for the call graph
        if recv_t is None:
            self.add('c', [name, line])
            key = name
        else:
            first = (chain or [recv_text])[0]
            if first in ('this',) and len(chain or []) == 1:
                self.add('m', [name, 'this', line, ['?']])
            elif first == 'base' and len(chain or []) == 1:
                self.add('s', ['parent', name, line])
            elif re.match(r'^[A-Z][\w.]*$', recv_text) and recv_text not in self.env and len(chain or []) <= 3:
                self.add('s', [recv_text.split('.')[-1], name, line])
            else:
                rs = ['?']
                if chain and len(chain) == 1 and re.match(r'^\w+$', chain[0]):
                    rs = ['v', chain[0]]
                elif chain and len(chain) == 2 and chain[0] == 'this':
                    rs = ['p', chain[1]]
                elif chain and 2 <= len(chain) <= 7 and all(re.match(r'^\w+$', part) for part in chain):
                    rs = ['chain', ['v', chain[0]], chain[1:]]
                elif chain and len(chain) == 1 and chain[0].endswith('()'):
                    inner = chain[0][:-2]
                    if '.' in inner:
                        rb, _, rm = inner.rpartition('.')
                        rs = ['vm', rb.split('.')[-1], rm] if not rb[:1].isupper() else ['s', rb.split('.')[-1], rm]
                    else:
                        rs = ['c', inner]
                self.add('m', [name, recv_text.split('.')[-1], line, rs, recv_text + '.' + name + '()'])
            key = '->' + name
        if ln in ('tostring', 'trim', 'tolower', 'toupper', 'replace', 'substring', 'split', 'join', 'concat', 'format', 'append', 'appendformat', 'tolist', 'toarray', 'first', 'firstordefault', 'single', 'singleordefault', 'where', 'select', 'getvalueordefault', 'value', 'getawaiter', 'getresult', 'result', 'configureawait', 'trimstart', 'trimend', 'padleft', 'padright', 'normalize') or (recv_t is None and ln in ('string.format', 'string.concat')):
            out = dict(recv_t or {})
            for _, x in targs:
                self.merge(out, x)
            if ln == 'format' and ar and self.t[ar[0][0]].k == 'str' and SQL_CLAUSE.search(self.t[ar[0][0]].v.split('{')[0]):
                out['#' + SQL_CLAUSE.search(self.t[ar[0][0]].v.split('{')[0]).group(1).upper()] = []
            return out
        return {self.callsite(key, line, targs): []}

    # ---------------------------------------------------------------- statements
    def run(self, a, b):
        tk = self.t
        i = a
        depth = 0
        while i < b:
            t = tk[i]
            if t.k == 'op' and t.v == '{':
                depth += 1
                i += 1
                continue
            if t.k == 'op' and t.v == '}':
                depth -= 1
                i += 1
                continue
            if t.k == 'op' and t.v == ';':
                i += 1
                continue
            if t.k == 'id' and t.v == 'return':
                e = self.stmt_end(i + 1, b)
                self.merge(self.ret, self.tx(i + 1, e))
                i = e
                continue
            if t.k == 'id' and t.v in ('foreach',) and i + 1 < b and tk[i + 1].v == '(' and (i + 1) in self.M:
                c = self.M[i + 1]
                k = i + 2
                while k < c and not (tk[k].k == 'id' and tk[k].v == 'in'):
                    k += 1
                it = self.tx(k + 1, c)
                if k - 1 > i + 1 and tk[k - 1].k == 'id':
                    self.env.setdefault(tk[k - 1].v, {})
                    self.merge(self.env[tk[k - 1].v], it) if self.env[tk[k - 1].v] else self.env[tk[k - 1].v].update(it)
                i = c + 1
                continue
            if t.k == 'id' and t.v in ('if', 'while', 'switch', 'using', 'lock', 'for', 'catch', 'fixed') and i + 1 < b and tk[i + 1].v == '(' and (i + 1) in self.M:
                c = self.M[i + 1]
                if t.v in ('using',):
                    self.decl_or_assign(i + 2, c, depth + 1)
                else:
                    self.tx(i + 2, c)
                i = c + 1
                continue
            if t.k == 'id' and t.v in ('throw', 'yield', 'await', 'else', 'do', 'try', 'finally', 'case', 'default', 'goto', 'break', 'continue', 'unsafe', 'checked'):
                i += 1
                continue
            e = self.stmt_end(i, b)
            self.decl_or_assign(i, e, depth)
            i = e if e > i else i + 1

    def stmt_end(self, i, b):
        tk = self.t
        j = i
        while j < b:
            t = tk[j]
            if t.k == 'op' and t.v in '([' and j in self.M:
                j = self.M[j] + 1
                continue
            if t.k == 'op' and t.v == '{' and j in self.M:
                # lambda / initialiser body inside an expression statement
                prev = tk[j - 1] if j > i else None
                if prev is not None and (prev.v in ('=>', '=', ',', '(', 'new', 'return') or prev.k == 'id' and j > i + 1):
                    j = self.M[j] + 1
                    continue
                return j
            if t.k == 'op' and t.v in (';', '}'):
                return j
            j += 1
        return b

    def decl_or_assign(self, a, e, depth):
        tk = self.t
        # find a top-level assignment operator
        j = a
        eq = -1
        while j < e:
            t = tk[j]
            if t.k == 'op' and t.v in '([{' and j in self.M:
                j = self.M[j] + 1
                continue
            if t.k == 'op' and t.v in ('=', '+=', '??=', '-=', '|=', '&='):
                eq = j
                break
            if t.k == 'op' and t.v == '=>':
                break
            j += 1
        if eq < 0:
            self.tx(a, e)
            return
        lhs = [x for x in tk[a:eq]]
        rt = self.tx(eq + 1, e)
        weak = tk[eq].v != '=' or depth > 0
        # target name: last identifier chain before '='
        names = []
        k = eq - 1
        if k >= a and tk[k].v == ']' and k in self.M:
            k = self.M[k] - 1
            weak = True
        if k >= a and tk[k].k == 'id':
            names.insert(0, tk[k].v)
            k -= 1
            while k - 1 >= a and tk[k].k == 'op' and tk[k].v in ('.', '?.') and tk[k - 1].k == 'id':
                names.insert(0, tk[k - 1].v)
                names.insert(1, '.')
                k -= 2
        key = ''.join(names).replace('?.', '.')
        if not key or key in KEYWORDS:
            return
        if key.lower().endswith('.commandtext') or key.lower() == 'commandtext':
            self.add('k', ['Raw SQL call', 'CommandText', tk[eq].line, text(tk, a, e, 140)])
            self.sink('Raw SQL call', 'CommandText', tk[eq].line, [(0, rt)], True)
        if self.pr.store_rx and self.pr.store_rx.search(key) and tk[eq - 1].v == ']':
            self.f.setdefault('st', []).append([key.split('.')[-1].lower(), '*', tk[eq].line, 'w'])
            self.sink('Stored data write', key.split('.')[-1].lower() + ':*', tk[eq].line, [(0, rt)])
        if weak and key in self.env:
            self.merge(self.env[key], rt)
        else:
            self.env[key] = dict(rt)
        # declared type or new / call for type inference
        decl_type = ''
        if k >= a and tk[k].k == 'id' and tk[k].v not in ('var',) and tk[k].v[:1].isupper():
            decl_type = tk[k].v
        elif k >= a and tk[k].k == 'op' and tk[k].v == '>':
            m_ = k
            while m_ >= a and tk[m_].v != '<':
                m_ -= 1
            if m_ > a and tk[m_ - 1].k == 'id':
                decl_type = tk[m_ - 1].v
        lhs_name = ('this.' + key) if False else key
        if decl_type:
            self.add('as', [lhs_name, 'new', decl_type, '', tk[eq].line])
        elif eq + 1 < e and tk[eq + 1].k == 'id' and tk[eq + 1].v == 'new' and eq + 2 < e and tk[eq + 2].k == 'id':
            self.add('as', [lhs_name, 'new', tk[eq + 2].v, '', tk[eq].line])
        elif eq + 2 < e and tk[eq + 1].k == 'id' and tk[eq + 2].v == '(':
            self.add('as', [lhs_name, 'call', tk[eq + 1].v, '', tk[eq].line])
        elif eq + 4 < e and tk[eq + 1].k == 'id' and tk[eq + 2].v == '.' and tk[eq + 3].k == 'id' and tk[eq + 4].v == '(':
            if tk[eq + 1].v[:1].isupper():
                self.add('as', [lhs_name, 'static', tk[eq + 1].v, tk[eq + 3].v, tk[eq].line])
            else:
                self.add('as', [lhs_name, 'vm', tk[eq + 1].v, tk[eq + 3].v, tk[eq].line])

    def finish(self):
        if self.ret:
            self.f['ret'] = self.enc(self.ret)
        return self.f


def parse_params(toks, M, o, c):
    """[(name, type, attrs text)] for a parameter list ( … ) at o..c."""
    out = []
    s = o + 1
    parts = []
    j = o + 1
    while j < c:
        if toks[j].k == 'op' and toks[j].v in '([{<' and j in M:
            j = M[j] + 1
            continue
        if toks[j].k == 'op' and toks[j].v == '<':
            g = gen_close(toks, j)
            if g > j:
                j = g
                continue
        if toks[j].k == 'op' and toks[j].v == ',':
            parts.append((s, j))
            s = j + 1
        j += 1
    if s < c:
        parts.append((s, c))
    for a, b in parts:
        attrs = []
        while a < b and toks[a].v == '[' and a in M:
            attrs.append(text(toks, a + 1, M[a], 200))
            a = M[a] + 1
        eqi = next((k for k in range(a, b) if toks[k].k == 'op' and toks[k].v == '='), b)
        ids = [k for k in range(a, eqi) if toks[k].k == 'id' and toks[k].v not in ('this', 'ref', 'out', 'in', 'params', 'scoped')]
        if not ids:
            continue
        name = toks[ids[-1]].v
        typ = text(toks, ids[0], ids[-1], 80) if len(ids) > 1 else ''
        out.append((name, typ.replace(' ', ''), ' '.join(attrs)))
    return out


def extract_cs(rel, src, pr):
    """Find declarations and analyse their bodies without compiling the file."""
    toks = lex(src)
    M = match_brackets(toks)
    rec = {'p': rel, 'n': src.count('\n') + 1, 'lang': 'cs', 'ns': '', 'use': {}, 'cl': [], 'fn': []}
    usings = []
    top_facts = {}
    ns_stack = []   # (namespace, close index)
    type_stack = []  # (class row index, close index)
    file_ns = ''
    pending_attrs = []
    i, n = 0, len(toks)
    doc_lines = {}
    for mm in re.finditer(r'((?:[ \t]*///[^\n]*\n)+)', src):
        summ = re.search(r'<summary>\s*(.*?)\s*</summary>', re.sub(r'\s*///\s?', ' ', mm.group(1)), re.S)
        if summ:
            doc_lines[src.count('\n', 0, mm.end()) + 1] = re.sub(r'<[^>]+>', '', summ.group(1)).strip()[:200]

    def cur_ns():
        parts = [x[0] for x in ns_stack]
        return '.'.join([file_ns] + parts if file_ns else parts)

    def cur_type():
        return type_stack[-1][0] if type_stack else None

    while i < n:
        t = toks[i]
        while ns_stack and i > ns_stack[-1][1]:
            ns_stack.pop()
        while type_stack and i > type_stack[-1][1]:
            type_stack.pop()
        if t.k == 'id' and t.v == 'using' and not type_stack and i + 1 < n and toks[i + 1].v != '(':
            j = i + 1
            while j < n and toks[j].v != ';':
                j += 1
            body = text(toks, i + 1, j, 300).replace(' ', '')
            body = re.sub(r'^(global|static)', '', body)
            if '=' in body:
                al, _, tgt = body.partition('=')
                rec['use'][al.lower()] = tgt
            else:
                usings.append(body)
            i = j + 1
            continue
        if t.k == 'id' and t.v == 'namespace':
            j = i + 1
            while j < n and toks[j].v not in ('{', ';'):
                j += 1
            name = text(toks, i + 1, j, 300).replace(' ', '')
            if j < n and toks[j].v == ';':
                file_ns = name
                i = j + 1
            else:
                ns_stack.append((name, M.get(j, n)))
                i = j + 1
            continue
        if t.k == 'op' and t.v == '[' and i in M and (i == 0 or toks[i - 1].v in (';', '{', '}', ']') or toks[i - 1].k == 'id' and toks[i - 1].v in MODIFIERS):
            pending_attrs.append(text(toks, i + 1, M[i], 400))
            i = M[i] + 1
            continue
        if t.k == 'id' and t.v in TYPE_KW and i + 1 < n and toks[i + 1].k == 'id' and not (i > 0 and toks[i - 1].v in ('.', 'where', 'new')):
            kind = t.v
            j = i + 1
            if kind == 'record' and toks[j].v in ('class', 'struct'):
                j += 1
            name = toks[j].v
            j += 1
            if j < n and toks[j].v == '<':
                j = gen_close(toks, j)
            if j < n and toks[j].v == '(' and j in M:   # record primary constructor
                j = M[j] + 1
            bases = []
            if j < n and toks[j].v == ':':
                k = j + 1
                cur = k
                while k < n and toks[k].v not in ('{', ';', 'where'):
                    if toks[k].v == '<':
                        g = gen_close(toks, k)
                        if g > k:
                            k = g
                            continue
                    if toks[k].v == '(' and k in M:
                        k = M[k] + 1
                        continue
                    if toks[k].v == ',':
                        bases.append(text(toks, cur, k, 120).replace(' ', ''))
                        cur = k + 1
                    k += 1
                bases.append(text(toks, cur, k, 120).replace(' ', ''))
                j = k
            while j < n and toks[j].v not in ('{', ';'):
                j += 1
            close = M.get(j, j) if j < n and toks[j].v == '{' else j
            mods = []
            k = i - 1
            while k >= 0 and toks[k].k == 'id' and toks[k].v in MODIFIERS:
                mods.append(toks[k].v)
                k -= 1
            outer = cur_type()
            fq = '.'.join(x for x in [cur_ns(), (rec['cl'][outer][1] if outer is not None else '')] if x) + ('.' if (cur_ns() or outer is not None) else '') + name
            bases = [re.sub(r'<.*$', '', b) for b in bases if b]
            ext = ''
            impl = []
            for b in bases:
                short = b.split('.')[-1]
                if kind != 'interface' and not ext and not (re.match(r'^I[A-Z]', short) and len(short) > 2):
                    ext = b
                else:
                    impl.append(b)
            row = ['interface' if kind == 'interface' else ('enum' if kind == 'enum' else 'class'), name, t.line, toks[close].line if close < n else t.line,
                   ext, impl, [], [doc_lines.get(t.line, ''), ''], {}, pending_attrs + ([' '.join(reversed(mods))] if 'abstract' in mods else []), fq]
            rec['cl'].append(row)
            pending_attrs = []
            if j < n and toks[j].v == '{':
                type_stack.append((len(rec['cl']) - 1, close))
                i = j + 1
                if kind == 'enum':
                    i = close + 1
                continue
            i = j + 1
            continue
        # member declarations inside a type
        ti = cur_type()
        if ti is not None and t.k == 'id' and (t.v in MODIFIERS or t.v[:1].isupper() or t.v in ('void', 'int', 'string', 'bool', 'object', 'long', 'double', 'decimal', 'float', 'byte', 'char', 'dynamic', 'short', 'uint', 'ulong')):
            res = member(toks, M, i, n, rec, ti, pending_attrs, pr, doc_lines, cur_ns())
            if res is not None:
                pending_attrs = []
                i = res
                continue
        if not type_stack and t.k == 'id' and t.v in MODIFIERS and i + 1 < n and toks[i + 1].k == 'id' and (toks[i + 1].v in MODIFIERS or toks[i + 1].v in TYPE_KW):
            i += 1
            continue
        # top-level statements (Program.cs) or code outside members: analyse to the end of the statement
        if not type_stack:
            e = i
            while e < n and toks[e].v not in (';',):
                if toks[e].v in '({[' and e in M:
                    e = M[e] + 1
                    continue
                e += 1
            if e > i:
                body = Body(pr, toks, M, [], {}, None)
                body.decl_or_assign(i, e, 0)
                for k2, v2 in body.f.items():
                    top_facts.setdefault(k2, []).extend(v2)
            pending_attrs = []
            i = e + 1
            continue
        i += 1
    rec['ns'] = file_ns or (rec['cl'][0][10].rpartition('.')[0] if rec['cl'] else '')
    rec['use']['*'] = ';'.join(usings)
    rec['top'] = top_facts
    return rec


def member(toks, M, i, n, rec, ti, attrs, pr, doc_lines, ns):
    """Parse a method / constructor / property / field at i. Returns the index after it, or None."""
    cls = rec['cl'][ti]
    j = i
    mods = []
    while j < n and toks[j].k == 'id' and toks[j].v in MODIFIERS:
        mods.append(toks[j].v)
        j += 1
    if j >= n:
        return None
    if toks[j].k == 'id' and toks[j].v in TYPE_KW:
        return None
    if toks[j].k == 'id' and toks[j].v in ('event', 'delegate', 'operator', 'implicit', 'explicit'):
        k = j
        while k < n and toks[k].v not in (';', '{'):
            if toks[k].v == '(' and k in M:
                k = M[k]
            k += 1
        return (M.get(k, k) + 1) if k < n and toks[k].v == '{' else k + 1
    # constructor: Name(
    if toks[j].k == 'id' and toks[j].v == cls[1] and j + 1 < n and toks[j + 1].v == '(':
        name, typ, po = toks[j].v, '', j + 1
    elif toks[j].k == 'op' and toks[j].v == '~':
        return (M.get(j + 2, j + 2) + 1) if j + 2 < n else None
    else:
        # return / field type (with generics, arrays, nullables, tuples)
        k = j
        if toks[k].v == '(' and k in M:   # tuple type
            k = M[k] + 1
        else:
            while k < n and toks[k].k == 'id' and k + 1 < n and toks[k + 1].v == '.':
                k += 2
            if k >= n or toks[k].k != 'id':
                return None
            k += 1
        if k < n and toks[k].v == '<':
            g = gen_close(toks, k)
            if g == k:
                return None
            k = g
        while k < n and toks[k].v in ('?', '[', ']', '*'):
            k += 1
        typ = text(toks, j, k, 80).replace(' ', '')
        # explicit interface implementation: IFoo.Bar
        while k + 2 < n and toks[k].k == 'id' and toks[k + 1].v == '.':
            k += 2
        if k >= n or toks[k].k != 'id':
            return None
        name = toks[k].v
        po = k + 1
        if po < n and toks[po].v == '<':
            g = gen_close(toks, po)
            if g > po:
                po = g
        if po >= n:
            return None
        if toks[po].v in ('{', '=>') or (toks[po].v in (';', '=', ',')):
            # property / field
            props = cls[8]
            props[name] = typ
            if toks[po].v == '{' and po in M:
                close = M[po]
                # accessor bodies with code: analyse as a method "<name>.get/set"
                body_has_code = any(toks[x].v in ('{', '=>') for x in range(po + 1, close))
                if body_has_code:
                    add_fn(rec, ti, cls, name, toks, M, po, close, [], typ, mods, attrs, pr, doc_lines, ns, kind='property')
                end = close + 1
                if end < n and toks[end].v == '=':
                    while end < n and toks[end].v != ';':
                        end += 1
                    end += 1
                return end
            if toks[po].v == '=>':
                e = po
                while e < n and toks[e].v != ';':
                    if toks[e].v in '({[' and e in M:
                        e = M[e]
                    e += 1
                add_fn(rec, ti, cls, name, toks, M, po, e, [], typ, mods, attrs, pr, doc_lines, ns, kind='property')
                return e + 1
            e = po
            while e < n and toks[e].v != ';':
                if toks[e].v in '({[' and e in M:
                    e = M[e]
                e += 1
            return e + 1
        if toks[po].v != '(':
            return None
    if po not in M:
        return None
    pc = M[po]
    params = parse_params(toks, M, po, pc)
    k = pc + 1
    # constructor initialiser / generic constraints
    while k < n and toks[k].v not in ('{', ';', '=>'):
        if toks[k].v == '(' and k in M:
            k = M[k]
        k += 1
    if k >= n:
        return None
    if toks[k].v == ';':
        add_fn(rec, ti, cls, name, toks, M, k, k, params, typ, mods, attrs, pr, doc_lines, ns, line=toks[j].line)
        return k + 1
    if toks[k].v == '=>':
        e = k
        while e < n and toks[e].v != ';':
            if toks[e].v in '({[' and e in M:
                e = M[e]
            e += 1
        add_fn(rec, ti, cls, name, toks, M, k, e, params, typ, mods, attrs, pr, doc_lines, ns, line=toks[j].line, expr=True)
        return e + 1
    close = M.get(k, k)
    add_fn(rec, ti, cls, name, toks, M, k, close, params, typ, mods, attrs, pr, doc_lines, ns, line=toks[j].line)
    return close + 1


def add_fn(rec, ti, cls, name, toks, M, a, b, params, typ, mods, attrs, pr, doc_lines, ns, line=None, kind='method', expr=False):
    """Bind request parameters, analyse a member body, and append its fact record."""
    line = line or toks[a].line
    is_action = False
    bases = ' '.join([cls[4]] + cls[5])
    if 'public' in mods and 'static' not in mods and kind == 'method' and (pr.ctrl_base_rx.search(cls[1]) or pr.ctrl_base_rx.search(bases)) and not any(re.match(r'NonAction', x) for x in attrs):
        is_action = True
    bound = {}
    pnames = [p[0] for p in params]
    for pn_, pt_, pa in params:
        if (pr.bind_attr_rx and pr.bind_attr_rx.search(pa)) or (is_action and not re.match(r'(CancellationToken|HttpContext|ILogger|IFormatProvider)\b', pt_) and not re.search(r'FromServices', pa)):
            src = (re.search(r'From(Query|Body|Form|Route|Header)', pa) or [None, 'param'])[1].lower()
            bound[pn_] = src + '[' + pn_ + ']'
    body = Body(pr, toks, M, pnames, bound, cls[1])
    if expr:
        body.merge(body.ret, body.tx(a + 1, b))
    elif b > a:
        body.run(a + 1, b)
    f = body.finish()
    rec['fn'].append({'n': name if kind == 'method' else name + ('.get' if kind == 'property' else ''), 'c': cls[1], 'l': line, 'e': toks[b].line if b < len(toks) else line,
                      'd': doc_lines.get(line, ''), 'v': '', 'pt': {p[0]: p[1] for p in params if p[1]}, 'rt': typ, 'pn': pnames, 'ch': [], 'f': f,
                      'vis': ' '.join(mods), 'at': attrs + ['param:' + p[0] + ' ' + p[2] for p in params if p[2]]})


# ---------------------------------------------------------------- views (Razor, Web Forms)
RX_RAZOR_RAW = re.compile(r'@?Html\.Raw\(|\(MarkupString\)|new\s+MarkupString\(|@Html\.Raw')
RX_ASPX_OUT = re.compile(r'<%=(.*?)%>', re.S)
RX_ASPX_DIRECTIVE = re.compile(r'<%@\s*(Page|Control|Master|WebHandler|WebService|ServiceHost)\b([^%]*)%>', re.I)


def extract_view(rel, src, pr):
    rec = {'p': rel, 'n': src.count('\n') + 1, 'lang': 'cs', 'ns': '', 'use': {}, 'cl': [], 'fn': []}
    top = {}
    view = {}
    for mm in RX_ASPX_DIRECTIVE.finditer(src):
        attrs = dict((k.lower(), v) for k, v in re.findall(r'(\w+)\s*=\s*"([^"]*)"', mm.group(2)))
        view = {'kind': mm.group(1).lower(), 'inherits': attrs.get('inherits') or attrs.get('class') or attrs.get('service') or '', 'codebehind': attrs.get('codebehind') or attrs.get('codefile') or ''}
    mm = re.search(r'^@model\s+([\w.<>]+)', src, re.M)
    if mm:
        view['model'] = mm.group(1)
    mm = re.search(r'^@page\s*("([^"]*)")?', src, re.M)
    if mm:
        view['page'] = mm.group(2) or ''
    mm = re.search(r'^@inherits\s+([\w.<>]+)', src, re.M)
    if mm:
        view['inherits'] = mm.group(1)
    mm = re.search(r'^@attribute\s+\[(.*)\]', src, re.M)
    if mm:
        view['attribute'] = mm.group(1)
    for mm in RX_RAZOR_RAW.finditer(src):
        line = src.count('\n', 0, mm.start()) + 1
        seg = src[mm.start():src.find('\n', mm.start())][:150]
        top.setdefault('k', []).append(['Markup marked safe', 'Html.Raw' if 'Raw' in mm.group(0) else 'MarkupString', line, seg.strip()])
    for mm in RX_ASPX_OUT.finditer(src):
        line = src.count('\n', 0, mm.start()) + 1
        top.setdefault('k', []).append(['Output (unencoded <%= %>)', '<%=', line, ('<%=' + mm.group(1) + '%>')[:150]])
    if pr.req_rx:
        for mm in re.finditer(r'(?:Context\.)?Request(?:\.(?:Query|Form|QueryString|Params|Cookies|Headers|ServerVariables))?(?:\[\s*"([^"]*)"\s*\])?', src):
            if mm.group(0) in ('Request',):
                continue
            line = src.count('\n', 0, mm.start()) + 1
            top.setdefault('src', []).append([mm.group(0).split('[')[0], mm.group(1) or '', line])
    # code blocks (@{ … } / @code { … } / @functions { … } / <% … %> / <script runat=server>) analysed as one unit
    code = []
    for mm in re.finditer(r'@(?:code|functions)?\s*\{', src):
        start = mm.end()
        d, k = 1, start
        while k < len(src) and d:
            d += {'{': 1, '}': -1}.get(src[k], 0)
            k += 1
        code.append((src.count('\n', 0, start), src[start:k - 1]))
    for mm in re.finditer(r'<%(?![@=#:-])(.*?)%>', src, re.S):
        code.append((src.count('\n', 0, mm.start()), mm.group(1)))
    for ln0, chunk in code:
        toks = lex('\n' * ln0 + chunk)
        Mb = match_brackets(toks)
        b = Body(pr, toks, Mb, [], {}, None)
        b.run(0, len(toks))
        for k2, v2 in b.f.items():
            if k2 != 'ret':
                top.setdefault(k2, []).extend(v2)
    if view:
        top['view'] = [[view.get('kind', 'razor'), view.get('inherits', '') or view.get('model', ''), view.get('codebehind', ''), view.get('page', None) if 'page' in view else None, view.get('attribute', '')]]
    rec['top'] = top
    return rec


def extract(root, rels, P):
    pr = Profile(P)
    out = []
    for rel in rels:
        try:
            with open(os.path.join(root, rel), encoding='utf-8-sig', errors='replace') as h:
                src = h.read()
        except OSError as e:
            out.append({'p': rel, 'err': str(e)})
            continue
        try:
            if rel.lower().endswith('.cs'):
                out.append(extract_cs(rel, src, pr))
            else:
                out.append(extract_view(rel, src, pr))
        except RecursionError:
            out.append({'p': rel, 'err': 'too deeply nested'})
        except Exception as e:   # a lexer problem must not stop the whole map
            out.append({'p': rel, 'err': type(e).__name__ + ': ' + str(e)[:150]})
    return out
