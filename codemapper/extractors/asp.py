"""Classic ASP (VBScript) fact extractor: a case-insensitive lexer for <% %>, <%= %>, <script runat="server">,
#include directives, Sub / Function / Class / Property blocks and statements (nothing is run).

Facts follow codemapper.model: calls, request sources (Request, Request.Form/QueryString/Cookies/
ServerVariables), Session/Application data, sinks (conn.Execute, rs.Open, Response.Write / <%= %> with the
HTML context before it, Response.Redirect, Execute/Eval, WScript.Shell, FileSystemObject, ServerXMLHTTP ...),
sanitisers (Server.HTMLEncode, CInt …), checks and data flow.
"""
import os
import re

RX_INC = re.compile(r'<!--\s*#include\s+(file|virtual)\s*=\s*"([^"]+)"\s*-->', re.I)
RX_BLOCK = re.compile(r'<%(=|@)?(.*?)%>|<script\b[^>]*runat\s*=\s*["\']?server["\']?[^>]*>(.*?)</script>', re.I | re.S)
TOKEN_RX = re.compile(r'(hash|token|nonce|secret|signature|passw|pwd|apikey|cookie)', re.I)
SQL_CLAUSE = re.compile(r'\b(ORDER\s+BY|GROUP\s+BY|TOP|IN\s*\()\s*[\[\'"(]?\s*$', re.I)


def out_context(s):
    s = s[-400:]
    if re.search(r'<script\b[^>]*>(?:(?!</script).)*$', s, re.I | re.S):
        return 'JS'
    if re.search(r'<style\b[^>]*>(?:(?!</style).)*$', s, re.I | re.S):
        return 'CSS'
    if re.search(r'<[a-z][^<>]*\son\w+\s*=\s*["\']?[^"\'<>]*$', s, re.I | re.S):
        return 'JS attribute'
    if re.search(r'<[a-z][^<>]*\s(?:href|src|action|formaction|srcset|poster|data|cite|background)\s*=\s*["\']?[^"\'<>]*$', s, re.I | re.S):
        return 'URL attribute'
    if re.search(r'<[a-z][^<>]*\s[\w:.-]+\s*=\s*(["\'])[^"\'<>]*$', s, re.I | re.S):
        return 'attribute'
    if re.search(r'<[a-z][^<>]*\s[\w:.-]+\s*=\s*$', s, re.I | re.S):
        return 'unquoted attribute'
    if re.search(r'<[a-z][^<>]*$', s, re.I | re.S):
        return 'inside tag'
    return 'HTML'


def lex_line(s):
    """Tokens of one VBScript logical line: ('str', v) ('num', v) ('id', v) ('op', v)."""
    out, i, n = [], 0, len(s)
    while i < n:
        c = s[i]
        if c in ' \t\r':
            i += 1
            continue
        if c == "'":
            break
        if c == '"':
            j = i + 1
            buf = ''
            while j < n:
                if s[j] == '"':
                    if j + 1 < n and s[j + 1] == '"':
                        buf += '"'
                        j += 2
                        continue
                    break
                buf += s[j]
                j += 1
            out.append(('str', buf))
            i = j + 1
            continue
        if c.isdigit() or (c == '&' and i + 1 < n and s[i + 1] in 'hH' and i + 2 < n and s[i + 2].isalnum()):
            m = re.match(r'&[hH][0-9a-fA-F]+&?|\d+(\.\d+)?', s[i:])
            out.append(('num', m.group(0)))
            i += len(m.group(0))
            continue
        if c.isalpha() or c == '_' or c == '[':
            m = re.match(r'\[[^\]]+\]|[A-Za-z_]\w*', s[i:])
            w = m.group(0)
            if w.lower() == 'rem' and (not out):
                break
            out.append(('id', w))
            i += len(w)
            continue
        for op in ('<>', '<=', '>=', ':='):
            if s.startswith(op, i):
                out.append(('op', op))
                i += 2
                break
        else:
            out.append(('op', c))
            i += 1
    return out


class Prof:
    """Case-insensitive lookup tables for VBScript profile rules."""

    def __init__(self, P):
        lo = lambda xs: {x.lower() for x in xs}
        self.sinks = {k.lower(): v for k, v in (P.get('sinks') or {}).items() if v}
        self.sink_methods = {}
        for k, v in (P.get('sink_methods') or {}).items():
            if v:
                self.sink_methods[k.lower()] = v if isinstance(v[0], list) else [v]
        self.sanitizers = lo(P.get('sanitizers') or [])
        self.kill = lo(P.get('kill_funcs') or [])
        self.guards = lo(P.get('guards') or [])
        self.guard_rx = re.compile(P['guard_regex'], re.I) if P.get('guard_regex') else None
        self.out_esc = lo(P.get('output_escapers') or [])
        self.sink_args = P.get('sink_args') or {}
        self.new_sinks = {k.lower(): v for k, v in (P.get('new_sinks') or {}).items() if v}   # CreateObject("ProgID")


class Walker:
    """Collect facts and taint for one procedure or top-level code block."""

    def __init__(self, pr, params, known):
        self.pr = pr
        self.known = known       # lower-case names of Subs / Functions in the project
        self.f = {}
        self.env = {}            # variable -> {taint origin: applied sanitisers}
        self.ret = {}            # origins returned by assigning to the function name
        self.occ = {}            # (call name, line) -> occurrence number
        self.objs = {}           # variable -> ProgID from CreateObject
        self.fname = ''
        for i, p in enumerate(params):
            self.env[p.lower()] = {'P|' + str(i): []}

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
        """Record argument taint and return a distinct origin for this call result."""
        k = self.occ[(name, line)] = self.occ.get((name, line), 0) + 1
        row = [[i, self.enc(t)] for i, t in targs if self.enc(t)]
        if row:
            self.add('ca', [name, line, k, row])
        return 'R|' + name + '|' + str(line) + '|' + str(k)

    def split_args(self, toks, a, b):
        out, d, s = [], 0, a
        for j in range(a, b):
            t = toks[j]
            if t == ('op', '('):
                d += 1
            elif t == ('op', ')'):
                d -= 1
            elif t == ('op', ',') and d == 0:
                out.append((s, j))
                s = j + 1
        if s < b:
            out.append((s, b))
        return out

    def close_of(self, toks, o):
        d = 0
        for j in range(o, len(toks)):
            if toks[j] == ('op', '('):
                d += 1
            elif toks[j] == ('op', ')'):
                d -= 1
                if d == 0:
                    return j
        return len(toks)

    def tx(self, toks, a, b, line):
        """Propagate taint through tokens [a, b), recording calls along the way."""
        t = {}
        lit = ''
        i = a
        while i < b:
            k, v = toks[i]
            if k == 'str':
                lit += v
                i += 1
                continue
            if k == 'num' or (k == 'id' and v.lower() in ('and', 'or', 'not', 'mod', 'is', 'nothing', 'true', 'false', 'empty', 'null', 'new', 'xor', 'eqv', 'imp')):
                i += 1
                continue
            if k == 'op' and v == '(':
                c = self.close_of(toks, i)
                ot = self.tx(toks, i + 1, c, line)
                self.put(t, ot, lit)
                lit = ''
                i = c + 1
                continue
            if k == 'id':
                ot, i = self.operand(toks, i, b, line)
                self.put(t, ot, lit)
                lit = ''
                continue
            if k == 'op' and v in ('=', '<>') and i > a:
                w = ' '.join(x[1] for x in toks[max(a, i - 3):min(b, i + 4)])
                if TOKEN_RX.search(w):
                    self.add('lc', [line, w[:120]])
            i += 1
        return t

    def put(self, t, ot, lit):
        if ot and SQL_CLAUSE.search(lit):
            ot['#' + SQL_CLAUSE.search(lit).group(1).upper()] = []
        self.merge(t, ot)

    def operand(self, toks, i, b, line):
        """Dotted name, optionally called with (args): Request.Form("x"), Server.HTMLEncode(x), obj.Method(x), Func(x)."""
        parts = [toks[i][1]]
        j = i + 1
        while j + 1 < b and toks[j] == ('op', '.') and toks[j + 1][0] == 'id':
            parts.append(toks[j + 1][1])
            j += 2
        name = '.'.join(parts)
        ln = name.lower()
        args = []
        c = j - 1
        if j < b and toks[j] == ('op', '('):
            c = self.close_of(toks, j)
            args = self.split_args(toks, j + 1, c)
            j = c + 1
        # trailing .Item / .Value on a call result
        while j + 1 < b and toks[j] == ('op', '.') and toks[j + 1][0] == 'id':
            j += 2
            if j < b and toks[j] == ('op', '('):
                j = self.close_of(toks, j) + 1
        return self.value(name, ln, toks, args, line), j

    def value(self, name, ln, toks, args, line):
        pr = self.pr
        key = None
        if args and args[0][1] == args[0][0] + 1 and toks[args[0][0]][0] == 'str':
            key = toks[args[0][0]][1]
        # request data
        m = re.match(r'request(?:\.(querystring|form|cookies|servervariables|item|binaryread|totalbytes|clientcertificate))?$', ln)
        if m:
            lab = 'Request' + ('.' + {'querystring': 'QueryString', 'form': 'Form', 'cookies': 'Cookies', 'servervariables': 'ServerVariables', 'item': 'Item', 'binaryread': 'BinaryRead', 'totalbytes': 'TotalBytes', 'clientcertificate': 'ClientCertificate'}[m.group(1)] if m.group(1) else '')
            if lab == 'Request.TotalBytes':
                return {}
            self.add('src', [lab, key or '', line])
            return {'Q|' + lab + ('[' + key + ']' if key else ''): []}
        m = re.match(r'(session|application)(?:\.contents)?$', ln)
        if m:
            self.f.setdefault('st', []).append([m.group(1), key or '*', line, 'r'])
            return {'S|' + m.group(1) + '|' + (key or '*'): []}
        targs = [(k, self.tx(toks, a, b, line)) for k, (a, b) in enumerate(args)]
        short = ln.rsplit('.', 1)[-1]
        recv = ln.rsplit('.', 1)[0] if '.' in ln else ''
        if ln in pr.kill or short in ('isnumeric', 'isdate', 'isempty', 'isnull', 'isarray', 'isobject', 'len', 'instr', 'instrrev', 'ubound', 'lbound', 'vartype', 'typename', 'strcomp'):
            return {}
        if ln in pr.sanitizers or short in pr.sanitizers:
            return self.san(targs[0][1] if targs else {}, ln if ln in pr.sanitizers else short)
        if short == 'replace' and len(args) >= 3 and toks[args[1][0]][0] == 'str' and toks[args[1][0]][1] == "'":
            return self.san(targs[0][1], 'Replace quote')
        if short in ('createobject', 'server.createobject') or ln in ('createobject', 'server.createobject'):
            if key:
                self.last_progid = key.lower()
                cat = pr.new_sinks.get(key.lower())
                if cat:
                    self.add('k', [cat, 'CreateObject("' + key + '")', line, 'CreateObject("' + key + '")'])
            return {}
        if pr.guard_rx and (pr.guard_rx.search(short) or ln in pr.guards):
            self.add('g', [name, ' '.join(x[1] for x in toks[args[0][0]:args[-1][1]])[:90] if args else '', line])
        cat = pr.sinks.get(ln)
        if cat is None and recv:
            for c2, rx in pr.sink_methods.get(short, []):
                prog = self.objs.get(recv.split('.')[-1], '')
                if not rx or re.search(rx, recv, re.I) or (prog and re.search(rx, prog, re.I)):
                    cat = c2
                    break
        if cat:
            self.add('k', [cat, name, line, name + '(' + ' '.join(x[1] for x in toks[args[0][0]:args[-1][1]])[:110] + ')' if args else name])
            self.sink(cat, name, line, targs, cat == 'Raw SQL call')
        if recv and recv not in self.known:
            parts = recv.split('.')
            rs = ['v', recv] if len(parts) == 1 else ['?']
            if 2 <= len(parts) <= 7:
                rs = ['chain', ['v', parts[0]], parts[1:]]
            self.add('m', [name.rsplit('.', 1)[-1], recv, line, rs, name + '()'])
            key_name = '->' + name.rsplit('.', 1)[-1]
        else:
            if ln in self.env and not args:
                return dict(self.env[ln])
            if ln in self.known or args:
                self.add('c', [name, line])
            elif ln not in self.env:
                return {'V|' + ln: []}
            key_name = name
        if ln == self.fname:
            return {}
        if short in ('trim', 'ltrim', 'rtrim', 'lcase', 'ucase', 'left', 'right', 'mid', 'cstr', 'join', 'split', 'replace', 'escape', 'unescape'):
            out = {}
            for _, x in targs:
                self.merge(out, x)
            return out
        return {self.callsite(key_name, line, targs): []}

    def statement(self, toks, line, html_before=None):
        """One logical statement."""
        if not toks:
            return
        k0, v0 = toks[0]
        lv = v0.lower() if k0 == 'id' else v0
        if k0 == 'id' and lv in ('dim', 'redim', 'const', 'private', 'public', 'option', 'on', 'exit', 'end', 'next', 'loop', 'wend', 'else', 'case', 'select', 'with', 'randomize', 'erase', 'goto'):
            if lv in ('select', 'case') and len(toks) > 1:
                self.tx(toks, 1, len(toks), line)
            if lv == 'const' and ('op', '=') in toks:
                pass
            return
        if k0 == 'id' and lv in ('if', 'elseif', 'while', 'until', 'do'):
            end = next((j for j, t in enumerate(toks) if t[0] == 'id' and t[1].lower() == 'then'), len(toks))
            cond = toks[1:end]
            if any(t[0] == 'id' and t[1].lower() == 'session' for t in cond):
                self.add('g', ['Session(...) check', ' '.join(t[1] for t in cond)[:90], line])
            self.tx(toks, 1, end, line)
            rest = toks[end + 1:]
            if rest:   # single-line If … Then statement
                self.statement(rest, line)
            return
        if k0 == 'id' and lv == 'for':
            if len(toks) > 1 and toks[1][0] == 'id' and toks[1][1].lower() == 'each':
                inn = next((j for j, t in enumerate(toks) if t[0] == 'id' and t[1].lower() == 'in'), len(toks))
                it = self.tx(toks, inn + 1, len(toks), line)
                if inn > 2:
                    self.env[toks[2][1].lower()] = it
            else:
                self.tx(toks, 1, len(toks), line)
            return
        if k0 == 'id' and lv == 'call':
            toks = toks[1:]
            if not toks:
                return
            k0, v0 = toks[0]
            lv = v0.lower()
        if k0 == 'id' and lv == 'set':
            toks = toks[1:]
            if not toks:
                return
            k0, v0 = toks[0]
            lv = v0.lower()
        if k0 == 'id' and lv in ('execute', 'executeglobal') and len(toks) > 1 and toks[1] != ('op', '='):
            t = self.tx(toks, 1, len(toks), line)
            self.add('k', ['Code execution', v0, line, ' '.join(x[1] for x in toks)[:140]])
            self.sink('Code execution', v0, line, [(0, t)])
            return
        if k0 == 'op' and v0 == '=':   # <%= … %>
            t = self.tx(toks, 1, len(toks), line)
            self.output(t, line, html_before, '<%= ' + ' '.join(x[1] for x in toks[1:])[:60] + ' %>')
            return
        # assignment: name[.prop] = expr
        eq = next((j for j, t in enumerate(toks) if t == ('op', '=')), -1)
        if eq > 0 and all(t[0] == 'id' or t == ('op', '.') or t in (('op', '('), ('op', ')')) or t[0] in ('str', 'num') for t in toks[:eq]) and toks[0][0] == 'id':
            target = ''.join(t[1] for t in toks[:eq] if t[0] == 'id' or t == ('op', '.')).lower()
            if len(toks) > eq + 1 and toks[eq + 1][0] == 'id' and toks[eq + 1][1].lower() in ('createobject', 'server'):
                prog = next((t[1] for t in toks[eq + 1:] if t[0] == 'str'), '')
                if prog:
                    self.objs[target] = prog.lower()
            rt = self.tx(toks, eq + 1, len(toks), line)
            if target.startswith(('session', 'application')):
                key = next((t[1] for t in toks[1:eq] if t[0] == 'str'), '*')
                kind = 'session' if target.startswith('session') else 'application'
                self.f.setdefault('st', []).append([kind, key, line, 'w'])
                self.sink('Stored data write', kind + ':' + key, line, [(0, rt)])
                return
            if target.endswith('.commandtext'):
                self.add('k', ['Raw SQL call', 'CommandText', line, ' '.join(x[1] for x in toks)[:140]])
                self.sink('Raw SQL call', 'CommandText', line, [(0, rt)], True)
            if target.startswith('response.cookies'):
                self.add('k', ['Header / cookie output', 'Response.Cookies', line, ' '.join(x[1] for x in toks)[:140]])
            if target == self.fname:
                self.merge(self.ret, rt) if self.ret else self.ret.update(rt)
                return
            self.env[target] = rt
            return
        # Response.Write x  /  Sub call without parentheses:  Foo a, b
        name_toks = [toks[0][1]]
        j = 1
        while j + 1 < len(toks) and toks[j] == ('op', '.') and toks[j + 1][0] == 'id':
            name_toks.append(toks[j + 1][1])
            j += 2
        name = '.'.join(name_toks)
        ln = name.lower()
        if j < len(toks) and toks[j] != ('op', '('):
            args = self.split_args(toks, j, len(toks))
            if ln == 'response.write':
                t = self.tx(toks, j, len(toks), line)
                self.output(t, line, html_before, 'Response.Write ' + ' '.join(x[1] for x in toks[j:])[:60])
                return
            # treat "Foo a, b" like "Foo(a, b)"
            fake = toks[:j] + [('op', '(')] + toks[j:] + [('op', ')')]
            self.operand(fake, 0, len(fake), line)
            return
        if ln == 'response.write' and j < len(toks):
            c = self.close_of(toks, j)
            t = self.tx(toks, j + 1, c, line)
            self.output(t, line, html_before, 'Response.Write(' + ' '.join(x[1] for x in toks[j + 1:c])[:60] + ')')
            return
        self.tx(toks, 0, len(toks), line)

    def output(self, t, line, html_before, txt):
        ctx = out_context(html_before or '')
        un = [o for o, s in t.items() if not o.startswith('#') and not set(s) & self.pr.out_esc]
        if un:
            self.add('o', [line, ctx, un[:4], txt])
        self.sink('Output (echo/print)', 'Response.Write', line, [(0, t)], False, ctx)

    def finish(self):
        if self.ret:
            self.f['ret'] = self.enc(self.ret)
        return self.f


def logical_lines(code, base_line):
    """Split VBScript code into (line, statement tokens), handling ':' separators and '_' continuations."""
    out = []
    buf, start = '', None
    for k, raw in enumerate(code.split('\n')):
        ln = base_line + k
        s = raw.rstrip()
        if start is None:
            start = ln
        if s.endswith(' _') or s == '_':
            buf += s[:-1] + ' '
            continue
        buf += s
        toks = lex_line(buf)
        cur = []
        for t in toks:
            if t == ('op', ':'):
                if cur:
                    out.append((start, cur))
                cur = []
            else:
                cur.append(t)
        if cur:
            out.append((start, cur))
        buf, start = '', None
    return out


def extract_file(rel, src, pr, known):
    """Build one fact record from interleaved markup and server-side blocks."""
    rec = {'p': rel, 'n': src.count('\n') + 1, 'lang': 'asp', 'ns': '', 'use': {}, 'cl': [], 'fn': []}
    top = Walker(pr, [], known)
    stack = []    # [(kind, name, walker, start line, class)]
    cls_stack = []
    pos = 0
    html_buf = ''
    for m in RX_INC.finditer(src):
        top.add('inc', [('/' if m.group(1).lower() == 'virtual' else '') + m.group(2).replace('\\', '/'), src.count('\n', 0, m.start()) + 1, 0])
    blocks = []
    for m in RX_BLOCK.finditer(src):
        blocks.append((m.start(), m.end(), m.group(1), m.group(2) if m.group(3) is None else m.group(3), m.start(2) if m.group(3) is None else m.start(3)))
    if not blocks and rel.lower().endswith(('.inc', '.vbs')) and not re.search(r'<[a-z!]', src[:500], re.I):
        blocks = [(0, len(src), None, src, 0)]   # include file of pure code
    for st, en, kind, code, cstart in blocks:
        html_buf = (html_buf + src[pos:st])[-600:]
        pos = en
        if kind == '@':
            continue
        line0 = src.count('\n', 0, cstart) + 1
        if kind == '=':
            w = stack[-1][2] if stack else top
            w.statement([('op', '=')] + lex_line(code.replace('\n', ' ')), line0, html_buf)
            html_buf += 'x'
            continue
        for line, toks in logical_lines(code, line0):
            k0 = toks[0][1].lower() if toks[0][0] == 'id' else ''
            # block starts / ends
            mods = 0
            while mods < len(toks) and toks[mods][0] == 'id' and toks[mods][1].lower() in ('public', 'private', 'default'):
                mods += 1
            head = toks[mods][1].lower() if mods < len(toks) and toks[mods][0] == 'id' else ''
            if head == 'class' and mods + 1 < len(toks):
                cname = toks[mods + 1][1]
                rec['cl'].append(['class', cname, line, line, '', [], [], ['', ''], {}, [], cname])
                cls_stack.append(len(rec['cl']) - 1)
                continue
            if head in ('sub', 'function') or (head == 'property' and mods + 2 < len(toks)):
                nm_i = mods + (2 if head == 'property' else 1)
                if nm_i >= len(toks):
                    continue
                fname = toks[nm_i][1] + (('.' + toks[mods + 1][1].lower()) if head == 'property' else '')
                params = []
                if nm_i + 1 < len(toks) and toks[nm_i + 1] == ('op', '('):
                    for t in toks[nm_i + 2:]:
                        if t == ('op', ')'):
                            break
                        if t[0] == 'id' and t[1].lower() not in ('byval', 'byref', 'optional'):
                            params.append(t[1])
                w = Walker(pr, params, known)
                w.fname = toks[nm_i][1].lower()
                stack.append((head, fname, w, line, rec['cl'][cls_stack[-1]][1] if cls_stack else '', params, ' '.join(t[1].lower() for t in toks[:mods])))
                continue
            if k0 == 'end' and len(toks) > 1 and toks[1][0] == 'id':
                what = toks[1][1].lower()
                if what in ('sub', 'function', 'property') and stack:
                    head, fname, w, l0, cname, params, vis = stack.pop()
                    rec['fn'].append({'n': fname, 'c': cname, 'l': l0, 'e': line, 'd': '', 'v': '', 'pt': {}, 'rt': '', 'pn': params, 'ch': [], 'f': w.finish(), 'vis': vis})
                    continue
                if what == 'class' and cls_stack:
                    rec['cl'][cls_stack.pop()][3] = line
                    continue
            w = stack[-1][2] if stack else top
            try:
                w.statement(toks, line, html_buf)
            except RecursionError:
                pass
    while stack:
        head, fname, w, l0, cname, params, vis = stack.pop()
        rec['fn'].append({'n': fname, 'c': cname, 'l': l0, 'e': rec['n'], 'd': '', 'v': '', 'pt': {}, 'rt': '', 'pn': params, 'ch': [], 'f': w.finish(), 'vis': vis})
    rec['top'] = top.finish()
    return rec


def extract(root, rels, P):
    """Read selected files and collect procedure names before analysing bare calls."""
    pr = Prof(P)
    srcs = {}
    for rel in rels:
        try:
            with open(os.path.join(root, rel), encoding='utf-8', errors='replace') as h:
                srcs[rel] = h.read()
        except OSError:
            srcs[rel] = None
    known = set()
    for s in srcs.values():
        for m in re.finditer(r'^\s*(?:(?:public|private)\s+)?(?:sub|function)\s+(\w+)', s or '', re.I | re.M):
            known.add(m.group(1).lower())
    out = []
    for rel, s in srcs.items():
        if s is None:
            out.append({'p': rel, 'err': 'unreadable'})
            continue
        try:
            out.append(extract_file(rel, s, pr, known))
        except Exception as e:
            out.append({'p': rel, 'err': type(e).__name__ + ': ' + str(e)[:150]})
    return out
