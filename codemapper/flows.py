"""Inter-procedural data flow: request and stored data -> security-relevant calls (sinks).

Each extractor records, per function: sink calls with the taint of their arguments ('fl'), call sites with
argument taint ('ca') and the taint of returned values ('ret'). Taint origins:
  Q|<request source>   P|<parameter index>   S|<store kind>|<key>   R|<call>|<line>|<n> (a call result)
  V|<variable of unknown origin>   #<SQL clause built from a value>
each with the list of sanitisers applied. Here call results are linked to what the called function returns,
parameters are linked to the sinks they reach (through further calls and hooks), and every request/stored
source is followed to the sinks it reaches.
"""
import collections
from bisect import bisect_right
import re
import sys
import threading

from .includes import _php_code_views

FLOW_SKIP = {'Weak randomness', 'Weak hash', 'Session handling'}
CAP_CAT, CAP_ALL, CAP_FN = 25, 160, 400  # Reach caps per category/parameter, then output cap per reading function.


def tdict(enc):
    """Decode origin/sanitizer pairs into a map with immutable sanitizer sets."""
    return {o: frozenset(s) for o, s in enc}


def merge(t, u):
    """Keep only sanitizers present on every merged path from the same origin."""
    for o, s in u.items():
        t[o] = (t[o] & s) if o in t else s


class Flows:
    def __init__(self, m):
        self.m = m
        F = m.F
        self.FL = [list(m.FACTS[i].get('fl', [])) for i in range(len(F))]
        self.RET = [tdict(m.FACTS[i].get('ret', [])) for i in range(len(F))]
        self.CAIDX = []  # Per function: (call name, line, occurrence) -> argument index -> taint map.
        for i in range(len(F)):
            d = {}
            for name, line, k, args in m.FACTS[i].get('ca', []):
                d[(name, line, k)] = {idx: tdict(t) for idx, t in args}
            self.CAIDX.append(d)
        self.SITE_CALLEE = []  # Resolved targets by source line, excluding references and overrides.
        self.RESOLVED_SITES = {}
        self._php_order = {}
        self._php_source = None
        for u in range(len(F)):
            d = collections.defaultdict(set)
            for v, line, kind in m.CALL_SITES[u]:
                if kind == 'call' or (kind == 'probable' and m.lang(u) != 'c'):
                    d[line].add(v)
            self.SITE_CALLEE.append(d)
        self.OVR = []
        for u in range(len(F)):
            d = collections.defaultdict(list)
            for j in range(0, len(m.O[u]), 2):
                d[F[m.O[u][j]][0].lower()].append(m.O[u][j])
            self.OVR.append(d)
        # Hook calls keep their call shape and return semantics from the profile.
        self.HOOK_FNS = {}
        for lang, p in m.profiles.items():
            d = {}
            return_hooks = {name.lower().lstrip('\\') for name in p.get('flow_return_hooks') or []}
            for fn, kind in (p.get('hook_fire') or {}).items():
                key = fn.lower().lstrip('\\')
                d[('function', key)] = (kind, 0, key.endswith('ref_array'), key in return_hooks, '')
            for meth, spec in (p.get('hook_fire_methods') or {}).items():
                key = meth.lower()
                d[('method', key)] = (spec[0], int(spec[1]) if len(spec) > 1 else 0,
                                      False, '->' + key in return_hooks, spec[3] if len(spec) > 3 else '')
            self.HOOK_FNS[lang] = d
        self.HF_AT = [collections.defaultdict(list) for _ in F]
        for i in range(len(F)):
            for name, kind, line, *_ in m.FACTS[i].get('hf', []):
                self.HF_AT[i][line].append((name, kind))
        self.LANG = [m.lang(i) for i in range(len(F))]
        self.RETB, self.INPROG, self.EXPM = {}, set(), {}  # Return cache, active recursion, call-result cache.
        self.SINKS, self.SINK_ID = [], {}
        # Reach records: (sanitizers, hops, nextFid, callLine, nextParam, flags); flag bits: 1=override, 2=hook.
        self.REACH, self.RIN = {}, set()  # Parameter-to-sink summaries and their active recursion set.
        self.FLOWS = {}
        self._profile_mutation_flows()

    def _hook_names_at(self, u, line, kind):
        """Use a line's hook only when its name is unambiguous for this hook kind."""
        names = {name for name, row_kind in self.HF_AT[u].get(line, []) if row_kind == kind}
        return list(names) if len(names) == 1 else []

    def _hook_spec(self, u, name, line, occurrence):
        """Match a recorded hook fire to this call shape and method receiver."""
        if name.startswith('->'):
            shape, short = 'method', name[2:].lower()
        elif '::' not in name:
            shape, short = 'function', name.lower().lstrip('\\')
        else:
            return None
        spec = self.HOOK_FNS.get(self.LANG[u], {}).get((shape, short))
        if not spec or not any(kind == spec[0] for _, kind in self.HF_AT[u].get(line, [])):
            return None
        if shape == 'method':
            rows = [row for row in self.m.FACTS[u].get('m', [])
                    if row[0].lower() == short and row[2] == line]
            if self.LANG[u] == 'php':
                rows = self._php_method_order(u, short, line, rows)
            if rows is None or not 1 <= occurrence <= len(rows):
                return None
            receiver = rows[occurrence - 1][4] if len(rows[occurrence - 1]) > 4 else rows[occurrence - 1][1]
            if spec[4]:
                try:
                    if not re.search(spec[4], receiver, re.I):
                        return None
                except re.error:
                    return None
        return spec

    def _exact_hook_listeners(self, hook):
        """Keep inferred dynamic hook-name matches out of return-value flows."""
        hi = self.m.hidx.get(hook)
        return [] if hi is None else [row[1] for row in self.m.HOOKS[hi][3] if row[1] >= 0]

    def _profile_mutation_flows(self):
        """Report configured callback mutations as observations, not downstream sinks."""
        seen = set()
        for lang, profile in self.m.profiles.items():
            for hook, spec in (profile.get('flow_mutation_hooks') or {}).items():
                hi = self.m.hidx.get(hook)
                if hi is None or not isinstance(spec, dict):
                    continue
                param = spec.get('receiver_param')
                methods = spec.get('methods') or {}
                category = spec.get('category')
                if not isinstance(param, int) or param < 0 or not isinstance(methods, dict) or not category:
                    continue
                # Only callbacks registered to this exact hook are source-backed here.
                callbacks = set(self._exact_hook_listeners(hook))
                for u in callbacks:
                    if self.LANG[u] != lang or param >= len(self.m.PN[u]):
                        continue
                    receiver = self.m.PN[u][param]
                    for (name, line, occurrence), args in self.CAIDX[u].items():
                        if not name.startswith('->'):
                            continue
                        value_idx = methods.get(name[2:].lower())
                        if not isinstance(value_idx, int) or value_idx < 0 or value_idx not in args:
                            continue
                        rows = [row for row in self.m.FACTS[u].get('m', [])
                                if row[0].lower() == name[2:].lower() and row[2] == line]
                        if lang == 'php':
                            rows = self._php_method_order(u, name[2:], line, rows)
                        if rows is None or not 1 <= occurrence <= len(rows) or rows[occurrence - 1][1] != receiver:
                            continue
                        key = (u, line, occurrence, hook, category, name)
                        if key in seen:
                            continue
                        seen.add(key)
                        encoded = [[origin, sorted(sans)] for origin, sans in args[value_idx].items()]
                        self.FL[u].append([category, name, line, [[value_idx, encoded]], 'hook ' + hook])

    def _php_method_order(self, u, short, line, rows):
        """Align PHP method facts (start order) with taint calls (completion order)."""
        if len(rows) < 2:
            return rows
        fi = self.m.F[u][1]
        key = (fi, short.lower(), line)
        if key in self._php_order:
            order = self._php_order[key]
            return [rows[i] for i in order] if order is not None and len(order) == len(rows) else None
        if self._php_source is None or self._php_source[0] != fi:
            rel = self.m.files[fi][0]
            code, _ = _php_code_views(self.m.read(rel))
            newlines = [pos for pos, char in enumerate(code) if char == '\n']
            stack, closes = [], {}
            for pos, char in enumerate(code):
                if char == '(':
                    stack.append(pos)
                elif char == ')' and stack:
                    closes[stack.pop()] = pos
            self._php_source = (fi, code, newlines, closes)
        _, code, newlines, closes = self._php_source
        pattern = re.compile(r'(?:\?->|->)\s*(' + re.escape(short) + r')\s*\(', re.I)
        calls = [(match.end() - 1, match.start(1)) for match in pattern.finditer(code)
                 if bisect_right(newlines, match.start(1)) + 1 == line]
        if len(calls) != len(rows) or any(open_pos not in closes for open_pos, _ in calls):
            self._php_order[key] = None
            return None
        order = tuple(sorted(range(len(calls)), key=lambda i: closes[calls[i][0]]))
        self._php_order[key] = order
        return [rows[i] for i in order]

    def callees(self, u, name, line, occurrence):
        """Resolve one argument/return site without borrowing another call on the same line."""
        key = (u, name, line, occurrence)
        if key in self.RESOLVED_SITES:
            return self.RESOLVED_SITES[key]
        site = self.SITE_CALLEE[u].get(line, set())
        if not site:
            return []
        lang = self.LANG[u]
        short = name.split('::')[-1].lstrip('->').split('.')[-1]

        def matches(v):
            actual = self.m.F[v][0]
            if lang == 'py' and actual == '__init__':
                ci = self.m.F[v][4]
                return ci >= 0 and self.m.classes[ci][1] == short
            return actual == short if lang in ('c', 'py', 'cs') else actual.lower() == short.lower()

        candidates = []
        if name.startswith('->'):
            rows = [row for row in self.m.FACTS[u].get('m', [])
                    if row[2] == line and row[0].lower() == short.lower()]
            if lang == 'php':
                rows = self._php_method_order(u, short, line, rows)
            if rows is not None and 1 <= occurrence <= len(rows):
                row = rows[occurrence - 1]
                myc = self.m.F[u][4]
                typed = [myc] if row[1] in ('$this', 'self', 'this') and myc >= 0 else self.m.recv_types(u, row[3])
                candidates = [v for t in typed if (v := self.m.resolve_method(t, short)) is not None]
                if not candidates:
                    unique = self.m.meth_by[lang].get(short.lower(), [])
                    if lang in ('py', 'cs'):
                        unique = [v for v in unique if self.m.F[v][0] == short]
                    candidates = unique if len(unique) == 1 else []
        elif '::' in name:
            rows = [row for row in self.m.FACTS[u].get('s', [])
                    if row[2] == line and row[1].lower() == short.lower()]
            if 1 <= occurrence <= len(rows):
                cname = rows[occurrence - 1][0]
                myc = self.m.F[u][4]
                if cname.lower() in ('self', 'static'):
                    ci = myc
                elif cname.lower() == 'parent' and myc >= 0:
                    ci = self.m.PARENT[myc]
                else:
                    ci = self.m.class_index(cname, self.m.F[u][1])
                target = self.m.resolve_method(ci, short) if ci >= 0 else None
                candidates = [target] if target is not None else []
        else:
            candidates = self.m.functions_named(name, u)
            if not candidates and lang == 'py':
                ci = self.m.class_index(name, self.m.F[u][1])
                if ci >= 0:
                    target = self.m.resolve_method(ci, '__init__')
                    candidates = [target] if target is not None else []
        self.RESOLVED_SITES[key] = [v for v in candidates if v in site and matches(v)]
        return self.RESOLVED_SITES[key]

    def base_ret(self, v):
        """Expand a callee's return origins, breaking recursive call cycles."""
        if v in self.RETB:
            return self.RETB[v]
        if v in self.INPROG:
            return {}
        self.INPROG.add(v)
        r = self.expand(v, self.RET[v])
        self.INPROG.discard(v)
        self.RETB[v] = r
        return r

    def expand_R(self, u, o):
        """Substitute caller arguments into an encoded call-result origin."""
        key = (u, o)
        if key in self.EXPM:
            return self.EXPM[key]
        self.EXPM[key] = {}
        _, name, line, k = o.rsplit('|', 3)
        args = self.CAIDX[u].get((name, int(line), int(k)), {})
        hk = self._hook_spec(u, name, int(line), int(k))
        out = {}
        if hk and hk[0] == 'filter' and hk[3]:
            out = self.expand(u, args.get(hk[1] + 1, {}))
            for hook in self._hook_names_at(u, int(line), 'filter'):
                for v in self._exact_hook_listeners(hook):
                    for origin, sans in self.base_ret(v).items():
                        if origin.startswith('P|'):
                            param = int(origin[2:])
                            if hk[2] and param != 0:
                                continue
                            arg = hk[1] + 1 + (0 if hk[2] else param)
                            for source, passed_sans in self.expand(u, args.get(arg, {})).items():
                                merge(out, {source: sans | passed_sans})
                        else:
                            merge(out, {origin: sans})
        elif not hk:
            cs = self.callees(u, name, int(line), int(k))
            if cs:
                for v in cs[:4]:
                    for o2, s2 in self.base_ret(v).items():
                        if o2.startswith('P|'):
                            for x, s in self.expand(u, args.get(int(o2[2:]), {})).items():
                                merge(out, {x: s | s2})
                        else:
                            merge(out, {o2: s2})
            elif not name.startswith('->') and not self.m.functions_named(name, u):   # built-in: result follows its arguments
                for a in args.values():
                    merge(out, self.expand(u, a))
        self.EXPM[key] = out
        return out

    def expand(self, u, t):
        out = {}
        for o, s in t.items():
            if o[0] == 'R':
                for x, s2 in self.expand_R(u, o).items():
                    merge(out, {x: s2 | s})
            elif o[0] != 'V':
                merge(out, {o: s})
        return out

    def sink_id(self, u, line, cat, name, extra):
        k = (u, line, cat, name, extra)
        if k not in self.SINK_ID:
            self.SINK_ID[k] = len(self.SINKS)
            self.SINKS.append([u, line, cat, name, extra])
        return self.SINK_ID[k]

    @staticmethod
    def better(a, b):
        """Prefer non-override, less-sanitized, shorter witness paths."""
        return (a[5] & 1, len(a[0]), a[1]) < (b[5] & 1, len(b[0]), b[1])

    def add_reach(self, d, sid, val):
        if sid not in d or self.better(val, d[sid]):
            d[sid] = val

    def targets_of(self, u, name, line, occurrence):
        """(callee fid, arg index -> callee param index, how) for a call site."""
        ln = name.split('::')[-1].lstrip('->').lower()
        hk = self._hook_spec(u, name, line, occurrence)
        out = []
        hooks = self._hook_names_at(u, line, hk[0]) if hk else []
        if hk and (self.HF_AT[u].get(line) or not name.startswith('->')):
            ni = hk[1]
            for hn in hooks:
                for v in self.m.hook_listener_fids(hn):
                    if hk[2]:
                        out.append((v, (lambda i: 0 if i == 1 else None), 'hook ' + hn))
                    else:
                        out.append((v, (lambda i, ni=ni: i - ni - 1 if i > ni else None), 'hook ' + hn))
            return out
        for v in self.callees(u, name, line, occurrence):
            out.append((v, lambda i: i, ''))
        for v in self.OVR[u].get(ln.split('.')[-1], []):
            out.append((v, lambda i: i, 'override'))
        return out

    def reach(self, u):
        """Summarize which sinks each input parameter can reach."""
        if u in self.REACH:
            return self.REACH[u]
        if u in self.RIN:
            return {}
        self.RIN.add(u)
        out = collections.defaultdict(dict)
        for cat, name, line, args, extra in self.FL[u]:
            if cat in FLOW_SKIP:
                continue
            sid = self.sink_id(u, line, cat, name, extra)
            for idx, t in args:
                for o, s in self.expand(u, tdict(t)).items():
                    if o.startswith('P|'):
                        self.add_reach(out[int(o[2:])], sid, (s, 0, -1, 0, -1, 0))
        for (name, line, k), args in self.CAIDX[u].items():
            for v, pmap, how in self.targets_of(u, name, line, k):
                rv = self.reach(v)
                if not rv:
                    continue
                hf = 1 if how == 'override' else (2 if how else 0)
                for i, t in args.items():
                    pi = pmap(i)
                    if pi is None or pi not in rv:
                        continue
                    for o, s in self.expand(u, t).items():
                        if o.startswith('P|'):
                            for sid, (s2, h, _v, _l, _p, g) in rv[pi].items():
                                self.add_reach(out[int(o[2:])], sid, (s | s2, h + 1, v, line, pi, g | hf))
        final = {}
        for p, d in out.items():
            items = sorted(d.items(), key=lambda kv: (len(kv[1][0]), kv[1][1]))
            per, keep = collections.Counter(), {}
            for sid, val in items:
                c = self.SINKS[sid][2]
                if per[c] < CAP_CAT and len(keep) < CAP_ALL:
                    per[c] += 1
                    keep[sid] = val
            final[p] = keep
        self.RIN.discard(u)
        self.REACH[u] = final
        return final

    def run(self):
        F = self.m.F
        for u in range(len(F)):
            self.reach(u)
        for u in range(len(F)):
            for cat, name, line, args, extra in self.FL[u]:
                if cat in FLOW_SKIP:
                    continue
                sid = self.sink_id(u, line, cat, name, extra)
                for idx, t in args:
                    for o, s in self.expand(u, tdict(t)).items():
                        if o[0] in 'QS':
                            k = (o, u, sid)
                            val = (s, 0, -1, 0, -1, 0)
                            if k not in self.FLOWS or self.better(val, self.FLOWS[k]):
                                self.FLOWS[k] = val
            for (name, line, k2), args in self.CAIDX[u].items():
                for v, pmap, how in self.targets_of(u, name, line, k2):
                    rv = self.REACH.get(v) or {}
                    hf = 1 if how == 'override' else (2 if how else 0)
                    for i, t in args.items():
                        pi = pmap(i)
                        if pi is None or pi not in rv:
                            continue
                        for o, s in self.expand(u, t).items():
                            if o[0] not in 'QS':
                                continue
                            for sid, (s2, h, _v, _l, _p, g) in rv[pi].items():
                                k = (o, u, sid)
                                val = (s | s2, h + 1, v, line, pi, g | hf)
                                if k not in self.FLOWS or self.better(val, self.FLOWS[k]):
                                    self.FLOWS[k] = val

    def run_threaded(self):
        """Run recursive analysis on a larger worker stack, then package the results."""
        sys.setrecursionlimit(1000000)
        err = []

        def go():
            try:
                self.run()
            except Exception as e:   # surfaced in the caller
                err.append(e)
        for stack_mib in (64, 16, 4):
            threading.stack_size(stack_mib * 1024 * 1024)
            th = threading.Thread(target=go)
            try:
                th.start()
                break
            except RuntimeError:
                # Large maps can reach the address-space cap before reserving a worker stack.
                continue
        else:
            raise RuntimeError('Data-flow analysis could not reserve a worker stack.')
        th.join()
        if err:
            raise err[0]
        self.package()

    def package(self):
        """Cap reported flows and serialize their parameter-to-sink path witnesses."""
        self.SANS, self.SANS_ID = [], {}
        by_fn = collections.defaultdict(list)
        for (o, u, sid), val in self.FLOWS.items():
            by_fn[u].append((o, sid, val))
        self.FLOW_OUT = []  # [source, readerFid, sinkId, sanitizersId, nextFid, callLine, nextParam, hops, flags]
        self.dropped = 0
        for u, rows in by_fn.items():
            rows.sort(key=lambda r: (r[2][5] & 1, len(r[2][0]), r[2][1]))
            self.dropped += max(0, len(rows) - CAP_FN)
            for o, sid, (s, h, v, vl, vp, g) in rows[:CAP_FN]:
                self.FLOW_OUT.append([o[2:], u, sid, self.sans_id(s), v, vl, vp, h, g])
        need = set()
        for r in self.FLOW_OUT:
            if r[4] >= 0:
                need.add((r[4], r[6], r[2]))
        self.PS = {}  # Path details keyed by function ID, then parameter index.
        stack = list(need)
        done = set()
        self._walk(stack, done)

        self.PSUM = {}  # Compact parameter summaries for the viewer's function panels.
        for u, d in self.REACH.items():
            rows = []
            for p, sd in d.items():
                for sid, (s, h, v, vl, vp, g) in sd.items():
                    if self.SINKS[sid][2] not in ('URL builder',):
                        rows.append([p, sid, self.sans_id(s), v, vl, vp, h, g])
            if rows:
                rows.sort(key=lambda r: (r[7] & 1, len(self.SANS[r[2]]), r[6]))
                self.PSUM[str(u)] = rows[:60]
                for r in rows[:60]:
                    if r[3] >= 0:
                        stack.append((r[3], r[5], r[1]))
        self._walk(stack, done)

    def release_intermediates(self):
        """Keep shipped flow tables while dropping analysis caches before role processing."""
        for name in ('FL', 'RET', 'CAIDX', 'SITE_CALLEE', 'RESOLVED_SITES', '_php_order', '_php_source', 'OVR', 'HF_AT',
                     'RETB', 'INPROG', 'EXPM', 'REACH', 'RIN', 'FLOWS', 'SINK_ID', 'SANS_ID'):
            setattr(self, name, None)

    def _walk(self, stack, done):
        """Collect cached parameter-to-sink steps needed by the viewer."""
        while stack:
            v, p, sid = stack.pop()
            if (v, p, sid) in done:
                continue
            done.add((v, p, sid))
            ent = (self.REACH.get(v) or {}).get(p, {}).get(sid)
            if not ent:
                continue
            s, h, nv, nl, np_, g = ent
            self.PS.setdefault(str(v), {}).setdefault(str(p), []).append([sid, self.sans_id(s), nv, nl, np_])
            if nv >= 0:
                stack.append((nv, np_, sid))

    def sans_id(self, s):
        k = tuple(sorted(s))
        if k not in self.SANS_ID:
            self.SANS_ID[k] = len(self.SANS)
            self.SANS.append(list(k))
        return self.SANS_ID[k]
