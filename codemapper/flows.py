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
import sys
import threading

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
        self.FL = [m.FACTS[i].get('fl', []) for i in range(len(F))]
        self.RET = [tdict(m.FACTS[i].get('ret', [])) for i in range(len(F))]
        self.CAIDX = []  # Per function: (call name, line, occurrence) -> argument index -> taint map.
        for i in range(len(F)):
            d = {}
            for name, line, k, args in m.FACTS[i].get('ca', []):
                d[(name, line, k)] = {idx: tdict(t) for idx, t in args}
            self.CAIDX.append(d)
        self.CALLEE = []
        for u in range(len(F)):
            d = collections.defaultdict(list)
            # Alternative C definitions need build/link information before forming a flow.
            edges = (m.C[u],) if m.lang(u) == 'c' else (m.C[u], m.Q[u])
            for lst in edges:
                for j in range(0, len(lst), 2):
                    v = lst[j]
                    name = F[v][0] if m.lang(u) == 'c' else F[v][0].lower()
                    if v not in d[name]:
                        d[name].append(v)
            self.CALLEE.append(d)
        self.OVR = []
        for u in range(len(F)):
            d = collections.defaultdict(list)
            for j in range(0, len(m.O[u]), 2):
                d[F[m.O[u][j]][0].lower()].append(m.O[u][j])
            self.OVR.append(d)
        # hook-firing calls per language: name -> (kind, index of the hook-name argument, ref-array style)
        self.HOOK_FNS = {}
        for lang, p in m.profiles.items():
            d = {}
            for fn, kind in (p.get('hook_fire') or {}).items():
                d[fn.lower()] = (kind, 0, fn.lower().endswith('ref_array'))
            for meth, spec in (p.get('hook_fire_methods') or {}).items():
                d[meth.lower()] = (spec[0], int(spec[1]) if len(spec) > 1 else 0, False)
            self.HOOK_FNS[lang] = d
        self.HF_AT = [collections.defaultdict(list) for _ in F]
        for i in range(len(F)):
            for name, kind, line, *_ in m.FACTS[i].get('hf', []):
                self.HF_AT[i][line].append(name)
        self.LANG = [m.lang(i) for i in range(len(F))]
        self.RETB, self.INPROG, self.EXPM = {}, set(), {}  # Return cache, active recursion, call-result cache.
        self.SINKS, self.SINK_ID = [], {}
        # Reach records: (sanitizers, hops, nextFid, callLine, nextParam, flags); flag bits: 1=override, 2=hook.
        self.REACH, self.RIN = {}, set()  # Parameter-to-sink summaries and their active recursion set.
        self.FLOWS = {}

    def callees(self, u, name):
        n = name.split('::')[-1].lstrip('->').split('.')[-1]
        if self.LANG[u] != 'c':
            n = n.lower()
        return self.CALLEE[u].get(n, [])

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
        ln = name.split('::')[-1].lstrip('->').lower()
        hk = self.HOOK_FNS.get(self.LANG[u], {}).get(ln)
        out = {}
        if hk and hk[0] == 'filter':
            out = self.expand(u, args.get(hk[1] + 1, {}))
        else:
            cs = self.callees(u, name)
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

    def targets_of(self, u, name, line):
        """(callee fid, arg index -> callee param index, how) for a call site."""
        ln = name.split('::')[-1].lstrip('->').lower()
        hk = self.HOOK_FNS.get(self.LANG[u], {}).get(ln)
        out = []
        if hk and (self.HF_AT[u].get(line) or not name.startswith('->')):
            ni = hk[1]
            for hn in self.HF_AT[u].get(line, []):
                for v in self.m.hook_listener_fids(hn):
                    if hk[2]:
                        out.append((v, (lambda i: 0 if i == 1 else None), 'hook ' + hn))
                    else:
                        out.append((v, (lambda i, ni=ni: i - ni - 1 if i > ni else None), 'hook ' + hn))
            return out
        for v in self.callees(u, name):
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
            for v, pmap, how in self.targets_of(u, name, line):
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
                for v, pmap, how in self.targets_of(u, name, line):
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
        threading.stack_size(512 * 1024 * 1024)
        err = []

        def go():
            try:
                self.run()
            except Exception as e:   # surfaced in the caller
                err.append(e)
        th = threading.Thread(target=go)
        th.start()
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
