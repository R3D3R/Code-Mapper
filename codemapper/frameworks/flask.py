"""Flask / Quart: @app.route and @bp.route / @bp.get (Flask 2) handlers, Blueprint url_prefix (from Blueprint(...)
and register_blueprint(...)), add_url_rule() with functions and MethodView classes."""
import re

from . import _pycommon as PY


def _prefixes(B):
    """Map blueprint variable names to their declared or registered URL prefixes."""
    out = {}
    for f in PY.files(B):
        src = B.read(f[0])
        for mm in re.finditer(r'''(\w+)\s*=\s*(?:\w+\.)?Blueprint\(([^)]*)\)''', src):
            p = re.search(r'''url_prefix\s*=\s*['"]([^'"]*)['"]''', mm.group(2))
            out.setdefault(mm.group(1), p.group(1) if p else '')
        for mm in re.finditer(r'''register_blueprint\(\s*([\w.]+)([^)]*)\)''', src):
            p = re.search(r'''url_prefix\s*=\s*['"]([^'"]*)['"]''', mm.group(2))
            if p:
                out[mm.group(1).split('.')[-1]] = p.group(1)
    return out


def entries(B):
    m = B.m
    pre = _prefixes(B)
    n = PY.decorator_routes(B, 'Flask', pre)
    for f in PY.files(B):
        src = B.read(f[0])
        fi = B.fidx[f[0]]
        for mm in re.finditer(r'''(\w+)\.add_url_rule\(\s*['"]([^'"]+)['"]([^\n]*?)view_func\s*=\s*([\w.]+?)(?:\.as_view\([^)]*\))?\s*[,)]''', src):
            var, path, mid, view = mm.groups()
            ln = src[:mm.start()].count('\n') + 1
            full = PY.joinp(pre.get(var, ''), path)
            qual = m.file_use.get(fi, {}).get(view.split('.')[0].lower(), '')
            qual = (qual + view[len(view.split('.')[0]):]) if qual else (m.file_ns.get(fi, '') + '.' + view)
            kind, idx = PY.fn_in_module(B, qual)
            targets = []
            if kind == 'f':
                targets = [(idx, 'GET')]
            elif kind == 'c':
                for verb in ('get', 'post', 'put', 'patch', 'delete', 'dispatch_request'):
                    t = PY.resolve_method(B, idx, verb)
                    if t is not None:
                        targets.append((t, verb.upper() if verb != 'dispatch_request' else 'ANY'))
            for t, verb in targets or [(-1, 'ANY')]:
                decs = m.ATTRS[t] if t >= 0 else []
                ci = m.F[t][4] if t >= 0 else -1
                lvl, gate = PY.access_level(B, decs + ((m.classes[ci][10] or []) if ci >= 0 else []), mid)
                B.add_entry('Flask route', full, t, view, lvl, gate_text=gate, owner=m.top_of.get(fi, -1), line=ln, method=verb,
                            note=('Access: ' + gate) if gate else 'No authentication decorator found on this view; check before_request hooks.',
                            route={'path': full, 'methods': verb, 'controller': view, 'file': f[0], 'line': ln})
            n += 1
    if n:
        B.routes_declared.add('py')
    B.notes.append('Flask: routes come from @<app|blueprint>.route/get/post… decorators and add_url_rule(); Blueprint url_prefix values are applied. Access level comes from decorators on the view (login_required, roles_required …); app-wide before_request checks are not applied.')
