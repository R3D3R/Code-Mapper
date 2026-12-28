"""Flask / Quart: @app.route and @bp.route / @bp.get (Flask 2) handlers, Blueprint url_prefix (from Blueprint(...)
and register_blueprint(...)), add_url_rule() with functions and MethodView classes."""
import re

from . import _pycommon as PY
from ._pyroutes import scoped_routes


def _prefixes(B):
    """Prefixes follow module bindings, including imported blueprint aliases."""
    return scoped_routes(B, 'flask')[0]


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
            prefix = pre.get((fi, var))
            full = PY.joinp(prefix, path)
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
                note = ('Access: ' + gate) if gate else 'No authentication decorator found on this view; check before_request hooks.'
                if prefix is None:
                    note += ' URL prefix unresolved; path shows the declared suffix only.'
                B.add_entry('Flask route', full, t, view, lvl, gate_text=gate, owner=m.top_of.get(fi, -1), line=ln, method=verb,
                            note=note,
                            route={'path': full, 'methods': verb, 'controller': view, 'file': f[0], 'line': ln})
            n += 1
    if n:
        B.routes_declared.add('py')
    B.notes.append('Flask: routes come from @<app|blueprint>.route/get/post… decorators and add_url_rule(); literal Blueprint prefixes follow module imports and registrations. Custom constructor defaults and dynamic or multiple mounts may remain unresolved. Access level comes from view decorators; app-wide before_request checks are not applied.')
