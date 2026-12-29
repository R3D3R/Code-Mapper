"""Flask / Quart: @app.route and @bp.route / @bp.get (Flask 2) handlers, Blueprint url_prefix (from Blueprint(...)
and register_blueprint(...)), add_url_rule() with functions and MethodView classes."""
import ast

from . import _pycommon as PY
from ._pyroutes import _live_nodes, _name, _literal, scoped_routes


def entries(B):
    m = B.m
    pre, _, active = scoped_routes(B, 'flask')
    n = PY.decorator_routes(B, 'Flask', pre, active_functions=active)
    uncertain_registrations = 0
    for f in PY.files(B):
        src = B.read(f[0])
        fi = B.fidx[f[0]]
        try:
            tree = ast.parse(src)
        except (SyntaxError, ValueError, RecursionError):
            continue
        for call in _live_nodes(tree):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr == 'add_url_rule' and call.args):
                continue
            if (call.lineno, call.col_offset) not in getattr(B, '_py_route_calls', {}).get(fi, set()):
                uncertain_registrations += 1
                continue
            var, path = _name(call.func.value), _literal(call.args[0])
            view_arg = next((kw.value for kw in call.keywords if kw.arg == 'view_func'),
                            call.args[2] if len(call.args) > 2 else None)
            view = (_name(view_arg.func.value) if isinstance(view_arg, ast.Call)
                    and isinstance(view_arg.func, ast.Attribute) and view_arg.func.attr == 'as_view'
                    else _name(view_arg))
            if not var or path is None or not view:
                continue
            mid = ast.get_source_segment(src, call) or ''
            ln = call.lineno
            prefix = pre.get((fi, var))
            if prefix is False:
                continue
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
    if uncertain_registrations:
        B.notes.append(f'Flask: {uncertain_registrations} add_url_rule calls occur outside definitely invoked module code; their route availability is unknown.')
    B.notes.append('Flask: routes come from @<app|blueprint>.route/get/post… decorators and add_url_rule(); literal Blueprint prefixes follow module imports and registrations. Custom constructor defaults and dynamic or multiple mounts may remain unresolved. Access level comes from view decorators; app-wide before_request checks are not applied.')
