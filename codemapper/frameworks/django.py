"""Django and Django REST framework.

Routes: urls.py urlpatterns (path, re_path, url) followed through include() with their prefixes; function
views, class-based views (as_view -> get/post/... methods), admin.site.urls, DRF routers (register ->
viewset actions and @action methods). Access: login/permission decorators (also when wrapped in urls.py),
LoginRequiredMixin / PermissionRequiredMixin / UserPassesTestMixin bases, DRF permission_classes (on the
view or as REST_FRAMEWORK DEFAULT_PERMISSION_CLASSES in settings), csrf_exempt.
"""
import ast
import re

from . import _pycommon as PY

CBV_METHODS = ('get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'dispatch')
VIEWSET_ACTIONS = (('list', 'GET', ''), ('create', 'POST', ''), ('retrieve', 'GET', '{pk}/'), ('update', 'PUT', '{pk}/'), ('partial_update', 'PATCH', '{pk}/'), ('destroy', 'DELETE', '{pk}/'))


def _default_perms(B):
    """Return default DRF permissions and the settings file that declared them."""
    for f in PY.files(B):
        if re.search(r'settings', B.local_path(f[0], 'py')):
            s = B.read(f[0])
            mm = re.search(r"DEFAULT_PERMISSION_CLASSES['\"]\s*:\s*[\[(]([^\])]*)", s)
            if mm:
                return ' '.join(re.findall(r"['\"]([\w.]+)['\"]", mm.group(1))), f[0]
    return '', ''


def _class_access(B, ci, default_perm):
    """Combine inherited access hints with DRF defaults when none are declared."""
    m = B.m
    ancestors = PY.class_and_ancestors(B, ci)
    txt = ' '.join(m.classes[c][10] and ' '.join(m.classes[c][10]) or '' for c in ancestors)
    bases = ' '.join([m.classes[c][5] for c in ancestors] + [' '.join(m.classes[c][6]) for c in ancestors])
    if 'permission_classes' not in txt and re.search(r'(APIView|ViewSet|GenericAPIView)', bases + ' ' + m.classes[ci][1]):
        txt += ' ' + default_perm
    return txt + ' ' + bases


def entries(B):
    m = B.m
    default_perm, settings_file = _default_perms(B)
    seen_files = set()  # (file ID, URL prefix): one URLconf may be mounted more than once.
    count = [0]  # Mutable total shared by the nested route helpers.

    def add(path, fid, verb, text, decs_extra, lvl_hint=None, csrf=False, owner_fi=None, line=0, kind='Django route', cls=-1):
        decs = (m.ATTRS[fid] if fid >= 0 else []) + decs_extra
        ci = m.F[fid][4] if fid >= 0 else cls
        ctext = _class_access(B, ci, default_perm) if ci >= 0 else ''
        if fid >= 0 and ci < 0 and any('api_view' in d for d in decs) and not any('permission_classes' in d for d in decs):
            ctext += ' ' + default_perm
        lvl, gate = PY.access_level(B, decs, ctext)
        if lvl_hint:
            lvl, gate = lvl_hint
        note = ('Access: ' + gate) if gate else 'No login/permission decorator, mixin or permission class found; check middleware.'
        if csrf or any('csrf_exempt' in d for d in decs):
            note += ' CSRF protection is switched off (csrf_exempt).'
        B.add_entry(kind, path, fid, text, lvl, gate_text=gate, owner=m.top_of.get(owner_fi, -1) if owner_fi is not None else -1, line=line, method=verb, note=note,
                    route={'path': path, 'methods': verb, 'controller': text, 'file': B.files[owner_fi][0] if owner_fi is not None else '', 'line': line})
        count[0] += 1

    def resolve(expr, fi):
        """AST view expression in urls file fi -> list of (fid, verb, text, extra decorators)."""
        wraps = []
        while isinstance(expr, ast.Call) and not (isinstance(expr.func, ast.Attribute) and expr.func.attr == 'as_view') and expr.args:
            name = PY_name(expr.func)
            if name in ('include',):
                break
            wraps.append(name + '(...)')
            expr = expr.args[0]
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == 'as_view':
            cls = PY_name(expr.func.value)
            kind, ci = PY.fn_in_module(B, _qual(cls, fi))
            out = []
            if kind == 'c':
                for vb in CBV_METHODS:
                    t = PY.resolve_method(B, ci, vb)
                    if t is not None and (vb != 'dispatch' or not out):
                        out.append((t, vb.upper() if vb != 'dispatch' else 'ANY', cls, wraps))
                # ViewSet.as_view({'get': 'list'})
                if expr.args and isinstance(expr.args[0], ast.Dict):
                    for k, v in zip(expr.args[0].keys, expr.args[0].values):
                        if isinstance(k, ast.Constant) and isinstance(v, ast.Constant):
                            t = PY.resolve_method(B, ci, v.value)
                            out.append((-1 if t is None else t, str(k.value).upper(), cls + '.' + v.value, wraps))
            return out or [(-1, 'ANY', cls, wraps)]
        name = PY_name(expr)
        if not name:
            return []
        kind, idx = PY.fn_in_module(B, _qual(name, fi))
        if kind == 'f':
            return [(idx, 'ANY', name, wraps)]
        return [(-1, 'ANY', name, wraps)]

    def _qual(name, fi):
        first = name.split('.')[0]
        u = m.file_use.get(fi, {}).get(first.lower())
        if u:
            return u + name[len(first):]
        return m.file_ns.get(fi, '') + '.' + name

    def walk_urls(fi, prefix, depth=0):
        if not PY.file_in_scope(B, fi) or (fi, prefix) in seen_files or depth > 12:
            return
        seen_files.add((fi, prefix))
        rel = B.files[fi][0]
        tree = PY.parse(B, rel)
        if tree is None:
            return
        def module_statements(body, conditional=False):
            """Follow module control blocks without treating nested functions as URLconf setup."""
            blocks = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
            if hasattr(ast, 'Match'):
                blocks += (ast.Match,)
            branches = (ast.ExceptHandler,)
            if hasattr(ast, 'match_case'):
                branches += (ast.match_case,)
            for stmt in body:
                yield stmt, conditional
                if isinstance(stmt, blocks):
                    if isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Constant) and type(stmt.test.value) is bool:
                        yield from module_statements(stmt.body if stmt.test.value else stmt.orelse, conditional)
                        continue
                    for field in ('body', 'orelse', 'finalbody', 'handlers', 'cases'):
                        for item in getattr(stmt, field, []):
                            if isinstance(item, branches):
                                yield from module_statements(item.body, True)
                            elif isinstance(item, ast.stmt):
                                yield from module_statements([item], True)

        statements = list(module_statements(tree.body))
        bindings, url_expressions = {}, []
        routers = {}
        for stmt, conditional in statements:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        if target.id == 'urlpatterns':
                            extends = any(isinstance(node, ast.Name) and node.id == 'urlpatterns'
                                          for node in ast.walk(stmt.value))
                            if conditional or extends:
                                url_expressions.append(stmt.value)
                            else:
                                url_expressions = [stmt.value]
                        else:
                            if conditional:
                                bindings.setdefault(target.id, []).append(stmt.value)
                            else:
                                bindings[target.id] = [stmt.value]
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value:
                if stmt.target.id == 'urlpatterns':
                    if conditional:
                        url_expressions.append(stmt.value)
                    else:
                        url_expressions = [stmt.value]
                else:
                    if conditional:
                        bindings.setdefault(stmt.target.id, []).append(stmt.value)
                    else:
                        bindings[stmt.target.id] = [stmt.value]
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name) and stmt.target.id == 'urlpatterns':
                url_expressions.append(stmt.value)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and call.func.value.id == 'urlpatterns' and call.args:
                    if call.func.attr in ('append', 'extend'):
                        url_expressions.append(call.args[0])
                if isinstance(call.func, ast.Attribute) and call.func.attr == 'register' and len(call.args) >= 2:
                    rp = call.args[0].value if isinstance(call.args[0], ast.Constant) else ''
                    routers.setdefault(PY_name(call.func.value), []).append((rp, call.args[1], call.lineno))

        def url_calls(expr, visited=frozenset()):
            if isinstance(expr, ast.Call) and PY_name(expr.func) in ('path', 're_path', 'url'):
                yield expr
            elif isinstance(expr, ast.Name) and expr.id in bindings and expr.id not in visited:
                for value in bindings[expr.id]:
                    yield from url_calls(value, visited | {expr.id})
            elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
                for item in expr.elts:
                    yield from url_calls(item, visited)
            elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
                yield from url_calls(expr.left, visited)
                yield from url_calls(expr.right, visited)
            elif isinstance(expr, ast.IfExp):
                yield from url_calls(expr.body, visited)
                yield from url_calls(expr.orelse, visited)
            elif isinstance(expr, ast.Starred):
                yield from url_calls(expr.value, visited)

        def router_references(expr, visited=frozenset()):
            if isinstance(expr, ast.Name) and expr.id in bindings and expr.id not in visited:
                for value in bindings[expr.id]:
                    yield from router_references(value, visited | {expr.id})
            elif isinstance(expr, ast.Attribute) and expr.attr == 'urls' and PY_name(expr.value) in routers:
                yield PY_name(expr.value)
            else:
                for child in ast.iter_child_nodes(expr):
                    yield from router_references(child, visited)

        routed_routers = set()
        for node in (call for expr in url_expressions for call in url_calls(expr)):
            if len(node.args) < 2:
                continue
            route = node.args[0].value if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) else '{dynamic}'
            full = prefix + route
            target = node.args[1]
            if isinstance(target, ast.Call) and PY_name(target.func) == 'include':
                arg = target.args[0] if target.args else None
                if isinstance(arg, ast.Tuple) and arg.elts:
                    arg = arg.elts[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    walk_urls(PY.module_file(B, arg.value), full, depth + 1)
                elif isinstance(arg, ast.Attribute) and arg.attr == 'urls' and PY_name(arg.value) in routers:
                    routed_routers.add(PY_name(arg.value))
                    for rp, vs, ln in routers[PY_name(arg.value)]:
                        viewset(full + (rp + '/' if rp else ''), vs, fi, ln)
                elif isinstance(arg, (ast.Name, ast.Attribute)):
                    walk_urls(PY.module_file(B, _qual(PY_name(arg), fi)), full, depth + 1)
                continue
            if isinstance(target, ast.Attribute) and PY_name(target) == 'admin.site.urls':
                add('/' + full, -1, 'ANY', 'admin.site.urls', [], ('login', 'staff user (is_staff) for the Django admin'), owner_fi=fi, line=node.lineno, kind='Django admin')
                continue
            for fid, verb, text, wraps in resolve(target, fi):
                add('/' + full, fid, verb, text, wraps, owner_fi=fi, line=node.lineno)
        # A router export is an entry only when urlpatterns exposes its URLs.
        exposed_routers = {name for expr in url_expressions for name in router_references(expr)}
        for rname, regs in routers.items():
            if rname not in exposed_routers or rname in routed_routers:
                continue
            for rp, vs, ln in regs:
                viewset('/' + prefix + (rp + '/' if rp else ''), vs, fi, ln)

    def viewset(base, vs_node, fi, line):
        name = PY_name(vs_node)
        kind, ci = PY.fn_in_module(B, _qual(name, fi)) if name else (None, -1)
        base = base if base.startswith('/') else '/' + base
        if kind != 'c':
            add(base, -1, 'ANY', name or '?', [], owner_fi=fi, line=line, kind='DRF viewset route')
            return
        for act, verb, suffix in VIEWSET_ACTIONS:
            t = PY.resolve_method(B, ci, act)
            bases = ' '.join(m.classes[c][5] + ' ' + ' '.join(m.classes[c][6]) for c in PY.class_and_ancestors(B, ci))
            provided = t is not None or ('ModelViewSet' in bases) or (act in ('list', 'retrieve') and 'ReadOnlyModelViewSet' in bases) or re.search(act.replace('partial_', '').capitalize() + 'ModelMixin', bases)
            if provided:
                add(base + suffix, -1 if t is None else t, verb, name + '.' + act, [], owner_fi=fi, line=line, kind='DRF viewset route', cls=ci)
        for fid in m.METHODS_OF.get(ci, []):
            if not PY.function_in_scope(B, fid):
                continue
            for d in m.ATTRS[fid]:
                mm = re.match(r'(?:\w+\.)?action\((.*)\)$', d.strip(), re.S)
                if mm:
                    detail = 'detail=True' in mm.group(1).replace(' ', '')
                    up = re.search(r'''url_path\s*=\s*['"]([^'"]+)''', mm.group(1))
                    meths = ', '.join(x.upper() for x in re.findall(r"['\"](\w+)['\"]", (re.search(r'methods\s*=\s*[\[(]([^\])]*)', mm.group(1)) or [None, "'get'"])[1]))
                    add(base + ('{pk}/' if detail else '') + (up.group(1) if up else m.F[fid][0]) + '/', fid, meths or 'GET', name + '.' + m.F[fid][0], [], owner_fi=fi, line=m.F[fid][2], kind='DRF viewset route')

    roots = [B.fidx[f[0]] for f in PY.files(B) if re.search(r'(^|/)urls\.py$', B.local_path(f[0], 'py'))]
    root_conf = []
    for f in PY.files(B):
        if 'settings' in B.local_path(f[0], 'py'):
            mm = re.search(r'''ROOT_URLCONF\s*=\s*['"]([\w.]+)['"]''', B.read(f[0]))
            if mm and PY.module_file(B, mm.group(1)) >= 0:
                root_conf.append(PY.module_file(B, mm.group(1)))
    if not root_conf:
        root_conf = [fi for fi in roots if 'admin.site.urls' in B.read(B.files[fi][0])] or roots[:1]
    for fi in root_conf:
        walk_urls(fi, '')
    for fi in roots:
        if not any(s[0] == fi for s in seen_files):
            walk_urls(fi, '{included-from-unknown-prefix}/')
    if count[0]:
        B.routes_declared.add('py')
    B.notes.append('Django: routes come from urls.py urlpatterns followed through include(); class-based views expand to their HTTP method handlers and DRF routers to viewset actions. Access comes from decorators (also when wrapped in urls.py), mixins and DRF permission_classes' + (' with the default from ' + settings_file if settings_file else '') + '.')
    B.limits.append('Django: middleware, URL resolvers built at runtime and settings that differ per deployment are not applied; "public?" means no access rule was found on the view itself.')


def PY_name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return '.'.join(reversed(parts))
    return ''
