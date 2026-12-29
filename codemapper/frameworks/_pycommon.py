"""Helpers shared by the Python web framework modules."""
import ast
import re

RX_DEC_ROUTE = re.compile(r'''^([\w.]+)\.(route|get|post|put|patch|delete|head|options|api_route|websocket)\(\s*(?:(?:rule|path)\s*=\s*)?[rfbu]?['"]([^'"]*)['"](.*)\)\s*$''', re.S)


def files(B):
    """Python files belonging to the selected application; graph indices stay unchanged."""
    return (f for f in B.files if f[3] == 'py' and B.local_path(f[0], 'py') is not None)


# These predicates filter framework interpretation without renumbering graph IDs.
def file_in_scope(B, fi):
    return 0 <= fi < len(B.files) and B.files[fi][3] == 'py' and B.local_path(B.files[fi][0], 'py') is not None


def function_in_scope(B, fid):
    return 0 <= fid < len(B.m.F) and file_in_scope(B, B.m.F[fid][1])


def class_in_scope(B, ci):
    return 0 <= ci < len(B.m.classes) and file_in_scope(B, B.m.classes[ci][2])


def class_and_ancestors(B, ci):
    return [c for c in B.class_and_ancestors(ci) if class_in_scope(B, c)]


def resolve_method(B, ci, name):
    """Return an inherited method only if its definition belongs to this application."""
    if not class_in_scope(B, ci):
        return None
    fid = B.m.resolve_method(ci, name)
    return fid if fid is not None and function_in_scope(B, fid) else None


def access_level(B, decs, extra_text=''):
    """(level, gate text) from decorators / dependencies / permission classes text."""
    txt = ' '.join(decs) + ' ' + extra_text
    p = B.profiles.get('py') or {}
    if re.search(r'\bAllowAny\b', txt):
        return 'public', 'AllowAny'
    hits = re.findall(p.get('guard_decorator_regex') or r'$^', txt)
    perm = re.findall(r'(permission_required\([^)]*\)|roles?_(?:required|accepted)\([^)]*\)|IsAdminUser|staff_member_required|superuser_required|admin_required|Security\([^)]*\)|has_perm\w*|scopes?\s*=\s*\[[^\]]*\]|DjangoModelPermissions\w*|\w+Permission\b|\w+Permissions\b)', txt)
    login = re.findall(r'(login_required|IsAuthenticated(?:OrReadOnly)?|LoginRequiredMixin|jwt_required|auth_required|token_required|Depends\(\s*(?:get_)?current_\w+|Depends\(\s*\w*(?:auth|user|token|login)\w*|requires_auth|authenticated)', txt)
    if perm:
        return 'perm', ', '.join(dict.fromkeys(perm))[:200]
    if login:
        lv = 'login'
        if any('OrReadOnly' in x for x in login):
            lv = 'login'
        return lv, ', '.join(dict.fromkeys(login))[:200]
    if hits:
        return 'perm', ', '.join(dict.fromkeys(hits))[:200]
    return 'public?', ''


def module_file(B, modname):
    """'pkg.mod' -> file index of pkg/mod.py or pkg/mod/__init__.py (searching sub-folders too)."""
    p = modname.replace('.', '/')
    for c in (p + '.py', p + '/__init__.py'):
        scoped = B.app_path(c, 'py')
        if scoped in B.fidx and file_in_scope(B, B.fidx[scoped]):
            return B.fidx[scoped]
    for rel, fi in B.fidx.items():
        local = B.local_path(rel, 'py')
        if file_in_scope(B, fi) and (local.endswith('/' + p + '.py') or local.endswith('/' + p + '/__init__.py')):
            return fi
    return -1


def fn_in_module(B, qual):
    """'pkg.mod.func' or 'pkg.mod.Class' -> ('f', fid) / ('c', class index) / (None, -1)."""
    m = B.m
    ids = [fid for fid in m.func_q['py'].get(qual.lower(), []) if function_in_scope(B, fid)]
    if ids:
        return 'f', ids[0]
    ci = m.cls_fq['py'].get(qual.lower())
    if ci is not None and class_in_scope(B, ci):
        return 'c', ci
    # re-exported names: pkg/__init__.py imports
    mod, _, name = qual.rpartition('.')
    fi = module_file(B, mod) if mod else -1
    if fi >= 0:
        tgt = B.m.file_use.get(fi, {}).get(name.lower())
        if tgt and tgt.lower() != qual.lower():
            return fn_in_module(B, tgt)
        for i, f in enumerate(m.F):
            if f[1] == fi and f[4] < 0 and f[0] == name:
                return 'f', i
        ci = m.class_in_file(name, fi, 'py')
        if ci >= 0 and m.classes[ci][2] == fi:
            return 'c', ci
    return None, -1


def parse(B, rel):
    """Parse an in-scope Python file without importing or executing it."""
    if not file_in_scope(B, B.fidx.get(rel, -1)):
        return None
    try:
        return ast.parse(B.read(rel))
    except (SyntaxError, ValueError):
        return None


def joinp(a, b):
    a = a or ''
    b = b or ''
    if not a:
        return b if b.startswith('/') or not b else '/' + b
    return (a.rstrip('/') + '/' + b.lstrip('/')) if b else a


def decorator_routes(B, framework_label, prefix_map, verbs_default='GET', active_functions=None):
    """Decorator routes; scoped prefix keys are (file index, receiver expression)."""
    m = B.m
    p = B.profiles.get('py') or {}
    excl = re.compile(p['entry_exclude_regex']) if p.get('entry_exclude_regex') else None
    n = 0
    for fid, decs in enumerate(m.ATTRS):
        if not decs or not function_in_scope(B, fid):
            continue
        fi = m.F[fid][1]
        if active_functions is not None and fi in active_functions and m.F[fid][2] not in active_functions[fi]:
            continue
        rel = B.files[m.F[fid][1]][0]
        local = B.local_path(rel, 'py')
        if local is None or (excl is not None and excl.search(local)):
            continue
        for d in decs:
            mm = RX_DEC_ROUTE.match(d.strip())
            if not mm:
                continue
            var, verb, path, rest = mm.group(1), mm.group(2), mm.group(3), mm.group(4)
            meths = re.findall(r"['\"](\w+)['\"]", (re.search(r'methods\s*=\s*[\[(]([^\])]*)', rest) or [None, ''])[1]) if verb in ('route', 'api_route') else [verb.upper()]
            meths = ', '.join(x.upper() for x in meths) or verbs_default
            prefix = prefix_map.get((m.F[fid][1], var), prefix_map.get(var.split('.')[-1], ''))
            if prefix is False:
                continue
            attrs = [x for x in decs if x is d or not RX_DEC_ROUTE.match(x.strip())]
            lvl, gate = access_level(B, attrs, rest)
            full = joinp(prefix, path)
            note = 'Access: ' + gate if gate else 'No authentication decorator or dependency found on this handler; check middleware and before_request hooks.'
            if prefix is None:
                note += ' URL prefix unresolved; path shows the declared suffix only.'
            B.add_entry(framework_label + ' route', full, fid, '', lvl, gate_text=gate, owner=fid, line=m.F[fid][2], method=meths,
                        note=note,
                        route={'path': full, 'methods': meths, 'controller': m.F[fid][0], 'attrs': attrs,
                               'attrs_complete': True, 'receiver': var, 'file': rel, 'line': m.F[fid][2]})
            n += 1
    return n
