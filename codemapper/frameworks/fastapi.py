"""FastAPI / Starlette: path operation decorators, APIRouter(prefix=...) and include_router(prefix=...),
dependencies (Depends/Security) on the operation, router or parameters."""
import ast
import re

from . import _pycommon as PY
from ._pyroutes import scoped_routes


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return base + '.' + node.attr if base else ''
    return ''


def _literal(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _factory_mount(tree, aliases, factory):
    """Return (reachable, prefix) when a factory app is exported or mounted."""
    for stmt in tree.body:
        value = stmt.value if isinstance(stmt, (ast.Assign, ast.AnnAssign)) else None
        if isinstance(value, ast.Call) and _name(value.func) == factory:
            return True, ''
    for outer in tree.body:
        if not isinstance(outer, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        child_apps, parent_apps = set(), set()
        for stmt in outer.body:
            value = stmt.value if isinstance(stmt, (ast.Assign, ast.AnnAssign)) else None
            if not isinstance(value, ast.Call):
                continue
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            if _name(value.func) == factory:
                child_apps.update(target.id for target in targets if isinstance(target, ast.Name))
            if _name(value.func) == 'FastAPI' and aliases.get('FastAPI') == 'fastapi.FastAPI':
                parent_apps.update(target.id for target in targets if isinstance(target, ast.Name))
        if not child_apps or not parent_apps:
            continue
        if not any(isinstance(node, ast.Return) and isinstance(node.value, ast.Name)
                   and node.value.id in parent_apps for node in ast.walk(outer)):
            continue
        paths = []
        for node in ast.walk(outer):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'mount' and _name(node.func.value) in parent_apps):
                continue
            child = next((kw.value for kw in node.keywords if kw.arg == 'app'),
                         node.args[1] if len(node.args) > 1 else None)
            if _name(child) in child_apps:
                paths.append(_literal(node.args[0]) if node.args else None)
        if paths:
            return True, paths[0] if len(paths) == 1 else None
    return False, None


def _collection_mounts(B, prefixes, dependencies):
    """Resolve literal router lists passed to include_router inside an app factory."""
    modules, parsed = {}, {}
    for file in PY.files(B):
        fi = B.fidx[file[0]]
        local = B.local_path(file[0], 'py')
        module = local[:-3].replace('/', '.')
        if module.endswith('.__init__'):
            module = module[:-9]
        modules[module] = fi
        try:
            source = B.read(file[0])
            parsed[fi] = (ast.parse(source), source)
        except (SyntaxError, ValueError, RecursionError):
            continue

    mounts, resolved_calls, unknown_app_mounts = {}, set(), set()
    for fi, (tree, source) in parsed.items():
        aliases, collections = {}, {}
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    aliases[alias.asname or alias.name.split('.')[0]] = alias.name if alias.asname else alias.name.split('.')[0]
            elif isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name != '*':
                        aliases[alias.asname or alias.name] = (stmt.module + '.' if stmt.module else '') + alias.name
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                value = stmt.value
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        collections.setdefault(target.id, []).append(value)

        for fn in tree.body:
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            reachable, parent_prefix = _factory_mount(tree, aliases, fn.name)
            if not reachable:
                continue
            apps = set()
            for stmt in fn.body:
                if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and isinstance(stmt.value, ast.Call):
                    ctor = _name(stmt.value.func)
                    if ctor == 'FastAPI' and aliases.get('FastAPI') == 'fastapi.FastAPI':
                        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                        apps.update(target.id for target in targets if isinstance(target, ast.Name))
            for loop in fn.body:
                if not (isinstance(loop, ast.For) and isinstance(loop.target, ast.Name)
                        and isinstance(loop.iter, ast.Name)):
                    continue
                values = collections.get(loop.iter.id, [])
                if len(values) != 1 or not isinstance(values[0], (ast.Tuple, ast.List)):
                    continue
                calls = [stmt.value for stmt in loop.body if isinstance(stmt, ast.Expr)
                         and isinstance(stmt.value, ast.Call)
                         and isinstance(stmt.value.func, ast.Attribute)
                         and stmt.value.func.attr == 'include_router'
                         and _name(stmt.value.func.value) in apps
                         and stmt.value.args and _name(stmt.value.args[0]) == loop.target.id]
                for call in calls:
                    keywords = {kw.arg: kw.value for kw in call.keywords}
                    mount = _literal(keywords['prefix']) if 'prefix' in keywords else ''
                    if None in keywords:
                        mount = None
                    extra = (ast.get_source_segment(source, keywords['dependencies']) or '')[:2000] if 'dependencies' in keywords else ''
                    for item in values[0].elts:
                        qual = _name(item)
                        if not qual or '.' not in qual:
                            continue
                        head, _, tail = qual.partition('.')
                        full = aliases.get(head, head) + '.' + tail
                        module, _, receiver = full.rpartition('.')
                        candidates = [(len(name), index) for name, index in modules.items()
                                      if name and (module == name or module.endswith('.' + name))]
                        if not candidates:
                            continue
                        longest = max(length for length, _ in candidates)
                        choices = {index for length, index in candidates if length == longest}
                        if len(choices) != 1:
                            continue
                        key = (choices.pop(), receiver)
                        if key not in prefixes or prefixes[key] is not False:
                            continue
                        target_tree, target_source = parsed[key[0]]
                        declarations = [stmt.value for stmt in target_tree.body
                                        if isinstance(stmt, (ast.Assign, ast.AnnAssign))
                                        and isinstance(stmt.value, ast.Call)
                                        and any(isinstance(target, ast.Name) and target.id == receiver
                                                for target in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]))]
                        if len(declarations) != 1:
                            continue
                        router_keywords = {kw.arg: kw.value for kw in declarations[0].keywords}
                        own = _literal(router_keywords['prefix']) if 'prefix' in router_keywords else ''
                        if None in router_keywords:
                            own = None
                        router_deps = (ast.get_source_segment(target_source, router_keywords['dependencies']) or '')[:2000] if 'dependencies' in router_keywords else ''
                        prefix = None if mount is None or own is None else PY.joinp(parent_prefix or '', PY.joinp(mount, own))
                        if parent_prefix is None:
                            unknown_app_mounts.add(key)
                        mounts.setdefault(key, []).append((prefix, ' '.join(x for x in (router_deps, extra) if x)))
                        resolved_calls.add((fi, call.lineno, call.col_offset))
    recovered = 0
    for key, values in mounts.items():
        if len(values) == 1:
            prefixes[key], dependencies[key] = values[0]
            recovered += 1
        else:
            prefixes[key] = None
            recovered += 1
    B._fastapi_unknown_app_mounts = unknown_app_mounts
    return recovered, len(resolved_calls)


def entries(B):
    notes_before = len(B.notes)
    pre, deps, active = scoped_routes(B, 'fastapi')
    recovered, resolved_calls = _collection_mounts(B, pre, deps)
    if recovered:
        for i in range(len(B.notes) - 1, notes_before - 1, -1):
            note = B.notes[i]
            unmounted = re.match(r'^FastAPI: \d+ route receivers belong to routers with no reachable application registration;', note)
            unresolved = re.match(r'^FastAPI: \d+ route receiver prefixes and (\d+) registrations could not be resolved statically', note)
            if unmounted:
                left = sum(value is False for value in pre.values())
                B.notes[i:i + 1] = [f'FastAPI: {left} route receivers belong to routers with no reachable application registration; these are not exposed entry points.'] if left else []
            elif unresolved:
                left = max(0, int(unresolved.group(1)) - resolved_calls)
                unknown = sum(value is None for value in pre.values())
                B.notes[i:i + 1] = [f'FastAPI: {unknown} route receiver prefixes and {left} registrations could not be resolved statically (custom constructors, dynamic bindings, or multiple mounts). Unresolved paths retain only their declared suffix.'] if unknown or left else []
    m = B.m
    before = len(B.entries)
    n = PY.decorator_routes(B, 'FastAPI', pre, active_functions=active)
    for e in B.entries[before:]:
        fid = e[3]
        if not PY.function_in_scope(B, fid):
            continue
        route = B.routes[e[11]]
        var = route['receiver']
        key = (m.F[fid][1], var)
        route['dependency_text'] = deps.get(key, '')
        extra = ' '.join(x for x in m.ATTRS[fid] if x.startswith('param:')) + ' ' + route['dependency_text']
        lvl, gate = PY.access_level(B, route['attrs'], extra)
        e[5], e[7] = lvl, gate
        e[10] = ('Access: ' + gate) if gate else 'No Depends()/Security() authentication on the operation, its parameters or its router; check middleware.'
        if pre.get(key) is None:
            e[10] += ' URL prefix unresolved; path shows the declared suffix only.'
        elif key in B._fastapi_unknown_app_mounts:
            e[10] += ' App mount prefix unresolved; path shows the router path only.'
    if n:
        B.routes_declared.add('py')
    if recovered:
        B.notes.append(f'FastAPI: {recovered} router receivers were recovered from literal collections with source-backed factory mounts; deployment paths and supplied dependencies still need review.')
    B.notes.append('FastAPI: routes come from path operation decorators; literal router prefixes and dependencies follow module imports and registrations. Subclasses require a supported unchanged constructor handoff; dynamic or multiple mounts may remain unresolved. Parameters that are not dependencies are treated as request data.')
