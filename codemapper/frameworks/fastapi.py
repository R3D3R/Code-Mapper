"""FastAPI / Starlette: path operation decorators, APIRouter(prefix=...) and include_router(prefix=...),
dependencies (Depends/Security) on the operation, router or parameters."""
from . import _pycommon as PY
from ._pyroutes import scoped_routes


def entries(B):
    pre, deps, active = scoped_routes(B, 'fastapi')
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
        extra = ' '.join(x for x in m.ATTRS[fid] if x.startswith('param:')) + ' ' + deps.get(key, '')
        lvl, gate = PY.access_level(B, route['attrs'], extra)
        e[5], e[7] = lvl, gate
        e[10] = ('Access: ' + gate) if gate else 'No Depends()/Security() authentication on the operation, its parameters or its router; check middleware.'
        if pre.get(key) is None:
            e[10] += ' URL prefix unresolved; path shows the declared suffix only.'
    if n:
        B.routes_declared.add('py')
    B.notes.append('FastAPI: routes come from path operation decorators; literal router prefixes and dependencies follow module imports and registrations. Subclasses require a supported unchanged constructor handoff; dynamic or multiple mounts may remain unresolved. Parameters that are not dependencies are treated as request data.')
