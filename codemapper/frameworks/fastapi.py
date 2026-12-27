"""FastAPI / Starlette: path operation decorators, APIRouter(prefix=...) and include_router(prefix=...),
dependencies (Depends/Security) on the operation, router or parameters."""
import re

from . import _pycommon as PY


def entries(B):
    pre, deps = {}, {}  # Router variable -> URL prefix / dependency expression.
    for f in PY.files(B):
        src = B.read(f[0])
        for mm in re.finditer(r'''(\w+)\s*=\s*(?:\w+\.)?(?:APIRouter|FastAPI|Starlette)\(([^)]*(?:\([^)]*\)[^)]*)*)\)''', src):
            p = re.search(r'''prefix\s*=\s*['"]([^'"]*)['"]''', mm.group(2))
            pre.setdefault(mm.group(1), p.group(1) if p else '')
            if 'dependencies' in mm.group(2):
                deps[mm.group(1)] = mm.group(2)
        for mm in re.finditer(r'''include_router\(\s*([\w.]+)([^)]*(?:\([^)]*\)[^)]*)*)\)''', src):
            p = re.search(r'''prefix\s*=\s*['"]([^'"]*)['"]''', mm.group(2))
            v = mm.group(1).split('.')[-1]
            if p:
                pre[v] = p.group(1) + pre.get(v, '')
            if 'dependencies' in mm.group(2):
                deps[v] = deps.get(v, '') + mm.group(2)
    m = B.m
    before = len(B.entries)
    n = PY.decorator_routes(B, 'FastAPI', pre)
    for e in B.entries[before:]:
        fid = e[3]
        if not PY.function_in_scope(B, fid):
            continue
        var = next((PY.RX_DEC_ROUTE.match(d.strip()).group(1).split('.')[-1] for d in m.ATTRS[fid] if PY.RX_DEC_ROUTE.match(d.strip())), '')
        extra = ' '.join(x for x in m.ATTRS[fid] if x.startswith('param:')) + ' ' + deps.get(var, '')
        lvl, gate = PY.access_level(B, m.ATTRS[fid], extra)
        e[5], e[7] = lvl, gate
        e[10] = ('Access: ' + gate) if gate else 'No Depends()/Security() authentication on the operation, its parameters or its router; check middleware.'
    if n:
        B.routes_declared.add('py')
    B.notes.append('FastAPI: routes come from path operation decorators; APIRouter and include_router prefixes and dependencies are applied. Parameters that are not dependencies are treated as request data.')
