"""Laravel: routes from routes/*.php, Blade raw output, controller middleware.

Routes: Route::get/post/put/patch/delete/options/any/match/view/redirect, resource / apiResource, with the
prefix, middleware and controller of every enclosing group (Route::prefix()->middleware()->group(),
Route::group([...], fn), Route::controller(X::class)->group()), and ->middleware() on the route itself.
Handlers: [X::class, 'm'], 'X@m', X::class (invokable), 'm' inside a controller group, closures.
Access: middleware auth* -> login; can:/role:/permission:/ability:/admin -> permission; guest -> anonymous;
controller __construct $this->middleware(...)->only()/except() is applied per action.
"""
import os
import re

from . import _phpcommon as PC

VERBS = ('get', 'post', 'put', 'patch', 'delete', 'options', 'any', 'match', 'view', 'redirect', 'resource', 'apiResource', 'resources', 'apiResources', 'singleton')
# Resource action rows: controller method, HTTP verbs, URL suffix.
RESOURCE = (('index', 'GET', ''), ('create', 'GET', '/create'), ('store', 'POST', ''), ('show', 'GET', '/{id}'), ('edit', 'GET', '/{id}/edit'), ('update', 'PUT, PATCH', '/{id}'), ('destroy', 'DELETE', '/{id}'))


def _args(src, start):
    from .joomla import _call_args
    return _call_args(src, start)


def _lit(t):
    t = (t or '').strip()
    return t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in '\'"' else None


def _mw(text):
    """Read middleware names from chained calls and route-group arrays."""
    out = []
    for mm in re.finditer(r"""middleware\(\s*(\[[^\]]*\]|['"][^'"]+['"])""", text):
        out += re.findall(r"""['"]([^'"]+)['"]""", mm.group(1))
    for mm in re.finditer(r"""['"]middleware['"]\s*=>\s*(\[[^\]]*\]|['"][^'"]+['"])""", text):
        out += re.findall(r"""['"]([^'"]+)['"]""", mm.group(1))
    return out


def _level(mws):
    """Classify named middleware; unknown middleware leaves access unconfirmed."""
    if any(re.match(r'(can|role|permission|ability|abilities|admin|password\.confirm)\b', x) for x in mws):
        return 'perm'
    if any(re.match(r'auth(\.basic|:|$)|verified|sanctum|passport|jwt', x) for x in mws):
        return 'login'
    if any(x == 'guest' or x.startswith('guest:') for x in mws):
        return 'public'
    return 'public?'


def _source_views(src):
    """Preserve offsets while hiding PHP comments and strings from route matching."""
    clean, code = list(src), list(src)

    def hide(start, end, comment=False):
        for pos in range(start, end):
            if src[pos] != '\n':
                code[pos] = ' '
                if comment:
                    clean[pos] = ' '

    i = 0
    while i < len(src):
        if src.startswith('//', i) or (src[i] == '#' and src[i + 1:i + 2] != '['):
            end = src.find('\n', i)
            end = len(src) if end < 0 else end
            php_close = src.find('?>', i)
            if 0 <= php_close < end:
                end = php_close
            hide(i, end, True)
        elif src.startswith('/*', i):
            end = src.find('*/', i + 2)
            end = len(src) if end < 0 else end + 2
            hide(i, end, True)
        elif src[i] in ('"', "'", '`'):
            quote = src[i]
            end = i + 1
            while end < len(src):
                if src[end] == '\\':
                    end += 2
                elif src[end] == quote:
                    end += 1
                    break
                else:
                    end += 1
            hide(i, min(end, len(src)))
        elif src.startswith('<<<', i):
            marker = re.match(r"<<<[ \t]*(['\"]?)([A-Za-z_]\w*)\1", src[i:])
            if marker:
                close = re.search(r'(?m)^[ \t]*' + re.escape(marker.group(2)) + r'\s*;?[ \t]*$', src[i + marker.end():])
                end = i + marker.end() + close.end() if close else len(src)
                hide(i, end)
            else:
                i += 1
                continue
        else:
            i += 1
            continue
        i = end
    return ''.join(clean), ''.join(code)


def _groups(src, code):
    """[(start, end, prefix, middleware list, controller)] for every route group block in a routes file."""
    out = []
    for mm in re.finditer(r'->group\(\s*(?:static\s+)?(?:function\s*\([^)]*\)\s*(?:use\s*\([^)]*\)\s*)?\{|fn\s*\([^)]*\)\s*=>)|Route::group\(', code):
        st = mm.start()
        # the chain before ->group(
        k = code.rfind(';', 0, st)
        k2 = code.rfind('}', 0, st)
        head = src[max(k, k2) + 1:mm.end()]
        attrs_txt = head
        if mm.group(0).startswith('Route::group('):
            args = _args(src, mm.end()) or []
            attrs_txt = args[0] if args else ''
            body_start = code.find('{', mm.end() + len(attrs_txt))
        else:
            body_start = mm.end() - 1 if src[mm.end() - 1] == '{' else mm.end()
        depth, j = 0, body_start
        if code[body_start:body_start + 1] == '{':
            while j < len(src):
                depth += {'{': 1, '}': -1}.get(code[j], 0)
                if depth == 0:
                    break
                j += 1
        else:
            j = code.find(');', body_start)
        prefix = re.search(r"""prefix\(\s*['"]([^'"]*)['"]""", attrs_txt) or re.search(r"""['"]prefix['"]\s*=>\s*['"]([^'"]*)['"]""", attrs_txt)
        ctrl = re.search(r'controller\(\s*\\?([\w\\]+)::class', attrs_txt)
        out.append((body_start, j, prefix.group(1) if prefix else '', _mw(attrs_txt), ctrl.group(1) if ctrl else ''))
    return out


def _ctor_middleware(B, ci):
    """[(middleware, only set or None, except set)] from $this->middleware(...) in the controller constructor."""
    m = B.m
    t = m.resolve_method(ci, '__construct')
    out = []
    if t is None:
        return out
    body = m.body(t)
    for mm in re.finditer(r"""\$this->middleware\(\s*(\[[^\]]*\]|['"][^'"]+['"])\s*\)([^;]*);""", body):
        names = re.findall(r"""['"]([^'"]+)['"]""", mm.group(1))
        only = re.search(r'only\(\s*\[?([^\])]*)', mm.group(2))
        exc = re.search(r'except\(\s*\[?([^\])]*)', mm.group(2))
        out.append((names, set(re.findall(r"""['"](\w+)['"]""", only.group(1))) if only else None, set(re.findall(r"""['"](\w+)['"]""", exc.group(1))) if exc else set()))
    # static middleware() (Laravel 11 HasMiddleware)
    sm = m.resolve_method(ci, 'middleware')
    if sm is not None:
        body = m.body(sm)
        for mm in re.finditer(r"""new\s+Middleware\(\s*['"]([^'"]+)['"]([^;]*?)\)""", body):
            only = re.search(r"only\s*:\s*\[([^\]]*)", mm.group(2))
            exc = re.search(r"except\s*:\s*\[([^\]]*)", mm.group(2))
            out.append(([mm.group(1)], set(re.findall(r"""['"](\w+)['"]""", only.group(1))) if only else None, set(re.findall(r"""['"](\w+)['"]""", exc.group(1))) if exc else set()))
    return out


def entries(B):
    m = B.m
    n = 0
    for rel in B.all_files:
        local = B.local_path(rel)
        if local is None or not (local.startswith('routes/') and local.endswith('.php')) or rel not in B.fidx:
            continue
        src, code = _source_views(B.read(rel))
        fi = B.fidx[rel]
        groups = _groups(src, code)
        file_mw = ['web'] if rel.endswith('web.php') else (['api'] if rel.endswith('api.php') else [])
        file_prefix = 'api' if rel.endswith('api.php') else ''
        for mm in re.finditer(r'Route::(' + '|'.join(VERBS) + r')\(', code):
            verb = mm.group(1)
            args = _args(src, mm.end()) or []
            if not args:
                continue
            end = code.find(';', mm.end())
            tail = src[mm.end():end if end > 0 else len(src)]
            pos = mm.start()
            encl = [g for g in groups if g[0] <= pos <= g[1]]
            prefix = '/'.join(x.strip('/') for x in [file_prefix] + [g[2] for g in encl] if x.strip('/'))
            mws = file_mw + [x for g in encl for x in g[3]] + _mw(tail[len(','.join(args)):])
            ctrl_grp = next((g[4] for g in reversed(encl) if g[4]), '')
            line = src[:pos].count('\n') + 1
            path_i = 1 if verb == 'match' else 0
            path = _lit(args[path_i]) if len(args) > path_i else None
            if path is None:
                continue
            full = '/' + '/'.join(x.strip('/') for x in (prefix, path) if x.strip('/'))
            handler = args[path_i + 1] if len(args) > path_i + 1 else ''
            meths = ', '.join(re.findall(r"""['"](\w+)['"]""", args[0])).upper() if verb == 'match' else ('ANY' if verb == 'any' else ('GET' if verb in ('view', 'redirect') else verb.upper()))
            targets = []   # (fid, method, path, text)
            if verb in ('resource', 'apiResource', 'singleton'):
                cm = re.search(r'\\?([\w\\]+)::class', handler)
                ci = m.class_index(cm.group(1), fi) if cm else -1
                only = re.search(r"only\(\s*\[([^\]]*)", tail)
                exc = re.search(r"except\(\s*\[([^\]]*)", tail)
                for act, mv, suf in RESOURCE:
                    if verb == 'apiResource' and act in ('create', 'edit'):
                        continue
                    if only and act not in re.findall(r"['\"](\w+)['\"]", only.group(1)):
                        continue
                    if exc and act in re.findall(r"['\"](\w+)['\"]", exc.group(1)):
                        continue
                    t = m.resolve_method(ci, act) if ci >= 0 else None
                    targets.append((-1 if t is None else t, mv, full + suf, (cm.group(1) if cm else handler) + '@' + act, ci))
            elif verb in ('view', 'redirect'):
                targets.append((-1, meths, full, verb + ' ' + handler[:60], -1))
            else:
                h = handler.strip()
                cm = re.match(r'\[\s*\\?([\w\\]+)::class\s*,\s*[\'"](\w+)[\'"]\s*\]', h) or re.match(r"""['"]\\?([\w\\]+)@(\w+)['"]""", h)
                inv = re.match(r'\\?([\w\\]+)::class$', h)
                if cm:
                    ci = m.class_index(cm.group(1), fi)
                    t = m.resolve_method(ci, cm.group(2)) if ci >= 0 else None
                    targets.append((-1 if t is None else t, meths, full, cm.group(1) + '@' + cm.group(2), ci))
                elif inv:
                    ci = m.class_index(inv.group(1), fi)
                    t = m.resolve_method(ci, '__invoke') if ci >= 0 else None
                    targets.append((-1 if t is None else t, meths, full, inv.group(1), ci))
                elif _lit(h) and ctrl_grp:
                    ci = m.class_index(ctrl_grp, fi)
                    t = m.resolve_method(ci, _lit(h)) if ci >= 0 else None
                    targets.append((-1 if t is None else t, meths, full, ctrl_grp + '@' + _lit(h), ci))
                else:
                    targets.append((-1, meths, full, 'closure in ' + rel, -1))
            for t, mv, p, txt, ci in targets:
                mw2 = list(mws)
                if ci >= 0 and t >= 0:
                    for names, only, exc in _ctor_middleware(B, ci):
                        act = m.F[t][0]
                        if (only is None or act in only) and act not in exc:
                            mw2 += names
                lvl = _level(mw2)
                B.add_entry('Laravel route', p, t, txt, lvl, gate_text=', '.join(x for x in mw2 if x not in ('web', 'api')), owner=m.top_of.get(fi, -1), line=line, method=mv,
                            note=('Middleware: ' + ', '.join(mw2) if mw2 else 'No middleware on the route, its groups or its controller.') + ('' if 'web' in mw2 else ' Not in the web group: no CSRF middleware unless added.' if rel.endswith('api.php') else ''),
                            route={'path': p, 'methods': mv, 'controller': txt, 'middleware': ', '.join(mw2), 'file': rel, 'line': line})
                n += 1
    # Blade raw output
    for f in B.files:
        if B.local_path(f[0]) is not None and f[0].endswith('.blade.php') and f[3] == 'php':
            fi = B.fidx[f[0]]
            top = m.top_of.get(fi)
            if top is None:
                continue
            src = B.read(f[0])
            for mm in re.finditer(r'\{!!(.*?)!!\}', src, re.S):
                m.K[top].append(['Markup marked safe', '{!! !!}', src[:mm.start()].count('\n') + 1, ('{!!' + mm.group(1) + '!!}')[:140]])
    rd = m.fid_of('ControllerDispatcher', 'dispatch')
    if rd >= 0:
        B.add_dispatch(rd, [e[3] for e in B.entries if e[0] == 'Laravel route'], B.first_dyn_line(rd), 'calls the controller action for the matched route')
    if n:
        B.routes_declared.add('php')
    B.notes.append('Laravel: routes come from routes/*.php with group prefixes, middleware and controller groups applied; resource routes expand to their actions. Access comes from route, group and controller middleware (auth*, can:, role:, guest). Blade {!! !!} raw output is listed under security-relevant calls.')
    B.limits.append('Laravel: routes registered by packages or service providers, global middleware and policies auto-discovered at runtime are not applied.')
