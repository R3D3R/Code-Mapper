"""ASP.NET Core and ASP.NET Framework entry points.

  * MVC / Web API controllers: public instance methods of controller classes (attribute routes with
    [controller]/[action] tokens, RoutePrefix, Http* verbs; conventional /{controller}/{action} otherwise);
  * Razor Pages: PageModel handlers On<Verb>[Name][Async], path from the Pages/ folder and @page;
  * minimal APIs: Map{Get,Post,Put,Delete,Patch,Methods}() with MapGroup prefixes and RequireAuthorization();
  * SignalR hub methods, gRPC service overrides;
  * Web Forms pages (code-behind event handlers), .ashx handlers (ProcessRequest), .asmx [WebMethod]s,
    WCF [OperationContract]s.
Access comes from [Authorize] / [AllowAnonymous] on the method, class and parent classes, and from
RequireAuthorization() / AllowAnonymous() on minimal API endpoints. Global filters and fallback policies
configured in Program.cs / Startup.cs are noted when found, not applied.
"""
import re

VERBS = {'httpget': 'GET', 'httppost': 'POST', 'httpput': 'PUT', 'httpdelete': 'DELETE', 'httppatch': 'PATCH', 'httphead': 'HEAD', 'httpoptions': 'OPTIONS', 'acceptverbs': 'ANY'}


def _attrs_of(B, ci):
    """Collect attributes from the class and its ancestors."""
    m = B.m
    out = []
    for c in B.class_and_ancestors(ci):
        out += m.classes[c][10] or []
    return out


def _access(method_attrs, class_attrs, global_auth):
    """Infer the access level from action, class and fallback authorization hints."""
    all_m = ' '.join(method_attrs)
    all_c = ' '.join(class_attrs)
    if re.search(r'\bAllowAnonymous(?:Attribute)?\b', all_m + ' ' + all_c):
        return 'public', 'AllowAnonymous'
    # Custom attributes such as AuthorizeAdmin do not imply standard authentication.
    auth = re.findall(r'\bAuthorize(?:Attribute)?\b(?:\s*\(([^)]*)\))?', all_m + ' ' + all_c)
    if auth:
        detail = [a for a in auth if a]
        return ('perm' if detail else 'login'), ('Authorize(' + '; '.join(detail) + ')' if detail else 'Authorize')
    if global_auth:
        return 'login', 'fallback/global authorization policy (' + global_auth + ')'
    return 'public?', ''


def _csrf(method_attrs, class_attrs):
    """Summarize explicit anti-forgery attributes for the entry note."""
    t = ' '.join(method_attrs + class_attrs)
    if re.search(r'IgnoreAntiforgeryToken', t):
        return ' Anti-forgery validation switched off ([IgnoreAntiforgeryToken]).'
    if re.search(r'(Auto)?ValidateAntiForgeryToken', t):
        return ' Anti-forgery token validated.'
    return ''


def _tmpl(attr):
    mm = re.search(r'"([^"]*)"', attr)
    return mm.group(1) if mm else None


def _join(a, b):
    """Combine route templates, honoring absolute action-level overrides."""
    if b is not None and b.startswith('~/'):
        return '/' + b[2:]
    if b is not None and b.startswith('/'):
        return b
    parts = [x.strip('/') for x in (a or '', b or '') if x and x.strip('/')]
    return '/' + '/'.join(parts)


def entries(B):
    m = B.m
    # Keep file references scan-relative and derive URLs from application-local paths.
    srcs = {f[0]: B.local_path(f[0], 'cs') for f in B.files
            if f[3] == 'cs' and B.local_path(f[0], 'cs') is not None}
    global_auth = ''
    for rel, local in srcs.items():
        if local.endswith('.cs') and re.search(r'(^|/)(Program|Startup)\.cs$', local):
            s = B.read(rel)
            if re.search(r'FallbackPolicy\s*=|RequireAuthenticatedUser\(\)\s*\.Build\(\)|AuthorizeFilter\(|\.RequireAuthorization\(\)\s*;', s):
                global_auth = rel
    n = 0
    excl = re.compile(B.profiles['cs'].get('entry_exclude_regex') or r'$^')
    for ci, c in enumerate(m.classes):
        rel = B.files[c[2]][0]
        local = B.local_path(rel, 'cs')
        if B.files[c[2]][3] != 'cs' or local is None or c[0] != 'class' or excl.search(local) or 'abstract' in ' '.join(c[10] or []):
            continue
        chain = [m.classes[x] for x in B.class_and_ancestors(ci)]
        base_names = ' '.join(x[1] + ' ' + x[5] for x in chain)
        cattrs = _attrs_of(B, ci)
        is_ctrl = bool(re.search(r'\b\w*(Controller|ControllerBase|ApiController|ODataController)\b', base_names)) or (c[1].endswith('Controller') and not c[5]) or any(re.match(r'(ApiController|Controller)\b', a) for a in c[10] or [])
        is_page = 'PageModel' in base_names
        is_hub = bool(re.search(r'\bHub(<\w+>)?\b', base_names))
        is_grpc = bool(re.search(r'\w+Base\b', c[5] or '')) and any('ServerCallContext' in str(m.META[f][0]) for f in m.METHODS_OF.get(ci, []))
        if not (is_ctrl or is_page or is_hub or is_grpc):
            continue
        cname = re.sub(r'Controller$', '', c[1])
        prefix = None
        for a in c[10] or []:
            if re.match(r'(Route|RoutePrefix)\s*\(', a):
                prefix = (_tmpl(a) or '').replace('[controller]', cname)
        for fid in m.METHODS_OF.get(ci, []):
            vis = m.VIS[fid]
            name = m.F[fid][0]
            if 'public' not in vis or 'static' in vis or name == c[1] or name.endswith('.get'):
                continue
            mattrs = [a for a in m.ATTRS[fid] if not a.startswith('param:')]
            if any(re.match(r'NonAction|NonHandler', a) for a in mattrs):
                continue
            lvl, gate = _access(mattrs, cattrs, global_auth)
            if is_page:
                mm = re.match(r'On(Get|Post|Put|Delete|Patch)(\w*?)(Async)?$', name)
                if not mm:
                    continue
                path = '/' + re.sub(r'\.cshtml\.cs$|\.cs$', '', local.split('Pages/', 1)[-1])
                path = re.sub(r'/Index$', '/', path)
                view = rel[:-3] if rel.endswith('.cshtml.cs') else None
                if view and view in B.fidx:
                    for row in m.FACTS[m.top_of[B.fidx[view]]].get('view', []):
                        if row[3]:
                            path = _join(path, row[3])
                label = path + ('?handler=' + mm.group(2) if mm.group(2) else '')
                B.add_entry('Razor Page handler', label, fid, '', lvl, gate_text=gate, owner=fid, line=m.F[fid][2], method=mm.group(1).upper(),
                            note=(('Access: ' + gate) if gate else 'No [Authorize] on the page model; folder conventions (AuthorizeFolder) in Program.cs are not applied.') + _csrf(mattrs, cattrs),
                            route={'path': label, 'methods': mm.group(1).upper(), 'controller': c[1], 'attrs': mattrs + cattrs})
                n += 1
                continue
            if is_hub:
                B.add_entry('SignalR hub method', c[1] + '.' + name, fid, '', lvl, gate_text=gate, owner=fid, line=m.F[fid][2], method='invoke',
                            note=('Access: ' + gate) if gate else 'Callable by any connected client unless the hub endpoint requires authorization.',
                            route={'path': c[1] + '.' + name, 'controller': c[1], 'attrs': mattrs + cattrs})
                n += 1
                continue
            if is_grpc:
                if 'override' not in vis:
                    continue
                B.add_entry('gRPC method', c[1] + '/' + name, fid, '', lvl, gate_text=gate, owner=fid, line=m.F[fid][2], method='rpc',
                            note=('Access: ' + gate) if gate else 'No [Authorize] on the service; check the endpoint mapping.', route={'path': c[1] + '/' + name, 'controller': c[1]})
                n += 1
                continue
            verbs, tmpls = [], []
            for a in mattrs:
                am = re.match(r'(\w+)\s*(\(|$)', a)
                if not am:
                    continue
                k = am.group(1).lower()
                if k in VERBS:
                    verbs.append(VERBS[k] if k != 'acceptverbs' else ', '.join(re.findall(r'"(\w+)"', a)) or 'ANY')
                    if _tmpl(a) is not None and k != 'acceptverbs':
                        tmpls.append(_tmpl(a))
                elif k == 'route':
                    tmpls.append(_tmpl(a) or '')
            if not verbs:
                vm = re.match(r'(Get|Post|Put|Delete|Patch)', name)
                verbs = [vm.group(1).upper()] if vm and 'ApiController' in base_names and 'Controller' not in c[5].split('.')[-1] else ['ANY']
            if prefix is None and not tmpls:
                paths = ['/' + cname + '/' + re.sub(r'Async$', '', name)]
            else:
                paths = [_join(prefix, t) for t in (tmpls or [None])]
            paths = [p.replace('[controller]', cname).replace('[action]', re.sub(r'Async$', '', name)) for p in paths]
            for p in dict.fromkeys(paths):
                B.add_entry('Controller action', p, fid, '', lvl, gate_text=gate, owner=fid, line=m.F[fid][2], method=', '.join(dict.fromkeys(verbs)),
                            note=(('Access: ' + gate) if gate else 'No [Authorize] on the action or its controller; global filters are not applied.') + _csrf(mattrs, cattrs),
                            route={'path': p, 'methods': ', '.join(dict.fromkeys(verbs)), 'controller': c[1], 'attrs': mattrs + cattrs})
                n += 1
    # minimal APIs
    for rel, local in srcs.items():
        if not local.endswith('.cs') or excl.search(local):
            continue
        s = B.read(rel)
        if '.Map' not in s:
            continue
        groups = {}
        for gm in re.finditer(r'(?:var\s+)?(\w+)\s*=\s*(\w+)\.MapGroup\(\s*"([^"]*)"\s*\)([^;]*);', s):
            groups[gm.group(1)] = (groups.get(gm.group(2), ('', ''))[0].rstrip('/') + '/' + gm.group(3).strip('/'), gm.group(4) + groups.get(gm.group(2), ('', ''))[1])
        fi = B.fidx[rel]
        for mm in re.finditer(r'(\w+)\.Map(Get|Post|Put|Delete|Patch|Methods|Fallback)\(\s*(?:"([^"]*)"\s*,)?', s):
            var, verb, path = mm.group(1), mm.group(2), mm.group(3) or ''
            k, depth = mm.end(), 1
            while k < len(s) and depth:
                depth += {'(': 1, ')': -1}.get(s[k], 0)
                k += 1
            tail = s[k:s.find(';', k)] if s.find(';', k) > 0 else ''
            handler = s[mm.end():k - 1].strip()
            line = s.count('\n', 0, mm.start()) + 1
            prefix, gtail = groups.get(var, ('', ''))
            full = '/' + '/'.join(x.strip('/') for x in (prefix, path) if x.strip('/'))
            fid = -1
            hm = re.match(r'^([\w.]+)$', handler)
            if hm:
                name = hm.group(1).split('.')[-1]
                cands = m.meth_by['cs'].get(name.lower(), [])
                fid = cands[0] if len(cands) == 1 else -1
            if fid < 0:
                fid = next((i for i, f in enumerate(m.F) if f[1] == fi and f[2] <= line <= f[3] and f[0] != '(top-level)'), m.top_of.get(fi, -1))
            chain = tail + ' ' + gtail
            lvl, gate = ('public', 'AllowAnonymous()') if 'AllowAnonymous' in chain else (('perm', 'RequireAuthorization(' + (re.search(r'RequireAuthorization\(([^)]*)\)', chain).group(1)) + ')') if re.search(r'RequireAuthorization\(\s*"', chain) else ('login', 'RequireAuthorization()') if 'RequireAuthorization' in chain else (('login', 'fallback policy (' + global_auth + ')') if global_auth else ('public?', '')))
            verb_l = 'ANY' if verb in ('Methods', 'Fallback') else verb.upper()
            B.add_entry('Minimal API endpoint', full, fid, handler[:80], lvl, gate_text=gate, owner=m.top_of.get(fi, -1), line=line, method=verb_l,
                        note=('Access: ' + gate) if gate else 'No RequireAuthorization() on the endpoint or its group.', route={'path': full, 'methods': verb_l, 'controller': handler[:80], 'file': rel, 'line': line})
            n += 1
    # Web Forms, handlers, web services
    for f in B.files:
        local = B.local_path(f[0], 'cs')
        if f[3] != 'cs' or local is None or f[0].endswith('.cs') or excl.search(local):
            continue
        fi = B.fidx[f[0]]
        if fi not in m.top_of:
            continue
        for kind, inherits, codebehind, page, _ in m.FACTS[m.top_of[fi]].get('view', []):
            if kind not in ('page', 'webhandler', 'webservice', 'servicehost', 'control', 'master') or not inherits:
                continue
            ci = m.class_index(inherits.split(',')[0].strip(), fi)
            if ci < 0:
                continue
            handlers = []
            for fid in m.METHODS_OF.get(ci, []):
                nm = m.F[fid][0]
                pts = ' '.join(m.META[fid][0].values())
                if kind == 'page' and (nm in ('Page_Load', 'Page_Init', 'Page_PreRender', 'OnLoad', 'OnInit') or re.search(r'EventArgs', pts)):
                    handlers.append((fid, 'POST' if 'EventArgs' in pts and nm not in ('Page_Load', 'Page_Init') else 'GET, POST'))
                elif kind == 'webhandler' and nm == 'ProcessRequest':
                    handlers.append((fid, 'ANY'))
                elif kind == 'webservice' and any(a.startswith('WebMethod') for a in m.ATTRS[fid]):
                    handlers.append((fid, 'POST'))
            for fid, verb in handlers:
                B.add_entry({'page': 'Web Forms page', 'webhandler': 'HTTP handler (.ashx)', 'webservice': 'ASMX web method', 'control': 'Web Forms control', 'master': 'Web Forms master page', 'servicehost': 'WCF service'}[kind],
                            '/' + local + ('' if kind != 'webservice' else '/' + m.F[fid][0]), fid, '', 'file', owner=m.top_of[fi], line=1, method=verb,
                            note='Requested directly by URL; access depends on web.config <authorization> rules and checks inside the handler.',
                            route={'path': '/' + local, 'methods': verb, 'controller': m.classes[ci][1]})
                n += 1
    # WCF contracts
    for ci, c in enumerate(m.classes):
        local = B.local_path(B.files[c[2]][0], 'cs')
        if B.files[c[2]][3] == 'cs' and local is not None and not excl.search(local) and c[0] == 'interface' and any(a.startswith('ServiceContract') for a in c[10] or []):
            impls = [x for x, cc in enumerate(m.classes) if any(i.split('.')[-1] == c[1] for i in cc[6])]
            for fid in m.METHODS_OF.get(ci, []):
                if any(a.startswith('OperationContract') for a in m.ATTRS[fid]):
                    t = next((m.resolve_method(x, m.F[fid][0]) for x in impls if m.resolve_method(x, m.F[fid][0]) is not None), fid)
                    B.add_entry('WCF operation', c[1] + '.' + m.F[fid][0], t, '', 'public?', owner=fid, line=m.F[fid][2], method='SOAP',
                                note='Service operation; access depends on the binding security and service authorization configuration.', route={'path': c[1] + '.' + m.F[fid][0], 'controller': c[1]})
                    n += 1
    if n:
        B.routes_declared.add('cs')
    B.notes.append('ASP.NET: controller actions, Razor Page handlers, minimal API endpoints, SignalR hub methods, gRPC services, Web Forms pages, .ashx handlers, .asmx and WCF operations are entry points. Action parameters are model-bound from the request, so they are treated as request data. Access comes from [Authorize]/[AllowAnonymous] (method, class, parent classes) and RequireAuthorization()/AllowAnonymous().'
                   + (' A fallback or global authorization policy was found in ' + global_auth + '; endpoints without attributes are shown as login required.' if global_auth else ''))
    B.limits.append('ASP.NET: global filters, authorization conventions, middleware order and web.config authorization are not evaluated; route constraints and areas are shown as written.')
