"""Joomla 4 / 5 / 6.

Entry points:
  * component controller tasks: every public method of a controller class and its parents, except methods
    declared on BaseController ('display' excepted), as BaseController::__construct builds its task map;
    site (components/), administrator (administrator/components/) and API (api/components/) applications;
  * web services routes: createCRUDRoutes() and new Route(...) in plugins/webservices (public GET routes marked);
  * com_ajax: plugin methods onAjax<Name> and module helper methods <name>Ajax;
  * plugin event listeners: getSubscribedEvents() maps and legacy on<Event> methods of plugin classes.
Roles: the default user groups and root asset rules from installation/sql/mysql/base.sql.
"""
import re

GROUP_ORDER = ['Public', 'Guest', 'Registered', 'Author', 'Editor', 'Publisher', 'Manager', 'Administrator', 'Super Users']
APP = (('api/components/', 'API', 'token', 'API application: the request must authenticate through an api-authentication plugin (token or basic), unless the route is marked public.'),
       ('administrator/components/', 'Administrator', 'login', 'Administrator application: a logged-in user with core.login.admin is needed; the task itself checks the component permission.'),
       ('components/', 'Site', 'public', 'Site application: reachable by visitors; the task must check the user and token itself.'))


def _prefix(B):
    """Find one Joomla installation without changing the requested scan root."""
    if not hasattr(B, '_joomla_prefix'):
        markers = ('libraries/src/Version.php', 'administrator/manifests/files/joomla.xml',
                   'libraries/src/MVC/Controller/BaseController.php')
        roots = {rel[:-len(marker)] for rel in B.all_files for marker in markers
                 if rel == marker or rel.endswith('/' + marker)}
        if not roots:
            # A focused scan may exclude libraries/ and administrator/. Canonical
            # extension layouts still identify the application prefix; do not
            # infer it from arbitrary filenames or from the name of the wrapper.
            layouts = (
                r'^(.*?)(?:(?:administrator|api)/)?components/com_[^/]+/src/Controller/[^/]+\.php$',
                r'^(.*?)(?:administrator/)?modules/mod_[^/]+/src/Helper/[^/]+\.php$',
                r'^(.*?)plugins/[^/]+/[^/]+/(?:src/(?:Extension|Subscriber)/.*\.php|[^/]+\.(?:php|xml))$',
            )
            roots = {match.group(1) for rel in B.all_files for pattern in layouts
                     for match in [re.match(pattern, rel)] if match}
        if len(roots) > 1:
            raise SystemExit('Multiple Joomla application roots were found: ' +
                             ', '.join(sorted(p.rstrip('/') or '.' for p in roots)) +
                             '. Map each application directory separately, or exclude the others.')
        B._joomla_prefix = next(iter(roots), '')
    return B._joomla_prefix


def _path(B, rel):
    return _prefix(B) + rel


def _local(B, rel):
    prefix = _prefix(B)
    return rel[len(prefix):] if rel.startswith(prefix) else ''


def version(B):
    p = _path(B, 'libraries/src/Version.php')
    if p in B.all_files:
        s = B.read(p)
        parts = [re.search(r'const\s+' + k + r'_VERSION\s*=\s*(\d+)', s) for k in ('MAJOR', 'MINOR', 'PATCH')]
        if all(parts):
            return '.'.join(x.group(1) for x in parts)
    return ''


def prepare(B):
    m = B.m
    prefix = _prefix(B)
    if prefix:
        from ..core import subsystem_auto
        B.entry_path_prefixes = getattr(B, 'entry_path_prefixes', {})
        B.entry_path_prefixes['php'] = prefix
        B.notes.append('Joomla application root: ' + prefix + ' (file paths remain relative to the selected source folder).')
        consts = B.profiles['php'].get('include_constants', {})
        for name, value in list(consts.items()):
            if name.startswith('JPATH_') and isinstance(value, str) and not re.match(r'^/|^[A-Za-z]:', value):
                consts[name] = prefix + value
        sub_rules = [(name, re.compile(pattern)) for name, pattern in B.profiles['php'].get('subsystems', [])]
        for row in B.files:
            local = _local(B, row[0])
            if local and row[3] in ('php', 'js', 'minjs'):
                row[1] = next((name for name, pattern in sub_rules if pattern.search(local)), subsystem_auto(local))
    B.notes.append('Joomla: a controller task is any public method of the controller class or its parents except those declared on BaseController (display excepted), as BaseController builds its task map; the task is called as index.php?option=com_x&task=<controller>.<method>. API routes come from createCRUDRoutes() and new Route() in the web services plugins.')
    B.notes.append('Joomla: plugin events link $app->triggerEvent() / dispatcher ->dispatch() calls to plugin methods registered in getSubscribedEvents() or named on<Event> in classes extending CMSPlugin.')
    B.limits.append('Joomla: menu items, router rules, component access settings and per-item ACL in the database are not known statically; the access level shown is that of the application (site, administrator, API).')
    B.cap_guards.update({'authorise': 0, 'authorize': 0})
    # event listeners
    for ci, c in enumerate(m.classes):
        rel = _local(B, B.files[c[2]][0])
        if not rel.startswith(('plugins/', 'administrator/components/', 'components/', 'libraries/src/')):
            continue
        gse = m.meth.get((ci, 'getsubscribedevents'))
        seen = set()
        if gse is not None:
            body = m.body(gse)
            for mm in re.finditer(r"""['"](on\w+)['"]\s*=>\s*(?:\[\s*)?['"](\w+)['"]""", body):
                t = m.resolve_method(ci, mm.group(2))
                if t is not None:
                    B.add_listener(mm.group(1), t, c[1] + '::' + mm.group(2), gse, m.F[gse][2] + body[:mm.start()].count('\n'), '', 'subscriber')
                    seen.add(mm.group(1).lower())
        if rel.startswith('plugins/') and B.extends_any(ci, ['CMSPlugin']):
            for fid in m.METHODS_OF.get(ci, []):
                n = m.F[fid][0]
                if re.match(r'on[A-Z]\w+$', n) and n.lower() not in seen and 'public' in (m.VIS[fid] or 'public'):
                    B.add_listener(n, fid, c[1] + '::' + n, fid, m.F[fid][2], '', 'on<Event> method')


def _task_methods(B, ci, base_methods):
    m = B.m
    out, seen = [], set()
    for c in B.class_and_ancestors(ci):
        for fid in m.METHODS_OF.get(c, []):
            n = m.F[fid][0].lower()
            vis = m.VIS[fid]
            if n in seen or 'private' in vis or 'protected' in vis or n.startswith('__'):
                continue
            seen.add(n)
            if n == 'display' or n not in base_methods:
                out.append((n, fid))
    return out


def entries(B):
    m = B.m
    B.routes_declared.add('php')
    base = m.class_index('BaseController', B.fidx.get(_path(B, 'libraries/src/MVC/Controller/BaseController.php')))
    base_methods = {m.F[f][0].lower() for f in m.METHODS_OF.get(base, [])} if base >= 0 else set()
    all_tasks = []
    ctrl_by_name = {}
    for ci, c in enumerate(m.classes):
        rel = _local(B, B.files[c[2]][0])
        if c[0] != 'class' or '/src/Controller/' not in rel or '/tests/' in rel:
            continue
        app = next((a for a in APP if rel.startswith(a[0])), None)
        if not app:
            continue
        mm = re.match(r'(?:administrator/|api/)?components/(com_\w+)/', rel)
        comp = mm.group(1) if mm else ''
        cname = re.sub(r'Controller$', '', c[1]).lower()
        ctrl_by_name[(app[1], comp, cname)] = ci
        for n, fid in _task_methods(B, ci, base_methods):
            if app[1] == 'API':
                continue   # API tasks are listed through their routes below
            task = (cname + '.' + n) if cname not in ('display', '') else n
            label = 'index.php?option=' + comp + ('&task=' + task if not (n == 'display' and cname == 'display') else '&view=…')
            if app[1] == 'Administrator':
                label = 'administrator/' + label
            B.add_entry(app[1] + ' controller task', label, fid, '', app[2], owner=fid, line=m.F[fid][2],
                        note=app[3], route={'path': label, 'controller': c[1], 'methods': 'GET, POST', 'extra': {'component': comp, 'task': task, 'application': app[1]}})
            all_tasks.append(fid)
    # API routes
    for rel in B.all_files:
        if not (_local(B, rel).startswith('plugins/webservices/') and rel.endswith('.php')):
            continue
        src = B.read(rel)
        owner = m.top_of.get(B.fidx.get(rel, -1), -1)
        for mm in re.finditer(r"(createCRUDRoutes|createAdapterReadRoutes|createMediaCRUDRoutes)\(|new\s+Route\(", src):
            args = _call_args(src, mm.end())
            if args is None:
                continue
            ln = src[:mm.start()].count('\n') + 1
            if mm.group(1):
                if mm.group(1) != 'createCRUDRoutes' or len(args) < 2:
                    continue
                base_path, ctrl = _lit(args[0]), _lit(args[1])
                if not base_path or not ctrl:
                    continue
                dflt = args[2] if len(args) > 2 else '[]'
                comp = _component(dflt, src, mm.start())
                pg = (args[3].strip().lower() == 'true') if len(args) > 3 else False
                pub_all = _public(dflt, src, mm.start())
                for meth, path, task, getr in (('GET', '', 'displayList', True), ('GET', '/:id', 'displayItem', True), ('POST', '', 'add', False), ('PATCH', '/:id', 'edit', False), ('DELETE', '/:id', 'delete', False)):
                    pub = pub_all if pub_all is not None else (pg if getr else False)
                    _api(B, m, ctrl_by_name, all_tasks, rel, owner, ln, meth, '/api/index.php/' + base_path + path, ctrl, task, comp, pub)
            else:
                if len(args) < 3:
                    continue
                path, ct = _lit(args[1]), _lit(args[2])
                if not path or not ct or '.' not in ct:
                    continue
                ctrl, task = ct.split('.', 1)
                dflt = args[4] if len(args) > 4 else '[]'
                comp = _component(dflt, src, mm.start())
                pub = _public(dflt, src, mm.start())
                for meth in re.findall(r"'(\w+)'", args[0]):
                    _api(B, m, ctrl_by_name, all_tasks, rel, owner, ln, meth, '/api/index.php/' + path, ctrl, task, comp, bool(pub))
    # com_ajax: plugins (onAjax<Name>) and modules (<method>Ajax in the module helper)
    seen_ajax = set()
    for h in list(m.HL):
        if h.lower().startswith('onajax'):
            for owner, cbid, cbtxt, line, pri, kind, dyn in m.HL[h]:
                rel = _local(B, B.files[m.F[owner][1]][0])
                if not rel:
                    continue
                if (h.lower(), cbid) in seen_ajax:
                    continue
                seen_ajax.add((h.lower(), cbid))
                grp = (re.match(r'plugins/([\w-]+)/([\w-]+)/', rel) or [None, '', ''])
                B.add_entry('com_ajax plugin', 'index.php?option=com_ajax&plugin=' + (h[6:].lower() or '?') + '&group=' + (grp[1] if grp[0] else '?') + '&format=json', cbid, cbtxt, 'public',
                            owner=owner, line=line, note='com_ajax fires onAjax<Plugin> for site visitors (the plugin must be enabled); the method must check the user and token itself.')
    for ci, c in enumerate(m.classes):
        rel = _local(B, B.files[c[2]][0])
        mm = re.match(r'(administrator/)?modules/(mod_\w+)/src/Helper/', rel)
        if not mm:
            continue
        for fid in B.method_fids(ci, public_only=False):
            n = m.F[fid][0]
            if n.endswith('Ajax') and 'private' not in m.VIS[fid] and 'protected' not in m.VIS[fid]:
                B.add_entry('com_ajax module', ('administrator/' if mm.group(1) else '') + 'index.php?option=com_ajax&module=' + mm.group(2)[4:] + '&method=' + n[:-4] + '&format=json', fid, '',
                            'login' if mm.group(1) else 'public', owner=fid, line=m.F[fid][2], note='com_ajax calls <method>Ajax on the module helper; the method must check the user and token itself.')
    # dispatchers: BaseController::execute runs the task method; com_ajax runs plugins/helpers
    ex = m.resolve_method(base, 'execute') if base >= 0 else None
    if ex is not None:
        B.add_dispatch(ex, all_tasks, B.first_dyn_line(ex), 'runs the requested task method ($this->$doTask())')
    # roles from base.sql
    sql = _path(B, 'installation/sql/mysql/base.sql')
    if sql in B.all_files:
        s = B.read(sql)
        groups = {}
        gm = re.search(r"INSERT INTO `#__usergroups`[^;]*?VALUES(.*?);", s, re.S)
        for row in re.findall(r"\((\d+),\s*(\d+),\s*\d+,\s*\d+,\s*'([^']+)'\)", gm.group(1) if gm else ''):
            groups[int(row[0])] = (int(row[1]), row[2])
        rm = re.search(r"'root\.1',\s*'Root Asset',\s*'(\{.*?\})'\)", s)
        if groups and rm:
            import json
            rules = json.loads(rm.group(1))
            caps = {g: set() for g in groups}
            for action, allow in rules.items():
                for gid, v in allow.items():
                    if v == 1 and int(gid) in caps:
                        caps[int(gid)].add(action)

            def eff(g, seen=()):
                out = set(caps.get(g, set()))
                p = groups[g][0]
                if p and p in groups and p not in seen:
                    out |= eff(p, seen + (g,))
                return out
            order = sorted(groups, key=lambda g: GROUP_ORDER.index(groups[g][1]) if groups[g][1] in GROUP_ORDER else 99)
            B.roles = [[groups[g][1], sorted(eff(g) | ({'(everything: core.admin)'} if 'core.admin' in eff(g) else set()))] for g in order]


def after_flows(B):
    m = B.m
    if _path(B, 'libraries/src/Version.php') not in B.fidx:
        return
    roles = dict(B.roles)
    hc = [e for e in B.entries if e[0] == 'API route' and e[1].endswith('/v1/joomlaupdate/healthcheck')]
    base = m.class_index('BaseController', B.fidx.get(_path(B, 'libraries/src/MVC/Controller/BaseController.php')))
    ex = m.resolve_method(base, 'execute') if base >= 0 else None
    save = next((e[3] for e in B.entries if e[0] == 'Administrator controller task' and e[1] == 'administrator/index.php?option=com_content&task=article.save'), -1)
    B.kat += [
        ('API route /v1/joomlaupdate/healthcheck is marked public in its route defaults', bool(hc) and hc[0][5] == 'public'),
        ('BaseController::execute dispatches to com_content article.save (FormController::save)', ex is not None and save >= 0 and save in B.X[ex][0::2] and m.F[save][0] == 'save'),
        ('Super Users group holds core.admin (root asset rules)', 'core.admin' in (roles.get('Super Users') or [])),
        ('Registered group holds core.login.site', 'core.login.site' in (roles.get('Registered') or [])),
    ]


def _call_args(src, start):
    """Top-level argument texts of the call whose '(' ends at start."""
    depth, q, cur, out, j = 1, None, '', [], start
    while j < len(src) and depth:
        ch = src[j]
        if q:
            cur += ch
            if ch == '\\':
                cur += src[j + 1]
                j += 1
            elif ch == q:
                q = None
        elif ch in '\'"':
            q = ch
            cur += ch
        elif ch in '([{':
            depth += 1
            cur += ch
        elif ch in ')]}':
            depth -= 1
            if depth:
                cur += ch
        elif ch == ',' and depth == 1:
            out.append(cur.strip())
            cur = ''
        else:
            cur += ch
        j += 1
    if cur.strip():
        out.append(cur.strip())
    return out if not depth else None


def _lit(t):
    t = t.strip()
    return t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in '\'"' else None


def _value_text(expr, src, pos):
    """The text of an array expression; a variable is replaced by its last assignment before pos."""
    expr = expr.strip()
    mm = re.fullmatch(r'\$(\w+)', expr)
    if mm:
        assigns = list(re.finditer(r'\$' + mm.group(1) + r'\s*=\s*([^;]+);', src[:pos]))
        if assigns:
            return _value_text(assigns[-1].group(1), src, assigns[-1].start())
        return ''
    inner = re.findall(r'\$(\w+)', expr)
    out = expr
    for v in inner:
        if v not in ('this', 'publicGets'):
            out += ' ' + _value_text('$' + v, src, pos)
    return out


def _public(expr, src, pos):
    """True / False when the route defaults say so, None when not stated."""
    t = _value_text(expr, src, pos)
    vals = re.findall(r"'public'\s*=>\s*(\w+|\$\w+)", t)
    if not vals:
        return None
    return vals[-1].lower() == 'true'


def _component(expr, src, pos):
    mm = re.search(r"'component'\s*=>\s*'(com_\w+)'", _value_text(expr, src, pos))
    return mm.group(1) if mm else ''


def _api(B, m, ctrl_by_name, all_tasks, rel, owner, ln, meth, path, ctrl, task, comp, pub):
    ci = ctrl_by_name.get(('API', comp, ctrl.lower()), -1)
    t = m.resolve_method(ci, task) if ci >= 0 else None
    B.add_entry('API route', path, -1 if t is None else t, (ctrl + '.' + task) if t is None else '', 'public' if pub else 'token', owner=owner, line=ln, method=meth,
                note=('Route defaults set public => true: the API application does not require authentication for it (the controller may still check its own token or permission).' if pub else 'Needs API authentication (token or basic) and core.login.api; the controller checks component permissions.'),
                route={'path': path, 'methods': meth, 'controller': m.classes[ci][1] if ci >= 0 else ctrl, 'extra': {'component': comp, 'task': ctrl + '.' + task, 'defined in': rel}})
    if t is not None:
        all_tasks.append(t)
