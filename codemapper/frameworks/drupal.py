"""Drupal 8 – 11.

Entry points: every route in *.routing.yml (not under tests/), with its handler (_controller, _form ->
buildForm / validateForm / submitForm, _entity_form / _entity_view / _entity_list through the entity type's
handlers) and its access requirements; dynamic route callbacks; REST resource plugins (#[RestResource]).
Hooks: invokeAll() / invoke() / alter() calls linked to procedural implementations (<module>_<hook> in
.module/.inc/.install/.theme files) and #[Hook('...')] methods; event subscribers. Roles: the standard
install profile's user.role.*.yml files. AccessManager::check() denies a route when no access check applies.
"""
import os
import re

from .. import yamlish
from . import _phpcommon as PC

NON_ACCESS = {'_format', '_method', '_content_type_format', '_module_dependencies', '_csrf_request_header_token'}


def version(B):
    if B.has_app_file('core/lib/Drupal.php'):
        mm = re.search(r"const\s+VERSION\s*=\s*'([^']+)'", B.read_app('core/lib/Drupal.php'))
        if mm:
            return mm.group(1)
    return ''


def _modules(B):
    """directory -> machine name, from *.info.yml."""
    out = {}
    for rel in B.all_files:
        if B.local_path(rel) is not None and rel.endswith('.info.yml'):
            out[os.path.dirname(rel)] = os.path.basename(rel)[:-9]
    return out


def prepare(B):
    m = B.m
    B.notes.append('Drupal: routes come from *.routing.yml files (test modules excluded). Access comes from the route requirements: _access, _permission, _role, _user_is_logged_in, _custom_access, _entity_access and the other access checks; AccessManager::check() denies the route when no check applies. Lowest role for a permission comes from the standard profile roles.')
    B.notes.append('Drupal: hooks link ModuleHandler::invokeAll()/invoke()/alter() calls to <module>_<hook>() functions and #[Hook] methods; event subscribers link EventDispatcher::dispatch() to getSubscribedEvents() maps (class constants resolved to their event names).')
    B.limits.append('Drupal: routes added by route subscribers (alterRoutes), JSON:API resources, Views displays and configuration entities are not read; access settings in configuration (permissions given to roles on a site) differ from the defaults shown.')
    B.cap_guards.update({'haspermission': 0, 'user_access': 0, 'accessresult::allowedifhaspermission': 1, 'accessresult::allowedifhaspermissions': 1})
    PC.alias_constant_hooks(B)
    fired = {r[0] for fa in m.FACTS for r in fa.get('hf', [])}
    mods = _modules(B)
    for fi, f in enumerate(B.files):
        rel = f[0]
        local = B.local_path(rel)
        if local is None or f[3] != 'php' or not re.search(r'\.(module|inc|install|theme|profile|engine)$', local) or '/tests/' in '/' + local or local.startswith('vendor/'):
            continue
        d = os.path.dirname(rel)
        mod = None
        while d and d not in mods:
            d = os.path.dirname(d)
        mod = mods.get(d) or os.path.basename(rel).split('.')[0]
        for fid in [i for i, x in enumerate(m.F) if x[1] == fi and x[4] < 0 and x[0] != '(top-level)']:
            n = m.F[fid][0]
            if n.lower().startswith(mod.lower() + '_'):
                hook = n[len(mod) + 1:]
                if hook in fired or hook.endswith('_alter') or hook.startswith(('preprocess', 'theme_suggestions', 'form_')):
                    B.add_listener(hook, fid, n, fid, m.F[fid][2], '', 'procedural hook')
    for fid, attrs in enumerate(m.ATTRS):
        if B.local_path(B.files[m.F[fid][1]][0]) is None:
            continue
        for a in attrs or []:
            mm = re.match(r'''(?:[\w\\]*\\)?(?:Hook|LegacyHook)\(\s*(?:hook:\s*)?['"]([\w]+)['"]''', a.strip())
            if mm:
                B.add_listener(mm.group(1), fid, m.cls_name(fid) + '::' + m.F[fid][0], fid, m.F[fid][2], '', '#[Hook]')
    for ci, c in enumerate(m.classes):
        if B.local_path(B.files[c[2]][0]) is None:
            continue
        for a in c[10] or []:
            mm = re.match(r'''(?:[\w\\]*\\)?Hook\(\s*['"]([\w]+)['"].*?method:\s*['"](\w+)['"]''', a.strip(), re.S)
            if mm:
                t = m.resolve_method(ci, mm.group(2))
                if t is not None:
                    B.add_listener(mm.group(1), t, c[1] + '::' + mm.group(2), t, m.F[t][2], '', '#[Hook] (class)')
    PC.subscribers(B)


def _entity_handlers(B):
    """entity type id -> {handler key or 'form.<op>': class name} from #[ContentEntityType(...)] / annotations."""
    m = B.m
    out = {}
    for ci, c in enumerate(m.classes):
        rel = B.files[c[2]][0]
        local = B.local_path(rel)
        if local is None or '/Entity/' not in '/' + local or '/tests/' in '/' + local:
            continue
        src = m.read(rel)
        head = src[:src.find('\nclass ' + c[1]) if ('\nclass ' + c[1]) in src else len(src)]
        mm = re.search(r'''(?:#\[(?:Content|Config)EntityType\(|@(?:Content|Config)EntityType\()''', head)
        if not mm:
            continue
        block = head[mm.start():]
        idm = re.search(r'''\bid\s*[:=]\s*['"]([\w]+)['"]''', block)
        if not idm:
            continue
        h = {}
        fm = re.search(r'''['"]form['"]\s*(?:=>|=)\s*[\[{](.*?)[\]}]\s*,?\s*\n''', block, re.S)
        if fm:
            for x in re.findall(r'''['"](\w+)['"]\s*(?:=>|=)\s*(?:['"]\\?([\w\\]+)['"]|\\?([\w\\]+)::class)''', fm.group(1)):
                h['form.' + x[0]] = (x[1] or x[2], c[2])
        for key in ('view_builder', 'list_builder', 'access'):
            km = re.search(r'''['"]''' + key + r'''['"]\s*(?:=>|=)\s*(?:['"]\\?([\w\\]+)['"]|\\?([\w\\]+)::class)''', block)
            if km:
                h[key] = (km.group(1) or km.group(2), c[2])
        out[idm.group(1)] = h
    return out


def _roles(B):
    """Read default role permissions from the standard installation profile."""
    base = 'core/profiles/standard/config/install/'
    rows = []
    for rel in B.all_files:
        local = B.local_path(rel)
        if local is not None and local.startswith(base) and re.match(r'user\.role\.\w+\.ya?ml$', local[len(base):]):
            try:
                d = yamlish.load(os.path.join(B.root, rel)) or {}
            except Exception:
                continue
            perms = [str(p) for p in (d.get('permissions') or [])]
            if d.get('is_admin'):
                perms = ['(every permission: is_admin)'] + perms
            rows.append((int(d.get('weight') or 0), str(d.get('label') or d.get('id')), perms, bool(d.get('is_admin'))))
    rows.sort()
    return rows


def _access(B, acc, services, lowest):
    """(level, note, gate fid) for a route's access requirements."""
    if not acc:
        return 'internal', 'No access requirement: AccessManager::check() denies the route when no access check applies.', -1
    if str(acc.get('_access', '')).upper() == 'TRUE':
        return 'public', "_access: 'TRUE' - anyone, including anonymous visitors.", -1
    if str(acc.get('_access', '')).upper() == 'FALSE' and len(acc) == 1:
        return 'internal', "_access: 'FALSE' - never reachable directly.", -1
    if str(acc.get('_user_is_logged_in', '')).upper() == 'FALSE' and len(acc) == 1:
        return 'public', '_user_is_logged_in: FALSE - anonymous visitors only.', -1
    if str(acc.get('_user_is_logged_in', '')).upper() == 'TRUE' and set(acc) <= {'_user_is_logged_in', '_csrf_token'}:
        return 'login', 'Any logged-in user' + (' with a valid CSRF token.' if '_csrf_token' in acc else '.'), -1
    parts, gate_fid = [], -1
    if '_permission' in acc:
        perms = re.split(r'[+,]', str(acc['_permission']))
        parts.append('permission ' + ' / '.join(p.strip() for p in perms) + ' (lowest default role: ' + ', '.join(lowest(p.strip()) or '?' for p in perms) + ')')
    if '_custom_access' in acc:
        gate_fid, _ = PC.controller_fid(B, acc['_custom_access'], services, None, 'access')
        parts.append('custom access callback')
    if '_csrf_token' in acc:
        parts.append('CSRF token')
    for k in acc:
        if k not in ('_permission', '_custom_access', '_csrf_token'):
            parts.append(k + ' = ' + str(acc[k]))
    return 'perm', 'Access: ' + '; '.join(parts) + '. All requirements must allow access.', gate_fid


RX_REQ = re.compile(r'requirements\s*:\s*\[(.*?)\]', re.S)
RX_KV = re.compile(r'''['"](_\w+)['"]\s*=>\s*['"]([^'"]*)['"]''')
RX_NAME = re.compile(r'''\bname\s*:\s*['"]([^'"]+)['"]''')


def entries(B):
    m = B.m
    B.routes_declared.add('php')
    services = PC.load_services(B)
    ents = _entity_handlers(B)
    roles = _roles(B)
    B.roles = [[r[1], r[2]] for r in roles]
    admin_idx = next((i for i, r in enumerate(roles) if r[3]), None)

    def lowest(perm):
        for i, r in enumerate(roles):
            if perm in r[2]:
                return r[1]
        return roles[admin_idx][1] if admin_idx is not None else ''

    handlers = {'ctrl': [], 'build': [], 'submit': [], 'validate': []}
    for rel in B.all_files:
        local = B.local_path(rel)
        if local is None or not local.endswith('.routing.yml') or '/tests/' in '/' + local or local.startswith('vendor/'):
            continue
        try:
            d = yamlish.load(os.path.join(B.root, rel)) or {}
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        src_lines = B.read(rel).split('\n')
        fi = None
        for name, r in d.items():
            ln = next((i + 1 for i, L in enumerate(src_lines) if L.startswith(name + ':')), 0)
            if name == 'route_callbacks':
                for cb in (r or []):
                    t, txt = PC.controller_fid(B, cb, services, fi, 'routes')
                    B.add_entry('Drupal dynamic routes', str(cb), t, txt, 'internal', note='route_callbacks: this method returns routes built at runtime; read it for their paths and requirements.',
                                route={'path': str(cb), 'extra': {'defined in': rel}})
                continue
            if not isinstance(r, dict) or 'path' not in r:
                continue
            dflt = r.get('defaults') or {}
            req = r.get('requirements') or {}
            opts = r.get('options') or {}
            meths = r.get('methods') or ''
            if isinstance(meths, list):
                meths = ', '.join(str(x) for x in meths)
            path = str(r['path'])
            acc = {k: v for k, v in req.items() if k not in NON_ACCESS}
            gate_text = '; '.join(k + ': ' + str(v) for k, v in acc.items())
            lvl, note, gate_fid = _access(B, acc, services, lowest)
            route = {'path': path, 'methods': meths, 'name': name, 'reqs': gate_text, 'file': rel, 'line': ln,
                     'extra': {k: str(v) for k, v in list(dflt.items()) + [('options', ', '.join(str(k) + (': ' + str(v) if v is not True else '') for k, v in opts.items() if not isinstance(v, dict)))] if v}}
            ri = None
            targets = []
            if '_controller' in dflt:
                t, txt = PC.controller_fid(B, dflt['_controller'], services, fi)
                targets.append(('', t, txt, 'ctrl'))
            if '_form' in dflt:
                for meth, hk, k in (('GET', 'buildForm', 'build'), ('POST', 'validateForm', 'validate'), ('POST', 'submitForm', 'submit')):
                    t, txt = PC.controller_fid(B, str(dflt['_form']) + '::' + hk, services, fi)
                    targets.append((meth, t, txt, k))
            for key, meths_h in (('_entity_form', (('GET', 'form', 'build'), ('POST', 'validateForm', 'validate'), ('POST', 'save', 'submit'), ('POST', 'submitForm', 'submit'))),
                                 ('_entity_view', (('GET', 'view', 'ctrl'),)), ('_entity_list', (('GET', 'render', 'ctrl'),))):
                if key not in dflt:
                    continue
                spec = str(dflt[key])
                et, _, op = spec.partition('.')
                eh = ents.get(et, {})
                hkey = 'form.' + (op or 'default') if key == '_entity_form' else ('view_builder' if key == '_entity_view' else 'list_builder')
                cls = eh.get(hkey) or (eh.get('form.default') if key == '_entity_form' else None)
                for meth, hk, k in meths_h:
                    t = -1
                    if cls:
                        ci = m.class_index(cls[0], cls[1])
                        r_ = m.resolve_method(ci, hk) if ci >= 0 else None
                        t = -1 if r_ is None else r_
                    if t >= 0 or hk in ('form', 'view', 'render'):
                        targets.append((meth, t, key + ': ' + spec, k))
            if not targets:
                targets.append(('', -1, '(no handler in defaults)', 'ctrl'))
            for meth, t, txt, k in targets:
                rt = route if ri is None else None
                ri_new = B.add_entry('Drupal route', path, t, txt, lvl, gate_fid, gate_text, -1, ln, note, (meth or meths or 'GET, POST'), rt)
                if ri is None:
                    ri = ri_new
                else:
                    B.entries[-1][11] = ri
                if t >= 0:
                    handlers[k].append(t)
    # REST resource plugins
    for ci, c in enumerate(m.classes):
        rel = B.files[c[2]][0]
        local = B.local_path(rel)
        if local is None or '/tests/' in '/' + local:
            continue
        src_head = None
        for a in c[10] or []:
            if a.strip().startswith('RestResource('):
                src = m.read(rel)
                k = src.find('#[RestResource(')
                block = src[k:src.find(')]', k) + 2] if k >= 0 else a
                rid = (re.search(r'''\bid:\s*['"]([\w:.-]+)['"]''', block) or [None, c[1]])[1]
                paths = dict(re.findall(r'''['"](\w+)['"]\s*=>\s*['"]([^'"]+)['"]''', block))
                for meth in ('get', 'post', 'patch', 'delete', 'put'):
                    t = m.meth.get((ci, meth))
                    if t is None:
                        continue
                    p = paths.get('create' if meth == 'post' and 'create' in paths else 'canonical', '/' + rid)
                    B.add_entry('REST resource', p, t, '', 'perm', note="REST module resource: needs the 'restful " + meth + ' ' + rid + "' permission when enabled, plus the configured authentication providers.",
                                method=meth.upper(), route={'path': p, 'methods': meth.upper(), 'controller': c[1], 'extra': {'plugin id': rid}})
                    handlers['ctrl'].append(t)
    # dispatchers
    hk = m.fid_of('HttpKernel', 'handleRaw')
    if hk >= 0:
        B.add_dispatch(hk, handlers['ctrl'], B.first_dyn_line(hk), 'calls the controller resolved for the matched route ($controller(...$arguments))')
    for cname, mname, k, note in (('FormBuilder', 'retrieveForm', 'build', 'calls the form object\'s buildForm()'),
                                  ('FormValidator', 'executeValidateHandlers', 'validate', 'calls the form\'s validateForm() / #validate handlers'),
                                  ('FormSubmitter', 'executeSubmitHandlers', 'submit', 'calls the form\'s submitForm() / #submit handlers')):
        f = m.fid_of(cname, mname)
        if f >= 0:
            B.add_dispatch(f, handlers[k], B.first_dyn_line(f), note)
    B.extra['bootstrap'] = [B.app_path(p) for p in ('index.php', 'core/includes/bootstrap.inc', 'autoload.php') if B.app_path(p) in B.fidx]
    B._drupal = (services, lowest)


def after_flows(B):
    m = B.m
    # #[Route(...)] attributes on Drupal controllers carry Drupal access requirements
    services, lowest = getattr(B, '_drupal', ({}, lambda p: ''))
    for e in B.entries:
        if e[0] != 'Route (attribute)' or e[11] < 0:
            continue
        txt = ' '.join(B.routes[e[11]].get('attrs') or [])
        rm = RX_REQ.search(txt)
        acc = {k: v for k, v in RX_KV.findall(rm.group(1)) if k not in NON_ACCESS} if rm else {}
        lvl, note, gf = _access(B, acc, services, lowest)
        e[0], e[5], e[6], e[7], e[10] = 'Drupal route', lvl, gf, '; '.join(k + ': ' + v for k, v in acc.items()), note + ' (declared with #[Route] on the controller method)'
        nm = RX_NAME.search(txt)
        B.routes[e[11]].update({'reqs': e[7], 'name': nm.group(1) if nm else ''})
    if B.app_path('core/lib/Drupal.php') not in B.fidx:
        return
    login = [e for e in B.entries if e[0] == 'Drupal route' and e[1] == '/user/login']
    logout = [e for e in B.entries if e[0] == 'Drupal route' and e[1] == '/user/logout']
    roles = dict(B.roles)
    block_alter = [l for h in m.HOOKS if h[0] == 'block_alter' for l in h[3] if l[2].startswith('NodeBlockHooks::')]
    # Source archives may omit Symfony's constant definition; keep that boundary explicit.
    response_value = PC.const_value(B, 'Symfony\\Component\\HttpKernel\\KernelEvents', 'RESPONSE')
    response_key = response_value or '{KernelEvents::RESPONSE}'
    resp = m.hidx.get(response_key)
    response_check = ('KernelEvents::RESPONSE subscribers are linked to the kernel.response event'
                      if response_value else
                      'KernelEvents::RESPONSE subscribers retain their symbolic event name without its external definition')
    if not response_value:
        B.limits.append('Drupal: the Symfony KernelEvents::RESPONSE definition is outside the scanned source; response subscribers retain a symbolic event name.')
    B.kat += [
        ('/user/login is a form route for anonymous visitors (_user_is_logged_in: FALSE)', bool(login) and login[0][5] == 'public' and any(m.F[e[3]][0] == 'buildForm' for e in login if e[3] >= 0)),
        ('/user/logout needs a logged-in user and a CSRF token', bool(logout) and logout[0][5] == 'login'),
        ("Authenticated user role holds 'access content'", 'access content' in (roles.get('Authenticated user') or [])),
        ("#[Hook('block_alter')] in NodeBlockHooks is linked to the block_alter hook", bool(block_alter)),
        (response_check, resp is not None and any(l[2].startswith('RedirectResponseSubscriber::') for l in m.HOOKS[resp][3])),
    ]
