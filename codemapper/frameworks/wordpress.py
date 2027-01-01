"""WordPress core, plugins and themes.

Entry points: REST routes (register_rest_route, with controller subclasses and core post types / taxonomies
expanded), admin-ajax actions (wp_ajax_ / wp_ajax_nopriv_), admin-post actions, XML-RPC methods, shortcodes,
blocks (block.json), cron events and entry files. Roles come from populate_roles*() in schema.php and meta
capabilities from map_meta_cap(), when those files are in the analysed tree (WordPress core).
"""
import json
import os
import re

from ..includes import split_top

METHODS = {'WP_REST_Server::READABLE': 'GET', 'WP_REST_Server::CREATABLE': 'POST', 'WP_REST_Server::EDITABLE': 'POST, PUT, PATCH',
           'WP_REST_Server::DELETABLE': 'DELETE', 'WP_REST_Server::ALLMETHODS': 'GET, POST, PUT, PATCH, DELETE'}
ROLE_ORDER = ['subscriber', 'contributor', 'author', 'editor', 'administrator']
# Hooks fired by Core's wp-comments-post.php submission path; plugin-only maps cannot trace the Core side.
COMMENT_SUBMISSION_HOOKS = {
    'pre_comment_on_post': 'wp_handle_comment_submission, before later submission checks',
    'preprocess_comment': 'wp_new_comment, before comment sanitization',
    'wp_insert_comment': 'wp_insert_comment, after insertion (also fired by other callers)',
    'comment_post': 'wp_new_comment, after insertion',
    'comment_post_redirect': 'wp-comments-post.php, after successful submission',
}


def version(B):
    if B.has_app_file('wp-includes/version.php'):
        mm = re.search(r"\$wp_version\s*=\s*'([^']+)'", B.read_app('wp-includes/version.php'))
        if mm:
            return re.sub(r'-.*$', '', mm.group(1))
    return ''


def prepare(B):
    B.include_aliases[B.app_path('wp-config.php')] = B.app_path('wp-config-sample.php')   # the site config is not shipped; its template is
    B.include_aliases['wp-config.php'] = B.app_path('wp-config-sample.php')
    B.include_fallback.append(B.app_path('wp-admin'))
    B.notes.append("WordPress: REST routes registered by a parent controller are listed once per subclass that runs that registration; core post types and taxonomies with show_in_rest are expanded. Gates come from the REST permission_callback (__return_true or a missing callback = no login), wp_ajax_ / wp_ajax_nopriv_, admin_post_ / admin_post_nopriv_, XML-RPC handlers that call login(), and auth_redirect() in an entry file's include chain.")
    B.notes.append('WordPress: role capabilities come from populate_roles*() in wp-admin/includes/schema.php and meta capabilities from the case blocks of map_meta_cap(); the role shown is the lowest default role holding one of them. Plugins and filters can change both.')
    B.limits.append('WordPress: plugins and themes add hooks, routes and callbacks at runtime; only what the analysed code registers is shown.')
    B.cap_guards.update({'current_user_can': 0, 'user_can': 1, 'author_can': 1, 'current_user_can_for_site': 1, 'current_user_can_for_blog': 1, 'user_can_for_site': 2})


def _class_props(B, ci, cache, seen=None):
    """Cache inherited namespace, route-base and constant values for REST templates."""
    seen = seen or set()
    if ci in cache:
        return cache[ci]
    props = {}
    if ci >= 0 and ci not in seen:
        seen.add(ci)
        if B.m.PARENT[ci] >= 0:
            props.update(_class_props(B, B.m.PARENT[ci], cache, seen))
        body = B.m.class_body(ci)
        for cm in re.finditer(r"\bconst\s+(\w+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*;", body):
            props['const:' + cm.group(1)] = cm.group(2).replace("\\'", "'")
        for p in ('namespace', 'rest_base', 'parent_base'):
            mm = (re.search(r'\$this->' + p + r"\s*=\s*'([^']*)'\s*;", body) or re.search(r'(?:protected|public|private)\s+\$' + p + r"\s*=\s*'([^']*)'", body)
                  or re.search(r'\$this->' + p + r"\s*=\s*[^;]*?'([^']*)'\s*;", body))
            if mm:
                props[p] = mm.group(1)
    cache[ci] = props
    return props


def eval_route(expr, props):
    """Expand supported literal REST route expressions, preserving unresolved placeholders."""
    e = expr.strip()
    if e.startswith('sprintf(') and e.endswith(')'):
        args = split_top(e[8:-1], ',')
        fmt, vals = eval_route(args[0], props), [eval_route(a, props) for a in args[1:]]
        seq = iter(vals)

        def sub(mm):
            if mm.group(0) == '%%':
                return '%'
            if mm.group(1):
                k = int(mm.group(1)) - 1
                return vals[k] if k < len(vals) else mm.group(0)
            return next(seq, mm.group(0))
        return re.sub(r'%%|%(?:(\d+)\$)?[sd]', sub, fmt)
    pieces = split_top(e, '.')
    if len(pieces) > 1:
        return ''.join(eval_route(x, props) for x in pieces)
    if len(e) >= 2 and e[0] == "'" and e[-1] == "'":
        return re.sub(r"\\([\\'])", r'\1', e[1:-1])
    if len(e) >= 2 and e[0] == '"' and e[-1] == '"':
        return re.sub(r'\{?\$(\w+)\}?', r'{\1}', e[1:-1])
    mm = re.fullmatch(r'\$this->(\w+)', e)
    if mm:
        return props.get(mm.group(1), '{' + mm.group(1) + '}')
    mm = re.fullmatch(r'(?:self|static|[A-Za-z_]\w*)::([A-Z_][A-Z0-9_]*)', e)
    if mm:
        return props.get('const:' + mm.group(1), '{' + e + '}')
    if e.startswith('$'):
        return '{' + e.lstrip('$') + '}'
    return '{' + e + '}'


def _core_rest_objects(B, rel, fn_name, default_ctrl):
    """Read built-in post-type or taxonomy registrations exposed through REST."""
    rel = B.app_path(rel)
    if rel not in B.fidx:
        return []
    src = B.read(rel)
    cut = src.find('function ' + fn_name + '(')
    out = []
    for chunk in re.split(r'\b' + fn_name + r'\(', src[:cut] if cut > 0 else src)[1:]:
        name = re.search(r"'([\w-]+)'", chunk)
        if not name or not re.search(r"'show_in_rest'\s*=>\s*true", chunk):
            continue
        base = re.search(r"'rest_base'\s*=>\s*'([^']+)'", chunk)
        ctrl = re.search(r"'rest_controller_class'\s*=>\s*'([^']+)'", chunk)
        nsm = re.search(r"'rest_namespace'\s*=>\s*'([^']+)'", chunk)
        sup = None
        sm = re.search(r"'supports'\s*=>\s*(array\(|\[)", chunk)
        if sm:
            depth, j = 1, sm.end()
            while j < len(chunk) and depth:
                depth += {'(': 1, '[': 1, ')': -1, ']': -1}.get(chunk[j], 0)
                j += 1
            sup = set()
            for item in split_top(chunk[sm.end():j - 1], ','):
                km = re.match(r"'([\w:-]+)'\s*(=>\s*(.*))?$", item, re.S)
                if km and not (km.group(3) or '').strip().startswith('false'):
                    sup.add(km.group(1))
        if sup is None:
            sup = {'title', 'editor', 'autosave'}
        elif 'editor' in sup and not re.search(r"'autosave'\s*=>\s*false", chunk):
            sup.add('autosave')
        rcls = re.search(r"'revisions_rest_controller_class'\s*=>\s*'([^']+)'", chunk)
        acls = re.search(r"'autosave_rest_controller_class'\s*=>\s*'([^']+)'", chunk)
        out.append((name.group(1), base.group(1) if base else name.group(1), ctrl.group(1) if ctrl else default_ctrl, nsm.group(1) if nsm else 'wp/v2',
                    sup, rcls.group(1) if rcls else 'WP_REST_Revisions_Controller', acls.group(1) if acls else 'WP_REST_Autosaves_Controller'))
    return out


def _schema_rows(B, fid):
    """Extract REST schema fields for the viewer without evaluating PHP."""
    if fid < 0:
        return []
    src = B.m.body(fid)
    out = []
    for mm in re.finditer(r"'([\w\-]+)'\s*=>\s*(array\s*\(|\[)", src):
        depth, j, q = 1, mm.end(), None
        while j < len(src) and depth:
            ch = src[j]
            if q:
                if ch == '\\':
                    j += 1
                elif ch == q:
                    q = None
            elif ch in '\'"':
                q = ch
            elif ch in '([':
                depth += 1
            elif ch in ')]':
                depth -= 1
            j += 1
        kv = {}
        for item in split_top(src[mm.end():j - 1], ','):
            km = re.match(r"\s*'([\w\-]+)'\s*=>\s*(.*)$", item, re.S)
            if km:
                kv[km.group(1)] = re.sub(r'\s+', ' ', km.group(2).strip())[:90]
        if not ({'type', 'description', 'enum'} & set(kv)):
            continue
        out.append([mm.group(1), kv.get('type', ''), kv.get('format', ''), kv.get('enum', ''), kv.get('context', ''), kv.get('readonly', ''),
                    kv.get('required', ''), kv.get('sanitize_callback', ''), kv.get('validate_callback', ''), src[:mm.start()].count('\n') + B.m.F[fid][2]])
    return out


def _runs_parent(m, ci, mname):
    """Check whether an override still invokes the inherited registration method."""
    own = m.meth.get((ci, mname.lower()))
    if own is None:
        return True
    return any(c.lower() == 'parent' and n.lower() == mname.lower() for c, n, l in m.FACTS[own].get('s', []))


def entries(B):
    m = B.m
    def inside(fid):
        return fid >= 0 and B.local_path(B.files[m.F[fid][1]][0]) is not None

    B.routes_declared.add('php')
    cache = {}
    objs = _core_rest_objects(B, 'wp-includes/post.php', 'register_post_type', 'WP_REST_Posts_Controller') + \
        [o[:4] + (set(), '', '') for o in _core_rest_objects(B, 'wp-includes/taxonomy.php', 'register_taxonomy', 'WP_REST_Terms_Controller')]
    REST = []   # [namespace, route, ownerFid, line, endpoints, argsText, controllerLabel, allow_batch, schemaFid, classIdx]
    for fid, (ns, route, line, eps, argstxt, allow_batch, schema_m) in m.REST_RAW:
        if not inside(fid):
            continue
        oc = m.F[fid][4]
        variants = [oc] if oc >= 0 else [-1]
        if oc >= 0:
            variants += [d for d in m.descendants(oc)
                         if B.local_path(B.files[m.classes[d][2]][0]) is not None
                         and _runs_parent(m, d, m.F[fid][0])]
        for vc in variants:
            props = _class_props(B, vc, cache) if vc >= 0 else {}
            vname = m.classes[vc][1] if vc >= 0 else ''
            out_eps = []
            for ep in eps:
                meths = ep.get('methods', '')
                meths = METHODS.get(meths, meths.strip("'\"").replace("','", ', ').replace("'", ''))
                cb = m.resolve_callback(ep['callback'], fid, vc if vc >= 0 else None) if 'callback' in ep else (-1, '')
                pc = m.resolve_callback(ep['permission_callback'], fid, vc if vc >= 0 else None) if 'permission_callback' in ep else (-1, '(none in registration)')
                out_eps.append([meths, cb[0], cb[1], pc[0], pc[1], ep.get('args') or ['x', '']])
            nsv, rv = eval_route(ns, props), eval_route(route, props)
            rv = '/' + rv.strip('/') if not rv.startswith('/') else rv   # register_rest_route() does the same
            vcl = vname.lower()
            if '{rest_base}' in rv:
                ob = [(o, '{rest_base}', o[1]) for o in objs if o[2].lower() == vcl]
            elif '{parent_base}' in rv:
                ob = [(o, '{parent_base}', o[1]) for o in objs if ('revisions' in o[4] and o[5].lower() == vcl) or ('autosave' in o[4] and o[6].lower() == vcl)]
            else:
                ob = []
            if ob:
                for o, ph, base in ob:
                    REST.append([o[3] if nsv in ('{namespace}', 'wp/v2') else nsv, rv.replace(ph, base), fid, line, json.loads(json.dumps(out_eps)), '' if eps else argstxt, vname + ' · ' + o[0], allow_batch, schema_m, vc])
            else:
                REST.append([nsv, rv, fid, line, json.loads(json.dumps(out_eps)), '' if eps else argstxt, vname, allow_batch, schema_m, vc])
    # args specs, schema and batch
    for r in REST:
        vc = r[9]
        for ep in r[4]:
            spec = ep[5] if len(ep) > 5 else None
            target = -1
            if spec and spec[0] == 'x':
                mm = re.search(r'\$this->(\w+)\(', spec[1])
                if mm and vc >= 0:
                    t = m.resolve_method(vc, 'get_item_schema' if mm.group(1) == 'get_endpoint_args_for_item_schema' else mm.group(1))
                    target = -1 if t is None else t
                if target >= 0 and str(target) not in B.schema:
                    B.schema[str(target)] = _schema_rows(B, target)
            ep.append(target)
        ab = r[7]
        if ab and 'allow_batch' in ab:
            ab, cn = '', vc
            while cn >= 0:
                mm2 = re.search(r"\$allow_batch\s*=\s*([^;]+);", m.class_body(cn))
                if mm2:
                    ab = mm2.group(1)
                    break
                cn = m.PARENT[cn]
        r[7] = 1 if re.search(r"'v1'\s*=>\s*true", ab or '') else 0
        sfid = -1
        if r[8] and vc >= 0 and m.resolve_method(vc, r[8]) is not None:
            gi = m.resolve_method(vc, 'get_item_schema')
            sfid = gi if gi is not None else m.resolve_method(vc, r[8])
            if str(sfid) not in B.schema:
                B.schema[str(sfid)] = _schema_rows(B, sfid)
        r[8] = sfid
    for r in REST:
        path = '/' + r[0] + r[1]
        route = {'path': path, 'controller': r[6], 'batch': r[7], 'schema': r[8], 'eps': [], 'note': 'Literal argument and schema arrays are read from the code; arrays built at runtime are shown as the expression that builds them.'}
        if not r[4]:
            B.add_entry('REST route', path, -1, r[5] or '(endpoints passed in a variable)', 'perm', -1, '', r[2], r[3], 'Endpoints are built at runtime.', '?', route)
        for e in r[4]:
            pt = (e[4] or '').strip()
            pub = not pt or re.search(r'(^|[^\w])__return_true$', pt) or (e[3] >= 0 and m.F[e[3]][0] == '__return_true')
            note = 'No permission_callback: anyone can call it.' if not pt else 'permission_callback is __return_true: anyone can call it; the callback must do its own checks.' if pub else 'The permission callback decides who gets in (logged-out users included if it allows them).'
            rt = dict(route, args=e[5], argsSchema=e[6] if len(e) > 6 else -1)
            B.add_entry('REST route', path, e[1], e[2], 'public' if pub else 'perm', -1 if pub else e[3], pt or '(no permission_callback)', r[2], r[3], note, e[0], rt)
    # AJAX
    ajax = []
    ajax_path = B.app_path('wp-admin/admin-ajax.php')
    if ajax_path in B.fidx:
        aj = B.read(ajax_path)
        for arr in ('core_actions_get', 'core_actions_post', 'core_actions_post_deprecated'):
            mm = re.search(r'\$' + arr + r'\s*=\s*array\((.*?)\);', aj, re.S)
            for a in re.findall(r"'([^']+)'", mm.group(1) if mm else ''):
                ids = [fid for fid in m.func_by['php'].get('wp_ajax_' + a.replace('-', '_'), []) if inside(fid)]
                ajax.append([a, 0, ids[0] if ids else -1, 'wp_ajax_' + a.replace('-', '_'), m.top_of[B.fidx[ajax_path]], 0,
                             'core (' + ('GET' if arr == 'core_actions_get' else 'POST') + (', deprecated' if 'deprecated' in arr else '') + ')', False])
    admin_post = []
    for h, rows in m.HL.items():
        for prefix, bucket, nopriv in (('wp_ajax_nopriv_', ajax, 1), ('wp_ajax_', ajax, 0), ('admin_post_nopriv_', admin_post, 1), ('admin_post_', admin_post, 0)):
            if h.startswith(prefix) and not (prefix == 'wp_ajax_' and h.startswith('wp_ajax_nopriv_')) and not (prefix == 'admin_post_' and h.startswith('admin_post_nopriv_')):
                for owner, cbid, cbtxt, line, pri, kind, dyn in rows:
                    if inside(owner):
                        bucket.append([h[len(prefix):], nopriv, cbid, cbtxt, owner, line, 'add_action', bool(dyn or '{' in h)])
                break
    for a in ajax:
        dynamic = a[7]
        label = ('admin-ajax.php?action={dynamic} [registration: wp_ajax_' +
                 ('nopriv_' if a[1] else '') + a[0] + ']') if dynamic else 'admin-ajax.php?action=' + a[0]
        note = ('Registered on wp_ajax_nopriv_: logged-out visitors can call it.' if a[1] else 'Registered on wp_ajax_ only: any logged-in user (any role) can call it; capability and nonce checks are up to the handler.')
        if dynamic:
            note = 'Unresolved edge: the action name is built at runtime (' + a[0] + '); this registration does not establish an exact URL or prove the callback runs. ' + note
        B.add_entry('AJAX action', label, a[2], a[3], ('public?' if dynamic else 'public') if a[1] else 'login', owner=a[4], line=a[5],
                    note=note + (' ' + a[6] if a[6] != 'add_action' else ''))
    for a in admin_post:
        dynamic = a[7]
        label = ('admin-post.php?action={dynamic} [registration: admin_post_' +
                 ('nopriv_' if a[1] else '') + a[0] + ']') if dynamic else 'admin-post.php?action=' + a[0]
        note = 'admin_post_nopriv_: logged-out visitors.' if a[1] else 'admin_post_: any logged-in user.'
        if dynamic:
            note = 'Unresolved edge: the action name is built at runtime (' + a[0] + '); this registration does not establish an exact URL or prove the callback runs. ' + note
        B.add_entry('admin-post action', label, a[2], a[3], ('public?' if dynamic else 'public') if a[1] else 'login', owner=a[4], line=a[5], note=note)
    # A plugin-only scan has registrations but no Core caller; expose candidate ingress without inventing a graph edge.
    if not (B.has_app_file('wp-comments-post.php') and B.has_app_file('wp-includes/comment.php')):
        count = 0
        for hook, source in COMMENT_SUBMISSION_HOOKS.items():
            for owner, cbid, cbtxt, line, pri, kind, dyn in m.HL.get(hook, []):
                if not inside(owner):
                    continue
                B.add_entry('Core comment dispatch summary', 'wp-comments-post.php -> ' + hook, cbid, cbtxt, 'public?',
                            gate_text='Core settings and validation unknown', owner=owner, line=line,
                            note='Unresolved edge: WordPress Core fires this hook in ' + source + ', but Core dispatch is absent or partial in this scan. Plugin activation, site settings, post state, and earlier validation determine whether this callback runs; no request-to-callback edge was proven.')
                count += 1
        if count:
            B.limits.append('WordPress: Core comment dispatch summaries in a plugin-only or partial-Core map are candidate ingress points, not observed request-to-callback paths.')
    # XML-RPC
    xmlrpc = []
    xr = B.app_path('wp-includes/class-wp-xmlrpc-server.php')
    if xr in B.fidx:
        ci = m.class_index('wp_xmlrpc_server')
        login_ids = {m.resolve_method(ci, 'login'), m.resolve_method(ci, 'login_pass_ok')} - {None}
        for i, L in enumerate(B.read(xr).split('\n'), 1):
            mm = re.match(r"\s*'([\w\.]+)'\s*=>\s*'this:(\w+)'", L)
            if mm:
                t = m.resolve_method(ci, mm.group(2))
                t = -1 if t is None else t
                xmlrpc.append(t)
                li = t >= 0 and any(v in login_ids for v in m.C[t][0::2])
                B.add_entry('XML-RPC method', mm.group(1), t, mm.group(2), 'login' if li else 'public', owner=m.top_of[B.fidx[xr]], line=i,
                            note='Handler calls wp_xmlrpc_server::login(): valid username and password needed; capability checks follow in the handler.' if li else 'Handler does not call login() directly: check whether it needs credentials.')
    shortcodes = [row for row in m.SHORT if inside(row[3])]
    for tag, cbid, cbtxt, owner, line in shortcodes:
        dynamic = '{' in tag
        label = '[{dynamic}] [registration: ' + tag + ']' if dynamic else '[' + tag + ']'
        note = 'Runs when stored content is rendered; whoever can save that content controls the attributes.'
        if dynamic:
            note = 'Unresolved edge: the shortcode tag is built at runtime (' + tag + '); this registration does not establish an exact tag or prove the callback runs. ' + note
        B.add_entry('Shortcode', label, cbid, cbtxt, 'content', owner=owner, line=line, note=note)
    # blocks
    blocks = []
    for rel in B.all_files:
        local = B.local_path(rel)
        if local is None or not local.endswith('/block.json'):
            continue
        try:
            meta = json.load(open(os.path.join(B.root, rel), encoding='utf-8'))
        except (OSError, ValueError):
            continue
        if not isinstance(meta, dict) or 'name' not in meta:
            continue
        name = meta['name']
        rfn = m.func_by['php'].get('render_block_' + name.replace('/', '_').replace('-', '_'), [])
        rfid = rfn[0] if rfn else -1
        if rfid < 0 and isinstance(meta.get('render'), str):
            rp = os.path.normpath(os.path.join(os.path.dirname(rel), meta['render'].replace('file:', ''))).replace(os.sep, '/')
            rfid = m.top_of.get(B.fidx.get(rp, -1), -1)
        attrs = [[k, (v or {}).get('type', '') if isinstance(v, dict) else '', (v or {}).get('source', '') if isinstance(v, dict) else ''] for k, v in (meta.get('attributes') or {}).items()]
        interactive = bool((meta.get('supports') or {}).get('interactivity')) if isinstance(meta.get('supports'), dict) else False
        blocks.append([name, rel, rfid, attrs, interactive, ' '.join(x for x in [meta.get('viewScriptModule') and 'viewScriptModule', meta.get('viewScript') and 'viewScript'] if x)])
        B.add_entry('Block', name, rfid, 'static (saved HTML)' if rfid < 0 else '', 'content', note='Runs when stored block content is rendered; whoever can save that content controls the attributes.',
                    route={'path': name, 'block': [rel, attrs, interactive, blocks[-1][5]]})
    for hook, fid, line in m.CRON:
        if not inside(fid):
            continue
        hi = m.hidx.get(hook)
        for l in (m.HOOKS[hi][3] if hi is not None else []):
            if not inside(l[0]):
                continue
            B.add_entry('Cron event', hook, l[1], l[2], 'internal', owner=fid, line=line, note='Runs from WP-Cron, not called directly by a request.')
    # dispatchers
    rs = m.fid_of('WP_REST_Server', 'respond_to_request')
    rest_targets = [e[3] for e in B.entries if e[0] == 'REST route'] + [e[6] for e in B.entries if e[0] == 'REST route']
    B.add_dispatch(rs, rest_targets, B.first_dyn_line(rs) if rs >= 0 else 0, "runs the matched route's permission_callback, then its callback (call_user_func)")
    ix = m.fid_of('IXR_Server', 'call')
    B.add_dispatch(ix, xmlrpc, B.first_dyn_line(ix) if ix >= 0 else 0, 'calls the XML-RPC method handler (call_user_func)')
    dst = (m.func_by['php'].get('do_shortcode_tag') or [-1])[0]
    B.add_dispatch(dst, [s[1] for s in shortcodes if '{' not in s[0]], B.first_dyn_line(dst) if dst >= 0 else 0, 'calls the shortcode callback (call_user_func)')
    wb = m.fid_of('WP_Block', 'render')
    B.add_dispatch(wb, [b[2] for b in blocks], B.first_dyn_line(wb) if wb >= 0 else 0, 'calls the block type render_callback (call_user_func)')
    for rel, rows, note in (('wp-admin/admin-ajax.php', ajax, 'fires wp_ajax_{action} / wp_ajax_nopriv_{action}'), ('wp-admin/admin-post.php', admin_post, 'fires admin_post_{action} / admin_post_nopriv_{action}')):
        rel = B.app_path(rel)
        if rel in B.fidx:
            tf = m.top_of[B.fidx[rel]]
            hl = [l for name, kind, l, dyn, *_ in m.FACTS[tf].get('hf', []) if dyn]
            B.add_dispatch(tf, [a[2] for a in rows if not a[7]], hl[0] if hl else 1, note)
    cron_path = B.app_path('wp-cron.php')
    if cron_path in B.fidx:
        tf = m.top_of[B.fidx[cron_path]]
        hl = [l for name, kind, l, dyn, *_ in m.FACTS[tf].get('hf', []) if dyn]
        cron_l = [l[1] for c in m.CRON if inside(c[1]) for h in [c[0]] if h in m.hidx
                  for l in m.HOOKS[m.hidx[h]][3] if inside(l[0])]
        B.add_dispatch(tf, cron_l, hl[0] if hl else 1, 'fires each due cron event hook (do_action_ref_array)')
    B.extra['wpBlocks'] = blocks
    B.extra['bootstrap'] = [B.app_path(p) for p in ('wp-load.php', 'wp-settings.php', 'wp-blog-header.php') if B.app_path(p) in B.fidx]
    # roles and meta capabilities
    if B.app_path('wp-admin/includes/schema.php') in B.fidx:
        rolecaps = {r: set() for r in ROLE_ORDER}
        cur, role_list = [], []
        for L in B.read_app('wp-admin/includes/schema.php').split('\n'):
            if re.match(r'\s*function\s', L):
                cur, role_list = [], []
            mm = re.search(r"\$roles\s*=\s*(?:array\(|\[)([^\)\]]*)", L)
            if mm:
                role_list = re.findall(r"'(\w+)'", mm.group(1))
            if re.search(r'foreach\s*\(\s*\$roles\s+as\s+\$role\s*\)', L):
                cur = list(role_list)
            mm = re.search(r"\$role\s*=\s*get_role\(\s*'(\w+)'\s*\)", L)
            if mm:
                cur = [mm.group(1)]
            for op, fn in (('add', set.add), ('remove', set.discard)):
                mm = re.search(r"\$role->" + op + r"_cap\(\s*'(\w+)'", L)
                if mm:
                    for r in cur:
                        if r in rolecaps:
                            fn(rolecaps[r], mm.group(1))
        B.roles = [[r, sorted(rolecaps[r])] for r in ROLE_ORDER]
    mmc = (m.func_by['php'].get('map_meta_cap') or [-1])[0]
    if mmc >= 0:
        body = m.body(mmc)
        groups = re.split(r'\n\t\t((?:case\s+\'[\w-]+\'\s*:\s*\n\t\t)*case\s+\'[\w-]+\'\s*:|default\s*:)', body)
        cur, metacaps = None, {}
        for part in groups[1:]:
            names = re.findall(r"case\s+'([\w-]+)'", part)
            if names or part.strip().startswith('default'):
                cur = names
                continue
            if not cur:
                continue
            caps = set(re.findall(r"\$caps\[\]\s*=\s*'([\w-]+)'", part)) | set(re.findall(r"->cap->(\w+)", part))
            for arr in re.findall(r"\$caps\s*=\s*(?:array\(|\[)([^\)\]]*)", part):
                caps |= set(re.findall(r"'([\w-]+)'", arr))
            caps |= {'(meta) ' + x for x in re.findall(r"map_meta_cap\(\s*'([\w-]+)'", part)}
            for n in cur:
                metacaps.setdefault(n, set()).update(caps)
        for n, cs in metacaps.items():
            extra = set()
            for c in list(cs):
                if c.startswith('(meta) '):
                    extra |= {x for x in metacaps.get(c[7:], set()) if not x.startswith('(meta) ')}
            cs |= extra
            metacaps[n] = sorted(x for x in cs if not x.startswith('(meta) ') and x != 'cap')
        B.metacaps = metacaps
    B._wp = {'rs': rs}


def after_flows(B):
    m, fl = B.m, B.fl
    # client side: Interactivity API (server state, JS stores, directives in PHP)
    jsst, phpdir, ist = [], [], []
    rx_store = re.compile(r'\bstore\)?\(\s*[\'"]([\w/\-]+)[\'"]')
    rx_dir = re.compile(r'data-wp-([a-z][\w\-]*)')
    for i, (rel, sub, n, kind) in enumerate(B.files):
        if B.local_path(rel) is None:
            continue
        if kind == 'js':
            txt = B.read(rel)
            for mm in rx_store.finditer(txt):
                if '/' in mm.group(1):
                    jsst.append([mm.group(1), i, txt.count('\n', 0, mm.start()) + 1])
        elif kind == 'php':
            for ln, s in enumerate(B.read(rel).split('\n'), 1):
                for mm in rx_dir.finditer(s):
                    phpdir.append([i, ln, mm.group(1)])
    for i in range(len(m.F)):
        for fn, ns, line in m.FACTS[i].get('ist', []):
            ist.append([fn, ns, i, line])
    if jsst or phpdir or ist:
        B.client['interactivity'] = {'jsst': jsst, 'phpdir': phpdir, 'ist': ist, 'blocks': [b for b in B.extra.get('wpBlocks', []) if b[4]]}
    # known-answer checks (only when the analysed tree is WordPress core)
    if B.app_path('wp-includes/version.php') not in B.fidx:
        return

    def has_flow(src, sink_call, sink_fn):
        return any(r[0] == src and fl.SINKS[r[2]][3] == sink_call and m.F[fl.SINKS[r[2]][0]][0] == sink_fn and not fl.SANS[r[3]] for r in fl.FLOW_OUT)
    rs = B._wp['rs']
    roles = dict(B.roles)
    B.kat += [
        ('REST media url parameter reaches download_url() with no sanitiser', has_flow('REST[url]', 'download_url', 'upload_from_url')),
        ('Subscriber role holds exactly read + level_0', roles.get('subscriber') == ['level_0', 'read']),
        ('map_meta_cap edit_post can require edit_posts and edit_others_posts', {'edit_posts', 'edit_others_posts'} <= set(B.metacaps.get('edit_post', []))),
        ('REST dispatcher links WP_REST_Server::respond_to_request to every endpoint callback', all(e[3] < 0 or e[3] in B.X[rs][0::2] for e in B.entries if e[0] == 'REST route') if rs >= 0 else False),
    ]
    n_rest = [e for e in B.entries if e[0] == 'REST route']
    if n_rest:
        B.checks_extra += [
            ['REST endpoints with callback resolved', sum(1 for e in n_rest if e[3] >= 0), len(n_rest), 'Routes registered by a parent controller are listed once per subclass that runs that registration.'],
            ['REST endpoints with permission callback resolved', sum(1 for e in n_rest if e[6] >= 0 or e[5] == 'public'), len(n_rest), '__return_true and missing callbacks count as resolved (public endpoint).'],
        ]
