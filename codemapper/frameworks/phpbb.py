"""phpBB 3.x: entry scripts, ACP / MCP / UCP modules (dispatched by p_master), controller routes from
routing YAML (core config/default/routing and extensions), and events (trigger_event / getSubscribedEvents)."""
import os
import re

from .. import yamlish
from . import _phpcommon as PC


def version(B):
    if B.has_app_file('includes/constants.php'):
        mm = re.search(r"define\(\s*'PHPBB_VERSION'\s*,\s*'([^']+)'", B.read_app('includes/constants.php'))
        if mm:
            return mm.group(1)
    return ''


def prepare(B):
    B.cap_guards.update({'acl_get': 0, 'acl_gets': 0, 'acl_getf': 0})
    B.cap_prefix.update({'a_': 'administrator permission', 'm_': 'moderator permission', 'u_': 'registered user permission', 'f_': 'forum permission'})
    PC.alias_constant_hooks(B)
    PC.subscribers(B)
    B.notes.append("phpBB: ACP/MCP/UCP module classes are dispatched by p_master (their main($id, $mode) is an entry point behind the panel's own login and permission checks); routes come from routing YAML with service ids resolved through the container YAML.")


def _global_ucp_modes(B):
    """Find UCP modules loaded before the registered-user branch."""
    if not B.has_app_file('ucp.php'):
        return {}
    source = B.read_app('ucp.php')
    start = source.find('switch ($mode)')
    end = source.find('if (!$default)', start)
    if start < 0 or end < 0:
        return {}
    block = source[start:end]
    cases = list(re.finditer(r"\bcase\s+(['\"])([^'\"]+)\1\s*:", block))
    modes = {}
    for index, case in enumerate(cases):
        body = block[case.end():cases[index + 1].start() if index + 1 < len(cases) else len(block)]
        for module in re.findall(r"\$module->load\(\s*['\"]ucp['\"]\s*,\s*['\"](\w+)['\"]", body):
            modes[module.lower()] = case.group(2)
    return modes


def entries(B):
    m = B.m
    B.routes_declared.add('php')
    mains = []
    global_modes = _global_ucp_modes(B)
    for ci, c in enumerate(m.classes):
        mm = re.match(r'(acp|mcp|ucp)_\w+$', c[1])
        rel = B.local_path(B.files[c[2]][0])
        if rel is None or not mm or not re.match(r'(includes/(acp|mcp|ucp)/|ext/)', rel):
            continue
        t = m.resolve_method(ci, 'main')
        if t is None:
            continue
        kind = mm.group(1)
        lvl = {'acp': 'perm', 'mcp': 'perm', 'ucp': 'login'}[kind]
        module = c[1][4:].lower()
        global_mode = global_modes.get(module) if kind == 'ucp' else None
        register = global_mode == 'register' and module == 'register'
        if register:
            lvl = 'phpbb-register'
        elif global_mode:
            lvl = 'phpbb-global'
        note = {'acp': 'Administration control panel module: adm/index.php requires an admin session and the module\'s a_ permission (module auth in its _info file).',
                'mcp': 'Moderator control panel module: needs moderator (m_) permissions as declared in its _info file.',
                'ucp': 'User control panel module: needs a logged-in user for most modes; some modes (register, login, activate) are for guests.'}[kind]
        if register:
            note = 'Registration is for guests; the board can disable registration in its runtime configuration.'
        elif global_mode:
            note = 'Global UCP mode: request and handler conditions determine whether the operation proceeds.'
        url = ('ucp.php?mode=' + global_mode if global_mode else
               {'acp': 'adm/index.php', 'mcp': 'mcp.php', 'ucp': 'ucp.php'}[kind] + '?i=' + c[1][4:] + '&mode=…')
        B.add_entry(kind.upper() + ' module', url, t, c[1] + '::main', lvl, owner=t, line=m.F[t][2], note=note, route={'path': url, 'controller': c[1]})
        mains.append(t)
    pm = m.fid_of('p_master', 'load_active')
    if pm >= 0:
        B.add_dispatch(pm, mains, B.first_dyn_line(pm), 'calls the selected module\'s main($id, $mode)')
    services = PC.load_services(B, r'(^|/)config/(default/container/)?services[\w.]*\.ya?ml$|(^|/)ext/.+/config/services[\w.]*\.ya?ml$')
    handlers = []
    for rel in B.all_files:
        local = B.local_path(rel)
        if local is None or not re.search(r'(config/default/routing/[\w.]+\.ya?ml|ext/.+/config/routing\.ya?ml)$', local):
            continue
        try:
            d = yamlish.load(os.path.join(B.root, rel)) or {}
        except Exception:
            continue
        for name, r in (d.items() if isinstance(d, dict) else []):
            if not isinstance(r, dict) or 'path' not in r:
                continue
            dflt = r.get('defaults') or {}
            if '_controller' not in dflt:
                continue
            t, txt = PC.controller_fid(B, dflt['_controller'], services)
            path = 'app.php' + str(r['path'])
            meths = r.get('methods') or ''
            B.add_entry('phpBB route', path, t, txt, 'public?', method=', '.join(meths) if isinstance(meths, list) else str(meths or 'ANY'),
                        note='Controller route: the controller checks the user, permissions and form keys itself.', route={'path': path, 'name': name, 'controller': txt, 'file': rel})
            if t >= 0:
                handlers.append(t)
    hk = m.fid_of('HttpKernel', 'handleRaw')
    if hk >= 0 and handlers:
        B.add_dispatch(hk, handlers, B.first_dyn_line(hk), 'calls the controller resolved for the matched route')
