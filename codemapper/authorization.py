"""Assemble scoped roles, enforced conditions and individual graph edges for offline searches."""
import json
import math

from . import profile as PR

MAX_EDGES = 200000
MAX_ROLES = 10000
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
TRUE = {'op': 'true'}
ROLE_FIELDS = {'id', 'label', 'scope', 'roles', 'permissions', 'denied', 'authenticated',
               'complete', 'source', 'evidence', 'scopes', 'claims', 'context'}


def unknown(reason):
    return {'op': 'unknown', 'value': reason, 'reason': reason}


def all_of(*conditions):
    """Join requirements without discarding unknown branches or duplicating evidence."""
    args = []
    for expr in conditions:
        if not expr or expr.get('op') == 'true':
            continue
        for item in expr.get('args', []) if expr.get('op') == 'all' else [expr]:
            if item not in args:
                args.append(item)
    return TRUE.copy() if not args else args[0] if len(args) == 1 else {'op': 'all', 'args': args}


def validate_expression(expr, depth=0):
    """Validate configured rules before embedding them in the viewer."""
    if depth > 24 or not isinstance(expr, dict):
        raise ValueError('authorization requirements must be bounded expression objects')
    op = expr.get('op')
    keys = {'op'} | ({'args'} if op in ('all', 'any') else {'arg'} if op == 'not' else
                     {'value', 'equals'} if op in ('claim', 'context') else
                     {'value', 'reason'} if op == 'unknown' else
                     {'value'} if op in ('permission', 'role', 'scope') else set())
    if set(expr) - keys:
        raise ValueError('unsupported fields in authorization expression: ' + str(op))
    if op in ('all', 'any'):
        args = expr.get('args')
        if not isinstance(args, list) or not args or len(args) > 100:
            raise ValueError('authorization all/any requires 1 to 100 expressions')
        return {'op': op, 'args': [validate_expression(arg, depth + 1) for arg in args]}
    if op == 'not':
        return {'op': op, 'arg': validate_expression(expr.get('arg'), depth + 1)}
    if op in ('true', 'false', 'authenticated'):
        return {'op': op}
    if op in ('permission', 'role', 'scope', 'claim', 'context', 'unknown'):
        value = expr.get('value')
        if not isinstance(value, str) or not value or len(value) > 1000:
            raise ValueError('authorization atoms require a nonempty string value')
        result = {'op': op, 'value': value}
        if 'equals' in expr:
            expected = expr['equals']
            if not isinstance(expected, (str, bool, int, float, type(None))) or not _finite(expected):
                raise ValueError('authorization equals must be a scalar value')
            result['equals'] = expected
        if op == 'unknown':
            result['reason'] = str(expr.get('reason') or value)[:1000]
        return result
    raise ValueError('unsupported authorization expression: ' + str(op))


def scope_for(B, fid):
    lang = B.m.lang(fid) if 0 <= fid < len(B.m.F) else next(iter(B.profiles), 'generic')
    prefix = B.application_roots.get(lang, '')
    if 0 <= fid < len(B.m.F) and not B.files[B.m.F[fid][1]][0].startswith(prefix):
        return lang + ':'
    if not hasattr(B, '_authorization_frameworks'):
        profiles = PR.available()
        B._authorization_frameworks = {}
        for name in B.frameworks:
            language = PR.resolve(name, profiles).get('language')
            B._authorization_frameworks.setdefault(language, []).append(name)
    frameworks = B._authorization_frameworks.get(lang, [])
    return (frameworks[0] if frameworks else lang) + ':' + prefix.rstrip('/')


def _strings(row, key):
    values = row.get(key, [])
    if not isinstance(values, list) or len(values) > 10000 or any(not isinstance(v, str) or len(v) > 1000 for v in values):
        raise ValueError('role ' + key + ' must be a list of strings')
    return list(dict.fromkeys(values))


def _finite(value):
    return not isinstance(value, float) or math.isfinite(value)


def _facts(row, key):
    values = row.get(key, {})
    if not isinstance(values, dict) or len(values) > 1000:
        raise ValueError('role ' + key + ' must be an object of simple facts')
    for name, value in values.items():
        if not isinstance(name, str) or len(name) > 1000 or not isinstance(value, (str, bool, int, float, list, type(None))) or not _finite(value):
            raise ValueError('invalid role ' + key + ' fact')
        if isinstance(value, list) and (len(value) > 100 or any(not isinstance(v, (str, bool, int, float, type(None))) or not _finite(v) for v in value)):
            raise ValueError('invalid role ' + key + ' fact list')
    return values


def imported_role(row, scopes, source='snapshot', default_scope=None):
    if not isinstance(row, dict) or set(row) - ROLE_FIELDS:
        raise ValueError('roles contain unsupported fields')
    scope = row.get('scope', default_scope)
    if scope not in scopes:
        raise ValueError('role scope does not match this scan: ' + str(scope))
    label = row.get('label')
    if not isinstance(label, str) or not label or len(label) > 200:
        raise ValueError('each role needs a label of 1 to 200 characters')
    ident = row.get('id', scope + ':' + label)
    if not isinstance(ident, str) or not ident.startswith(scope + ':') or len(ident) > 500:
        raise ValueError('role IDs must start with their scope followed by a colon')
    authenticated, complete = row.get('authenticated'), row.get('complete', False)
    if authenticated is not None and type(authenticated) is not bool:
        raise ValueError('role authenticated must be true, false or null')
    if type(complete) is not bool:
        raise ValueError('role complete must be true or false')
    return dict(id=ident, label=label, scope=scope, roles=_strings(row, 'roles'),
                permissions=_strings(row, 'permissions'), denied=_strings(row, 'denied'),
                scopes=_strings(row, 'scopes'), claims=_facts(row, 'claims'), context=_facts(row, 'context'),
                authenticated=authenticated, complete=complete, source=source,
                evidence=[{'path': '', 'line': 0, 'detail': 'User-supplied ' + source + ' assumptions; not verified against a running application.'}])


def load_snapshot(path, scopes):
    with open(path, 'rb') as stream:
        raw = stream.read(MAX_SNAPSHOT_BYTES + 1)
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise ValueError('role snapshot exceeds 4 MiB')
    def reject_constant(value):
        raise ValueError('role snapshot contains non-finite number: ' + value)

    doc = json.loads(raw, parse_constant=reject_constant)
    if not isinstance(doc, dict) or set(doc) - {'version', 'roles'} or type(doc.get('version')) is not int or doc['version'] != 1:
        raise ValueError('role snapshot requires {"version":1,"roles":[...]}')
    rows = doc.get('roles')
    if not isinstance(rows, list) or len(rows) > MAX_ROLES:
        raise ValueError('role snapshot must contain at most 10,000 roles')
    roles = [imported_role(row, scopes) for row in rows]
    if len({r['id'] for r in roles}) != len(roles):
        raise ValueError('role snapshot contains duplicate scoped IDs')
    return roles


def _evidence(B, fid, line, detail):
    return [{'path': B.files[B.m.F[fid][1]][0], 'line': line, 'detail': detail}] if fid >= 0 else []


def _entry_rule(entry):
    level = entry[5]
    if level == 'public':
        return TRUE.copy()
    if level == 'login':
        return {'op': 'authenticated'}
    if level in ('process', 'library'):
        return {'op': 'context', 'value': 'process_access' if level == 'process' else 'library_caller_access'}
    return unknown('Entry access is not fully established: ' + level)


def _configured(B, roles, entries, scopes):
    """Explicit profile assumptions also make custom applications searchable."""
    for lang, profile in B.profiles.items():
        matching = [e for e in entries if e['fid'] >= 0 and B.m.lang(e['fid']) == lang]
        default = matching[0]['scope'] if matching else lang + ':' + B.application_roots.get(lang, '').rstrip('/')
        for row in profile.get('authorization_roles', []):
            role = imported_role(row, scopes, 'profile', default)
            roles[role['id']] = role
        for rule in profile.get('authorization_entries', []):
            if not isinstance(rule, dict) or not any(rule.get(k) for k in ('file', 'label', 'function')):
                raise ValueError('authorization_entries requires a file, label or function selector')
            if set(rule) - {'file', 'label', 'function', 'method', 'requirement'}:
                raise ValueError('unsupported authorization entry selector')
            if any(not isinstance(rule[key], str) or not rule[key] for key in ('file', 'label', 'function', 'method') if key in rule):
                raise ValueError('authorization entry selectors must be nonempty strings')
            requirement = validate_expression(rule.get('requirement'))
            for entry in matching:
                fid = entry['fid']
                f = B.m.F[fid]
                name = (B.m.classes[f[4]][1] + '::' if f[4] >= 0 else '') + f[0]
                if (rule.get('file') and rule['file'] != B.files[f[1]][0]
                        or rule.get('function') and rule['function'] not in (name, f[0])
                        or rule.get('label') and rule['label'] != entry['label']
                        or rule.get('method') and rule['method'] != B.entries[entry['index']][2]):
                    continue
                entry['requirement'] = requirement
                entry['evidence'].append({'path': B.files[f[1]][0], 'line': f[2], 'detail': 'Entry requirement supplied by an extra profile; treated as an assumption.'})


def build(B, guessed_includes):
    from . import auth_guards, role_adapters
    guards = auth_guards.analyze(B)
    B.auth_guards = guards
    extracted = role_adapters.collect(B)
    regions = guards.get('regions', {})
    guard_coverage = guards.get('guard_coverage')
    guard_unknown = unknown(guard_coverage['reason']) if guard_coverage else None
    limits = list(extracted.get('limitations', [])) + list(guards.get('limitations', []))
    entries = []
    for index, row in enumerate(B.entries):
        fid = row[3]
        scope = extracted.get('entry_scopes', {}).get(str(index)) or scope_for(B, fid if fid >= 0 else row[8])
        rule = extracted.get('entry_requirements', {}).get(str(index), _entry_rule(row))
        evidence = extracted.get('entry_evidence', {}).get(str(index), [])
        entries.append({'id': 'entry:' + str(index), 'index': index, 'fid': fid, 'label': row[1],
                        'scope': scope, 'requirement': rule, 'evidence': evidence or _evidence(B, row[8] if row[8] >= 0 else fid, row[9], row[0] + ' registration')})
    scopes = {entry['scope'] for entry in entries} | {r['scope'] for r in extracted.get('roles', [])}
    if not scopes:
        scopes = {scope_for(B, i) for i in range(len(B.m.F))} or {'generic:'}
    roles = {}
    for scope in sorted(scopes):
        for name, authenticated in (('Anonymous', False), ('Authenticated user', True)):
            ident = scope + ':@' + ('authenticated' if authenticated else 'anonymous')
            roles[ident] = dict(id=ident, label=name, scope=scope, roles=[], permissions=[], denied=[],
                                authenticated=authenticated, complete=False, source='builtin', evidence=[])
    roles.update((role['id'], role) for role in extracted.get('roles', []))
    _configured(B, roles, entries, scopes)
    for entry in entries:
        note = str(B.entries[entry['index']][10])
        if note.startswith('Unresolved edge:'):
            detail = note[len('Unresolved edge:'):].strip()[:200]
            entry['requirement'] = all_of(entry['requirement'], unknown('Entry dispatch is not resolved statically: ' + detail))
    if B.opts.get('roles'):
        # A supplied snapshot replaces the same identity; defaults must not add stale grants.
        roles.update((role['id'], role) for role in load_snapshot(B.opts['roles'], scopes))
    if guard_unknown:
        for entry in entries:
            entry['requirement'] = all_of(entry['requirement'], guard_unknown)
    if len(roles) > MAX_ROLES:
        limits.append('Role catalogue exceeded 10,000 entries; results are incomplete.')
        roles = dict(list(roles.items())[:MAX_ROLES])

    edges, seen = [], set()
    def add_edge(source, target, line, kind):
        if source < 0 or target < 0 or source >= len(B.m.F) or target >= len(B.m.F):
            return
        if len(edges) >= MAX_EDGES:
            if not limits or limits[-1] != 'Authorization graph edge limit reached; paths are incomplete.':
                limits.append('Authorization graph edge limit reached; paths are incomplete.')
            return
        key = (source, target, line, kind)
        if key in seen:
            return
        seen.add(key)
        active = [r for r in regions.get(str(source), []) if r['start'] <= line <= r['end']]
        rule = all_of(*(r['condition'] for r in active))
        if guard_unknown:
            rule = all_of(rule, guard_unknown)
        evidence = [item for r in active for item in r.get('evidence', [])]
        if kind not in ('call', 'include'):
            rule = all_of(rule, unknown('Runtime target or invocation is uncertain (' + kind + ')'))
        edges.append({'from': source, 'to': target, 'line': line, 'kind': kind,
                      'requirement': rule, 'evidence': evidence or _evidence(B, source, line, kind + ' edge')})
    for fid, sites in enumerate(B.m.CALL_SITES):
        for target, line, kind in sites:
            add_edge(fid, target, line, kind)
    for adjacency, kind in ((B.I, 'include'), (guessed_includes, 'incguess'), (B.X, 'dispatch')):
        for fid, row in enumerate(adjacency):
            if kind in ('include', 'incguess') and B.m.lang(fid) == 'c':
                continue  # C header inclusion is preprocessing, not a runtime call.
            for offset in range(0, len(row), 2):
                add_edge(fid, row[offset], row[offset + 1], kind)
    for hook in B.m.HOOKS:
        for fid, line, *_ in hook[2]:
            for target in B.m.hook_listener_fids(hook[0]):
                add_edge(fid, target, line, 'hook')
    targets = []
    for fid, rows in enumerate(B.m.K):
        for category, name, line, _text in rows:
            targets.append({'fid': fid, 'line': line, 'category': category, 'name': name})
    for sid, (fid, line, category, name, _extra) in enumerate(B.fl.SINKS):
        targets.append({'fid': fid, 'line': line, 'category': category, 'name': name, 'sink': sid})
    guard_sites = {}
    for fid, sites in enumerate(getattr(B.m, 'G', [])):
        if not sites or fid >= len(B.m.F):
            continue
        path = B.files[B.m.F[fid][1]][0]
        rows, seen_sites = [], set()
        for name, argument, line in sites:
            key = (name, argument, line)
            if key in seen_sites or not isinstance(line, int) or line < 1:
                continue
            seen_sites.add(key)
            rows.append({'name': name, 'argument': argument, 'path': path, 'line': line})
        if rows:
            guard_sites[str(fid)] = rows
    limits.append('Role paths are static candidates under the selected role facts. Missing paths do not prove inaccessibility; call reachability does not prove control of sink arguments.')
    result = {'version': 1, 'roles': list(roles.values()), 'entries': entries, 'edges': edges,
              'regions': regions, 'guardSites': guard_sites,
              'branches': {fid: rows for fid, rows in guards.get('branches', {}).items() if fid in guard_sites},
              'guardProofs': {fid: rows for fid, rows in guards.get('guard_proofs', {}).items() if fid in guard_sites},
              'targets': targets, 'coverage': extracted.get('coverage', []),
              'limitations': list(dict.fromkeys(limits))}
    if guard_coverage:
        result['guardCoverage'] = guard_coverage
    return result
