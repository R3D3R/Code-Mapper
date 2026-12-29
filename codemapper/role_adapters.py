"""Static framework authorization declarations, scoped to retained application files.

These adapters describe source defaults and declarations, not live database state. They
never execute migrations, import application modules or query a deployment.
"""
import ast
import json
import os
import re
import xml.etree.ElementTree as ET

from . import yamlish

FRAMEWORKS = {
    'wordpress': 'php', 'joomla': 'php', 'drupal': 'php', 'laravel': 'php',
    'symfony': 'php', 'phpbb': 'php', 'moodle': 'php', 'mediawiki': 'php',
    'magento': 'php', 'prestashop': 'php', 'opencart': 'php', 'yii': 'php',
    'cakephp': 'php', 'codeigniter': 'php', 'django': 'py', 'flask': 'py',
    'fastapi': 'py', 'aspnet': 'cs',
}
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
UNKNOWN = object()


def atom(op, value=None, reason=None):
    out = {'op': op}
    if value is not None:
        out['value'] = str(value)
    if reason:
        out['reason'] = reason
    return out


def combine(op, values):
    values = [v for v in values if v is not None]
    if not values:
        return atom('true' if op == 'all' else 'false')
    return values[0] if len(values) == 1 else {'op': op, 'args': values}


def _strings(value):
    return [value] if isinstance(value, str) else [x for x in value if isinstance(x, str)] if isinstance(value, (list, tuple)) else []


def _path_matches(pattern, path):
    """Match literal regex prefixes without evaluating project-supplied regex code."""
    if len(pattern) > 500 or len(path) > 5000:
        return None
    begin, end = pattern.startswith('^'), pattern.endswith('$')
    body = pattern[1:] if begin else pattern
    body = body[:-1] if end else body
    if body.endswith('.*'):
        body, end = body[:-2], False

    def required_suffix():
        # A terminal literal can rule out an otherwise unsupported regex.
        if not end:
            return ''
        depth, bracket, escaped = 0, False, False
        for pos, char in enumerate(body):
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif bracket:
                bracket = char != ']'
            elif char == '[':
                bracket = True
            elif char == '(':
                if body[pos:pos + 2] == '(?' and body[pos:pos + 3] != '(?:':
                    return ''
                depth += 1
            elif char == ')':
                depth -= 1
                if depth < 0:
                    return ''
            elif char == '|' and depth == 0:
                return ''
        if depth or bracket or escaped:
            return ''
        match = re.search(r'[A-Za-z0-9_/-]+$', body)
        return match.group() if match and (match.start() == 0 or body[match.start() - 1] != '\\') else ''

    def unsupported(prefix):
        # A top-level alternative or option group can invalidate a literal prefix.
        suffix = required_suffix()
        if suffix and not path.endswith(suffix):
            return False
        if not begin or path.startswith(prefix):
            return None
        depth, bracket, escaped = 0, False, False
        for pos, char in enumerate(body):
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif bracket:
                bracket = char != ']'
            elif char == '[':
                bracket = True
            elif char == '(':
                if body[pos:pos + 2] == '(?' and body[pos:pos + 3] != '(?:':
                    return None
                depth += 1
            elif char == ')':
                depth -= 1
                if depth < 0:
                    return None
            elif char == '|' and depth == 0:
                return None
        return False if depth == 0 and not bracket and not escaped else None

    literal, i = '', 0
    while i < len(body):
        char = body[i]
        if char == '\\':
            i += 1
            if i >= len(body) or body[i].isalnum():
                return unsupported(literal)
            char = body[i]
        elif char in '.*+?[]{}()|^$':
            # Zero-width repetition may also remove the preceding literal.
            return unsupported(literal[:-1] if char in '*?{' else literal)
        literal += char
        i += 1
    return path == literal if begin and end else path.startswith(literal) if begin else path.endswith(literal) if end else literal in path


def _symfony_attribute(value):
    """Authentication-state attributes belong to voters, not role membership."""
    if value in ('PUBLIC_ACCESS', 'IS_AUTHENTICATED_ANONYMOUSLY'):
        return atom('true')
    if value in ('IS_AUTHENTICATED', 'IS_AUTHENTICATED_REMEMBERED'):
        return atom('authenticated')
    if value in ('IS_AUTHENTICATED_FULLY', 'IS_REMEMBERED'):
        return combine('all', [atom('authenticated'), atom('context', 'Symfony authentication state: ' + value)])
    if isinstance(value, str) and value.startswith('ROLE_'):
        return atom('role', value)
    return atom('unknown', 'Symfony authorization attribute: ' + value if isinstance(value, str) else 'Unresolved Symfony authorization attribute')


def _clean(text):
    """Blank comments without changing coordinates or string literals."""
    return re.sub(r'''("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(/\*[\s\S]*?\*/|//[^\n]*|\#(?!\[)[^\n]*)''',
                  lambda m: m.group(1) if m.group(1) else ''.join('\n' if c == '\n' else ' ' for c in m.group(2)), text)


def _split(text, delimiter=','):
    out, start, depth, quote, escape = [], 0, 0, None, False
    for i, char in enumerate(text):
        if quote:
            if escape:
                escape = False
            elif char == '\\':
                escape = True
            elif char == quote:
                quote = None
        elif char in '\'"':
            quote = char
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
        elif depth == 0 and text.startswith(delimiter, i):
            out.append(text[start:i].strip())
            start = i + len(delimiter)
    out.append(text[start:].strip())
    return out


def _balanced(text, start):
    """Return the contents and end of an opening bracket, respecting strings."""
    if start >= len(text) or text[start] not in '([{':
        return '', start
    stack, quote, escape = [text[start]], None, False
    for i in range(start + 1, len(text)):
        c = text[i]
        if quote:
            if escape:
                escape = False
            elif c == '\\':
                escape = True
            elif c == quote:
                quote = None
        elif c in '\'"':
            quote = c
        elif c in '([{':
            stack.append(c)
        elif c in ')]}':
            if not stack or '([{'.index(stack.pop()) != ')]}'.index(c):
                break
            if not stack:
                return text[start + 1:i], i + 1
    return '', start


def _calls(text, names):
    pattern = r'(?<![\w])(' + '|'.join(re.escape(n) for n in names) + r')\s*\('
    strings = [(m.start(), m.end()) for m in re.finditer(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*' ''', text, re.X)]
    for match in re.finditer(pattern, text, re.I):
        if any(start <= match.start() < end for start, end in strings):
            continue
        body, end = _balanced(text, match.end() - 1)
        if end > match.end():
            yield match.group(1), _split(body), match.start(), end


def _literal(text, depth=0):
    """Small PHP/config literal reader; non-literal expressions remain unknown."""
    if depth > 20:
        return UNKNOWN
    text = text.strip().rstrip(';').strip()
    if text.lower() in ('true', 'false', 'null', 'none'):
        return {'true': True, 'false': False, 'null': None, 'none': None}[text.lower()]
    if re.fullmatch(r'-?\d+', text):
        return int(text)
    if len(text) >= 2 and text[0] in '\'"' and text[-1] == text[0]:
        if text[0] == '"' and '$' in text:
            return UNKNOWN
        if re.fullmatch(r'''(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")''', text):
            return text[1:-1].replace('\\' + text[0], text[0]).replace('\\\\', '\\')
    if text.startswith('array(') and text.endswith(')'):
        text = '[' + text[6:-1] + ']'
    if text.startswith('[') and text.endswith(']'):
        items = [x for x in _split(text[1:-1]) if x]
        if any(len(_split(x, '=>')) > 1 for x in items):
            result = {}
            for item in items:
                pair = _split(item, '=>')
                if len(pair) != 2:
                    return UNKNOWN
                key, value = _literal(pair[0], depth + 1), _literal(pair[1], depth + 1)
                if not isinstance(key, (str, int)):
                    return UNKNOWN
                result[key] = value
            return result
        return [_literal(x, depth + 1) for x in items]
    return UNKNOWN


def _assignments(text, name):
    for match in re.finditer(r'\$' + re.escape(name) + r'\s*=\s*(array\s*\(|\[)', text):
        start = text.find('(', match.start()) if match.group(1).startswith('array') else match.end() - 1
        body, end = _balanced(text, start)
        if end > start:
            yield _literal('[' + body + ']'), match.start()


def _sql_rows(text, suffix):
    """Read explicit-column INSERT rows; never interpret SQL expressions."""
    rx = r'INSERT\s+INTO\s+[`"\w#]*' + re.escape(suffix) + r'[`"]?\s*\(([^)]*)\)\s*VALUES\s*'
    for match in re.finditer(rx, text, re.I):
        columns = [c.strip().strip('`"') for c in match.group(1).split(',')]
        pos = match.end()
        while pos < len(text):
            while pos < len(text) and text[pos] in ' \t\r\n,':
                pos += 1
            if pos >= len(text) or text[pos] != '(':
                break
            body, end = _balanced(text, pos)
            if end <= pos:
                break
            values = [_literal(x) for x in _split(body)]
            if len(values) == len(columns):
                yield dict(zip(columns, values)), pos
            pos = end


def _source_priority(path):
    """Reserve the bounded read budget for authorization declarations first."""
    path = path.lower()
    name = path.rsplit('/', 1)[-1]
    if (name in {'mainconfigschema.php', 'localsettings.php', 'defaultsettings.php', 'authgroups.php',
                 'security.yaml', 'security.yml', 'security.php', 'security.xml', 'schema_data.sql',
                 'composer.json', 'composer.lock', 'extension.json', 'rbac.php', 'roles.py',
                 'permissions.py', 'program.cs', 'startup.cs', 'appsettings.json'} or
            re.fullmatch(r'user\.role\..+\.ya?ml', name) or path == 'db/access.php' or path.endswith('/db/access.php') or
            re.fullmatch(r'install(?:-dev)?/data/xml/(profile|authorization_role|access)\.xml', path) or
            path.endswith(('wp-admin/includes/schema.php', 'installation/sql/mysql/base.sql'))):
        return 0
    if (name.endswith('.sql') or re.search(r'(^|/)(config|settings|fixtures|seeds?|seeders|migrations)(/|\.)', path) or
            re.search(r'(?:role|permission|authorization|authgroup|rbac)', name)):
        return 1
    return 2


class Collector:
    def __init__(self, build, framework):
        self.B, self.framework = build, framework
        self.lang = FRAMEWORKS[framework]
        self.prefix = build.application_roots.get(self.lang, '')
        self.scope = framework + ':' + self.prefix.rstrip('/')
        self.roles, self.limits, self.configs, self.policies = {}, [], {}, {}
        self.sources = {}
        total, budget_warning = 0, False
        for path in sorted(build.source_paths, key=lambda p: (_source_priority(p[len(self.prefix):]), p)):
            supported = (path.lower().endswith(('.php', '.py', '.cs', '.json', '.yml', '.yaml', '.xml', '.sql', '.config')) or
                         path.rsplit('/', 1)[-1] == 'composer.lock')
            if not path.startswith(self.prefix) or not supported:
                continue
            if re.search(r'(^|/)(tests?|node_modules|\.git)/', path[len(self.prefix):], re.I):
                continue
            full = os.path.join(os.path.realpath(build.root), path)
            if os.path.realpath(full) != full or not os.path.isfile(full):
                continue
            remaining = MAX_TOTAL - total
            if remaining <= 0:
                if not budget_warning:
                    self.limits.append('Role declaration scan reached its retained-source budget; additional declarations are unknown.')
                break
            try:
                size = os.path.getsize(full)
                if size > MAX_FILE:
                    self.limits.append('Role declarations skipped oversized file: ' + path)
                    continue
                if size > remaining:
                    if not budget_warning:
                        self.limits.append('Role declaration scan reached its retained-source budget; additional declarations are unknown.')
                        budget_warning = True
                    continue
                with open(full, 'rb') as handle:
                    raw = handle.read(min(MAX_FILE, remaining) + 1)
            except OSError:
                continue
            if len(raw) > MAX_FILE:
                self.limits.append('Role declarations skipped oversized file: ' + path)
                continue
            if len(raw) > remaining:
                if not budget_warning:
                    self.limits.append('Role declaration scan reached its retained-source budget; additional declarations are unknown.')
                    budget_warning = True
                continue
            total += len(raw)
            self.sources[path] = raw.decode('utf-8', 'replace')

    def add(self, name, permissions=(), denied=(), memberships=(), source='application', complete=False, path='', line=1, detail='Role declaration'):
        if not isinstance(name, str) or not name or len(name) > 160:
            return
        anonymous = self.framework == 'drupal' and name == 'anonymous'
        shared_group = ((self.framework == 'joomla' and source == 'default' and name in ('Public', 'Guest')) or
                        (self.framework == 'mediawiki' and name == '*'))
        auth = None if shared_group else not anonymous
        row = self.roles.setdefault(name, {'id': self.scope + ':' + name, 'label': name, 'scope': self.scope,
            'roles': [name], 'permissions': [], 'denied': [], 'authenticated': auth,
            'complete': False, 'source': source, 'evidence': []})
        row['permissions'] = sorted(set(row['permissions']) | set(_strings(permissions)))
        row['denied'] = sorted(set(row['denied']) | set(_strings(denied)))
        row['permissions'] = [x for x in row['permissions'] if x not in row['denied']]
        row['roles'] = sorted(set(row['roles']) | set(_strings(memberships)))
        row['complete'] = row['complete'] or complete
        if row['source'] == 'referenced' or source not in ('referenced', 'default'):
            row['source'] = source
        evidence = {'path': path, 'line': line, 'detail': detail}
        if evidence not in row['evidence']:
            row['evidence'].append(evidence)

    def source(self, local):
        return self.sources.get(self.prefix + local, '')

    def location(self, path, source, pos):
        return {'path': path, 'line': source.count('\n', 0, pos) + 1}

    def yaml(self, path, source):
        try:
            return yamlish.loads(source) or {}
        except (ValueError, TypeError, RecursionError):
            self.limits.append('Unsupported role configuration: ' + path)
            return {}

    def reference(self, expression, path='', line=1):
        if expression.get('op') == 'role':
            self.add(expression['value'], source='referenced', path=path, line=line, detail='Role required by an entry or policy; assignment is not known')
        for child in expression.get('args', []):
            self.reference(child, path, line)
        if 'arg' in expression:
            self.reference(expression['arg'], path, line)

    def collect(self):
        getattr(self, 'roles_' + self.framework)()
        return list(self.roles.values())

    def roles_wordpress(self):
        schema = self.prefix + 'wp-admin/includes/schema.php'
        if schema in self.sources:
            for name, caps in self.B.roles:
                self.add(name, [p for p in caps if not p.startswith('(')], source='default', path=schema,
                         detail='Shipped installation defaults; deployed role options and filters may differ')
        for path, source in self.sources.items():
            if not path.endswith('.php'):
                continue
            text = _clean(source)
            for _, args, pos, _ in _calls(text, ['add_role']):
                if len(args) < 3:
                    continue
                name, caps = _literal(args[0]), _literal(args[2])
                if isinstance(name, str) and isinstance(caps, dict):
                    self.add(name, [k for k, v in caps.items() if v is True], [k for k, v in caps.items() if v is False],
                             source='default' if path == schema else 'application', **self.location(path, source, pos))
            variables = {}
            for match in re.finditer(r'''\$(\w+)\s*=\s*get_role\(\s*(['"])([^'"]+)\2\s*\)''', text):
                variables[match.group(1)] = match.group(3)
            for match in re.finditer(r'''\$(\w+)->(add_cap|remove_cap)\(\s*(['"])([^'"]+)\3''', text):
                if match.group(1) in variables:
                    cap = match.group(4)
                    self.add(variables[match.group(1)], [cap] if match.group(2) == 'add_cap' else [],
                             [cap] if match.group(2) == 'remove_cap' else [], **self.location(path, source, match.start()),
                             detail='Capability mutation declaration; its execution and later filters are runtime-dependent')
        self.limits.append('WordPress meta capabilities remain object-dependent; role defaults do not resolve map_meta_cap filters or deployed user overrides.')

    def roles_joomla(self):
        path = self.prefix + 'installation/sql/mysql/base.sql'
        source = self.sources.get(path, '')
        group_block = re.search(r'INSERT INTO [`"]#__usergroups[`"].*?VALUES(.*?);', source, re.S | re.I)
        groups = {int(i): (int(parent), name) for i, parent, name in re.findall(r"\((\d+),\s*(\d+),\s*\d+,\s*\d+,\s*'([^']+)'\)", group_block.group(1) if group_block else '')}
        match = re.search(r"'root\.1',\s*'Root Asset',\s*'(\{.*?\})'", source)
        try:
            rules = json.loads(match.group(1).replace('\\"', '"')) if match else {}
        except ValueError:
            rules = {}
        for gid, (_parent, name) in groups.items():
            chain, current = [], gid
            while current in groups and current not in chain:
                chain.append(current)
                current = groups[current][0]
            allow, deny = [], []
            for action, values in rules.items():
                if not isinstance(values, dict):
                    continue
                selected = [values.get(str(g)) for g in chain]
                if 0 in selected:
                    deny.append(action)
                elif 1 in selected:
                    allow.append(action)
            self.add(name, allow, deny, [groups[g][1] for g in chain], source='default', path=path,
                     detail='Root asset default rules; explicit inherited denies are retained')
        self.limits.append('Joomla component/item assets, viewing levels and Super User exceptions require the selected resource and effective deployment rules.')

    def roles_drupal(self):
        declarations = {}
        for path, source in self.sources.items():
            if not re.search(r'user\.role\.[^/]+\.ya?ml$', path):
                continue
            data = self.yaml(path, source)
            if not isinstance(data, dict):
                continue
            name = data.get('id')
            if isinstance(name, str):
                perms = _strings(data.get('permissions', []))
                if data.get('is_admin') is True:
                    perms.append('*')
                default = bool(re.search(r'(^|/)(?:profiles|recipes)/|(^|/)config/(?:install|optional)/', path))
                literal_permissions = isinstance(data.get('permissions', []), list) and not re.search(r'(^|\s)[&*!][\w]', source)
                declarations.setdefault(name, []).append((path, data.get('label') or name, sorted(set(perms)), literal_permissions, default))
        for name, rows in declarations.items():
            active = [row for row in rows if not row[4]]
            selected = active or rows
            signatures = {(tuple(row[2]), row[3]) for row in selected}
            known = bool(active) and len(signatures) == 1
            # Installation profiles and recipes are alternatives, not deployed role grants.
            permissions = selected[0][2] if known else []
            complete = selected[0][3] if known else False
            for path, _label, _perms, _literal, default in rows:
                self.add(name, permissions, source='default' if default else 'application', complete=complete, path=path,
                         detail=('Installation/profile/recipe candidate; permissions require deployed configuration'
                                 if default else 'Literal role configuration; effective active configuration may differ'))
            self.roles[name]['label'] = str(selected[0][1])
            if not active:
                self.limits.append('Drupal role ' + name + ' has only installation/profile/recipe candidates; its permission catalogue is unknown until deployment configuration or a role snapshot is supplied.')
            elif not known:
                self.limits.append('Conflicting Drupal role configurations for ' + name + '; grants and completeness are unresolved until a deployment role snapshot is supplied.')

    def roles_symfony(self):
        hierarchy = {}
        for path, source in self.sources.items():
            if not re.search(r'security\.ya?ml$', path):
                continue
            data = self.yaml(path, source)
            security = data.get('security', {}) if isinstance(data, dict) else {}
            if isinstance(security, dict):
                self.configs[path] = security
                hierarchy_config = security.get('role_hierarchy') or {}
                if not isinstance(hierarchy_config, dict):
                    self.limits.append('Dynamic or unsupported Symfony role hierarchy: ' + path)
                    continue
                for name, parents in hierarchy_config.items():
                    hierarchy.setdefault(name, set()).update(_strings(parents))
                    self.add(name, path=path, detail='Configured role hierarchy')
                    for parent in _strings(parents):
                        self.add(parent, path=path, detail='Inherited role')
        for name in list(self.roles):
            pending, seen = [name], set()
            while pending:
                current = pending.pop()
                if current in seen:
                    continue
                seen.add(current)
                pending.extend(hierarchy.get(current, []))
            self.roles[name]['roles'] = sorted(seen)
        self.limits.append('Symfony custom voters and dynamic access expressions remain unresolved unless their requirements are explicit.')

    def roles_laravel(self):
        composer = self.source('composer.json') + self.source('composer.lock')
        spatie = 'spatie/laravel-permission' in composer
        for path, source in self.sources.items():
            if not path.endswith('.php'):
                continue
            text = _clean(source)
            variables = {}
            for match in re.finditer(r'''(?:\$(\w+)\s*=\s*)?Role::(?:create|findOrCreate|firstOrCreate)\s*\(''', text):
                body, _ = _balanced(text, match.end() - 1)
                values = _split(body)
                data = _literal(values[0]) if values else UNKNOWN
                name = data.get('name') if isinstance(data, dict) else data
                if spatie and isinstance(name, str):
                    self.add(name, **self.location(path, source, match.start()), detail='Spatie role declaration')
                    if match.group(1):
                        variables[match.group(1)] = name
            if spatie:
                for match in re.finditer(r'\$(\w+)->(?:givePermissionTo|syncPermissions)\s*\(', text):
                    body, _ = _balanced(text, match.end() - 1)
                    values = [_literal(x) for x in _split(body)]
                    permissions = [p for value in values for p in _strings(value)]
                    if match.group(1) in variables:
                        self.add(variables[match.group(1)], permissions, **self.location(path, source, match.start()))
        self.limits.append('Laravel Gates/policies and middleware aliases can be application-defined; unresolved policy bodies remain conditional.')

    def roles_django(self):
        self._python_roles()
        for path, source in self.sources.items():
            if not path.endswith('.json'):
                continue
            try:
                rows = json.loads(source)
            except ValueError:
                continue
            for row in rows if isinstance(rows, list) else []:
                if not isinstance(row, dict) or row.get('model') != 'auth.group':
                    continue
                fields = row.get('fields') or {}
                permissions = []
                for perm in fields.get('permissions', []):
                    if isinstance(perm, list) and len(perm) >= 2:
                        permissions.append(str(perm[1]) + '.' + str(perm[0]))
                self.add(fields.get('name'), permissions, path=path, detail='Django group fixture; numeric permission references remain unresolved')
        self.limits.append('Django authentication backends, DRF object permissions and per-user grants can change group-based access.')

    def roles_flask(self):
        self._python_roles()
        self.limits.append('Flask/Quart roles are supplied by the application or its extensions; before_request hooks and custom decorators may add requirements.')

    def roles_fastapi(self):
        self._python_roles()
        self.limits.append('FastAPI/Starlette Security scopes describe required scopes; custom dependencies must actually enforce them at runtime.')

    def _python_roles(self):
        for path, source in self.sources.items():
            if not path.endswith('.py'):
                continue
            try:
                tree = ast.parse(source)
            except (SyntaxError, ValueError, RecursionError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    if any(isinstance(t, ast.Name) and t.id in ('ROLES', 'ROLE_PERMISSIONS') for t in targets):
                        try:
                            values = ast.literal_eval(node.value)
                        except (ValueError, TypeError, RecursionError):
                            continue
                        if isinstance(values, dict):
                            for name, permissions in values.items():
                                self.add(name, _strings(permissions), path=path, line=node.lineno, detail='Literal application role configuration')
                if not isinstance(node, ast.Call):
                    continue
                func = ast.unparse(node.func) if hasattr(ast, 'unparse') else ''
                if not re.search(r'(?:^|\.)(?:Role|create_role|Group\.objects\.(?:create|get_or_create))$', func):
                    continue
                kwargs = {}
                for kw in node.keywords:
                    try:
                        kwargs[kw.arg] = ast.literal_eval(kw.value)
                    except (ValueError, TypeError, RecursionError):
                        pass
                self.add(kwargs.get('name'), _strings(kwargs.get('permissions', [])), path=path, line=node.lineno)

    def roles_aspnet(self):
        self.aspnet_custom_default = False
        self.aspnet_custom_fallback = False
        for path, source in self.sources.items():
            if not path.endswith('.cs'):
                continue
            text = _clean(source)
            if re.search(r'\b(?:DefaultPolicy\s*(?:\?\?=|=)|SetDefaultPolicy\s*\()', text):
                self.aspnet_custom_default = True
            if re.search(r'\b(?:FallbackPolicy\s*(?:\?\?=|=)|SetFallbackPolicy\s*\()', text):
                self.aspnet_custom_fallback = True
            for _, args, pos, _ in _calls(text, ['IdentityRole', 'RequireRole']):
                for arg in args:
                    name = _literal(arg)
                    if isinstance(name, str):
                        self.add(name, source='referenced', **self.location(path, source, pos), detail='Identity role seed or authorization role requirement')
            for _, args, _pos, _ in _calls(text, ['AddPolicy']):
                if len(args) < 2 or not isinstance(_literal(args[0]), str):
                    continue
                requirements = []
                for method, params, _, _ in _calls(args[1], ['RequireRole', 'RequireAuthenticatedUser', 'RequireClaim', 'RequireAssertion']):
                    values = [_literal(x) for x in params]
                    if method.lower() == 'requirerole':
                        roles = [atom('role', v) for v in values if isinstance(v, str)]
                        requirements.append(combine('any', roles) if roles else atom('unknown', 'Unresolved ASP.NET policy roles'))
                    elif method.lower() == 'requireauthenticateduser':
                        requirements.append(atom('authenticated'))
                    else:
                        requirements.append(atom('context', 'ASP.NET ' + method + ': ' + ', '.join(params)))
                known = {'requirerole', 'requireauthenticateduser', 'requireclaim', 'requireassertion'}
                if any(method.lower() not in known for method in re.findall(r'\.\s*(\w+)\s*\(', args[1])):
                    requirements.append(atom('unknown', 'Additional ASP.NET policy requirements'))
                self.policies[_literal(args[0])] = combine('all', requirements) if requirements else atom('unknown', 'Unresolved ASP.NET policy body')
        self.limits.append('ASP.NET custom handlers, authentication schemes, fallback policies and claims transformations can add runtime requirements.')

    def roles_mediawiki(self):
        path = self.prefix + 'includes/MainConfigSchema.php'
        source = self.sources.get(path, '')
        text = _clean(source)
        for match in re.finditer(r'\bpublic\s+const\s+(GroupPermissions|RevokePermissions)\s*=\s*\[', text):
            body, end = _balanced(text, match.end() - 1)
            config = _literal('[' + body + ']') if end > match.end() else UNKNOWN
            groups = config.get('default', {}) if isinstance(config, dict) else {}
            for name, permissions in groups.items() if isinstance(groups, dict) else []:
                if isinstance(permissions, dict):
                    values = [key for key, value in permissions.items() if value is True]
                    self.add(name, values if match[1] == 'GroupPermissions' else [],
                             values if match[1] == 'RevokePermissions' else [], source='default',
                             **self.location(path, source, match.start()),
                             detail='MediaWiki core configuration defaults; deployed configuration and hooks may differ')
        removed = set()  # A false group grant removes that grant, not other groups' rights.
        for path, source in self.sources.items():
            if path.endswith('.json'):
                try:
                    data = json.loads(source)
                except ValueError:
                    continue
                groups = data.get('GroupPermissions', {}) if isinstance(data, dict) else {}
                for name, permissions in groups.items() if isinstance(groups, dict) else []:
                    if isinstance(permissions, dict):
                        self.add(name, [k for k, v in permissions.items() if v is True], path=path,
                                 detail='MediaWiki extension group defaults')
                        removed.update((name, key) for key, value in permissions.items() if value is not True)
            if not path.endswith('.php'):
                continue
            text = _clean(source)
            for match in re.finditer(r'''\$wg(GroupPermissions|RevokePermissions)\s*\[\s*(['"])([^'"]+)\2\s*\]\s*\[\s*(['"])([^'"]+)\4\s*\]\s*=\s*([^;]+);''', text, re.I):
                value = _literal(match.group(6))
                revoke = match.group(1) == 'RevokePermissions' and value is True
                grant = match.group(1) == 'GroupPermissions' and value is True
                self.add(match.group(3), [match.group(5)] if grant else [], [match.group(5)] if revoke else [],
                         **self.location(path, source, match.start()), detail='MediaWiki group grant/revocation declaration')
                if match.group(1) == 'GroupPermissions' and not grant:
                    removed.add((match.group(3), match.group(5)))
        for name, permission in removed:
            if name in self.roles:
                self.roles[name]['permissions'] = [p for p in self.roles[name]['permissions'] if p != permission]
        self.limits.append('MediaWiki automatic groups, hooks and page restrictions require deployment and page context.')

    def roles_moodle(self):
        for path, source in self.sources.items():
            if not path.endswith('/db/access.php') and not path.endswith('lib/db/access.php'):
                continue
            for values, pos in _assignments(_clean(source), 'capabilities'):
                if not isinstance(values, dict):
                    continue
                for capability, spec in values.items():
                    if not isinstance(spec, dict):
                        continue
                    archetypes = spec.get('archetypes') or {}
                    if not isinstance(archetypes, dict):
                        self.limits.append('Dynamic Moodle capability archetypes: ' + path)
                        continue
                    for role, setting in archetypes.items():
                        # CAP_ALLOW and CAP_PROHIBIT constants remain symbolic in PHP literals.
                        self.add(role, [capability] if setting == 1 else [], [capability] if setting == -1000 else [],
                                 source='default', **self.location(path, source, pos), detail='Moodle role archetype defaults; assignments are context-specific')
            text = _clean(source)
            for match in re.finditer(r'''(['"])([^'"]+/[^'"]+:[^'"]+)\1\s*=>\s*''', text):
                start = match.end()
                if text[start:start + 6] == 'array(':
                    start += 5
                body, end = _balanced(text, start)
                if end <= start:
                    continue
                archetypes = re.search(r'''['"]archetypes['"]\s*=>\s*(?:array\s*)?([\[(])''', body)
                if not archetypes:
                    continue
                inner, _ = _balanced(body, archetypes.end() - 1)
                for role, setting in re.findall(r'''['"]([^'"]+)['"]\s*=>\s*(CAP_ALLOW|CAP_PREVENT|CAP_PROHIBIT|1|-1000)\b''', inner):
                    self.add(role, [match.group(2)] if setting in ('CAP_ALLOW', '1') else [],
                             [match.group(2)] if setting in ('CAP_PROHIBIT', '-1000') else [], source='default',
                             **self.location(path, source, match.start()), detail='Moodle capability archetype')
        self.limits.append('Moodle capabilities are evaluated in a context hierarchy; course/activity assignments and prohibitions are not inferred from archetypes.')

    def roles_phpbb(self):
        options, role_names, roles, data = {}, {}, [], []
        for path, source in self.sources.items():
            if not path.endswith('.sql'):
                continue
            for row, _ in _sql_rows(source, 'acl_options'):
                if type(row.get('auth_option_id')) is int and isinstance(row.get('auth_option'), str):
                    options.setdefault(row['auth_option_id'], set()).add(row['auth_option'])
            for row, pos in _sql_rows(source, 'acl_roles'):
                rid, name = row.get('role_id'), row.get('role_name')
                roles.append((rid, name, path, pos))
                if type(rid) is int and isinstance(name, str):
                    role_names.setdefault(rid, set()).add(name)
            data.extend(r for r, _ in _sql_rows(source, 'acl_roles_data'))
        for rid, name, path, pos in roles:
            permissions = []
            # INSERT order does not establish auto-generated IDs in a deployment.
            if type(rid) is int and len(role_names.get(rid, ())) == 1:
                for row in data:
                    names = options.get(row.get('auth_option_id'), ())
                    if row.get('role_id') == rid and row.get('auth_setting') == 1 and len(names) == 1:
                        permissions.extend(names)
            self.add(name, permissions, source='default',
                     **self.location(path, self.sources[path], pos), detail='phpBB permission-role template; user/group and forum assignment is unknown')
        if any(type(rid) is not int for rid, _, _, _ in roles):
            self.limits.append('phpBB role templates without explicit IDs are retained by name; auto-generated IDs and INSERT SELECT grant assignments are unresolved.')
        self.limits.append('phpBB ACL templates are not user groups; effective group/user ACLs, NEVER settings, founder status and forum scope require a deployment snapshot.')

    def roles_magento(self):
        roles, grants, denies = {}, {}, {}
        for path, source in self.sources.items():
            if not path.endswith('.sql'):
                continue
            for row, pos in _sql_rows(source, 'authorization_role'):
                roles[row.get('role_id')] = (row.get('role_name'), path, pos)
            for row, _ in _sql_rows(source, 'authorization_rule'):
                target = grants if row.get('permission') == 'allow' else denies if row.get('permission') == 'deny' else None
                if target is not None and isinstance(row.get('resource_id'), str):
                    target.setdefault(row.get('role_id'), []).append(row['resource_id'])
        for rid, (name, path, pos) in roles.items():
            self.add(name, grants.get(rid, []), denies.get(rid, []), **self.location(path, self.sources[path], pos), detail='Declared Magento ACL role/rules')
        self.limits.append('Magento ACL resource declarations do not assign resources to a deployed role; customer ownership and API tokens have separate rules.')

    def roles_opencart(self):
        for path, source in self.sources.items():
            if not path.endswith('.sql'):
                continue
            for row, pos in _sql_rows(source, 'user_group'):
                try:
                    permissions = json.loads(row.get('permission', '').replace('\\"', '"'))
                except (TypeError, ValueError):
                    permissions = {}
                grants = [kind + ':' + route for kind in ('access', 'modify') for route in _strings(permissions.get(kind, []))] if isinstance(permissions, dict) else []
                self.add(row.get('name'), grants, **self.location(path, source, pos), detail='OpenCart user-group access/modify declarations')
        self.limits.append('OpenCart deployed user-group JSON permissions may differ from installation or seed data.')

    def roles_prestashop(self):
        # Installer XML IDs are symbolic references, not database row numbers.
        for directory in ('install-dev/data/xml/', 'install/data/xml/'):
            base = self.prefix + directory
            if base + 'profile.xml' not in self.sources:
                continue
            documents = {}
            for kind in ('profile', 'authorization_role', 'access'):
                path = base + kind + '.xml'
                source = self.sources.get(path, '')
                if not source:
                    continue
                if re.search(r'<!\s*(?:DOCTYPE|ENTITY)\b', source, re.I):
                    self.limits.append('PrestaShop installer XML with a DTD/entity declaration was skipped: ' + path)
                    continue
                try:
                    root = ET.fromstring(source)
                except ET.ParseError:
                    self.limits.append('Unsupported PrestaShop installer XML: ' + path)
                    continue
                if root.tag == 'entity_' + kind:
                    documents[kind] = root.findall('./entities/' + kind)
            resources = {}
            for node in documents.get('authorization_role', []):
                key, slug = node.get('id'), node.get('slug')
                if key and slug:
                    resources.setdefault(key, set()).add(slug)
            profiles = documents.get('profile', [])
            names = {}
            for node in profiles:
                key, name = node.get('id'), (node.findtext('name') or '').strip()
                if key and name:
                    names.setdefault(key, set()).add(name)
            for node in profiles:
                key, name = node.get('id'), (node.findtext('name') or '').strip()
                permissions = []
                if key and len(names.get(key, ())) == 1:
                    for row in documents.get('access', []):
                        slugs = resources.get(row.get('id_authorization_role'), ())
                        if row.get('id_profile') == key and len(slugs) == 1:
                            permissions.extend(slugs)
                self.add(name, permissions, source='default', path=base + 'profile.xml',
                         detail='PrestaShop base installer profile; deployed employee permissions may differ')
                if permissions:
                    for kind in ('authorization_role', 'access'):
                        self.add(name, source='default', path=base + kind + '.xml',
                                 detail='Literal installer profile/authorization-role IDs joined within this base dataset')
            break  # Alternative installer datasets must not widen the selected defaults.
        profiles, resources, access = {}, {}, []
        for path, source in self.sources.items():
            if not path.endswith('.sql') or re.match(r'install(?:-dev)?/fixtures/', path[len(self.prefix):]):
                continue
            for table in ('profile', 'profile_lang'):
                for row, pos in _sql_rows(source, table):
                    if isinstance(row.get('name'), str):
                        profiles[row.get('id_profile')] = (row['name'], path, pos)
            resources.update({r.get('id_authorization_role'): r.get('slug') for r, _ in _sql_rows(source, 'authorization_role')})
            access.extend(r for r, _ in _sql_rows(source, 'access'))
        for pid, (name, path, pos) in profiles.items():
            permissions = [resources.get(r.get('id_authorization_role')) for r in access
                           if isinstance(pid, (str, int)) and r.get('id_profile') == pid and isinstance(r.get('id_authorization_role'), (str, int))]
            self.add(name, [x for x in permissions if isinstance(x, str)], **self.location(path, self.sources[path], pos), detail='PrestaShop employee profile and declared authorization roles')
        self.limits.append('PrestaShop employee profiles, shop context and module/tab permissions can be changed in the database.')
        self.limits.append('PrestaShop optional installer fixtures are not merged with base XML defaults; unresolved symbolic IDs do not grant permissions.')

    def roles_yii(self):
        for path, source in self.sources.items():
            if not path.endswith('.php'):
                continue
            text, variables, hierarchy = _clean(source), {}, []
            for match in re.finditer(r'''\$(\w+)\s*=\s*\$\w+->create(Role|Permission)\(\s*(['"])([^'"]+)\3''', text):
                variables[match.group(1)] = (match.group(2), match.group(4))
                if match.group(2) == 'Role':
                    self.add(match.group(4), **self.location(path, source, match.start()), detail='Yii RBAC role declaration')
            for match in re.finditer(r'->addChild\(\s*\$(\w+)\s*,\s*\$(\w+)\s*\)', text):
                if match.group(1) in variables and match.group(2) in variables:
                    hierarchy.append((variables[match.group(1)], variables[match.group(2)]))
            for _ in range(min(len(hierarchy) + 1, 32)):
                for parent, child in hierarchy:
                    if parent[0] == 'Role':
                        permissions = [child[1]] if child[0] == 'Permission' else self.roles.get(child[1], {}).get('permissions', [])
                        self.add(parent[1], permissions, memberships=[child[1]] if child[0] == 'Role' else [], path=path, detail='Yii RBAC inheritance declaration')
        self.limits.append('Yii RBAC rule callbacks and assignment storage are runtime-dependent.')

    def roles_cakephp(self):
        self._referenced_php_roles()
        self.limits.append('CakePHP authorization policies and identity implementations are application-defined; resource policies remain explicit unknowns.')

    def roles_codeigniter(self):
        composer = self.source('composer.json') + self.source('composer.lock')
        if 'codeigniter4/shield' in composer or any(p.endswith('/Config/AuthGroups.php') for p in self.sources):
            for path, source in self.sources.items():
                if not path.endswith('AuthGroups.php'):
                    continue
                for groups, pos in _assignments(_clean(source), 'groups'):
                    if isinstance(groups, dict):
                        for name in groups:
                            self.add(name, **self.location(path, source, pos), detail='Shield configured group')
                for matrix, pos in _assignments(_clean(source), 'matrix'):
                    if isinstance(matrix, dict):
                        for name, permissions in matrix.items():
                            self.add(name, _strings(permissions), **self.location(path, source, pos), detail='Shield configured group permission matrix')
        else:
            self._referenced_php_roles()
        self.limits.append('CodeIgniter custom authentication libraries and database settings may change source-declared groups and permissions.')

    def _referenced_php_roles(self):
        for path, source in self.sources.items():
            if not path.endswith('.php'):
                continue
            for match in re.finditer(r'''(?:->role|\[['"]role['"]\])\s*={2,3}\s*['"]([^'"]+)['"]''', _clean(source)):
                self.add(match.group(1), source='referenced', **self.location(path, source, match.start()), detail='Role comparison in application policy; assignment is unknown')

    def requirement(self, entry):
        route = self.B.routes[entry[11]] if 0 <= entry[11] < len(self.B.routes) else {}
        fid = entry[3]
        attrs = list(route.get('attrs') or [])
        scoped_attrs = self.framework in ('flask', 'fastapi') and route.get('attrs_complete') is True
        if fid >= 0 and not scoped_attrs:
            attrs += list(self.B.m.ATTRS[fid])
        text = str(entry[7] or '') + ' ' + ' '.join(attrs)
        method = entry[2] or route.get('methods', '')
        framework = self.framework
        mount_dependencies = str(route.get('dependency_text') or '') if framework == 'fastapi' else ''
        if mount_dependencies:
            text += ' ' + mount_dependencies
        gate = (getattr(self.B, 'auth_guards', {}) or {}).get('returns', {}).get(str(entry[6]))
        if gate is not None and framework == 'wordpress':
            return gate
        if framework == 'drupal':
            req = route.get('reqs', '')
            requirements = []
            for key, value in re.findall(r'(_\w+)\s*:\s*([^;]+)', req):
                value = value.strip()
                if key == '_permission':
                    requirements.append(combine('all' if ',' in value else 'any', [atom('permission', p.strip()) for p in re.split(r'[+,]', value)]))
                elif key == '_role':
                    requirements.append(combine('all' if ',' in value else 'any', [atom('role', p.strip()) for p in re.split(r'[+,]', value)]))
                elif key == '_user_is_logged_in':
                    requirements.append(atom('authenticated') if value.lower() in ('true', '1') else {'op': 'not', 'arg': atom('authenticated')})
                elif key == '_access':
                    requirements.append(atom('true' if value.lower() in ('true', '1') else 'false'))
                elif key == '_custom_access' and gate is not None:
                    requirements.append(gate)
                else:
                    requirements.append(atom('context', key + ': ' + value))
            if requirements:
                return combine('all', requirements)
        if framework == 'laravel':
            requirements = []
            middleware = route.get('middleware', entry[7] or '')
            for name in re.split(r',\s*', middleware):
                if name.startswith('auth') or name in ('verified', 'sanctum'):
                    requirements.append(atom('authenticated'))
                    if ':' in name or name in ('verified', 'sanctum'):
                        requirements.append(atom('context', 'Authentication middleware: ' + name))
                elif name.startswith('can:'):
                    requirements += [atom('permission', name[4:].split(',')[0]), atom('unknown', 'Laravel Gate/policy evaluation')]
                elif name.startswith(('role:', 'permission:')):
                    op, values = name.split(':', 1)
                    if 'spatie/laravel-permission' in self.source('composer.json') + self.source('composer.lock'):
                        requirements.append(combine('any', [atom(op, v) for v in values.split('|')]))
                    else:
                        requirements.append(atom('unknown', 'Unresolved middleware alias: ' + name))
                elif name == 'guest':
                    requirements.append({'op': 'not', 'arg': atom('authenticated')})
                elif name and name not in ('web', 'api'):
                    requirements.append(atom('unknown', 'Middleware requirement: ' + name))
            if requirements:
                return combine('all', requirements)
        if framework == 'aspnet':
            custom = []
            for attribute in attrs:
                match = re.match(r'(?:[\w]+\.)*(\w+)\s*(?:\(|$)', attribute.strip())
                name = match.group(1) if match else ''
                if (name not in ('Authorize', 'AuthorizeAttribute', 'AllowAnonymous', 'AllowAnonymousAttribute')
                        and re.search(r'Authoriz|Permission|Access|Authenticat|Policy', name)):
                    custom.append(atom('unknown', 'Custom ASP.NET authorization attribute: ' + name))
            if re.search(r'\bAllowAnonymous(?:Attribute)?\b', text):
                # AllowAnonymous bypasses standard authorization, not arbitrary custom filters.
                return combine('all', custom) if custom else atom('true')
            requirements = []
            default_required = bool(re.search(r'\bAuthorize(?:Attribute)?\b(?!\s*\()', text))
            for _, args, _, _ in _calls(text, ['Authorize', 'AuthorizeAttribute', 'RequireAuthorization']):
                if not args or args == ['']:
                    default_required = True
                    continue
                # Named roles, policies and schemes on one attribute all apply.
                selects_policy = False
                for arg in filter(None, args):
                    named = re.fullmatch(r'(\w+)\s*=\s*(.*)', arg, re.S)
                    key, value = (named[1], _literal(named[2])) if named else ('Policy', _literal(arg))
                    if key == 'Roles' and isinstance(value, str):
                        selects_policy = True
                        requirements.append(combine('any', [atom('role', n.strip()) for n in value.split(',') if n.strip()]))
                    elif key == 'Policy' and isinstance(value, str):
                        selects_policy = True
                        requirements.append(self.policies.get(value, atom('unknown', 'ASP.NET policy: ' + value)))
                    elif key == 'AuthenticationSchemes' and isinstance(value, str):
                        requirements.append(atom('context', 'ASP.NET authentication schemes: ' + value))
                    else:
                        selects_policy = True
                        requirements.append(atom('unknown', 'Unresolved ASP.NET authorization arguments'))
                if not selects_policy:
                    default_required = True
            if default_required:
                requirements.append(atom('unknown', 'ASP.NET custom DefaultPolicy') if self.aspnet_custom_default else atom('authenticated'))
            if requirements:
                return combine('all', requirements + custom)
            if (self.aspnet_custom_fallback or re.search(r'\bfallback(?:/global)? (?:authorization )?policy\b', text, re.I)
                    or 'fallback/global authorization policy' in text):
                return combine('all', [atom('unknown', 'ASP.NET custom FallbackPolicy or global authorization policy')] + custom)
            if custom:
                return combine('all', custom)
        if framework in ('django', 'flask', 'fastapi'):
            permission_specs = [arg for _, args, _, _ in _calls(text, ['permission_classes']) for arg in args]
            permission_specs += re.findall(r'permission_classes\s*=\s*([\[(][^\])]*[\])])', text)
            if any(re.search(r'[|&~]', spec) for spec in permission_specs):
                # Composed classes cannot be flattened into conjunctive name checks.
                return atom('unknown', 'Composed permission-class expression')
            requirements = []
            if framework == 'fastapi' and mount_dependencies.strip() and not re.fullmatch(
                    r'\s*(?:(?:\[\s*\]|\(\s*\)|None)\s*)+', mount_dependencies):
                requirements.append(atom('unknown', 'Router or application mount dependency enforcement'))
            if re.search(r'\bAllowAny\b', text):
                requirements.append(atom('true'))
            if 'IsAuthenticatedOrReadOnly' in text:
                methods = set(re.split(r'[,\s]+', method)) - {''}
                safe = {'GET', 'HEAD', 'OPTIONS'}
                requirements.append(atom('true') if methods and methods <= safe else atom('authenticated') if methods and not methods & safe else atom('context', 'safe HTTP method or authenticated'))
            if re.search(r'\b(login_required|LoginRequiredMixin|IsAuthenticated)\b', text):
                requirements.append(atom('authenticated'))
            if re.search(r'\b(IsAdminUser|staff_member_required)\b', text):
                requirements += [atom('authenticated'), atom('context', 'is_staff')]
            for name, args, _, _ in _calls(text, ['permission_required', 'roles_required', 'roles_accepted', 'role_required']):
                values = [v for arg in args for v in _strings(_literal(arg))]
                if values:
                    requirements.append(combine('any' if name == 'roles_accepted' else 'all', [atom('permission' if name == 'permission_required' else 'role', v) for v in values]))
                    requirements.append(atom('authenticated'))
                    if framework == 'flask' and not any(re.search(r'\b(?:from|import)\s+(?:flask_security|flask_user)\b', source) for source in self.sources.values()):
                        requirements.append(atom('unknown', 'Custom Flask authorization decorator: ' + name))
            scopes = re.findall(r'''scopes\s*=\s*\[([^\]]*)\]''', text)
            for part in scopes:
                requirements += [atom('scope', v) for v in re.findall(r'''['"]([^'"]+)['"]''', part)]
            if scopes or 'Security(' in text or 'Depends(' in text:
                requirements.append(atom('unknown', 'Security dependency enforcement'))
            known_permissions = {'AllowAny', 'IsAuthenticated', 'IsAuthenticatedOrReadOnly', 'IsAdminUser'}
            # DRF lists are conjunctive; a known class never cancels a custom one.
            custom_permissions = any(re.search(r'[|&~]', spec) or any(name.rsplit('.', 1)[-1] not in known_permissions
                for name in re.findall(r'[A-Za-z_]\w*(?:\.\w+)*', spec)) for spec in permission_specs)
            if custom_permissions or re.search(r'\b\w+Permissions?\b', text):
                requirements.append(atom('unknown', 'Custom permission class'))
            if requirements:
                return combine('all', requirements)
        if framework == 'symfony':
            requirements = []
            for _, args, _, _ in _calls(text, ['IsGranted']):
                value = _literal(args[0]) if args else UNKNOWN
                requirements.append(_symfony_attribute(value))
            selected = False
            if sum(bool(c.get('access_control')) for c in self.configs.values()) > 1:
                return combine('all', requirements + [atom('unknown', 'Multiple Symfony security configurations require an environment selection')])
            for config in self.configs.values():
                for rule in config.get('access_control') or []:
                    if not isinstance(rule, dict):
                        continue
                    matches = _path_matches(str(rule.get('path', '')), str(route.get('path', entry[1])))
                    if matches is None:
                        requirements.append(atom('unknown', 'Unsupported access_control path pattern'))
                        break
                    if not matches:
                        continue
                    if any(k in rule for k in ('host', 'ips', 'port', 'request_matcher', 'allow_if')):
                        requirements.append(atom('unknown', 'Context-dependent first matching Symfony access rule'))
                        selected = True
                        break
                    methods = _strings(rule.get('methods', []))
                    if 'methods' in rule:
                        allowed_methods = {item.upper() for item in methods}
                        route_methods = {item.strip().upper() for item in method.split(',')} if method else set()
                        known = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT'}
                        if not allowed_methods or not allowed_methods <= known or not route_methods <= known or not route_methods:
                            requirements.append(atom('unknown', 'Symfony access rule method coverage is unresolved'))
                            selected = True
                            break
                        if route_methods.isdisjoint(allowed_methods):
                            continue
                        if not route_methods <= allowed_methods:
                            requirements.append(atom('unknown', 'Symfony access rules differ across entry methods'))
                            selected = True
                            break
                    roles = _strings(rule.get('roles', rule.get('role', [])))
                    requirements.append(combine('any', [_symfony_attribute(role) for role in roles]) if roles else atom('unknown', 'Symfony access rule without literal roles'))
                    selected = True
                    break
                if selected:
                    break
            if requirements:
                return combine('all', requirements)
        if framework == 'magento' and fid >= 0:
            path = self.B.files[self.B.m.F[fid][1]][0]
            source = _clean(self.sources.get(path, ''))
            match = re.search(r'''\bconst\s+ADMIN_RESOURCE\s*=\s*['"]([^'"]+)['"]''', source)
            if match:
                return combine('all', [atom('authenticated'), atom('permission', match.group(1)), atom('unknown', 'Magento controller dispatch context')])
        if entry[5] == 'public':
            if framework == 'wordpress' and entry[0] in ('AJAX action', 'admin-post action'):
                return atom('true')
            return atom('true') if entry[7] in ('AllowAnonymous', '__return_true', 'AllowAny') else atom('unknown', 'Entry is labelled public; global or custom access rules may apply')
        if entry[5] == 'login':
            return atom('authenticated')
        if framework == 'joomla' and entry[5] == 'joomla-admin':
            return combine('all', [atom('authenticated'), atom('permission', 'core.login.admin'),
                                   atom('unknown', 'Component core.manage authorization depends on deployed asset')])
        if framework == 'phpbb' and entry[5] == 'phpbb-register':
            return combine('all', [{'op': 'not', 'arg': atom('authenticated')},
                                   atom('unknown', 'Registration enabled by board configuration')])
        if framework == 'phpbb' and entry[5] == 'phpbb-global':
            return atom('unknown', 'Global UCP mode depends on handler and request state')
        if entry[5] in ('internal', 'content', 'guess'):
            return atom('unknown', 'Invocation context: ' + entry[5])
        return atom('unknown', 'Entry access rules are not fully resolved')


def collect(B):
    """Return namespaced role catalogs and entry requirements for every detected adapter."""
    collectors = {name: Collector(B, name) for name in B.frameworks if name in FRAMEWORKS}
    result = {'roles': [], 'entry_requirements': {}, 'entry_scopes': {}, 'entry_evidence': {}, 'coverage': [], 'limitations': []}
    for collector in collectors.values():
        collector.collect()
    for index, entry in enumerate(B.entries):
        fid = entry[3] if entry[3] >= 0 else entry[8]
        lang = B.m.lang(fid) if fid >= 0 else None
        eligible = [c for c in collectors.values() if c.lang == lang]
        if not eligible:
            continue
        collector = next((c for c in eligible if c.framework.lower() in entry[0].lower()), eligible[0])
        path = B.files[B.m.F[fid][1]][0] if fid >= 0 else ''
        if path and not path.startswith(collector.prefix):
            continue
        requirement = collector.requirement(entry)
        collector.reference(requirement, path,
                            B.m.F[fid][2] if collector.framework == 'django' else entry[9] or 1)
        result['entry_requirements'][str(index)] = requirement
        result['entry_scopes'][str(index)] = collector.scope
        evidence = [{'path': path, 'line': entry[9] or 1,
                     'detail': 'Entry authorization declaration (' + collector.framework + ')'}]
        if collector.framework == 'django':
            route = B.routes[entry[11]] if 0 <= entry[11] < len(B.routes) else {}
            registration = route.get('file')
            line = route.get('line')
            if registration in B.source_paths and isinstance(line, int) and line > 0:
                evidence = [{'path': registration, 'line': line, 'detail': 'Django URL registration'},
                            {'path': path, 'line': B.m.F[fid][2], 'detail': 'Resolved handler declaration'}]
            else:
                evidence[0]['line'] = B.m.F[fid][2]
        result['entry_evidence'][str(index)] = evidence
    for collector in collectors.values():
        result['roles'] += list(collector.roles.values())
        result['coverage'].append({'framework': collector.framework, 'scope': collector.scope,
            'status': 'static', 'roles': len(collector.roles), 'detail': 'Source declarations and entry rules; runtime policies remain explicit unknowns'})
        result['limitations'] += [collector.framework + ': ' + text for text in collector.limits]
    return result
