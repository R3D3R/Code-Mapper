"""Resolve literal router prefixes through local declarations and import bindings."""
import ast
from collections import defaultdict

from . import _pycommon as PY


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return base + '.' + node.attr if base else ''
    return ''


def _literal(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _module_nodes(tree):
    """Bindings inside factories or methods must not replace module bindings."""
    yield tree
    if not isinstance(tree, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
        for child in ast.iter_child_nodes(tree):
            yield from _module_nodes(child)


def _forwarding_init(node, protected):
    """Accept only an unchanged **kwargs handoff, with unrelated literal defaults."""
    if node is None:
        return True
    args = node.args
    if len(args.posonlyargs + args.args) != 1 or args.vararg or args.kwonlyargs or not args.kwarg:
        return False
    keyword = args.kwarg.arg
    statements = [s for s in node.body if not (isinstance(s, ast.Expr) and _literal(s.value) is not None)]
    if not statements:
        return False
    for statement in statements[:-1]:
        call = statement.value if isinstance(statement, ast.Expr) else None
        if not (isinstance(call, ast.Call) and _name(call.func) == keyword + '.setdefault'
                and len(call.args) == 2 and not call.keywords and _literal(call.args[0]) is not None
                and _literal(call.args[0]) not in protected
                and isinstance(call.args[1], (ast.Constant, ast.Name, ast.Attribute))):
            return False
    last = statements[-1]
    call = last.value if isinstance(last, ast.Expr) else None
    return (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
            and call.func.attr == '__init__' and isinstance(call.func.value, ast.Call)
            and _name(call.func.value.func) == 'super' and not call.func.value.args
            and not call.func.value.keywords and not call.args and len(call.keywords) == 1
            and call.keywords[0].arg is None and _name(call.keywords[0].value) == keyword)


def scoped_routes(B, framework):
    """Return (file, expression) prefix/dependency maps; None means unresolved prefix."""
    prefix_arg, registration = ('url_prefix', 'register_blueprint') if framework == 'flask' else ('prefix', 'include_router')
    constructors = ({'flask.Flask', 'flask.app.Flask', 'flask.Blueprint', 'flask.blueprints.Blueprint',
                     'quart.Quart', 'quart.app.Quart', 'quart.Blueprint', 'quart.blueprints.Blueprint'} if framework == 'flask'
                    else {'fastapi.FastAPI', 'fastapi.applications.FastAPI', 'fastapi.APIRouter',
                          'fastapi.routing.APIRouter', 'starlette.applications.Starlette'})
    modules, imports, classes, assignments, mounts = {}, {}, {}, defaultdict(list), []
    references, uncertain_references, function_scopes = set(), set(), {}
    for file in PY.files(B):
        fi = B.fidx[file[0]]
        local = B.local_path(file[0], 'py')
        module = local[:-3].replace('/', '.')
        if module.endswith('.__init__'):
            module = module[:-9]
        elif module == '__init__':
            module = ''
        modules[module] = fi
        imports[fi] = {}  # Python bindings are case-sensitive; the generic model folds them.
        try:
            tree = ast.parse(B.read(file[0]))
        except (SyntaxError, ValueError, RecursionError):
            continue
        nodes = list(_module_nodes(tree))
        function_scopes[fi] = [(n.lineno, n.end_lineno) for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports[fi][alias.asname or alias.name.split('.')[0]] = alias.name if alias.asname else alias.name.split('.')[0]
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ''
                if node.level:
                    package = module if local.endswith('__init__.py') else module.rpartition('.')[0]
                    parts = package.split('.') if package else []
                    parts = parts[:len(parts) - node.level + 1]
                    base = '.'.join(parts + ([base] if base else []))
                for alias in node.names:
                    if alias.name != '*':
                        imports[fi][alias.asname or alias.name] = (base + '.' if base else '') + alias.name
            elif isinstance(node, ast.ClassDef):
                init = next((s for s in node.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name == '__init__'), None)
                classes[fi, node.name] = ([_name(base) for base in node.bases], _forwarding_init(init, {prefix_arg, 'dependencies'}))
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if isinstance(value, ast.Call):
                    for target in targets:
                        if isinstance(target, ast.Name):
                            assignments[fi, target.id].append(value)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == registration and node.args and _name(node.args[0]):
                    mounts.append((fi, _name(node.func.value), _name(node.args[0]), node))
                elif node.func.attr == 'add_url_rule' and _name(node.func.value):
                    references.add((fi, _name(node.func.value)))
        # A factory may mount a global router, but its local receiver is not established.
        module_ids = {id(node) for node in nodes}
        for node in ast.walk(tree):
            if (id(node) not in module_ids and isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == registration and node.args and _name(node.args[0])):
                mounts.append((fi, '', _name(node.args[0]), node))
    for fid, decorators in enumerate(B.m.ATTRS):
        if PY.function_in_scope(B, fid):
            for decorator in decorators:
                match = PY.RX_DEC_ROUTE.match(decorator.strip())
                if match:
                    key = (B.m.F[fid][1], match.group(1))
                    references.add(key)
                    if any(start < B.m.F[fid][2] <= end for start, end in function_scopes.get(key[0], ())):
                        uncertain_references.add(key)

    def imported(qual):
        # A scan may start inside an imported package, e.g. pkg/server rather than pkg.
        parts = qual.split('.')
        for end in range(len(parts) - 1, 0, -1):
            for start in range(end):
                module = '.'.join(parts[start:end])
                if module in modules:
                    return modules[module], '.'.join(parts[end:])
        return None

    def symbol(fi, expression, seen=None):
        seen = seen or set()
        key = (fi, expression)
        if key in seen or len(seen) > 24:
            return key
        seen.add(key)
        head, _, tail = expression.partition('.')
        if (fi, head) in assignments or (fi, head) in classes:
            return key
        alias = imports.get(fi, {}).get(head)
        if alias:
            target = imported(alias + ('.' + tail if tail else ''))
            return symbol(*target, seen) if target else (None, alias + ('.' + tail if tail else ''))
        return key

    def constructor(fi, expression, seen=None):
        seen = seen or set()
        key = symbol(fi, expression)
        if key[0] is None:
            return key[1] in constructors
        if key in seen or len(seen) > 24:
            return False
        seen.add(key)
        bases, transparent = classes.get(key, ([], False))
        return transparent and len(bases) == 1 and constructor(key[0], bases[0], seen)

    declarations = {}
    for key, values in assignments.items():
        if len(values) != 1 or not constructor(key[0], _name(values[0].func)):
            continue
        keywords = {kw.arg: kw.value for kw in values[0].keywords}
        prefix = _literal(keywords[prefix_arg]) if prefix_arg in keywords else ''
        if None in keywords:
            prefix = None
        dependencies = (ast.get_source_segment(B.read(B.files[key[0]][0]), keywords['dependencies']) or '')[:2000] if 'dependencies' in keywords else ''
        declarations[key] = (prefix, dependencies)

    parents = defaultdict(list)
    unresolved_mounts = 0
    for fi, parent, child, call in mounts:
        target = symbol(fi, child)
        if target not in declarations:
            unresolved_mounts += 1
            continue
        keywords = {kw.arg: kw.value for kw in call.keywords}
        prefix = _literal(keywords[prefix_arg]) if prefix_arg in keywords else ''
        if None in keywords:
            prefix = None
        dependencies = (ast.get_source_segment(B.read(B.files[fi][0]), keywords['dependencies']) or '')[:2000] if 'dependencies' in keywords else ''
        parents[target].append((symbol(fi, parent), prefix, prefix_arg in keywords, dependencies))

    def resolved(key, seen=None):
        seen = seen or set()
        if key in seen or len(seen) > 24 or key not in declarations:
            return None, ''
        own, dependencies = declarations[key]
        registrations = parents.get(key, [])
        if not registrations:
            return own, dependencies
        if len(registrations) != 1:
            return None, dependencies
        seen.add(key)
        parent, mount, override, extra = registrations[0]
        parent_prefix, parent_dependencies = resolved(parent, seen)
        suffix = mount if framework == 'flask' and override else own
        prefix = None if parent_prefix is None or mount is None or suffix is None else PY.joinp(parent_prefix, PY.joinp(mount, suffix) if framework != 'flask' else suffix)
        return prefix, ' '.join(x for x in (dependencies, extra, parent_dependencies) if x)

    prefixes, dependencies = {}, {}
    for key in references:
        prefix, extra = resolved(symbol(*key))
        if key in uncertain_references:
            prefix = None
        prefixes[key], dependencies[key] = prefix, extra
    unknown = sum(prefix is None for prefix in prefixes.values())
    if unknown or unresolved_mounts:
        label = 'Flask' if framework == 'flask' else 'FastAPI'
        B.notes.append(f'{label}: {unknown} route receiver prefixes and {unresolved_mounts} registrations could not be resolved statically (custom constructors, dynamic bindings, or multiple mounts). Unresolved paths retain only their declared suffix.')
    return prefixes, dependencies
