"""Entry points and accuracy checks that apply to any codebase.

Entry points found here (in addition to what framework modules register):
  * PHP and classic ASP files a web server can run directly (top-level code that does something), with
    files that stop unless a constant is defined (defined('X') or die) marked internal;
  * routes declared with PHP 8 attributes (#[Route(...)], #[Get(...)] ...);
  * when no framework module read the routes: public methods of classes that look like controllers (guessed).
"""
import collections
import re

from .. import yamlish

ACTIVE = ('c', 'm', 's', 'n', 'src', 'inc', 'k', 'o', 'fl', 'g')
RX_ATTR_ROUTE = re.compile(r'^(?:[\w\\]*\\)?(Route|Get|Post|Put|Patch|Delete|Head|Options|Any|Match|Http(?:Get|Post|Put|Patch|Delete))\s*\((.*)\)\s*$', re.S)


def _docblock_route(lines, line):
    """Read a literal @Route immediately before a PHP declaration."""
    pos = line - 2
    while pos >= 0 and not lines[pos].strip():
        pos -= 1
    if pos < 0 or not lines[pos].strip().endswith('*/'):
        return None
    end = pos
    while pos >= 0 and end - pos <= 40 and '/**' not in lines[pos]:
        pos -= 1
    if pos < 0 or end - pos > 40:
        return None
    comment = '\n'.join(lines[pos:end + 1])
    match = re.search(r'''(?m)^\s*(?:\*|/\*\*)\s*@Route\s*\(\s*(['"])(/[^'"\r\n]*)\1''', comment)
    if not match or '\\' in match.group(2) or '$' in match.group(2):
        return None
    methods = re.search(r'methods\s*=\s*\{([^}]*)\}', comment)
    verbs = re.findall(r'''['"]([A-Z]+)['"]''', methods.group(1)) if methods else []
    return match.group(2), ', '.join(verbs) if verbs else 'ANY', pos + 1


def _php_code(source):
    """Blank PHP strings and comments before matching literal bundle registrations."""
    pattern = r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|/\*[\s\S]*?\*/|//[^\n]*|\#[^\n]*'''
    return re.sub(pattern, lambda match: ''.join('\n' if c == '\n' else ' ' for c in match.group()), source)


def _symfony_annotation_imports(B):
    """Resolve retained bundle registrations and literal annotation imports."""
    if 'symfony' not in B.frameworks or not B.has_app_file('app/AppKernel.php'):
        return []
    kernel = _php_code(B.read_app('app/AppKernel.php'))
    candidates = []
    for rel in B.source_paths:
        local = B.local_path(rel, 'php')
        if not local or not local.startswith('src/') or not local.endswith('Bundle.php'):
            continue
        source = _php_code(B.read(rel))
        match = re.search(r'(?m)^\s*class\s+(\w+Bundle)\s+extends\s+Bundle\b', source)
        namespace = re.search(r'(?m)^\s*namespace\s+([A-Za-z_]\w*(?:\\[A-Za-z_]\w*)*)\s*;', source)
        if match and namespace:
            candidates.append((match.group(1), namespace.group(1) + '\\' + match.group(1), rel.rpartition('/')[0] + '/'))
    counts = collections.Counter(name for name, _, _ in candidates)
    bundles = collections.defaultdict(set)
    for name, qualified, directory in candidates:
        full = r'(?m)^\s*new\s+\\?' + re.escape(qualified) + r'\s*\('
        short = r'(?m)^\s*new\s+' + re.escape(name) + r'\s*\('
        if re.search(full, kernel) or counts[name] == 1 and re.search(short, kernel):
            bundles[name].add(directory)
    imports = []
    for name in ('app/config/routing.yml', 'app/config/routing.yaml'):
        if not B.has_app_file(name):
            continue
        try:
            data = yamlish.loads(B.read_app(name)) or {}
        except (ValueError, TypeError, RecursionError):
            continue
        if not isinstance(data, dict):
            continue
        for rule in data.values():
            if not isinstance(rule, dict) or rule.get('type') != 'annotation':
                continue
            resource, prefix = rule.get('resource'), rule.get('prefix', '')
            match = re.fullmatch(r'@(\w+Bundle)/Controller/', resource) if isinstance(resource, str) else None
            if not match or len(bundles[match.group(1)]) != 1 or not isinstance(prefix, str) or not re.fullmatch(r'(?:/[A-Za-z0-9_/-]*)?', prefix):
                continue
            imports.append((next(iter(bundles[match.group(1)])) + 'Controller/', prefix, B.app_path(name)))
    return imports


def entries(B):
    m = B.m
    files = B.files
    if 'c' in B.profiles:
        c_functions = [i for i, f in enumerate(m.F) if m.lang(i) == 'c' and f[0] != '(top-level)']
        names = set(B.profiles['c'].get('c_entry_functions', ['main', 'wmain', 'WinMain', 'wWinMain']))
        entry_ids = [i for i in c_functions if m.F[i][0] in names and 'static' not in m.VIS[i].split()]
        for fid in entry_ids:
            B.add_entry('C program entry', m.F[fid][0], fid, '', 'process', owner=fid, line=m.F[fid][2],
                        note='Native process entry point. Operating-system permissions and caller privileges are outside this source map.')
        if not entry_ids:
            for fid in c_functions:
                if 'static' not in m.VIS[fid].split():
                    B.add_entry('C library API (candidate)', m.F[fid][0], fid, '', 'library', owner=fid, line=m.F[fid][2],
                                note='Externally visible C function; actual exports and caller reachability depend on the build and host application.')
    for lang in ('php', 'asp'):
        if not B.profiles.get(lang):
            continue
        for fi, (rel, sub, n, kind) in enumerate(files):
            if kind != lang or fi not in m.top_of:
                continue
            if lang == 'asp' and rel.lower().endswith('.inc'):
                continue
            p, local = B.file_profile(rel, lang)
            path_rx = re.compile(p['entry_path_regex']) if p.get('entry_path_regex') else None
            excl = re.compile(p['entry_exclude_regex']) if p.get('entry_exclude_regex') else None
            exit_rx = re.compile(p['exit_guard_regex']) if p.get('exit_guard_regex') else None
            if path_rx is not None:
                if not path_rx.search(local):
                    continue
            else:
                if excl is not None and excl.search(local):
                    continue
                top = m.FACTS[m.top_of[fi]]
                if not any(top.get(k) for k in ACTIVE) and lang == 'php':
                    continue
            fid = m.top_of[fi]
            head = '\n'.join(m.read(rel).split('\n')[:60])
            mm = exit_rx.search(head) if exit_rx is not None else None
            if mm:
                const = next((g for g in mm.groups() if g), '')
                B.add_entry('Entry file', rel, fid, rel, 'internal', owner=fid, line=1,
                            note='Stops when requested directly: it exits unless ' + (const or 'a constant') + ' is defined, so it only runs when another file includes it.')
            else:
                B.add_entry('Entry file', rel, fid, rel, 'file', owner=fid, line=1,
                            note='A web server can run this file directly. Checks in its include chain are listed below.')

    # PHP 8 attribute routes (Symfony, Laravel route attributes, Spatie, API Platform ...)
    found = 0
    for fid, attrs in enumerate(m.ATTRS):
        if not attrs or m.lang(fid) != 'php':
            continue
        pp, local = B.file_profile(files[m.F[fid][1]][0], 'php')
        ex_rx = re.compile(pp['entry_exclude_regex']) if pp.get('entry_exclude_regex') else None
        if ex_rx is not None and ex_rx.search(local):
            continue
        for a in attrs:
            mm = RX_ATTR_ROUTE.match(a.strip())
            if not mm:
                continue
            args = mm.group(2)
            path = re.search(r'''(?:path\s*:\s*)?['"]([^'"]*)['"]''', args)
            meths = re.findall(r"methods\s*:\s*\[([^\]]*)\]", args)
            verb = mm.group(1).upper() if mm.group(1).lower() not in ('route', 'any', 'match') else (', '.join(re.findall(r"['\"](\w+)['\"]", meths[0])) if meths else 'ANY')
            prefix = ''
            ci = m.F[fid][4]
            if ci >= 0:
                for ca in m.classes[ci][10] or []:
                    cm = RX_ATTR_ROUTE.match(ca.strip())
                    if cm:
                        pm = re.search(r'''['"]([^'"]*)['"]''', cm.group(2))
                        prefix = pm.group(1) if pm else ''
            gate_attrs = [x for x in attrs + ((m.classes[ci][10] or []) if ci >= 0 else []) if re.match(r'(?:[\w\\]*\\)?(IsGranted|Security|Authorize|Can|Middleware|RequiresPermission|Permission|Role)', x.strip())]
            lvl = 'perm' if gate_attrs else 'public?'
            B.add_entry('Route (attribute)', (prefix + (path.group(1) if path else '')) or '(no path)', fid, '', lvl, gate_text='; '.join(gate_attrs)[:200], owner=fid, line=m.F[fid][2], method=verb,
                        note=('Access attribute: ' + '; '.join(gate_attrs)) if gate_attrs else 'No access attribute on the action or its class; check firewall / middleware configuration.',
                        route={'path': prefix + (path.group(1) if path else ''), 'methods': verb, 'reqs': '; '.join(gate_attrs), 'controller': m.classes[ci][1] if ci >= 0 else '', 'attrs': attrs})
            found += 1
    if found:
        B.routes_declared.add('php')

    # Legacy Symfony annotations become routes only when the bundle and its import are retained.
    annotation_fids = set()
    imports = _symfony_annotation_imports(B)
    for ci, cls in enumerate(m.classes) if imports else ():
        rel = files[cls[2]][0]
        matches = [(prefix, source) for directory, prefix, source in imports if rel.startswith(directory)]
        if not matches or cls[0] != 'class':
            continue
        lines = m.read(rel).splitlines()
        class_route = _docblock_route(lines, cls[3])
        class_prefix = class_route[0] if class_route else ''
        for fid in B.method_fids(ci):
            route = _docblock_route(lines, m.F[fid][2])
            if route is None:
                continue
            for prefix, source in matches:
                path = '/' + '/'.join(part.strip('/') for part in (prefix, class_prefix, route[0]) if part.strip('/'))
                B.add_entry('Route (annotation)', path, fid, '', 'public?', owner=fid, line=m.F[fid][2], method=route[1],
                            note='Literal @Route imported by ' + source + '; firewall rules are evaluated separately.',
                            route={'path': path, 'methods': route[1], 'controller': cls[1],
                                   'extra': {'annotation': rel + ':' + str(route[2]), 'import': source}})
                annotation_fids.add(fid)

    # guessed controller actions (only when nothing declared routes for that language)
    for lang in ('php', 'py', 'cs'):
        if not B.profiles.get(lang):
            continue
        for ci, c in enumerate(m.classes):
            rel = files[c[2]][0]
            if files[c[2]][3] != lang or c[0] != 'class':
                continue
            if lang in B.routes_declared and B.local_path(rel, lang) is not None:
                continue
            p, local = B.file_profile(rel, lang)
            if not p.get('controller_class_regex'):
                continue
            crx = re.compile(p['controller_class_regex'])
            prx = re.compile(p.get('controller_path_regex') or r'$^')
            excl = re.compile(p['entry_exclude_regex']) if p.get('entry_exclude_regex') else None
            if excl is not None and excl.search(local):
                continue
            if 'abstract' in str(c[10]).lower():
                continue
            if not (crx.search(c[1]) or prx.search(local)):
                continue
            for fid in B.method_fids(ci):
                if fid in annotation_fids:
                    continue
                B.add_entry('Controller action (guessed)', c[1] + '::' + m.F[fid][0], fid, '', 'guess', owner=fid, line=m.F[fid][2],
                            note='Public method of a class that looks like a controller. Routing was not read from configuration, so whether and how it is reachable is not known.')


def checks(B, parse_errors, INCLUDES, fl):
    """Compare extracted facts with text counts and report resolution coverage."""
    m = B.m
    stat = m.stat
    CHECKS = []
    fn_diff = []
    covered_file_ids = {r[1] for r in m.F if r[0] == '(top-level)'}
    n_by_lang = collections.Counter(B.files[i][3] for i in covered_file_ids)
    error_paths = set(parse_errors)
    coverage_labels = {
        'c': 'C files covered by C parsing',
        'php': 'PHP files covered by PHP tokenization',
        'py': 'Python files covered by Python AST parsing',
        'cs': 'C#/.NET files covered by C# lexing',
        'asp': 'Classic ASP files covered by ASP/VBScript extraction',
    }
    for lang in ('c', 'php', 'py', 'cs', 'asp'):
        n = n_by_lang.get(lang, 0)
        tot = sum(1 for f in B.files if f[3] == lang)
        if tot:
            missing = [f[0] for i, f in enumerate(B.files) if f[3] == lang and i not in covered_file_ids]
            errors = sum(path in error_paths for path in missing)
            detail = ('Files without extracted records (up to 20): ' +
                      (', '.join(missing[:20]) + (' …' if len(missing) > 20 else '') if missing else 'none') +
                      '. ' + str(errors) + ' reported an extraction error; see per-file limits.')
            CHECKS.append([coverage_labels[lang], n, tot, detail])
    if n_by_lang.get('php'):
        RX_FN = re.compile(r'^\s*(?:(?:public|protected|private|static|final|abstract)\s+)*function\s+&?\s*[A-Za-z_]\w*\s*\(')
        RX_CL = re.compile(r'^\s*(?:(?:final|abstract|readonly)\s+)*(?:class|interface|trait|enum)\s+[A-Za-z_]\w*')
        RX_SG = re.compile(r'\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV)\b')
        hf_names = list((B.profiles['php'].get('hook_fire') or {}).keys())
        RX_HF = re.compile(r'\b(?:' + '|'.join(map(re.escape, hf_names)) + r')\s*\(') if hf_names else None
        txt = collections.Counter()
        fn_lines = collections.defaultdict(set)
        for fid, f in enumerate(m.F):
            if f[0] != '(top-level)' and B.files[f[1]][3] == 'php':
                fn_lines[f[1]].add(f[2])
        n_php_fn = 0
        for fi, f in enumerate(B.files):
            if f[3] != 'php' or fi not in m.top_of:
                continue
            src = m.read(f[0])
            for i, L in enumerate(src.split('\n'), 1):
                s = L.lstrip()
                if s.startswith(('*', '//', '#', '/*')):
                    continue
                if RX_FN.match(L):
                    txt['fn'] += 1
                    if i not in fn_lines[fi]:
                        fn_diff.append([f[0], i, L.strip()[:90]])
                txt['cl'] += bool(RX_CL.match(L))
                txt['sg'] += len(RX_SG.findall(L))
                if RX_HF:
                    txt['hf'] += len(RX_HF.findall(L))
            n_php_fn += len(fn_lines[fi])
        n_cls = sum(1 for c in m.classes if B.files[c[2]][3] == 'php')
        tok_sg = sum(1 for fa in m.FACTS for s in fa.get('src', []) if s[0].startswith('$_'))
        CHECKS.append(['PHP function/method declarations', n_php_fn, txt['fn'], 'Second number: line-based text search. Text-search-only matches are listed below; they are usually JavaScript inside inline HTML or PHP strings.'])
        CHECKS.append(['PHP class / interface / trait / enum declarations', n_cls, txt['cl'], 'Text search can also match words in strings and inline HTML.'])
        CHECKS.append(['Superglobal reads ($_GET, $_POST, …)', tok_sg, txt['sg'], 'Text search also counts superglobals inside strings and docblocks.'])
        if RX_HF:
            CHECKS.append(['Hook fire calls (' + ', '.join(hf_names[:3]) + (' …' if len(hf_names) > 3 else '') + ')', sum(len(fa.get('hf', [])) for fa in m.FACTS), txt['hf'], 'Text search also counts mentions in strings and function_exists() checks.'])
    mc = stat['method_resolved'] + stat['method_typed'] + stat['method_unique'] + stat['method_ambiguous'] + stat['method_subclass'] + stat['method_external']
    CHECKS += [
        ['Plain function calls resolved to a function in the code', stat['plain_resolved'], stat['plain_resolved'] + stat['plain_builtin'], 'The rest are language built-ins or functions defined outside this code.'],
        ['Method calls on $this/self, parent and Class:: resolved', stat['method_resolved'] + stat['static_resolved'], stat['method_resolved'] + stat['static_resolved'] + stat['static_unresolved'], 'Follows inheritance, traits and imports.'],
        ['Method calls on other objects resolved by inferred type', stat['method_typed'], max(0, mc - stat['method_resolved']), 'Type from parameter hints, docblocks/annotations, local assignments (new X, foo(), X::m()), property types and the @return / return type of the producing function.'],
        ['Override edges added for late binding', stat['override_edges'], 0, 'Calls on a parent class can also link to methods implemented by subclasses (shown separately; weight 4 in path search).'],
        ['Method calls with only subclass targets (runtime-dependent)', stat['method_subclass'], mc, 'The inferred receiver type lacks this method, but one or more mapped subclasses implement it.'],
        ['Method calls resolved by unique method name (probable)', stat['method_unique'], mc, 'Receiver type unknown, but only one method in the codebase has that name.'],
        ['Method calls with ambiguous name (listed, not followed by default)', stat['method_ambiguous'], mc, 'Several classes define that method; the path finder can include them as possible edges.'],
        ['Method calls without matching in-map target', stat['method_external'], mc, 'The receiver may be external, dynamically typed, or missing a matching method in the analysed code.'],
    ]
    n_listen = sum(len(h[3]) for h in m.HOOKS)
    if n_listen:
        CHECKS.append(['Hook/event callbacks resolved to a function', sum(1 for h in m.HOOKS for r in h[3] if r[1] >= 0), n_listen, 'Unresolved: callbacks held in variables or built at runtime.'])
        CHECKS.append(['Hook names built at runtime linked to literal names', sum(1 for h in m.HOOKS if h[1] and h[4]), sum(1 for h in m.HOOKS if h[1]), 'Pattern match, e.g. wp_ajax_{$action} ↔ wp_ajax_heartbeat.'])
    if INCLUDES:
        CHECKS.append(['Include/require/import target alternatives resolved exactly',
                       sum(x[2] >= 0 and not x[5] for x in INCLUDES), len(INCLUDES),
                       'Resolved from literals, directory expressions, known constants, configured helpers and simple local assignments. Each conditional target has its own row.'])
        CHECKS.append(['Include target alternatives matched as guesses',
                       sum(x[2] >= 0 and bool(x[5]) for x in INCLUDES), len(INCLUDES),
                       'Conditional paths and partial path matches retain their candidate targets, with bounded expansion. Guessed edges have weight 2.'])
        CHECKS.append(['Unresolved include target alternatives',
                       sum(x[2] < 0 for x in INCLUDES), len(INCLUDES),
                       'Runtime-dependent or unsupported expressions, missing files and expansion limits remain searchable without a graph edge.'])
    if B.entries:
        CHECKS.append(['Entry points with a resolved handler', sum(1 for e in B.entries if e[3] >= 0), len(B.entries), 'Unresolved handlers are callbacks held in variables, built at runtime or defined outside the analysed folder.'])
    CHECKS.append(['Data flows kept (source → sink, per reading function)', len(fl.FLOW_OUT), len(fl.FLOW_OUT) + fl.dropped, 'Each function keeps its 400 flows with the fewest sanitisers; the rest are counted but not shipped.'])
    return CHECKS, fn_diff
