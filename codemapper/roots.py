"""Locate framework applications without changing the user-selected scan root.

Exact detector paths are matched by suffix and retain the removed prefix. Content
detectors use package/layout boundaries, so a wrapper does not become part of a URL.
Discovery only reads the retained file list; it never reopens excluded markers.
"""
import collections
import fnmatch
import os
import posixpath
import re


_DEPENDENCIES = {'vendor', 'node_modules', 'third_party', 'thirdparty', '.venv', 'venv'}
_PY_MARKERS = ('manage.py', 'pyproject.toml', 'setup.py', 'setup.cfg', 'requirements.txt', 'Pipfile')
_JOOMLA_MARKERS = ('libraries/src/Version.php', 'administrator/manifests/files/joomla.xml',
                   'libraries/src/MVC/Controller/BaseController.php')
_WEB_PROJECT = re.compile(r'Microsoft\.NET\.Sdk\.Web|Microsoft\.WebApplication\.targets|349c5851-65df-11da-9384-00065b846f21', re.I)
_WEB_HOST = re.compile(r'Microsoft\.AspNetCore|System\.Web|\bWebApplication\b|\bWebHost\b|\bIApplicationBuilder\b|\bIWebHostBuilder\b|ConfigureWebHostDefaults')
_WEB_EXTENSIONS = ('.aspx', '.ascx', '.asmx', '.ashx', '.asax', '.cshtml', '.razor', '.svc')
_LANG_EXTENSIONS = {
    'c': ('.c', '.h'),
    'py': ('.py', '.pyw'),
    'cs': ('.cs', '.cshtml', '.razor', '.aspx', '.ascx', '.master', '.asmx', '.ashx', '.asax', '.svc'),
    'asp': ('.asp', '.asa'),
}
# Keep these semantic directories inside the application when removing outer wrappers.
_APP_DIRS = {'src', 'app', 'lib', 'libraries', 'include', 'includes', 'inc', 'controller', 'controllers',
             'action', 'actions', 'handler', 'handlers', 'endpoint', 'endpoints', 'presenter', 'presenters',
             'view', 'views', 'route', 'routes', 'api', 'pages', 'hubs', 'http', 'model', 'models',
             'public', 'wwwroot'}
# Each pattern's first capture is the application prefix when canonical markers are missing.
_LAYOUTS = {
    'aspnet': (r'^(.*?)[^/]+\.csproj$', r'^(.*?)(?:Program|Startup)\.cs$'),
    'joomla': (
        r'^(.*?)(?:(?:administrator|api)/)?components/com_[^/]+/src/Controller/[^/]+\.php$',
        r'^(.*?)(?:administrator/)?modules/mod_[^/]+/src/Helper/[^/]+\.php$',
        r'^(.*?)plugins/[^/]+/[^/]+/(?:src/(?:Extension|Subscriber)/.*\.php|[^/]+\.(?:php|xml))$',
    ),
    'wordpress': (r'^(.*?)wp-(?:admin|includes|content)/',),
    'laravel': (r'^(.*?)app/Http/Controllers/[^/]+\.php$', r'^(.*?)routes/(?:web|api)\.php$'),
    'phpbb': (r'^(.*?)includes/(?:acp|mcp|ucp)/[^/]+\.php$',),
    'drupal': (r'^(.*?)(?:core/)?(?:modules|themes|profiles)/[^/]+/.*\.(?:info|routing)\.yml$',),
}


def _parent(path):
    directory = posixpath.dirname(path)
    return directory + '/' if directory else ''


class _Index:
    """Cache retained path suffixes and bounded content reads for root detection."""

    def __init__(self, root, files):
        self.root = root
        self.files = sorted(set(files))
        self.file_set = set(self.files)
        self.paths = set(self.files)  # Files plus their implied parent directories.
        for path in self.files:
            parts = path.split('/')
            self.paths.update('/'.join(parts[:n]) for n in range(1, len(parts)))
        self.suffixes = collections.defaultdict(set)  # Marker path -> candidate application prefixes.
        for path in self.paths:
            parts = path.split('/')
            for n in range(len(parts)):
                self.suffixes['/'.join(parts[n:])].add('/'.join(parts[:n]) + ('/' if n else ''))
        self.content = {}

    def matching(self, pattern, files_only=False):
        """(prefix, retained path) pairs for a root-relative detector pattern."""
        paths = self.file_set if files_only else self.paths
        if not any(ch in pattern for ch in '*?['):
            return [(prefix, prefix + pattern) for prefix in sorted(self.suffixes.get(pattern, ()))
                    if prefix + pattern in paths]
        # A leading wildcard directory in old detector rules means the application
        # may be wrapped. The fixed tail identifies the actual application root.
        if pattern.startswith('*/') and not any(ch in pattern[2:] for ch in '*?['):
            return self.matching(pattern[2:], files_only)
        depth = pattern.count('/') + 1
        matches = []
        for path in sorted(paths):
            parts = path.split('/')
            if len(parts) < depth:
                continue
            local = '/'.join(parts[-depth:])
            if fnmatch.fnmatchcase(local, pattern):
                prefix = '/'.join(parts[:-depth])
                matches.append((prefix + '/' if prefix else '', path))
        return matches

    def read(self, rel):
        """Cache up to 200,000 characters per file for content-based detectors."""
        if rel not in self.content:
            try:
                with open(os.path.join(self.root, rel), encoding='utf-8', errors='replace') as h:
                    self.content[rel] = h.read(200000)
            except OSError:
                self.content[rel] = ''
        return self.content[rel]

    def python_root(self, rel):
        prefix = _parent(rel)
        parent = prefix
        while True:
            if any(parent + marker in self.file_set for marker in _PY_MARKERS):
                return parent
            if not parent:
                break
            parent = _parent(parent.rstrip('/'))
        # The import root is above the outermost retained Python package.
        while prefix and prefix + '__init__.py' in self.file_set:
            prefix = _parent(prefix.rstrip('/'))
        return prefix


def _content_prefix(name, rel, default, index):
    """Translate a content match into its enclosing application or package root."""
    if name in ('flask', 'fastapi', 'django'):
        return index.python_root(rel)
    if name == 'wordpress':
        match = re.match(r'^(.*?)wp-(?:content|admin|includes)/', rel)
        if match:
            return match.group(1)
    if name == 'drupal':
        match = re.match(r'^(.*?)(?:core/)?(?:modules|themes|profiles)/', rel)
        if match:
            return match.group(1)
    if name == 'joomla':
        match = re.match(r'^(.*?)(?:(?:administrator|api)/)?(?:components|modules|plugins)/', rel)
        if match:
            return match.group(1)
    return default


def _aspnet_evidence(rel, index):
    """Project/hosting evidence distinguishes web apps from supporting C# libraries."""
    name = posixpath.basename(rel).lower()
    if name.endswith('.csproj'):
        return bool(_WEB_PROJECT.search(index.read(rel)))
    if name.endswith('.sln'):
        return False  # A solution may contain only libraries or several web apps.
    if name in ('program.cs', 'startup.cs'):
        return bool(_WEB_HOST.search(index.read(rel)))
    if name == 'web.config':
        prefix = _parent(rel)
        return any(path.startswith(prefix) and path.lower().endswith(_WEB_EXTENSIONS) for path in index.files)
    return True


def _select(candidates):
    """Discard nested supporting hints, retaining independently identified apps."""
    out = {}
    for prefix, strength in candidates.items():
        if any(other != prefix and prefix.startswith(other) and strength < 10 and
               other_strength >= strength for other, other_strength in candidates.items()):
            continue
        # Solution files and other weak enclosing hints do not turn a project
        # below them into a second application at the solution directory.
        if strength <= 2 and any(other != prefix and other.startswith(prefix) and
                                 other_strength >= 10 for other, other_strength in candidates.items()):
            continue
        out[prefix] = strength
    return out


def discover(root, profiles, file_list, selected=()):
    """Rank retained detector evidence and return profile names with candidate roots."""
    index = _Index(root, file_list)
    selected = set(selected)
    found = {}
    layout_hints = set()
    for name, profile in profiles.items():
        rules = profile.get('detect') or {}
        # Canonical markers score >=10; lower ranks represent content and layout hints.
        candidates = {}

        def add(prefix, strength):
            candidates[prefix] = max(candidates.get(prefix, 0), strength)

        required = rules.get('files') or []
        if required:
            sets = [{prefix for prefix, _ in index.matching(path)} for path in required]
            for prefix in set.intersection(*sets):
                add(prefix, 10 * len(required))
            if not candidates and name in selected:
                for prefix in set.union(*sets):
                    add(prefix, 2)
        for pattern in rules.get('any') or []:
            for prefix, rel in index.matching(pattern):
                strength = 3
                if name == 'aspnet':
                    if not _aspnet_evidence(rel, index):
                        continue
                    strength = 20 if rel.endswith('.csproj') else (1 if rel.endswith('.sln') else 3)
                if name == 'yii' and pattern == '*/web/index.php' and not re.search(r'\byii\b', index.read(rel), re.I):
                    continue  # A generic public web/index.php is not Yii evidence.
                if name == 'asp' and rel.lower().endswith('global.asa'):
                    strength = 10
                add(prefix, strength)
        if name == 'joomla':
            for marker in _JOOMLA_MARKERS:
                for prefix, _ in index.matching(marker):
                    add(prefix, 20)

        for pattern, expression in rules.get('content') or []:
            rx = re.compile(expression, re.M)
            matches = index.matching(pattern, files_only=True)
            # Keep the existing bounded content inspection; canonical marker
            # discovery above is not bounded and identifies every retained app.
            for prefix, rel in matches[:400]:
                if any(rel.startswith(p) and score >= 10 for p, score in candidates.items()):
                    continue
                text = index.read(rel)
                if rx.search(text):
                    if name == 'aspnet' and not _aspnet_evidence(rel, index):
                        continue  # Referencing ASP.NET packages does not make a library a host.
                    prefix = _content_prefix(name, rel, prefix, index)
                    strength = 2 if any(ch in pattern for ch in '*?[') else 6
                    if name == 'wordpress' and re.search(r'Plugin Name:|Theme Name:', text):
                        strength = 4
                    add(prefix, strength)

        # Joomla retains clear canonical controller/plugin paths when users
        # exclude every core marker. Explicit profiles can likewise use their
        # canonical layouts rather than reverting to the selected wrapper.
        if not candidates and (name == 'joomla' or name in selected):
            for pattern in _LAYOUTS.get(name, ()):
                rx = re.compile(pattern)
                for rel in index.files:
                    match = rx.match(rel)
                    if match:
                        add(match.group(1), 2)
                        layout_hints.add((name, match.group(1)))
        if name == 'asp' and candidates and not any(score >= 10 for score in candidates.values()):
            # Plain ASP has no mandatory project file; all pages form one tree.
            common = posixpath.commonpath([p.rstrip('/') or '.' for p in candidates])
            candidates = {'' if common in ('', '.') else common + '/': 3}
        candidates = _select(candidates)
        if candidates:
            found[name] = candidates
        elif name in selected:
            found[name] = {'': 0}

    # A nested dependency is not another hosted application. Do not ignore a
    # wrapper named vendor/tests: this rule requires a distinct established
    # outer application, and only strips candidates inside its dependency tree.
    anchors = [(name, prefix, score) for name, roots in found.items() for prefix, score in roots.items() if score > 0]
    for name, candidates in list(found.items()):
        kept = {}
        for prefix, score in candidates.items():
            dependency = name not in selected and any(prefix != outer and prefix.startswith(outer) and
                             _DEPENDENCIES.intersection(prefix[len(outer):].strip('/').split('/'))
                             for other, outer, _ in anchors if (other, outer) != (name, prefix))
            # Folder names alone do not identify another framework inside an established app.
            owned_layout = name not in selected and (name, prefix) in layout_hints and any(
                other != name and prefix.startswith(outer) and strength > score and
                profiles[name].get('language') and
                profiles[other].get('language') == profiles[name].get('language')
                for other, outer, strength in anchors)
            if not dependency and not owned_layout:
                kept[prefix] = score
        if kept:
            found[name] = kept
        else:
            del found[name]
    names = sorted(found, key=lambda n: (max(found[n].values()), n), reverse=True)
    return {name: sorted(found[name]) for name in names}


def infer_language_root(root, profiles, file_list, language):
    """Best shared source prefix for unmarked generic code, without inventing a framework.

    Keep canonical source directories inside the application context: a lone
    controllers/Foo.php must still look like a controller after unwrapping.
    """
    if language == 'php':
        extensions = tuple('.' + ext.lower() for ext in profiles.get('php', {}).get('php_extensions', ['php']))
    else:
        extensions = _LANG_EXTENSIONS.get(language, ())
    files = [path for path in file_list if path.lower().endswith(extensions)] if extensions else []
    if not files:
        return ''
    common = posixpath.commonpath([posixpath.dirname(path) or '.' for path in files])
    prefix = '' if common in ('', '.') else common + '/'
    retained = set(file_list)
    parent = prefix
    metadata = (_PY_MARKERS if language == 'py' else ('composer.json',) if language == 'php'
                else ('CMakeLists.txt', 'Makefile', 'meson.build', 'configure.ac') if language == 'c' else ())
    while True:
        if any(parent + marker in retained for marker in metadata):
            return parent
        if language == 'cs' and any(_parent(path) == parent and path.lower().endswith('.csproj') for path in retained):
            return parent
        if not parent:
            break
        parent = _parent(parent.rstrip('/'))
    if language == 'py':
        while prefix and prefix + '__init__.py' in retained:
            prefix = _parent(prefix.rstrip('/'))
    while prefix and posixpath.basename(prefix.rstrip('/')).lower() in _APP_DIRS:
        prefix = _parent(prefix.rstrip('/'))
    return prefix
