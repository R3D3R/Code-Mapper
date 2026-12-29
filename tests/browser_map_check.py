#!/usr/bin/env python3
"""Optional offline Chromium rendering check for a generated map.

Usage: python tests/browser_map_check.py map.html --name wordpress.html
Checks the initial page, #roles, and #exports in separate temporary browser profiles.
Only the generated viewer runs; no project application or HTTP server is started.
The JSON report omits local source, map, browser-profile, and executable paths.
"""

import argparse
import hashlib
from html.parser import HTMLParser
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import subprocess
import tempfile
import time


LANDMARKS = {'main', 'tabs', 'pname', 'data'}
VOID_TAGS = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
             'link', 'meta', 'param', 'source', 'track', 'wbr'}
EXPORT_BUTTONS = {'Download ' + name for name in
                  ('roles.json', 'nodes.csv', 'edges.csv', 'flows.csv',
                   'graph.json', 'graph.graphml')}
CONTROLS = {'Find paths from selected roles',
            'Find roles and entries reaching destination', 'Export role profiles',
            'Export review state'} | EXPORT_BUTTONS
CATEGORIES = ('Runtime policies and deployment assumptions', 'Scan gaps',
              'Analysis limits reached', 'Evidence details shortened',
              'How to interpret paths', 'Other analysis notes')
MARKERS = ('This map could not be loaded:', 'Loading map data',
           'Runtime access has not been verified.', 'Detected framework support',
           'Available role and access profiles')


class RenderedMap(HTMLParser):
    """Keep landmark counts and expected labels, not the potentially large DOM."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.seen = set()
        self.text = {name: 0 for name in LANDMARKS}
        self.main_elements = self.tab_buttons = self.coverage_categories = 0
        self.roles_selected = self.exports_selected = self.coverage = False
        self.import_review_present = False
        self.coverage_notices = 0
        self.controls = set()
        self.markers = set()
        self.tail = ''

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        active = set(self.stack[-1][1]) if self.stack else set()
        name = attrs.get('id')
        if name in LANDMARKS:
            active.add(name)
            self.seen.add(name)
        if 'main' in active:
            self.main_elements += 1
        if 'tabs' in active and tag == 'button':
            self.tab_buttons += 1
            if name == 't-roles' and 'on' in attrs.get('class', '').split():
                self.roles_selected = True
            if name == 't-exports' and 'on' in attrs.get('class', '').split():
                self.exports_selected = True
        if tag not in VOID_TAGS:
            self.stack.append([tag, active, '' if tag in ('button', 'summary') else None])

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID_TAGS:
            self.handle_endtag(tag)

    def handle_data(self, data):
        active = self.stack[-1][1] if self.stack else set()
        for name in active:
            self.text[name] += len(data.strip())
        if 'main' in active:
            sample = self.tail + data
            self.markers.update(marker for marker in MARKERS if marker in sample)
            self.import_review_present |= 'Import review state' in sample
            self.tail = sample[-160:]
        for frame in reversed(self.stack):
            if frame[2] is not None:
                frame[2] = (frame[2] + data)[:300]
                break

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] != tag:
                continue
            for kind, active, label in self.stack[index:]:
                if label is None or 'main' not in active:
                    continue
                if kind == 'button' and label in CONTROLS:
                    self.controls.add(label)
                if kind == 'summary':
                    if label.startswith('Framework coverage and limitations'):
                        self.coverage = True
                        count = re.search(r'- (\d+) notices', label)
                        self.coverage_notices = int(count[1]) if count else 0
                    if label.startswith(CATEGORIES):
                        self.coverage_categories += 1
            del self.stack[index:]
            break

    def checks(self, roles=False, exports=False):
        result = {
            'landmarks_present': LANDMARKS <= self.seen,
            'project_heading_rendered': self.text['pname'] > 0,
            'tabs_rendered': self.tab_buttons > 0,
            'main_rendered': self.main_elements > 1 and self.text['main'] > 0,
            'no_startup_error': MARKERS[0] not in self.markers,
            'loading_finished': MARKERS[1] not in self.markers,
            'raw_json_released': 'data' in self.seen and self.text['data'] == 0,
        }
        if roles:
            result.update({
                'roles_tab_selected': self.roles_selected,
                'forward_control_present': 'Find paths from selected roles' in self.controls,
                'backward_control_present': 'Find roles and entries reaching destination' in self.controls,
                'profile_export_present': 'Export role profiles' in self.controls,
                'static_runtime_explanation_present': MARKERS[2] in self.markers,
                'framework_and_profile_coverage_present': all(m in self.markers for m in MARKERS[3:]),
                'grouped_coverage_present': self.coverage and (not self.coverage_notices or self.coverage_categories > 0),
            })
        if exports:
            result.update({
                'exports_tab_selected': self.exports_selected,
                'all_export_formats_present': EXPORT_BUTTONS <= self.controls,
                'review_export_present': 'Export review state' in self.controls,
                'review_import_present': self.import_review_present,
            })
        return result


def terminate_browser(process):
    """Timeouts and interrupts stop Chromium's children before profile cleanup."""
    try:
        if os.name == 'posix':
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        pass
    process.wait()


def check_view(browser, map_path, view, timeout, no_sandbox=False):
    result = {'view': view, 'ok': False}
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix='codemapper-browser-') as temporary:
        directory = Path(temporary)
        url = map_path.as_uri() + ('#' + view if view in ('roles', 'exports') else '')
        command = [browser, '--headless', '--disable-gpu', '--dump-dom',
                   '--no-first-run', '--no-default-browser-check', '--no-pings',
                   '--disable-background-networking', '--disable-component-update',
                   '--disable-default-apps', '--disable-extensions', '--disable-sync',
                   '--disable-dev-shm-usage', '--metrics-recording-only',
                   '--disable-features=MediaRouter,OptimizationHints,Translate,AutofillServerCommunication',
                   '--host-resolver-rules=MAP * ~NOTFOUND',
                   '--user-data-dir=' + str(directory / 'profile')]
        if no_sandbox:
            command.append('--no-sandbox')
        command.append(url)
        dom_path = directory / 'rendered.html'
        with dom_path.open('wb') as stdout, (directory / 'stderr.log').open('wb') as stderr:
            try:
                process = subprocess.Popen(command, stdout=stdout, stderr=stderr,
                                           start_new_session=os.name == 'posix')
            except OSError:
                result['error'] = 'browser_launch_failed'
                result['seconds'] = round(time.monotonic() - start, 3)
                return result
            try:
                result['exit_code'] = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                terminate_browser(process)
                result['error'] = 'browser_timeout'
                result['seconds'] = round(time.monotonic() - start, 3)
                return result
            except BaseException:
                terminate_browser(process)
                raise
        result['seconds'] = round(time.monotonic() - start, 3)
        result['dom_bytes'] = dom_path.stat().st_size
        if result['exit_code'] != 0:
            result['error'] = 'browser_nonzero_exit'
            return result
        parsed = RenderedMap()
        try:
            with dom_path.open(encoding='utf-8', errors='replace') as handle:
                for chunk in iter(lambda: handle.read(65536), ''):
                    parsed.feed(chunk)
            parsed.close()
        except (ValueError, RecursionError):
            result['error'] = 'rendered_dom_parse_failed'
            return result
        result['checks'] = parsed.checks(roles=view == 'roles', exports=view == 'exports')
        result['counts'] = {'tab_buttons': parsed.tab_buttons, 'main_elements': parsed.main_elements,
                            'main_text_characters': parsed.text['main'],
                            'coverage_categories': parsed.coverage_categories,
                            'coverage_notices': parsed.coverage_notices}
        result['ok'] = all(result['checks'].values())
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('map', type=Path, help='generated local HTML map')
    parser.add_argument('--browser', help='Chromium binary; otherwise find chromium-browser or chromium')
    parser.add_argument('--name', help='public relative map name for the report; defaults to the filename')
    parser.add_argument('--timeout', type=float, default=60, help='wall-clock seconds per view (default: 60)')
    parser.add_argument('--no-sandbox', action='store_true', help='only for environments that require Chromium sandboxing to be disabled')
    args = parser.parse_args(argv)
    public_name = args.name or args.map.name
    label = PurePosixPath(public_name.replace('\\', '/'))
    if label.is_absolute() or '..' in label.parts or ':' in public_name or not label.name:
        parser.error('--name must be a public relative name without parent traversal or a URI')
    if not math.isfinite(args.timeout) or args.timeout <= 0 or args.timeout > 600:
        parser.error('--timeout must be greater than zero and at most 600 seconds')
    report = {'version': 1, 'map': str(label), 'ok': False, 'views': []}
    map_path = args.map.expanduser().resolve()
    browser = args.browser or shutil.which('chromium-browser') or shutil.which('chromium')
    if not map_path.is_file():
        report['error'] = 'map_not_found'
    elif not browser:
        report['error'] = 'chromium_not_found'
    else:
        report['map_bytes'] = map_path.stat().st_size
        with map_path.open('rb') as handle:
            digest = hashlib.sha256()
            for block in iter(lambda: handle.read(1024 * 1024), b''):
                digest.update(block)
            report['map_sha256'] = digest.hexdigest()
        for view in ('initial', 'roles', 'exports'):
            report['views'].append(check_view(browser, map_path, view, args.timeout, args.no_sandbox))
        report['ok'] = all(view['ok'] for view in report['views'])
    print(json.dumps(report, indent=2))
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
