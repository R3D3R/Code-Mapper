#!/usr/bin/env python3
"""Click generated-map exports in offline Chromium and validate the downloads.

Optional QA tool: requires Chromium and the Python ``websockets`` package.
Run against a fixture map for all formats, then selected large-map formats.
"""

import argparse
import asyncio
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen
import xml.etree.ElementTree as ET


EXPORTS = ('roles.json', 'nodes.csv', 'edges.csv', 'flows.csv',
           'graph.json', 'graph.graphml', 'reviews.json')
CSV_COLUMNS = {
    'nodes.csv': ('id', 'name', 'kind', 'class', 'file', 'line', 'end', 'subsystem',
                  'entry_registrations', 'since', 'translation_units'),
    'edges.csv': ('source', 'target', 'kind', 'line'),
    'flows.csv': ('source', 'read_in', 'sink_category', 'sink_call', 'sink_function',
                  'sink_file', 'sink_line', 'sanitisers', 'hops', 'override_guess', 'via_hook'),
}


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def small_map_counts(path, max_mib=16):
    """Read exact expected counts only when the embedded map is small enough."""
    if path.stat().st_size > max_mib * 1024 * 1024:
        return {}
    html = path.read_text(encoding='utf-8')
    start = '<script type="application/json" id="data">'
    if start not in html:
        raise ValueError('map has no embedded data')
    data = json.loads(html.split(start, 1)[1].split('</script>', 1)[0])
    edges = sum(len(row) // 2 for key in ('C', 'Q', 'O', 'R', 'I', 'X', 'IG')
                for row in data[key])
    hooks = data.get('hooks', [])
    for index, hook in enumerate(hooks):
        for _fire in hook[2]:
            for group in (index, *hook[4]):
                edges += sum(listener[1] >= 0 for listener in hooks[group][3])
    return {'nodes': len(data['F']), 'flows': len(data['flows']),
            'edges': edges, 'roles': len((data.get('auth') or {}).get('roles') or []),
            'sourceFingerprint': data.get('sourceFingerprint', ''),
            'analysisFingerprint': data.get('analysisFingerprint', ''),
            'mapFingerprint': data.get('mapFingerprint', '')}


def validate_download(name, path, expected):
    """Check format and row counts against the map loaded by Chromium."""
    if name in CSV_COLUMNS:
        count = 0
        with path.open('r', encoding='utf-8', newline='') as stream:
            rows = csv.reader(stream, strict=True)
            header = tuple(next(rows))
            if header != CSV_COLUMNS[name]:
                raise ValueError(name + ': incorrect CSV header')
            for row in rows:
                if len(row) != len(header):
                    raise ValueError(name + ': incorrect CSV row width')
                count += 1
        kind = {'nodes.csv': 'nodes', 'edges.csv': 'edges', 'flows.csv': 'flows'}[name]
        if kind in expected and count != expected[kind]:
            raise ValueError(name + ': row count differs from loaded map')
        return {'rows': count, 'columns': list(header)}
    if name == 'roles.json':
        with path.open(encoding='utf-8') as stream:
            data = json.load(stream)
        if data.get('version') != 1 or not isinstance(data.get('roles'), list):
            raise ValueError('roles.json: invalid profile structure')
        if 'roles' in expected and len(data['roles']) != expected['roles']:
            raise ValueError('roles.json: role count differs from loaded map')
        return {'roles': len(data['roles'])}
    if name == 'reviews.json':
        with path.open(encoding='utf-8') as stream:
            data = json.load(stream)
        if data.get('version') != 2 or not isinstance(data.get('records'), list):
            raise ValueError('reviews.json: invalid review structure')
        for key in ('sourceFingerprint', 'analysisFingerprint', 'mapFingerprint'):
            if key in expected and data.get(key) != expected[key]:
                raise ValueError('reviews.json: fingerprint differs from loaded map')
            if not re.fullmatch(r'[0-9a-f]{64}', data.get(key, '')):
                raise ValueError('reviews.json: missing fingerprint')
        for record in data['records']:
            path_id = record.get('pathId')
            if record.get('status') not in ('reviewed', 'blocked') or not isinstance(path_id, str) or not re.fullmatch(r'[0-9a-f]{16}', path_id):
                raise ValueError('reviews.json: invalid review record')
        return {'records': len(data['records'])}
    if name == 'graph.json':
        with path.open(encoding='utf-8') as stream:
            data = json.load(stream)
        if not isinstance(data.get('nodes'), list) or not isinstance(data.get('edges'), list):
            raise ValueError('graph.json: missing node or edge arrays')
        counts = {'nodes': len(data['nodes']), 'edges': len(data['edges'])}
        if any(key in expected and counts[key] != expected[key] for key in counts):
            raise ValueError('graph.json: counts differ from loaded map')
        return counts
    if name == 'graph.graphml':
        counts = {'nodes': 0, 'edges': 0}
        root_name = None
        for event, element in ET.iterparse(path, events=('start', 'end')):
            kind = element.tag.rsplit('}', 1)[-1]
            if root_name is None and event == 'start':
                root_name = kind
            if event == 'end':
                if kind == 'node':
                    counts['nodes'] += 1
                elif kind == 'edge':
                    counts['edges'] += 1
                element.clear()
        if root_name != 'graphml' or any(key in expected and counts[key] != expected[key] for key in counts):
            raise ValueError('graph.graphml: invalid graph or counts')
        return counts
    raise ValueError('unsupported export: ' + name)


async def cdp_request(socket, ident, method, params=None):
    await socket.send(json.dumps({'id': ident, 'method': method, 'params': params or {}}))
    while True:
        message = json.loads(await asyncio.wait_for(socket.recv(), 60))
        if message.get('id') == ident:
            if 'error' in message:
                raise RuntimeError(method + ': ' + str(message['error']))
            return message


async def evaluate(socket, ident, expression):
    result = await cdp_request(socket, ident, 'Runtime.evaluate',
                               {'expression': expression, 'returnByValue': True})
    payload = result.get('result', {})
    if 'exceptionDetails' in payload:
        raise RuntimeError('browser evaluation failed: ' + str(payload['exceptionDetails']))
    return payload.get('result', {}).get('value')


async def wait_download(directory, timeout, max_bytes):
    deadline, prior, stable = time.monotonic() + timeout, None, 0
    while time.monotonic() < deadline:
        active = list(directory.glob('*.crdownload'))
        if any(path.stat().st_size > max_bytes for path in active):
            raise ValueError('export exceeded size limit')
        files = [path for path in directory.iterdir() if path.is_file() and not path.name.endswith('.crdownload')]
        if len(files) > 1:
            raise ValueError('more than one download in isolated export directory')
        if files and not active:
            size = files[0].stat().st_size
            if size > max_bytes:
                raise ValueError('export exceeded size limit')
            stable = stable + 1 if size == prior else 0
            prior = size
            if size and stable >= 2:
                return files[0]
        await asyncio.sleep(.25)
    raise TimeoutError('export download did not complete')


async def run(args):
    try:
        import websockets
    except ImportError as error:
        raise SystemExit('Install the optional websockets package for browser export QA') from error
    browser = args.browser or shutil.which('chromium-browser') or shutil.which('chromium')
    if not browser:
        raise SystemExit('Chromium was not found')
    map_path = args.map.resolve(strict=True)
    expected = small_map_counts(map_path)
    for kind in ('nodes', 'edges', 'flows', 'roles'):
        value = getattr(args, 'expected_' + kind)
        if value is not None:
            expected[kind] = value
    args.output_dir.mkdir(parents=True, exist_ok=True)
    if any(args.output_dir.iterdir()):
        raise SystemExit('Output directory must be empty')
    report = {'version': 1, 'map_sha256': sha256(map_path),
              'expected': dict(expected), 'exports': [], 'ok': False}
    with tempfile.TemporaryDirectory(prefix='codemap-export-browser-') as scratch:
        profile = Path(scratch) / 'profile'
        command = [browser, '--headless', '--disable-gpu', '--remote-debugging-port=0',
                   '--remote-debugging-address=127.0.0.1',
                   '--remote-allow-origins=*', '--no-first-run', '--no-default-browser-check',
                   '--no-pings', '--disable-background-networking', '--disable-component-update',
                   '--disable-default-apps', '--disable-extensions', '--disable-sync',
                   '--disable-dev-shm-usage', '--metrics-recording-only',
                   '--disable-features=MediaRouter,OptimizationHints,Translate,AutofillServerCommunication',
                   '--host-resolver-rules=MAP * ~NOTFOUND', '--user-data-dir=' + str(profile)]
        if args.no_sandbox:
            command.append('--no-sandbox')
        command.append(map_path.as_uri() + '#exports')
        with (args.output_dir / 'browser.stderr.log').open('wb') as errors:
            process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=errors,
                                       start_new_session=os.name == 'posix')
            try:
                port_file = profile / 'DevToolsActivePort'
                deadline = time.monotonic() + 30
                while not port_file.exists() and time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError('Chromium exited before DevTools startup')
                    await asyncio.sleep(.1)
                if not port_file.exists():
                    raise TimeoutError('DevTools startup timed out')
                port, browser_path = port_file.read_text().splitlines()[:2]
                endpoint = 'http://127.0.0.1:' + port + '/json'
                with urlopen(endpoint, timeout=10) as response:
                    tabs = json.load(response)
                page = next(tab for tab in tabs if tab.get('type') == 'page'
                            and tab.get('url', '').startswith('file:'))
                browser_ws = 'ws://127.0.0.1:' + port + browser_path
                async with websockets.connect(browser_ws, max_size=32 * 1024 * 1024) as control, \
                           websockets.connect(page['webSocketDebuggerUrl'], max_size=32 * 1024 * 1024) as tab:
                    for ident in range(2, 242, 2):
                        ready = await evaluate(tab, ident,
                            "document.getElementById('t-exports')?.classList.contains('on') || false")
                        if ready:
                            break
                        await asyncio.sleep(.25)
                    if not ready:
                        raise TimeoutError('Exports tab did not load')
                    for offset, name in enumerate(args.exports):
                        directory = args.output_dir / name
                        directory.mkdir()
                        await cdp_request(control, 100 + offset, 'Browser.setDownloadBehavior',
                                          {'behavior': 'allow', 'downloadPath': str(directory.resolve())})
                        label = 'Export review state' if name == 'reviews.json' else 'Download ' + name
                        expression = "(() => { const name = " + json.dumps(label) + "; " \
                            "const button = Array.from(document.querySelectorAll('#main button'))" \
                            ".find(item => item.textContent.trim() === name); " \
                            "if (!button) return 'waiting'; button.click(); return 'clicked'; })()"
                        clicked = False
                        for attempt in range(120):
                            if await evaluate(tab, 500 + offset * 200 + attempt, expression) == 'clicked':
                                clicked = True
                                break
                            await asyncio.sleep(.25)
                        if not clicked:
                            raise TimeoutError('Export button was not ready: ' + name)
                        file = await wait_download(directory, args.timeout, args.max_mib * 1024 * 1024)
                        suffix = '-reviews.json' if name == 'reviews.json' else '-' + name
                        if not file.name.endswith(suffix):
                            raise ValueError(name + ': unexpected download filename')
                        details = validate_download(name, file, expected)
                        if 'rows' in details:
                            kind = {'nodes.csv': 'nodes', 'edges.csv': 'edges',
                                    'flows.csv': 'flows'}[name]
                            expected.setdefault(kind, details['rows'])
                        for kind in ('nodes', 'edges'):
                            if kind in details:
                                expected.setdefault(kind, details[kind])
                        row = {'name': name, 'filename': file.name, 'bytes': file.stat().st_size,
                               'sha256': sha256(file), 'validated': details}
                        report['exports'].append(row)
                        report['expected'] = dict(expected)
                        (args.output_dir / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
                        print('PASS', name, row['bytes'], flush=True)
                    report['ok'] = True
            finally:
                if process.poll() is None:
                    if os.name == 'posix':
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                process.wait()
    (args.output_dir / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('map', type=Path)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--export', dest='exports', action='append', choices=EXPORTS,
                        help='Format to test; repeat this option, or omit it for all formats')
    parser.add_argument('--browser', help='Chromium executable')
    parser.add_argument('--timeout', type=int, default=180, help='Download deadline per format')
    parser.add_argument('--max-mib', type=int, default=256, help='Maximum size per download')
    for kind in ('nodes', 'edges', 'flows', 'roles'):
        parser.add_argument('--expected-' + kind, type=int, help='Known count for a large map')
    parser.add_argument('--no-sandbox', action='store_true', help='Only for environments that require it')
    args = parser.parse_args()
    if not 0 < args.timeout <= 600 or not 0 < args.max_mib <= 2048:
        parser.error('--timeout and --max-mib must be positive and within their bounded limits')
    args.exports = tuple(dict.fromkeys(args.exports or EXPORTS))
    try:
        return asyncio.run(run(args))
    except Exception as error:
        report_path = args.output_dir / 'report.json'
        report = json.loads(report_path.read_text()) if report_path.is_file() else {'version': 1, 'exports': []}
        report.update({'ok': False, 'error': type(error).__name__ + ': ' + str(error)})
        report_path.write_text(json.dumps(report, indent=2) + '\n')
        print(report['error'], file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
