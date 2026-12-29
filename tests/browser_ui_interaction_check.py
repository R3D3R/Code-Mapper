#!/usr/bin/env python3
"""Exercise generated-map viewer controls in offline Chromium.

Optional QA tool: requires Chromium and the Python ``websockets`` package.
Run against a generated fixture map with at least one resolved entry point.
The report and the review-state download are written to an empty output folder.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
from urllib.request import urlopen

try:
    from .browser_export_check import cdp_request, evaluate, sha256, wait_download
except ImportError:
    from browser_export_check import cdp_request, evaluate, sha256, wait_download


EXPORT_LABELS = (
    'Download roles.json', 'Download nodes.csv', 'Download edges.csv',
    'Download flows.csv', 'Download graph.json', 'Download graph.graphml',
)


async def run(args):
    try:
        import websockets
    except ImportError as error:
        raise SystemExit('Install the optional websockets package for browser UI QA') from error
    browser = args.browser or shutil.which('chromium-browser') or shutil.which('chromium')
    if not browser:
        raise SystemExit('Chromium was not found')
    map_path = args.map.resolve(strict=True)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    if any(args.output_dir.iterdir()):
        raise SystemExit('Output directory must be empty')
    report = {'version': 1, 'map_sha256': sha256(map_path), 'checks': [], 'ok': False}

    def check(name, passed, details=None):
        row = {'name': name, 'passed': bool(passed)}
        if details is not None:
            row['details'] = details
        report['checks'].append(row)
        print(('PASS' if passed else 'FAIL') + ' ' + name, flush=True)
        if not passed:
            raise AssertionError(name + (': ' + str(details) if details is not None else ''))

    try:
        with tempfile.TemporaryDirectory(prefix='codemap-ui-browser-') as scratch:
            profile = Path(scratch) / 'profile'
            command = [browser, '--headless', '--disable-gpu', '--window-size=1280,900',
                       '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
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
                    with urlopen('http://127.0.0.1:' + port + '/json', timeout=10) as response:
                        tabs = json.load(response)
                    page = next(tab for tab in tabs if tab.get('type') == 'page'
                                and tab.get('url', '').startswith('file:'))
                    browser_ws = 'ws://127.0.0.1:' + port + browser_path
                    async with websockets.connect(browser_ws, max_size=32 * 1024 * 1024) as control, \
                               websockets.connect(page['webSocketDebuggerUrl'], max_size=32 * 1024 * 1024) as tab:
                        ident = 0

                        async def js(expression):
                            nonlocal ident
                            ident += 1
                            return await evaluate(tab, ident, expression)

                        async def page_call(method, params=None):
                            nonlocal ident
                            ident += 1
                            return await cdp_request(tab, ident, method, params)

                        async def control_call(method, params=None):
                            nonlocal ident
                            ident += 1
                            return await cdp_request(control, ident, method, params)

                        async def until(expression, timeout=30):
                            deadline = time.monotonic() + timeout
                            while time.monotonic() < deadline:
                                try:
                                    value = await js(expression)
                                    if value:
                                        return value
                                except RuntimeError:
                                    pass  # Reload can briefly destroy the JavaScript context.
                                await asyncio.sleep(.1)
                            raise TimeoutError('Viewer did not reach expected UI state')

                        await until("document.readyState === 'complete' && document.getElementById('t-exports')?.classList.contains('on')")
                        exports = await js("(() => ({tab:!!document.getElementById('t-exports')?.getClientRects().length, "
                                           "labels:[...document.querySelectorAll('#main button')].map(b=>b.textContent.trim()), "
                                           "import:!!document.querySelector('#main input[type=file]')}))()")
                        check('dedicated Exports tab and controls', exports['tab'] and exports['import']
                              and all(label in exports['labels'] for label in EXPORT_LABELS)
                              and 'Export review state' in exports['labels'], exports)
                        accuracy = await js("(() => {document.getElementById('t-acc').click(); "
                                            "return {active:document.getElementById('t-acc').classList.contains('on'), "
                                            "labels:[...document.querySelectorAll('#main button')].map(b=>b.textContent.trim()), "
                                            "fileInputs:document.querySelectorAll('#main input[type=file]').length};})()")
                        check('Accuracy tab has no export controls', accuracy['active']
                              and not accuracy['fileInputs'] and not any(label.startswith('Download ')
                              or label.startswith('Export ') for label in accuracy['labels']), accuracy)

                        # A temporary spacer makes the scroll check independent of map size.
                        await js("(() => {let spacer=document.createElement('div'); spacer.id='qa-scroll-spacer'; "
                                 "spacer.style.height='3000px'; document.body.append(spacer); "
                                 "scrollTo(0,document.documentElement.scrollHeight); return true;})()")
                        scrolled = await until("(() => {const h=document.getElementById('pageHeader'), "
                                               "top=document.getElementById('toTop'); "
                                               "return scrollY>400 && !top.hidden ? "
                                               "{scrollY,headerTop:h.getBoundingClientRect().top,position:getComputedStyle(h).position,topVisible:!top.hidden} : null;})()")
                        check('sticky header at page bottom', scrolled['position'] == 'sticky'
                              and abs(scrolled['headerTop']) <= 2, scrolled)
                        await js("document.getElementById('toTop').click(); true")
                        at_top = await until("scrollY <= 5 && document.getElementById('toTop').hidden", timeout=6)
                        check('back-to-top button', at_top)
                        await js("document.getElementById('qa-scroll-spacer').remove(); true")

                        # Open a function from the Entry points table, then test real pointer events.
                        opened = await js("(() => {document.getElementById('t-entry').click(); "
                                          "const handler=document.querySelector('#main table tbody tr td:nth-child(4) button.lk'); "
                                          "if (!handler) return false; handler.click(); "
                                          "return document.getElementById('drawer').classList.contains('open');})()")
                        check('entry handler detail opens', opened)
                        rect = await until("(() => {const r=document.getElementById('drawer').getBoundingClientRect(); "
                                           "return r.right<=innerWidth+2 && r.left<innerWidth-50 ? "
                                           "{insideX:r.right-12, outsideX:12, y:r.bottom-30, width:innerWidth} : null;})()", 3)

                        async def pointer_click(x, y):
                            await page_call('Input.dispatchMouseEvent', {'type':'mousePressed', 'x':x, 'y':y,
                                                                          'button':'left', 'clickCount':1})
                            await page_call('Input.dispatchMouseEvent', {'type':'mouseReleased', 'x':x, 'y':y,
                                                                          'button':'left', 'clickCount':1})

                        async def reload_viewer():
                            await js("window.__codeMapperQaReloadToken = true; true")
                            await page_call('Page.reload', {'ignoreCache': True})
                            await until("document.readyState === 'complete' && "
                                        "!window.__codeMapperQaReloadToken && !!document.getElementById('t-entry')")

                        await pointer_click(rect['insideX'], rect['y'])
                        inside_open = await js("document.getElementById('drawer').classList.contains('open')")
                        check('inside drawer click retains detail', inside_open)
                        await pointer_click(rect['outsideX'], rect['y'])
                        outside_closed = await js("!document.getElementById('drawer').classList.contains('open')")
                        check('outside drawer click closes detail', outside_closed)

                        async def query_role_path():
                            # The selected entry is a reachable backward-search destination.
                            return await js("(() => {document.getElementById('t-entry').click(); "
                                "const handler=document.querySelector('#main table tbody tr td:nth-child(4) button.lk'); "
                                "if (!handler) return {error:'no resolved entry handler'}; handler.click(); "
                                "const link=[...document.querySelectorAll('#drawer button')].find(b=>b.textContent.trim()==='Find roles reaching this'); "
                                "if (!link) return {error:'no role destination link'}; link.click(); "
                                "const denied=[...document.querySelectorAll('#main label')].find(x=>x.textContent.includes('Include denied paths'))?.querySelector('input'); "
                                "if (!denied) return {error:'no denied-path control'}; denied.checked=true; "
                                "denied.dispatchEvent(new Event('change',{bubbles:true})); "
                                "const run=[...document.querySelectorAll('#main button')].find(b=>b.textContent.trim()==='Find roles and entries reaching destination'); "
                                "if (!run) return {error:'no backward-search control'}; run.click(); "
                                "const paths=[...document.querySelectorAll('#main button')].filter(b=>b.textContent.trim()==='Path & evidence'); "
                                "return {paths:paths.length, result:document.querySelector('#main')?.textContent.slice(0,350)};})()")

                        async def review_value():
                            return await js("(() => {const button=[...document.querySelectorAll('#main button')].find(b=>b.textContent.trim()==='Path & evidence'); "
                                            "if (!button) return null; button.click(); "
                                            "const box=[...document.querySelectorAll('#drawer .box')].find(b=>b.querySelector('b')?.textContent==='Researcher review status'); "
                                            "return box?.querySelector('select')?.value ?? null;})()")

                        async def set_review(value):
                            return await js("(() => {const box=[...document.querySelectorAll('#drawer .box')].find(b=>b.querySelector('b')?.textContent==='Researcher review status'); "
                                            "const select=box?.querySelector('select'); if (!select) return null; "
                                            "select.value=" + json.dumps(value) + "; "
                                            "select.dispatchEvent(new Event('change',{bubbles:true})); "
                                            "return {value:select.value,badge:document.querySelector('#main tbody tr td:nth-child(2)')?.textContent.trim()};})()")

                        found = await query_role_path()
                        check('backward role path available for triage', found.get('paths', 0) > 0, found)
                        initial = await review_value()
                        check('review control opens', initial is not None, initial)
                        reviewed = await set_review('reviewed')
                        check('mark path reviewed', reviewed and reviewed['value'] == 'reviewed'
                              and reviewed['badge'] == 'Reviewed', reviewed)
                        after_nav = await query_role_path()
                        nav_status = await review_value() if after_nav.get('paths') else None
                        check('review status retained across navigation', nav_status == 'reviewed',
                              {'query':after_nav, 'status':nav_status})

                        await reload_viewer()
                        after_reload = await query_role_path()
                        reload_status = await review_value() if after_reload.get('paths') else None
                        check('review status retained after reload', reload_status == 'reviewed',
                              {'query':after_reload, 'status':reload_status})
                        blocked = await set_review('blocked')
                        check('mark path blocked', blocked and blocked['value'] == 'blocked'
                              and blocked['badge'] == 'Blocked by reviewer', blocked)
                        await reload_viewer()
                        after_block_reload = await query_role_path()
                        block_status = await review_value() if after_block_reload.get('paths') else None
                        check('blocked status retained after reload', block_status == 'blocked',
                              {'query':after_block_reload, 'status':block_status})

                        review_dir = args.output_dir / 'review-export'
                        review_dir.mkdir()
                        await control_call('Browser.setDownloadBehavior',
                                           {'behavior':'allow', 'downloadPath':str(review_dir.resolve())})
                        exported = await js("(() => {document.getElementById('t-exports').click(); "
                                            "const button=[...document.querySelectorAll('#main button')].find(b=>b.textContent.trim()==='Export review state'); "
                                            "if (!button) return false; button.click(); return true;})()")
                        check('review export button available', exported)
                        review_file = await wait_download(review_dir, args.timeout, 5 * 1024 * 1024)
                        review_data = json.loads(review_file.read_text(encoding='utf-8'))
                        records = review_data.get('records', [])
                        check('review export contains blocked marker', review_data.get('version') == 2
                              and len(records) == 1 and records[0].get('status') == 'blocked'
                              and len(review_data.get('sourceFingerprint', '')) == 64
                              and len(review_data.get('analysisFingerprint', '')) == 64
                              and len(review_data.get('mapFingerprint', '')) == 64,
                              {'filename':review_file.name, 'bytes':review_file.stat().st_size,
                               'sha256':sha256(review_file), 'records':len(records)})

                        await query_role_path()
                        await review_value()
                        cleared = await set_review('')
                        check('clear path review before import', cleared and cleared['badge'] == 'Not reviewed', cleared)
                        await js("document.getElementById('t-exports').click(); true")
                        root = await page_call('DOM.getDocument')
                        node = await page_call('DOM.querySelector',
                                               {'nodeId':root['result']['root']['nodeId'],
                                                'selector':'#main input[type=file]'})
                        await page_call('DOM.setFileInputFiles',
                                        {'files':[str(review_file.resolve())], 'nodeId':node['result']['nodeId']})
                        imported = await until("(() => {const t=document.querySelector('#main')?.textContent || ''; "
                                               "return t.includes('Imported 1 review markers') ? true : "
                                               "t.includes('Review import failed:') ? {error:t.slice(-300)} : null;})()")
                        check('review import accepts matching map', imported is True, imported)
                        await query_role_path()
                        restored = await review_value()
                        check('import restores blocked marker', restored == 'blocked', restored)

                        # A review file for a different map must not replace this triage.
                        mismatched = dict(review_data)
                        original = mismatched['mapFingerprint']
                        mismatched['mapFingerprint'] = ('0' if original[0] != '0' else '1') + original[1:]
                        mismatch_file = args.output_dir / 'review-mismatched.json'
                        mismatch_file.write_text(json.dumps(mismatched, indent=2) + '\n')
                        await js("document.getElementById('t-exports').click(); true")
                        root = await page_call('DOM.getDocument')
                        node = await page_call('DOM.querySelector',
                                               {'nodeId':root['result']['root']['nodeId'],
                                                'selector':'#main input[type=file]'})
                        await page_call('DOM.setFileInputFiles',
                                        {'files':[str(mismatch_file.resolve())], 'nodeId':node['result']['nodeId']})
                        rejection = await until("(() => {const t=document.querySelector('#main')?.textContent || ''; "
                                                "const at=t.indexOf('Review import failed:'); "
                                                "return at<0 ? null : t.slice(at,at+220);})()")
                        check('mismatched review fingerprint rejected', isinstance(rejection, str)
                              and 'fingerprint' in rejection.lower(), rejection)
                        await query_role_path()
                        retained = await review_value()
                        check('mismatched import preserves review marker', retained == 'blocked', retained)
                        report['ok'] = True
                finally:
                    if process.poll() is None:
                        if os.name == 'posix':
                            os.killpg(process.pid, signal.SIGKILL)
                        else:
                            process.kill()
                    process.wait(timeout=10)
    except Exception as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
        return_code = 1
    else:
        return_code = 0
    (args.output_dir / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return return_code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('map', type=Path, help='Generated HTML map with roles and an entry point')
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--browser', help='Chromium executable')
    parser.add_argument('--timeout', type=int, default=30, help='Review download deadline in seconds')
    parser.add_argument('--no-sandbox', action='store_true', help='Only for environments that require it')
    return asyncio.run(run(parser.parse_args()))


if __name__ == '__main__':
    raise SystemExit(main())
