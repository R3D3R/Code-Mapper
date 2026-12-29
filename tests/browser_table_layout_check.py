#!/usr/bin/env python3
"""Check all rendered table headers at wide and narrow offline Chromium widths.

Usage: python3 tests/browser_table_layout_check.py map.html --report out/tables.json
Requires installed Chromium and the optional Python websockets package.
"""
import argparse
import asyncio
import base64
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
    from .browser_export_check import cdp_request, evaluate, sha256
except ImportError:
    from browser_export_check import cdp_request, evaluate, sha256


async def run_viewport(args, path, browser, width):
    import websockets
    report = {'viewport': [width, args.height],
              'tabs': [], 'dynamic': [], 'drawer': [], 'scroll': {}, 'ok': False}
    with tempfile.TemporaryDirectory(prefix='codemap-all-tables-') as scratch:
        profile = Path(scratch) / 'profile'
        command = [browser, '--headless', '--disable-gpu', '--window-size=' + str(width) + ',' + str(args.height),
                   '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
                   '--remote-allow-origins=*', '--no-first-run', '--no-default-browser-check',
                   '--no-pings', '--disable-background-networking', '--disable-component-update',
                   '--disable-default-apps', '--disable-extensions', '--disable-sync',
                   '--disable-dev-shm-usage', '--metrics-recording-only',
                   '--disable-features=MediaRouter,OptimizationHints,Translate,AutofillServerCommunication',
                   '--host-resolver-rules=MAP * ~NOTFOUND', '--user-data-dir=' + str(profile),
                   path.as_uri() + '#entry']
        if args.screenshots_dir and width == args.wide_width:
            command.insert(-1, '--force-dark-mode')
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   start_new_session=True)
        try:
            port_file = profile / 'DevToolsActivePort'
            end = time.monotonic() + 30
            while not port_file.exists() and time.monotonic() < end:
                if process.poll() is not None:
                    raise RuntimeError('Chromium exited')
                await asyncio.sleep(.1)
            if not port_file.exists():
                raise TimeoutError('Chromium DevTools startup')
            port = port_file.read_text().splitlines()[0]
            with urlopen('http://127.0.0.1:' + port + '/json', timeout=10) as response:
                tabs = json.load(response)
            page = next(tab for tab in tabs if tab.get('type') == 'page'
                        and tab.get('url', '').startswith('file:'))
            async with websockets.connect(page['webSocketDebuggerUrl'], max_size=32 * 1024 * 1024) as tab:
                ident = 0

                async def js(expression):
                    nonlocal ident
                    ident += 1
                    return await evaluate(tab, ident, expression)

                async def screenshot(name):
                    nonlocal ident
                    if not args.screenshots_dir or width != args.wide_width:
                        return
                    ident += 1
                    result = await cdp_request(tab, ident, 'Page.captureScreenshot',
                                               {'format':'png', 'captureBeyondViewport':False})
                    args.screenshots_dir.mkdir(parents=True, exist_ok=True)
                    (args.screenshots_dir / name).write_bytes(base64.b64decode(result['result']['data']))

                for _ in range(120):
                    if await js("document.readyState === 'complete' && document.getElementById('t-entry')?.classList.contains('on')"):
                        break
                    await asyncio.sleep(.25)
                else:
                    raise TimeoutError('Viewer did not load')

                metric_js = """(() => {
                  const tables = [...document.querySelectorAll(SEL + ' table')];
                  return tables.map((table, i) => {
                    const thead = table.querySelector('thead'), th = thead?.querySelector('th');
                    if (!thead || !th) return {index:i, noHeader:true};
                    const r=thead.getBoundingClientRect(), c=th.getBoundingClientRect(),
                          t=table.getBoundingClientRect();
                    return {index:i, cols:thead.querySelectorAll('th').length,
                      rows:table.querySelectorAll('tbody tr').length,
                      heading:th.textContent.trim().slice(0,60),
                      theadTop:r.top, thTop:c.top, tableTop:t.top,
                      delta:+(c.top-r.top).toFixed(2),
                      overflow:getComputedStyle(table).overflow,
                      sticky:getComputedStyle(th).position};
                  });
                })()"""

                ids = await js("[...document.querySelectorAll('#tabs button')].map(b=>b.id)")
                for tab_id in ids:
                    await js("window.scrollTo(0,0); document.getElementById(" + json.dumps(tab_id) + ").click(); true")
                    metrics = await js(metric_js.replace('SEL', "'#main'"))
                    bad = [row for row in metrics if not row.get('noHeader') and abs(row['delta']) > 2]
                    report['tabs'].append({'tab': tab_id, 'tables': len(metrics), 'bad': len(bad),
                                           'max_delta': max((abs(row['delta']) for row in metrics if 'delta' in row), default=0),
                                           'examples': bad[:3]})

                async def dynamic_state(name, setup, heading):
                    result = await js(setup)
                    metrics = await js(metric_js.replace('SEL', "'#main'"))
                    bad = [row for row in metrics if not row.get('noHeader') and abs(row['delta']) > 2]
                    matched = any(row.get('heading') == heading for row in metrics)
                    report['dynamic'].append({'state': name, 'setup': result, 'tables': len(metrics),
                        'matched': matched, 'bad': len(bad), 'examples': bad[:3]})

                await dynamic_state('unauthenticated surface',
                    "(() => {document.getElementById('t-entry').click(); "
                    "const b=[...document.querySelectorAll('#main button')].find(x=>x.textContent.trim()==='Compute unauthenticated surface'); "
                    "if (!b) return false; b.click(); return true;})()", 'Entry point')
                await dynamic_state('backward role paths',
                    "(() => {document.getElementById('t-entry').click(); "
                    "const h=document.querySelector('#main table tbody tr td:nth-child(4) button.lk'); if (!h) return false; h.click(); "
                    "const l=[...document.querySelectorAll('#drawer button')].find(b=>b.textContent.trim()==='Find roles reaching this'); if (!l) return false; l.click(); "
                    "const b=[...document.querySelectorAll('#main button')].find(x=>x.textContent.trim()==='Find roles and entries reaching destination'); "
                    "if (!b) return false; b.click(); return true;})()", 'Access')
                await dynamic_state('reachable security calls',
                    "(() => {document.getElementById('t-bugs').click(); "
                    "const l=[...document.querySelectorAll('#main button')].find(b=>b.textContent.trim()==='use as path start'); if (!l) return false; l.click(); "
                    "const b=[...document.querySelectorAll('#main button')].find(x=>x.textContent.trim()==='Security-relevant calls reachable from start'); "
                    "if (!b) return false; b.click(); return true;})()", 'Weight')

                await js("window.scrollTo(0,0); document.getElementById('t-entry').click(); true")
                await screenshot('entry-points.png')
                page_scroll = await js("""(() => {
                  const table=[...document.querySelectorAll('#main table')]
                    .find(t=>t.querySelectorAll('tbody tr').length>20);
                  if (!table) return null;
                  const y=table.getBoundingClientRect().top + scrollY;
                  scrollTo(0, y - document.getElementById('pageHeader').offsetHeight + 70);
                  const th=table.querySelector('thead th').getBoundingClientRect();
                  const header=document.getElementById('pageHeader').getBoundingClientRect();
                  return {scrollY, thTop:th.top, headerBottom:header.bottom,
                    delta:+(th.top-header.bottom).toFixed(2)};
                })()""")
                report['scroll']['page'] = page_scroll
                await js("window.scrollTo(0,0); true")

                for label, click in (
                    ('route', "document.querySelector('#main table tbody tr td:nth-child(2) button.lk')?.click()"),
                    ('handler', "document.querySelector('#main table tbody tr td:nth-child(4) button.lk')?.click()"),
                ):
                    await js("document.getElementById('t-entry').click(); " + click + "; true")
                    for _ in range(20):
                        if await js("document.getElementById('drawer').classList.contains('open')"):
                            break
                        await asyncio.sleep(.1)
                    if label == 'route':
                        await asyncio.sleep(.25)  # Let the drawer transition complete.
                        await screenshot('route-arguments.png')
                    metrics = await js(metric_js.replace('SEL', "'#dbody'"))
                    bad = [row for row in metrics if not row.get('noHeader') and abs(row['delta']) > 2]
                    report['drawer'].append({'kind': label, 'tables': len(metrics), 'bad': len(bad),
                                             'max_delta': max((abs(row['delta']) for row in metrics if 'delta' in row), default=0),
                                             'examples': bad[:3]})
                    await js("document.getElementById('dclose').click(); true")

                # With the route drawer open, scroll its content while measuring the first table.
                await js("document.getElementById('t-entry').click(); document.querySelector('#main table tbody tr td:nth-child(2) button.lk')?.click(); true")
                drawer_scroll = await js("""(() => {
                  const body=document.getElementById('dbody'), table=body.querySelector('table');
                  if (!table) return null;
                  const thead=table.querySelector('thead'), th=thead?.querySelector('th');
                  if (!th) return null;
                  const before={theadTop:thead.getBoundingClientRect().top, thTop:th.getBoundingClientRect().top};
                  const spacer=document.createElement('div'); spacer.style.height='3000px'; body.append(spacer);
                  body.scrollTop=table.getBoundingClientRect().top + body.scrollTop - body.getBoundingClientRect().top + 20;
                  const after={theadTop:thead.getBoundingClientRect().top, thTop:th.getBoundingClientRect().top,
                    bodyTop:body.getBoundingClientRect().top, bodyPadding:parseFloat(getComputedStyle(body).paddingTop),
                    tableBottom:table.getBoundingClientRect().bottom, thHeight:th.getBoundingClientRect().height,
                    scrollTop:body.scrollTop};
                  body.scrollTop+=table.getBoundingClientRect().height + 20;
                  const release={tableBottom:table.getBoundingClientRect().bottom,
                    thTop:th.getBoundingClientRect().top, bodyTop:body.getBoundingClientRect().top,
                    bodyPadding:parseFloat(getComputedStyle(body).paddingTop)};
                  return {before,after,release};
                })()""")
                report['scroll']['drawer'] = drawer_scroll
            page_ok = page_scroll is not None and abs(page_scroll['delta']) <= 2
            drawer_after = drawer_scroll['after'] if drawer_scroll else None
            drawer_ok = drawer_after is not None and drawer_after['theadTop'] < drawer_after['bodyTop']
            if drawer_ok:
                target_top=drawer_after['bodyTop'] + drawer_after['bodyPadding']
                drawer_ok = (drawer_after['tableBottom'] > target_top + drawer_after['thHeight']
                             and abs(drawer_after['thTop'] - target_top) <= 2)
            drawer_release = drawer_scroll['release'] if drawer_scroll else None
            release_ok = (drawer_release is not None
                          and drawer_release['tableBottom'] < drawer_release['bodyTop']
                          and drawer_release['thTop'] < drawer_release['bodyTop'])
            report['unexercised'] = [row['state'] for row in report['dynamic']
                                     if not row['setup'] or not row['matched']]
            report['ok'] = (all(row['bad']==0 for row in report['tabs'] + report['dynamic'] + report['drawer'])
                            and (not args.require_dynamic or not report['unexercised'])
                            and page_ok and drawer_ok and release_ok)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
    return report


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('map', type=Path)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--wide-width', type=int, default=1900)
    parser.add_argument('--narrow-width', type=int, default=900)
    parser.add_argument('--height', type=int, default=900)
    parser.add_argument('--browser', help='Chromium executable')
    parser.add_argument('--screenshots-dir', type=Path)
    parser.add_argument('--require-dynamic', action='store_true', help='Require all three query-created tables')
    parser.add_argument('--observe', action='store_true', help='Record failures without a failing exit code')
    args = parser.parse_args()
    if not 640 <= args.narrow_width <= args.wide_width <= 3000 or not 640 <= args.height <= 1600:
        parser.error('viewport dimensions outside bounded range')
    path = args.map.resolve(strict=True)
    browser = args.browser or shutil.which('chromium-browser') or shutil.which('chromium')
    if not browser:
        parser.error('Chromium was not found')
    report = {'version': 1, 'map_sha256': sha256(path), 'viewports': [], 'ok': False}
    try:
        for width in dict.fromkeys((args.wide_width, args.narrow_width)):
            report['viewports'].append(await run_viewport(args, path, browser, width))
        report['ok'] = len(report['viewports']) == 2 and all(row['ok'] for row in report['viewports'])
    except Exception as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'ok': report['ok'], 'map_sha256': report['map_sha256'],
        'viewports': [{'size': row['viewport'],
                       'tables': sum(tab['tables'] for tab in row['tabs'] + row['dynamic'] + row['drawer']),
                       'bad': sum(tab['bad'] for tab in row['tabs'] + row['dynamic'] + row['drawer']),
                       'dynamic': [(d['state'],d['setup'],d['matched']) for d in row['dynamic']],
                       'unexercised': row['unexercised'],
                       'scroll': row['scroll']} for row in report['viewports']],
        'error': report.get('error')}, indent=2))
    if not report['ok'] and not args.observe:
        raise SystemExit(1)


if __name__ == '__main__':
    asyncio.run(main())
