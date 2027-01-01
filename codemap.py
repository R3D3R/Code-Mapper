#!/usr/bin/env python3
"""Code-Mapper: build a self-contained HTML map of a codebase for security research.

  python3 codemap.py <source-folder> [options]

The source is only read and parsed: nothing in it is executed. PHP needs php-cli (8.0+) on PATH;
C uses the optional dependencies in requirements-c.txt. Python, C#/.NET, classic ASP and JavaScript
are handled in Python (standard library only).
Every path in the output is relative to <source-folder>, so the map can be shared and used with any
copy of the same release.
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from codemapper import core, profile  # noqa: E402
from codemapper.terminal import TerminalStatus, _duration  # noqa: E402


def main(argv=None):
    """Validate CLI options, build the map, and print its coverage summary."""
    ap = argparse.ArgumentParser(prog='codemap.py', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('source', nargs='?', help='folder with the code to map (scanned recursively)')
    ap.add_argument('-p', '--profile', action='append', default=[], metavar='NAME',
                    help='framework profile to use (repeatable). Default: detected from the source. See --list-profiles.')
    ap.add_argument('--also-detect', action='store_true', help='with --profile, also add any profiles detected automatically')
    ap.add_argument('-x', '--extra-profile', action='append', default=[], metavar='FILE.json',
                    help='your own profile file, merged on top (add sinks, sanitisers, checks, include constants ...)')
    ap.add_argument('--roles', metavar='FILE.json', help='permission snapshot for role-aware searches (replaces matching scoped roles)')
    ap.add_argument('-o', '--out', metavar='FILE.html', help='output file (default: <name>[-<version>]-code-map.html in the current folder)')
    ap.add_argument('-n', '--name', help='project name shown in the map (default: the folder name)')
    ap.add_argument('-V', '--version-label', dest='version', help='release label (default: read from the source when the framework allows)')
    ap.add_argument('--c-workers', type=int, choices=range(1, 5), metavar='N',
                    help='C translation-unit workers (1-4; default: 2 for 32+ units, otherwise 1); remaining headers are sequential')
    ap.add_argument('-D', dest='c_cli_defines', action='append', default=[], metavar='NAME[=VALUE]',
                    help='C build macro (repeatable); use values from the intended build')
    ap.add_argument('-I', dest='c_cli_include_dirs', action='append', default=[], metavar='DIR',
                    help='C header search directory relative to the source root (repeatable)')
    ap.add_argument('-e', '--exclude', action='append', default=[], metavar='PATH',
                    help='leave out a path or glob (repeatable), relative to the source folder, e.g. -e tests -e "*/fixtures/*"')
    ap.add_argument('-eF', '--exclude-folder', action='extend', nargs='+', default=[], metavar='DIR',
                    help='leave out folders and their contents (paths/globs; repeatable). Put the source folder first, e.g. source -eF tests vendor')
    ap.add_argument('-ef', '--exclude-file', action='extend', nargs='+', default=[], metavar='FILE',
                    help='leave out files only (paths/globs; repeatable), e.g. source -ef config.py "*.min.js"')
    ap.add_argument('-q', '--quiet', action='store_true')
    ap.add_argument('-v', '--verbose', action='store_true', help='print all map checks after completion')
    ap.add_argument('--list-profiles', action='store_true', help='list available profiles and exit')
    a = ap.parse_args(argv)

    if a.list_profiles:
        for n, p in profile.available().items():
            print('%-14s %-8s %s' % (n, p.get('language', ''), p.get('description', '')))
        return 0
    if not a.source or not os.path.isdir(a.source):
        ap.error('give the folder to map')
    known = profile.available()
    for p in a.profile:
        if p not in known:
            ap.error('unknown profile %r (see --list-profiles)' % p)
    try:
        excluded_folders = core.normalize_exclusions(a.source, a.exclude_folder)
        excluded_files = core.normalize_exclusions(a.source, a.exclude_file)
    except ValueError as e:
        ap.error(str(e))
    t0 = time.time()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    status = None if a.quiet else TerminalStatus(a.source, raw_argv)
    if status:
        status.begin()
    try:
        res = core.run(a.source, {'profiles': a.profile, 'auto': a.also_detect, 'extra_profiles': a.extra_profile, 'out': a.out,
                                  'name': a.name, 'version': a.version, 'log': status.log if status else (lambda *x: None),
                                  'progress': status.progress if status else None, 'exclude': a.exclude,
                                  'exclude_folders': excluded_folders, 'exclude_files': excluded_files, 'roles': a.roles,
                                  'c_workers': a.c_workers, 'c_cli_defines': a.c_cli_defines,
                                  'c_cli_include_dirs': a.c_cli_include_dirs})
    except KeyboardInterrupt:
        if status:
            status.close()
        print('Code-Mapper interrupted.', file=sys.stderr)
        return 130
    finally:
        if status:
            status.close()
    if not a.quiet:
        totals = res['totals']
        print('Map complete in ' + _duration(time.time() - t0))
        print('Output: %s (%.1f MB)' % (res['out'], res['size'] / 1e6))
        print('Mapped: %s files | %s functions | %s call edges | %s entry points | %s flows' %
              (totals.get('Files', 0), totals.get('Functions & methods', 0), totals.get('Call edges', 0),
               totals.get('Entry points', 0), totals.get('Source → sink data flows', 0)))
        coverage = [('%s %s/%s' % (c[0].split(' files', 1)[0], c[1], c[2]))
                    for c in res['checks'] if ' files covered by ' in c[0]]
        if coverage:
            print('Coverage: ' + ' | '.join(coverage))
        if any(c[0].startswith('C files covered by ') and c[1] < c[2] for c in res['checks']):
            print('C coverage is partial; inspect Accuracy & limits. Supply build-matched -D/-I if needed.')
        if res['unresolved_steps']:
            print('unresolved flowchart steps:', ', '.join(res['unresolved_steps']))
        if a.verbose:
            print('Checks:')
            for c in res['checks']:
                print('  %-90s %s / %s' % (c[0][:90], c[1], c[2]))
        else:
            print('Detailed checks and limits are in the map. Use -v to print all checks here.')
    failed = [check for check in res.get('checks', [])
              if check[0].startswith('Known-answer:') and check[1] < check[2]]
    if failed:
        print('[codemap] %d known-answer check(s) failed; review source coverage and the map checks.' % len(failed),
              file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
