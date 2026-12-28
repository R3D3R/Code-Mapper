#!/usr/bin/env python3
"""Generate and check one real project without executing its application code.

Example: python tests/large_project_check.py SOURCE -p drupal --output-dir /tmp/drupal-qa
Exit 0: bounded checks completed; 2: coverage gaps need review; 1: a check failed.
Outputs stay in the requested directory, including timeout/failure reports.
"""
import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def terminate_stage(process):
    """Stop and reap the process group before closing its log files."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return process.wait()


def run_stage(argv, stdout, stderr, timeout, memory_mib):
    """Stop the subprocess group on timeout, including tokenizer descendants."""
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (memory_mib * 1024 * 1024,) * 2)

    started = time.monotonic()
    with stdout.open('w') as output, stderr.open('w') if stderr != stdout else open(os.devnull, 'w') as errors:
        process = subprocess.Popen(argv, cwd=ROOT, stdout=output,
                                   stderr=output if stderr == stdout else errors,
                                   start_new_session=True, preexec_fn=limits if memory_mib else None)
        timed_out = False
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            code = terminate_stage(process)
        except BaseException:
            terminate_stage(process)
            raise
    return {'exit_code': code, 'timed_out': timed_out, 'elapsed_seconds': round(time.monotonic() - started, 3),
            'stdout': stdout.name, 'stderr': stderr.name}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('source', type=Path)
    ap.add_argument('--output-dir', type=Path, required=True)
    ap.add_argument('-p', '--profile', action='append', default=[])
    ap.add_argument('-e', '--exclude', action='append', default=[])
    ap.add_argument('--exclude-folder', action='append', default=[])
    ap.add_argument('--exclude-file', action='append', default=[])
    ap.add_argument('--source-id', help='public release/tag/commit identifier for the selected source')
    ap.add_argument('--timeout', type=float, default=600, help='scan timeout in seconds (default: 600)')
    ap.add_argument('--check-timeout', type=float, default=120)
    ap.add_argument('--memory-mib', type=int, default=3072, help='scanner/tokenizer address-space limit (default: 3072)')
    ap.add_argument('--node-heap-mib', type=int, default=1024, help='Node old-space heap limit, not a whole-process RAM limit (default: 1024)')
    ap.add_argument('--max-map-mib', type=int, default=128)
    ap.add_argument('--skip-viewer', action='store_true', help='omit the broader viewer smoke test')
    a = ap.parse_args(argv)
    if not a.source.is_dir():
        ap.error('source must be an existing directory')
    if a.timeout <= 0 or a.check_timeout <= 0 or a.memory_mib < 256 or not 128 <= a.node_heap_mib <= 4096 or not 1 <= a.max_map_mib <= 256:
        ap.error('timeouts must be positive, scanner limit at least 256 MiB, Node heap 128 to 4096 MiB, and map limit 1 to 256 MiB')
    output = a.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    map_file = output / 'map.html'
    command = [sys.executable, str(ROOT / 'codemap.py'), str(a.source.resolve()), '-o', str(map_file)]
    for flag, values in (('-p', a.profile), ('-e', a.exclude), ('-eF', a.exclude_folder), ('-ef', a.exclude_file)):
        for value in values:
            command.extend([flag, value])
    report = {'status':'failed', 'source_name':a.source.name, 'source_id':a.source_id,
              'profiles_requested':a.profile, 'exclusions':{'paths':a.exclude, 'folders':a.exclude_folder, 'files':a.exclude_file},
              'limits':{'scan_seconds':a.timeout, 'check_seconds':a.check_timeout,
                        'scanner_address_space_mib':a.memory_mib, 'node_old_space_mib':a.node_heap_mib, 'map_mib':a.max_map_mib},
              'artifacts':{'map':'map.html', 'scan_log':'scan.log', 'role_report':'roles-check.json', 'viewer_log':'viewer.log'}}
    try:
        report['scan'] = run_stage(command, output / 'scan.log', output / 'scan.log', a.timeout, a.memory_mib)
        report['scan']['peak_child_rss_bytes'] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024
        if report['scan']['exit_code'] or report['scan']['timed_out']:
            raise RuntimeError('Map generation timed out or failed; inspect scan.log')
        report['map_bytes'] = map_file.stat().st_size
        if report['map_bytes'] > a.max_map_mib * 1024 * 1024:
            raise RuntimeError('Generated map exceeds the configured size limit; viewer checks were not run')
        node = shutil.which('node')
        if not node:
            raise RuntimeError('Node is required to exercise both role-search directions')
        # V8 reserves large virtual ranges; a small address-space cap is not a RAM cap.
        node_command = [node, '--max-old-space-size=' + str(a.node_heap_mib)]
        report['role_check'] = run_stage(node_command + [str(ROOT / 'tests/large_map_check.cjs'), str(map_file), str(a.max_map_mib)],
                                        output / 'roles-check.json', output / 'roles-check.stderr.log', a.check_timeout, None)
        if report['role_check']['timed_out']:
            raise RuntimeError('Role-search checks timed out')
        role_report = json.loads((output / 'roles-check.json').read_text())
        report['role_summary'] = {key: role_report.get(key) for key in ('status', 'operational_checks', 'frameworks', 'totals', 'graph', 'roles', 'findings')}
        report['status'] = role_report['status']
        if report['role_check']['exit_code'] not in (0, 2) or report['status'] == 'failed':
            raise RuntimeError('Role-search checks failed; inspect roles-check.json')
        if not a.skip_viewer:
            report['viewer'] = run_stage(node_command + [str(ROOT / 'tests/viewer_smoke.cjs'), str(map_file)],
                                        output / 'viewer.log', output / 'viewer.log', a.check_timeout, None)
            if report['viewer']['exit_code'] or report['viewer']['timed_out']:
                raise RuntimeError('Viewer smoke test timed out or failed; inspect viewer.log')
        else:
            report['viewer'] = {'status':'not_run', 'reason':'Explicit --skip-viewer option'}
            if report['status'] == 'checked':
                report['status'] = 'partial'
    except (OSError, ValueError, RuntimeError) as error:
        report['status'] = 'failed'
        report['error'] = str(error).replace(str(a.source.resolve()), '<source>').replace(str(ROOT), '<mapper>')
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'status':report['status'], 'report':str(output / 'report.json'), 'map_bytes':report.get('map_bytes')}))
    return {'checked':0, 'partial':2, 'failed':1}[report['status']]


if __name__ == '__main__':
    sys.exit(main())
