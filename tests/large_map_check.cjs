#!/usr/bin/env node
// Bounded role-search checks for a generated map; project source is never executed.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const A = require('../viewer/authorization.js');
const ENGINE = fs.readFileSync(path.join(__dirname, '../viewer/authorization.js'), 'utf8');
const BOUNDS = {maxDepth:10, maxStates:2000, maxPaths:30, maxEvaluations:3000, includeDenied:true};

function counts(rows, field){
  const out = {};
  for (const row of rows) out[row[field] || 'unspecified'] = (out[row[field] || 'unspecified'] || 0) + 1;
  return out;
}

function inspect(file, opts={}){
  const started = performance.now(), size = fs.statSync(file).size;
  const maximum = Math.max(1, Math.min(256, Number(opts.maxMiB) || 128)) * 1024 * 1024;
  if (size > maximum) throw new Error('Map exceeds the configured byte limit before loading: ' + size);
  let html = fs.readFileSync(file, 'utf8');
  const marker = '<script type="application/json" id="data">';
  const start = html.indexOf(marker), end = html.indexOf('</script>', start + marker.length);
  if (start < 0 || end < 0) throw new Error('Embedded map JSON is missing');
  const executable = html.indexOf('<script>', end);
  if (executable < 0 || !html.slice(executable + 8).trimStart().startsWith(ENGINE.trim()))
    throw new Error('Embedded authorization engine differs from this checkout; regenerate the map');
  const data = JSON.parse(html.slice(start + marker.length, end));
  html = null;
  const parsed = performance.now();
  if (!data.auth) throw new Error('Map has no authorization data');
  const auth = A.unpack(data.auth), entries = (auth.entries || []).filter(e => e.fid >= 0);
  const roles = auth.roles || [], declared = roles.filter(r => ['application', 'default', 'profile', 'snapshot'].includes(r.source));
  const declaredIds = new Set(declared.map(r => r.id));
  const findings = [], queries = [];
  const partial = (code, message) => findings.push({level:'partial', code, message});
  if (!entries.length) partial('no-resolved-entries', 'No resolved entry handlers were available for role-path checks.');
  if (!declared.length) partial('no-declared-roles', 'Only builtin or referenced profiles were found; deployed role permissions are not established.');
  if (!(auth.targets || []).length) partial('no-operation-targets', 'No security-operation targets were available for backward checks.');
  const knownAnswers = (data.checks || []).filter(row => String(row[0]).startsWith('Known-answer'));
  for (const row of knownAnswers) if (row[1] !== row[2]) findings.push({level:'failed', code:'known-answer-failed', message:String(row[0]), actual:row[1], expected:row[2]});
  const location = fid => {
    const fn = (data.F || [])[fid];
    return fn ? {fid, function:fn[0], file:(data.files[fn[1]] || [])[0], line:fn[2]} : {fid};
  };
  function run(direction, profile, target){
    const now = performance.now();
    const result = direction === 'forward' ? A.forward(auth, [profile.id], {...BOUNDS, targetsOnly:true})
      : A.backward(auth, target.fid, [profile.id], {...BOUNDS, targetLine:target.line});
    const sample = result.paths.slice(0, 3).map(row => ({status:row.status, entry:row.entryLabel,
      target:location(row.fid), operation_line:row.line, steps:row.nodes.map(location),
      requirement:A.describe(row.requirement)}));
    queries.push({direction, role_id:profile.id, role_source:profile.source, scope:profile.scope,
      target:target ? {...location(target.fid), operation_line:target.line || null, kind:target.kind} : null,
      elapsed_ms:Math.round(performance.now() - now), paths:result.paths.length,
      statuses:counts(result.paths, 'status'), explored:result.explored, evaluated:result.evaluated,
      truncated:result.truncated, reasons:result.reasons, cycles:result.cycles, samples:sample});
    return result;
  }
  // Sample an anonymous profile and contrasting declared roles, at most six profiles.
  const selected = [];
  for (const scope of new Set(entries.map(e => e.scope))){
    const candidates = roles.filter(r => r.scope === scope);
    const known = candidates.filter(r => declaredIds.has(r.id)).sort((a,b) => (a.permissions || []).length - (b.permissions || []).length);
    for (const row of [candidates.find(r => r.authenticated === false), known[0], known[known.length - 1],
      known.length ? null : candidates.find(r => r.authenticated === true), candidates[0]]){
      if (row && !selected.some(r => r.id === row.id) && selected.length < 6) selected.push(row);
    }
    if (selected.length >= 6) break;
  }
  for (const profile of selected){
    const forward = run('forward', profile);
    const entry = entries.find(e => e.scope === profile.scope);
    const reached = forward.paths.find(row => row.target && row.target.line);
    const operation = reached && reached.target || (auth.targets || [])[0];
    // Alternate operation destinations with entry-handler controls; neither proves runtime access.
    const target = operation ? {...operation, kind:'security-operation'} : {...entry, kind:'entry-handler'};
    run('backward', profile, target);
  }
  let entryControl = 'not_run';
  if (entries.length && selected.length){
    const first = entries.find(e => e.scope === selected[0].scope);
    const control = A.backward(auth, first.fid, [selected[0].id], {...BOUNDS, maxPaths:10});
    entryControl = control.paths.some(row => row.entry === first.id) ? 'passed' : 'failed';
    if (entryControl === 'failed') findings.push({level:'failed', code:'entry-control-missing', message:'Backward search did not retain the selected entry registration.'});
  }
  if (!queries.some(q => q.direction === 'forward') || !queries.some(q => q.direction === 'backward'))
    partial('searches-not-exercised', 'Both search directions could not be exercised with the detected entries and profiles.');
  const limitations = auth.limitations || [];
  const hardLimits = limitations.filter(message => /graph edge limit|retained-source budget|role declarations skipped oversized|authorization analysis limit|role catalogue exceeded/i.test(message));
  if (hardLimits.length) partial('analysis-coverage-truncated', hardLimits.length + ' authorization source/graph limits were reached; successful searches do not establish complete coverage.');
  const categories = {};
  for (const message of limitations){
    const category = /evidence abbreviated/i.test(message) ? 'abbreviated_evidence'
      : /coverage incomplete/i.test(message) ? 'source_coverage'
      : /limit|exceeded|skipped oversized/i.test(message) ? 'analysis_limits' : 'framework_and_runtime_conditions';
    categories[category] = (categories[category] || 0) + 1;
  }
  return {status:findings.some(f => f.level === 'failed') ? 'failed' : findings.length ? 'partial' : 'checked',
    verification_scope:'Bounded static map and search smoke checks; authorization semantics require separate known-answer review.',
    map_bytes:size, embedded_engine_matches_checkout:true, name:data.name, version:data.version,
    operational_checks:{embedded_engine:'passed', compact_decode:'passed', entry_control:entryControl,
      forward_search:queries.some(q => q.direction === 'forward') ? 'exercised' : 'not_run',
      backward_search:queries.some(q => q.direction === 'backward') ? 'exercised' : 'not_run'},
    frameworks:data.frameworks, totals:data.totals, parse_ms:Math.round(parsed - started),
    elapsed_ms:Math.round(performance.now() - started), peak_rss_bytes:process.resourceUsage().maxRSS * 1024,
    graph:{functions:(data.F || []).length, entries:(auth.entries || []).length, resolved_entries:entries.length,
      edges:(auth.edges || []).length, regions:Object.values(auth.regions || {}).reduce((n, rows) => n + rows.length, 0),
      operation_targets:(auth.targets || []).length},
    roles:{total:roles.length, declared:declared.length, by_source:counts(roles, 'source'),
      inventory:roles.slice(0, 50).map(r => ({id:r.id, label:r.label, source:r.source, permissions:(r.permissions || []).length, complete:r.complete})),
      inventory_truncated:roles.length > 50},
    coverage:auth.coverage || [], limitations:{count:limitations.length, categories, sample:limitations.slice(0, 20), sample_truncated:limitations.length > 20},
    known_answers:knownAnswers.map(row => ({description:row[0], actual:row[1], expected:row[2]})),
    search_bounds:BOUNDS, queries, findings};
}

if (require.main === module){
  let report;
  try {
    if (!process.argv[2]) throw new Error('Usage: node tests/large_map_check.cjs MAP.html [MAX_MIB]');
    report = inspect(process.argv[2], {maxMiB:process.argv[3]});
  } catch (error){ report = {status:'failed', findings:[{level:'failed', code:'inspection-error', message:error.message}]}; }
  console.log(JSON.stringify(report, null, 2));
  process.exitCode = report.status === 'failed' ? 1 : report.status === 'partial' ? 2 : 0;
}
module.exports = {inspect};
