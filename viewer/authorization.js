/* Shared by the offline viewer and Node regressions; no source code is executed. */
(function(root, factory){
  const api = factory();
  root.CodeMapperAuth = api;
  if (typeof module === 'object' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function(){
  'use strict';
  const YES = 'allowed', NO = 'denied', MAYBE = 'conditional', UNKNOWN = 'unknown';
  const uncertain = new Set(['probable', 'ref', 'callback', 'override', 'hook', 'dispatch', 'incguess', 'ambiguous']);
  const weights = {call:1, include:1, probable:2, ref:2, callback:2, dispatch:2, incguess:2, override:4, hook:4, ambiguous:6};
  const guardCaches = new WeakMap();
  const truth = {op:'true'};
  const all = args => ({op:'all', args:args.filter(Boolean)});
  const unique = values => [...new Set(values)];
  function unpack(auth){
    if (!auth || typeof auth !== 'object') throw new Error('Missing authorization graph');
    if (!auth.encoding) return auth;
    if (auth.encoding !== 'interned-v1') throw new Error('Unsupported authorization encoding: ' + auth.encoding);
    const conditions = auth.conditions, items = auth.evidenceItems, sets = auth.evidenceSets;
    const invalid = what => { throw new Error('Invalid authorization data: ' + what); };
    if (![conditions, items, sets].every(Array.isArray)) invalid('missing shared pools');
    const ref = (pool, id, label, end=pool.length) => {
      if (!Number.isSafeInteger(id) || id < 0 || id >= end) invalid(label + ' reference ' + id);
      return pool[id];
    };
    // Child references point backward, so one pass restores a shared acyclic graph.
    for (let i = 0; i < conditions.length; i++){
      const expr = conditions[i];
      if (!expr || typeof expr !== 'object' || Array.isArray(expr) || typeof expr.op !== 'string') invalid('condition ' + i);
      if ('args' in expr){
        if (!Array.isArray(expr.args)) invalid('condition arguments ' + i);
        for (let j = 0; j < expr.args.length; j++) expr.args[j] = ref(conditions, expr.args[j], 'child condition', i);
      }
      if ('arg' in expr) expr.arg = ref(conditions, expr.arg, 'child condition', i);
    }
    for (let i = 0; i < items.length; i++) if (!items[i] || typeof items[i] !== 'object' || Array.isArray(items[i])) invalid('evidence item ' + i);
    for (let i = 0; i < sets.length; i++){
      if (!Array.isArray(sets[i])) invalid('evidence set ' + i);
      for (let j = 0; j < sets[i].length; j++) sets[i][j] = ref(items, sets[i][j], 'evidence item');
    }
    const rows = (values, field) => {
      if (!Array.isArray(values)) invalid('row list');
      for (const row of values){
        if (!row || typeof row !== 'object' || Array.isArray(row)) invalid('row');
        if ('evidence' in row) row.evidence = ref(sets, row.evidence, 'evidence set');
        if (field && field in row) row[field] = ref(conditions, row[field], 'condition');
      }
    };
    rows(auth.roles || []);
    rows(auth.entries || [], 'requirement');
    rows(auth.edges || [], 'requirement');
    for (const fid in auth.regions || {}) rows(auth.regions[fid], 'condition');
    delete auth.encoding; delete auth.conditions; delete auth.evidenceItems; delete auth.evidenceSets;
    return auth;
  }
  function wildcard(pattern, value){
    let p = 0, v = 0, star = -1, resume = 0;
    while (v < value.length){
      if (pattern[p] === '*'){ star = p++; resume = v; }
      else if (pattern[p] === value[v]){ p++; v++; }
      else if (star >= 0){ p = star + 1; v = ++resume; }
      else return false;
    }
    while (pattern[p] === '*') p++;
    return p === pattern.length;
  }
  const matches = (names, patterns, value) => names.has(value) || patterns.some(pattern => wildcard(pattern, value));

  function sameFact(a, b, depth=0){
    if (Object.is(a, b)) return true;
    if (depth >= 16 || !a || !b || typeof a !== 'object' || typeof b !== 'object'
        || Array.isArray(a) !== Array.isArray(b)) return false;
    const keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every(key =>
      Object.prototype.hasOwnProperty.call(b, key) && sameFact(a[key], b[key], depth + 1));
  }

  function principal(rows, scope){
    if (!rows.length) throw new Error('Select at least one role or access profile.');
    scope = scope === undefined ? rows[0].scope : scope;
    if (rows.some(r => r.scope !== scope)) throw new Error('Combine roles only within the same application scope.');
    const auth = new Set(rows.map(r => r.authenticated).filter(v => typeof v === 'boolean'));
    if (auth.size > 1) throw new Error('Anonymous and authenticated profiles cannot describe the same principal.');
    const p = {scope, ids:rows.map(r => r.id), labels:rows.map(r => r.label || r.id),
      roles:new Set(), permissions:new Set(), denied:new Set(), scopes:new Set(), claims:Object.create(null), context:Object.create(null),
      authenticated:auth.size ? [...auth][0] : null, complete:rows.every(r => r.complete === true)};
    for (const r of rows){
      for (const name of ['roles', 'permissions', 'denied', 'scopes']) for (const value of r[name] || []) p[name].add(value);
      for (const name of ['claims', 'context']) for (const [key, value] of Object.entries(r[name] || {})){
        // Conflicting supplied facts are unknown instead of depending on row order.
        if (Object.prototype.hasOwnProperty.call(p[name], key) && !sameFact(p[name][key], value)) p[name][key] = null;
        else p[name][key] = value;
      }
    }
    p.permissionPatterns = [...p.permissions].filter(v => v.includes('*'));
    p.deniedPatterns = [...p.denied].filter(v => v.includes('*'));
    return p;
  }

  function evaluate(expr, p, context){
    const facts = Object.assign(Object.create(null), p.context || {}, context || {});
    let remaining = 2000;
    function visit(e, depth){
      if (!e || typeof e !== 'object' || depth > 64 || --remaining < 0) return UNKNOWN;
      const value = e.value;
      if (['permission', 'role', 'scope', 'claim', 'context'].includes(e.op) && typeof value !== 'string') return UNKNOWN;
      switch (e.op){
        case 'true': return YES;
        case 'false': return NO;
        case 'unknown': return UNKNOWN;
        case 'authenticated': return p.authenticated === true ? YES : p.authenticated === false ? NO : UNKNOWN;
        case 'permission': return matches(p.denied, p.deniedPatterns, value) ? NO : matches(p.permissions, p.permissionPatterns, value) ? YES : p.complete ? NO : UNKNOWN;
        case 'role': return p.roles.has(value) ? YES : p.authenticated === false || p.complete ? NO : UNKNOWN;
        case 'scope': return p.scopes.has(value) ? YES : p.complete ? NO : UNKNOWN;
        case 'claim': {
          if (!Object.prototype.hasOwnProperty.call(p.claims, value) || p.claims[value] === null) return UNKNOWN;
          const claim = p.claims[value];
          return 'equals' in e ? ((Array.isArray(claim) ? claim.includes(e.equals) : claim === e.equals) ? YES : NO) : (Array.isArray(claim) && !claim.length ? NO : YES);
        }
        case 'context': {
          if (!Object.prototype.hasOwnProperty.call(facts, value) || facts[value] === null) return MAYBE;
          return 'equals' in e ? (facts[value] === e.equals ? YES : NO) : facts[value] === true ? YES : facts[value] === false ? NO : MAYBE;
        }
        case 'not': {
          const result = visit(e.arg, depth + 1);
          return result === YES ? NO : result === NO ? YES : result;
        }
        case 'all': case 'any': {
          if (!Array.isArray(e.args)) return UNKNOWN;
          let result = e.op === 'all' ? YES : NO;
          for (const child of e.args){
            if (remaining <= 0) return UNKNOWN;
            const value = visit(child, depth + 1);
            if ((e.op === 'all' && value === NO) || (e.op === 'any' && value === YES)) return value;
            if (value === UNKNOWN || (value === MAYBE && result !== UNKNOWN)) result = value;
          }
          return result;
        }
        default: return UNKNOWN;
      }
    }
    return visit(expr || {op:'unknown'}, 0);
  }

  function describe(expr){
    const pieces = []; let remaining = 4000, nodes = 200, limited = false;
    const add = text => { text = String(text); if (text.length > remaining) limited = true; pieces.push(text.slice(0, remaining)); remaining -= Math.min(remaining, text.length); };
    function visit(e, depth){
      if (!e || depth > 12 || nodes-- <= 0){ limited = true; add('unresolved requirement'); return; }
      if (e.op === 'all' || e.op === 'any'){
        if (!Array.isArray(e.args)){ add('unresolved requirement'); return; }
        if (!e.args.length){ add(e.op === 'all' ? 'no additional requirement' : 'never permitted'); return; }
        let first = true;
        for (const child of e.args){
          if (remaining <= 0 || nodes <= 0){ limited = true; break; }
          if (!first) add(e.op === 'all' ? ' AND ' : ' OR '); first = false;
          add('('); visit(child, depth + 1); add(')');
        }
      } else if (e.op === 'not'){ add('NOT ('); visit(e.arg, depth + 1); add(')'); }
      else if (e.op === 'true') add('no additional requirement');
      else if (e.op === 'false') add('access denied');
      else if (e.op === 'authenticated') add('authenticated');
      else if (e.op === 'unknown') add('unknown: ' + (e.reason || e.value || 'unresolved policy'));
      else add(e.op + ': ' + String(e.value || '') + ('equals' in e ? ' = ' + String(e.equals) : ''));
    }
    visit(expr, 0);
    return pieces.join('') + (limited ? ' … (description limited)' : '');
  }

  function contextTerms(auth, opts){
    auth = unpack(auth);
    opts = opts || {};
    const maxVisits = Math.max(1, Math.min(100000, opts.maxVisits || 20000));
    const maxTerms = Math.max(1, Math.min(1000, opts.maxTerms || 100));
    const terms = new Map(), seen = new WeakSet();
    let visited = 0, truncated = false;
    function visit(e, depth){
      if (!e || typeof e !== 'object' || seen.has(e)) return true;
      if (visited >= maxVisits || depth > 64){ truncated = true; return false; }
      seen.add(e); visited++;
      if (e.op === 'context'){
        if (!terms.has(e.value) && terms.size >= maxTerms){ truncated = true; return false; }
        if (!terms.has(e.value) || 'equals' in e) terms.set(e.value, e);
      }
      if (Array.isArray(e.args)) for (const child of e.args) if (!visit(child, depth + 1)) return false;
      if (e.arg && !visit(e.arg, depth + 1)) return false;
      return true;
    }
    function* roots(){
      for (const row of auth.entries || []) yield row.requirement;
      for (const row of auth.edges || []) yield row.requirement;
      for (const fid in auth.regions || {}) for (const row of auth.regions[fid]) yield row.condition;
    }
    for (const expr of roots()) if (!visit(expr, 0)) break;
    return {terms:[...terms.values()], visited, truncated};
  }

  function noticeGroups(messages){
    const categories = [
      ['runtime', 'Runtime policies and deployment assumptions', 'Effective access can depend on deployed settings, custom policies, and the selected resource. Verify these facts for the application being reviewed.'],
      ['gaps', 'Scan gaps', 'Some authorization checks could not be extracted. These are analyzer limitations, not proof of syntax errors in the project. Review the listed sources before relying on a path result. A missing path does not prove that access is impossible.'],
      ['limits', 'Analysis limits reached', 'A size, work, or count limit stopped part of the analysis. Results for the affected scope are incomplete.'],
      ['evidence', 'Evidence details shortened', 'Repeated source explanations were abbreviated to keep the map manageable. The extracted access conditions were retained.'],
      ['interpretation', 'How to interpret paths', 'These notes explain what the static path results establish and what still needs verification.'],
      ['other', 'Other analysis notes', 'Additional notices are retained exactly as reported by the analyzer.'],
    ].map(([id, label, detail]) => ({id, label, detail, count:0, groups:new Map()}));
    const byId = new Map(categories.map(c => [c.id, c]));
    for (const message of messages || []){
      let id = 'other', label = message, location = '', match;
      if ((match = /^Authorization coverage incomplete in (.*): (.+)$/.exec(message))){
        id = /\blimit reached\b/.test(match[2]) ? 'limits' : 'gaps'; location = match[1]; label = match[2];
      } else if ((match = /^Authorization evidence abbreviated in (.*); access conditions are retained\.$/.exec(message))){
        id = 'evidence'; location = match[1]; label = 'Repeated evidence abbreviated; access conditions retained';
      } else if ((match = /^Authorization analysis limit in (.+)$/.exec(message))){
        id = 'limits'; location = match[1]; label = 'Authorization analysis limit reached';
      } else if ((match = /^([^:]+): (Role declarations skipped oversized file|Unsupported role configuration|Dynamic or unsupported Symfony role hierarchy|Dynamic Moodle capability archetypes): (.+)$/.exec(message))){
        id = match[2].includes('oversized') ? 'limits' : 'gaps'; location = match[3]; label = match[1] + ': ' + match[2];
      } else if (/^(Role catalogue exceeded |Authorization graph edge limit reached|Authorization guard analysis skipped: )|Role declaration scan reached its retained-source budget/.test(message)) id = 'limits';
      else if (/^Role paths are static candidates /.test(message)) id = 'interpretation';
      else if (/^[^:]+: .*(?:runtime|deployed|deployment|database|object-dependent|application-defined|custom dependencies|custom decorators|custom voters|context hierarchy|group-based access)/i.test(message)) id = 'runtime';
      const source = /^(.*):(\d+)$/.exec(location);
      const item = {message, path:source ? source[1] : location, line:source ? Number(source[2]) : null};
      const category = byId.get(id);
      if (!category.groups.has(label)) category.groups.set(label, {label, items:[]});
      category.groups.get(label).items.push(item); category.count++;
    }
    // Keep originals in each group; grouping changes presentation, not evidence.
    return categories.filter(c => c.count).map(c => Object.assign({}, c, {groups:[...c.groups.values()]}));
  }

  function regionRequirements(auth, fid, line){
    if (auth.guardCoverage && auth.guardCoverage.status === 'skipped'){
      const reason = auth.guardCoverage.reason || 'Authorization guards were not analyzed';
      return [{condition:{op:'unknown', value:reason, reason}, evidence:[]}];
    }
    if (!Number.isFinite(line) || line < 1) return [];
    return ((auth.regions || {})[fid] || []).filter(r => line >= r.start && line <= r.end)
      .map(r => ({condition:r.condition || {op:'unknown'}, evidence:r.evidence || []}));
  }
  function guardIndex(auth, fid){
    const sites = (auth.guardSites || {})[fid] || [], proofs = (auth.guardProofs || {})[fid] || [];
    const branches = (auth.branches || {})[fid] || [];
    if (!sites.length) return {sites, proofs:[], branches:[]};
    let cache = guardCaches.get(auth);
    if (!cache){ cache = new Map(); guardCaches.set(auth, cache); }
    const previous = cache.get(fid);
    if (previous && previous.sites === sites && previous.sourceProofs === proofs && previous.branches === branches) return previous;
    const lines = sites.map(site => site.line).sort((a,b) => a - b);
    const before = value => {
      let lo = 0, hi = lines.length;
      while (lo < hi){ const mid = (lo + hi) >>> 1; if (lines[mid] < value) lo = mid + 1; else hi = mid; }
      return lo;
    };
    const uniqueProofs = proofs.filter(proof => before(proof.end + 1) - before(proof.start) === 1);
    const index = {sites, sourceProofs:proofs, proofs:uniqueProofs, branches};
    cache.set(fid, index);
    return index;
  }
  function guardPlacements(auth, row){
    const limit = 120, locations = new Map(), placements = [];
    for (const edge of row.edges || []) locations.set(edge.from, edge.line);
    if (Number.isSafeInteger(row.line) && row.line > 0) locations.set(row.fid, row.line);
    const inside = (line, span) => Array.isArray(span) && span.length === 2 && line >= span[0] && line <= span[1];
    let truncated = false;
    for (const fid of row.nodes || []){
      const {sites, proofs, branches} = guardIndex(auth, fid), selectedLine = locations.get(fid);
      const regions = Number.isSafeInteger(selectedLine) ? ((auth.regions || {})[fid] || []).filter(r =>
        selectedLine >= r.start && selectedLine <= r.end) : [];
      const ambiguous = regions.some(r => r.condition && r.condition.op === 'unknown' &&
        /Several execution positions share this source line/.test(r.condition.reason || r.condition.value || ''));
      for (const site of sites){
        if (placements.length >= limit){ truncated = true; break; }
        let placement = 'unknown', reason = 'The selected source location does not establish this guard placement.';
        if (auth.guardCoverage && auth.guardCoverage.status === 'skipped'){
          reason = auth.guardCoverage.reason || 'Guard analysis was skipped.';
        } else if (Number.isSafeInteger(selectedLine) && !ambiguous){
          const proven = proofs.some(proof =>
            site.line >= proof.start && site.line <= proof.end &&
            regions.some(region => (region.evidence || []).some(item =>
              item.path === site.path && item.line === proof.start &&
              item.detail && item.detail.startsWith(proof.kind === 'branch' ? 'Branch:' : 'Enforced check:'))));
          if (proven){
            placement = 'on_path';
            reason = 'The extracted check contributes at the selected call site or operation; this is not a safety verdict.';
          } else if (branches.some(branch =>
            inside(site.line, branch.yes) && inside(selectedLine, branch.no) ||
            inside(site.line, branch.no) && inside(selectedLine, branch.yes))){
            placement = 'another_branch';
            reason = 'The guard and selected call site or operation are in opposite explicit branches.';
          }
        }
        placements.push({name:site.name, argument:site.argument, path:site.path, line:site.line, placement, reason});
      }
      if (truncated) break;
    }
    return {placements, truncated};
  }
  function attachGuardPlacements(auth, row){
    const result = guardPlacements(auth, row);
    row.guardPlacements = result.placements;
    if (result.truncated) row.guardPlacementsTruncated = true;
    return row;
  }
  function targetAt(auth, fid, line){
    const matches = (auth.targets || []).filter(t => t.fid === fid && t.line === line);
    return matches.length === 1 ? matches[0] : {fid, line:line || null};
  }

  function edgeRequirements(auth, edge){
    const rows = [{condition:edge.requirement || truth, evidence:edge.evidence || []}, ...regionRequirements(auth, edge.from, edge.line)];
    if (uncertain.has(edge.kind) || edge.uncertain) rows.push({condition:{op:'unknown', reason:'Candidate ' + (edge.kind || 'call') + ' connection requires review'}, evidence:[]});
    return rows;
  }

  function selected(auth, ids){
    const byId = new Map((auth.roles || []).map(r => [r.id, r]));
    const rows = unique(ids || []).map(id => {
      if (!byId.has(id)) throw new Error('Unknown role or profile: ' + id);
      return byId.get(id);
    });
    return rows;
  }

  function options(opts){
    opts = opts || {};
    const cap = (key, fallback, max) => Math.max(1, Math.min(max, Number(opts[key]) || fallback));
    return Object.assign({}, opts, {maxDepth:cap('maxDepth', 24, 100), maxStates:cap('maxStates', 12000, 100000),
      maxPaths:cap('maxPaths', 300, 3000), maxCost:cap('maxCost', 60, 500), maxEvaluations:cap('maxEvaluations', 20000, 100000)});
  }

  function result(){ return {paths:[], truncated:false, reasons:[], explored:0, evaluated:0, cycles:0}; }
  function cut(out, reason){ out.truncated = true; if (!out.reasons.includes(reason)) out.reasons.push(reason); }
  function canEvaluate(out, opts){
    if (out.evaluated >= opts.maxEvaluations){ cut(out, 'Authorization-evaluation limit reached'); return false; }
    out.evaluated++; return true;
  }
  function outcome(entry, p, state, requirements, context, target){
    const expr = all(requirements.map(r => r.condition));
    return {entry:entry.id, entryIndex:entry.index, entryLabel:entry.label, scope:entry.scope,
      profileIds:p.ids, profileLabels:p.labels, fid:state.node, line:target ? target.line : null, target:target || null,
      nodes:state.nodes, edges:state.edges, cost:state.cost, status:evaluate(expr, p, context), requirement:expr,
      contextFacts:Object.assign(Object.create(null), p.context || {}, context || {}),
      evidence:requirements.flatMap(r => r.evidence || []), requirements};
  }

  function forward(auth, roleIds, opts){
    auth = unpack(auth);
    opts = options(opts);
    const p = principal(selected(auth, roleIds)), out = result(), outgoing = new Map(), targets = new Map();
    const goal = opts.target === undefined ? null : targetAt(auth, opts.target, opts.targetLine);
    for (const edge of auth.edges || []){
      if (!outgoing.has(edge.from)) outgoing.set(edge.from, []);
      outgoing.get(edge.from).push(edge);
    }
    for (const target of auth.targets || []){
      if (!targets.has(target.fid)) targets.set(target.fid, []);
      targets.get(target.fid).push(target);
    }
    const queue = [];
    for (const entry of auth.entries || []){
      if (entry.scope !== p.scope || entry.fid < 0) continue;
      queue.push({entry, node:entry.fid, nodes:[entry.fid], edges:[], cost:0,
        requirements:[{condition:entry.requirement || {op:'unknown'}, evidence:entry.evidence || []}]});
    }
    let cursor = 0;
    const append = row => { if (out.paths.length >= opts.maxPaths) { cut(out, 'Result limit reached'); return false; }
      out.paths.push(attachGuardPlacements(auth, row)); return true; };
    while (cursor < queue.length){
      if (out.explored++ >= opts.maxStates){ cut(out, 'Search-state limit reached'); break; }
      if (!canEvaluate(out, opts)) break;
      const state = queue[cursor++], base = outcome(state.entry, p, state, state.requirements, opts.context);
      let candidates = opts.targetsOnly ? (targets.get(state.node) || []) : [null];
      if (opts.target !== undefined){
        candidates = state.node === opts.target ? [goal] : [];
      }
      if (base.status === NO){
        if (opts.includeDenied !== false) for (const target of candidates){
          if (!canEvaluate(out, opts)) break;
          const reqs = state.requirements.concat(target ? regionRequirements(auth, state.node, target.line) : []);
          if (!append(target ? outcome(state.entry, p, state, reqs, opts.context, target) : base)) break;
        }
        if (out.truncated && out.reasons.some(r => r === 'Result limit reached' || r === 'Authorization-evaluation limit reached')) break;
        continue;
      }
      for (const target of candidates){
        if (!canEvaluate(out, opts)) break;
        const reqs = state.requirements.concat(target ? regionRequirements(auth, state.node, target.line) : []);
        const row = outcome(state.entry, p, state, reqs, opts.context, target);
        if ((row.status !== NO || opts.includeDenied !== false) && !append(row)) break;
      }
      if (out.truncated && out.reasons.some(r => r === 'Result limit reached' || r === 'Authorization-evaluation limit reached')) break;
      if (opts.target !== undefined && state.node === opts.target) continue;
      const next = outgoing.get(state.node) || [];
      if (state.edges.length >= opts.maxDepth){ if (next.length) cut(out, 'Path-depth limit reached'); continue; }
      for (const edge of next){
        if (state.nodes.includes(edge.to)){ out.cycles++; continue; }
        const cost = state.cost + (weights[edge.kind] || 2);
        if (cost > opts.maxCost){ cut(out, 'Path-cost limit reached'); continue; }
        if (queue.length >= opts.maxStates){ cut(out, 'Search-state limit reached'); break; }
        queue.push({entry:state.entry, node:edge.to, nodes:[...state.nodes, edge.to], edges:[...state.edges, edge], cost,
          requirements:[...state.requirements, ...edgeRequirements(auth, edge)]});
      }
    }
    return out;
  }

  function backward(auth, targetFid, roleIds, opts){
    auth = unpack(auth);
    opts = options(opts);
    const rows = selected(auth, roleIds || []);
    const principals = rows.length ? [principal(rows)] : (auth.roles || []).map(r => principal([r]));
    const incoming = new Map(), entries = new Map(), out = result();
    const goal = targetAt(auth, targetFid, opts.targetLine);
    for (const edge of auth.edges || []){
      if (!incoming.has(edge.to)) incoming.set(edge.to, []);
      incoming.get(edge.to).push(edge);
    }
    for (const entry of auth.entries || []){
      if (!entries.has(entry.fid)) entries.set(entry.fid, []);
      entries.get(entry.fid).push(entry);
    }
    const queue = [{node:targetFid, nodes:[targetFid], edges:[], cost:0,
      requirements:regionRequirements(auth, targetFid, opts.targetLine)}];
    let cursor = 0;
    while (cursor < queue.length){
      if (out.explored++ >= opts.maxStates){ cut(out, 'Search-state limit reached'); break; }
      const state = queue[cursor++];
      for (const entry of entries.get(state.node) || []){
        for (const p of principals){
          if (p.scope !== entry.scope) continue;
          if (!canEvaluate(out, opts)) break;
          const reqs = [{condition:entry.requirement || {op:'unknown'}, evidence:entry.evidence || []}, ...state.requirements];
          const row = outcome(entry, p, Object.assign({}, state, {node:targetFid}), reqs, opts.context, goal);
          if (row.status === NO && opts.includeDenied === false) continue;
          if (out.paths.length >= opts.maxPaths){ cut(out, 'Result limit reached'); break; }
          out.paths.push(attachGuardPlacements(auth, row));
        }
        if (out.truncated && out.reasons.some(r => r === 'Result limit reached' || r === 'Authorization-evaluation limit reached')) break;
      }
      if (out.truncated && out.reasons.some(r => r === 'Result limit reached' || r === 'Authorization-evaluation limit reached')) break;
      const next = incoming.get(state.node) || [];
      if (state.edges.length >= opts.maxDepth){ if (next.length) cut(out, 'Path-depth limit reached'); continue; }
      for (const edge of next){
        if (state.nodes.includes(edge.from)){ out.cycles++; continue; }
        const cost = state.cost + (weights[edge.kind] || 2);
        if (cost > opts.maxCost){ cut(out, 'Path-cost limit reached'); continue; }
        if (queue.length >= opts.maxStates){ cut(out, 'Search-state limit reached'); break; }
        queue.push({node:edge.from, nodes:[edge.from, ...state.nodes], edges:[edge, ...state.edges], cost,
          requirements:[...edgeRequirements(auth, edge), ...state.requirements]});
      }
    }
    return out;
  }
  return {unpack, principal, evaluate, describe, contextTerms, noticeGroups, forward, backward, regionRequirements};
});
