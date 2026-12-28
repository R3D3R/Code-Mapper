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
  const truth = {op:'true'};
  const all = args => ({op:'all', args:args.filter(Boolean)});
  const unique = values => [...new Set(values)];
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
        if (Object.prototype.hasOwnProperty.call(p[name], key) && p[name][key] !== value) p[name][key] = null;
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
          const values = e.args.map(x => visit(x, depth + 1));
          if (e.op === 'all') return values.includes(NO) ? NO : values.includes(UNKNOWN) ? UNKNOWN : values.includes(MAYBE) ? MAYBE : YES;
          return values.includes(YES) ? YES : values.includes(UNKNOWN) ? UNKNOWN : values.includes(MAYBE) ? MAYBE : NO;
        }
        default: return UNKNOWN;
      }
    }
    return visit(expr || {op:'unknown'}, 0);
  }

  function describe(expr, depth){
    depth = depth || 0;
    if (!expr || depth > 12) return 'unresolved requirement';
    if (expr.op === 'all' || expr.op === 'any') return (expr.args || []).map(x => '(' + describe(x, depth + 1) + ')').join(expr.op === 'all' ? ' AND ' : ' OR ') || (expr.op === 'all' ? 'no additional requirement' : 'never permitted');
    if (expr.op === 'not') return 'NOT (' + describe(expr.arg, depth + 1) + ')';
    if (expr.op === 'true') return 'no additional requirement';
    if (expr.op === 'false') return 'access denied';
    if (expr.op === 'authenticated') return 'authenticated';
    if (expr.op === 'unknown') return 'unknown: ' + (expr.reason || expr.value || 'unresolved policy');
    return expr.op + ': ' + String(expr.value || '') + ('equals' in expr ? ' = ' + String(expr.equals) : '');
  }

  function regionRequirements(auth, fid, line){
    if (!Number.isFinite(line) || line < 1) return [];
    return ((auth.regions || {})[fid] || []).filter(r => line >= r.start && line <= r.end)
      .map(r => ({condition:r.condition || {op:'unknown'}, evidence:r.evidence || []}));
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
    const append = row => { if (out.paths.length >= opts.maxPaths) { cut(out, 'Result limit reached'); return false; } out.paths.push(row); return true; };
    while (cursor < queue.length){
      if (out.explored++ >= opts.maxStates){ cut(out, 'Search-state limit reached'); break; }
      if (!canEvaluate(out, opts)) break;
      const state = queue[cursor++], base = outcome(state.entry, p, state, state.requirements, opts.context);
      if (base.status === NO){ if (opts.includeDenied !== false && !append(base)) break; continue; }
      let candidates = opts.targetsOnly ? (targets.get(state.node) || []) : [null];
      if (opts.target !== undefined){
        candidates = state.node === opts.target ? [goal] : [];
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
          out.paths.push(row);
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
  return {principal, evaluate, describe, forward, backward, regionRequirements};
});
