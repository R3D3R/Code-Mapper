// Headless smoke test for a generated map: node tests/viewer_smoke.cjs <map.html> [--full]
// Loads the viewer in a minimal fake DOM, renders every tab, and opens panels, routes, flows, links and exports.
// Exit code 0 when everything ran without an exception.
'use strict';
const fs = require('fs');
const file = process.argv[2];
const full = process.argv.includes('--full');
const requestedExportParity = process.argv.includes('--export-parity');
if (!file) { console.error('usage: node tests/viewer_smoke.cjs <map.html> [--full]'); process.exit(2); }
let html = fs.readFileSync(file, 'utf8');
let data = html.match(/<script type="application\/json" id="data">([\s\S]*?)<\/script>/)[1];
let code = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const k = code.lastIndexOf('})();');
code = code.slice(0, k) + 'globalThis.__T = {F, D, CL, FILES, EN, TABS, search, pathTo, renderPath, GATES, ROLES, CONN, AUTHQ, authCoverage, openAuthPath, go, main, findEntries, openFn, openFlow, openRoute, openHook, openFile, openClass, openLink, byKey, fnKey, noLoginSurface, EXPORTS, chunks, download, capInfo, clientSide, fnName, nodeRow, NODE_COLS, FIRESOF, hookListeners, HK, SINK, SANS, srcLabel, safeRouteMatch, LINK: () => LINK};\n' + code.slice(k);

class Node {}
class Txt extends Node { constructor(s) { super(); this.t = s; this.children = []; } get textContent() { return this.t; } }
class El extends Node {
  constructor(t) { super(); this.tagName = t; this.children = []; this.attrs = {}; this._t = ''; this.on = {}; this.style = {}; this.value = ''; this.checked = false;
    const s = new Set(); this.classList = {add: c => s.add(c), remove: c => s.delete(c), toggle: (c, f) => (f === undefined ? !s.has(c) : f) ? s.add(c) : s.delete(c), contains: c => s.has(c)}; }
  append(...k) { for (const x of k.flat(Infinity)) if (x !== null && x !== undefined && x !== false) this.children.push(typeof x === 'object' ? x : new Txt(String(x))); }
  replaceChildren(...k) { this.children = []; this.append(...k); } remove() {} click() {}
  setAttribute(k, v) { this.attrs[k] = v; } addEventListener(k, f) { this.on[k] = f; } scrollIntoView() {}
  set textContent(v) { this.children = []; this._t = String(v); } get textContent() { return this._t + this.children.map(c => c.textContent).join(''); }
  set className(v) { String(v).split(/\s+/).forEach(c => c && this.classList.add(c)); }
}
const ELS = {};
const dataNode = {textContent:data};
globalThis.document = {getElementById: id => id === 'data' ? dataNode : (ELS[id] || (ELS[id] = new El('div'))), createElement: t => new El(t), createTextNode: s => new Txt(s), addEventListener() {}, body: new El('body'), title: ''};
Object.defineProperty(globalThis, 'navigator', {value: {}, configurable: true, writable: true}); globalThis.location = {hash: ''}; globalThis.history = {replaceState() {}}; globalThis.setTimeout = () => {};
globalThis.URL = {createObjectURL: () => 'blob:', revokeObjectURL() {}}; globalThis.Blob = class { constructor(p) { this.size = p.reduce((a, s) => a + s.length, 0); } };
globalThis.Node = Node;

let failures = 0;
const check = (c, m) => { console.log((c ? 'OK   ' : 'FAIL ') + m); if (!c) failures++; };
const t0 = Date.now();
(0, eval)(code);
html = data = code = null; // The viewer has decoded the map; the test no longer needs its raw strings.
const T = globalThis.__T;
check(true, 'viewer loaded in ' + (Date.now() - t0) + ' ms');
check(dataNode.textContent === '', 'raw embedded JSON text released');
const {F, D, EN} = T;
const exportParity = F.length <= 2000 && D.flows.length <= 2000 && D.hooks.length <= 1000 &&
  ['C', 'Q', 'O', 'R', 'I', 'X', 'IG'].every(key => D[key].reduce((total, row) => total + row.length, 0) <= 10000);
const step = (name, fn) => { try { const t = Date.now(); const r = fn(); check(r !== false, name + ' (' + (Date.now() - t) + ' ms)'); } catch (e) { check(false, name + ': ' + (e && e.stack || e)); } };
if (requestedExportParity && !exportParity) check(false, 'export parity map exceeds the bounded fixture size');
const descendants = node => [node, ...(node.children || []).flatMap(descendants)];

T.TABS.forEach(([k]) => step('tab ' + k, () => { T.go(k); return T.main.children.length > 0; }));
step('role forward/backward controls and source evidence', () => {
  if (!D.auth || !D.auth.roles.length) return true;
  const click = label => {
    const button = descendants(T.main).find(n => n.tagName === 'button' && n.textContent === label);
    if (!button || !button.on.click) throw new Error('Missing role control: ' + label);
    button.on.click({stopPropagation(){}});
  };
  T.go('roles');
  click('Find paths from selected roles');
  if (!T.main.textContent.includes('candidate paths')) throw new Error('Forward role search did not render results');
  const entry = D.auth.entries.find(e => e.fid >= 0);
  if (entry){
    T.AUTHQ.scope = entry.scope; T.AUTHQ.target = entry.fid; T.AUTHQ.line = null; T.AUTHQ.allRoles = true;
    T.go('roles'); click('Find roles and entries reaching destination');
    if (!T.main.textContent.includes('candidate paths')) throw new Error('Backward role search did not render results');
    const result = globalThis.CodeMapperAuth.backward(D.auth, entry.fid, [], {maxPaths:20});
    if (result.paths.length){
      T.openAuthPath(result.paths[0]);
      if (!ELS.dbody.textContent.includes('Source evidence') || !ELS.dbody.textContent.includes('Input control is a separate question')) throw new Error('Role path evidence panel is incomplete');
    }
    T.go('roles'); click('Clear destination');
    if (T.AUTHQ.target !== null || !T.main.textContent.includes('No destination selected')) throw new Error('Destination did not clear');
  }
  const exported = JSON.parse(T.EXPORTS.find(([name]) => name === 'roles.json')[2]());
  if (exported.version !== 1 || exported.roles.length !== D.auth.roles.length) throw new Error('Role export lost profiles');
});
step('permission annotations do not invent a privilege ladder', () => {
  for (const name of ['edit_posts', 'unlisted_permission']){
    const info = T.capInfo('current_user_can', JSON.stringify(name));
    if (info && /administrator-level|Editor\+|nobody/.test(info[1])) throw new Error('Permission hint invents role access: ' + info[1]);
  }
});
step('coverage notices stay grouped and reveal every original source detail on demand', () => {
  const path = T.FILES.length ? T.FILES[0][0] : 'app/first.php';
  const limitations = Array.from({length:250}, (_, i) => 'Authorization coverage incomplete in ' + (i ? 'app/file' + i + '.php' : path) + ': Function body has no supported block');
  limitations.push('Authorization evidence abbreviated in app/handler.php:42; access conditions are retained.',
    'wordpress: WordPress meta capabilities remain object-dependent; role defaults do not resolve map_meta_cap filters or deployed user overrides.');
  const panel = T.authCoverage({roles:[{source:'default'},{source:'builtin'},{source:'snapshot'}], coverage:[{framework:'example',scope:'example:app',status:'static',roles:1,detail:'Original coverage detail'}],limitations});
  if (!panel.textContent.includes('Runtime access has not been verified') || !panel.textContent.includes('250 notices in 1 group') || !panel.textContent.includes('Original coverage detail') || !panel.textContent.includes('supplied role snapshots')) throw new Error('Coverage summary lost status or counts');
  if (panel.textContent.includes(limitations[0])) throw new Error('Source detail was rendered before expansion');
  const group = descendants(panel).find(n => n.tagName === 'details' && n.children[0].textContent === 'Function body has no supported block — 250 notices');
  group.open = true; group.on.toggle();
  if (!panel.textContent.includes(limitations[0]) || panel.textContent.includes(limitations[100])) throw new Error('First detail page did not contain exactly 100 notices');
  if (T.FILES.length && !descendants(group).some(n => n.tagName === 'button' && n.textContent === path && n.on.click)) throw new Error('Source location is not clickable');
  for (let page = 0; page < 2; page++){
    const more = descendants(group).find(n => n.tagName === 'button' && n.textContent.startsWith('Show next '));
    if (!more) throw new Error('Remaining notices are inaccessible');
    more.on.click();
  }
  if (!limitations.slice(0,250).every(message => panel.textContent.includes(message))) throw new Error('Original notice was lost while grouping');
  if (descendants(group).some(n => n.tagName === 'button' && n.textContent.startsWith('Show next '))) throw new Error('Pagination did not finish');
  const evidence = descendants(panel).find(n => n.tagName === 'details' && n.children[0].textContent.startsWith('Repeated evidence abbreviated;'));
  evidence.open = true; evidence.on.toggle();
  if (!evidence.textContent.includes('app/handler.php:42') || !evidence.textContent.includes(limitations[250])) throw new Error('Evidence abbreviation lost its original line or meaning');
});
const pick = (n, max) => { if (full || n <= max) return [...Array(n).keys()]; const out = []; for (let i = 0; i < max; i++) out.push(Math.floor(i * n / max)); return out; };
step('open functions', () => { pick(F.length, 3000).forEach(i => T.openFn(i)); });
step('open flows', () => { pick(D.flows.length, 2000).forEach(i => T.openFlow(i)); });
step('open routes', () => { pick(D.routes.length, 2000).forEach(i => T.openRoute(i)); });
step('open hooks', () => { pick(D.hooks.length, 1000).forEach(i => T.openHook(i)); });
step('open files', () => { pick(T.FILES.length, 1000).forEach(i => T.openFile(i)); });
step('open classes', () => { pick(T.CL.length, 1000).forEach(i => T.openClass(i)); });
step('gates for every entry', () => { const g = T.GATES(); return EN.every(e => e[3] < 0 || g.has(e[3])); });
step('fn keys round trip', () => { let bad = 0; pick(F.length, 5000).forEach(i => { if (T.byKey(T.fnKey(i)) !== i) bad++; }); return bad === 0; });
step('deep link fn', () => { T.openLink('fn=' + encodeURIComponent(T.fnKey(F.length - 1))); return T.LINK().startsWith('fn='); });
step('connection picker searches file names and path links replay the result', () => {
  if (!F.length) return true;
  T.go('conn');
  const file = T.FILES[F[0][1]][0];
  const search = descendants(T.main).find(n => n.tagName === 'input' && n.attrs.type === 'search');
  search.value = file.toLowerCase(); search.on.input({target:search});
  if (!descendants(T.main).some(n => n.tagName === 'button' && n.textContent.includes(file))) throw new Error('File name did not appear in picker results');
  T.CONN.from = 0; T.CONN.to = F.length - 1; T.go('conn');
  const find = descendants(T.main).find(n => n.tagName === 'button' && n.textContent === 'Find path start → end');
  find.on.click();
  const link = T.LINK();
  if (!link.startsWith('path=') || !T.main.textContent.includes('Best path')) throw new Error('Path search did not create its link');
  T.openLink(link);
  if (T.LINK() !== link || !T.main.textContent.includes('Best path')) throw new Error('Path link did not replay the result');
});
step('JavaScript route matching treats project regex text as data', () => {
  if (!T.safeRouteMatch('/posts/(?P<id>[0-9]+)', '/posts/42') || !T.safeRouteMatch('/posts/{id}', '/posts/42')
      || !T.safeRouteMatch('/posts/(?P<id>[^/]+)/', '/posts/42/')
      || !T.safeRouteMatch('/posts/(?P<slug>(?:[^/]+))/', '/posts/a/')) throw new Error('Named route parameters stopped matching');
  if (T.safeRouteMatch('/admin', '/administrator') || T.safeRouteMatch('/api/(a*)*$', '/api/' + 'a'.repeat(5000) + 'b')) throw new Error('Unsafe or unrelated route matched');
});
step('search include expressions, targets, owners and locations', () => {
  if (!D.includes.length) return true;
  T.go('search');
  const nodes = descendants(T.main), q = nodes.find(n => n.tagName === 'input' && n.attrs.type === 'search');
  const labels = nodes.filter(n => n.tagName === 'label');
  if (!labels.some(n => n.textContent === 'Include')) throw new Error('Include search filter missing');
  labels.forEach(label => { const cb = label.children.find(n => n.tagName === 'input'); cb.checked = label.textContent === 'Include'; cb.on.change({target: cb}); });
  const tb = nodes.find(n => n.tagName === 'tbody');
  const query = value => { q.value = value; q.on.input(); return tb.children; };
  const sample = [...new Set([0, ...[r => r[2] < 0, r => r[2] >= 0, r => r[4], r => r[5], r => r[3].length > 160].map(test => D.includes.findIndex(test))])].filter(i => i >= 0);
  for (const i of sample){
    const [owner, line, target, expr, dynamic, guessed] = D.includes[i];
    const loc = T.FILES[F[owner][1]][0] + ':' + line;
    for (const term of [expr, expr.slice(-80), T.fnName(owner), loc, ...(target >= 0 ? [T.FILES[target][0]] : [])]){
      if (term.trim().length < 2) continue;
      const rows = query(term);
      if (!rows.length || rows.some(row => row.children[0].textContent !== 'Include')) throw new Error('Include search failed for ' + term);
    }
    const row = query(loc).find(r => r.children[1].children[0].textContent === expr);
    if (!row) throw new Error('Include location did not find its expression: ' + loc);
    row.children[1].children[0].on.click({stopPropagation(){}});
    if (!T.LINK().startsWith('include=') || !ELS.dbody.textContent.includes(expr) || !ELS.dbody.textContent.includes(loc)) throw new Error('Include result opened the wrong detail');
    T.openLink('include=' + i);
    const panel = ELS.dbody.textContent;
    if (T.LINK() !== 'include=' + i || !panel.includes(expr) || !panel.includes(loc)) throw new Error('Include deep link failed');
    const status = guessed ? 'path guessed' : target < 0 ? 'unresolved' : 'resolved';
    if (!panel.includes(status) || (dynamic && !panel.includes('dynamic expression'))) throw new Error('Include status missing');
    if (target >= 0 && !panel.includes(T.FILES[target][0])) throw new Error('Include target missing');
  }
});
step('path search + gate box', () => { const e = EN.find(x => x[3] >= 0); if (!e) return true; const par = T.search(e[3], 'f', T.CONN.o, 20); let n = 0; par.forEach((_, v) => { if (n++ < 30) T.renderPath(T.pathTo(par, v).reverse()); }); return true; });
step('which entry points reach', () => { const box = new El('div'); const t = D.sinks.length ? D.sinks[0][0] : 0; T.findEntries(t, box); return true; });
step('unauthenticated surface', () => { const box = new El('div'); T.noLoginSurface(box); return true; });
T.EXPORTS.forEach(([name, , make]) => step('export ' + name, () => {
  const output = make();
  if (typeof output === 'string') return output.length > 0;
  let length = 0;
  for (const chunk of output){
    if (!chunk || chunk.length > 64 * 1024) throw new Error('Export chunk is empty or oversized');
    length += chunk.length;
  }
  return length > 0;
}));
if (exportParity) step('export byte parity and Unicode chunk boundary', () => {
  if (F.length > 2000) throw new Error('Export parity requires a small map');
  const originalPath = T.FILES[0][0], originalSubsystem = T.FILES[0][1];
  T.FILES[0][0] = 'comma,"quote"&<🧭.php';
  T.FILES[0][1] = 'subsystem, "quoted"\nsecond line';
  try {
    const csvq = value => '"' + String(value === null || value === undefined ? '' : value).replace(/"/g, '""') + '"';
    const csv = rows => rows.map(row => row.map(csvq).join(',')).join('\n') + '\n';
    const pairs = row => { const out = []; for (let i = 0; i < row.length; i += 2) out.push([row[i], row[i + 1]]); return out; };
    const edges = [];
    F.forEach((_, u) => {
      [['C', 'call'], ['Q', 'probable'], ['O', 'override'], ['R', 'callback'], ['I', 'include'], ['X', 'dispatch']]
        .forEach(([key, kind]) => pairs(D[key][u]).forEach(([v, line]) => edges.push([u, v, kind, line])));
      pairs(D.IG[u]).forEach(([v, line]) => edges.push([u, v, 'include (guessed)', line]));
      (T.FIRESOF().get(u) || []).forEach(([hi, line]) => T.hookListeners(hi).forEach(row => {
        if (row[2] >= 0) edges.push([u, row[2], 'hook:' + T.HK[hi][0], line]);
      }));
    });
    const cols = T.NODE_COLS, nodes = F.map((_, i) => T.nodeRow(i));
    const flows = D.flows.map(row => {
      const sink = T.SINK[row[2]];
      return [T.srcLabel(row[0]), T.fnName(row[1]), sink[2], sink[3], T.fnName(sink[0]), T.FILES[F[sink[0]][1]][0], sink[1], T.SANS[row[3]].join(' '), row[7], row[8] & 1 ? 1 : 0, row[8] & 2 ? 1 : 0];
    });
    const esc = value => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
    const keys = cols.slice(1).map(col => '<key id="' + col + '" for="node" attr.name="' + col + '" attr.type="string"/>').join('') + '<key id="kind_e" for="edge" attr.name="kind" attr.type="string"/><key id="line_e" for="edge" attr.name="line" attr.type="int"/>';
    const expected = new Map([
      ['roles.json', JSON.stringify({version:1, roles:(D.auth || {}).roles || []}, null, 2)],
      ['nodes.csv', csv([cols, ...nodes])],
      ['edges.csv', csv([['source', 'target', 'kind', 'line'], ...edges])],
      ['flows.csv', csv([['source', 'read_in', 'sink_category', 'sink_call', 'sink_function', 'sink_file', 'sink_line', 'sanitisers', 'hops', 'override_guess', 'via_hook'], ...flows])],
      ['graph.json', JSON.stringify({version:D.version, nodes:F.map((_, i) => Object.fromEntries(cols.map((col, j) => [col, T.nodeRow(i)[j]]))), edges:edges.map(([source, target, kind, line]) => ({source, target, kind, line}))})],
      ['graph.graphml', '<?xml version="1.0" encoding="UTF-8"?><graphml xmlns="http://graphml.graphdrawing.org/xmlns">' + keys + '<graph edgedefault="directed">'
        + nodes.map((row, i) => '<node id="n' + i + '">' + cols.slice(1).map((col, j) => '<data key="' + col + '">' + esc(row[j + 1]) + '</data>').join('') + '</node>').join('')
        + edges.map(([source, target, kind, line]) => '<edge source="n' + source + '" target="n' + target + '"><data key="kind_e">' + esc(kind) + '</data><data key="line_e">' + line + '</data></edge>').join('') + '</graph></graphml>'],
    ]);
    for (const [name, , make] of T.EXPORTS){
      const output = make(), actual = typeof output === 'string' ? output : [...output].join('');
      if (actual !== expected.get(name)) throw new Error(name + ' differs from the original export format');
    }
    const originalVersion = D.version;
    try {
      D.version = undefined;
      const actual = [...T.EXPORTS.find(([name]) => name === 'graph.json')[2]()].join('');
      const baseline = JSON.stringify({version:undefined, nodes:F.map((_, i) => Object.fromEntries(cols.map((col, j) => [col, T.nodeRow(i)[j]]))), edges:edges.map(([source, target, kind, line]) => ({source, target, kind, line}))});
      if (actual !== baseline) throw new Error('Graph JSON omitted-version encoding changed');
    } finally { D.version = originalVersion; }
    const unicode = 'a'.repeat(64 * 1024 - 1) + '🧭' + ',"\n';
    const chunks = [...T.chunks([unicode])];
    if (chunks.join('') !== unicode || chunks.some(chunk => chunk.length > 64 * 1024)) throw new Error('Unicode export chunk boundary changed bytes');
    const originalCreate = URL.createObjectURL, originalRevoke = URL.revokeObjectURL, originalTimeout = globalThis.setTimeout;
    let downloaded = 0, revoked = 0;
    try {
      URL.createObjectURL = blob => { downloaded = blob.size; return 'blob:parity'; };
      URL.revokeObjectURL = url => { if (url === 'blob:parity') revoked++; };
      globalThis.setTimeout = callback => callback();
      T.download('parity.csv', T.EXPORTS.find(([name]) => name === 'nodes.csv')[2](), 'text/csv');
      if (downloaded !== expected.get('nodes.csv').length || revoked !== 1) throw new Error('Blob download or URL cleanup changed');
    } finally {
      URL.createObjectURL = originalCreate; URL.revokeObjectURL = originalRevoke; globalThis.setTimeout = originalTimeout;
    }
  } finally {
    T.FILES[0][0] = originalPath;
    T.FILES[0][1] = originalSubsystem;
  }
});
console.log(failures ? failures + ' FAILED' : 'ALL OK');
process.exit(failures ? 1 : 0);
