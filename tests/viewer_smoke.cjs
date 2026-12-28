// Headless smoke test for a generated map: node tests/viewer_smoke.cjs <map.html> [--full]
// Loads the viewer in a minimal fake DOM, renders every tab, and opens panels, routes, flows, links and exports.
// Exit code 0 when everything ran without an exception.
'use strict';
const fs = require('fs');
const file = process.argv[2];
const full = process.argv.includes('--full');
if (!file) { console.error('usage: node tests/viewer_smoke.cjs <map.html> [--full]'); process.exit(2); }
const html = fs.readFileSync(file, 'utf8');
const data = html.match(/<script type="application\/json" id="data">([\s\S]*?)<\/script>/)[1];
let code = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const k = code.lastIndexOf('})();');
code = code.slice(0, k) + 'globalThis.__T = {F, D, CL, FILES, EN, TABS, search, pathTo, renderPath, GATES, ROLES, CONN, AUTHQ, openAuthPath, go, main, findEntries, openFn, openFlow, openRoute, openHook, openFile, openClass, openLink, byKey, fnKey, noLoginSurface, EXPORTS, capInfo, clientSide, fnName, LINK: () => LINK};\n' + code.slice(k);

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
globalThis.URL = {createObjectURL: () => 'blob:'}; globalThis.Blob = class { constructor(p) { this.size = p.reduce((a, s) => a + s.length, 0); } };
globalThis.Node = Node;

let failures = 0;
const check = (c, m) => { console.log((c ? 'OK   ' : 'FAIL ') + m); if (!c) failures++; };
const t0 = Date.now();
(0, eval)(code);
const T = globalThis.__T;
check(true, 'viewer loaded in ' + (Date.now() - t0) + ' ms');
check(dataNode.textContent === '', 'raw embedded JSON text released');
const {F, D, EN} = T;
const step = (name, fn) => { try { const t = Date.now(); const r = fn(); check(r !== false, name + ' (' + (Date.now() - t) + ' ms)'); } catch (e) { check(false, name + ': ' + (e && e.stack || e)); } };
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
T.EXPORTS.forEach(([name, , make]) => step('export ' + name, () => make().length > 0));
console.log(failures ? failures + ' FAILED' : 'ALL OK');
process.exit(failures ? 1 : 0);
