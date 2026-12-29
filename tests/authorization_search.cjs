/* Authorization graph regressions, using the exact engine embedded in the viewer. */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const A = require('../viewer/authorization.js');
const yes = {op:'true'}, authn = {op:'authenticated'};
const perm = value => ({op:'permission', value});
const and = (...args) => ({op:'all', args});
const or = (...args) => ({op:'any', args});
const not = arg => ({op:'not', arg});
const role = (id, permissions=[], extra={}) => Object.assign({id, label:id, scope:'app:', roles:[id], permissions,
  denied:[], authenticated:true, complete:true, source:'application', evidence:[]}, extra);
const entry = (id, fid, requirement=yes, extra={}) => Object.assign({id, index:id, fid, label:'route-' + id,
  scope:'app:', requirement, evidence:[]}, extra);
const edge = (from, to, requirement=yes, extra={}) => Object.assign({from,to,line:10,kind:'call',requirement,evidence:[]}, extra);
const graph = extra => Object.assign({version:1, roles:[role('editor',['edit'])], entries:[entry(0,0)], edges:[], regions:{}, targets:[]}, extra);
let count = 0;
function test(name, fn){ fn(); count++; console.log('OK ' + name); }
const endPaths = (rows, fid) => rows.paths.filter(r => r.fid === fid);

test('permission Boolean operators and explicit denials', () => {
  const p = A.principal([role('editor',['edit','remove'],{denied:['remove']})]);
  assert.equal(A.evaluate(and(authn, perm('edit')),p),'allowed');
  assert.equal(A.evaluate(or(perm('missing'),perm('edit')),p),'allowed');
  assert.equal(A.evaluate(perm('remove'),p),'denied');
  assert.equal(A.evaluate(not(perm('missing')),p),'allowed');
  assert.equal(A.evaluate(and(perm('missing'),{op:'unknown'}),p),'denied');
});
test('incomplete permissions are unknown and named admin is not omnipotent', () => {
  const p = A.principal([role('admin',[],{complete:false})]);
  assert.equal(A.evaluate(perm('edit'),p),'unknown');
  assert.equal(A.evaluate({op:'role',value:'admin'},p),'allowed');
  assert.equal(A.evaluate(not(perm('edit')),p),'unknown');
});
test('explicit wildcard permissions escape regex syntax and respect deny patterns', () => {
  const p = A.principal([role('admin',['admin.*','[literal].*'],{denied:['admin.delete*']})]);
  assert.equal(A.evaluate(perm('admin.read'),p),'allowed');
  assert.equal(A.evaluate(perm('admin.delete_all'),p),'denied');
  assert.equal(A.evaluate(perm('[literal].read'),p),'allowed');
  assert.equal(A.evaluate(perm('l.read'),p),'denied');
});
test('multiple same-scope roles and context facts combine', () => {
  const p = A.principal([role('editor',['edit']),role('uploader',['upload'])]);
  assert.equal(A.evaluate(and(perm('edit'),perm('upload')),p),'allowed');
  assert.equal(A.evaluate({op:'context',value:'owns_item'},p),'conditional');
  assert.equal(A.evaluate({op:'context',value:'owns_item'},p,{owns_item:true}),'allowed');
  assert.equal(A.evaluate({op:'context',value:'owns_item'},p,{owns_item:false}),'denied');
});
test('identical array and object facts stay known when roles combine', () => {
  const first = role('first',[],{claims:{departments:['IT','Operations']},context:{resource:{owner:'alice',tags:['a']}}});
  const second = role('second',[],{claims:{departments:['IT','Operations']},context:{resource:{tags:['a'],owner:'alice'}}});
  const p = A.principal([first,second]);
  assert.equal(A.evaluate({op:'claim',value:'departments',equals:'IT'},p),'allowed');
  assert.deepEqual(p.context.resource,{owner:'alice',tags:['a']});
  const conflicting = A.principal([first,role('third',[],{claims:{departments:['HR']}})]);
  assert.equal(A.evaluate({op:'claim',value:'departments',equals:'IT'},conflicting),'unknown');
});
test('scope and authentication identities cannot be combined incorrectly', () => {
  assert.throws(() => A.principal([role('one'),role('two',[],{scope:'other:'})]), /scope/);
  assert.throws(() => A.principal([role('one'),role('guest',[],{authenticated:false})]), /Anonymous/);
  const guest = A.principal([role('guest',[],{authenticated:false,complete:false,roles:[]})]);
  assert.equal(A.evaluate(authn,guest),'denied');
  assert.equal(A.evaluate({op:'role',value:'administrator'},guest),'denied');
});
test('token scopes and claims stay separate from roles', () => {
  const p = A.principal([role('token',[],{scopes:['files:read'],claims:{issuer:'local',feature:false,department:['IT','Operations']}})]);
  assert.equal(A.evaluate({op:'scope',value:'files:read'},p),'allowed');
  assert.equal(A.evaluate(perm('files:read'),p),'denied');
  assert.equal(A.evaluate({op:'claim',value:'issuer',equals:'local'},p),'allowed');
  assert.equal(A.evaluate({op:'claim',value:'feature'},p),'allowed');
  assert.equal(A.evaluate({op:'claim',value:'feature',equals:true},p),'denied');
  assert.equal(A.evaluate({op:'claim',value:'department',equals:'IT'},p),'allowed');
  assert.equal(A.evaluate({op:'claim',value:'department',equals:'HR'},p),'denied');
});
test('separate entry registrations keep public and restricted handlers distinct', () => {
  const data = graph({roles:[role('guest',[],{authenticated:false})], entries:[entry('public',0),entry('private',0,authn)], edges:[edge(0,1)]});
  const rows = endPaths(A.forward(data,['guest'],{target:1}),1);
  assert.equal(rows.length,1);
  assert.equal(rows[0].entry,'public');
  assert.equal(rows[0].status,'allowed');
  const backwards = A.backward(data,1,['guest']);
  assert.equal(backwards.paths.find(r => r.entry === 'public').status,'allowed');
  assert.equal(backwards.paths.find(r => r.entry === 'private').status,'denied');
});
test('unrelated denied entries cannot consume a target search result limit', () => {
  const data = graph({roles:[role('guest',[],{authenticated:false})],
    entries:[entry('denied',0,authn),entry('public',1)],edges:[edge(1,2)]});
  const found = A.forward(data,['guest'],{target:2,maxPaths:1});
  assert.equal(found.paths.length,1);
  assert.equal(found.paths[0].entry,'public');
  assert.equal(found.paths[0].fid,2);
  assert.equal(found.paths[0].status,'allowed');
  assert.equal(found.truncated,false);
});
test('a denied shortest path does not suppress a longer permitted path', () => {
  const data = graph({edges:[edge(0,2,perm('admin')),edge(0,1),edge(1,2)]});
  const rows = endPaths(A.forward(data,['editor'],{target:2}),2);
  assert(rows.some(r => r.status === 'allowed' && r.nodes.join(',') === '0,1,2'));
  assert(rows.some(r => r.status === 'denied' && r.nodes.join(',') === '0,2'));
  const back = A.backward(data,2,['editor']).paths;
  assert(back.some(r => r.status === 'allowed' && r.nodes.join(',') === '0,1,2'));
});
test('different call sites to the same callee retain separate conditions', () => {
  const data = graph({edges:[edge(0,1,perm('admin'),{line:10}),edge(0,1,perm('edit'),{line:20})]});
  const rows = endPaths(A.forward(data,['editor'],{target:1}),1);
  assert.equal(rows.length,2);
  assert.equal(rows.find(r => r.edges[0].line === 10).status,'denied');
  assert.equal(rows.find(r => r.edges[0].line === 20).status,'allowed');
});
test('branch regions apply to call sites and an exact sink location', () => {
  const data = graph({edges:[edge(0,1,yes,{line:5}),edge(0,2,yes,{line:15})],
    regions:{0:[{start:10,end:20,condition:perm('admin')}],1:[{start:30,end:40,condition:{op:'context',value:'owns_item'}}]}});
  assert.equal(endPaths(A.forward(data,['editor'],{target:1}),1)[0].status,'allowed');
  assert.equal(endPaths(A.forward(data,['editor'],{target:2}),2)[0].status,'denied');
  assert.equal(A.backward(data,1,['editor'],{targetLine:35}).paths[0].status,'conditional');
  assert.equal(A.backward(data,1,['editor'],{targetLine:25}).paths[0].status,'allowed');
  assert.equal(A.backward(data,1,['editor'],{targetLine:35,context:{owns_item:false}}).paths[0].status,'denied');
});
test('guard presence without path proof and skipped analysis remain unknown', () => {
  const site = {name:'has_perm',argument:'"edit"',path:'app.py',line:5};
  const evidence = [{path:'app.py',line:5,detail:'Branch: has_perm("edit")'}];
  const data = graph({guardSites:{0:[site]},edges:[edge(0,1,yes,{line:10})],
    regions:{0:[{start:10,end:10,condition:perm('edit'),evidence}]}});
  assert.equal(A.forward(data,['editor'],{target:1}).paths[0].guardPlacements[0].placement,'unknown');
  data.guardProofs = {0:[{start:5,end:5,kind:'branch'}]};
  assert.equal(A.forward(data,['editor'],{target:1}).paths[0].guardPlacements[0].placement,'on_path');
  data.guardCoverage = {status:'skipped',reason:'Guard analysis skipped at budget'};
  assert.equal(A.backward(data,1,['editor']).paths[0].guardPlacements[0].placement,'unknown');
});
test('forward operation search evaluates each operation inside a function', () => {
  const data = graph({edges:[edge(0,1)],targets:[{fid:1,line:5,category:'File write',sink:0},{fid:1,line:15,category:'File write'}],
    regions:{1:[{start:10,end:20,condition:perm('admin')}]}});
  const rows = A.forward(data,['editor'],{targetsOnly:true}).paths;
  assert.equal(rows.find(r => r.line === 5).status,'allowed');
  assert.equal(rows.find(r => r.line === 15).status,'denied');
  assert.equal(A.backward(data,1,['editor'],{targetLine:5}).paths[0].target.sink,0);
});
test('candidate graph connections remain unknown even with sufficient permissions', () => {
  for (const kind of ['probable','ref','callback','override','hook','dispatch','incguess','ambiguous']){
    const data = graph({edges:[edge(0,1,perm('edit'),{kind})]});
    assert.equal(endPaths(A.forward(data,['editor'],{target:1}),1)[0].status,'unknown',kind);
  }
});
test('backward role comparison respects each entry application scope', () => {
  const data = graph({roles:[role('editor',['edit']),role('foreign',['edit'],{scope:'other:'})],edges:[edge(0,1)]});
  const rows = A.backward(data,1,[]).paths;
  assert.equal(rows.length,1);
  assert.deepEqual(rows[0].profileIds,['editor']);
  assert.equal(A.forward(data,['foreign']).paths.length,0);
});
test('unknown policies and resource conditions have different statuses', () => {
  const p = A.principal([role('editor',['edit'])]);
  assert.equal(A.evaluate(and(perm('edit'),{op:'context',value:'owner'}),p),'conditional');
  assert.equal(A.evaluate(and(perm('edit'),{op:'unknown',reason:'custom policy'}),p),'unknown');
  assert.equal(A.evaluate(or(perm('edit'),{op:'unknown'}),p),'allowed');
});
test('cycles terminate and search cutoffs are explicit', () => {
  const data = graph({edges:[edge(0,1),edge(1,0),edge(1,2),edge(2,3)]});
  const cycle = A.forward(data,['editor']);
  assert.equal(cycle.cycles,1);
  assert(!cycle.truncated);
  const depth = A.forward(data,['editor'],{maxDepth:1});
  assert(depth.truncated && depth.reasons.includes('Path-depth limit reached'));
  const count = A.backward(data,3,['editor'],{maxStates:2});
  assert(count.truncated && count.reasons.includes('Search-state limit reached'));
  const paths = A.forward(data,['editor'],{maxPaths:1});
  assert(paths.truncated && paths.paths.length === 1);
});
test('evidence and role provenance survive to path details', () => {
  const source = {path:'routes.py',line:9,detail:'requires edit'};
  const data = graph({entries:[entry(0,0,perm('edit'),{evidence:[source]})],edges:[edge(0,1)]});
  const row = A.backward(data,1,['editor']).paths[0];
  assert.deepEqual(row.evidence,[source]);
  assert.equal(row.entryIndex,0);
  assert.match(A.describe(row.requirement),/permission: edit/);
});
test('role comparisons have an evaluation budget even when denied results are hidden', () => {
  const data = graph({roles:[role('one'),role('two'),role('three')],entries:[entry(0,0,perm('missing'))],edges:[edge(0,1)]});
  const result = A.backward(data,1,[],{maxEvaluations:2,includeDenied:false});
  assert.equal(result.paths.length,0);
  assert.equal(result.evaluated,2);
  assert(result.truncated && result.reasons.includes('Authorization-evaluation limit reached'));
});
test('malformed or deeply nested expressions remain unknown', () => {
  const p = A.principal([role('editor')]);
  assert.equal(A.evaluate({op:'all'},p),'unknown');
  assert.equal(A.evaluate({op:'unsupported'},p),'unknown');
  let e = yes; for (let i=0;i<100;i++) e = not(e);
  assert.equal(A.evaluate(e,p),'unknown');
});
test('wide conditions stop at the evaluation budget without mapping every child', () => {
  let reads = 0;
  const children = new Proxy(Array(100000).fill(yes), {get(target, property){
    if (/^\d+$/.test(String(property)) && ++reads > 2500) throw new Error('Visited children beyond the budget');
    return Reflect.get(target, property);
  }});
  const expr = {op:'all',args:children}, p = A.principal([role('editor')]);
  assert.equal(A.evaluate(expr,p),'unknown');
  assert(reads <= 2000);
  reads = 0;
  const description = A.describe(expr);
  assert(description.length <= 4050 && description.includes('description limited'));
  assert(reads <= 200);
});
test('context discovery stops before copying large expression trees or later roots', () => {
  let reads = 0;
  const children = new Proxy(Array(100000).fill(null), {get(target, property){
    if (/^\d+$/.test(String(property))){ reads++; if (reads > 20) throw new Error('Read beyond context display limit'); return {op:'context',value:'resource_' + property}; }
    return Reflect.get(target, property);
  }});
  const data = graph({entries:[entry(0,0,{op:'all',args:children})]});
  Object.defineProperty(data,'edges',{get(){throw new Error('Loaded later graph roots after reaching context cap');}});
  const scan = A.contextTerms(data,{maxTerms:8,maxVisits:50});
  assert.equal(scan.terms.length,8);
  assert(scan.truncated && reads <= 9);
});
test('shared context objects are visited once without expanding duplicate trees', () => {
  const condition = and({op:'context',value:'owns_item'},perm('edit'));
  const data = graph({edges:Array.from({length:20000},(_,i) => edge(i,i+1,condition))});
  const scan = A.contextTerms(data,{maxVisits:10});
  assert.equal(scan.terms.length,1);
  assert.equal(scan.visited,4);
  assert(!scan.truncated);
});
test('interned authorization data restores shared aliases for both path directions', () => {
  const packed = () => ({version:1,encoding:'interned-v1',conditions:[perm('edit'),{op:'all',args:[0]}],
    evidenceItems:[{path:'app.py',line:4,detail:'permission guard'}],evidenceSets:[[0]],
    roles:[role('editor',['edit'],{evidence:0})],entries:[entry(0,0,1,{evidence:0})],
    edges:[edge(0,1,1,{evidence:0})],regions:{0:[{start:1,end:20,condition:0,evidence:0}]}});
  const restored = A.unpack(packed());
  assert.equal(restored.encoding,undefined);
  assert.strictEqual(restored.entries[0].requirement,restored.edges[0].requirement);
  assert.strictEqual(restored.entries[0].requirement.args[0],restored.regions[0][0].condition);
  assert.strictEqual(restored.roles[0].evidence,restored.edges[0].evidence);
  assert.equal(endPaths(A.forward(packed(),['editor'],{target:1}),1)[0].status,'allowed');
  assert.equal(A.backward(packed(),1,['editor']).paths[0].status,'allowed');
  const invalid = packed(); invalid.conditions[1].args[0] = 1;
  assert.throws(() => A.unpack(invalid),/child condition reference/);
  const missing = packed(); missing.entries[0].evidence = 5;
  assert.throws(() => A.unpack(missing),/evidence set reference/);
});
test('viewer startup releases JSON and reports malformed payloads instead of staying blank', () => {
  const template = fs.readFileSync(path.join(__dirname,'../viewer/template.html'),'utf8');
  const script = template.match(/<script>([\s\S]*?)<\/script>/)[1].replace('/*__AUTH_ENGINE__*/',fs.readFileSync(path.join(__dirname,'../viewer/authorization.js'),'utf8'));
  for (const payload of ['{broken',JSON.stringify({auth:{encoding:'interned-v1',conditions:[],evidenceItems:[],evidenceSets:[],entries:[{requirement:0}]}})]){
    const data = {textContent:payload}, main = {textContent:''};
    vm.runInNewContext(script,{document:{getElementById:id => id === 'data' ? data : main}},{timeout:2000});
    assert.match(main.textContent,/This map could not be loaded/);
    assert.equal(data.textContent,'');
  }
});
test('analysis notices group repeated reasons without losing original locations or messages', () => {
  const messages = Array.from({length:2000}, (_, i) => 'Authorization coverage incomplete in app/controllers/file ' + i + '.php: Unsupported alternative authorization branch syntax');
  messages.push('Authorization evidence abbreviated in app/handler.php:42; access conditions are retained.',
    'Authorization evidence abbreviated in C:\\project\\handler.php:9; access conditions are retained.',
    'An unfamiliar limitation: preserve this exact detail.');
  const groups = A.noticeGroups(messages), gaps = groups.find(c => c.id === 'gaps'), evidence = groups.find(c => c.id === 'evidence');
  assert.equal(gaps.count,2000);
  assert.equal(gaps.groups.length,1);
  assert.equal(gaps.groups[0].items[1999].path,'app/controllers/file 1999.php');
  assert.deepEqual(evidence.groups[0].items.map(r => [r.path,r.line]),[['app/handler.php',42],['C:\\project\\handler.php',9]]);
  assert.deepEqual(groups.flatMap(c => c.groups.flatMap(g => g.items.map(r => r.message))).sort(),messages.slice().sort());
  assert.equal(groups.find(c => c.id === 'other').count,1);
});
test('runtime assumptions, parser gaps, scan limits and evidence shortening stay distinct', () => {
  const messages = [
    'symfony: Symfony custom voters and dynamic access expressions remain unresolved unless their requirements are explicit.',
    'wordpress: WordPress meta capabilities remain object-dependent; role defaults do not resolve map_meta_cap filters or deployed user overrides.',
    'symfony: Dynamic or unsupported Symfony role hierarchy: config/security.yml',
    'drupal: Unsupported role configuration: config/user.role.editor.yml',
    'moodle: Dynamic Moodle capability archetypes: db/access.php',
    'drupal: Role declarations skipped oversized file: config/large.yml',
    'drupal: Role declaration scan reached its retained-source budget; additional declarations are unknown.',
    'Authorization coverage incomplete in src/large.php: Authorization token limit reached',
    'Authorization analysis limit in src/deep.php:12',
    'Role catalogue exceeded 10,000 entries; results are incomplete.',
    'Authorization graph edge limit reached; paths are incomplete.',
    'Authorization guard analysis skipped: 120001 function and file bodies exceed the 120000-body budget.',
    'Authorization evidence abbreviated in app/handler.php:42; access conditions are retained.',
    'Role paths are static candidates under the selected role facts. Missing paths do not prove inaccessibility; call reachability does not prove control of sink arguments.',
  ];
  const grouped = A.noticeGroups(messages);
  assert.deepEqual(Object.fromEntries(grouped.map(c => [c.id,c.count])),{runtime:2,gaps:3,limits:7,evidence:1,interpretation:1});
  assert.equal(grouped.find(c => c.id === 'limits').groups.find(g => g.label === 'Authorization analysis limit reached').items[0].line,12);
  assert.equal(grouped.find(c => c.id === 'limits').groups.find(g => g.label.startsWith('Authorization guard analysis skipped:')).items[0].line,null);
  assert.equal(grouped.find(c => c.id === 'gaps').groups[0].items[0].path,'config/security.yml');
  assert.deepEqual(A.noticeGroups([]),[]);
});
console.log(count + ' authorization search tests passed');
