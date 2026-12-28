/* Authorization graph regressions, using the exact engine embedded in the viewer. */
'use strict';
const assert = require('node:assert/strict');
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
console.log(count + ' authorization search tests passed');
