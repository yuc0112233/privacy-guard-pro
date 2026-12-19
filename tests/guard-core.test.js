const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const Core=require('../guard-core.js');

test('accepts ordinary HTTPS URL without risk flags',()=>{
 const r=Core.analyzeUrl('https://example.com/');
 assert.equal(r.valid,true);assert.equal(r.host,'example.com');assert.equal(r.score,0);
});
test('adds warning for plain HTTP',()=>{
 const r=Core.analyzeUrl('http://example.com/');
 assert.ok(r.flags.some(x=>x.includes('不是 HTTPS')));
});
test('detects suspicious host keywords',()=>{
 const r=Core.analyzeUrl('https://secure-login-example.com');
 assert.ok(r.flags.some(x=>x.includes('誘導字詞')));
});
test('flags credentials embedded in authority',()=>{
 const r=Core.analyzeUrl('https://user:pass@example.com/');
 assert.ok(r.flags.some(x=>x.includes('帳號或密碼')));
});
test('does not flag at-sign in query as embedded credentials',()=>{
 const r=Core.analyzeUrl('https://example.com/search?q=user@example.com');
 assert.equal(r.flags.some(x=>x.includes('帳號或密碼')),false);
});
test('flags internationalized/punycode host for manual review',()=>{
 const r=Core.analyzeUrl('https://xn--pple-43d.com/');
 assert.ok(r.flags.some(x=>x.includes('國際化編碼')));
});
test('flags IPv4 literal host',()=>{
 const r=Core.analyzeUrl('https://192.0.2.10/');
 assert.ok(r.flags.some(x=>x.includes('IPv4')));
});
test('flags non-default port',()=>{
 const r=Core.analyzeUrl('https://example.com:8443/');
 assert.ok(r.flags.some(x=>x.includes('連接埠')));
});
test('rejects unsupported schemes',()=>{
 assert.equal(Core.analyzeUrl('javascript:alert(1)').valid,false);
});
test('rejects empty, non-string and overlong input safely',()=>{
 assert.equal(Core.analyzeUrl('').valid,false);
 assert.equal(Core.analyzeUrl(null).valid,false);
 assert.equal(Core.analyzeUrl('a'.repeat(2049)).valid,false);
});
test('domain normalization rejects path, port, credentials and malformed labels',()=>{
 assert.equal(Core.normalizeDomain('example.com'),'example.com');
 assert.equal(Core.normalizeDomain('https://example.com/'),'example.com');
 for(const v of ['example.com/path','example.com:8080','user@example.com','-bad.example','bad..example','example.com?x=1','']) assert.equal(Core.normalizeDomain(v),null,v);
});
test('domain matching enforces label boundary',()=>{
 assert.equal(Core.domainMatches('sub.example.com','example.com'),true);
 assert.equal(Core.domainMatches('example.com','example.com'),true);
 assert.equal(Core.domainMatches('notexample.com','example.com'),false);
});
test('blocker JSON has valid top-level schema and supported actions',()=>{
 const rules=JSON.parse(fs.readFileSync(path.join(__dirname,'../ios/ContentBlocker/blocker-list.json'),'utf8'));
 assert.ok(Array.isArray(rules)&&rules.length>0);
 for(const rule of rules){
  assert.equal(typeof rule.trigger['url-filter'],'string');
  assert.ok(Array.isArray(rule.trigger['if-domain']));
  assert.ok(['block','block-cookies','ignore-previous-rules','css-display-none','make-https'].includes(rule.action.type));
  for(const d of rule.trigger['if-domain']) assert.match(d,/^\*[a-z0-9.-]+$/);
 }
});
test('PWA loads core before guard and caches every local script for offline use',()=>{
 const html=fs.readFileSync(path.join(__dirname,'../index.html'),'utf8');
 const sw=fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8');
 assert.ok(html.indexOf('guard-core.js')<html.indexOf('guard.js'));
 assert.match(sw,/\.\/guard-core\.js/);assert.match(sw,/\.\/guard\.js/);
});
test('all JavaScript files and inline page script parse',()=>{
 for(const file of ['../guard-core.js','../guard.js','../sw.js']) new vm.Script(fs.readFileSync(path.join(__dirname,file),'utf8'),{filename:file});
 const html=fs.readFileSync(path.join(__dirname,'../index.html'),'utf8');
 const scripts=[...html.matchAll(/<script(?:\\s[^>]*)?>([\\s\\S]*?)<\\/script>/gi)].map(m=>m[1]).filter(s=>s.trim());
 for(let i=0;i<scripts.length;i++) new vm.Script(scripts[i],{filename:'index-inline-'+i+'.js'});
});
