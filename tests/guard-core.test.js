const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const Core=require('../guard-core.js');

function mockStreamBody(value){
 const bytes=new TextEncoder().encode(value);let sent=false;
 return {getReader(){return {
  read:async()=>{if(sent)return {done:true};sent=true;return {done:false,value:bytes};},
  cancel:async()=>{sent=true;}
 };}};
}

test('accepts ordinary HTTPS URL without risk flags',()=>{
 const r=Core.analyzeUrl('https://example.com/');
 assert.equal(r.valid,true);assert.equal(r.host,'example.com');assert.equal(r.score,0);
});
test('adds warning for plain HTTP',()=>assert.ok(Core.analyzeUrl('http://example.com/').flags.some(x=>x.includes('不是 HTTPS'))));
test('detects suspicious host keywords',()=>assert.ok(Core.analyzeUrl('https://secure-login-example.com').flags.some(x=>x.includes('誘導字詞'))));
test('flags credentials embedded in authority',()=>assert.ok(Core.analyzeUrl('https://user:pass@example.com/').flags.some(x=>x.includes('帳號或密碼'))));
test('does not flag at-sign in query as embedded credentials',()=>assert.equal(Core.analyzeUrl('https://example.com/search?q=user@example.com').flags.some(x=>x.includes('帳號或密碼')),false));
test('flags internationalized/punycode host for manual review',()=>assert.ok(Core.analyzeUrl('https://xn--pple-43d.com/').flags.some(x=>x.includes('國際化編碼'))));
test('flags IPv4 literal host',()=>assert.ok(Core.analyzeUrl('https://192.0.2.10/').flags.some(x=>x.includes('IPv4'))));
test('flags IPv6 literal host',()=>assert.ok(Core.analyzeUrl('https://[2001:db8::1]/').flags.some(x=>x.includes('IPv6'))));
test('flags non-default port',()=>assert.ok(Core.analyzeUrl('https://example.com:8443/').flags.some(x=>x.includes('連接埠'))));
test('rejects unsupported schemes',()=>assert.equal(Core.analyzeUrl('javascript:alert(1)').valid,false));
test('rejects empty, non-string and overlong input safely',()=>{
 assert.equal(Core.analyzeUrl('').valid,false);assert.equal(Core.analyzeUrl(null).valid,false);assert.equal(Core.analyzeUrl('a'.repeat(2049)).valid,false);
});
test('normalizes plain and full HTTPS domains but rejects paths, ports and malformed labels',()=>{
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
 const rules=JSON.parse(fs.readFileSync(path.join(__dirname,'../ios/SafariContentBlocker/blocker-list.json'),'utf8'));
 assert.ok(Array.isArray(rules)&&rules.length>0);
 for(const rule of rules){
  assert.equal(typeof rule.trigger['url-filter'],'string');
  assert.ok(['block','block-cookies','ignore-previous-rules','css-display-none','make-https'].includes(rule.action.type));
  assert.ok(!('if-domain' in rule.trigger),'if-domain filters the page domain, not the requested tracker host');
  assert.ok(Array.isArray(rule.trigger['load-type']));
  assert.ok(Array.isArray(rule.trigger['resource-type']));
 }
});
test('tracker rules target exact tracker hosts and only third-party non-document resources',()=>{
 const rules=JSON.parse(fs.readFileSync(path.join(__dirname,'../ios/SafariContentBlocker/blocker-list.json'),'utf8'));
 const allowed=new Set(['script','image','raw','ping','fetch','websocket','other']);
 assert.equal(rules.length,12);
 for(const rule of rules){
  assert.deepEqual(rule.trigger['load-type'],['third-party']);
  assert.ok(rule.trigger['resource-type'].length>0);
  assert.ok(rule.trigger['resource-type'].every(type=>allowed.has(type)));
  assert.ok(!rule.trigger['resource-type'].some(type=>['document','top-document','child-document','popup'].includes(type)));
  assert.ok(rule.trigger['url-filter'].startsWith('^https?://'));
  assert.ok(rule.trigger['url-filter'].includes('\\.'),'domain dots must be escaped');
  assert.equal(rule.action.type,'block');
 }
 assert.ok(!rules.some(rule=>rule.trigger['url-filter'].includes('googletagmanager')),'tag-management infrastructure is excluded from the default block list to reduce breakage');
});
test('PWA loads core before guard and caches every local script for offline use',()=>{
 const html=fs.readFileSync(path.join(__dirname,'../index.html'),'utf8');
 const sw=fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8');
 assert.ok(html.indexOf('guard-core.js')<html.indexOf('threat-intel.js'));
 assert.ok(html.indexOf('threat-intel.js')<html.indexOf('guard.js'));
 assert.ok(sw.includes("'guard-core.js'"));assert.ok(sw.includes("'guard.js'"));
});
test('all JavaScript files parse and application logic is externalized',()=>{
 for(const file of ['../guard-core.js','../threat-intel.js','../guard.js','../sw.js','../app.js']) new vm.Script(fs.readFileSync(path.join(__dirname,file),'utf8'),{filename:file});
 const html=fs.readFileSync(path.join(__dirname,'../index.html'),'utf8');
 const sw=fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8');
 assert.ok(html.includes('<script src="./app.js" defer></script>'));
 assert.ok(!html.includes('<script>'),'inline JavaScript should not bypass the script CSP');
 assert.ok(html.includes("script-src 'self'"));
 assert.ok(html.includes('href="./style.css"'));
 assert.ok(!html.includes('style="'));
 assert.ok(!html.includes('<style>'));
 const css=fs.readFileSync(path.join(__dirname,'../style.css'),'utf8');
 assert.ok(css.includes('.hero-title'));
 assert.ok(sw.includes("'style.css'"));
 assert.ok(sw.includes("'app.js'"));
 const advanced=fs.readFileSync(path.join(__dirname,'../guard.js'),'utf8');
 assert.ok(!advanced.includes('style=\\"'));
 assert.ok(advanced.includes('guard-subtitle'));
 assert.ok(advanced.includes('guard-history'));
 assert.ok(html.includes('已檢查項目'));
 const app=fs.readFileSync(path.join(__dirname,'../app.js'),'utf8');
 assert.ok(!app.includes("+'\\\\n'+"),'URL analysis must use a real newline escape, not a literal backslash-n');
});

test('native Safari extension scaffold has matching principal class and rule resource',()=>{
 const handler=fs.readFileSync(path.join(__dirname,'../ios/SafariContentBlocker/ActionRequestHandler.swift'),'utf8');
 const plist=fs.readFileSync(path.join(__dirname,'../ios/SafariContentBlocker/Info.plist.example'),'utf8');
 const app=fs.readFileSync(path.join(__dirname,'../ios/App/ContentBlockerController.swift'),'utf8');
 assert.ok(handler.includes('class ActionRequestHandler'));
 assert.ok(handler.includes('forResource: "blocker-list"'));
 assert.ok(plist.includes('com.apple.Safari.content-blocker'));
 assert.ok(plist.includes('$(PRODUCT_MODULE_NAME).ActionRequestHandler'));
 assert.ok(app.includes('SFContentBlockerManager.reloadContentBlocker'));
 assert.ok(app.includes('SFContentBlockerManager.getStateOfContentBlocker'));
});

test('guard storage applies bounded list and history limits',()=>{
 const guard=fs.readFileSync(path.join(__dirname,'../guard.js'),'utf8');
 assert.ok(guard.includes('.slice(0,200)'));
 assert.ok(guard.includes('.slice(0,30)'));
 assert.ok(guard.includes('最多 200 筆'));
});

test('XcodeGen project defines app, embedded Safari extension and matching bundle IDs',()=>{
 const spec=fs.readFileSync(path.join(__dirname,'../ios/project.yml'),'utf8');
 assert.ok(spec.includes('type: application'));
 assert.ok(spec.includes('type: app-extension'));
 assert.ok(spec.includes('embed: true'));
 assert.ok(spec.includes('path: SafariContentBlocker/blocker-list.json'));
 assert.ok(spec.includes('NSExtensionPointIdentifier: com.apple.Safari.content-blocker'));
 assert.ok(spec.includes('NSExtensionPrincipalClass: $(PRODUCT_MODULE_NAME).ActionRequestHandler'));
 assert.ok(spec.includes('GENERATE_INFOPLIST_FILE: YES'));
 assert.ok(spec.includes('buildPhase: resources'));
 assert.ok(spec.includes('CFBundleVersion: "1"'));
 assert.ok(spec.includes('CFBundleShortVersionString: "0.3.1"'));
 assert.ok(spec.includes('path: App/Info.plist'));
 assert.ok(spec.includes('PRODUCT_BUNDLE_IDENTIFIER: com.yuc0112233.privacyguardpro.SafariContentBlocker'));
 const app=fs.readFileSync(path.join(__dirname,'../ios/App/PrivacyGuardProApp.swift'),'utf8');
 const appInfo=fs.readFileSync(path.join(__dirname,'../ios/App/Info.plist'),'utf8');
 assert.ok(appInfo.includes('CFBundleDisplayName'));
 const controller=fs.readFileSync(path.join(__dirname,'../ios/App/ContentBlockerController.swift'),'utf8');
 assert.ok(controller.includes('appIdentifier + ".SafariContentBlocker"'));
 assert.ok(app.includes('state.isEnabled'));
});

test('optional DNS source is isolated from the free native app target',()=>{
 const dns=fs.readFileSync(path.join(__dirname,'../ios/OptionalDNS/DNSProtectionController.swift'),'utf8');
 const app=fs.readFileSync(path.join(__dirname,'../ios/App/PrivacyGuardProApp.swift'),'utf8');
 const ent=fs.readFileSync(path.join(__dirname,'../ios/OptionalDNS/PrivacyGuardPro.entitlements.example'),'utf8');
 const project=fs.readFileSync(path.join(__dirname,'../ios/project.yml'),'utf8');
 assert.ok(dns.includes('https://security.cloudflare-dns.com/dns-query'));
 assert.ok(dns.includes('"1.1.1.2", "1.0.0.2"'));
 assert.ok(dns.includes('saveToPreferences'));
 assert.ok(dns.includes('removeFromPreferences'));
 assert.ok(!project.includes('CODE_SIGN_ENTITLEMENTS'));
 assert.ok(!project.includes('com.example'));
 assert.ok(!app.includes('安裝 Cloudflare 惡意網域 DNS 設定'));
 assert.ok(project.includes('PRODUCT_BUNDLE_IDENTIFIER: com.yuc0112233.privacyguardpro.SafariContentBlocker'));
 assert.ok(project.includes('PrivacyGuardProOptionalDNS:'));
 assert.ok(project.includes('type: framework'));
 const appTarget=project.split('  PrivacyGuardPro:')[1].split('  PrivacyGuardProSafariContentBlocker:')[0];
 assert.ok(!appTarget.includes('PrivacyGuardProOptionalDNS'),'optional DNS framework must not be embedded in the free host app');
});

test('service worker caches only allowlisted static assets and respects sensitive cache directives',()=>{
 const sw=fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8');
 assert.ok(sw.includes('const STATIC_FILES = ['));
 assert.ok(sw.includes('STATIC_PATHS.has(url.pathname)'));
 assert.ok(sw.includes("['no-store', 'no-cache', 'private', 'must-revalidate', 'proxy-revalidate']"));
 assert.ok(sw.includes("fetch(url, { cache: 'reload' })"));
 assert.ok(!sw.includes('cache.addAll('),'precache must pass through the same cache policy');
 assert.ok(sw.includes("directives.includes('max-age=0')"));
 assert.ok(sw.includes("vary.includes('*')"));
 assert.ok(sw.includes("request.method !== 'GET'"));
 assert.ok(sw.includes("url.origin !== BASE_URL.origin"));
 assert.ok(!sw.includes('cache.put(request, copy)'),'arbitrary same-origin requests must not be cached');
});
test('PWA declares a restrictive CSP and suppresses referrer disclosure',()=>{
 const html=fs.readFileSync(path.join(__dirname,'../index.html'),'utf8');
 assert.ok(html.includes('<meta name="referrer" content="no-referrer">'));
 for(const directive of ["object-src 'none'","base-uri 'none'","form-action 'none'","frame-src 'none'","worker-src 'self'","upgrade-insecure-requests"]) assert.ok(html.includes(directive),directive);
});

test('URL parser reports the actual destination host when userinfo imitates a trusted brand',()=>{
 const result=Core.analyzeUrl('https://paypal.com@evil.example/login');
 assert.equal(result.valid,true);
 assert.equal(result.host,'evil.example');
 assert.ok(result.flags.some(flag=>flag.includes('帳號或密碼')));
});
test('URL parser canonicalizes host case and trailing dot without changing the destination',()=>{
 const result=Core.analyzeUrl('HTTPS://Example.COM./');
 assert.equal(result.valid,true);
 assert.equal(result.host,'example.com');
});
test('CI workflow follows least privilege and immutable action references',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/quality.yml'),'utf8');
 assert.ok(workflow.includes('permissions:\n  contents: read'));
 const checkout=workflow.split('\n').filter(line=>line.includes('uses: actions/checkout@'));
 const setupNode=workflow.split('\n').filter(line=>line.includes('uses: actions/setup-node@'));
 assert.equal(checkout.length,2);
 assert.ok(checkout.every(line=>/@[a-f0-9]{40}/.test(line)));
 assert.equal(setupNode.length,1);
 assert.ok(/@[a-f0-9]{40}/.test(setupNode[0]));
 assert.equal((workflow.match(/persist-credentials: false/g)||[]).length,2);
 assert.ok(workflow.includes('fetch-depth: 0'));
 assert.ok(!workflow.includes('pull_request_target'));
});

test('public IP lookup limits and validates untrusted third-party responses',()=>{
 const app=fs.readFileSync(path.join(__dirname,'../app.js'),'utf8');
 assert.ok(app.includes('credentials:\'omit\''));
 assert.ok(app.includes('referrerPolicy:\'no-referrer\''));
 assert.ok(app.includes('redirect:\'error\''));
 assert.ok(app.includes('body.length>2048'));
 assert.ok(app.includes('isValidIp(ip)'));
 assert.ok(app.includes('parsed.hostname.startsWith(\'[\')'));
});


test('clear-data action only removes Privacy Guard Pro storage and never clears origin-wide data',()=>{
 const app=fs.readFileSync(path.join(__dirname,'../app.js'),'utf8');
 assert.ok(app.includes("localStorage.removeItem('pgp_guard_state_v021')"));
 assert.ok(!app.includes('localStorage.clear()'));
 assert.ok(!app.includes('document.cookie='));
 assert.ok(app.includes('其他網站的儲存資料及 Cookie 不會被修改'));
 assert.ok(app.includes("localStorage.getItem('pgp_guard_state_v021')"));
});

test('security policy and dependency automation are present',()=>{
 const policy=fs.readFileSync(path.join(__dirname,'../SECURITY.md'),'utf8');
 const dependabot=fs.readFileSync(path.join(__dirname,'../.github/dependabot.yml'),'utf8');
 const codeql=fs.readFileSync(path.join(__dirname,'../.github/workflows/codeql.yml'),'utf8');
 assert.ok(policy.includes('Reporting a vulnerability'));
 assert.ok(dependabot.includes('package-ecosystem: github-actions'));
 assert.ok(dependabot.includes('schedule:'));
 assert.ok(codeql.includes('security-events: write'));
 assert.ok(codeql.includes('github/codeql-action/init@819595899d1cfe1cc8699600736abce75d59edb3'));
 assert.ok(codeql.includes('github/codeql-action/analyze@819595899d1cfe1cc8699600736abce75d59edb3'));
 assert.ok(codeql.includes('languages: javascript-typescript, python, actions'));
 assert.ok(codeql.includes('languages: swift'));
 assert.ok(codeql.includes('build-mode: manual'));
 assert.ok(codeql.includes('-scheme PrivacyGuardPro'));
 assert.ok(codeql.includes('-scheme PrivacyGuardProOptionalDNS'));
});



test('165 threat intelligence matches official listed domains locally and never sends the queried URL externally',async()=>{
 const source=fs.readFileSync(path.join(__dirname,'../threat-intel.js'),'utf8');
 const feed={schemaVersion:1,source:'Taiwan Police 165',datasetId:'176455',generatedAt:new Date().toISOString(),sourceUpdatedAt:'2026-12-17',entryCount:2,domains:['bad.example','xn--e1afmkfd.xn--p1ai']};
 const calls=[];
 const context={window:{},document:{baseURI:'https://example.test/privacy-guard-pro/'},URL,Map,Set,Date,Number,Uint8Array,TextDecoder,fetch:async(url,options)=>{calls.push({url,options});const body=JSON.stringify(feed);return {ok:true,headers:{get:()=>String(body.length)},body:mockStreamBody(body)};}};
 vm.runInNewContext(source,context);
 const api=context.window.PrivacyGuardThreats;
 const hit=await api.lookup('https://sub.bad.example/login');
 assert.equal(hit.status,'match');assert.equal(hit.domain,'bad.example');assert.equal(hit.sourceUpdatedAt,'2026-12-17');
 assert.equal(calls.length,1);assert.equal(calls[0].url,'https://example.test/privacy-guard-pro/threat-feed.json');
 assert.equal(calls[0].options.cache,'no-store');assert.equal(calls[0].options.credentials,'same-origin');assert.equal(calls[0].options.referrerPolicy,'no-referrer');assert.equal(calls[0].options.redirect,'error');
 assert.equal(calls[0].url.includes('bad.example'),false);
 assert.equal((await api.lookup('https://good.example/')).status,'no_match');
 assert.equal(calls.length,1,'feed is reused from memory');
});

test('165 threat intelligence rejects malformed, empty and oversized feed data without declaring URLs safe',async()=>{
 const source=fs.readFileSync(path.join(__dirname,'../threat-intel.js'),'utf8');
 for(const payload of [{schemaVersion:1,source:'Taiwan Police 165',datasetId:'176455',generatedAt:new Date().toISOString(),entryCount:0,domains:[]},'oversized']){
  const body=JSON.stringify(payload);const context={window:{},document:{baseURI:'https://example.test/'},URL,Map,Set,Date,Number,Uint8Array,TextDecoder,fetch:async()=>({ok:true,headers:{get:()=>payload==='oversized'?String(21*1024*1024):String(body.length)},body:mockStreamBody(body)})};
  vm.runInNewContext(source,context);
  const result=await context.window.PrivacyGuardThreats.lookup('https://example.com/');
  assert.equal(result.status,'unavailable');
 }
});

test('165 feed automation uses official dataset metadata, validates bounded CSV records and requires no API key',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 const updater=fs.readFileSync(path.join(__dirname,'../scripts/update_165_feed.py'),'utf8');
 const sw=fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8');
 const html=fs.readFileSync(path.join(__dirname,'../index.html'),'utf8');
 assert.ok(updater.includes('DATASET_ID = "176455"'));
 assert.ok(updater.includes('https://data.gov.tw/api/v2/rest/dataset/'));
 assert.ok(updater.includes('resourceDownloadUrl'));
 assert.ok(updater.includes('網域'));
 assert.ok(updater.includes('32 * 1024 * 1024'));
 assert.ok(updater.includes('500000'));
 assert.ok(updater.includes('Government Open Data License v1.0'));
 assert.ok(!updater.toLowerCase().includes('phishtank'));
 assert.ok(workflow.includes('python3 scripts/update_165_feed.py'));
 assert.ok(!workflow.includes('deploy-pages:'),'the feed workflow must not duplicate the repository Pages deployment');
 assert.ok(!workflow.includes('pages: write'));
 assert.ok(!workflow.includes('actions/deploy-pages@'));
 assert.ok(!sw.includes("'threat-feed.json'"),'live feed is not cached indefinitely');
 assert.ok(html.includes('警政署 165 官方涉詐網域清單'));
});

test('threat intelligence refuses stale feeds instead of treating old data as clean',async()=>{
 const source=fs.readFileSync(path.join(__dirname,'../threat-intel.js'),'utf8');
 const feed={schemaVersion:1,source:'Taiwan Police 165',datasetId:'176455',generatedAt:new Date(Date.now()-96*60*60*1000).toISOString(),entryCount:1,domains:['bad.example']};
 const body=JSON.stringify(feed);const context={window:{},document:{baseURI:'https://example.test/'},URL,Map,Set,Date,Number,Uint8Array,TextDecoder,fetch:async()=>({ok:true,headers:{get:()=>String(body.length)},body:mockStreamBody(body)})};
 vm.runInNewContext(source,context);
 const result=await context.window.PrivacyGuardThreats.lookup('https://example.com/');
 assert.equal(result.status,'unavailable');assert.ok(result.reason.includes('72 小時'));
});

test('PWA exposes a one-tap mobile scan with honest scope and six live checks',()=>{
 const html=fs.readFileSync(path.join(__dirname,'../index.html'),'utf8');
 const app=fs.readFileSync(path.join(__dirname,'../app.js'),'utf8');
 const css=fs.readFileSync(path.join(__dirname,'../style.css'),'utf8');
 const sw=fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8');
 assert.ok(html.includes('id="scanNow"'));
 assert.ok(html.includes('手機安全快速掃描'));
 assert.ok(html.includes('不會掃描其他 App、iPhone 系統檔案'));
 assert.ok(app.includes('async function runQuickScan()'));
 for(const label of ['安全連線','本機儲存空間','離線防護元件','165 官方涉詐清單','網址結構分析','網路連線狀態']) assert.ok(app.includes(label),label);
 assert.ok(css.includes('.scan-button'));
 assert.ok(sw.includes('privacy-guard-pro-v031'));
});

test('quick scan analyzes only the user-entered destination and does not label the app homepage as the scanned site',()=>{
 const app=fs.readFileSync(path.join(__dirname,'../app.js'),'utf8');
 const html=fs.readFileSync(path.join(__dirname,'../index.html'),'utf8');
 assert.ok(html.includes('id="scanTargetUrl"'));
 assert.ok(html.includes('留空時仍會檢查隱私盾本身'));
 assert.ok(app.includes("const targetRaw=targetField?targetField.value.trim():''"));
 assert.ok(app.includes("window.PrivacyGuardThreats.lookup(targetUrl)"));
 assert.ok(app.includes("const urlResult=targetUrl?targetResult:null"));
 assert.ok(!app.includes("window.PrivacyGuardThreats.lookup(location.href)"));
});


function makeThreatHarness(responseFactory){
 const calls=[];
 const context={
  window:{},
  document:{baseURI:'https://example.test/privacy-guard-pro/'},
  URL,Map,Set,Date,Number,Uint8Array,TextDecoder,
  fetch:async(url,options)=>{calls.push({url,options});return responseFactory();}
 };
 vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../threat-intel.js'),'utf8'),context);
 return {api:context.window.PrivacyGuardThreats,calls};
}
function validThreatFeed(overrides={}){
 return {schemaVersion:1,source:'Taiwan Police 165',datasetId:'176455',generatedAt:new Date().toISOString(),sourceUpdatedAt:'2026-12-18',entryCount:1,domains:['bad.example'],...overrides};
}
function threatResponse(payload,status=200){
 const body=typeof payload==='string'?payload:JSON.stringify(payload);
 return {ok:status>=200&&status<300,status,headers:{get:(name)=>name==='Content-Length'?String(body.length):null},body:mockStreamBody(body)};
}

test('165 lookup rejects invalid and unsupported URLs before any network request',async()=>{
 const {api,calls}=makeThreatHarness(()=>threatResponse(validThreatFeed()));
 for(const value of ['', 'javascript:alert(1)', 'file:///etc/passwd', 'https://user:pass@example.com/']){
  assert.equal((await api.lookup(value)).status,'invalid',value);
 }
 assert.equal(calls.length,0,'invalid inputs must not fetch the threat feed');
});

test('165 lookup fails closed for wrong source identity, schema, count and future timestamps',async()=>{
 const badFeeds=[
  validThreatFeed({datasetId:'other'}),
  validThreatFeed({source:'untrusted source'}),
  validThreatFeed({schemaVersion:99}),
  validThreatFeed({entryCount:2}),
  validThreatFeed({generatedAt:new Date(Date.now()+10*60*1000).toISOString()})
 ];
 for(const feed of badFeeds){
  const {api}=makeThreatHarness(()=>threatResponse(feed));
  const result=await api.lookup('https://bad.example/');
  assert.equal(result.status,'unavailable');
 }
});

test('165 lookup handles malformed JSON and HTTP failures without declaring a clean result',async()=>{
 const responses=[
  threatResponse('{not-json'),
  threatResponse(validThreatFeed(),503)
 ];
 for(const response of responses){
  const {api}=makeThreatHarness(()=>response);
  assert.equal((await api.lookup('https://clean.example/')).status,'unavailable');
 }
});

test('165 lookup rejects a feed containing no valid domain entries',async()=>{
 const feed=validThreatFeed({domains:['not a domain','https://','',null],entryCount:4});
 const {api}=makeThreatHarness(()=>threatResponse(feed));
 const result=await api.lookup('https://clean.example/');
 assert.equal(result.status,'unavailable');
});

test('165 lookup deduplicates concurrent feed downloads and enforces domain label boundaries',async()=>{
 const feed=validThreatFeed({domains:['bad.example','bad.example'],entryCount:2});
 const {api,calls}=makeThreatHarness(()=>threatResponse(feed));
 const results=await Promise.all([
  api.lookup('https://sub.bad.example/login'),
  api.lookup('https://notbad.example/'),
  api.lookup('https://bad.example.evil.test/')
 ]);
 assert.equal(calls.length,1,'parallel lookups should share one feed request');
 assert.equal(results[0].status,'match');
 assert.equal(results[0].domain,'bad.example');
 assert.equal(results[1].status,'no_match');
 assert.equal(results[2].status,'no_match');
});


test('165 feed is fetched only from the app origin with no referrer, credentials policy and redirects rejected',async()=>{
 const {api,calls}=makeThreatHarness(()=>threatResponse(validThreatFeed()));
 assert.equal((await api.lookup('https://clean.example/')).status,'no_match');
 assert.equal(calls.length,1);
 assert.equal(calls[0].url,'https://example.test/privacy-guard-pro/threat-feed.json');
 assert.equal(calls[0].options.mode,'same-origin');
 assert.equal(calls[0].options.credentials,'same-origin');
 assert.equal(calls[0].options.referrerPolicy,'no-referrer');
 assert.equal(calls[0].options.redirect,'error');
 assert.equal(calls[0].options.cache,'no-store');
});

test('165 feed rejects oversized responses before parsing their contents',async()=>{
 const {api}=makeThreatHarness(()=>({
  ok:true,status:200,
  headers:{get:(name)=>name==='Content-Length'?'20971521':null},
  text:async()=>{throw new Error('oversized body should not be read');}
 }));
 const result=await api.lookup('https://clean.example/');
 assert.equal(result.status,'unavailable');
 assert.ok(result.reason.includes('大小限制'));
});

test('service worker never precaches or runtime-caches the dynamic 165 threat feed',()=>{
 const sw=fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8');
 const staticBlock=sw.match(/const STATIC_FILES = \[([\s\S]*?)\];/);
 assert.ok(staticBlock,'static precache list must exist');
 assert.ok(!staticBlock[1].includes('threat-feed.json'));
 assert.ok(sw.includes('STATIC_PATHS.has(url.pathname)'));
 assert.ok(!sw.includes("new URL('threat-feed.json'"));
});


test('service worker reads cached responses only from its own versioned cache',()=>{
 const sw=fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8');
 assert.ok(sw.includes('const cache = await caches.open(CACHE);'));
 assert.ok(sw.includes('await cache.match(INDEX_URL)'));
 assert.ok(sw.includes('await cache.match(url.href)'));
 assert.ok(!sw.includes('caches.match('),'global CacheStorage.match can read entries from unrelated caches');
});


test('stored scan history rejects oversized fields and out-of-range scores',()=>{
 const guard=fs.readFileSync(path.join(__dirname,'../guard.js'),'utf8');
 assert.ok(guard.includes("x.host.length<=253"));
 assert.ok(guard.includes("x.level.length<=100"));
 assert.ok(guard.includes("x.time.length<=40"));
 assert.ok(guard.includes('x.score>=0&&x.score<=100'));
});


test('165 feed workflow does not persist write credentials during untrusted data processing',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes('persist-credentials: false'));
 assert.ok(workflow.includes('GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}'));
 assert.ok(workflow.includes('git -c http.extraheader='));
});


test('165 feed workflow delegates site deployment to the repository Pages workflow',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes('group: privacy-guard-165-feed-v2'));
 assert.ok(!workflow.includes('deploy-pages:'));
 assert.ok(!workflow.includes('pages: write'));
});


test('165 feed automation rebases and retries when main changes during publication',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes('pull --rebase -X theirs origin main'));
 assert.ok(workflow.includes('for attempt in 1 2 3'));
 assert.ok(workflow.includes('Unable to publish the validated 165 feed after three attempts.'));
});


test('165 feed rejects URL-shaped, credentialed, wildcard, malformed and IP feed entries',async()=>{
 const invalidDomains=['https://bad.example/path','bad.example/path','user@bad.example','bad..example','127.0.0.1','bad.example:443','*.example.com',' bad.example'];
 for(const invalid of invalidDomains){
  const {api}=makeThreatHarness(()=>threatResponse(validThreatFeed({domains:['good.example',invalid],entryCount:2})));
  assert.equal((await api.lookup('https://clean.example/')).status,'unavailable',invalid);
 }
});

test('165 feed enforces its byte limit while streaming even when Content-Length is absent',async()=>{
 let cancelled=false;
 const {api}=makeThreatHarness(()=>({
  ok:true,status:200,
  headers:{get:()=>null},
  body:{getReader:()=>({
   read:async()=>({done:false,value:new Uint8Array(20*1024*1024+1)}),
   cancel:async()=>{cancelled=true;}
  })},
  text:async()=>{throw new Error('streaming response must not fall back to unbounded text()');}
 }));
 const result=await api.lookup('https://clean.example/');
 assert.equal(result.status,'unavailable');
 assert.ok(result.reason.includes('大小限制'));
 assert.equal(cancelled,true);
});

test('homepage privacy check output uses text nodes and never interpolates data into innerHTML',()=>{
 const app=fs.readFileSync(path.join(__dirname,'../app.js'),'utf8');
 assert.ok(app.includes('heading.textContent=item[0]'));
 assert.ok(app.includes('detail.textContent=item[3]'));
 assert.ok(app.includes('status.textContent=item[1]'));
 assert.ok(!app.includes('target.innerHTML=checks.map'));
});

test('165 workflow validates source and every redirect before making an outbound request',()=>{
 const updater=fs.readFileSync(path.join(__dirname,'../scripts/update_165_feed.py'),'utf8');
 assert.ok(updater.includes('def is_government_https(url):'));
 assert.ok(updater.includes('class GovernmentRedirectHandler'));
 assert.ok(updater.includes('if not is_government_https(newurl):'));
 assert.ok(updater.includes('if not is_government_https(url):'));
 assert.ok(updater.includes('safe_opener.open(request, timeout=45)'));
});


test('published 165 feed has a consistent sorted unique set of valid ASCII domains',()=>{
 const feed=JSON.parse(fs.readFileSync(path.join(__dirname,'../threat-feed.json'),'utf8'));
 assert.equal(feed.schemaVersion,1);
 assert.equal(feed.source,'Taiwan Police 165');
 assert.equal(feed.datasetId,'176455');
 assert.equal(feed.entryCount,feed.domains.length);
 assert.ok(feed.domains.length>0);
 assert.deepEqual(feed.domains,[...new Set(feed.domains)].sort());
 for(const host of feed.domains){
  assert.ok(typeof host==='string'&&host.length<=253&&host.includes('.'),String(host));
  assert.ok(host.split('.').every(label=>label.length>0&&label.length<=63&&/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)),String(host));
 }
});

test('Safari blocker rules are valid, third-party scoped and anchored to exact host boundaries',()=>{
 const rules=JSON.parse(fs.readFileSync(path.join(__dirname,'../ios/SafariContentBlocker/blocker-list.json'),'utf8'));
 assert.ok(Array.isArray(rules)&&rules.length>0);
 for(const rule of rules){
  assert.equal(rule.action.type,'block');
  assert.equal(rule.trigger['load-type'][0],'third-party');
  assert.ok(Array.isArray(rule.trigger['resource-type'])&&rule.trigger['resource-type'].length>0);
  const pattern=rule.trigger['url-filter'];
  assert.ok(pattern.startsWith('^https?://'));
  assert.ok(pattern.includes('([:/?#]|$)'));
  assert.doesNotThrow(()=>new RegExp(pattern));
  assert.ok(!pattern.includes('.*'));
 }
});

test('PWA CSP does not allow inline scripts, eval, wildcard sources or remote script hosts',()=>{
 const html=fs.readFileSync(path.join(__dirname,'../index.html'),'utf8');
 const match=html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)"/);
 assert.ok(match,'CSP meta tag must exist');
 const csp=match[1];
 assert.ok(csp.includes("default-src 'self'"));
 assert.ok(csp.includes("script-src 'self'"));
 assert.ok(!csp.includes("'unsafe-inline'"));
 assert.ok(!csp.includes("'unsafe-eval'"));
 assert.ok(!csp.includes('*'));
});


test('CI repeats regression tests three times and runs the security toolchain',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/quality.yml'),'utf8');
 assert.ok(workflow.includes('Run regression and configuration tests three times'));
 assert.ok(workflow.includes('for pass in 1 2 3'));
 assert.ok(workflow.includes('Compile 165 feed updater and run Python security tests'));
 assert.ok(workflow.includes('python3 -m py_compile scripts/update_165_feed.py'));
 assert.ok(workflow.includes("python3 -m unittest discover -s tests -p 'test_*.py'"));
 assert.ok(workflow.includes('Scan working tree and full Git history for exposed secrets with Gitleaks'));
 assert.ok(workflow.includes('github.com/zricethezav/gitleaks/v8@v8.26.0'));
 assert.ok(workflow.includes('go install github.com/zricethezav/gitleaks/v8@v8.26.0'));
 assert.ok(workflow.includes('gitleaks" dir --redact --report-format json'));
 assert.ok(workflow.includes('gitleaks" git --redact --report-format json'));
 assert.ok(workflow.includes('gitleaks-dir.json'));
 assert.ok(workflow.includes('gitleaks-git.json'));
 const gitleaks=fs.readFileSync(path.join(__dirname,'../.gitleaks.toml'),'utf8');
 assert.ok(gitleaks.includes('useDefault = true'));
 assert.ok(gitleaks.includes('id = "generic-api-key"'));
 assert.ok(gitleaks.includes('paths ='));
 assert.ok(gitleaks.includes('^threat-feed\\.json assert.ok(workflow.includes('github.com/rhysd/actionlint/cmd/actionlint@v1.7.7'));
 assert.ok(workflow.includes('actionlint" -color .github/workflows/*.yml'));
 assert.ok(workflow.includes('Launch host app in an iOS Simulator'));
 assert.ok(workflow.includes('xcrun simctl install'));
 assert.ok(workflow.includes('xcrun simctl launch "$DEVICE_ID" com.yuc0112233.privacyguardpro'));
 assert.ok(workflow.includes('-scheme PrivacyGuardProOptionalDNS'));
});


test('165 feed workflow cannot retrigger itself from its own feed commit',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes("paths:\n      - '.github/workflows/threat-feed.yml'"));
 assert.ok(workflow.includes('previous.get("sourceUpdatedAt") == source_modified'));
 assert.ok(workflow.includes('previous.get("domains") == output["domains"]'));
 assert.ok(workflow.includes('output["generatedAt"] = previous.get("generatedAt", now)'));
});


test('deployed smoke workflow runs after quality gates and on a daily schedule with no write permissions',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/deployed-smoke.yml'),'utf8');
 assert.ok(workflow.includes('workflows: ["Privacy Guard Pro quality gates"]'));
 assert.ok(workflow.includes('workflow_dispatch:'));
 assert.ok(workflow.includes("cron: '41 4 * * *'"));
 assert.ok(workflow.includes('permissions: {}'));
 assert.ok(workflow.includes('fetch("threat-feed.json")'));
 assert.ok(workflow.includes('72 * 60 * 60'));
 assert.ok(workflow.includes('privacy-guard-pro-v031'));
 assert.ok(!workflow.includes('secrets.'));
 assert.ok(!workflow.includes('uses:'));
});
));
 assert.ok(!gitleaks.includes('[[allowlists]]'),'do not create a global path allowlist');
 const updater=fs.readFileSync(path.join(__dirname,'../scripts/update_165_feed.py'),'utf8');
 assert.ok(!updater.includes('"resourceUrl": final_url'));
 assert.ok(workflow.includes('Validate GitHub Actions workflows with actionlint'));
 assert.ok(workflow.includes('github.com/rhysd/actionlint/cmd/actionlint@v1.7.7'));
 assert.ok(workflow.includes('actionlint" -color .github/workflows/*.yml'));
 assert.ok(workflow.includes('Launch host app in an iOS Simulator'));
 assert.ok(workflow.includes('xcrun simctl install'));
 assert.ok(workflow.includes('xcrun simctl launch "$DEVICE_ID" com.yuc0112233.privacyguardpro'));
 assert.ok(workflow.includes('-scheme PrivacyGuardProOptionalDNS'));
});


test('165 feed workflow cannot retrigger itself from its own feed commit',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes("paths:\n      - '.github/workflows/threat-feed.yml'"));
 assert.ok(workflow.includes('previous.get("sourceUpdatedAt") == source_modified'));
 assert.ok(workflow.includes('previous.get("domains") == output["domains"]'));
 assert.ok(workflow.includes('output["generatedAt"] = previous.get("generatedAt", now)'));
});


test('deployed smoke workflow runs after quality gates and on a daily schedule with no write permissions',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/deployed-smoke.yml'),'utf8');
 assert.ok(workflow.includes('workflows: ["Privacy Guard Pro quality gates"]'));
 assert.ok(workflow.includes('workflow_dispatch:'));
 assert.ok(workflow.includes("cron: '41 4 * * *'"));
 assert.ok(workflow.includes('permissions: {}'));
 assert.ok(workflow.includes('fetch("threat-feed.json")'));
 assert.ok(workflow.includes('72 * 60 * 60'));
 assert.ok(workflow.includes('privacy-guard-pro-v031'));
 assert.ok(!workflow.includes('secrets.'));
 assert.ok(!workflow.includes('uses:'));
});
'']"));
 assert.ok(gitleaks.includes('[[rules.allowlists]]'));
 assert.ok(!gitleaks.includes('[[allowlists]]'),'do not create a global path allowlist');
 const updater=fs.readFileSync(path.join(__dirname,'../scripts/update_165_feed.py'),'utf8');
 assert.ok(!updater.includes('"resourceUrl": final_url'));
 assert.ok(workflow.includes('Validate GitHub Actions workflows with actionlint'));
 assert.ok(workflow.includes('github.com/rhysd/actionlint/cmd/actionlint@v1.7.7'));
 assert.ok(workflow.includes('actionlint" -color .github/workflows/*.yml'));
 assert.ok(workflow.includes('Launch host app in an iOS Simulator'));
 assert.ok(workflow.includes('xcrun simctl install'));
 assert.ok(workflow.includes('xcrun simctl launch "$DEVICE_ID" com.yuc0112233.privacyguardpro'));
 assert.ok(workflow.includes('-scheme PrivacyGuardProOptionalDNS'));
});


test('165 feed workflow cannot retrigger itself from its own feed commit',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes("paths:\n      - '.github/workflows/threat-feed.yml'"));
 assert.ok(workflow.includes('previous.get("sourceUpdatedAt") == source_modified'));
 assert.ok(workflow.includes('previous.get("domains") == output["domains"]'));
 assert.ok(workflow.includes('output["generatedAt"] = previous.get("generatedAt", now)'));
});


test('deployed smoke workflow runs after quality gates and on a daily schedule with no write permissions',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/deployed-smoke.yml'),'utf8');
 assert.ok(workflow.includes('workflows: ["Privacy Guard Pro quality gates"]'));
 assert.ok(workflow.includes('workflow_dispatch:'));
 assert.ok(workflow.includes("cron: '41 4 * * *'"));
 assert.ok(workflow.includes('permissions: {}'));
 assert.ok(workflow.includes('fetch("threat-feed.json")'));
 assert.ok(workflow.includes('72 * 60 * 60'));
 assert.ok(workflow.includes('privacy-guard-pro-v031'));
 assert.ok(!workflow.includes('secrets.'));
 assert.ok(!workflow.includes('uses:'));
});
));
 assert.ok(!gitleaks.includes('[[allowlists]]'),'do not create a global path allowlist');
 const updater=fs.readFileSync(path.join(__dirname,'../scripts/update_165_feed.py'),'utf8');
 assert.ok(!updater.includes('"resourceUrl": final_url'));
 assert.ok(workflow.includes('Validate GitHub Actions workflows with actionlint'));
 assert.ok(workflow.includes('github.com/rhysd/actionlint/cmd/actionlint@v1.7.7'));
 assert.ok(workflow.includes('actionlint" -color .github/workflows/*.yml'));
 assert.ok(workflow.includes('Launch host app in an iOS Simulator'));
 assert.ok(workflow.includes('xcrun simctl install'));
 assert.ok(workflow.includes('xcrun simctl launch "$DEVICE_ID" com.yuc0112233.privacyguardpro'));
 assert.ok(workflow.includes('-scheme PrivacyGuardProOptionalDNS'));
});


test('165 feed workflow cannot retrigger itself from its own feed commit',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes("paths:\n      - '.github/workflows/threat-feed.yml'"));
 assert.ok(workflow.includes('previous.get("sourceUpdatedAt") == source_modified'));
 assert.ok(workflow.includes('previous.get("domains") == output["domains"]'));
 assert.ok(workflow.includes('output["generatedAt"] = previous.get("generatedAt", now)'));
});


test('deployed smoke workflow runs after quality gates and on a daily schedule with no write permissions',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/deployed-smoke.yml'),'utf8');
 assert.ok(workflow.includes('workflows: ["Privacy Guard Pro quality gates"]'));
 assert.ok(workflow.includes('workflow_dispatch:'));
 assert.ok(workflow.includes("cron: '41 4 * * *'"));
 assert.ok(workflow.includes('permissions: {}'));
 assert.ok(workflow.includes('fetch("threat-feed.json")'));
 assert.ok(workflow.includes('72 * 60 * 60'));
 assert.ok(workflow.includes('privacy-guard-pro-v031'));
 assert.ok(!workflow.includes('secrets.'));
 assert.ok(!workflow.includes('uses:'));
});
));
 assert.ok(!gitleaks.includes('[[allowlists]]'),'do not create a global path allowlist');
 const updater=fs.readFileSync(path.join(__dirname,'../scripts/update_165_feed.py'),'utf8');
 assert.ok(!updater.includes('"resourceUrl": final_url'));
 assert.ok(workflow.includes('github.com/rhysd/actionlint/cmd/actionlint@v1.7.7'));
 assert.ok(workflow.includes('actionlint" -color .github/workflows/*.yml'));
 assert.ok(workflow.includes('Launch host app in an iOS Simulator'));
 assert.ok(workflow.includes('xcrun simctl install'));
 assert.ok(workflow.includes('xcrun simctl launch "$DEVICE_ID" com.yuc0112233.privacyguardpro'));
 assert.ok(workflow.includes('-scheme PrivacyGuardProOptionalDNS'));
});


test('165 feed workflow cannot retrigger itself from its own feed commit',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes("paths:\n      - '.github/workflows/threat-feed.yml'"));
 assert.ok(workflow.includes('previous.get("sourceUpdatedAt") == source_modified'));
 assert.ok(workflow.includes('previous.get("domains") == output["domains"]'));
 assert.ok(workflow.includes('output["generatedAt"] = previous.get("generatedAt", now)'));
});


test('deployed smoke workflow runs after quality gates and on a daily schedule with no write permissions',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/deployed-smoke.yml'),'utf8');
 assert.ok(workflow.includes('workflows: ["Privacy Guard Pro quality gates"]'));
 assert.ok(workflow.includes('workflow_dispatch:'));
 assert.ok(workflow.includes("cron: '41 4 * * *'"));
 assert.ok(workflow.includes('permissions: {}'));
 assert.ok(workflow.includes('fetch("threat-feed.json")'));
 assert.ok(workflow.includes('72 * 60 * 60'));
 assert.ok(workflow.includes('privacy-guard-pro-v031'));
 assert.ok(!workflow.includes('secrets.'));
 assert.ok(!workflow.includes('uses:'));
});
));
 assert.ok(!gitleaks.includes('[[allowlists]]'),'do not create a global path allowlist');
 const updater=fs.readFileSync(path.join(__dirname,'../scripts/update_165_feed.py'),'utf8');
 assert.ok(!updater.includes('"resourceUrl": final_url'));
 assert.ok(workflow.includes('Validate GitHub Actions workflows with actionlint'));
 assert.ok(workflow.includes('github.com/rhysd/actionlint/cmd/actionlint@v1.7.7'));
 assert.ok(workflow.includes('actionlint" -color .github/workflows/*.yml'));
 assert.ok(workflow.includes('Launch host app in an iOS Simulator'));
 assert.ok(workflow.includes('xcrun simctl install'));
 assert.ok(workflow.includes('xcrun simctl launch "$DEVICE_ID" com.yuc0112233.privacyguardpro'));
 assert.ok(workflow.includes('-scheme PrivacyGuardProOptionalDNS'));
});


test('165 feed workflow cannot retrigger itself from its own feed commit',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes("paths:\n      - '.github/workflows/threat-feed.yml'"));
 assert.ok(workflow.includes('previous.get("sourceUpdatedAt") == source_modified'));
 assert.ok(workflow.includes('previous.get("domains") == output["domains"]'));
 assert.ok(workflow.includes('output["generatedAt"] = previous.get("generatedAt", now)'));
});


test('deployed smoke workflow runs after quality gates and on a daily schedule with no write permissions',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/deployed-smoke.yml'),'utf8');
 assert.ok(workflow.includes('workflows: ["Privacy Guard Pro quality gates"]'));
 assert.ok(workflow.includes('workflow_dispatch:'));
 assert.ok(workflow.includes("cron: '41 4 * * *'"));
 assert.ok(workflow.includes('permissions: {}'));
 assert.ok(workflow.includes('fetch("threat-feed.json")'));
 assert.ok(workflow.includes('72 * 60 * 60'));
 assert.ok(workflow.includes('privacy-guard-pro-v031'));
 assert.ok(!workflow.includes('secrets.'));
 assert.ok(!workflow.includes('uses:'));
});
'']"));
 assert.ok(gitleaks.includes('[[rules.allowlists]]'));
 assert.ok(!gitleaks.includes('[[allowlists]]'),'do not create a global path allowlist');
 const updater=fs.readFileSync(path.join(__dirname,'../scripts/update_165_feed.py'),'utf8');
 assert.ok(!updater.includes('"resourceUrl": final_url'));
 assert.ok(workflow.includes('Validate GitHub Actions workflows with actionlint'));
 assert.ok(workflow.includes('github.com/rhysd/actionlint/cmd/actionlint@v1.7.7'));
 assert.ok(workflow.includes('actionlint" -color .github/workflows/*.yml'));
 assert.ok(workflow.includes('Launch host app in an iOS Simulator'));
 assert.ok(workflow.includes('xcrun simctl install'));
 assert.ok(workflow.includes('xcrun simctl launch "$DEVICE_ID" com.yuc0112233.privacyguardpro'));
 assert.ok(workflow.includes('-scheme PrivacyGuardProOptionalDNS'));
});


test('165 feed workflow cannot retrigger itself from its own feed commit',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes("paths:\n      - '.github/workflows/threat-feed.yml'"));
 assert.ok(workflow.includes('previous.get("sourceUpdatedAt") == source_modified'));
 assert.ok(workflow.includes('previous.get("domains") == output["domains"]'));
 assert.ok(workflow.includes('output["generatedAt"] = previous.get("generatedAt", now)'));
});


test('deployed smoke workflow runs after quality gates and on a daily schedule with no write permissions',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/deployed-smoke.yml'),'utf8');
 assert.ok(workflow.includes('workflows: ["Privacy Guard Pro quality gates"]'));
 assert.ok(workflow.includes('workflow_dispatch:'));
 assert.ok(workflow.includes("cron: '41 4 * * *'"));
 assert.ok(workflow.includes('permissions: {}'));
 assert.ok(workflow.includes('fetch("threat-feed.json")'));
 assert.ok(workflow.includes('72 * 60 * 60'));
 assert.ok(workflow.includes('privacy-guard-pro-v031'));
 assert.ok(!workflow.includes('secrets.'));
 assert.ok(!workflow.includes('uses:'));
});
));
 assert.ok(!gitleaks.includes('[[allowlists]]'),'do not create a global path allowlist');
 const updater=fs.readFileSync(path.join(__dirname,'../scripts/update_165_feed.py'),'utf8');
 assert.ok(!updater.includes('"resourceUrl": final_url'));
 assert.ok(workflow.includes('Validate GitHub Actions workflows with actionlint'));
 assert.ok(workflow.includes('github.com/rhysd/actionlint/cmd/actionlint@v1.7.7'));
 assert.ok(workflow.includes('actionlint" -color .github/workflows/*.yml'));
 assert.ok(workflow.includes('Launch host app in an iOS Simulator'));
 assert.ok(workflow.includes('xcrun simctl install'));
 assert.ok(workflow.includes('xcrun simctl launch "$DEVICE_ID" com.yuc0112233.privacyguardpro'));
 assert.ok(workflow.includes('-scheme PrivacyGuardProOptionalDNS'));
});


test('165 feed workflow cannot retrigger itself from its own feed commit',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/threat-feed.yml'),'utf8');
 assert.ok(workflow.includes("paths:\n      - '.github/workflows/threat-feed.yml'"));
 assert.ok(workflow.includes('previous.get("sourceUpdatedAt") == source_modified'));
 assert.ok(workflow.includes('previous.get("domains") == output["domains"]'));
 assert.ok(workflow.includes('output["generatedAt"] = previous.get("generatedAt", now)'));
});


test('deployed smoke workflow runs after quality gates and on a daily schedule with no write permissions',()=>{
 const workflow=fs.readFileSync(path.join(__dirname,'../.github/workflows/deployed-smoke.yml'),'utf8');
 assert.ok(workflow.includes('workflows: ["Privacy Guard Pro quality gates"]'));
 assert.ok(workflow.includes('workflow_dispatch:'));
 assert.ok(workflow.includes("cron: '41 4 * * *'"));
 assert.ok(workflow.includes('permissions: {}'));
 assert.ok(workflow.includes('fetch("threat-feed.json")'));
 assert.ok(workflow.includes('72 * 60 * 60'));
 assert.ok(workflow.includes('privacy-guard-pro-v031'));
 assert.ok(!workflow.includes('secrets.'));
 assert.ok(!workflow.includes('uses:'));
});
