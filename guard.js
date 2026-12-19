(function(){
'use strict';
const KEY='pgp_guard_state_v020';
const $=id=>document.getElementById(id);
function state(){try{return JSON.parse(localStorage.getItem(KEY)||'{"block":[],"history":[]}')}catch(e){return {block:[],history:[]}}}
function save(s){localStorage.setItem(KEY,JSON.stringify(s))}
function hostMatch(host,domain){return host===domain||host.endsWith('.'+domain)}
function addUI(){
 const section=document.createElement('section');section.className='card';section.id='advancedGuard';
 section.innerHTML='<h2>進階網址防護中心</h2><p class="note">本機分析網址結構與你自行設定的封鎖清單。此 PWA 不會攔截 Safari 或其他 App 的實際連線。</p><label for="guardUrl">完整網址</label><input id="guardUrl" placeholder="https://example.com/login"><div class="actions"><button id="analyzeUrl">分析風險</button><button class="secondary" id="exportHistory">匯出紀錄</button></div><div class="result" id="guardResult" style="margin-top:10px">尚未分析網址。</div><h3 style="font-size:15px;margin:18px 0 6px">個人封鎖清單</h3><p class="note">只作為本工具內的提醒，不會替瀏覽器封鎖網站。</p><input id="blockDomain" placeholder="輸入網域，例如 suspicious.example"><button class="secondary" id="addBlock">加入封鎖提醒</button><div id="blockList" class="result" style="margin-top:10px">尚無自訂網域。</div><h3 style="font-size:15px;margin:18px 0 6px">最近分析紀錄</h3><div id="guardHistory" class="result">尚無紀錄。</div>';
 const footer=document.querySelector('footer');footer.parentNode.insertBefore(section,footer);
}
function analyze(raw){
 let u;try{u=new URL(raw.trim().includes('://')?raw.trim():'https://'+raw.trim())}catch(e){return {host:'',score:100,flags:['網址格式無效'],level:'無效網址'}}
 const h=u.hostname.toLowerCase(), flags=[];let score=0;
 if(u.protocol!=='https:'){score+=15;flags.push('不是 HTTPS 連線');}
 if(u.username||u.password){score+=35;flags.push('網址包含帳號或密碼欄位');}
 if(h.startsWith('xn--')||h.includes('.xn--')){score+=20;flags.push('網域含有國際化編碼，需留意仿冒字元');}
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(h)){score+=20;flags.push('使用 IPv4 位址而非一般網域名稱');}
 if(h.length>45){score+=10;flags.push('網域名稱偏長');}
 if((u.pathname+u.search).length>120){score+=10;flags.push('網址路徑或參數很長');}
 if(raw.includes('@')){score+=25;flags.push('網址含有 @，可能造成真正目的地混淆');}
 const terms=['login','verify','secure','wallet','bank','bonus','gift','claim','account-update','password','free-prize','signin','confirm'];
 const hits=terms.filter(t=>h.includes(t)||u.pathname.toLowerCase().includes(t));
 if(hits.length){score+=Math.min(30,hits.length*10);flags.push('出現常見誘導字詞：'+hits.join('、'));}
 if(u.port&&u.port!=='80'&&u.port!=='443'){score+=10;flags.push('使用非預設連接埠');}
 return {host:h,score:Math.min(100,score),flags,level:score>=50?'高風險線索':score>=25?'需提高警覺':'未發現明顯線索',url:u.href};
}
function render(){
 const s=state();$('blockList').textContent=s.block.length?s.block.join('、'):'尚無自訂網域。';
 $('guardHistory').textContent=s.history.length?s.history.slice(0,8).map(x=>x.time+'｜'+x.host+'｜'+x.level).join('\n'):'尚無紀錄。';
 $('guardHistory').style.whiteSpace='pre-wrap';
}
function init(){
 addUI();render();
 $('analyzeUrl').addEventListener('click',()=>{
  const raw=$('guardUrl').value.trim();if(!raw){$('guardResult').textContent='請先輸入網址。';return;}
  const r=analyze(raw);const s=state();const blocked=s.block.some(d=>hostMatch(r.host,d));
  if(blocked){r.score=Math.max(r.score,60);r.level='命中個人封鎖提醒';r.flags.push('此網域符合你自行加入的封鎖清單');}
  const details=r.flags.length?r.flags.join('；'):'未命中目前的結構風險規則。';
  $('guardResult').textContent='結果：'+r.level+'（線索分數 '+r.score+'/100）\n網域：'+(r.host||'無法解析')+'\n'+details+'\n注意：這是本機啟發式分析，不是惡意網站資料庫，也不能證明網站安全。';
  s.history.unshift({time:new Date().toLocaleString(),host:r.host||raw,level:r.level,score:r.score});s.history=s.history.slice(0,30);save(s);render();
 });
 $('addBlock').addEventListener('click',()=>{
  let d=$('blockDomain').value.trim().toLowerCase().replace(/^https?:\/\//,'').split('/')[0];
  if(!d||d.includes(' ')||!d.includes('.')){$('blockList').textContent='請輸入有效網域，例如 example.com。';return;}
  const s=state();if(!s.block.includes(d))s.block.push(d);save(s);$('blockDomain').value='';render();
 });
 $('exportHistory').addEventListener('click',()=>{
  const s=state();const blob=new Blob([JSON.stringify({exportedAt:new Date().toISOString(),history:s.history,customBlocklist:s.block},null,2)],{type:'application/json'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='privacy-guard-pro-report.json';a.click();URL.revokeObjectURL(a.href);
 });
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();