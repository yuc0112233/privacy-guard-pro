(function(){
'use strict';
const KEY='pgp_guard_state_v021';
const Core=window.PrivacyGuardCore;
const $=id=>document.getElementById(id);
function state(){
 try{
  const s=JSON.parse(localStorage.getItem(KEY)||'{"block":[],"history":[]}');
  const block=Array.isArray(s.block)?s.block.map(d=>Core.normalizeDomain(d)).filter(Boolean).slice(0,200):[];
  const history=Array.isArray(s.history)?s.history.filter(x=>x&&typeof x.host==='string'&&x.host.length<=253&&typeof x.level==='string'&&x.level.length<=100&&typeof x.time==='string'&&x.time.length<=40&&Number.isFinite(x.score)&&x.score>=0&&x.score<=100).slice(0,30):[];
  return {block,history};
 }catch(e){return {block:[],history:[]};}
}
function save(s){try{localStorage.setItem(KEY,JSON.stringify(s));return true;}catch(e){return false;}}
function addUI(){
 const section=document.createElement('section');section.className='card';section.id='advancedGuard';
 section.innerHTML='<h2>進階網址防護中心</h2><p class="note">先分析網址結構，再與本機下載的 警政署 165 官方涉詐網站清單比對。輸入網址不會逐筆傳送到外部網站；此 PWA 仍不會攔截 Safari 或其他 App 的實際連線。</p><label for="guardUrl">完整網址</label><input id="guardUrl" placeholder="https://example.com/login"><div class="actions"><button id="analyzeUrl">分析風險</button><button class="secondary" id="exportHistory">匯出紀錄</button></div><div class="result guard-result" id="guardResult">尚未分析網址。</div><h3 class="guard-subtitle">個人封鎖清單</h3><p class="note">只作為本工具內的提醒，不會替瀏覽器封鎖網站。</p><input id="blockDomain" placeholder="輸入網域，例如 suspicious.example"><button class="secondary" id="addBlock">加入封鎖提醒</button><div id="blockList" class="result guard-result">尚無自訂網域。</div><h3 class="guard-subtitle">最近分析紀錄</h3><div id="guardHistory" class="result">尚無紀錄。</div>';
 const footer=document.querySelector('footer');if(footer&&footer.parentNode)footer.parentNode.insertBefore(section,footer);else document.querySelector('main').appendChild(section);
}
function render(){
 const s=state();$('blockList').textContent=s.block.length?s.block.join('、'):'尚無自訂網域。';
 $('guardHistory').textContent=s.history.length?s.history.slice(0,8).map(x=>x.time+'｜'+x.host+'｜'+x.level).join('\n'):'尚無紀錄。';
 $('guardHistory').classList.add('guard-history');
}
function init(){
 if(!Core){const e=document.createElement('div');e.className='result';e.textContent='風險分析模組未能載入，請重新整理。';const f=document.querySelector('footer');f.parentNode.insertBefore(e,f);return;}
 addUI();render();
 $('analyzeUrl').addEventListener('click',async()=>{
  const raw=$('guardUrl').value.trim();if(!raw){$('guardResult').textContent='請先輸入網址。';return;}
  const r=Core.analyzeUrl(raw);const s=state();const blocked=s.block.some(d=>Core.domainMatches(r.host,d));
  $('guardResult').textContent='本機結構分析完成，正在比對165 涉詐網域資料庫…';
  let reputation={status:'unavailable',reason:'威脅資料庫模組未載入。'};
  if(r.valid&&window.PrivacyGuardThreats) reputation=await window.PrivacyGuardThreats.lookup(r.url);
  else if(!r.valid) reputation={status:'invalid'};
  if(reputation.status==='match'){
   r.score=100;r.level='命中 165 列管涉詐網域';r.flags.push('警政署 165 資料庫命中網域 '+reputation.domain);
  }else if(blocked){
   r.score=Math.max(r.score,60);r.level='命中個人封鎖提醒';r.flags.push('此網域符合你自行加入的封鎖清單');
  }
  const dbText=reputation.status==='match'?'威脅資料庫：命中警政署 165 列管涉詐網域 '+reputation.domain+'。資料檔更新時間：'+reputation.updatedAt+'；來源資料更新時間：'+(reputation.sourceUpdatedAt||'未提供'):
   reputation.status==='no_match'?'威脅資料庫：未命中警政署 165 列管網域（資料檔更新時間：'+reputation.updatedAt+'；來源資料更新時間：'+(reputation.sourceUpdatedAt||'未提供')+'）。未命中不代表安全。':
   reputation.status==='invalid'?'威脅資料庫：網址格式無效，未進行比對。':'威脅資料庫：目前無法使用（'+reputation.reason+'）。本次只有本機結構分析，不能視為安全。';
  $('guardResult').textContent='結果：'+r.level+'（線索分數 '+r.score+'/100）\n網域：'+(r.host||'無法解析')+'\n'+(r.flags.length?r.flags.join('；'):'未命中目前的結構風險規則。')+'\n'+dbText+'\n注意：本機分析及威脅資料庫都可能有漏報或誤判，不保證網站安全。';
  s.history.unshift({time:new Date().toISOString(),host:r.host||raw,level:r.level,score:r.score});s.history=s.history.slice(0,30);
  if(!save(s)) $('guardResult').textContent+='\n警告：瀏覽器儲存空間不可用，本次結果未能保存。';
  render();
 });
 $('addBlock').addEventListener('click',()=>{
  const d=Core.normalizeDomain($('blockDomain').value);
  if(!d){$('blockList').textContent='網域格式無效。請輸入 example.com，不可包含路徑、連接埠或帳密。';return;}
  const s=state();if(!s.block.includes(d)&&s.block.length>=200){$('blockList').textContent='自訂封鎖提醒最多 200 筆，請先移除不需要的項目。';return;}if(!s.block.includes(d))s.block.push(d);
  if(!save(s)){$('blockList').textContent='無法儲存封鎖提醒，請檢查瀏覽器儲存空間。';return;}
  $('blockDomain').value='';render();
 });
 $('exportHistory').addEventListener('click',()=>{
  try{
   const s=state();const blob=new Blob([JSON.stringify({schemaVersion:1,exportedAt:new Date().toISOString(),history:s.history,customBlocklist:s.block},null,2)],{type:'application/json'});
   const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='privacy-guard-pro-report.json';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }catch(e){$('guardResult').textContent='匯出失敗：'+(e.message||String(e));}
 });
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
