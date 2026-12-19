(function(){
  'use strict';
  const $ = function(id){ return document.getElementById(id); };
  function setText(id, value){ const el=$(id); if(el) el.textContent=String(value); }
  function showRuntime(message, isError){
    const el=$('runtimeStatus');
    if(!el) return;
    el.textContent=message;
    el.classList.toggle('runtime-error',!!isError); el.classList.toggle('runtime-ok',!isError);
  }
  function isValidIp(value){
    if(typeof value!=='string') return false;
    const ip=value.trim();
    if(!ip||ip.length>45) return false;
    if(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) return ip.split('.').every(part=>Number(part)>=0&&Number(part)<=255);
    if(!ip.includes(':')) return false;
    try{
      const parsed=new URL('http://['+ip+']/');
      return parsed.hostname.startsWith('[')&&parsed.hostname.endsWith(']')&&parsed.pathname==='/';
    }catch(e){return false;}
  }
  function inspect(){
    try {
      const secure = location.protocol === 'https:' || location.hostname === 'localhost';
      const dnt = navigator.doNotTrack || window.doNotTrack || navigator.msDoNotTrack || '未設定';
      let cookieCount=0, localCount=0, storageOK=true;
      try { cookieCount=document.cookie ? document.cookie.split(';').filter(Boolean).length : 0; } catch(e){ storageOK=false; }
      try { localCount=window.localStorage.getItem('pgp_guard_state_v021') ? 1 : 0; } catch(e){ storageOK=false; }
      setText('cookies',cookieCount); setText('local',localCount);
      setText('cookieCount',cookieCount); setText('localCount',localCount);
      setText('dnt',(dnt==='1'||dnt==='yes')?'已要求':'未要求');
      setText('https',secure?'是':'否');
      const checks=[
        ['HTTPS 安全連線',secure?'安全連線':'非安全連線',secure?'':'warn',secure?'目前頁面使用 HTTPS':'目前頁面不是 HTTPS'],
        ['Do Not Track 訊號',(dnt==='1'||dnt==='yes')?'已要求':'未要求','info','這只是偏好訊號，不會強制網站遵守'],
        ['本站 Cookie 可見量',cookieCount+' 項','info','只計算本工具網域可讀取的 Cookie，數量本身不代表風險'],
        ['本站儲存空間',storageOK?'可讀取':'不可讀取',storageOK?'':'warn','只檢查本工具網域，不代表整台 iPhone']
      ];
      const target=$('checks');
      if(target) target.innerHTML=checks.map(function(item){
        return '<div class="row"><div><b>'+item[0]+'</b><div class="small">'+item[3]+'</div></div><span class="status '+item[2]+'">'+item[1]+'</span></div>';
      }).join('');
      setText('score',checks.length+'/'+checks.length);
      setText('summary','已完成本機可讀取資訊檢查。這不是整機安全評分。');
      showRuntime('頁面程式已啟動。',false);
    } catch(e) {
      showRuntime('隱私檢查發生錯誤：'+(e&&e.message?e.message:String(e)),true);
    }
  }
  function bindActions(){
    const refresh=$('refresh');
    if(refresh) refresh.addEventListener('click',inspect);
    const ipButton=$('ipBtn');
    if(ipButton) ipButton.addEventListener('click',async function(){
      const out=$('ipResult');
      if(!out) return;
      out.textContent='查詢中…';
      let lastError=null;
      const endpoints=[{url:'https://api.ipify.org?format=json',read:function(data){return data&&data.ip;}},{url:'https://ipwho.is/',read:function(data){return data&&data.success===true?data.ip:null;}}];
      for(let i=0;i<endpoints.length;i++){
        const controller=new AbortController();
        const timer=setTimeout(function(){controller.abort();},10000);
        try {
          const response=await fetch(endpoints[i].url,{method:'GET',mode:'cors',credentials:'omit',referrerPolicy:'no-referrer',redirect:'error',cache:'no-store',headers:{Accept:'application/json'},signal:controller.signal});
          if(!response.ok) throw new Error('HTTP '+response.status);
          const body=await response.text();
          if(body.length>2048) throw new Error('回應內容超出安全限制');
          const data=JSON.parse(body);
          const ip=endpoints[i].read(data);
          if(!isValidIp(ip)) throw new Error('服務回應不是有效的 IP 位址');
          out.textContent='目前對外顯示的公開 IP：'+ip+'。此資訊可能因 VPN、代理或網路環境而改變。查詢服務：'+(i===0?'ipify':'ipwho.is')+'。';
          clearTimeout(timer);
          return;
        } catch(e) {
          lastError=e;
        } finally {
          clearTimeout(timer);
        }
      }
      out.textContent='查詢失敗。原因：'+(lastError&&lastError.name==='AbortError'?'連線逾時':(lastError&&lastError.message?lastError.message:'網路或第三方服務無法連線'))+'。請確認網路，或暫停內容阻擋/VPN 後再試。';
    });
    const domainButton=$('domainBtn');
    if(domainButton) domainButton.addEventListener('click',async function(){
      const field=$('domain'), out=$('domainResult');
      if(!field||!out) return;
      const raw=field.value.trim();
      if(!raw){out.textContent='請輸入網域，例如 example.com。';return;}
      if(!window.PrivacyGuardCore){out.textContent='網址分析模組尚未載入，請重新整理。';return;}
      const result=window.PrivacyGuardCore.analyzeUrl(raw);
      out.textContent='本機分析完成，正在比對釣魚網址資料庫…';
      let reputation={status:'unavailable',reason:'威脅資料庫模組未載入。'};
      if(result.valid&&window.PrivacyGuardThreats) reputation=await window.PrivacyGuardThreats.lookup(result.url);
      else if(!result.valid) reputation={status:'invalid'};
      const dbText=reputation.status==='match'?'\n威脅資料庫：命中 PhishTank 已驗證釣魚網址，編號 '+reputation.phishId+'。':
        reputation.status==='no_match'?'\n威脅資料庫：未命中 PhishTank 已驗證清單；未命中不代表安全。':
        reputation.status==='invalid'?'\n威脅資料庫：網址格式無效，未進行比對。':'\n威脅資料庫：目前無法使用（'+reputation.reason+'）。本次只有本機結構分析，不能視為安全。';
      out.textContent='結果：'+result.level+'（線索分數 '+result.score+'/100）\n網域：'+(result.host||'無法解析')+'\n'+(result.flags.length?result.flags.join('；'):'未命中內建結構風險線索。')+dbText+'\n注意：這是初步檢查，可能漏報或誤判，不能證明網站安全。';
    });
    const clearButton=$('clearBtn');
    if(clearButton) clearButton.addEventListener('click',function(){
      if(!window.confirm('確定清除此工具在目前網域可存取的 Cookie 與 Local Storage？')) return;
      try {
        window.localStorage.removeItem('pgp_guard_state_v021');
        setText('clearResult','已清除隱私盾自己的分析紀錄與封鎖提醒。其他網站的儲存資料及 Cookie 不會被修改。');
        inspect();
      } catch(e) {
        setText('clearResult','瀏覽器拒絕清除：'+(e.message||String(e)));
      }
    });
  }
  function start(){
    bindActions();
    inspect();
    if('serviceWorker' in navigator && (location.protocol==='https:'||location.hostname==='localhost')){
      navigator.serviceWorker.register('./sw.js',{updateViaCache:'none'}).then(function(reg){return reg.update();}).catch(function(e){
        showRuntime('功能頁已啟動，但離線更新檢查失敗：'+(e.message||String(e)),false);
      });
    }
  }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',start);
  else start();
})();
