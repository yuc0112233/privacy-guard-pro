(function(root){
  'use strict';
  const MAX_FEED_CHARS=20*1024*1024;
  const MAX_ENTRIES=300000;
  const MAX_FEED_AGE_MS=72*60*60*1000;
  let cached=null,cachedAt=0,pending=null;

  function normalizeHost(value){
    if(typeof value!=='string'||!value||value.length>2048) return null;
    try{
      const raw=value.trim();
      const url=new URL(raw.includes('://')?raw:'https://'+raw);
      if(!['http:','https:'].includes(url.protocol)||url.username||url.password) return null;
      const host=url.hostname.toLowerCase().replace(/^\[|\]$/g,'').replace(/\.$/,'');
      if(!host||host.length>253||!host.includes('.')) return null;
      return host;
    }catch(_){return null;}
  }
  async function loadFeed(){
    if(cached&&Date.now()-cachedAt<300000)return cached;
    if(pending)return pending;
    pending=(async function(){
      const url=new URL('threat-feed.json',document.baseURI).href;
      const response=await fetch(url,{method:'GET',mode:'same-origin',credentials:'same-origin',referrerPolicy:'no-referrer',redirect:'error',cache:'no-store',headers:{Accept:'application/json'}});
      if(!response.ok)throw new Error('165 資料檔無法讀取（HTTP '+response.status+'）');
      if(Number(response.headers.get('Content-Length')||0)>MAX_FEED_CHARS)throw new Error('165 資料檔超過大小限制');
      const body=await response.text();
      if(body.length>MAX_FEED_CHARS)throw new Error('165 資料檔超過大小限制');
      const data=JSON.parse(body),generated=Date.parse(data&&data.generatedAt||'');
      if(!data||data.schemaVersion!==1||data.source!=='Taiwan Police 165'||data.datasetId!=='176455'||!Array.isArray(data.domains)||data.domains.length>MAX_ENTRIES||data.entryCount!==data.domains.length||!Number.isFinite(generated))throw new Error('165 資料格式或更新時間無效');
      if(generated>Date.now()+300000||Date.now()-generated>MAX_FEED_AGE_MS)throw new Error('165 資料檔超過 72 小時未更新，暫停資料庫判定');
      const domains=new Set();
      for(const value of data.domains){const host=normalizeHost(value);if(host)domains.add(host);}
      if(!domains.size)throw new Error('165 資料庫沒有可用網域，為避免誤判已停止比對');
      cached={domains,generatedAt:data.generatedAt,sourceUpdatedAt:data.sourceUpdatedAt||null,entryCount:domains.size};
      cachedAt=Date.now();return cached;
    })().finally(()=>{pending=null;});
    return pending;
  }
  async function lookup(value){
    const host=normalizeHost(value);
    if(!host)return {status:'invalid',reason:'網址格式無效，無法進行資料庫比對。'};
    try{
      const feed=await loadFeed();
      let matched=null;
      let candidate=host;
      while(candidate.includes('.')){
        if(feed.domains.has(candidate)){matched=candidate;break;}
        candidate=candidate.slice(candidate.indexOf('.')+1);
      }
      if(matched)return {status:'match',source:'Taiwan Police 165',domain:matched,updatedAt:feed.generatedAt,sourceUpdatedAt:feed.sourceUpdatedAt};
      return {status:'no_match',source:'Taiwan Police 165',updatedAt:feed.generatedAt,sourceUpdatedAt:feed.sourceUpdatedAt,entryCount:feed.entryCount};
    }catch(error){return {status:'unavailable',reason:error&&error.message?error.message:'165 資料庫暫時無法使用。'};}
  }
  root.PrivacyGuardThreats={lookup};
})(window);
