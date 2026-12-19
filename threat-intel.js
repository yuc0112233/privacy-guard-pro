(function(root){
  'use strict';
  const MAX_FEED_CHARS=20*1024*1024;
  const MAX_ENTRIES=250000;
  const MAX_FEED_AGE_MS=48*60*60*1000;
  let cached=null;
  let cachedAt=0;
  let pending=null;

  function canonicalize(value){
    if(typeof value!=='string'||!value||value.length>2048) return null;
    try{
      const url=new URL(value);
      if(!['http:','https:'].includes(url.protocol)||url.username||url.password) return null;
      url.hash='';
      return url.href;
    }catch(_){return null;}
  }

  async function loadFeed(){
    if(cached&&Date.now()-cachedAt<300000) return cached;
    if(pending) return pending;
    pending=(async function(){
      const feedUrl=new URL('threat-feed.json',document.baseURI).href;
      const response=await fetch(feedUrl,{
        method:'GET',
        mode:'same-origin',
        credentials:'same-origin',
        referrerPolicy:'no-referrer',
        redirect:'error',
        cache:'no-store',
        headers:{Accept:'application/json'}
      });
      if(!response.ok) throw new Error('資料庫檔案無法讀取（HTTP '+response.status+'）');
      const declared=Number(response.headers.get('Content-Length')||0);
      if(declared>MAX_FEED_CHARS) throw new Error('資料庫檔案超過大小限制');
      const body=await response.text();
      if(body.length>MAX_FEED_CHARS) throw new Error('資料庫檔案超過大小限制');
      const data=JSON.parse(body);
      const generatedAt=Date.parse(data&&data.generatedAt||'');
      if(!data||data.schemaVersion!==1||data.source!=='PhishTank'||!Array.isArray(data.urls)||data.urls.length>MAX_ENTRIES||data.entryCount!==data.urls.length||!Number.isFinite(generatedAt)){
        throw new Error('資料庫格式或更新時間無效');
      }
      if(generatedAt>Date.now()+300000||Date.now()-generatedAt>MAX_FEED_AGE_MS) throw new Error('釣魚資料庫超過 48 小時未更新，暫停提供資料庫判定');
      const entries=new Map();
      for(const row of data.urls){
        if(!row||typeof row.url!=='string'||!(typeof row.phish_id==='string'||typeof row.phish_id==='number')) continue;
        const key=canonicalize(row.url);
        if(key) entries.set(key,{phishId:String(row.phish_id)});
      }
      cached={entries,generatedAt:data.generatedAt,entryCount:entries.size};
      cachedAt=Date.now();
      return cached;
    })().finally(function(){pending=null;});
    return pending;
  }

  async function lookup(value){
    const key=canonicalize(value);
    if(!key) return {status:'invalid',reason:'網址格式無效，無法進行資料庫比對。'};
    try{
      const feed=await loadFeed();
      const match=feed.entries.get(key);
      if(match) return {status:'match',source:'PhishTank',updatedAt:feed.generatedAt,phishId:match.phishId};
      return {status:'no_match',source:'PhishTank',updatedAt:feed.generatedAt,entryCount:feed.entryCount};
    }catch(error){
      return {status:'unavailable',reason:error&&error.message?error.message:'資料庫暫時無法使用。'};
    }
  }

  root.PrivacyGuardThreats={lookup};
})(window);
