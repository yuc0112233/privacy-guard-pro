(function(root,factory){
  const api=factory();
  if(typeof module==='object'&&module.exports) module.exports=api;
  if(root) root.PrivacyGuardCore=api;
})(typeof globalThis!=='undefined'?globalThis:this,function(){
  'use strict';
  const TERMS=['login','verify','secure','wallet','bank','bonus','gift','claim','account-update','password','free-prize','signin','confirm'];
  function invalid(message){return {valid:false,host:'',score:100,flags:[message],level:'無效網址',url:''};}
  function isIPv4(host){
    if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return false;
    return host.split('.').every(part=>Number(part)>=0&&Number(part)<=255);
  }
  function isIPv6(host){return typeof host==='string'&&host.startsWith('[')&&host.endsWith(']')&&host.includes(':');}
  function analyzeUrl(input){
    if(typeof input!=='string') return invalid('網址必須是文字');
    const raw=input.trim();
    if(!raw) return invalid('請輸入網址');
    if(raw.length>2048) return invalid('網址過長，超過 2048 字元');
    let parsed;
    try{
      const candidate=/^[a-zA-Z][a-zA-Z\d+.-]*:/.test(raw)?raw:'https://'+raw;
      parsed=new URL(candidate);
    }catch(e){return invalid('網址格式無法解析');}
    if(!['http:','https:'].includes(parsed.protocol)) return invalid('僅支援 HTTP 或 HTTPS 網址');
    const host=parsed.hostname.toLowerCase().replace(/\.$/,'');
    if(!host) return invalid('網址缺少網域名稱');
    const flags=[]; let score=0;
    const add=(points,message)=>{score+=points;flags.push(message);};
    if(parsed.protocol!=='https:') add(15,'不是 HTTPS 連線');
    if(parsed.username||parsed.password) add(35,'網址包含帳號或密碼欄位');
    if(host.split('.').some(label=>label.startsWith('xn--'))) add(20,'網域含國際化編碼，請人工確認是否為仿冒字元');
    if(isIPv4(host)) add(20,'使用 IPv4 位址而非一般網域名稱');
    if(isIPv6(host)) add(20,'使用 IPv6 位址而非一般網域名稱');
    if(host.length>45) add(10,'網域名稱偏長');
    if(host.length>253||host.split('.').some(label=>label.length>63)) add(25,'網域長度超出一般 DNS 名稱限制');
    if((parsed.pathname+parsed.search).length>180) add(5,'網址路徑或參數偏長');
    if(parsed.port){
      const standard=(parsed.protocol==='https:'&&parsed.port==='443')||(parsed.protocol==='http:'&&parsed.port==='80');
      if(!standard) add(10,'使用非預設連接埠');
    }
    const hostHits=TERMS.filter(term=>host.includes(term));
    if(hostHits.length) add(Math.min(30,hostHits.length*10),'網域含常見誘導字詞：'+hostHits.join('、'));
    const level=score>=50?'高風險線索':score>=25?'需提高警覺':score>0?'少量風險線索':'未發現明顯線索';
    return {valid:true,host,score:Math.min(100,score),flags,level,url:parsed.href,protocol:parsed.protocol};
  }
  function normalizeDomain(input){
    if(typeof input!=='string') return null;
    let raw=input.trim().toLowerCase();
    if(!raw||raw.length>2048) return null;
    if(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)){
      try{
        const u=new URL(raw);
        if(!['http:','https:'].includes(u.protocol)||u.username||u.password||u.port||u.pathname!=='/'||u.search||u.hash) return null;
        raw=u.hostname.toLowerCase().replace(/\.$/,'');
      }catch(e){return null;}
    }else{
      if(/[\s\/@?#]/.test(raw)) return null;
      raw=raw.replace(/\.$/,'');
    }
    if(raw.length>253||!raw.includes('.')) return null;
    const labels=raw.split('.');
    if(labels.some(label=>!label||label.length>63||! /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) return null;
    return raw;
  }
  function domainMatches(host,domain){return typeof host==='string'&&typeof domain==='string'&&(host.toLowerCase()===domain.toLowerCase()||host.toLowerCase().endsWith('.'+domain.toLowerCase()));}
  return {analyzeUrl,normalizeDomain,domainMatches};
});
