'use strict';
// Identical TF-IDF features and tree traversal to the desktop VSF1 classifier.
const PhishEngine=(()=>{
 const binary=typeof module==='object'?require('./forest.js'):window.PhishForest;
 const bytes=Uint8Array.from(atob(binary),s=>s.charCodeAt(0)),buf=new DataView(bytes.buffer);
 let pos=0;
 function int(){const n=buf.getInt32(pos,true);pos+=4;return n}
 function double(){const n=buf.getFloat64(pos,true);pos+=8;return n}
 function single(){const n=buf.getFloat32(pos,true);pos+=4;return n}
 const read=n=>String.fromCharCode(...bytes.subarray(pos,pos+=n)),str=()=>read(int()),list=f=>Array.from({length:int()},()=>f());
 if(read(4)!=='VSF1')throw Error('Invalid model');
 const labels=list(str),terms=new Map(),weights=list(()=>{terms.set(str(),terms.size);return double()});
 const forest=list(()=>list(()=>{const f=int();return f<0?{f,v:labels.map(single)}:{f,s:double(),l:int(),r:int()}}));
 function predict(text){
  const features=new Float64Array(weights.length),votes=labels.map(()=>0);
  let last='';
  for(const w of text.toLowerCase().match(/[a-z0-9]{2,}/g)||[]){
   for(const key of [w,last+' '+w])if(terms.has(key))features[terms.get(key)]++;
   last=w;
  }
  let norm=0;
  features.forEach((v,i)=>{if(v){features[i]=weights[i]*(1+Math.log(v));norm+=features[i]**2}});
  if(!norm){votes[labels.indexOf('neutral')]=1;return votes}
  norm=Math.sqrt(norm);
  for(const tree of forest){
   let node=tree[0];while(node.f>=0)node=tree[Math.fround(features[node.f]/norm)<=node.s?node.l:node.r];
   node.v.forEach((v,i)=>votes[i]+=v/forest.length)
  }
  return votes
 }
 const sources=['text','url','email','sms','call','upi','image','pdf','file','apk','screen','qr'];
 const kinds=['neutral','bank','credential','payment','reward','support','arrest','url','email','sms','call','qr','file','apk','suspect'];
 const fileFlags=['executable','archive','active','mismatch','permissions','partial'];
 const allowed=['money','pressure','secrets','request','danger','prize','fraud','tech','strange','short','plain','linkrequest','referral','model','redirection','upi','arrest',...fileFlags];
 const valid=r=>r&&Number.isSafeInteger(r.time)&&r.time>0&&sources.includes(r.source)&&kinds.includes(r.kind)&&Number.isInteger(r.score)&&r.score>=0&&r.score<=100&&Array.isArray(r.reasons)&&r.reasons.every(x=>allowed.includes(x))&&Array.isArray(r.tags)&&r.tags.every(x=>kinds.includes(x));
 function analyze(input){
  if(!input||typeof input.text!=='string'||input.text.length>60000||!sources.includes(input.source)||!Array.isArray(input.flags||[])||(input.flags||[]).some(f=>!fileFlags.includes(f)))throw Error('Invalid scan');
  const source=input.source,flags=input.flags||[];
  const s=input.text.normalize('NFKC').replace(/[\u200B-\u200F\uFEFF]/g,'').toLowerCase().replace(/\s+/g,' ').trim();
  if(!s&&!flags.length)throw Error('No readable content');
  const reasons=[],tags=[];
  let score=0;
  function add(key,points){if(!reasons.includes(key)){score+=points;reasons.push(key)}}
  function flag(kind){if(!tags.includes(kind))tags.push(kind)}
  const cents=/bank|account|card|kyc|बैंक|बँक|खात[ेा]|केवायसी|कार्ड/.test(s);
  const secret=/\b(?:otp|cvv|pin|password|passcode|credentials?|one[- ]time (?:code|password)|verification code|security code)\b|ओटीपी|पासवर्ड|पिन|गुप्त कोड/.test(s);
  const warning=/never (?:ever )?(?:share|send|reveal|give)|(?:do not|don.t) (?:share|send|reveal|give)|साझा न करें|शेअर करू नका|सांगू नका/.test(s);
  const request=/\b(?:share|reveal|send|enter|confirm|tell|reply|give|provide|submit|validate|update|verify|complete|click|log ?in|sign ?in|unlock|install|download|redeem|claim)\b|बताओ|बताएं|बताएँ|भेज|साझा|शेअर|पाठवा|सांगा|द्या|दर्ज|टाका|क्लिक|सत्यापि|पडताळ|अपडेट/.test(s);
  const urgent=/\b(?:urgently?|urgent|immediately|now|expired?|suspend(?:ed)?|suspension|freeze|frozen|blocked?|locked|deactivate[d]?|limited time|last chance|final (?:notice|warning)|within \d+|\d+ (?:min|hour)s?|minutes?)\b|तुरंत|तातडी|बंद|ब्लॉक|लगेच|रोखले/.test(s);
  const money=/\b(?:pay|payment|transfer|upi|refund|cashback|fee|deposit|send money|fine|invoice)\b|₹|यूपीआई|पैसे|भुगतान|रक्कम/.test(s);
  const prize=/\b(?:winner|won|lottery|free gift|reward|prize|congratulations|gift cards?|free voucher)\b|इनाम|बक्षीस|पुरस्कार|लॉटरी/.test(s);
  const arrest=/digital arrest|डिजिटल अरेस्ट|डिजिटल गिरफ्तारी|डिजिटल अटक/.test(s)||(/police|customs|\bcbi\b|पुलिस|पोलीस/.test(s)&&/arrest|video call|warrant|गिरफ्तार|अटक/.test(s));
  const tech=/teamviewer|anydesk|quick assist|remote (?:control|access|support)|tech support|technical support|virus detected|is infected|dial our hotline/.test(s);
  const links=s.split(/\s+/).filter(w=>/^(?:https?:\/\/|www\.|upi:\/\/)|^(?:[a-z0-9-]+\.)+[a-z]{2,20}(?:[/:?#]|$)/.test(w)).slice(0,80);
  if(secret&&!warning)add('secrets',14);
  if(urgent)add('pressure',18);
  if(request&&!warning)add('request',6);
  if(secret&&request&&!warning&&(!/authenticator|your own device/.test(s)||urgent||links.length))add('danger',58);
  if(arrest){flag('arrest');add('arrest',83)}
  if(tech&&(request||urgent||/call|access|virus|hotline/.test(s))){flag('support');add('tech',71)}
  if(/call forwarding|forward your calls|कॉल फॉरवर्ड/.test(s)&&request){flag('call');add('redirection',62)}
  if(prize){add('prize',20);if(request||links.length||money){flag('reward');add('fraud',45)}}
  if(/upi:\/\/pay/i.test(s)){flag('payment');add('upi',52)}
  if(money&&(request||urgent||links.length||secret)&&!warning){add('money',25);if(/cashback|refund|receive|delivery fee|reward|पैसे मिळ|पैसे पाने/.test(s)||links.length)add('fraud',24)}
  if((urgent&&/log ?in|sign ?in/.test(s)&&request)||(/verify|login|sign ?in|account/.test(s)&&/at the link|follow the link|click (?:here|the link)/.test(s)))add('linkrequest',50);
  if(money&&(/scan.{0,20}qr|qr.{0,20}scan/.test(s)||urgent&&/transfer|send money/.test(s))&&!warning)add('fraud',55);
  if(cents&&urgent&&request&&!warning)add('referral',32);
  for(const w of links){
   if(w.startsWith('upi:'))continue;
   try{
    const url=new URL(/^https?:/.test(w)?w:'https://'+w),host=url.hostname;
    if(url.username||url.password||/^(\d+\.){3}\d+$/.test(host)||host.includes('xn--')||host.split('.').length>5||/\.(?:click|xyz|top|zip|icu|invalid|test|example)$/.test(host)||/verify|security-|account-|login|wallet-|kyc|secure-|support-|password|sign-?in/.test(host))add('strange',52);
    if(/^(?:bit\.ly|t\.co|is\.gd|tinyurl\.com|shorturl\.at)$/.test(host))add('short',36);
    if(url.protocol==='http:')add('plain',18);
    if((urgent||request||secret||money)&&!warning)add('linkrequest',26)
   }catch{add('strange',52)}
  }
  for(const f of flags)add(f,{executable:78,mismatch:70,permissions:67,active:63,archive:53,partial:0}[f]);
  if(flags.some(f=>f!=='partial'))flag(source==='apk'?'apk':'file');
  const votes=predict(s),top=Math.max(...votes),model=labels[votes.indexOf(top)];
  if(model!=='neutral'&&!warning&&top>=.33&&(score>0||top>=.57)){add('model',top>=.57?54:23)}
  if(score>=50){
   if(source==='url'&&links.length&&!flags.length)flag('url');
   if(input.qr===true||source==='qr'||/\bqr\b/.test(s))flag('qr');
   if(cents&&(request||secret||urgent))flag('bank');
   if(secret&&!warning)flag('credential');
   if(money)flag('payment');
   if(['email','sms','call'].includes(source))flag(source);
   if(links.length||source==='url')flag('url');
   if(reasons.includes('model'))flag(model);
   if(!tags.length)flag('suspect')
  }
  if(score<50)tags.length=0;
  return {time:Date.now(),source,score:Math.min(100,score),reasons,tags,kind:tags[0]||'neutral'}
 }
 return {valid,analyze,predict,labels,sources,kinds}
})();
if(typeof module==='object')module.exports=PhishEngine;

