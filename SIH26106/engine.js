'use strict'
// Text-only MIME processing. Never render message HTML or follow its URLs.
function decodePart(s,enc,charset='utf-8'){
 try{
  const raw=/^(base64|b)$/i.test(enc)?atob(s.replace(/\s/g,'')):
   s.replace(/=\r?\n/g,'').replace(/=([a-f0-9]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16)))
  return new TextDecoder(charset).decode(Uint8Array.from(raw,c=>c.charCodeAt(0)))
 }catch{return s}
}
const words=s=>s.replace(/=\?([^?\s]{1,50})\?([bq])\?([^?]{1,2000})\?=/gi,(_,cs,enc,x)=>
 decodePart(enc.toLowerCase()==='q'?x.replaceAll('_',' '):x,enc,cs))
function splitMessage(s){
 const sep=s.indexOf('\n\n')
 const top=s.slice(0,sep<0?s.length:sep)
 const h=Object.create(null)
 for(const line of top.replace(/\n[ \t]+/g,' ').split('\n')){
  const m=/^([\w-]+):[ \t]*(.*)$/.exec(line)
  if(m)(h[m[1].toLowerCase()]??=[]).push(m[2])
 }
 const raw=Object.keys(h).some(k=>/^(from|to|received|subject|date|sender|message-id|return-path|reply-to|authentication-results|mime-version|content-type|content-transfer-encoding|x-.+)$/.test(k))
 return {h,headers:raw?top:'',body:raw?(sep===-1?'':s.slice(sep+2)):s}
}
function unpack(mail){
 let count=0
 const text=[],files=[],warnings=[],hrefs=[]
 function walk({h,body},depth){
  if(depth>7||++count>100){warnings.push('MIME nesting or part limit reached');return}
  const type=h['content-type']?.[0]||'text/plain'
  const disp=h['content-disposition']?.[0]||''
  const name=/(?:file)?name\s*=\s*"?([^";\n]+)/i.exec(disp+';'+type)?.[1]
  if(name||/^attachment/i.test(disp)){
   files.push(words(name||'Unnamed attachment').trim());return
  }
  if(/^multipart\//i.test(type)){
   const key=/boundary\s*=\s*"?([^";\s]+)/i.exec(type)?.[1]
   if(!key||!body.includes('--'+key)){warnings.push('Missing MIME boundary');return}
   for(const part of body.split('--'+key,102).slice(1)){
    if(part.startsWith('--')||count>100)break
    walk(splitMessage(part.replace(/^[ \t]*\n/,'')),depth+1)
   }
   return
  }
  if(!/^text\/(plain|html)/i.test(type)){warnings.push('Non-text content omitted');return}
  const enc=h['content-transfer-encoding']?.[0]?.trim()
  if(/^(base64|quoted-printable)$/i.test(enc))body=decodePart(body,enc,/charset="?([^";\s]+)/i.exec(type)?.[1])
  if(/^text\/html/i.test(type)){
   for(const match of body.matchAll(/href\s*=\s*["']?(https?:\/\/[^\s"'<>]+)/gi)){
    if(hrefs.length>=100)break
    hrefs.push(match[1])
   }
   body=body.replace(/<[^<>]{1,2048}>/g,' ').replace(/&nbsp;/gi,' ').replace(/&amp;/g,'&').replace(/[ \t]+/g,' ')
  }
  text.push(body.trim())
 }
 walk(mail,0)
 const body=[...new Set(text)].join('\n\n').trim()
 const urls=new Set(hrefs)
 for(const m of body.matchAll(/https?:\/\/[^\s<>"']+/gi)){
  if(urls.size>=100)break
  urls.add(m[0].replace(/[.,;)]+$/,''))
 }
 return {body,files,warnings:[...new Set(warnings)],urls:[...urls]}
}
function ipv4(s){
 const bytes=s.split('.')
 return bytes.length===4&&bytes.every(b=>/^\d{1,3}$/.test(b)&&+b<256)?bytes.reduce((n,b)=>256*n+Number(b),0):-1
}
function lookup(ip,ranges){
 const n=ipv4(ip)
 if(!ranges||n<0||/^(0|10|127|169\.254|172\.(1[6-9]|2\d|3[01])|192\.168|192\.0\.(0|2)|198\.(18|19)|198\.51\.100|203\.0\.113|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\./.test(ip))return ''
 let l=0,r=ranges.byteLength/6
 while(l<r){
  const mid=(l+r)>>>1
  if(ranges.getUint32(mid*6)<=n)l=mid+1
  else r=mid
 }
 if(!l)return ''
 const code=String.fromCharCode(ranges.getUint8(l*6-2),ranges.getUint8(l*6-1))
 return code==='XX'?'':code
}
function route(h,ranges,demo){
 return (h.received||[]).slice(0,60).reverse().map(line=>{
  const from=line.split(/\sby\s/i)[0]
  const ip=from.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)?.[0]||from.match(/\[(?:IPv6:)?([a-f\d:]+:[a-f\d:]+)\]/i)?.[1]||''
  const host=/\bfrom\s+([^\s;(]+)/i.exec(from)?.[1]||'Unknown host'
  const code=demo?({'192.0.2.8':'US','198.51.100.24':'DE','203.0.113.9':'IN'})[ip]||'':lookup(ip,ranges)
  return {host,ip,code,time:line.includes(';')?line.split(';').at(-1).trim():''}
 })
}
// Small, synthetic English corpus. A multinomial naive Bayes signal, never a standalone verdict.
const examples=[
 ['weekly team meeting schedule','can you review the draft','class notes and library hours','your monthly statement is available','project report for review','thanks for attending the conference','campus timetable and exam dates','appointment confirmation for tomorrow','please find the attached agenda','lunch menu and weekly events','password changed successfully','never share your password or security code','your parcel has arrived','payment received thank you','here are the minutes from our meeting','invoice paid and receipt attached','deadline for project proposals','your refund has been processed'],
 ['urgent account suspension warning','verify identity immediately to avoid closure','confirm banking details immediately','your login expires today','unusual activity verify credentials','final warning account disabled','claim your cash prize now','payment overdue immediate action required','unlock your account now','update your kyc urgently','urgent request for gift cards','confirm your password to restore access','provide your otp for refund','send bank transfer immediately','confidential wire payment request','last chance to claim reward','sign in now to prevent suspension','your mailbox access will be blocked']
]
const tokens=s=>s.toLowerCase().match(/[a-z]{3,}/g)||[]
const vocab=new Set(examples.flat(2).flatMap(tokens))
const stats=examples.map(group=>{
 const t=tokens(group.join(' ')),freq=new Map()
 for(const w of t)freq.set(w,1+(freq.get(w)||0))
 return w=>Math.log((1+(freq.get(w)||0))/(t.length+vocab.size))
})
function language(s){
 const features=[...new Set(tokens(s).filter(t=>vocab.has(t)))]
 const signal=features.reduce((n,w)=>n+stats[1](w)-stats[0](w),0)
 return {features,signal:Math.round(signal*100)/100}
}
function analyze(source,ranges=null,demo=false,stage=()=>{}){
 stage('Parsing headers')
 const mail=splitMessage(source.replace(/\r\n?/g,'\n').trim())
 const {h,headers}=mail
 stage('Extracting message and links')
 const {body,urls,files,warnings}=unpack(mail)
 const header=k=>words(h[k]?.[0]||'')
 const from=header('from'),reply=header('reply-to'),subject=header('subject')
 const domain=s=>(s.match(/@([\w.-]+)/g)?.at(-1)||'').slice(1).toLowerCase()
 const sender=domain(from),target=domain(reply)
 const authText=header('authentication-results').toLowerCase().slice(0,8192)
 const auth=Object.fromEntries(['spf','dkim','dmarc'].map(k=>[k,authText.match(new RegExp('(?:^|[;\\s])'+k+'\\s*=\\s*([a-z]+)'))?.[1]||'unknown']))
 stage('Tracing relays')
 const hops=route(h,ranges,demo)
 stage('Checking evidence')
 const findings=[]
 const add=(title,detail,weight,kind)=>findings.push({title,detail,weight,kind})
 if((h.from?.length||0)>1)add('Multiple sender fields','The message claims more than one From address.',22,'user')
 if(sender&&target&&sender!==target)add('Reply address mismatch','Replies go to '+target+' instead of '+sender+'.',20,'user')
 const failed=Object.keys(auth).filter(k=>['fail','softfail','permerror'].includes(auth[k]))
 if(failed.length)add('Authentication failures',failed.map(k=>k.toUpperCase()+' reported '+auth[k]).join(' · ')+'.',Math.min(30,failed.length*12), 'shield')
 const text=(subject+' '+body).slice(0,80000)
 stage('Classifying language')
 const model=language(text)
 const sensitive=/\b(password|passcode|otp|one.time (code|password)|bank details|pin|credentials|cvv|kyc)\b/i.test(text)
 const request=/\b(verify|confirm|enter|send|update|share|provide|submit|validate|restore)\b/i.test(text)
 if(request&&sensitive&&!/\b(never|do not|don't) share\b/i.test(text))add('Sensitive information request','The message mentions private credentials or financial details alongside a request.',22,'key')
 if(/\b(urgent|immediately|within \d+ (hours?|minutes?)|suspension|blocked|final warning|act now|action required)\b/i.test(text))add('Pressure to act quickly','The message uses a deadline, urgent language or a threat of lost access.',10,'clock')
 const hosts=[...new Set(urls.map(link=>{try{return new URL(link).hostname}catch{return ''}}).filter(Boolean))]
 const odd=hosts.find(host=>ipv4(host)>=0||host.includes('xn--')||['bit.ly','tinyurl.com','t.co'].includes(host))
 if(odd)add('Obscured destination','Review this host separately — '+odd+'.',15,'link')
 const foreign=hosts.find(host=>sender&&host!==sender&&!host.endsWith('.'+sender))
 if(foreign)add('External link domain',foreign+' differs from the sender domain. Third-party services can also cause this.',6,'link')
 if(files.some(f=>/\.(exe|vbs|js|scr|hta|cmd|bat|docm|xlsm|lnk|ps1)$/i.test(f)))add('Potentially active attachment','A filename suggests executable or macro-enabled content. Files were not opened.',30,'file')
 if(model.signal>=2)add('Language model signal','The local classifier found wording similar to its synthetic scam examples.',8,'spark')
 if(!sender)warnings.push('Sender address unavailable')
 if(!headers)warnings.push('No email headers available')
 if(!body)warnings.push('No readable message body')
 if(!authText||Object.values(auth).every(x=>x==='unknown'))warnings.push('No usable authentication results supplied')
 if(h.received?.length>60)warnings.push('Limited to 60 Received headers')
 stage('Scoring findings')
 const risk=Math.min(100,findings.reduce((n,f)=>n+f.weight,0))
 const verdict=risk>=65?'Likely phishing':risk>=25?'Suspicious':!body||!sender||!Object.values(auth).includes('pass')||warnings.length?'Inconclusive':'Few signals'
 return {subject,from,reply,headers,body,urls,files,hops,auth,findings,model,warnings,risk,verdict,demo}
}
if(typeof module!=='undefined')module.exports={analyze,lookup}


