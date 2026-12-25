const demoSource=`Received: from gateway.example (gateway.example [203.0.113.9]) by inbox.example; Tue, 15 Dec 2026 09:32:16 +0000
Received: from relay.example (relay.example [198.51.100.24]) by gateway.example; Tue, 15 Dec 2026 09:32:12 +0000
Received: from submit.example (submit.example [192.0.2.8]) by relay.example; Tue, 15 Dec 2026 09:32:10 +0000
Authentication-Results: inbox.example; spf=fail; dkim=pass; dmarc=fail
From: alerts@campus.example
Reply-To: support@inbox-help.example
Subject: Urgent account verification required
Content-Type: text/plain

Training sample only. An urgent request to confirm a password and verify account details immediately threatens account suspension.
Referenced address: https://inbox-help.example/`
const paths={
 grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 history:'M3 5v6h6M3 11a9 9 0 1 1 2 7M12 7v5l3 2',
 help:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 4 3q-1 .5-1 2M12 17h.01',
 info:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 11v6M12 7h.01',
 plus:'M3 12h18M12 3v18',download:'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',upload:'M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5',
 shield:'M12 2 3 6v5q0 7 9 11 9-4 9-11V6ZM12 8v5m0 3h.01',
 check:'M12 2 3 6v5q0 7 9 11 9-4 9-11V6ZM8 12l3 3 5-6',
 globe:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20',
 arrow:'M4 12h16m-6-6 6 6-6 6',expand:'M4 9V4h5M15 4h5v5M4 15v5h5m6 0h5v-5',
 x:'M6 6l12 12M18 6 6 18',tick:'M4 12l5 5L20 6',
 user:'M15 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M3 21v-2q0-5 8-5l3 .4m5-4v5m0 4h.01',
 clock:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2',
 link:'M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2',
 key:'M22 8a6 6 0 1 1-12 0 6 6 0 1 1 12 0M11 12 2 21h5l1-3h3l3-5m2-5h.1',
 spark:'M10 3q0 9 8 9-8 0-8 9 0-9-8-9 8 0 8-9ZM19 2v6m-3-3h6',
 file:'M4 2h10l6 6v14H4ZM14 2v6h6M8 13h8M8 17h7',
 alert:'M12 3 2 21h20ZM12 9v5m0 3h.01'
}
const icon=k=>`<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[k]}"/></svg>`
const $=q=>document.querySelector(q)
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])).replace(/[\u202a-\u202e\u2066-\u2069]/g,'')
document.querySelectorAll('[data-i]').forEach(el=>el.insertAdjacentHTML('afterbegin',icon(el.dataset.i)))
const modal=$('#modal'),cases=[],regions=new Intl.DisplayNames('en',{type:'region'})
const country=h=>h.code?regions.of(h.code):'Unmapped'
let ranges=null,current,seq=0
async function init(){
 try{
  const compressed=Uint8Array.from(atob(world.compressed),v=>v.charCodeAt(0))
  const bytes=new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'))
  ranges=new DataView(await new Response(bytes).arrayBuffer())
 }catch{console.warn('Offline IP database unavailable')}
}
const ready=init()
function openCase(raw,demo=false,sha256=''){
 if(demo&&cases.some(r=>r.demo))current=cases.find(r=>r.demo)
 else{
  current={...analyze(raw,ranges,demo),sha256,id:++seq,created:new Date().toISOString()}
  cases.unshift(current)
  if(cases.length>20)cases.pop()
 }
 modal.close()
 render()
 window.scrollTo(0,0)
}
function tone(c){return c.risk>=65?'danger':c.risk>=25?'warn':c.verdict==='Few signals'?'good':'neutral'}
const advice=c=>({danger:'Avoid links and attachments. Report this message to your security team.',warn:'Verify the request through a separate, trusted channel.',good:'Limited risk indicators found. Check the sender before acting.',neutral:'Insufficient evidence. Check the original email with full headers.'})[tone(c)]
const title=(i,t,extra='')=>`<div class="title"><h2>${icon(i)}${t}</h2>${extra}</div>`
const helpButton=`<button class="info" data-a="help" aria-label="About this assessment">${icon('info')}</button>`
function assessment(c){
 const color={danger:'#f15163',warn:'#f1a331',good:'#10b991',neutral:'#858fa3'}[tone(c)]
 const label={danger:'High risk',warn:'Review needed',good:'Low score',neutral:'Limited data'}[tone(c)]
 return `<section class="card pad">${title('shield','Threat assessment',helpButton)}
 <div class="summary">
 <div class="score"><svg viewBox="0 0 124 124" aria-hidden="true"><circle cx="62" cy="62" r="55" stroke="#eeeef4" stroke-width="10" fill="none"/><circle cx="62" cy="62" r="55" stroke="${color}" stroke-width="10" stroke-linecap="round" fill="none" pathLength="100" stroke-dasharray="${c.risk} 100" transform="rotate(-90 62 62)"/></svg><b>${c.risk}</b><small>out of 100</small></div>
 <div><span class="chip ${tone(c)}">${icon(tone(c)==='good'?'tick':'alert')}${label}</span>
 <div class="verdict">${c.verdict}</div><p>${advice(c)}</p></div></div>
 <dl>${[['Subject',c.subject],['From',c.from],['Reply-To',c.reply]].map(([k,v])=>`<dt>${k}</dt><dd title="${esc(v)}">${esc(v||'Not provided')}</dd>`).join('')}</dl></section>`
}
function renderMap(c){
 const colors=['#ff7181','#bc9aff','#40eac3']
 const pts=c.hops.map((h,i)=>{
  const coord=world.coords[h.code]
  if(!coord)return null
  return {x:coord[0]+180,y:90-coord[1],color:colors[i===0?0:i===c.hops.length-1?2:1],name:country(h)}
 })
 const visible=pts.filter(Boolean)
 const lines=pts.map((p,i)=>{
  const q=pts[i-1]
  if(!p||!q||p.name===q.name)return ''
  const up=Math.max(9,Math.min(p.y,q.y)-Math.abs(p.x-q.x)*.38)
  const d=`M${q.x} ${q.y} Q${(q.x+p.x)/2} ${up} ${p.x} ${p.y}`
  return `<path d="${d}" fill="none" stroke="${p.color}" stroke-width="3" opacity=".16"/><path d="${d}" fill="none" stroke="${p.color}" stroke-width="1.15" stroke-dasharray="3 1.8"/>`
 }).join('')
 const pins=visible.map(({x,y,color,name})=>`<g transform="translate(${x} ${y})"><title>${esc(name)}</title><circle r="10" fill="${color}" opacity=".14"/><circle r="6" fill="${color}" opacity=".35"/><circle r="3.1" fill="${color}" stroke="white" stroke-width=".9"/></g>`).join('')
 const legend=pts.length<=3?pts.map((p,i)=>`<span class="legend"><i style="color:${p?.color||'#a7acc4'}"></i><span>${esc(country(c.hops[i]))}</span></span>`).join(icon('arrow')):`${pts.length} relays · ${visible.length} mapped`
 return `<section class="card map pad">
 ${title('globe','Email route',`<button data-a="route">View hops ${icon('expand')}</button>`)}
 <div class="graph"><svg class="world" viewBox="0 0 360 149" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Reported mail relays by country">
 <defs><pattern id="dots" width="2.65" height="2.65" patternUnits="userSpaceOnUse"><circle cx="1.35" cy="1.35" r=".91" fill="#636b9c"/></pattern>
 <pattern id="grid" width="30" height="30" patternUnits="userSpaceOnUse"><path d="M30 0H0V30" stroke="#acb2ff" opacity=".11" stroke-width=".45" fill="none"/></pattern></defs>
 <rect width="360" height="149" fill="url(#grid)"/><path d="${world.land}" fill="url(#dots)" fill-rule="evenodd"/>${lines}${pins}</svg></div>
 <div class="route">${legend||'<small>No Received headers found</small>'}</div></section>`
}
function checks(c){
 return `<section class="card pad checks">${title('check','Authentication',helpButton)}
 ${Object.entries(c.auth).map(([key,v])=>{
 const state=v==='pass'?'good':v==='fail'?'danger':v==='unknown'||v==='none'?'neutral':'warn'
 return `<div class="auth"><div><h3>${key.toUpperCase()}</h3><p>${({spf:'Sending server authorization',dkim:'Message signature',dmarc:'Sender domain alignment'})[key]}</p></div><span class="chip ${state}">${icon(state==='good'?'tick':state==='danger'?'x':'info')}${esc(v[0].toUpperCase()+v.slice(1))}</span></div>`
 }).join('')}<p class="footnote">Reported by the email headers. Results haven’t been independently verified.</p></section>`
}
const tabs=['Findings','Message','Headers','Indicators']
function render(){
 const c=current
 $('#subtitle').innerHTML=`<span class="demo"><i></i>${c.demo?'Demo case':'Local case'}</span> Case #${String(c.id).padStart(3,'0')} &nbsp;·&nbsp; ${c.hops.length} mail hop${c.hops.length===1?'':'s'}`
 $('#dashboard').innerHTML=`<div class="overview">${assessment(c)}${renderMap(c)}</div><div class="details"><section class="card"><div class="tabs">${tabs.map((t,i)=>`<button data-a="tab" data-idx="${i}">${t}${i?'':` <span class="count">${c.findings.length}</span>`}</button>`).join('')}</div><div id="pane"></div></section>${checks(c)}</div>`
 tab(0)
}
function related(c){
 if(c.demo)return []
 const identifiers=r=>new Set([
  ...r.hops.map(h=>h.ip).filter(ip=>lookup(ip,ranges)),
  ...r.urls.map(s=>{try{return new URL(s).hostname}catch{return ''}}).filter(Boolean)
 ])
 const mine=identifiers(c)
 return cases.filter(r=>!r.demo&&r!==c).map(r=>({
  id:r.id,shared:[...identifiers(r)].filter(key=>mine.has(key))
 })).filter(x=>x.shared.length)
}
function tab(idx){
 const c=current
 document.querySelectorAll('.tabs button').forEach((b,i)=>{b.classList.toggle('active',idx===i);b.setAttribute('aria-pressed',i===idx)})
 let html=''
 if(idx===0){
  html=c.findings.map(f=>`<div class="entry"><span class="glyph ${f.weight>=20?'danger':f.weight>=10?'warn':''}" style="${f.weight<10?'background:#efedff;color:var(--purple)':''}">${icon(f.kind)}</span><div><h3>${f.title}</h3><p>${esc(f.detail)}</p></div><span class="weight">+${f.weight}</span></div>`).join('')||'<div class="notice">No scoring signals found. This does not establish that the email is safe.</div>'
  if(c.warnings.length)html+=`<div class="notice">${esc(c.warnings.join(' · '))}</div>`
 }else if(idx===1||idx===2){
  html=`<pre>${esc((idx===1?c.body:c.headers)||'Unavailable in this message.')}</pre>`
 }else{
  for(const [type,items] of [['Link',c.urls],['File',c.files],['Relay IP',c.hops.map(h=>h.ip).filter(Boolean)]]){
   html+=items.map(s=>`<div class="block"><span class="chip">${type}</span><code>${esc(s)}</code></div>`).join('')
  }
  if(c.sha256)html+='<div class="block"><span class="chip">File SHA-256</span><code>'+c.sha256+'</code></div>'
  html||='<div class="notice">No links, filenames or relay IPs extracted.</div>'
  const matches=related(c)
  if(matches.length){
   html+='<p class="notice">Shared infrastructure can also come from common email services. Select a case to inspect it.</p>'
   for(const item of matches)html+='<button class="block" data-a="case" data-idx="'+item.id+'"><span>Case #'+item.id+'</span><code>'+esc(item.shared.join(', '))+'</code></button>'
  }
 }
 $('#pane').innerHTML=html
}


function show(title,body){
 $('#dialogTitle').textContent=title
 $('#inside').innerHTML=body
 modal.showModal()
 modal.scrollTop=0
}
function routeDetails(){
 const c=current
 show('Mail relay details',`<p>${c.demo?'Simulated countries for fictional demo IPs.':ranges?'Estimates use offline country data for public IPv4 addresses.':'IP database unavailable in this browser.'} The oldest reported hop appears first. Relays can be forged or proxied and do not establish the sender’s location.</p>
 ${c.hops.map((h,i)=>`<div class="block"><span class="glyph neutral">${i+1}</span><div><b>${esc(h.host)}</b><code>${esc(h.ip||'No address')}</code><p>${esc(h.time)}</p></div><span class="chip">${esc(country(h))}</span></div>`).join('')||'<div class="notice">No Received headers found.</div>'}`)
}
function historyView(){
 show('Case history',`<p>Up to 20 analyses stay in memory until you reload this page. Clear history to return to the demo.</p>
 ${cases.map(c=>`<button class="block" data-a="case" data-idx="${c.id}"><div><b>${esc(c.subject.slice(0,100)||'No subject')}</b><p>#${c.id} · ${c.demo?'Demo':new Date(c.created).toLocaleTimeString()}</p></div><span class="chip ${tone(c)}">${c.risk} / 100</span></button>`).join('')}
 <div class="row"><button class="textbtn" data-a="clear">Clear history</button><button class="btn primary" data-a="new">New analysis</button></div>`)
}
function help(){
 show('How TraceMail works',`<p>Smart India Hackathon 2026 · SIH26106<br>Local prototype for email threat detection and relay analysis.</p>
 <h3>Reading the score</h3><p>Each finding adds the points shown, capped at 100. Scores of 25–64 prompt review. Scores of 65 or more indicate likely phishing. These are experimental thresholds, not probabilities. Low scores do not establish safety.</p>
 <h3>What the model does</h3><p>A small English naïve Bayes classifier trained on 36 synthetic examples compares word patterns. It can contribute 8 points. Other checks examine domains, requests, filenames and reported authentication.</p>
 <h3>Limits of the evidence</h3><p>The first Authentication-Results field is read as supplied. Headers can be forged. Check results in your trusted mail provider. No links are visited, attachments scanned or signatures verified. Some MIME encodings may be missed.</p>
 <h3>Privacy and data</h3><p>Processing runs in this tab. Reports can include private metadata. Country estimates use repacked <a href="https://db-ip.com" target="_blank" rel="noreferrer">DB-IP Lite</a> IPv4 data under <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noreferrer">CC BY 4.0</a>. Country markers use Google DSPL coordinates and Natural Earth outlines. Demo locations are illustrative.</p>`)
}
function newAnalysis(){
 show('New analysis',`<button class="drop" id="drop" data-a="browse">${icon('upload')}Drop an email here or browse<small>.eml or .txt · up to 2 MB</small></button>
 <input type="file" id="file" accept=".eml,.txt,message/rfc822,text/plain" hidden>
 <label for="raw">Or paste the original email</label>
 <textarea spellcheck="false" autocomplete="off" id="raw" placeholder="Paste the message source with full headers for the best results."></textarea>
 <p>Everything is processed locally. Remove private details before exporting reports.</p><p id="err" role="alert"></p>
 <div class="row"><button class="textbtn" data-a="demo">Load demo</button><button class="btn primary" data-a="scan">Analyze email ${icon('arrow')}</button></div>`)
 const drop=$('#drop'),input=$('#file'),box=$('#raw'),error=$('#err')
 const scan=$('[data-a="scan"]')
 box.oninput=()=>{delete box.dataset.digest;drop.querySelector('small').textContent='.eml or .txt · up to 2 MB'}
 async function read(f){
  if(!f||scan.disabled)return
  box.value=''
  box.oninput()
  if(!/\.(eml|txt)$/i.test(f.name)||f.size>2*1024*1024){error.textContent='Choose an .eml or .txt file up to 2 MB.';return}
  scan.disabled=box.disabled=true
  try{
   const bytes=await f.arrayBuffer()
   const raw=new TextDecoder().decode(bytes)
   if(!raw.trim()||raw.includes('\0'))throw Error()
   if(globalThis.crypto?.subtle){
    const hash=await crypto.subtle.digest('SHA-256',bytes)
    box.dataset.digest=Array.from(new Uint8Array(hash),v=>v.toString(16).padStart(2,'0')).join('')
   }
   box.value=raw
   drop.querySelector('small').textContent=f.name
   error.textContent=''
  }catch{error.textContent='Could not read this file as email text.'}
  finally{scan.disabled=box.disabled=false;input.value=''}
 }
 input.onchange=()=>read(input.files[0])
 drop.ondragover=e=>{e.preventDefault();drop.classList.add('over')}
 drop.ondragleave=()=>drop.classList.remove('over')
 drop.ondrop=e=>{e.preventDefault();drop.classList.remove('over');read(e.dataTransfer.files[0])}
}
function report(c){
 const metadata={fileSHA256:c.sha256||null,relatedCases:related(c)}
 return {...metadata,case:c.id,analyzedAt:c.created,demo:c.demo,subject:c.subject,from:c.from,replyTo:c.reply,score:c.risk,assessment:c.verdict,advice:advice(c),findings:c.findings,reportedAuthentication:c.auth,relays:c.hops.map(h=>({...h,country:country(h)})),attachments:c.files,linkHosts:c.urls.map(s=>{try{return new URL(s).hostname}catch{return 'Invalid URL'}}),warnings:c.warnings,limits:'Experimental score. Unverified headers. Relay countries do not identify a person. Demo routes are fictional. IP Geolocation by DB-IP https://db-ip.com (CC BY 4.0, repacked IPv4).'}
}
function download(){
 const a=document.createElement('a')
 a.href=URL.createObjectURL(new Blob([JSON.stringify(report(current),null,2)],{type:'application/json'}))
 a.download='TraceMail-case-'+current.id+'.json'
 a.click()
 setTimeout(()=>URL.revokeObjectURL(a.href),5000)
}
document.addEventListener('click',async event=>{
 const b=event.target.closest('[data-a]')
 if(!b)return
 const n=Number(b.dataset.idx)
 switch(b.dataset.a){
 case 'home':tab(0);window.scrollTo(0,0);break
 case 'tab':tab(n);break
 case 'route':routeDetails();break
 case 'history':historyView();break
 case 'case':current=cases.find(c=>c.id===n);modal.close();render();window.scrollTo(0,0);break
 case 'clear':cases.length=0;openCase(demoSource,true);break
 case 'help':help();break
 case 'new':newAnalysis();break
 case 'close':modal.close();break
 case 'browse':$('#file').click();break
 case 'demo':openCase(demoSource,true);break
 case 'scan':{
  const raw=$('#raw').value.trim()
  if(!raw||new Blob([raw]).size>2097152){$('#err').textContent='Enter a non-empty email up to 2 MB.';break}
  await ready
  if(modal.open&&b.isConnected)openCase(raw,false,$('#raw').dataset.digest)
  break
 }
 case 'export':download();break
 }
})
openCase(demoSource,true)



