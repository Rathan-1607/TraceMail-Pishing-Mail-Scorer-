process.chdir(__dirname)
const {analyze,lookup}=require('./engine')
const fs=require('node:fs')
const assert=require('node:assert/strict')
const test=require('node:test')
const demo=fs.readFileSync('ui.js','utf8').split(String.fromCharCode(96))[1]
const built=fs.readFileSync('index.html','utf8')
const geo=JSON.parse(built.match(/const world=(.*)/)[1])
const data=require('node:zlib').gunzipSync(Buffer.from(geo.compressed,'base64'))
const ranges=new DataView(data.buffer,data.byteOffset,data.byteLength)
test('demo locations are never applied to user messages',()=>{
 const c=analyze(demo,ranges,true)
 assert.deepEqual(c.hops.map(h=>h.code),['US','DE','IN'])
 assert.deepEqual(analyze(demo,ranges).hops.map(h=>h.code),['','',''])
 assert.equal(c.risk,90)
 assert.equal(c.verdict,'Likely phishing')
 assert.equal(c.findings.length,6)
})
test('country lookup excludes private and malformed IPs',()=>{
 assert.equal(lookup('8.8.8.8',ranges),'US')
 for(const s of ['10.0.0.1','172.25.10.11','192.168.1.1','100.72.0.8','999.100.1.1','::1',''])assert.equal(lookup(s,ranges),'')
})
test('folded headers and encoded message',()=>{
 const c=analyze('Subject: =?UTF-8?B?TWVldGluZw==?=\r\nFrom: info@campus.example\r\nAuthentication-Results: mx;\r\n spf=pass; dkim=pass;\r\n dmarc=pass\r\nContent-Transfer-Encoding: base64\r\n\r\nV2Vla2x5IHRlYW0gbWVldGluZw==')
 assert.equal(c.subject,'Meeting')
 assert.equal(c.body,'Weekly team meeting')
 assert.equal(c.verdict,'Few signals')
 assert.equal(c.auth.dmarc,'pass')
})
test('multipart message and filename only',()=>{
 const c=analyze('Content-Type: multipart/mixed; boundary="split"\n\n--split\nContent-Type: text/html\nContent-Transfer-Encoding: quoted-printable\n\n<a href=3D"https://host.example/test">View</a>\n--split\nContent-Disposition: attachment; filename="demo.docm"\n\nunread content\n--split--')
 assert.deepEqual(c.files,['demo.docm'])
 assert.deepEqual(c.urls,['https://host.example/test'])
 assert.equal(c.body,'View')
 assert.equal(c.risk,30)
})
test('plain text, missing headers and failed authentication',()=>{
 assert.equal(analyze('https://site.example').urls.length,1)
 assert.equal(analyze('Check this message').verdict,'Inconclusive')
 assert.equal(analyze('From: a@site.example\nAuthentication-Results: mx; spf=fail\n\nMeeting').verdict,'Inconclusive')
 assert.equal(analyze('Received: from a [IPv6:2001:db8::1] by mail.example').hops[0].ip,'2001:db8::1')
})
test('score cap and malformed MIME',()=>{
 assert.equal(analyze(demo.replace('From:', 'From: first@other.example\nFrom:')).risk,100)
 assert.ok(analyze('Content-Type: multipart/alternative\n\nx').warnings.includes('Missing MIME boundary'))
})
if(process.argv.includes('--browser')){
 const run=async()=>{
  const check=(b,name)=>{if(!b)throw Error(name)}
  const click=a=>$('[data-a="'+a+'"]').click()
  await ready
  check(ranges,'database')
  check(current.risk===90,'demo')
  click('route');check(modal.open,'hops');click('close')
  click('new')
  const dt=new DataTransfer()
  const message='Received: from mail.example [8.8.8.8] by mx.example\nFrom: test@campus.example\nSubject: <img src=x>\nAuthentication-Results: mx; spf=pass\n\nWeekly meeting notes https://campus.example/secret'
  dt.items.add(new File([message],'test.eml'))
  $('#file').files=dt.files
  await $('#file').onchange()
  click('scan');await ready
  check(current.hops[0].code==='US','location')
  check(current.sha256.length===64,'file hash')
  check(!document.querySelector('img'),'escaping')
  check(!JSON.stringify(report(current)).includes('/secret'),'report privacy')
  click('new');$('#raw').value=message;click('scan');await ready
  check(related(current).length===1,'correlation')
  for(const t of document.querySelectorAll('.tabs button'))t.click()
  click('history');click('clear')
  check(cases.length===1&&current.demo,'reset')
  document.body.dataset.passed='yes'
 }
 fs.writeFileSync('check.html',built.replace('</body>',()=>'<script>('+run.toString()+')().catch(e=>document.body.dataset.error=e.message)</script></body>'))
 fs.writeFileSync('mobile.html','<body style="margin:0"><iframe style="border:none;width:390px;height:1090px" src="index.html"></iframe></body>')
}

