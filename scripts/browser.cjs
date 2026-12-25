const {chromium}=require('playwright-core')
const fs=require('node:fs'),assert=require('node:assert/strict')
const folder=process.argv.includes('--baseline')?'audit/before':'audit/after'
fs.mkdirSync(folder,{recursive:true})
const url='http://127.0.0.1:4320'
const msg='From: lab@campus.example\nReceived: from relay.example [8.8.8.8] by inbox.example\nSubject: Weekly notes\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\nX-Private: header-secret\n'+Array.from({length:30},(_,i)=>'X-Test-'+i+': padding').join('\n')+'\n\nMeeting on Monday https://site.example/test?token=query-secret#fragment-secret'
async function suite(browser,w,h){
 const p=await browser.newPage({viewport:{width:w,height:h},acceptDownloads:true})
 const failures=[]
 p.on('console',m=>{if(['warning','error'].includes(m.type()))console.log(w,m.type(),m.text().slice(0,150))})
 p.on('requestfailed',r=>console.log(w,r.failure()?.errorText,r.url().slice(0,100)))
 p.on('pageerror',err=>{failures.push(err.message);console.log('Page error',err.message.slice(0,300))})
 p.on('response',r=>{if(r.status()>=400)console.log(r.status(),r.url().slice(-100))})
 p.setDefaultTimeout(7000)
 const btn=name=>p.getByRole('button',{name,exact:true})
 const click=name=>btn(name).first().click()
 const shot=async name=>{
 await p.evaluate(()=>document.fonts.ready)
 await p.waitForTimeout(420)
 const overflow=await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth)
 assert(overflow<3,'horizontal overflow '+w+' '+name+' '+overflow)
 await p.screenshot({path:folder+'/'+w+'-'+name+'.png',fullPage:true})
 }
 const nav=async name=>{if(w<=980)await click('Open navigation');await click(name)}
 const close=()=>p.keyboard.press('Escape')
 try{
 await p.goto(url)
 await p.getByText('Likely phishing',{exact:true}).waitFor()
 await p.waitForTimeout(820)
 await shot('main')
 await click('Help');await shot('help');await close()
 await click('Explain threat score');await close()
 await click('Search commands');await close()
 if(w<=980){await click('Open navigation');await click('Close navigation')}
 for(const button of await p.locator('.hop button').all()){await button.click();await close()}
 if(process.argv.includes('--preview'))return
 await click('Toggle theme');await shot('light')
 await click('Toggle theme')
 if(w>980){await click('Toggle sidebar');await shot('mini');await click('Toggle sidebar')}
 await click('Replay route')
 await click('Expand route')
 await p.locator('[role=dialog] .step').first().click()
 await click('Next hop')
 await p.getByText('2 seconds',{exact:true}).waitFor()
 await shot('inspector')
 await p.locator('.step').last().click()
 await p.getByText('4 seconds',{exact:true}).waitFor()
 await click('Previous');await close()
 await click('Interactive globe')
 await p.locator('.maplibregl-canvas,.orb canvas').first().waitFor()
 await p.waitForTimeout(650)
 await shot('globe')
 if(await p.locator('.point').count()){
 if(await p.locator('.orb').count()){
 await p.locator('.orb canvas').press('ArrowRight')
 await click('Zoom in');await click('Zoom out');await click('Reset globe')
 }
 await p.locator('.point:visible').first().click()
 await close()
 }
 await click('Flat map')
 for(const name of ['Message','Headers','Indicators']){await click(name);await shot(name)}
 await p.locator('.tabs button').first().click()
 for(const button of await p.locator('.rowbutton').all()){await button.click();await button.click()}
 await p.locator('.rowbutton').first().click()
 await shot('expanded')
 await click('Export')
 const download=p.waitForEvent('download')
 await click('Download JSON')
 const data=JSON.parse(fs.readFileSync(await (await download).path(),'utf8'))
 assert(!data.body&&!data.headers&&!data.urls)
 assert.equal(data.risk,data.forensic.score.combinedRisk)
 assert.equal(data.verdict,data.forensic.score.verdict)
 await p.waitForFunction(risk=>document.querySelector('.metertext strong')?.textContent===String(risk),data.risk)
 await click('New analysis')
 await shot('upload')
 await p.locator('input[type=file]').setInputFiles({name:'empty.txt',mimeType:'text/plain',buffer:Buffer.from('')})
 await p.getByRole('alert').waitFor()
 await p.locator('input[type=file]').setInputFiles({name:'case.eml',mimeType:'message/rfc822',buffer:Buffer.from(msg)})
 await click('Analyze email')
 await p.getByText('Weekly notes',{exact:true}).waitFor()
 await click('Export')
 const saved=p.waitForEvent('download')
 await click('Download JSON')
 const json=fs.readFileSync(await (await saved).path(),'utf8')
 const file=JSON.parse(json)
 for(const secret of ['header-secret','query-secret','fragment-secret','site.example/test'])assert(!json.includes(secret))
 assert.equal(file.forensic.headersSummary.length,0)
 assert(file.forensic.hops.every(h=>!h.rawHeader))
 assert(file.forensic.urlsSanitized.length>0&&file.forensic.urlsSanitized.every(u=>!u.raw))
 const {reportSha256,...record}=file.forensic
 function canonical(value){
  if(value===null||typeof value!=='object')return JSON.stringify(value)
  if(Array.isArray(value))return '['+value.map(canonical).join(',')+']'
  return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}'
 }
 assert.equal(require('node:crypto').createHash('sha256').update(canonical(record)).digest('hex'),reportSha256)
 await click('Indicators')
 await p.getByText(/SHA-256/).waitFor()
 await click('New analysis')
 await p.locator('textarea').fill(msg.replace('Weekly notes','Meeting notes'))
 await click('Analyze email')
 await p.getByText('Meeting notes',{exact:true}).waitFor()
 await nav('Relationships')
 await p.locator('.entity').first().waitFor()
 await p.locator('.entity').first().click()
 await shot('network')
 for(const button of await p.locator('.react-flow__controls button').all()){await button.click();await p.waitForTimeout(290)}
 await p.locator('.graph + p').first().waitFor()
 await p.locator('summary').first().click()
 await p.locator('.caseRow').last().click()
 await nav('Timeline');await shot('timeline')
 await p.locator('.timeline button').first().click();await close()
 await nav('Case library')
 await p.locator('input[type=search]').fill('missing')
 await p.getByText(/No matches/).waitFor()
 await p.locator('input[type=search]').fill('')
 await p.locator('.panel svg').first().waitFor()
 await shot('history')
 await p.locator('.panel svg path[fill]').last().hover({force:true})
 await p.locator('.caseRow').first().click()
 await nav('Case library')
 await nav('Cloud vault')
 await p.getByText(/Cloud vault disconnected|Private report archive/).first().waitFor()
 if(await btn('Create a vault account').count()){
 await click('Create a vault account')
 await click('Already registered? Sign in')
 }
 await shot('cloud')
 await nav('Preferences')
 await shot('preferences')
 await p.getByRole('switch').nth(1).click()
 await p.getByRole('switch').nth(2).click()
 await nav('Relationships')
 await p.getByText('8.8.8.8',{exact:false}).first().waitFor()
 await p.keyboard.press('Control+k')
 await p.getByRole('dialog').getByRole('searchbox').fill('weekly')
 await shot('palette')
 await p.keyboard.press('Enter')
 await p.getByText('Weekly notes',{exact:true}).waitFor()
 await nav('Case library');await click('Clear history');await click('Clear local cases')
 await p.getByText('Likely phishing',{exact:true}).waitFor()
 assert.deepEqual(failures,[])
 console.log('PASS',w)
 }catch(e){
 console.error('FAIL',w,e.message.slice(0,450),e.stack?.split('\n').filter(s=>s.includes('browser.cjs')).slice(-2))
 await p.screenshot({path:'screens/'+w+'-failed.png'})
 process.exitCode=1
 }finally{await p.close()}
}
async function stalledRequests(browser){
 const p=await browser.newPage()
 const click=name=>p.getByRole('button',{name,exact:true}).first().click()
 try{
  p.setDefaultTimeout(12000)
  await p.route('**/ml-model.json',()=>{})
  await p.route('**/ranges.gz',()=>{})
  await p.goto(url)
  await click('Export')
  const save=p.getByRole('dialog').locator('button:disabled')
  await save.waitFor()
  assert.equal(await p.getByText('Download JSON',{exact:true}).count(),0)
  await p.getByRole('button',{name:'Download JSON'}).waitFor()
  await p.keyboard.press('Escape')
  await p.unroute('**/ml-model.json')
  async function analyze(){
   await click('New analysis')
   await p.locator('textarea').fill(msg)
   await click('Analyze email')
   await p.getByRole('dialog').getByRole('status').waitFor()
  }
  await analyze()
  await p.keyboard.press('Escape')
  await p.getByRole('dialog').waitFor({state:'hidden'})
  await analyze()
  await p.getByText('Weekly notes',{exact:true}).waitFor()
  await p.getByText(/Country database unavailable/).first().waitFor()
  await click('Export')
  await p.getByRole('button',{name:'Download JSON'}).waitFor()
  console.log('PASS stalled requests, cancellation and retry')
 }finally{await p.close()}
}
;(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true,args:['--disable-background-networking']})
 try{await stalledRequests(browser);await Promise.all([[1440,945],[820,1100],[390,844]].map(([w,h])=>suite(browser,w,h)))}finally{await browser.close()}
})().catch(e=>{console.error(e.message);process.exitCode=1})



