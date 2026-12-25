// Local integration test. Only Office.js is simulated; the worker, MIME parser,
// scoring pipeline, model and localhost TLS server run as shipped.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const {chromium} = require('playwright-core')
const {createServer} = require('./server.cjs')
const installOrigin = 'https://localhost:4322'
const fixture = [
  'From: Unit Test <lab@campus.example>',
  'To: reader@inbox.example',
  'Subject: Weekly notes <img src=x onerror=alert(1)>',
  'Received: from relay.example [8.8.8.8] by inbox.example; Fri, 25 Dec 2026 08:12:00 +0000',
  'Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass',
  '', 'Meeting on Monday. See https://campus.example/notes?private=never-send',
].join('\r\n')

async function check(browser, origin) {
  const page = await browser.newPage({ignoreHTTPSErrors:true,viewport:{width:320,height:720}})
  page.setDefaultTimeout(13000)
  const errors = []
  const requests = []
  page.on('pageerror', e=>errors.push(e.message))
  page.on('request', r=>requests.push([r.method(),r.url()]))
  page.on('response', r=>{if (r.status()>=400) errors.push(r.status()+' '+r.url())})
  page.on('console', m=>{if(m.type()==='error') console.error(m.text().slice(0,220))})
  await page.route('https://appsforoffice.microsoft.com/lib/1/hosted/office.js', route=>route.fulfill({
    contentType:'text/javascript',
    body:`
      window.test = {id:1, read:0, supported:true, mode:'ok', encoded:'${Buffer.from(fixture).toString('base64')}'}
      const mailbox = {
        get item(){
          return {
            itemId:String(test.id),
            getAsFileAsync(cb){
              test.read++
              if (test.mode==='wait') { test.complete=cb;return }
              cb({status:test.mode,value:test.encoded})
            },
          }
        },
        addHandlerAsync(type,handler,cb){test.change=handler;cb({status:'ok'})},
      }
      window.Office = {
        onReady: async()=>({host:'Outlook'}), HostType:{Outlook:'Outlook'},
        context:{mailbox,requirements:{isSetSupported:(api,ver)=>test.supported&&api==='Mailbox'&&ver==='1.14'}},
        EventType:{ItemChanged:'itemChanged'}, AsyncResultStatus:{Succeeded:'ok'},
      }
    `
  }))
  const manifest = fs.readFileSync(path.join(__dirname,'manifest.xml'),'utf8')
  assert.match(manifest,/<Permissions>ReadItem<\/Permissions>/)
  assert(!manifest.includes('ReadWriteMailbox'))
  const xml = await page.request.get(origin+'/manifest.xml')
  assert.equal(await xml.text(),manifest)
  assert.match(xml.headers()['content-disposition'],/attachment/)
  const assets = new Set([...manifest.matchAll(/https:\/\/localhost:4322\/[^"]*/g)].map(m=>m[0]))
  for(const url of assets){
    const asset = await page.request.get(url.replace(installOrigin,origin))
    assert.equal(asset.status(),200,url)
    if(url.endsWith('.png')){
      const png = await asset.body()
      const size = Number(url.match(/icon-(\d+)/)[1])
      assert.equal(png.readUInt32BE(16),size)
      assert.equal(png.readUInt32BE(20),size)
    }
  }
  assert.equal((await page.request.post(origin+'/pane.html')).status(),405)
  assert.equal((await page.request.get(origin+'/.env.local')).status(),404)
  await page.goto(origin+'/pane.html')
  const report = page.locator('#report')
  const status = page.locator('#status')
  const retry = page.locator('#retry')
  await report.waitFor()
  assert.equal(await page.evaluate(()=>test.read),1)
  assert.equal(await page.locator('#subject').textContent(),fixture.split('\r\n')[2].slice(9))
  assert.equal(await report.locator('img').count(),0)
  assert.equal(await page.locator('#route li').count(),1)
  assert.match(await page.locator('#auth').textContent(),/pass/i)
  const score = Number(await page.locator('#risk').textContent())
  assert(Number.isFinite(score)&&score>=0&&score<=100)
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
  assert(!/Model unavailable/.test(await page.locator('#warnings').innerText()))
  console.log('PASS manifest URLs, local scoring, route, authentication, message rendering and narrow panel')
  await page.evaluate(()=>{test.mode='wait';test.id++;test.change()})
  assert(await report.isHidden())
  assert.equal(await page.locator('#subject').textContent(),'')
  await retry.click()
  await page.evaluate(()=>{test.id++;test.change();test.complete({status:'ok',value:test.encoded})})
  assert(await report.isHidden())
  assert.equal(await page.evaluate(()=>test.read),2)
  await page.evaluate(()=>test.mode='failed')
  await retry.click()
  assert.match(await status.textContent(),/could not provide/)
  await page.evaluate(()=>{test.mode='ok';test.encoded='not valid base64!'})
  await retry.click()
  await page.getByText(/unreadable/).waitFor()
  await page.evaluate(()=>test.encoded=btoa('x'.repeat(2*1024*1024+1)))
  await retry.click()
  await page.getByText(/exceeds the 2 MB/).waitFor()
  await page.evaluate(()=>{test.supported=false;test.change()})
  const before = await page.evaluate(()=>test.read)
  await retry.click()
  assert.match(await status.textContent(),/\.eml/)
  assert.equal(await page.evaluate(()=>test.read),before)
  await page.evaluate(()=>{
    test.supported=true
    test.encoded=btoa('From: author@campus.example\r\nSubject: Another message\r\n\r\nSecond message')
    test.id++
    test.change()
  })
  await retry.click()
  await report.waitFor()
  assert.equal(await page.locator('#subject').textContent(),'Another message')
  assert.deepEqual(errors,[])
  for (const [method,url] of requests) {
    assert.equal(method,'GET')
    assert(url.startsWith(origin+'/')||url==='https://appsforoffice.microsoft.com/lib/1/hosted/office.js')
    assert(!url.includes('never-send'))
  }
  console.log('PASS selection changes, late callbacks, failed reads, invalid MIME transport, size, capability, retry and network scope')
}

async function main(){
  const server = await createServer(true)
  await new Promise((resolve,reject)=>server.once('error',reject).listen(0,'127.0.0.1',resolve))
  let browser
  try{
    browser=await chromium.launch({channel:'chrome',headless:true})
    await check(browser,'https://localhost:'+server.address().port)
  }finally{
    await browser?.close()
    server.close()
  }
}
main().catch(error=>{console.error(error);process.exitCode=1})
