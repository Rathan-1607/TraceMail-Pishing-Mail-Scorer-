const https = require('node:https')
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const {execFileSync} = require('node:child_process')
const ts = require('typescript')
const sharp = require('sharp')

function localTls(test) {
  const passphrase = crypto.randomBytes(32).toString('hex')
  const encoded = execFileSync('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-File', path.join(__dirname,'certificate.ps1'),
    '-Mode', test ? 'Test' : 'Serve',
  ], {windowsHide:true, env:{...process.env, TRACEMAIL_PFX_PASSWORD:passphrase}})
  return {pfx:Buffer.from(encoded.toString().trim(),'base64'), passphrase}
}

async function createServer(test = false) {
  // The server can only return these assets. It never accepts a message or mailbox ID.
  const assets = new Map()
  function asset(url, type, data) {
    assets.set(url, {type, data})
  }
  const read = file => fs.readFileSync(path.resolve(__dirname,file))
  for (const name of ['pane.html','commands.html','index.html']) {
    asset('/'+name, 'text/html; charset=utf-8', read(name))
  }
  asset('/manifest.xml','application/xml',read('manifest.xml'))
  asset('/style.css','text/css',read('style.css'))
  for (const name of ['pane.js','commands.js']) asset('/'+name,'text/javascript',read(name))
  for (const name of ['analyzer.js','ml-model.json','ranges.gz']) {
    const type = name.endsWith('.gz') ? 'application/octet-stream' : name.endsWith('.json') ? 'application/json' : 'text/javascript'
    asset('/'+name, type, read('../public/'+name))
  }
  // Keep the add-in independent of the Next.js build. Serve the shared TypeScript
  // modules at their exact extensionless import URLs, with the proper JS MIME type.
  for (const name of ['schema','auth','custody','attachments','engine','ml']) {
    const source = read('../app/forensics/'+name+'.ts').toString()
    const js = ts.transpileModule(source, {
      compilerOptions:{target:ts.ScriptTarget.ES2022, module:ts.ModuleKind.ESNext},
    }).outputText
    asset('/forensics/'+name, 'text/javascript', js)
  }
  const logo = read('../app/icon.svg')
  for (const size of [16,32,64,80,128]) {
    const png = await sharp(logo,{density:384}).resize(size,size).png().toBuffer()
    asset('/icon-'+size+'.png','image/png',png)
  }
  return https.createServer(localTls(test), (req,res) => {
    if (req.headers.host !== 'localhost:'+req.socket.localPort) return res.writeHead(421).end()
    if (!['GET','HEAD'].includes(req.method)) return res.writeHead(405).end()
    const url = req.url.split('?')[0]
    const file = assets.get(url === '/' ? '/index.html' : url)
    if (!file) return res.writeHead(404).end()
    res.writeHead(200,{
      ...(url==='/manifest.xml' ? {'Content-Disposition':'attachment; filename="TraceMail.xml"'} : {}),
      'Content-Type':file.type,
      'X-Content-Type-Options':'nosniff',
      'Referrer-Policy':'no-referrer',
      'Cache-Control':'no-store',
      'Content-Security-Policy':[
        "default-src 'none'", "script-src 'self' https://appsforoffice.microsoft.com",
        "worker-src 'self'", "connect-src 'self' https://appsforoffice.microsoft.com",
        "img-src 'self' data:", "style-src 'self' 'unsafe-inline'", "base-uri 'none'", "form-action 'none'",
        "frame-ancestors 'self' https://*.office.com https://*.office365.com https://*.live.com https://*.cloud.microsoft https://*.outlook.com https://*.microsoft365.com",
      ].join('; '),
    })
    res.end(req.method === 'HEAD' ? undefined : file.data)
  })
}

module.exports = {createServer}
if (require.main === module) {
  createServer().then(server => {
    server.on('error',e=>{
      console.error(e.code==='EADDRINUSE'?'Port 4322 is busy. Check https://localhost:4322/ for an existing panel.':e.message)
      process.exitCode = 1
    })
    server.listen(4322,'127.0.0.1',()=>console.log('TraceMail for Outlook: https://localhost:4322/  (Ctrl+C to stop)'))
  }).catch(error=>{console.error(error.message);process.exitCode=1})
}
