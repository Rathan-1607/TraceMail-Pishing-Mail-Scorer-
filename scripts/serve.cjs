const http=require('node:http'),fs=require('node:fs'),path=require('node:path')
const root=path.resolve(__dirname,'../out')
const types={'.html':'text/html; charset=utf-8','.css':'text/css','.js':'text/javascript','.woff2':'font/woff2','.gz':'application/octet-stream','.geojson':'application/geo+json','.txt':'text/plain','.svg':'image/svg+xml','.json':'application/json'}
if(!fs.existsSync(path.join(root,'index.html')))throw Error('Run npm run build first')
const port=Number(process.env.PORT||4320)
const server=http.createServer((req,res)=>{
 const url=(req.url||'').split('?')[0]
 const file=path.resolve(root,url==='/'?'index.html':'.'+url)
 if(!file.startsWith(root+path.sep)||!/^[a-zA-Z0-9_./-]+$/.test(url)||!['GET','HEAD'].includes(req.method)){
  res.writeHead(403).end();return
 }
 fs.readFile(file,(err,buf)=>{
 if(err){res.writeHead(404).end();return}
 res.writeHead(200,{'Content-Type':types[path.extname(file)]||'application/octet-stream','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'})
 res.end(buf)
 })
})
server.listen(port,'127.0.0.1',()=>console.log('TraceMail http://127.0.0.1:'+port))

