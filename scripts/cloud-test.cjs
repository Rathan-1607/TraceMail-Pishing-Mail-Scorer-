const assert=require('node:assert/strict')
const url=process.env.NEXT_PUBLIC_SUPABASE_URL
const headers={apikey:process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY}
;(async()=>{
 const req=async path=>fetch(url+path,{headers,signal:AbortSignal.timeout(10000)})
 const auth=await req('/auth/v1/settings')
 assert.equal(auth.status,200)
 const settings=await auth.json()
 console.log('Email auth:',settings.external.email,'Signups:',!settings.disable_signup)
 const db=await req('/rest/v1/reports?select=id&limit=0')
 console.log('Anonymous database response',db.status)
 assert([401,403].includes(db.status))
 const files=await req('/storage/v1/bucket')
 assert.equal(files.status,200)
 assert(!(await files.json()).some(b=>b.id==='case-reports'))
 console.log('Private bucket hidden from anonymous listing')
})().catch(e=>{console.error(e.message,e.cause?.code);process.exitCode=1})
