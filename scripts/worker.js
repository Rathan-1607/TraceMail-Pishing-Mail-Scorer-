let rangesPromise
async function load(){
 const res=await fetch('/ranges.gz',{signal:AbortSignal.timeout(5000)})
 if(!res.ok)throw Error()
 return new DataView(await new Response(res.body.pipeThrough(new DecompressionStream('gzip'))).arrayBuffer())
}
self.onmessage=async({data:{raw,digest,demo}})=>{
 const stage=name=>postMessage({stage:name})
 try{
  let ranges
  if(!demo){
   stage('Loading IP ranges')
   try{ranges=await (rangesPromise??=load())}catch{rangesPromise=null}
  }
  const result=analyze(raw,ranges,demo,stage)
  if(!ranges&&!demo)result.warnings.push('Country database unavailable')
  postMessage({result:{...result,digest,created:new Date().toISOString(),uuid:crypto.randomUUID()}})
 }catch{postMessage({error:'Could not analyze this message. Check the format and try again.'})}
}
