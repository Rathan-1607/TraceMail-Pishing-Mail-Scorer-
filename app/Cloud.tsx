"use client"
import {useEffect,useState} from 'react'
import {createClient} from '@supabase/supabase-js'
import {Button,Modal} from './ui'
import {Case,report,reportStatus,id,download} from './model'
import {CloudOff,Download,ShieldCheck,LockKeyhole,Database,Radio,FileSearch,ChevronRight,Archive} from 'lucide-react'
import {motion} from 'motion/react'
const url=process.env.NEXT_PUBLIC_SUPABASE_URL,key=process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY
const client=url&&key?createClient(url,key):null
type Entry={id:string;score:number;created_at:string}
type Snapshot={row:Entry;blob:Blob;body:string}
export default function Cloud({c,all}:{c:Case;all:Case[]}){
 const [owner,user]=useState<string|null>(null)
 useEffect(()=>{
 if(!client)return
 const {data}=client.auth.onAuthStateChange((_,s)=>user(s?.user.id||''))
 return ()=>data.subscription.unsubscribe()
 },[])
 if(!client)return <section className="panel"><h2><CloudOff/>Cloud vault disconnected</h2><p className="mt-4">Analysis is local. No Supabase project configured.</p></section>
 if(owner===null)return <div className="skeleton" role="status" aria-label="Checking session"/>
 return <Vault key={owner} owner={owner} c={c} all={all}/>
}
function Vault({owner,c,all}:{owner:string;c:Case;all:Case[]}){
 const [signup,register]=useState(false)
 const [preview,inspect]=useState<Snapshot|null>(null),[loading,load]=useState(!!owner)
 const [rows,set]=useState<Entry[]>([]),[message,note]=useState(''),[state,live]=useState('Connecting…'),[busy,wait]=useState(false)
 useEffect(()=>{
 if(!client||!owner)return
 const db=client
 let mounted=true,request=0
 async function refresh(){
 const current=++request
 const {data,error}=await db.from('reports').select('id,score,created_at').eq('owner_id',owner).order('created_at',{ascending:false}).limit(100)
 if(!mounted||current!==request)return
 load(false)
 if(error)note(error.message);else set(data||[])
 }
 refresh()
 const channel=db.channel('reports-'+owner).on('postgres_changes',{schema:'public',table:'reports',event:'INSERT',filter:'owner_id=eq.'+owner},refresh).subscribe(s=>{if(mounted){live(s==='SUBSCRIBED'?'Realtime connected':'Realtime unavailable');if(s==='SUBSCRIBED')refresh()}})
 return ()=>{mounted=false;void db.removeChannel(channel)}
 },[owner])
 async function task(action:()=>Promise<void>){
 wait(true);note('')
 try{await action()}catch(e){note((e as Error).message||'Unable to complete request.')}finally{wait(false)}
 }
 const db=client!
 async function view(row:Entry){
 const {data,error}=await db.storage.from('case-reports').download(owner+'/'+row.id+'.json')
 if(error)throw error
 const json=JSON.parse(await data.text())
 if(!json||json.uuid!==row.id||json.risk!==row.score)throw Error('This file does not match the selected report.')
 inspect({row,blob:data,body:JSON.stringify(json,null,2)})
 }
 async function save(){
 const path=owner+'/'+c.uuid+'.json',bucket=db.storage.from('case-reports')
 const payload=await report(c,all)
 const {error}=await bucket.upload(path,new Blob([JSON.stringify(payload)],{type:'application/json'}))
 if(error)throw error
 const result=await db.from('reports').insert({id:c.uuid,score:payload.risk}).select('id,score,created_at').single()
 if(result.error){await bucket.remove([path]);throw result.error}
 set(prev=>[result.data,...prev.filter(x=>x.id!==c.uuid)])
 note('Report archived.')
 }
 return <div className={'vault '+(owner?'authenticated':'')}><section className="panel stack"><h2><LockKeyhole/>Private report archive</h2>
 {!owner?<form className="stack" onSubmit={e=>{e.preventDefault();const f=new FormData(e.currentTarget);task(async()=>{
 const credentials={email:String(f.get('email')),password:String(f.get('password'))}
 const {error,data}=signup?await db.auth.signUp({...credentials,options:{emailRedirectTo:location.origin}}):await db.auth.signInWithPassword(credentials)
 if(error)throw error
 if(signup&&!data.session){note('Check your inbox for the confirmation link, then sign in.');register(false)}
 })}}>
 <p>{signup?'Use your own email to create a private archive.':'Sign in to view and archive reports across your sessions.'}</p>
 <label>Email<input required type="email" autoComplete="username" name="email"/></label><label>Password<input type="password" required autoComplete={signup?'new-password':'current-password'} name="password"/></label><Button variant="primary" disabled={busy}>{signup?'Create account':'Sign in to Supabase'}</Button>
 <button type="button" className="textbtn" disabled={busy} onClick={()=>{register(!signup);note('')}}>{signup?'Already registered? Sign in':'Create a vault account'}</button></form>:<>
 <div className="line"><p aria-live="polite">{state}</p><button disabled={busy} onClick={()=>task(async()=>{const {error}=await db.auth.signOut({scope:'local'});if(error)throw error})}>Sign out</button></div>
 <p>Archiving uploads the JSON report with email addresses, subject, domains, file names and relay details. The original message body and raw headers stay local.</p>
 <Button disabled={busy||!c.forensic||c.demo||rows.some(x=>x.id===c.uuid)} onClick={()=>task(save)}>{c.demo?'Analyze a non-demo case to archive it':reportStatus(c)||'Archive '+id(c)}</Button>
 {loading?<div className="skeleton" role="status" aria-label="Loading reports"/>:rows.length===0&&!message?<div className="empty"><Archive/><h3>No archived reports</h3><p>Analyze a local email first. The demo is excluded from cloud storage.</p></div>:null}
 {rows.map(r=><motion.button layout="position" initial={{opacity:0}} animate={{opacity:1}} className="caseRow" disabled={busy} key={r.id} onClick={()=>task(()=>view(r))}><FileSearch/><div><h4>{new Date(r.created_at).toLocaleString()}</h4><p>{r.id.slice(0,8)}</p></div><span className={'tag '+(r.score>=65?'red':r.score>=25?'amber':'muted')}>{r.score} / 100</span><ChevronRight/></motion.button>)}
 {preview&&<Modal title="Archived report" close={()=>inspect(null)}><p>Archived {new Date(preview.row.created_at).toLocaleString()}</p><pre>{preview.body}</pre><Button onClick={()=>download(preview.row.id+'.json',preview.blob)}><Download/>Download JSON</Button></Modal>}</>}
 {message&&<p role="status">{message}</p>}</section>
 {!owner&&<section className="panel vault-info"><div className="vault-seal"><ShieldCheck/></div><h3>You choose what leaves this device</h3>
 <div><Database/><div><h4>Private storage</h4><p>Only reports you archive are uploaded. Message bodies and raw headers stay local.</p></div></div>
 <div><Radio/><div><h4>Updates across sessions</h4><p>New reports appear in your open vault when Realtime is connected.</p></div></div>
 <div><FileSearch/><div><h4>Review before exporting</h4><p>Inspect stored JSON for addresses and other sensitive metadata before downloading it.</p></div></div></section>}</div>
}
