"use client"
import {useRef,useState} from 'react'
import {UploadCloud,FileCheck,ScanLine} from 'lucide-react'
import {motion} from 'motion/react'
import {Button} from './ui'
const steps=['Parse','MIME','Route','Classify','Score']
export type UploadMeta={filename?:string;sizeBytes?:number;method?:'file-upload'|'paste-text'}
export default function Upload({submit,stage,loadDemo}:{submit:(s:string,d:string,sample?:boolean,meta?:UploadMeta)=>void;stage:string;loadDemo:()=>void}){
 const file=useRef<HTMLInputElement>(null)
 const [raw,set]=useState(''),[digest,setDigest]=useState(''),[name,setName]=useState(''),[drag,hover]=useState(false),[err,error]=useState(''),[progress,update]=useState(-1)
 const busy=progress>=0||!!stage
 async function read(f?:File){
 if(!f||busy)return
 error('');set('');setDigest('');setName('')
 if(!/\.(eml|txt)$/i.test(f.name)||f.size>2097152)return error('Select a .txt or .eml file up to 2 MB.')
 const reader=new FileReader()
 reader.onprogress=e=>{if(e.lengthComputable)update(e.loaded/e.total)}
 reader.onerror=()=>{error('Unable to read the selected file.');update(-1)}
 reader.onload=async()=>{
 try{
 const buf=reader.result as ArrayBuffer
 const text=new TextDecoder().decode(buf)
 if(!text.trim()||text.includes('\0'))throw Error()
 const hash=await crypto.subtle.digest('SHA-256',buf)
 setDigest(Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join(''))
 set(text);setName(f.name)
 }catch{error('The file could not be processed. Check that it contains email text.')}finally{update(-1)}
 }
 update(0);reader.readAsArrayBuffer(f)
 }
 return <>
 <button className={'drop '+(drag?'drag':'')} disabled={busy} onClick={()=>file.current?.click()} onDragOver={e=>{e.preventDefault();hover(true)}} onDragLeave={()=>hover(false)} onDrop={e=>{e.preventDefault();hover(false);read(e.dataTransfer.files[0])}}>
 <motion.span animate={{y:drag?-6:0,scale:drag?1.15:1}}>{name?<FileCheck/>:<UploadCloud/>}</motion.span>
 {name||'Drop an email or browse files'}<p>.eml or .txt · 2 MB maximum</p></button>
 <input ref={file} hidden type="file" accept=".eml,.txt" onChange={e=>{read(e.target.files?.[0]);e.target.value=''}}/>
 <label className="block mt-5">Or paste the email with full headers<textarea disabled={busy} spellCheck={false} rows={6} value={raw} placeholder="Paste original message source…" onChange={e=>{set(e.target.value);setDigest('');setName('');error('')}}/></label>
 <p>Analysis runs locally. Links and attachments stay unopened.</p>
 {err&&<p role="alert" className="red">{err}</p>}
 {busy&&<motion.div role="status" className="mt-4" initial={{opacity:0,y:4}} animate={{opacity:1,y:0}}>{stage||'Reading file'}<div className="stage-track" aria-hidden="true">{steps.map((s,i)=>{const activeIdx=steps.findIndex(k=>stage.toLowerCase().includes(k.toLowerCase()));const cls=stage?(i<activeIdx?'done':i===activeIdx?'now':''):'';return <span key={s} className={'stage-pill '+cls}>{s}</span>})}</div><progress aria-label="Analysis" value={stage?undefined:progress} max={1}/></motion.div>}
 <div className="line mt-5"><button disabled={busy} className="textbtn" onClick={loadDemo}>Open demo</button><Button variant="primary" disabled={busy||!raw.trim()} onClick={()=>new Blob([raw]).size>2097152?error('Message exceeds 2 MB'):submit(raw,digest,false,{filename:name||undefined,sizeBytes:new Blob([raw]).size,method:digest&&name?'file-upload':'paste-text'})}><ScanLine/>Analyze email</Button></div></>
}
