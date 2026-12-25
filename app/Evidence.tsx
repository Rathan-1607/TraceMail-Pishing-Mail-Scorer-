"use client"
import {useState} from 'react'
import {motion,AnimatePresence} from 'motion/react'
import {UserRoundX,KeyRound,ShieldX,Clock,Link as LinkIcon,BrainCircuit,FileWarning,ChevronDown,Check,X,Minus,ShieldCheck,Mail,ShieldAlert,Paperclip,Fingerprint} from 'lucide-react'
import {Case,links,id,reportStatus} from './model'
import {verifyReportIntegrity,verifyCustodyChain} from './forensics/custody'
import {correlateReport} from './forensics/campaign'
const icons={user:UserRoundX,key:KeyRound,shield:ShieldX,clock:Clock,link:LinkIcon,spark:BrainCircuit,file:FileWarning}
export function Evidence({c,all,select}:{c:Case;all:Case[];select:(c:Case)=>void}){
 const [tab,setTab]=useState('Findings'),[open,setOpen]=useState(-1),[check,setCheck]=useState('')
 const related=links(c,all)
 const v2=c.forensic
 const campLinks=v2?correlateReport(v2,all.filter(x=>x.forensic).map(x=>x.forensic!)):[]
 const data=[['From',c.from],['Reply-To',c.reply],['Subject',c.subject]]
 async function runVerify(){
  if(!v2){setCheck('Forensic v2 record still initializing.');return}
  const rep=await verifyReportIntegrity(v2)
  const ch=await verifyCustodyChain(v2.custodyChain)
  setCheck(`${rep.ok?'✓':'✗'} Report SHA-256: ${rep.reason} · ${ch.ok?'✓':'✗'} Custody chain: ${ch.reason}`)
 }
 return <div className="lower">
 <section className="panel evidence">
 <div className="tabs">{['Findings','Message','Headers','Indicators','Attachments','Integrity'].map(t=><button key={t} aria-pressed={tab===t} onClick={()=>{setTab(t);setCheck('')}}>{t}{t==='Findings'&&<small>{c.findings.length}</small>}{t==='Attachments'&&v2?.attachments.length?<small>{v2.attachments.length}</small>:null}{tab===t&&<motion.b layoutId="tab" transition={{type:'spring',stiffness:420,damping:34}}/>}</button>)}</div>
 <AnimatePresence mode="wait" initial={false}>
 <motion.div key={c.uuid+tab} initial={{opacity:0,y:6}} animate={{opacity:1,y:0}} exit={{opacity:0,y:-4}} transition={{duration:.18,ease:'easeOut'}}>
 {tab==='Findings'?<motion.div initial="hidden" animate="show" variants={{hidden:{},show:{transition:{staggerChildren:.05}}}}>
 {c.findings.map((f,i)=>{
 const Icon=icons[f.kind as keyof typeof icons]||ShieldAlert
 const evidence:Record<string,string>={user:c.from+' → '+c.reply,shield:Object.entries(c.auth).map(([k,v])=>k.toUpperCase()+' '+v).join(' · '),link:c.urls.join('\n'),file:c.files.join('\n'),spark:v2?.ml&&!v2.ml.fallbackUsed?'The local model uses synthetic examples and can contribute up to 12 points.':'The fallback classifier uses synthetic examples and can contribute up to 8 points.'}
 return <motion.div key={i} variants={{hidden:{opacity:0,x:-8},show:{opacity:1,x:0,transition:{duration:.24,ease:'easeOut'}}}} className="finding"><button className="rowbutton" aria-expanded={open===i} onClick={()=>setOpen(open===i?-1:i)}><span className={'glyph '+(f.weight>=20?'red':f.weight>=10?'amber':'purple')}><Icon/></span><div><h4>{f.title}</h4><p>{f.detail}</p></div><code>+{f.weight}</code><ChevronDown/></button>
 <AnimatePresence initial={false}>{open===i&&<motion.div initial={{height:0,opacity:0}} animate={{height:'auto',opacity:1}} exit={{height:0,opacity:0}} className="overflow-hidden"><pre>{evidence[f.kind]||c.subject+'\n'+c.body.slice(0,1200)}</pre></motion.div>}</AnimatePresence></motion.div>
 })}
 {!c.findings.length&&<p className="empty">No scoring signals found. Verify the sender separately.</p>}
 {c.warnings.length>0&&<p className="empty">{c.warnings.join(' · ')}</p>}</motion.div>
 :tab==='Indicators'?<div className="p-5">{[...c.urls,...c.files,...c.hops.map(h=>h.ip).filter(Boolean),c.digest&&'SHA-256 '+c.digest].filter(Boolean).map((v,i)=><pre key={i}>{v}</pre>)}
 {!c.urls.length&&!c.files.length&&!c.hops.some(h=>h.ip)&&!c.digest&&<p>No links, filenames, addresses or file fingerprint available.</p>}
 {campLinks.length>0?<div className="mt-4"><p className="muted mb-2">Campaign correlations (excludes common providers):</p>{campLinks.map(l=><button className="textbtn block" key={l.caseId} onClick={()=>{const m=all.find(x=>x.uuid===l.caseId);if(m)select(m)}}>{l.strength.toUpperCase()} ({l.confidence}) · {l.explanation}</button>)}</div>:related.map(x=><button className="textbtn" key={x.c.uuid} onClick={()=>select(x.c)}>{id(x.c)} · {x.shared.join(', ')}</button>)}</div>
 :tab==='Attachments'?<div className="p-5">{v2?.attachments.length?v2.attachments.map(a=><div key={a.id} className="mb-4"><h4 className="flex items-center gap-2"><Paperclip size={15}/>{a.filename}</h4><p className="mt-1">Declared: <code>{a.declaredMime}</code> · Detected: <code>{a.detectedType}</code> · {a.sizeBytes} bytes{a.encrypted?' · Encrypted':''}</p><pre>{`SHA-256: ${a.sha256||'Unavailable (truncated)'}\nReputation: ${a.reputationStatus}\n`+(a.findings.length?a.findings.map(f=>`[${f.severity.toUpperCase()}] ${f.code}: ${f.detail}`).join('\n'):'No static binary anomalies detected.')}</pre></div>):<p className="empty">No MIME attachments detected. Static inspection never executes files or enables macros.</p>}</div>
 :tab==='Integrity'?<div className="p-5 stack">{v2?<>
 <div className="line"><h4 className="flex items-center gap-2"><Fingerprint size={16}/>Evidence &amp; Chain of Custody</h4><button className="textbtn" onClick={()=>void runVerify()}>Verify integrity</button></div>
 {check&&<p role="status" className="muted">{check}</p>}
 <pre>{`Schema: v${v2.schemaVersion}\nAcquisition: ${v2.evidence.acquisitionMethod} (${v2.evidence.originalBytesPreserved?'original bytes hashed':'no original file hash'})\nEvidence SHA-256: ${v2.evidence.sha256||'Not preserved'}\nReport SHA-256: ${v2.reportSha256||'Pending'}\nCustody events: ${v2.custodyChain.length} hash-chained\nCompleteness: ${Math.round(v2.score.evidenceCompleteness*100)}%`}</pre>
 {v2.ml&&<pre>{`ML Model: ${v2.ml.modelVersion}${v2.ml.fallbackUsed?' (fallback rule-only)':''}\nDataset: ${v2.ml.datasetVersion}${v2.ml.datasetVersion.includes('synthetic')?' (synthetic benchmark only)':' (real-world public corpora; non-calibrated)'}\nLabel: ${v2.ml.predictedLabel} · rawScore=${v2.ml.rawScore} · latency=${v2.ml.latencyMs}ms\nModel SHA-256: ${v2.ml.modelSha256?v2.ml.modelSha256.slice(0,24)+'…':'n/a'}\nHybrid Fusion: rules=${v2.score.heuristicScore} + ml=${v2.score.mlContribution} + intel=${v2.score.intelContribution} → ${v2.score.combinedRisk}/100`}</pre>}
 <p className="muted">External threat-intel enrichment is OFF by default. No email content or attachments leave this device without explicit consent.</p>
 </>:<p className="empty">{reportStatus(c)}</p>}</div>
 :<pre>{(tab==='Headers'?c.headers:c.body)||'Unavailable for this message'}</pre>}
 </motion.div></AnimatePresence></section>
 <div className="stack"><section className="panel"><h2><Mail/>Email details</h2><dl>{data.map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v||'Not supplied'}</dd></div>)}</dl></section>
 <section className="panel"><h2><ShieldCheck/>Authentication</h2>
 <div className="auth">{Object.entries(c.auth).map(([k,v])=><div key={k}><span>{k.toUpperCase()}</span><strong className={v==='pass'?'green':v.includes('fail')?'red':'muted'}>{v==='pass'?<Check/>:v.includes('fail')?<X/>:<Minus/>}{v.slice(0,18)}</strong></div>)}</div>
 <p>{v2?.auth.arcDetected?`ARC detected (${v2.auth.arcHeadersCount} headers). `:''}Reported in headers · Independent DNS/crypto check: <strong>{v2?.auth.protocols.some(p=>p.verifiedStatus.startsWith('verified-'))?'verified':'offline / indeterminate'}</strong>.</p></section></div></div>
}
