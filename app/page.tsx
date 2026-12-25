"use client"
import {useState,useEffect,useRef,useCallback} from 'react'
import {motion,AnimatePresence,MotionConfig,useReducedMotion} from 'motion/react'
import {Search,PanelLeft,History,ScanSearch,Network,Clock3,Settings2,Moon,Sun,Download,Plus,ChevronRight,Cloud,BookOpen,Menu,X,ChevronDown,HardDrive,LifeBuoy} from 'lucide-react'
import {Button,Modal,Placeholder} from './ui'
import {Case,id,report,reportStatus,tone,country,download} from './model'
import {RouteMap,Gauge} from './Route'
import {Evidence} from './Evidence'
import {View,Toggle,matches,About} from './views'
import Upload,{type UploadMeta} from './Upload'
import Inspector from './Inspector'
import demo from './demo.json'
import {buildForensicReportV2} from './forensics/engine'
import {loadBrowserModelArtifact,runLocalInference,extractStructuredFeatures,fuseEvidenceScores,createFallbackMlResult} from './forensics/ml'
import {computeReportSha256} from './forensics/custody'
const pages=['Investigation','Case library','Relationships','Timeline','Cloud vault','Preferences']
const icons=[ScanSearch,History,Network,Clock3,Cloud,Settings2]
function logo(){return <svg width="34" height="34" viewBox="0 0 36 36" fill="none"><path fill="#9473ff" d="M1 6L18 1l17 5-17 12Z"/><path fill="#6945e4" d="M1 10l15 11v14Q1 28 1 19Z"/><path fill="#ab97ff" d="M35 10L20 21v14q15-7 15-16Z"/><path fill="#dcd4ff" d="M18 1v17L35 6Z"/></svg>}
export default function Page(){
 const [all,setAll]=useState<Case[]>([]),[uuid,setId]=useState(''),[page,change]=useState(0),[dialog,show]=useState(''),[hop,pick]=useState(-1)
 const [small,collapse]=useState(false),[mobile,menu]=useState(false),[light,theme]=useState(false),[lite,lightweight]=useState(false),[quiet,quietMode]=useState(false)
 const [stage,status]=useState(''),[error,fail]=useState(''),[query,search]=useState(''),[cursor,move]=useState(0)
 const worker=useRef<Worker|null>(null),seq=useRef(0),lastScan=useRef<{raw:string;meta?:UploadMeta}>({raw:''})
 const c=all.find(x=>x.uuid===uuid)||all[0]
 const system=useReducedMotion(),reduce=Boolean(lite||quiet||system)
 const select=useCallback((item:Case)=>{setId(item.uuid);change(0);show('');pick(-1);menu(false);window.scrollTo(0,0)},[])
 const scan=useCallback((raw:string,digest='',sample=false,meta?:UploadMeta)=>{
  lastScan.current={raw,meta}
  fail('');status('Preparing analysis')
  worker.current?.postMessage({raw,digest,demo:sample})
 },[])
 const startWorker=useCallback(()=>{
 const w=worker.current=new Worker('/analyzer.js')
 w.onmessage=e=>{
 if(worker.current!==w)return
 const {stage,error,result}=e.data
 if(stage){status(stage);return}
 status('')
 if(error){fail(error);show('');return}
 const item:Case={...result,id:++seq.current}
 const rawSnap=lastScan.current.raw
 const metaSnap=lastScan.current.meta
 lastScan.current={raw:''}
 setAll(items=>[item,...items].slice(0,20));select(item)
 // Enrich asynchronously with v2 forensic schema, static attachment inspection, custody chain & local ML
 ;(async()=>{
  try{
   const v2=await buildForensicReportV2({
    rawSource:rawSnap,
    legacyCase:item,
    acquisitionMethod:item.demo?'demo-fixture':(metaSnap?.method||'paste-text'),
    originalFilename:metaSnap?.filename||null,
    originalSizeBytes:metaSnap?.sizeBytes,
   })
   const art=await loadBrowserModelArtifact()
   const ml=art?runLocalInference(art,item.subject+' '+item.body,extractStructuredFeatures(v2,item.body)):createFallbackMlResult('Model artifact unavailable or failed integrity verification.')
   v2.ml=ml
   v2.score=fuseEvidenceScores(v2,ml)
   v2.reportSha256=await computeReportSha256(v2)
   const findings=v2.findings
    .filter(f=>ml.fallbackUsed||f.ruleVersion!=='legacy-nb-1.0')
    .map(({kind,weight,title,detail})=>({kind,weight,title,detail}))
   if(v2.score.mlContribution) findings.push({
    kind:'spark',weight:v2.score.mlContribution,title:'Local language model signal',
    detail:'The experimental model flagged language associated with phishing in its training examples.',
   })
   setAll(items=>items.map(x=>x.uuid===item.uuid?{
    ...x,forensic:v2,findings,risk:v2.score.combinedRisk,verdict:v2.score.verdict,
   }:x))
  }catch{
   setAll(items=>items.map(x=>x.uuid===item.uuid?{...x,analysisFailed:true}:x))
  }
 })()
 }
 w.onerror=()=>{status('');fail('Analysis worker failed to load. Reload from the local server.')}
 },[select])
 useEffect(()=>{
 const flag=(k:string)=>localStorage.getItem(k)==='true'
 theme(flag('tm-light'));collapse(flag('tm-small'));lightweight(flag('tm-lite'));quietMode(flag('tm-reduce'))
 startWorker()
 scan(demo,'',true)
 return ()=>worker.current?.terminate()
 },[scan,startWorker])
 function closeDialog(){
  if(hop>=0){pick(-1);return}
  if(stage&&dialog==='New analysis'){
   worker.current?.terminate()
   lastScan.current={raw:''}
   status('')
   startWorker()
  }
  show('')
 }
 async function exportReport(){
  try{
   const payload=await report(c,all)
   download(id(c)+'.json',new Blob([JSON.stringify(payload,null,2)],{type:'application/json'}))
  }catch(e){fail(e instanceof Error?e.message:'Unable to export report.')}
  show('')
 }
 useEffect(()=>{
 document.documentElement.dataset.theme=light?'light':'dark'
 document.documentElement.dataset.motion=reduce?'off':'on'
 },[light,reduce])
 function toggle(key:string,value:boolean,set:(b:boolean)=>void){localStorage.setItem('tm-'+key,String(!value));set(!value)}
 const go=(i:number)=>{change(i);menu(false);show('');pick(-1);window.scrollTo(0,0)}
 const command=useCallback(()=>{search('');move(0);show('Search TraceMail');pick(-1);menu(false)},[])
 useEffect(()=>{
 function keys(e:KeyboardEvent){
 if(e.key==='Escape')menu(false)
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();if(!stage&&!dialog)command()}
 }
 window.addEventListener('keydown',keys)
 return ()=>window.removeEventListener('keydown',keys)
 },[command,stage,dialog])
 function openDemo(){
 const found=all.find(x=>x.demo)
 if(found)select(found);else scan(demo,'',true)
 }
 const make=()=>{show('New analysis');menu(false)}
 const themeToggle=()=>toggle('light',light,theme)
 const options=[{name:'New analysis',run:make},{name:'Toggle color theme',run:()=>{themeToggle();show('')}},...pages.map((name,i)=>({name,run:()=>go(i)}))].filter(x=>x.name.toLowerCase().includes(query.toLowerCase())).concat(all.filter(x=>matches(x,query)).map(x=>({name:id(x)+' · '+(x.subject||'Untitled'),run:()=>select(x)})))
 const description=()=>show('About TraceMail')
 const routeProps={c,pick,lite,reduce,light}
 const currentHop=c?.hops[hop]
 return <MotionConfig reducedMotion={reduce?'always':'never'} transition={{duration:reduce?0:.22,ease:'easeOut'}}>
 <div className={'shell '+(small?'mini ':'')+(mobile?'opened':'')}>
 {mobile&&<button aria-label="Dismiss menu" className="backdrop mobile" onClick={()=>menu(false)}/>}
 <aside>
 <div className="brand">{logo()}<strong>TraceMail</strong><button aria-label="Close navigation" className="mobile" onClick={()=>menu(false)}><X/></button></div>
 <div className="navgroup"><div className="kicker">Workspace</div>
 {pages.map((p,i)=>{const Icon=icons[i];return <button title={p} aria-label={p} key={p} onClick={()=>go(i)} className={'navlink '+(page===i?'active':'')}>{page===i&&<motion.span layoutId="navigation" className="indicator"/>}<Icon/><span>{p}</span>{i===1&&<small>{all.length}</small>}</button>})}</div>
 <div className="recent navgroup"><div className="kicker">Recent cases</div>
 {all.slice(0,4).map(x=><button key={x.uuid} className="navlink" onClick={()=>select(x)}><i className={tone(x)}/><span>{id(x)}</span>{x.demo&&<small>Demo</small>}</button>)}</div>
 <div className="sidefoot"><button title="About TraceMail" onClick={description} className="navlink"><LifeBuoy/><span>Help &amp; sources</span></button>
 <button className="local" title="Local processing" onClick={()=>go(5)}><span className="localicon"><HardDrive/></span><div>Local workspace<p>On-device analysis</p></div></button></div>
 </aside>
 <div className="workspace">
 <header className="line"><div className="flex items-center gap-3">
 <button className="desktop square" aria-label="Toggle sidebar" onClick={()=>toggle('small',small,collapse)}><PanelLeft/></button>
 <button className="mobile square" aria-label="Open navigation" onClick={()=>menu(true)}><Menu/></button>
 <span className="crumb">Workspace</span><ChevronRight className="crumb" size={13}/><span>{pages[page]}</span>
 </div><div className="toolbar"><button className="search" onClick={command} aria-label="Search commands"><Search/><span>Search cases or commands</span><kbd>Ctrl K</kbd></button><button className="square" aria-label="Toggle theme" onClick={themeToggle}>{light?<Moon/>:<Sun/>}</button><button className="square" onClick={description} aria-label="Help"><BookOpen/></button></div></header>
 <main>
 <div className="pagehead line"><div className="headtitle"><h1>{page?pages[page]:'Email investigation'}</h1>{c&&[0,2,3].includes(page)&&<button className="caseid" onClick={()=>go(1)}>{id(c)} {c.demo?'· Demo':''}<ChevronDown size={13}/></button>}</div>
 <div className="flex gap-3">{c&&page===0&&<Button onClick={()=>show('Export report')}><Download/>Export</Button>}<Button variant="primary" onClick={make} disabled={!!stage}><Plus/>New analysis</Button></div></div>
 {c&&page===0&&!c.forensic&&<p role="status">{reportStatus(c)} Scores are preliminary.</p>}
 {error&&<p role="alert" className="red">{error}</p>}
 {!c?<div className="upper"><Placeholder/><Placeholder/></div>:<AnimatePresence mode="wait" initial={false}><motion.div key={page+c.uuid} initial={{opacity:0,y:reduce?0:10}} animate={{opacity:1,y:0}} exit={{opacity:0,y:reduce?0:-6}} transition={{duration:reduce?0:.2,ease:'easeOut'}}>
 {page===0?<><div className="upper"><Gauge c={c} help={description} reduce={reduce}/><RouteMap {...routeProps} expand={()=>show('Email route')}/></div><Evidence c={c} all={all} select={select}/></>:
 page!==5?<View page={page} {...routeProps} all={all} select={select} show={show}/>:<section className="panel"><h2>Appearance & performance</h2><Toggle label="Light theme" value={light} change={themeToggle}/><Toggle label="Reduce motion" value={quiet} change={()=>toggle('reduce',quiet,quietMode)}/><Toggle label="Lightweight mode" value={lite} change={()=>toggle('lite',lite,lightweight)}/><p>Lightweight mode replaces the globe, graph and chart with simple views. System reduced-motion preferences always apply.</p><h2 className="mt-8">Data handling</h2><p className="mt-3">Analysis stays in this browser. Cloud archiving requires a separate action. Exported reports may contain private metadata.</p><button className="textbtn mt-4" onClick={description}>Scoring and sources</button></section>}
 </motion.div></AnimatePresence>}
 <footer className="line"><span>TraceMail · SIH26106</span><a href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a></footer>
 </main></div></div>
 {(dialog||currentHop)&&<Modal title={currentHop?'Relay '+(hop+1):dialog} wide={dialog==='Email route'&&!currentHop} close={closeDialog}>
 {currentHop?<><h3>{country(currentHop)}</h3><pre>{[currentHop.host,currentHop.ip||'Address not provided',currentHop.time||'No timestamp'].join('\n')}</pre><p>{c.demo?'Simulated demo locations.':'Approximate public IPv4 location.'} A relay does not identify the sender’s physical location.</p><div className="line mt-5"><Button disabled={!hop} onClick={()=>pick(hop-1)}>Previous</Button><Button disabled={hop===c.hops.length-1} onClick={()=>pick(hop+1)}>Next hop</Button></div></>:
 dialog==='Email route'?<Inspector c={c} start={0} lite={lite} light={light} reduce={reduce}/>:dialog==='New analysis'?<Upload submit={scan} stage={stage} loadDemo={openDemo}/>:
 dialog==='Search TraceMail'?<><input type="search" autoFocus value={query} onChange={e=>{search(e.target.value);move(0)}} onKeyDown={e=>{if(e.key==='Enter')options[cursor]?.run();if(e.key.startsWith('Arrow')&&options.length){e.preventDefault();const n=(cursor+(e.key==='ArrowDown'?1:-1)+options.length)%options.length;move(n);document.getElementById('opt'+n)?.scrollIntoView({block:'nearest'})}}} placeholder="Search commands, emails or IPs" aria-label="Search commands and cases"/>
 {options.map((o,i)=><button id={'opt'+i} key={i} onClick={()=>{o.run();if(o.name==='Toggle color theme')show('')}} className={'option '+(cursor===i?'selected':'')}>{o.name}</button>)}{!options.length&&<p className="empty">No cases or commands found.</p>}</>:
 dialog==='Export report'?<><p>The JSON includes sender and reply addresses, subject, hostnames, file names and relay details. It excludes message body, raw headers and full URLs.</p><Button variant="primary" className="mt-5" disabled={!c.forensic} onClick={exportReport}><Download/>{reportStatus(c)||"Download JSON"}</Button></>:
 dialog==='Clear local history'?<><p>Remove local cases and return to the demo? Archived cloud reports are unaffected.</p><Button className="mt-5" onClick={()=>{setAll([]);show('');scan(demo,'',true)}}>Clear local cases</Button></>:
 <About/>}
 </Modal>}
 </MotionConfig>
}
