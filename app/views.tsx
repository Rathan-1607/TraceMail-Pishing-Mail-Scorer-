"use client"
import dynamic from 'next/dynamic'
import {motion} from 'motion/react'
import {useState} from 'react'
import {Mail,ChevronRight,Check,ArrowUpRight} from 'lucide-react'
import {Case,id,tone,country,links,signals} from './model'
import {Placeholder,Count} from './ui'
const Chart=dynamic(()=>import('./Chart'),{ssr:false,loading:Placeholder})
const Graph=dynamic(()=>import('./Graph'),{ssr:false,loading:Placeholder})
const Cloud=dynamic(()=>import('./Cloud'),{ssr:false,loading:Placeholder})
export function Toggle({label,value,change}:{label:string;value:boolean;change:()=>void}){
 return <button role="switch" aria-checked={value} onClick={change} className="line w-full switch"><span>{label}</span><i><motion.b animate={{x:value?16:0}}/></i></button>
}
export const matches=(x:Case,s:string)=>[x.subject,x.from,x.reply,id(x),x.verdict,...signals(x)].join(' ').toLowerCase().includes(s.trim().toLowerCase())
export function View({page,c,all,select,pick,show,lite,reduce,light}:{page:number;c:Case;all:Case[];select:(x:Case)=>void;pick:(i:number)=>void;show:(s:string)=>void;lite:boolean;reduce:boolean;light:boolean}){
 const [filter,update]=useState('')
 const rows=all.filter(x=>matches(x,filter))
 if(page===1)return <div className="stack">
 <section className="panel"><div className="line"><h2>Risk by case</h2><span className="muted"><Count n={all.length}/> cases · <Count n={all.filter(x=>x.risk>=65).length}/> high risk</span></div>
 {lite?<p className="mt-4">Scores listed below.</p>:<Chart rows={all} select={select} reduce={reduce} light={light}/>}</section>
 <section className="panel"><div className="line"><h2>Local history</h2><button className="textbtn" onClick={()=>show('Clear local history')}>Clear history</button></div>
 <input type="search" value={filter} onChange={e=>update(e.target.value)} placeholder="Filter by subject, domain or IP" aria-label="Filter cases"/>
 {rows.map(x=><button key={x.uuid} className="caseRow" onClick={()=>select(x)}><Mail/><div><h4>{x.subject||'No subject'}</h4><p>{id(x)} · {x.demo?'Demo':new Date(x.created).toLocaleString()}</p></div><span className={'tag '+tone(x)}>{x.risk} / 100</span><ChevronRight/></button>)}
 {!rows.length&&<p className="empty">No matches. Try another address or case number.</p>}<p className="mt-4">The last 20 cases stay in this tab until reload.</p></section></div>
 if(page===2)return <section className="panel"><div className="line mb-5"><h2>Evidence network</h2><span className="muted">{links(c,all).length} related cases</span></div>
 {!lite?<Graph c={c} all={all} select={select} light={light} reduce={reduce}/>:<><h4>{c.from||'Unknown sender'}</h4><pre>{signals(c).join('\n')||'No domains or addresses.'}</pre>{links(c,all).map(x=><button className="textbtn" key={x.c.uuid} onClick={()=>select(x.c)}>{id(x.c)} · {x.shared.join(', ')}</button>)}</>}</section>
 if(page===3)return <section className="panel"><h2>Investigation timeline</h2><p className="mt-2">Received headers in transmission order. Reported dates and locations can be unreliable.</p>
 <div className="timeline">{c.hops.map((h,i)=><motion.button key={i} initial={{opacity:0,x:reduce?0:-10}} animate={{opacity:1,x:0}} transition={{delay:reduce?0:Math.min(.3,i*.055)}} onClick={()=>pick(i)}><span>{i+1}</span><div><h4>{h.host}</h4><p>{h.ip||'No address'} · {country(h)}</p><code>{h.time||'Time missing'}</code></div><ArrowUpRight/></motion.button>)}
 <div><span><Check/></span><div><h4>Analysis completed</h4><p>{c.findings.length} findings · {c.verdict}</p><code>{new Date(c.created).toLocaleString()}</code></div></div></div></section>
 return <Cloud c={c} all={all}/>
}
export function About(){return <div className="stack"><p>SIH26106 · Email threat detection and forensics prototype. The default case is fictional.</p><h3>Score interpretation</h3><p>Weighted findings add up to 100 points maximum. Review starts at 25 and high risk at 65. The score is experimental. It cannot establish safety. The local model can add up to 12 points. If unavailable, the fallback language classifier can add up to 8 points. Both use synthetic training data.</p><h3>Evidence limits</h3><p>Headers and timestamps may be forged. Authentication results are read as supplied. Some formats may be missed. No attachments are opened. Network locations are country estimates for public IPv4 relays only.</p><p>Natural Earth outlines · Google DSPL coordinates · repacked <a href="https://db-ip.com">DB-IP Lite</a> data under <a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>.</p></div>}
