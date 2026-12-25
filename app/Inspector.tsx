"use client"
import {useRef,useState} from 'react'
import {motion} from 'motion/react'
import {ArrowRight,ArrowLeft,Info,Clock3,Globe2} from 'lucide-react'
import {type Case,country,id,tone,label} from './model'
import {RouteMap} from './Route'
import {Button} from './ui'

function stamp(time:string) {
 const value=Date.parse(time)
 if(!Number.isFinite(value)||!/(?:[+-]\d\d:?\d\d|Z|UTC|GMT)(?:\s*\([^)]*\))?$/i.test(time.trim()))return null
 return value
}
export function elapsed(start:string,end:string) {
 const a=stamp(start),b=stamp(end)
 if(a===null||b===null)return 'Time unavailable'
 const seconds=(b-a)/1000
 if(seconds<0)return 'Out of order'
 if(seconds>=3600)return Math.floor(seconds/3600)+'h '+Math.floor(seconds%3600/60)+'m'
 return seconds>=60?Math.floor(seconds/60)+'m '+Math.floor(seconds%60)+'s':seconds+' seconds'
}
export default function Inspector({c,start,lite,light,reduce}:{c:Case;start:number;lite:boolean;light:boolean;reduce:boolean}){
 const [i,setIndex]=useState(start)
 const list=useRef<HTMLDivElement>(null)
 const h=c.hops[i]
 function select(j:number){
  if(!c.hops[j])return
  setIndex(j)
  const el=list.current?.querySelectorAll('button')[j]
  el?.scrollIntoView({behavior:reduce?'instant':'smooth',block:'nearest',inline:'nearest'})
 }
 const time=h&&stamp(h.time)
 return <div className="inspector">
 <div className="line inspect-head"><div><small>{id(c)} · {c.demo?'Simulated locations':'Header evidence'}</small><h3>{c.subject||'Untitled email'}</h3></div><span className={'tag '+tone(c)}>{label(c)}</span></div>
 <div className="inspect-grid">
 <RouteMap c={c} selected={i} pick={select} lite={lite} light={light} reduce={reduce}/>
 <section className="panel inspector-details">
 {h?<><div className="line"><span className="kicker">Relay {String(i+1).padStart(2,'0')} / {String(c.hops.length).padStart(2,'0')}</span><Globe2 size={17}/></div>
 <motion.div key={i} initial={reduce?false:{opacity:0,x:8}} animate={{opacity:1,x:0}} aria-live="polite">
 <h3>{country(h)}</h3>
 <dl>{[['Host',h.host],['IP address',h.ip||'Not supplied'],['Reported time',time!=null?new Date(time).toISOString().replace('T',' ').replace('.000Z',' UTC'):h.time||'Unavailable'],['Transit',i?elapsed(c.hops[i-1].time,h.time):'First relay']].map(([k,v])=><div key={k}><dt>{k}</dt><dd dir="auto">{v}</dd></div>)}</dl>
 </motion.div>
 <p className="privacy"><Info size={16}/>Relay locations and timestamps are unverified. A relay cannot establish the sender’s location.</p>
 <div className="line"><Button disabled={!i} onClick={()=>select(i-1)}><ArrowLeft/>Previous</Button><Button disabled={i===c.hops.length-1} onClick={()=>select(i+1)}>Next hop<ArrowRight/></Button></div></>:<><h3>No relay headers</h3><p>Import an original email with Received headers to inspect its route.</p></>}
 </section></div>
 {h&&<section className="panel sequence"><h2><Clock3/>Reported sequence</h2><div className="steps" ref={list}>
 {c.hops.map((hop,j)=>{
 const value=stamp(hop.time)
 return <button key={j} aria-pressed={i===j} onClick={()=>select(j)} className="step">
 {i===j&&<motion.span layoutId="relay-selection" className="indicator"/>}
 <i className={j===0?'red':j===c.hops.length-1?'green':'purple'}/><div><b>{country(hop)}</b><p>{hop.ip||hop.host}</p></div>
 <code>{value!=null?new Date(value).toISOString().slice(11,19)+' UTC':'—'}</code></button>
 })}</div></section>}
 </div>
}
