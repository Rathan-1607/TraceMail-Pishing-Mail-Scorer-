"use client"
import dynamic from 'next/dynamic'
import {useState,useRef,useEffect} from 'react'
import {Globe2,Map,Maximize2,ArrowRight,RotateCcw,Info} from 'lucide-react'
import {motion} from 'motion/react'
import {type Case,country,coords,tone,label} from './model'
import {Count,Placeholder} from './ui'
import geo from './geo.json'
const Globe=dynamic(()=>import('./Globe'),{ssr:false,loading:Placeholder})
const colors=['#ff818b','#ab8cff','#42decf']
const color=(i:number,n:number)=>colors[i===0?0:i===n-1?2:1]
export function Gauge({c,help,reduce}:{c:Case;help:()=>void;reduce:boolean}){
 const t=tone(c)
 return <section className="panel gauge"><div className="line"><h2>Threat score</h2><button aria-label="Explain threat score" onClick={help}><Info size={17}/></button></div>
 <div className={'meter '+t+(reduce?'':' live')}>
 <svg viewBox="0 0 240 169" aria-hidden="true">
 <defs><linearGradient id="risk"><stop stopColor="#35d4ba"/><stop offset=".37" stopColor="#e6d369"/><stop offset=".63" stopColor="#ff9958"/><stop offset="1" stopColor="#ff536f"/></linearGradient></defs>
 {['var(--track)','url(#risk)'].map((stroke,i)=><path key={i} d="M31.67 167 A102 102 0 1 1 208.33 167" pathLength={100} fill="none" stroke={stroke} strokeWidth="14" strokeDasharray="1.23 .77" mask={i?'url(#level)':undefined}/>)}
 <mask id="level"><motion.path d="M31.67 167 A102 102 0 1 1 208.33 167" pathLength={100} strokeWidth="18" stroke="white" fill="none" initial={{strokeDasharray:'0 100'}} animate={{strokeDasharray:c.risk+' 100'}} transition={reduce?{duration:0}:{type:'spring',stiffness:65,damping:15}}/></mask>
 <g className="dial" style={{transformOrigin:'120px 116px',transformBox:'view-box',transform:'rotate('+c.risk*2.4+'deg)'}}><circle cx="31.67" cy="167" r="6" fill="currentColor" stroke="var(--fg)" strokeWidth="2.5"/></g>
 </svg><div className="metertext"><strong><Count n={c.risk}/></strong><span>/ 100</span></div>
 <motion.span key={t+c.risk} initial={reduce?false:{scale:.86,opacity:0}} animate={{scale:1,opacity:1}} transition={{duration:reduce?0:.28}} className="tag severity">{label(c)}</motion.span></div>
 <h3>{c.verdict}</h3><p>{t==='red'?'Avoid links and attachments. Report this email to your security team.':t==='amber'?'Confirm this request through another trusted channel.':t==='green'?'Few signals found. Confirm the sender before acting.':'Check the original message with full headers.'}</p>
 </section>
}
type Props={c:Case;pick:(i:number)=>void;lite:boolean;reduce:boolean;expand?:()=>void;light:boolean;selected?:number}
export function RouteMap({c,pick,lite,reduce,expand,light,selected}:Props){
 const [globe,setGlobe]=useState(false),[play,setPlay]=useState(0)
 const graph=useRef<HTMLDivElement>(null)
 const pts=c.hops.map(h=>coords[h.code]).map(p=>p?[p[0]+180,90-p[1]]:null)
 const mapped=pts.some(Boolean)
 const globeOn=globe&&!lite&&mapped
 useEffect(()=>{
  if(reduce||lite||globeOn||!mapped)return
  let dispose=()=>{},alive=true
  import('gsap').then(({gsap})=>{
   if(!alive||!graph.current)return
   const ctx=gsap.context(()=>{
    const packets=graph.current?.querySelectorAll('.packet')
    if(!packets?.length)return
    gsap.timeline({repeat:-1,repeatDelay:.75})
     .fromTo(packets,{offsetDistance:'0%',opacity:0,scale:.7},{offsetDistance:'100%',opacity:1,scale:1.1,ease:'power1.inOut',duration:1.55,stagger:.55})
     .to(packets,{opacity:0,duration:.25,stagger:.1},'-=.35')
   },graph)
   dispose=()=>ctx.revert()
  })
  return ()=>{alive=false;dispose()}
 },[play,reduce,lite,globeOn,c,mapped])
 return <section className="panel route">
 <div className="line"><h2>{selected==null?'Email route':'Transmission path'} <small>{c.hops.length} {c.hops.length===1?'hop':'hops'}</small></h2><div className="flex gap-1">
 {mapped&&!lite&&!reduce&&!globeOn&&<button className="square" aria-label="Replay route" title="Replay route" onClick={()=>setPlay(play+1)}><RotateCcw/></button>}
 {mapped&&!lite&&<button className="square" aria-label={globeOn?'Flat map':'Interactive globe'} title={globeOn?'Flat map':'Interactive globe'} onClick={()=>setGlobe(!globe)}>{globeOn?<Map/>:<Globe2/>}</button>}
 {expand&&<button className="square" onClick={expand} aria-label="Expand route"><Maximize2/></button>}</div></div>
 <div className="atlas" ref={graph}>
 {globeOn?<Globe c={c} light={light} pick={pick} selected={selected} reduce={reduce} fallback={()=>setGlobe(false)}/>:<>
 <svg className="world" viewBox="0 0 360 150" role="img" aria-label="Estimated relay countries" preserveAspectRatio="xMidYMid meet">
 <defs><pattern id={'dots'+!!expand} width="2.12" height="2.12" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".78" fill="var(--land)"/></pattern><clipPath id={'clip'+!!expand}><rect width="360" height="150"/></clipPath></defs>
 <path clipPath={'url(#clip'+!!expand+')'} d={geo.land} fill={'url(#dots'+!!expand+')'} fillRule="evenodd"/>
 {pts.map((p,i)=>{
 const q=pts[i-1]
 if(!p||!q||p[0]===q[0]&&p[1]===q[1])return null
 const path=`M${q[0]} ${q[1]} Q${(q[0]+p[0])/2} ${Math.max(2,Math.min(q[1],p[1])-Math.abs(p[0]-q[0])*.36)} ${p[0]} ${p[1]}`
 const col=i===1?'var(--purple)':'var(--cyan)'
 return <g key={c.uuid+'-'+play+'-'+i} fill="none"><motion.path d={path} stroke={col} strokeWidth="4" opacity=".14" initial={reduce?false:{pathLength:0}} animate={{pathLength:1}} transition={{duration:reduce?0:.7,delay:reduce?0:i*.16,ease:'easeOut'}}/><motion.path d={path} stroke={col} strokeWidth="1.25" strokeLinecap="round" initial={reduce?false:{pathLength:0}} animate={{pathLength:1}} transition={{duration:reduce?0:.7,delay:reduce?0:i*.16,ease:'easeOut'}}/>{i<9&&<circle className="packet" r="2" fill="white" style={{offsetPath:'path("'+path+'")',opacity:0,filter:'drop-shadow(0 0 3px #fff)'}}/>}</g>
 })}
 {selected!=null&&pts[selected]&&<motion.circle initial={false} animate={{cx:pts[selected]![0],cy:pts[selected]![1]}} transition={{duration:reduce?0:.28,ease:'easeOut'}} r={13} stroke="var(--purple)" fill="none" strokeWidth="1.2"/>}
 {pts.map((p,i)=>p&&<motion.g key={i} className="pin" onClick={()=>pick(i)} initial={reduce?false:{opacity:0}} animate={{opacity:1}} transition={{duration:reduce?0:.35,delay:reduce?0:i*.1}} transform={`translate(${p[0]},${p[1]})`} fill={color(i,pts.length)}>
 <title>{country(c.hops[i])+' · '+c.hops[i].host}</title>{!reduce&&(i===0||i===selected)&&<circle className="radar-ring" r="10" fill="none" stroke="currentColor" strokeWidth="1.2" style={{color:color(i,pts.length)}}/>}<circle r="10" opacity=".16"/><circle r="6.5" opacity=".32"/><circle r="3.4" stroke="white" strokeWidth="1"/>
 {pts.length<=3&&<text y={i===1?-10:16} x={p[0]>326?-16:p[0]<32?16:0} textAnchor="middle" fontWeight="600" fontSize="6.8" stroke="var(--map)" strokeWidth="2.3" paintOrder="stroke" fill="var(--fg)">{country(c.hops[i])}</text>}</motion.g>)}
 </svg>{!mapped&&<div className="empty-overlay">No mappable relay addresses</div>}</>}
 </div>
 <div className="routeFoot">{selected!=null&&c.hops.length?<p>Select a node or relay to inspect its header.</p>:c.hops.length?c.hops.map((h,i)=><div className="hop" key={i}><button onClick={()=>pick(i)}><i style={{background:color(i,c.hops.length)}}/><span>{h.code||'—'}</span><code>{h.ip||h.host}</code></button>{i<c.hops.length-1&&<ArrowRight/>}</div>):<p>Import an email with Received headers to trace its route.</p>}</div></section>
}

