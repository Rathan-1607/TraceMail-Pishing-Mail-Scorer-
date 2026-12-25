"use client"
import {useEffect,useRef} from 'react'
import {Plus,Minus,RotateCcw} from 'lucide-react'
import {Case,coords,country} from './model'
import geo from './geo.json'
const rad=Math.PI/180
function unit(lon:number,lat:number){
 const a=lon*rad,b=lat*rad
 return [Math.cos(a)*Math.cos(b),Math.sin(a)*Math.cos(b),Math.sin(b)]
}
function landDots(){
 const ctx=document.createElement('canvas').getContext('2d')!
 const path=new Path2D(geo.land),dots:number[][]=[]
 for(let lat=-84;lat<86;lat+=2.1){
  for(let lon=-180;lon<180;lon+=2.1/Math.cos(rad*lat)){
   if(ctx.isPointInPath(path,180+lon,90-lat,'evenodd'))dots.push(unit(lon,lat))
  }
 }
 return dots
}
let cache:number[][]
export default function Orb({c,light,pick}:{c:Case;light:boolean;pick:(i:number)=>void}){
 const el=useRef<HTMLCanvasElement>(null),adjust=useRef((step:number)=>{})
 useEffect(()=>{
 const canvas=el.current!,ctx=canvas.getContext('2d')!
 const dots=cache??=landDots()
 const first=c.hops.map(h=>coords[h.code]).find(Boolean)!
 let lon=first[0],lat=first[1],zoom=1,frame=0,last:number[]|null=null
 const pins=canvas.parentElement!.querySelectorAll<HTMLButtonElement>('.point')
 function draw(){
 frame=0
 const w=canvas.clientWidth,h=canvas.clientHeight,ratio=Math.min(2,devicePixelRatio)
 if(!w||!h)return
 if(canvas.width!==Math.round(w*ratio)||canvas.height!==Math.round(h*ratio)){
 canvas.width=w*ratio;canvas.height=h*ratio
 }
 const radius=h*.475*zoom,cl=Math.cos(lon*rad),sl=Math.sin(lon*rad),ct=Math.cos(lat*rad),st=Math.sin(lat*rad)
 ctx.setTransform(ratio,0,0,ratio,w*ratio/2,h*ratio/2)
 ctx.clearRect(-w/2,-h/2,w,h)
 const grad=ctx.createRadialGradient(-radius*.3,-radius*.45,0,0,0,radius)
 grad.addColorStop(0,light?'#eff1ff':'#283b6a');grad.addColorStop(1,light?'#c0ccff':'#101432')
 ctx.beginPath();ctx.arc(0,0,radius,0,Math.PI*2);ctx.fillStyle=grad;ctx.fill();ctx.strokeStyle='#807cdb';ctx.stroke()
 ctx.fillStyle=light?'#675bbb':'#9da7f7'
 function project([x,y,z]:number[],pin?:HTMLButtonElement){
 const depth=x*cl+y*sl
 const front=depth*ct+z*st>0
 if(pin)pin.hidden=!front
 if(!front)return
 const dx=radius*(y*cl-x*sl),dy=radius*(depth*st-z*ct)
 if(pin){pin.style.left=w/2+dx+'px';pin.style.top=h/2+dy+'px'}
 else ctx.fillRect(dx,dy,Math.max(1.2,radius*.017),Math.max(1.2,radius*.017))
 }
 for(const d of dots)project(d)
 pins.forEach(b=>{const p=coords[b.textContent!];project(unit(p[0],p[1]),b)})
 }
 function schedule(){lat=Math.min(85,Math.max(-85,lat));if(!frame)frame=requestAnimationFrame(draw)}
 adjust.current=step=>{if(!step){lon=first[0];lat=first[1];zoom=1}else zoom=Math.min(3,Math.max(.65,zoom+step));schedule()}
 canvas.onpointerdown=e=>{canvas.setPointerCapture(e.pointerId);last=[e.clientX,e.clientY]}
 canvas.onpointermove=e=>{if(last){lon-=(e.clientX-last[0])*.55/zoom;lat+=(e.clientY-last[1])*.55/zoom;last=[e.clientX,e.clientY];schedule()}}
 canvas.onlostpointercapture=()=>last=null
 canvas.onkeydown=e=>{if(e.key.startsWith('Arrow')){e.preventDefault();lon+=e.key==='ArrowLeft'?-12:e.key==='ArrowRight'?12:0;lat+=e.key==='ArrowUp'?12:e.key==='ArrowDown'?-12:0;schedule()}}
 const observer=new ResizeObserver(schedule)
 observer.observe(canvas);draw()
 return ()=>{observer.disconnect();cancelAnimationFrame(frame)}
 },[c,light])
 return <div className="orb">
 <canvas ref={el} tabIndex={0} aria-label="Country globe. Drag or use arrow keys to rotate."/>
 {c.hops.map((h,i)=>coords[h.code]&&<button key={i} className="point" title={country(h)} onClick={()=>pick(i)}>{h.code}</button>)}
 <div className="orbtools">{[Plus,Minus,RotateCcw].map((Icon,i)=><button key={i} className="square" onClick={()=>adjust.current([.25,-.25,0][i])} aria-label={['Zoom in','Zoom out','Reset globe'][i]}><Icon/></button>)}</div></div>
}
