"use client"
import {useEffect,useRef,useState} from 'react'
import {Plus,Minus,RotateCcw,Play,Pause} from 'lucide-react'
import {Case,coords,country} from './model'
import geo from './geo.json'
import Orb from './Orb'

const RAD=Math.PI/180
const R=1.0
const HOP_COLORS=['#ff818b','#ab8cff','#42decf']
const hopColor=(i:number,n:number)=>HOP_COLORS[i===0?0:i===n-1?2:1]

function latLonToVec3(lat:number,lon:number,radius=R){
 const la=lat*RAD,lo=lon*RAD
 return {
  x:radius*Math.cos(la)*Math.cos(lo),
  y:radius*Math.sin(la),
  z:-radius*Math.cos(la)*Math.sin(lo),
 }
}

function buildEarthTexture(light:boolean){
 const W=1024,H=512
 const canvas=document.createElement('canvas')
 canvas.width=W;canvas.height=H
 const ctx=canvas.getContext('2d')!

 // Ocean base gradient
 const grad=ctx.createLinearGradient(0,0,0,H)
 if(light){
  grad.addColorStop(0,'#dbe4ff')
  grad.addColorStop(0.5,'#edf2ff')
  grad.addColorStop(1,'#d6e0fb')
 }else{
  grad.addColorStop(0,'#131a34')
  grad.addColorStop(0.5,'#0f162d')
  grad.addColorStop(1,'#141936')
 }
 ctx.fillStyle=grad
 ctx.fillRect(0,0,W,H)

 // Subtle lat/lon graticule
 ctx.strokeStyle=light?'rgba(99,115,175,0.18)':'rgba(128,144,214,0.12)'
 ctx.lineWidth=1
 for(let lon=-180;lon<=180;lon+=30){
  const x=((lon+180)/360)*W
  ctx.beginPath();ctx.moveTo(x,0);ctx.lineTo(x,H);ctx.stroke()
 }
 for(let lat=-60;lat<=60;lat+=30){
  const y=((90-lat)/180)*H
  ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(W,y);ctx.stroke()
 }

 // Fast dot-matrix pattern clipped to Natural Earth land polygons
 const dotTile=document.createElement('canvas')
 dotTile.width=8;dotTile.height=8
 const dctx=dotTile.getContext('2d')!
 dctx.fillStyle=light?'#b8c5ef':'#212b4f'
 dctx.fillRect(0,0,8,8)
 dctx.fillStyle=light?'rgba(82,63,190,0.42)':'rgba(167,140,255,0.48)'
 dctx.beginPath();dctx.arc(4,4,1.3,0,Math.PI*2);dctx.fill()
 const pattern=ctx.createPattern(dotTile,'repeat')

 const landPath=new Path2D(geo.land)
 ctx.save()
 ctx.scale(W/360,H/180)
 ctx.fillStyle=light?'#c4d0f5':'#1f2848'
 ctx.fill(landPath,'evenodd')
 if(pattern){
  ctx.save()
  ctx.setTransform(1,0,0,1,0,0)
  ctx.scale(W/360,H/180)
  ctx.clip(landPath,'evenodd')
  ctx.setTransform(1,0,0,1,0,0)
  ctx.fillStyle=pattern
  ctx.fillRect(0,0,W,H)
  ctx.restore()
 }
 ctx.strokeStyle=light?'rgba(98,74,214,0.58)':'rgba(165,144,255,0.62)'
 ctx.lineWidth=0.28
 ctx.stroke(landPath)
 ctx.restore()

 return canvas
}

type GlobeProps={
 c:Case
 light:boolean
 pick:(n:number)=>void
 fallback?:()=>void
 selected?:number
 reduce?:boolean
}

export default function Globe({c,light,pick,selected,reduce=false}:GlobeProps){
 const wrap=useRef<HTMLDivElement>(null)
 const host=useRef<HTMLDivElement>(null)
 const [error,setError]=useState(false)
 const [autoSpin,setAutoSpin]=useState(!reduce)
 const autoSpinRef=useRef(!reduce)
 const hoverPauseRef=useRef(false)
 const selectedRef=useRef(selected)
 const targetRef=useRef<{rotY:number;rotX:number}|null>(null)
 const controlsRef=useRef<{zoom:(d:number)=>void;reset:()=>void}>({zoom:()=>{},reset:()=>{}})

 useEffect(()=>{
  autoSpinRef.current=autoSpin&&!reduce
 },[autoSpin,reduce])

 useEffect(()=>{
  selectedRef.current=selected
  const h=selected!=null?c.hops[selected]:undefined
  const p=h?coords[h.code]:undefined
  if(!p)return
  const [lon,lat]=p
  targetRef.current={
   rotY:-(lon+90)*RAD,
   rotX:Math.max(-1.1,Math.min(1.1,lat*RAD)),
  }
 },[selected,c])

 useEffect(()=>{
  const container=host.current
  const outer=wrap.current
  if(!container||!outer)return

  let disposed=false
  let raf=0
  let cleanup=()=>{ }

  import('three').then(THREE=>{
   if(disposed||!host.current||!wrap.current)return
   let renderer:InstanceType<typeof THREE.WebGLRenderer>
   try{
    renderer=new THREE.WebGLRenderer({antialias:true,alpha:true,powerPreference:'high-performance'})
   }catch{
    setError(true)
    return
   }
   renderer.setPixelRatio(Math.min(2,window.devicePixelRatio||1))
   renderer.setClearColor(0x000000,0)
   container.innerHTML=''
   container.appendChild(renderer.domElement)

   const scene=new THREE.Scene()
   const camera=new THREE.PerspectiveCamera(40,1,0.1,50)
   let camZ=3.9
   let targetZoom=3.9
   camera.position.set(0,0,camZ)

   const root=new THREE.Group()
   scene.add(root)

   // Ambient + directional rim lighting
   scene.add(new THREE.AmbientLight(light?0xffffff:0xd9e0ff,light?1.05:0.78))
   const keyLight=new THREE.DirectionalLight(light?0xffffff:0xc2b5ff,light?0.65:0.85)
   keyLight.position.set(4,3,5)
   scene.add(keyLight)
   const rimLight=new THREE.DirectionalLight(0x44d6df,light?0.25:0.55)
   rimLight.position.set(-4,-2,-3)
   scene.add(rimLight)

   // Subtle starfield
   const starCount=light?90:260
   const starPos=new Float32Array(starCount*3)
   for(let i=0;i<starCount;i++){
    const theta=Math.random()*Math.PI*2
    const phi=Math.acos(2*Math.random()-1)
    const dist=3.8+Math.random()*5.5
    starPos[i*3]=dist*Math.sin(phi)*Math.cos(theta)
    starPos[i*3+1]=dist*Math.cos(phi)
    starPos[i*3+2]=dist*Math.sin(phi)*Math.sin(theta)
   }
   const starGeo=new THREE.BufferGeometry()
   starGeo.setAttribute('position',new THREE.BufferAttribute(starPos,3))
   const starMat=new THREE.PointsMaterial({
    color:light?0x6f7bd1:0xb7aaff,
    size:light?0.024:0.032,
    transparent:true,
    opacity:light?0.35:0.55,
   })
   const stars=new THREE.Points(starGeo,starMat)
   scene.add(stars)

   // Globe sphere
   const textureCanvas=buildEarthTexture(light)
   const texture=new THREE.CanvasTexture(textureCanvas)
   texture.colorSpace=THREE.SRGBColorSpace
   texture.anisotropy=4
   const sphereGeo=new THREE.SphereGeometry(R,48,36)
   const sphereMat=new THREE.MeshPhongMaterial({
    map:texture,
    shininess:light?14:22,
    specular:new THREE.Color(light?'#aeb8e8':'#453f8a'),
   })
   const globeMesh=new THREE.Mesh(sphereGeo,sphereMat)
   root.add(globeMesh)

   // Fresnel atmospheric glow shell
   const atmosGeo=new THREE.SphereGeometry(R*1.2,40,28)
   const atmosMat=new THREE.ShaderMaterial({
    uniforms:{
     glowColor:{value:new THREE.Color(light?'#7860e8':'#8a70ff')},
     intensity:{value:light?0.38:0.78},
    },
    vertexShader:`
     varying vec3 vNormal;
     varying vec3 vView;
     void main(){
      vec4 mv=modelViewMatrix*vec4(position,1.0);
      vNormal=normalize(normalMatrix*normal);
      vView=normalize(-mv.xyz);
      gl_Position=projectionMatrix*mv;
     }
    `,
    fragmentShader:`
     uniform vec3 glowColor;
     uniform float intensity;
     varying vec3 vNormal;
     varying vec3 vView;
     void main(){
      float ndv=max(dot(-vNormal,vView),0.0);
      float rim=pow(ndv,3.4);
      gl_FragColor=vec4(glowColor,rim*intensity);
     }
    `,
    side:THREE.BackSide,
    transparent:true,
    blending:THREE.AdditiveBlending,
    depthWrite:false,
   })
   root.add(new THREE.Mesh(atmosGeo,atmosMat))

   // Build relay markers, pulsing rings, great-circle arcs, and animated packets
   const hopVecs:({x:number;y:number;z:number}|null)[]=c.hops.map(h=>{
    const p=coords[h.code]
    return p?latLonToVec3(p[1],p[0],R*1.006):null
   })

   const beacons:{ring:InstanceType<typeof THREE.Mesh>;phase:number;index:number}[]=[]
   const arcPackets:{mesh:InstanceType<typeof THREE.Mesh>;curve:InstanceType<typeof THREE.CatmullRomCurve3>;speed:number;offset:number}[]=[]
   const disposables:{dispose:()=>void}[]=[sphereGeo,sphereMat,texture,atmosGeo,atmosMat,starGeo,starMat]

   const pinDotGeo=new THREE.SphereGeometry(0.022,16,16)
   const ringGeo=new THREE.RingGeometry(0.028,0.044,32)
   const packetGeo=new THREE.SphereGeometry(0.018,12,12)
   disposables.push(pinDotGeo,ringGeo,packetGeo)

   const zAxis=new THREE.Vector3(0,0,1)
   c.hops.forEach((h,i)=>{
    const v=hopVecs[i]
    if(!v)return
    const pos=new THREE.Vector3(v.x,v.y,v.z)
    const col=new THREE.Color(hopColor(i,c.hops.length))
    const dotMat=new THREE.MeshBasicMaterial({color:col})
    const dot=new THREE.Mesh(pinDotGeo,dotMat)
    dot.position.copy(pos)
    root.add(dot)
    disposables.push(dotMat)

    const ringMat=new THREE.MeshBasicMaterial({color:col,transparent:true,opacity:0.75,side:THREE.DoubleSide})
    const ring=new THREE.Mesh(ringGeo,ringMat)
    ring.position.copy(pos.clone().multiplyScalar(1.004))
    ring.quaternion.setFromUnitVectors(zAxis,pos.clone().normalize())
    root.add(ring)
    disposables.push(ringMat)
    beacons.push({ring,phase:i*0.9,index:i})
   })

   for(let i=1;i<hopVecs.length;i++){
    const a=hopVecs[i-1],b=hopVecs[i]
    if(!a||!b)continue
    const vA=new THREE.Vector3(a.x,a.y,a.z)
    const vB=new THREE.Vector3(b.x,b.y,b.z)
    const dist=vA.distanceTo(vB)
    if(dist<0.01)continue

    const midCount=28
    const curvePts:InstanceType<typeof THREE.Vector3>[]=[]
    const lift=Math.min(0.45,0.14+dist*0.22)
    for(let s=0;s<=midCount;s++){
     const t=s/midCount
     const pt=new THREE.Vector3().lerpVectors(vA,vB,t).normalize()
     const arch=Math.sin(t*Math.PI)*lift
     pt.multiplyScalar(R+arch+0.008)
     curvePts.push(pt)
    }
    const curve=new THREE.CatmullRomCurve3(curvePts)
    const arcColor=new THREE.Color(i===1?'#ab8cff':'#44d6df')

    // Soft outer glow tube + crisp core tube
    const glowGeo=new THREE.TubeGeometry(curve,40,0.012,8,false)
    const glowMat=new THREE.MeshBasicMaterial({color:arcColor,transparent:true,opacity:0.22})
    root.add(new THREE.Mesh(glowGeo,glowMat))

    const coreGeo=new THREE.TubeGeometry(curve,40,0.0048,8,false)
    const coreMat=new THREE.MeshBasicMaterial({color:arcColor,transparent:true,opacity:0.92})
    root.add(new THREE.Mesh(coreGeo,coreMat))
    disposables.push(glowGeo,glowMat,coreGeo,coreMat)

    // Animated traveling packet sphere
    const pktMat=new THREE.MeshBasicMaterial({color:0xffffff})
    const pkt=new THREE.Mesh(packetGeo,pktMat)
    pkt.position.copy(curve.getPoint(0))
    root.add(pkt)
    disposables.push(pktMat)
    arcPackets.push({mesh:pkt,curve,speed:0.34+((i%3)*0.05),offset:i*0.3})
   }

   // Initial orientation centered across mapped relays (so multiple hops & arcs frame nicely)
   const mapped=c.hops.map(h=>coords[h.code]).filter(Boolean)
   const avgLon=mapped.length?mapped.reduce((a,p)=>a+p[0],0)/mapped.length:0
   const avgLat=mapped.length?mapped.reduce((a,p)=>a+p[1],0)/mapped.length:20
   const initLon=avgLon
   const initLat=avgLat
   let rotY=-(initLon+90)*RAD
   let rotX=Math.max(-1.0,Math.min(1.0,initLat*RAD))
   let velY=0,velX=0
   root.rotation.order='XYZ'
   root.rotation.x=rotX
   root.rotation.y=rotY

   // Pointer drag with smooth inertia
   let dragging=false,lastX=0,lastY=0
   const dom=renderer.domElement
   const onDown=(e:PointerEvent)=>{
    dragging=true
    lastX=e.clientX;lastY=e.clientY
    targetRef.current=null
    velX=0;velY=0
    dom.setPointerCapture?.(e.pointerId)
   }
   const onMove=(e:PointerEvent)=>{
    if(!dragging)return
    const dx=e.clientX-lastX,dy=e.clientY-lastY
    lastX=e.clientX;lastY=e.clientY
    rotY+=dx*0.0065
    rotX=Math.max(-1.25,Math.min(1.25,rotX+dy*0.0065))
    velY=dx*0.0038
    velX=dy*0.0038
   }
   const onUp=()=>{dragging=false}
   const onWheel=(e:WheelEvent)=>{
    e.preventDefault()
    targetZoom=Math.max(2.1,Math.min(5.2,targetZoom+e.deltaY*0.0022))
   }
   dom.addEventListener('pointerdown',onDown)
   dom.addEventListener('pointermove',onMove)
   dom.addEventListener('pointerup',onUp)
   dom.addEventListener('pointercancel',onUp)
   dom.addEventListener('wheel',onWheel,{passive:false})

   controlsRef.current={
    zoom:(d:number)=>{targetZoom=Math.max(2.1,Math.min(5.2,targetZoom+d))},
    reset:()=>{
     targetZoom=3.9
     targetRef.current={rotY:-(initLon+90)*RAD,rotX:Math.max(-1.0,Math.min(1.0,initLat*RAD))}
    },
   }

   const resize=()=>{
    if(!outer)return
    const w=outer.clientWidth,h=outer.clientHeight
    if(!w||!h)return
    camera.aspect=w/h
    camera.updateProjectionMatrix()
    renderer.setSize(w,h,false)
   }
   const ro=new ResizeObserver(resize)
   ro.observe(outer)
   resize()

   // Projected HTML marker buttons for crisp text & keyboard accessibility
   const pins=outer.querySelectorAll<HTMLButtonElement>('.point')
   const worldPos=new THREE.Vector3()
   const projVec=new THREE.Vector3()
   const camDir=new THREE.Vector3()

   let prev=performance.now()
   let elapsed=0
   const renderLoop=(now:number)=>{
    if(disposed)return
    raf=requestAnimationFrame(renderLoop)
    const dt=Math.min(0.05,(now-prev)/1000)
    prev=now
    elapsed+=dt

    if(!dragging){
     if(targetRef.current){
      // Shortest-angle ease to target relay
      let dY=targetRef.current.rotY-rotY
      dY=Math.atan2(Math.sin(dY),Math.cos(dY))
      const dX=targetRef.current.rotX-rotX
      rotY+=dY*Math.min(1,dt*6)
      rotX+=dX*Math.min(1,dt*6)
      if(Math.abs(dY)<0.005&&Math.abs(dX)<0.005)targetRef.current=null
     }else{
      rotY+=velY
      rotX=Math.max(-1.25,Math.min(1.25,rotX+velX))
      velY*=0.92;velX*=0.92
      if(autoSpinRef.current&&!hoverPauseRef.current&&Math.abs(velY)<0.0004)rotY+=dt*0.14
     }
    }

    root.rotation.x=rotX
    root.rotation.y=rotY
    camZ+=(targetZoom-camZ)*Math.min(1,dt*8)
    camera.position.z=camZ
    stars.rotation.y=elapsed*0.012

    // Pulse beacons
    beacons.forEach(b=>{
     const baseScale=b.index===selectedRef.current?1.5:1
     if(reduce){
      b.ring.scale.setScalar(baseScale)
      ;(b.ring.material as InstanceType<typeof THREE.MeshBasicMaterial>).opacity=0.6
      return
     }
     const cycle=(elapsed*0.95+b.phase)%1.8
     const p=Math.min(1,cycle/1.4)
     b.ring.scale.setScalar(baseScale*(0.8+p*2.1))
     ;(b.ring.material as InstanceType<typeof THREE.MeshBasicMaterial>).opacity=(1-p)*0.78
    })

    // Move glowing packets along 3D great-circle arcs
    arcPackets.forEach(ap=>{
     if(reduce){ap.mesh.visible=false;return}
     ap.mesh.visible=true
     const t=(elapsed*ap.speed+ap.offset)%1
     ap.mesh.position.copy(ap.curve.getPoint(t))
     const s=0.75+Math.sin(t*Math.PI)*0.6
     ap.mesh.scale.setScalar(s)
    })

    renderer.render(scene,camera)

    // Sync clickable pin overlay positions
    const w=outer.clientWidth,h=outer.clientHeight
    camera.getWorldPosition(camDir).normalize()
    pins.forEach(btn=>{
     const idx=Number(btn.dataset.index)
     const v=hopVecs[idx]
     if(!v){btn.style.visibility='hidden';return}
     worldPos.set(v.x,v.y,v.z).applyEuler(root.rotation)
     const facing=worldPos.clone().normalize().dot(camDir)
     if(facing<0.12){
      btn.style.visibility='hidden'
      return
     }
     projVec.copy(worldPos).project(camera)
     const sx=(projVec.x*0.5+0.5)*w
     const sy=(-projVec.y*0.5+0.5)*h
     btn.style.visibility='visible'
     btn.style.left=sx+'px'
     btn.style.top=sy+'px'
    })
   }
   raf=requestAnimationFrame(renderLoop)

   cleanup=()=>{
    ro.disconnect()
    dom.removeEventListener('pointerdown',onDown)
    dom.removeEventListener('pointermove',onMove)
    dom.removeEventListener('pointerup',onUp)
    dom.removeEventListener('pointercancel',onUp)
    dom.removeEventListener('wheel',onWheel)
    disposables.forEach(d=>d.dispose())
    renderer.dispose()
   }
  }).catch(()=>setError(true))

  return ()=>{
   disposed=true
   cancelAnimationFrame(raf)
   cleanup()
  }
 },[c,light,reduce])

 if(error)return <Orb c={c} pick={pick} light={light}/>

 return <div className="orb three-globe" ref={wrap} onPointerEnter={()=>{hoverPauseRef.current=true}} onPointerLeave={()=>{hoverPauseRef.current=false}}>
  <div ref={host} className="absolute inset-0"/>
  {c.hops.map((h,i)=>coords[h.code]?<button key={i} type="button" data-index={i} title={country(h)+' · '+h.host} onFocus={()=>{hoverPauseRef.current=true}} onBlur={()=>{hoverPauseRef.current=false}} onClick={()=>pick(i)} className={'point'+(i===0?' origin':i===c.hops.length-1?' dest':'')+(i===selected?' active':'')} style={{visibility:'hidden'}}>{h.code}</button>:null)}
  <span className="three-globe-badge">3D · Three.js</span>
  <div className="orbtools">
   {!reduce&&<button type="button" className="square" aria-label={autoSpin?'Pause rotation':'Auto rotate'} title={autoSpin?'Pause rotation':'Auto rotate'} onClick={()=>setAutoSpin(!autoSpin)}>{autoSpin?<Pause/>:<Play/>}</button>}
   <button type="button" className="square" aria-label="Zoom in" title="Zoom in" onClick={()=>controlsRef.current.zoom(-0.4)}><Plus/></button>
   <button type="button" className="square" aria-label="Zoom out" title="Zoom out" onClick={()=>controlsRef.current.zoom(0.4)}><Minus/></button>
   <button type="button" className="square" aria-label="Reset globe" title="Reset globe" onClick={()=>controlsRef.current.reset()}><RotateCcw/></button>
  </div>
 </div>
}
