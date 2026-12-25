"use client"
import {ReactFlow,Background,Controls,Position,type Node,type Edge} from '@xyflow/react'
import {useState,useMemo,useEffect} from 'react'
import {Case,id,domains,links} from './model'
export default function Graph({c,all,select,light,reduce}:{c:Case;all:Case[];select:(c:Case)=>void;light:boolean;reduce:boolean}){
 const [chosen,choose]=useState('root')
 const [compact,narrow]=useState(()=>innerWidth<620)
 useEffect(()=>{
 const media=matchMedia('(max-width:619px)')
 const resize=()=>narrow(media.matches)
 media.addEventListener('change',resize)
 return ()=>media.removeEventListener('change',resize)
 },[])
 const {nodes,edges}=useMemo(()=>{
 const nodes:Node[]=[],edges:Edge[]=[]
 function node(key:string,type:string,value:string,x:number,y:number){
 nodes.push({id:key,position:{x,y},sourcePosition:Position.Right,targetPosition:Position.Left,data:{type,value,label:<><small>{type}</small><div>{value}</div></>},className:'entity '+type.toLowerCase()})
 }
 function edge(source:string,target:string){edges.push({id:source+'-'+target,source,target,animated:!reduce&&(source===chosen||target===chosen),style:{stroke:source===chosen||target===chosen?'var(--purple)':'var(--edge)',strokeWidth:1.6}})}
 node('root','Case',id(c),0,125)
 node('message','Email',c.from||'Unknown sender',240,125)
 edge('root','message')
 const values=[...domains(c),...new Set(c.hops.map(h=>h.ip).filter(Boolean))]
 const related=links(c,all)
 const ordered=values.sort((a,b)=>Number(related.some(x=>x.shared.includes(b)))-Number(related.some(x=>x.shared.includes(a))))
 ordered.slice(0,14).forEach((v,i)=>{
 node('i'+i,domains(c).includes(v)?'Domain':'IP',v,500,i*91)
 edge('message','i'+i)
 })
 related.forEach(({c:x,shared},j)=>{
 node(x.uuid,'Case',id(x),750,95*j)
 ordered.slice(0,14).forEach((v,i)=>{if(shared.includes(v))edge('i'+i,x.uuid)})
 })
 if(compact){
  let indicator=0,relation=0
  for(const n of nodes){
   n.sourcePosition=Position.Bottom
   n.targetPosition=Position.Top
   if(n.id==='root')n.position={x:100,y:0}
   else if(n.id==='message')n.position={x:100,y:110}
   else if(n.id.startsWith('i')){
    n.position={x:(indicator%2)*204,y:230+Math.floor(indicator/2)*105}
    indicator++
   }else{
    n.position={x:(relation%2)*204,y:265+Math.ceil(indicator/2)*105+Math.floor(relation/2)*100}
    relation++
   }
  }
 }
 return {nodes,edges}
 },[c,all,chosen,reduce,compact])
 const selected=nodes.find(n=>n.id===chosen)!
 const connected=all.find(x=>x.uuid===chosen)
 return <><div className="graph"><ReactFlow key={c.uuid+compact} nodes={nodes} edges={edges} fitView fitViewOptions={{padding:.04}} maxZoom={2} minZoom={.12} nodesDraggable={false} nodesConnectable={false} className={light?'light':'dark'} onNodeClick={(_,n)=>choose(n.id)}><Background/><Controls showInteractive={false}/></ReactFlow></div>
 <p className="mt-4"><b>{String(selected.data.type)}</b> · {String(selected.data.value)} · {edges.filter(e=>e.source===chosen||e.target===chosen).length} connections</p>
 {connected&&<button className="textbtn" onClick={()=>select(connected)}>Open related case</button>}<p>Showing up to 14 unique indicators. Shared infrastructure alone does not prove a connection.</p>
 <details className="mt-4"><summary>Browse entities</summary>{nodes.map(n=><button key={n.id} className="caseRow" onClick={()=>choose(n.id)}>{String(n.data.type)} · {String(n.data.value)}</button>)}</details></>
}

