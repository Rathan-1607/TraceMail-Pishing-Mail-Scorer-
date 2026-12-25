import geo from './geo.json'
import type { ForensicReportV2 } from './forensics/schema'
import {computeReportSha256,verifyReportIntegrity} from './forensics/custody'
export type Hop={host:string;ip:string;code:string;time:string}
export type Case={uuid:string;id:number;subject:string;from:string;reply:string;body:string;headers:string;urls:string[];files:string[];hops:Hop[];auth:Record<string,string>;risk:number;verdict:string;warnings:string[];demo:boolean;digest:string;created:string;findings:{kind:string;weight:number;title:string;detail:string}[];analysisFailed?:boolean;forensic?:ForensicReportV2}
export const id=(c:Case)=>'TM-'+String(c.id).padStart(4,'0')
export function reportStatus(c:Case){
 return c.forensic?'':c.analysisFailed?'Forensic analysis failed. Analyze the message again to save a report.':'Finishing forensic analysis…'
}
export const coords=geo.coords as Record<string,number[]>
const regions=new Intl.DisplayNames('en',{type:'region'})
export const country=(h:Hop)=>h.code?regions.of(h.code)||h.code:'Unknown'
export const tone=(c:Case)=>c.risk>=65?'red':c.risk>=25?'amber':c.verdict==='Few signals'?'green':'muted'
export const label=(c:Case)=>({red:'High risk',amber:'Review',green:'Low score',muted:'Inconclusive'})[tone(c)]
export const names=(c:Case)=>[...new Set(c.urls.map(s=>{try{return new URL(s).hostname}catch{return ''}}).filter(Boolean))]
export const domains=(c:Case)=>[...new Set([...names(c),...[c.from,c.reply].map(t=>t.match(/@([\w.-]+)/g)?.at(-1)?.slice(1).toLowerCase()).filter((x):x is string=>!!x)])]
export const signals=(c:Case)=>[...domains(c),...c.hops.map(h=>h.ip).filter(Boolean)]
export function links(c:Case,all:Case[]){
 const keys=new Set(signals(c))
 return all.filter(x=>x!==c&&x.demo===c.demo).map(x=>({c:x,shared:signals(x).filter(s=>keys.has(s))})).filter(x=>x.shared.length)
}
export async function report(c:Case,all:Case[]){
 const {body,headers,urls,forensic,...data}=c
 if(!forensic)throw Error('Wait for forensic analysis to finish before saving.')
 if(!(await verifyReportIntegrity(forensic)).ok)throw Error('Report integrity check failed. Analyze the message again.')
 const related=links(c,all).map(r=>({id:r.c.uuid,shared:r.shared}))
 // Drop raw evidence first, then redact links embedded in free text such as subjects.
 const shared:ForensicReportV2={
  ...forensic,
  headersSummary:[],
  hops:forensic.hops.map(h=>({...h,rawHeader:''})),
  urlsSanitized:forensic.urlsSanitized.map(u=>({...u,raw:'',sanitized:u.asciiHostname})),
  reportSha256:null,
 }
 const payload={...data,domains:domains(c),related,schemaVersion:shared.schemaVersion,forensic:shared,note:'Experimental local score. Authentication and route headers are unverified unless independently checked. Demo locations are simulated. IP Geolocation by DB-IP https://db-ip.com (CC BY 4.0, repacked IPv4).'}
 const clean:typeof payload=JSON.parse(JSON.stringify(payload,(_,value)=>
  typeof value==='string'?value.replace(/https?:\/\/[^\s<>"']+/gi,'[link removed]'):value
 ))
 clean.forensic.reportSha256=await computeReportSha256(clean.forensic)
 return clean
}
export function download(name:string,blob:Blob){
 const a=document.createElement('a')
 a.href=URL.createObjectURL(blob);a.download=name;a.click()
 setTimeout(()=>URL.revokeObjectURL(a.href),30000)
}
