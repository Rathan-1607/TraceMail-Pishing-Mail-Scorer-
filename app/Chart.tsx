"use client"
import {useEffect,useRef} from 'react'
import * as echarts from 'echarts/core'
import {BarChart} from 'echarts/charts'
import {GridComponent,TooltipComponent} from 'echarts/components'
import {SVGRenderer} from 'echarts/renderers'
import {Case,id,tone} from './model'
echarts.use([BarChart,GridComponent,TooltipComponent,SVGRenderer])
export default function Chart({rows,reduce,select,light}:{rows:Case[];reduce:boolean;select:(c:Case)=>void;light:boolean}){
 const ref=useRef<HTMLDivElement>(null)
 useEffect(()=>{
 const chart=echarts.init(ref.current,null,{renderer:'svg'})
 const css=getComputedStyle(ref.current!)
 chart.setOption({animation:!reduce,animationDuration:420,grid:{top:15,bottom:28,left:38,right:12},tooltip:{trigger:'axis',renderMode:'richText'},xAxis:{type:'category',data:rows.map(id),axisLabel:{color:css.getPropertyValue('--muted')}},yAxis:{type:'value',max:100,interval:50,splitLine:{lineStyle:{color:css.getPropertyValue('--line')}}},series:[{name:'Score',type:'bar',barMaxWidth:46,data:rows.map(c=>({value:c.risk,itemStyle:{borderRadius:[5,5,0,0],color:css.getPropertyValue('--'+tone(c))}}))}]})
 chart.on('click',e=>select(rows[e.dataIndex]))
 const ro=new ResizeObserver(()=>chart.resize())
 ro.observe(ref.current!)
 return ()=>{ro.disconnect();chart.dispose()}
 },[rows,reduce,light,select])
 return <div className="h-44" aria-label="Risk scores by case" ref={ref}/>
}
