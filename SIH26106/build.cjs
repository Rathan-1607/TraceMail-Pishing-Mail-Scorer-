const fs = require('node:fs')
const read = name => fs.readFileSync(name,'utf8').replace(/^\uFEFF/,'')
const ipNum = s => s.split('.').reduce((a,b)=>256*a+Number(b),0)
const coords = {}
for(const line of read('countries.csv').split(/\r?\n/)){
 const [code,lat,lon]=line.split(',')
 if(/^[A-Z]{2}$/.test(code)&&lat&&lon) coords[code]=[+lon,+lat]
}
const land=JSON.parse(read('land.geojson')).features.map(f=>{
 const rings=f.geometry.type==='Polygon'?f.geometry.coordinates:f.geometry.coordinates.flat()
 return rings.map(r=>'M'+r.map(([lon,lat])=>[(lon+180).toFixed(1),(90-lat).toFixed(1)].join(',')).join(' ')+'Z').join('')
}).join('')
const list=[]
let end=-1
function add(start,code){
 if(list.length && list.at(-1)[1]===code)return
 list.push([start,code])
}
for(const row of read('ipv4.csv').trim().split(/\r?\n/)){
 const [a,b,code]=row.split(',')
 const start=ipNum(a)
 if(start<=end||!/^[A-Z]{2}$/.test(code))throw Error(row)
 if(start>end+1)add(end+1,'XX')
 add(start,code)
 end=ipNum(b)
}
add(end+1,'XX')
const data=Buffer.alloc(list.length*6)
list.forEach(([start,code],i)=>{
 data.writeUInt32BE(start,i*6)
 data.write(code,i*6+4)
})
const compressed=require('node:zlib').gzipSync(data,{level:9}).toString('base64')
const geo='const world='+JSON.stringify({land,coords,compressed})
const html=read('template.html').replace('/*STYLE*/',()=>read('style.css'))
 .replace('/*CODE*/',()=>[geo,read('engine.js'),read('ui.js')].join('\n'))
fs.writeFileSync('index.html',html)
console.log(list.length,'IP ranges,',html.length,'bytes')
