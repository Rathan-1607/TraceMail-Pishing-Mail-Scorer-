"use client"
import {Slot} from '@radix-ui/react-slot'
import * as Dialog from '@radix-ui/react-dialog'
import {X} from 'lucide-react'
import {animate,useReducedMotion} from 'motion/react'
import {useEffect,useRef} from 'react'
import {cva,type VariantProps} from 'class-variance-authority'
import {twMerge} from 'tailwind-merge'
import {clsx} from 'clsx'
const styles=cva("btn inline-flex items-center justify-center gap-2 font-medium transition-colors disabled:opacity-50",{variants:{variant:{primary:"primary",outline:"outline-btn",ghost:"ghost"}},defaultVariants:{variant:"outline"}})
export function Button({variant,asChild,className,...props}:React.ComponentProps<'button'>&VariantProps<typeof styles>&{asChild?:boolean}){
 const El=asChild?Slot:'button'
 return <El className={twMerge(clsx(styles({variant}),className))} {...props}/>
}
export function Modal({title,close,children,wide=false}:{title:string;close:()=>void;children:React.ReactNode;wide?:boolean}){
 return <Dialog.Root open onOpenChange={v=>!v&&close()}><Dialog.Portal><Dialog.Overlay className="veil"/><Dialog.Content aria-describedby={undefined} className={'modal '+(wide?'wide':'')}><div className="line mb-5"><Dialog.Title>{title}</Dialog.Title><Dialog.Close className="square" aria-label="Close"><X/></Dialog.Close></div>{children}</Dialog.Content></Dialog.Portal></Dialog.Root>
}
export function Count({n}:{n:number}){
 const ref=useRef<HTMLSpanElement>(null),reduce=useReducedMotion()
 useEffect(()=>{
 const el=ref.current!
 if(reduce||document.documentElement.dataset.motion==='off'){el.textContent=String(n);return}
 const anim=animate(Number(el.textContent),n,{duration:.62,ease:'easeOut',onUpdate:v=>el.textContent=String(Math.round(v))})
 return ()=>anim.stop()
 },[n,reduce])
 return <span className="tabular-nums" ref={ref}>0</span>
}
export function Placeholder(){return <div className="skeleton" role="status" aria-label="Loading"/>}
