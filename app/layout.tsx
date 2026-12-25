import '@fontsource-variable/inter/index.css'
import '@xyflow/react/dist/style.css'
import 'maplibre-gl/dist/maplibre-gl.css'
import './globals.css'
export const metadata={title:'TraceMail · Email forensics',description:'Investigate email evidence and mail routes locally.'}
export default function Layout({children}:{children:React.ReactNode}){
 return <html lang="en" suppressHydrationWarning><body>{children}</body></html>
}

