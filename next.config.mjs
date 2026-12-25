import path from "node:path";
export default { output:"export", devIndicators:false, reactStrictMode:true, turbopack:{root:path.resolve(".")},experimental:{cpus:3} };
