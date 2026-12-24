// Real process ID reuse on Windows: start programs until one gets the ID of the killed holder.
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),{spawn}=require("node:child_process"),{once}=require("node:events");
const lib=path.resolve(process.argv[2]),name=process.argv[3],rounds=Number(process.argv[4]||2),dir=fs.mkdtempSync(path.join(os.tmpdir(),"reuse-"));
const holdSource=`const {withFileLock}=require(${JSON.stringify(lib)});withFileLock("k",()=>{console.log("held");return new Promise(()=>setInterval(()=>{},1000));},{lockDir:${JSON.stringify(dir)}});`;
const waitSource=`const {withFileLock}=require(${JSON.stringify(lib)});const t=performance.now();withFileLock("k",async()=>"ran",{lockDir:${JSON.stringify(dir)},pollMs:50,waitTimeoutMs:8000}).then(()=>console.log("taken after",Math.round(performance.now()-t),"ms"),e=>console.log("FAILED",e.message));`;
const out=c=>new Promise(r=>{let s="";c.stdout.on("data",d=>s+=d);c.once("close",()=>r(s.trim()));});
const node=source=>spawn(process.execPath,["-e",source],{stdio:["ignore","pipe","inherit"]});
const end=async c=>{c.kill("SIGKILL");if(c.exitCode===null&&c.signalCode===null)await once(c,"exit");};
async function reuse(pid,limit){const until=Date.now()+limit;let started=0;while(Date.now()<until){const batch=Array.from({length:24},()=>spawn("cmd.exe",["/d","/c","set /p x="],{stdio:["pipe","ignore","ignore"],windowsHide:true}));started+=batch.length;const found=batch.find(c=>c.pid===pid);await Promise.all(batch.filter(c=>c!==found).map(end));if(found)return {found,started};}return {found:null,started};}
(async()=>{for(let round=1;round<=rounds;round++)for(const when of ["before the wait","during the wait"]){
  const h=node(holdSource);await once(h.stdout,"data");const pid=h.pid;let result;
  if(when==="during the wait"){result=out(node(waitSource));await new Promise(r=>setTimeout(r,500));}
  const suspended=when==="during the wait";await end(h);
  const {found,started}=await reuse(pid,suspended?6000:60000);
  if(when==="before the wait"){if(!found){console.log(name,when,"ID not reused in",started,"programs");}else result=out(node(waitSource));}
  if(result)console.log(name,"round",round,when,"| ID reused:",Boolean(found),"after",started,"programs |",await result);
  if(found)await end(found);for(const f of fs.readdirSync(dir))fs.rmSync(path.join(dir,f),{force:true});
 }fs.rmSync(dir,{recursive:true,force:true});})();
