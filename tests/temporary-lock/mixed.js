// Processes of three agent versions compete for one lock. Some are killed while holding it. Two tasks must never overlap.
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),{spawn}=require("node:child_process");
if(process.argv[2]==="worker"){
 const [, , ,file,dir,journal,end]=process.argv;const {withFileLock}=require(file);
 (async()=>{while(Date.now()<Number(end)){try{await withFileLock("k",async()=>{fs.appendFileSync(journal,`enter ${process.pid}\n`);await new Promise(r=>setTimeout(r,Math.random()*4));
  if(Math.random()<0.03){fs.appendFileSync(journal,`leave ${process.pid}\n`);process.kill(process.pid,"SIGKILL");await new Promise(r=>setTimeout(r,5000));}
  fs.appendFileSync(journal,`leave ${process.pid}\n`);},{lockDir:dir,pollMs:1,waitTimeoutMs:Number(process.env.WAIT||8000)});}catch(e){fs.appendFileSync(journal+".errors",`${path.basename(file)} ${e.code||""} ${e.message.slice(0,90)}\n`);}}})();
}else{(async()=>{
 const versions=process.argv[2].split(","),seconds=Number(process.argv[3]);const dir=fs.mkdtempSync(path.join(os.tmpdir(),"lock-mixed-")),journal=path.join(dir,"journal"),end=Date.now()+seconds*1000;fs.writeFileSync(journal,"");let killed=0;const by={};
 const run=v=>new Promise(resolve=>{const go=()=>{if(Date.now()>=end)return resolve();const c=spawn(process.execPath,[__filename,"worker",path.join(__dirname,v+".js"),dir,journal,String(end)],{stdio:"inherit"});c.once("exit",(code,signal)=>{if(Date.now()<end){killed++;by[v]=(by[v]||0)+1;}go();});};go();});
 await Promise.all(Array.from({length:12},(_,i)=>run(versions[i%versions.length])));
 const steps=fs.readFileSync(journal,"utf8").trim().split("\n");let overlap=0;for(let i=0;i<steps.length;i+=2)if(!steps[i].startsWith("enter")||steps[i+1]!==steps[i].replace("enter","leave"))overlap++;
 const errors=fs.existsSync(journal+".errors")?fs.readFileSync(journal+".errors","utf8").trim().split("\n"):[];const count={};for(const e of errors)count[e]=(count[e]||0)+1;
 console.log(process.platform,process.version,versions.join("+"),"tasks",steps.length/2,"killed",killed,"overlaps",overlap,"errors",JSON.stringify(count));fs.rmSync(dir,{recursive:true,force:true});})();}
