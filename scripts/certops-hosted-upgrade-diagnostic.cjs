"use strict";
// Local-only synthetic lab: never claim a hosted or release qualification.
const fs=require("node:fs"),crypto=require("node:crypto"),{spawn,spawnSync}=require("node:child_process");
const root=process.env.LAB_PRODUCT_ROOT, inputs=process.env.LAB_INPUT_ROOT, state="/opt/tokentimer-agent/state", dir="/var/lib/tt023-discovery-probe", unit="tokentimer-agent.service";
process.chdir(root);
const {pool}=require(root+"/apps/api/db/database"), credentials=require(root+"/apps/api/services/certops/agentCredentials");
let phase="setup",api,agentId,workspace; const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function snapshot(label) {
  const values={};
  for(const property of ["StartLimitIntervalUSec","StartLimitBurst","NRestarts","ActiveState","SubState","Result"]) {
    const r=spawnSync("systemctl",["show",unit,`--property=${property}`,"--value"],{encoding:"utf8",timeout:5000});
    const value=typeof r.stdout==="string"?r.stdout.trim():"";
    const allowed={ActiveState:["active","inactive","failed","activating","deactivating"],SubState:["running","dead","failed","start","stop","auto-restart"],Result:["success","exit-code","signal","timeout","start-limit-hit","resources","protocol"]};
    values[property]=r.status===0 && (allowed[property]?.includes(value) || (!allowed[property] && /^[0-9]{1,9}(us|ms|s|min|h)?$/.test(value))) ? value : "other";
  }
  console.log("SYSTEMD_SNAPSHOT",JSON.stringify({label,timeMs:Date.now(),...values}));
}
function cmd(bin,args,opts={}) {
  const r=spawnSync(bin,args,{encoding:"utf8",timeout:60000,...opts});
  if(r.status!==0) {
    if(bin === "systemctl" && ["stop", "start", "restart"].includes(args[0]) && args[1] === unit) {
      const safe={action:args[0],exitCode:Number.isInteger(r.status)&&r.status>=0&&r.status<=255?r.status:null,signal:["SIGTERM","SIGKILL","SIGINT"].includes(r.signal)?r.signal:null,timedOut:r.error?.code==="ETIMEDOUT"};
      const states={ActiveState:["active","inactive","failed","activating","deactivating"],SubState:["running","dead","failed","start","stop","auto-restart"],Result:["success","exit-code","signal","timeout","start-limit-hit","resources","protocol"]};
      for(const [property,allowed] of Object.entries(states)) {const probe=spawnSync("systemctl",["show",unit,`--property=${property}`,"--value"],{encoding:"utf8",timeout:5000});const value=typeof probe.stdout==="string"?probe.stdout.trim():"";safe[property]=probe.status===0&&allowed.includes(value)?value:"other";}
      console.error("SYSTEMD_DIAGNOSTIC",JSON.stringify(safe));
    }
    throw Error(`COMMAND_FAILED:${phase}:${bin==='systemctl'?args[0]:'other'}:${Number.isInteger(r.status)?r.status:'unknown'}`);
  }
  return r.stdout.trim();
}
async function settleStartWindow() {
  const read = property => cmd("systemctl",["show",unit,`--property=${property}`,"--value"]);
  const value=read("StartLimitIntervalUSec");
  const match=/^(0|[1-9][0-9]{0,5})(us|ms|s|min)?$/.exec(value);
  if (!match) throw Error("UNSUPPORTED_START_LIMIT");
  const interval=Number(match[1])*({us:0.001,ms:1,s:1000,min:60000}[match[2]||"us"]);
  if(interval>60000 || read("ActiveState")!=="active") throw Error("UNSAFE_START_LIMIT_BOUNDARY");
  const pid=read("MainPID");if(!/^[1-9][0-9]*$/.test(pid)) throw Error("UNSAFE_START_LIMIT_BOUNDARY");
  if(interval) await sleep(interval+100);
  if(read("ActiveState")!=="active"||read("MainPID")!==pid) throw Error("UNSAFE_START_LIMIT_BOUNDARY");
}
async function wait(fn,label,timeout=70000){const end=Date.now()+timeout;while(Date.now()<end){const value=await fn();if(value)return value;await sleep(500)}throw Error(`TIMEOUT:${label}`)}
async function install(which,token){phase=`install_${which}`;cmd('sh',[`${inputs}/${which}/package/scripts/install-agent.sh`,'--api-url','http://127.0.0.1:63991','--workspace-id',workspace,'--allow-insecure-local-http','--no-trust-store','--write-path',dir],{env:{...process.env,TOKENTIMER_AGENT_BOOTSTRAP_TOKEN:token}})}
(async()=>{try {
  phase="api"; api=spawn(process.execPath,["index.js"],{cwd:root+"/apps/api",env:{...process.env,HOST:"127.0.0.1",PORT:"63991",SESSION_SECRET:"synthetic-local-session-only",DISABLE_ADMIN_BOOTSTRAP:"true",ENABLE_METRICS:"false"},stdio:"ignore"});
  await wait(async()=>{try{return (await fetch('http://127.0.0.1:63991/health')).ok}catch{return false}},"api");
  const user=(await pool.query("INSERT INTO users(email,display_name,password_hash) VALUES($1,'Local fixture','x') RETURNING id",[crypto.randomUUID()+"@example.test"])).rows[0].id;
  workspace=crypto.randomUUID();await pool.query("INSERT INTO workspaces(id,name,plan,created_by) VALUES($1,'Local discovery fixture','oss',$2)",[workspace,user]);
  const first=await credentials.createBootstrapToken({workspaceId:workspace,name:'local',expiresAt:new Date(Date.now()+3600000).toISOString()});
  await install('baseline',first.plaintextToken);
  phase="baseline_registration";const registered=await wait(async()=>{const r=await pool.query("SELECT id,agent_id,last_seen_at FROM certops_agents WHERE workspace_id=$1",[workspace]);return r.rows[0]},"baseline_registration");agentId=registered.agent_id;
  const prior=fs.readFileSync(state+'/credential'), priorConfig=fs.readFileSync(state+'/config.json');
  phase="pre_upgrade_stop";cmd('systemctl',['stop',unit]);
  const spare=await credentials.createBootstrapToken({workspaceId:workspace,name:'local-upgrade',expiresAt:new Date(Date.now()+3600000).toISOString()});
  await install('candidate',spare.plaintextToken);
  phase="upgrade_state";if(!fs.readFileSync(state+'/credential').equals(prior)||!fs.readFileSync(state+'/config.json').equals(priorConfig))throw Error('STATE_CHANGED');
  await wait(async()=>{const r=await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2",[workspace,agentId]);return Date.parse(r.rows[0]?.last_seen_at)>Date.parse(registered.last_seen_at)},"candidate_heartbeat");
  phase="reauth_restart";snapshot(phase);const restartBefore=(await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2",[workspace,agentId])).rows[0].last_seen_at;const beforePid=cmd('systemctl',['show',unit,'--property=MainPID','--value']);cmd('systemctl',['restart',unit]);await wait(()=>{const pid=cmd('systemctl',['show',unit,'--property=MainPID','--value']);return Number(pid)>0&&pid!==beforePid},"reauth_pid");await wait(async()=>{const r=await pool.query("SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2",[workspace,agentId]);return Date.parse(r.rows[0]?.last_seen_at)>Date.parse(restartBefore)},"reauth_heartbeat");snapshot("reauth_ready");
  phase="upgrade_restore_stop";snapshot(phase);cmd('systemctl',['stop',unit]);fs.writeFileSync(state+'/config.json',priorConfig);phase="upgrade_restore_start";snapshot(phase);cmd('systemctl',['start',unit]);await wait(()=>Number(cmd('systemctl',['show',unit,'--property=MainPID','--value']))>0,"upgrade_restored_pid");snapshot("upgrade_restored_ready");
  phase="fixture";cmd('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=synthetic.example.test','-addext','subjectAltName=DNS:synthetic.example.test','-keyout',dir+'/synthetic.key','-out',dir+'/synthetic.crt']);
  const uid=Number(cmd('id',['-u','tokentimer-agent'])),gid=Number(cmd('id',['-g','tokentimer-agent']));
  for(const f of [dir+'/synthetic.crt',dir+'/synthetic.key']){fs.chownSync(f,uid,gid);fs.chmodSync(f,0o600)}
  phase="discovery_stop";snapshot(phase);await settleStartWindow();cmd('systemctl',['stop',unit]);
  const config=JSON.parse(fs.readFileSync(state+'/config.json','utf8'));config.discovery={directories:[dir],intervalMs:1000};fs.writeFileSync(state+'/config.json',JSON.stringify(config)+'\n');
  const cutoff=(await pool.query('SELECT clock_timestamp() AS now')).rows[0].now;
  phase="discovery_start";snapshot(phase);cmd('systemctl',['start',unit]);
  phase="discovery_observations";await wait(async()=>{const r=await pool.query("SELECT observed_at,metadata FROM certificate_evidence WHERE workspace_id=$1 AND metadata->>'agentId'=$2 AND metadata->>'eventType'='certificate.observed' AND observed_at >= $3",[workspace,agentId,cutoff]);return new Set(r.rows.filter(x=>x.metadata.filePath===dir+'/synthetic.crt').map(x=>new Date(x.observed_at).toISOString())).size>=2},"two_discovery_observations",40000);
  phase="restore_stop";snapshot(phase);await settleStartWindow();cmd('systemctl',['stop',unit]);fs.writeFileSync(state+'/config.json',priorConfig);phase="restore_start";snapshot(phase);cmd('systemctl',['start',unit]);
  console.log('HOSTED_DIAGNOSTIC_ONLY_PASS baseline=0.22.0 candidate=0.23.0 authenticated=true stop_start=true observations=2');
} catch(e) { console.error('HOSTED_DIAGNOSTIC_ONLY_FAIL',phase,/^(COMMAND_FAILED|TIMEOUT|STATE_CHANGED)/.test(e.message)?e.message:'other');process.exitCode=1; }
finally {try{cmd('systemctl',['stop',unit])}catch{} if(api && api.exitCode === null){ api.kill('SIGTERM'); await Promise.race([new Promise(resolve => api.once('exit',resolve)),sleep(5000)]); } await pool.end().catch(()=>{});}})();
