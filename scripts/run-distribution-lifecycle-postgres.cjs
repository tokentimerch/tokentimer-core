"use strict";
// An owned, disposable loopback database. Never reads .env or existing labs.
const {spawnSync}=require("node:child_process");
const crypto=require("node:crypto"),fs=require("node:fs"),path=require("node:path");
const root=path.resolve(__dirname,".."),nonce=crypto.randomBytes(8).toString("hex"),container=`tt-distribution-lifecycle-${nonce}`;
const output=path.join(root,".tmp",container);fs.mkdirSync(output,{recursive:true});
function run(command,args,env=process.env,log){const r=spawnSync(command,args,{cwd:root,env,encoding:"utf8",windowsHide:true,timeout:600000,maxBuffer:32*1024*1024});
  if(log)fs.writeFileSync(path.join(output,log),(r.stdout||"")+(r.stderr||""));
  if(r.status!==0)throw new Error(`${command} failed (${r.status}); diagnostics: ${log?path.join(output,log):(r.stderr||r.error)}`);return r.stdout;}
async function main(){let created=false;try{
  run("docker",["run","-d","--name",container,"--label",`tokentimer.lifecycle-owner=${nonce}`,"--memory=512m","-p","127.0.0.1::5432","-e","POSTGRES_PASSWORD=synthetic-disposable-only","-e","POSTGRES_DB=postgres","postgres:17-alpine"]);created=true;
  const port=run("docker",["port",container,"5432/tcp"]).trim().match(/^127\.0\.0\.1:(\d+)$/)?.[1];if(!port)throw new Error("No owned loopback port");
  let ready=false;const deadline=Date.now()+120000;
  while(Date.now()<deadline){
    if(spawnSync("docker",["exec",container,"pg_isready","-h","127.0.0.1","-U","postgres"],{windowsHide:true,stdio:"ignore",timeout:10000}).status===0){ready=true;break;}
    await new Promise(resolve=>setTimeout(resolve,250));
  }
  if(!ready){
    const startup=spawnSync("docker",["logs",container],{encoding:"utf8",windowsHide:true,timeout:10000});
    const diagnostic=path.join(output,"startup.log");
    fs.writeFileSync(diagnostic,(startup.stdout||"")+(startup.stderr||"")+String(startup.error||""));
    throw new Error(`PostgreSQL unavailable; diagnostics: ${diagnostic}`);
  }
  const database=`distribution_lifecycle_${nonce}_test`;run("docker",["exec",container,"createdb","-U","postgres",database]);
  const env={...process.env,NODE_ENV:"test",CERTOPS_ENABLED:"true",DB_HOST:"127.0.0.1",DB_PORT:port,DB_NAME:database,DB_USER:"postgres",DB_PASSWORD:"synthetic-disposable-only",
    CERTOPS_SIGNING_ENCRYPTION_KEY:crypto.randomBytes(32).toString("hex"),CERTOPS_REGISTRATION_ENCRYPTION_KEY:crypto.randomBytes(32).toString("hex")};
  run(process.execPath,["apps/api/migrations/migrate.js"],env,"migration.log");
  if(!process.argv.includes("--upgrade-only"))process.stdout.write(run(process.execPath,["--test","--test-force-exit","--test-concurrency=1","tests/postgres/distribution-lifecycle.test.js","tests/postgres/distribution-cleanup.test.js","tests/postgres/distribution-staging.test.js","tests/postgres/material-reconciliation.test.js","tests/postgres/distribution-pagerduty-settlement.test.cjs","tests/postgres/store-only-distribution.test.cjs"],env,"tests.log"));
  if(process.argv.includes("--lifecycle-only")){console.log(`Lifecycle evidence: ${output}`);return;}
  const upgradeDatabase=`pr329_distribution_upgrade_${nonce}_test`;run("docker",["exec",container,"createdb","-U","postgres",upgradeDatabase]);
  process.stdout.write(run(process.execPath,["--test","--test-force-exit","tests/postgres/distribution-migration-upgrade.test.js"],{...env,DB_NAME:upgradeDatabase},"upgrade-tests.log"));
  process.stdout.write(run(process.execPath,["node_modules/mocha/bin/mocha.js","--no-config","tests/integration/certops-distribution-upgrade.test.js","tests/integration/certops-distribution-compatibility.test.js","--timeout","120000","--exit"],env,"migration-histories.log"));
  for(const history of ["78","80","81","82","92","legacy79","legacy81"]){
    const database=`pd_${history}_${nonce}_migration_issue364_test`;run("docker",["exec",container,"createdb","-U","postgres",database]);
    process.stdout.write(run(process.execPath,["--test","--test-force-exit","tests/postgres/pagerduty-migration.test.js"],{...env,DB_NAME:database,PAGERDUTY_UPGRADE_FROM:history,PAGERDUTY_COMPANION_ROOT:root},`pagerduty-history-${history}.log`));
  }
  const pagerdutyDatabase=`pagerduty_${nonce}_issue364_test`;run("docker",["exec",container,"createdb","-U","postgres",pagerdutyDatabase]);
  const pagerdutyEnv={...env,DB_NAME:pagerdutyDatabase,PAGERDUTY_COMPANION_ROOT:root};
  run(process.execPath,["apps/api/migrations/migrate.js"],pagerdutyEnv,"pagerduty-migration.log");
  process.stdout.write(run(process.execPath,["--test","--test-force-exit","tests/postgres/pagerduty-incident-lifecycle.test.js"],pagerdutyEnv,"pagerduty-lifecycle.log"));
  console.log(`Real PostgreSQL lifecycle integration passed. Logs: ${output}`);
}finally{if(created)run("docker",["rm","--force","--volumes",container]);}}
main().catch(error=>{console.error(error.message);process.exitCode=1;});
