/**
 * Regression coverage: report docs Python and guard changes select cheap tooling without hosts or DB.
 * Local fixtures verify this contract; measured native/environment execution
 * is tracked separately in the qualification suites and their reports.
 */
"use strict";
// Projection changes must never provision the optional domain lab.
const {test}=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs");
const {selectFiles,manual}=require("./certops-ci-selection");const {discover}=require("./run-certops-tooling-tests");
test("ordinary manual CI leaves native Windows material qualification disabled",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(".github/workflows/ci.yml","utf8"));
 const input=workflow.on.workflow_dispatch.inputs.native_windows_material;
 assert.equal(input.type,"boolean");assert.equal(input.default,false);assert.equal(input.required,false);
 assert.equal(workflow.jobs.windows_material_qualification.if,"github.event_name == 'workflow_dispatch' && inputs.native_windows_material == true");
});
test("ordinary manual CI leaves the unsigned Windows bundle installation disabled",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(".github/workflows/ci.yml","utf8"));
 const input=workflow.on.workflow_dispatch.inputs.native_windows_bundle;
 assert.equal(input.type,"boolean");assert.equal(input.default,false);assert.equal(input.required,false);
 for(const id of ["windows_bundle_build","windows_bundle_install","windows_bundle_signing_rehearsal"]){
  const job=workflow.jobs[id];
  assert.equal(job.if,"github.event_name == 'workflow_dispatch' && inputs.native_windows_bundle == true");
  assert.equal(job.environment,undefined);assert.equal(job.permissions,undefined);
 }
});
test("installed Linux discovery projection selects tooling without native dispatch",()=>{const file="scripts/certops_linux_installed_discovery_proof.py",value=selectFiles([file]);assert.equal(value.tooling,true);assert.equal(value.windows,false);assert.equal(value.stack,false);assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});
test("qualification manifest readers select only tooling",()=>{for(const file of ["scripts/certops_qualification_profiles.py","scripts/certops_qualification_manifest.py","scripts/certops-qualification-manifest.js"]){const value=selectFiles([file]);assert.equal(value.tooling,true);assert.equal(value.windows,false);assert.equal(value.stack,false);assert.ok(file.endsWith(".js")||fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));}});

test("AD CS proof-only changes select tooling without provisioning a lab",()=>{
 for(const file of ["scripts/certops_adcs_live_enroll_acl_proof.py","scripts/certops_adcs_http_crl_proof.py","scripts/certops_adcs_ocsp_revoked_proof.py"]){
  assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
  assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));
 }
});
test("browser lifecycle projection explicitly selects tooling without native dispatch",()=>{const file="scripts/certops_acme_browser_lifecycle_proof.py",value=selectFiles([file]);assert.equal(value.tooling,true);assert.equal(value.windows,false);assert.equal(value.stack,false);assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});
test("DNS view Python projection changes trigger tooling without native dispatch",()=>{const file="scripts/certops_dns_resolver_views_proof.py",value=selectFiles([file]);assert.equal(value.tooling,true);assert.equal(value.windows,false);assert.equal(value.stack,false);assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});
test("report docs Python and guard changes select cheap tooling without hosts or DB",()=>{for(const file of [".github/maintainers/certops/e2e-qualification.md","packages/agent/README.md","packages/contracts/README.md","packages/config/README.md",".github/maintainers/certops/qualification-suites.json","scripts/certops-release-collector.py","scripts/certops-workflow-security.test.js","scripts/ci-guards/certops-release-matrix.cjs","scripts/generate-skip-inventory.cjs"]){const result=selectFiles([file]);assert.equal(result.tooling,true);assert.equal(result.windows,false);assert.equal(result.stack,false);}});
test("API worker and shared server dependencies require real stack but not Windows native setup",()=>{for(const file of ["apps/api/routes/certops.js","apps/worker/jobs/certops.js","deploy/compose/docker-compose.test.yml","tests/e2e/certops-csr-lifecycle-e2e.test.js",...['config','alert-eligibility','log-scrub','email-address','node-compat','webhook-safety'].map(name=>`packages/${name}/index.js`)]){const result=selectFiles([file]);assert.equal(result.stack,true);assert.equal(result.windows,false);}});
test("agent common contracts and dependency changes conservatively select affected hosts",()=>{for(const file of ["packages/agent/src/index.js","packages/agent/src/windows-iis/index.js","packages/contracts/package.json","pnpm-lock.yaml",".npmrc",".github/workflows/certops-qualification.yml"]){assert.equal(selectFiles([file]).windows,true);assert.equal(selectFiles([file]).stack,true);}});
test("manual selection accepts exactly one supported lane or explicit all",()=>{for(const lane of ["tooling","windows","stack"]){const result=manual(lane);assert.equal([result.tooling,result.windows,result.stack].filter(Boolean).length,1);assert.equal(result[lane],true);}assert.equal(manual("all").windows,true);for(const value of ["",null,"windows || true","paid-lab"])assert.throws(()=>manual(value));});
test("unsafe changed filenames cannot influence shell or escape path ownership",()=>{for(const file of ["../outside","/etc/passwd","a\\b","a\nforged"]){assert.throws(()=>selectFiles([file]));}});
test("framework discovery includes every current report ownership and security regression",()=>{const files=discover();for(const file of fs.readdirSync(require("node:path").join(__dirname)).filter(file=>/^certops-.*\.test\.js$/.test(file)))assert.ok(files.includes(`scripts/${file}`));assert.ok(files.includes("scripts/certops-kubernetes-compaction.test.js"));assert.ok(files.includes("scripts/certops-workflow-security.test.js"));assert.equal(new Set(files).size,files.length);});

test("trusted Windows tooling executes the entire inventory with a checksum-pinned validator",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8"));
 const job=workflow.jobs["tooling-windows"];
 assert.equal(job.needs,"selection");assert.equal(job.if,"github.ref == 'refs/heads/main' && needs.selection.outputs.tooling == 'true'");
 assert.equal(job["runs-on"],"windows-2025");assert.equal(job["timeout-minutes"],30);
 const step=job.steps.find(value=>value.name==="Complete Windows tooling inventory (supporting only)");
 assert.equal(step.run,"pnpm run test:certops:qualification");assert.equal(step.if,undefined);assert.notEqual(step["continue-on-error"],true);
 const install=job.steps.find(value=>value.name==="Install checksum-pinned Windows Actions schema validator");
 assert.equal(install.shell,"pwsh");assert.match(install.run,/Get-FileHash[\s\S]*6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9/);
 assert.match(install.run,/CERTOPS_ACTIONLINT=/);assert.equal(job.environment,undefined);
});

const os=require("node:os"),path=require("node:path"),{spawnSync}=require("node:child_process");
test("selector uses actual candidate diff and fails safely on missing history or forged ref/SHA",{timeout:30000},()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),"certops-ci-selector-"));
 const git=args=>{const result=spawnSync("git",args,{cwd:root,encoding:"utf8",timeout:5000});assert.equal(result.status,0,result.stderr);return result.stdout.trim();};
 try{
  git(["init","-q"]);fs.writeFileSync(path.join(root,"README.md"),"baseline");git(["add","."]);const commit=()=>{git(["-c","user.name=Qualification Fixture","-c","user.email=fixture@example.invalid","commit","-qm","owned fixture"]);return git(["rev-parse","HEAD"]);};const before=commit();
  fs.mkdirSync(path.join(root,"apps/api"),{recursive:true});fs.writeFileSync(path.join(root,"apps/api/fixture.js"),"// changed API");git(["add","."]);const after=commit();let index=0;
  const invoke=(event,overrides={})=>{const eventPath=path.join(root,`event-${index}.json`),outputPath=path.join(root,`output-${index++}`);fs.writeFileSync(eventPath,JSON.stringify(event));const result=spawnSync(process.execPath,[path.join(__dirname,"certops-ci-selection.js")],{cwd:root,encoding:"utf8",timeout:5000,env:{...process.env,GITHUB_REF:"refs/heads/main",GITHUB_SHA:after,GITHUB_EVENT_NAME:"push",GITHUB_EVENT_PATH:eventPath,GITHUB_OUTPUT:outputPath,...overrides}});return {...result,output:fs.existsSync(outputPath)?fs.readFileSync(outputPath,"utf8"):""};};
  const scoped=invoke({before,after});assert.equal(scoped.status,0,scoped.stderr);assert.match(scoped.output,/windows=false/);assert.match(scoped.output,/stack=true/);assert.match(scoped.output,new RegExp(`candidate_sha=${after}`));
  for(const event of [{before:"0".repeat(40),after},{before,after,forced:true},{before:"f".repeat(40),after}]){const fallback=invoke(event);assert.equal(fallback.status,0,fallback.stderr);assert.match(fallback.output,/windows=true/);assert.match(fallback.output,/stack=true/);}
  for(const overrides of [{GITHUB_REF:"refs/pull/123/merge"},{GITHUB_SHA:before},{GITHUB_EVENT_NAME:"workflow_dispatch",CERTOPS_CI_LANE:"all || true"}]){const result=invoke({before,after},overrides);assert.notEqual(result.status,0);assert.equal(result.output,"");}
 }finally{
  assert.equal(path.dirname(path.resolve(root)),path.resolve(os.tmpdir()));
  assert.match(path.basename(root),/^certops-ci-selector-[A-Za-z0-9]{6}$/);
  // Hosted Windows can briefly retain filesystem handles after Git exits.
  fs.rmSync(root,{recursive:true,maxRetries:5,retryDelay:100});
 }
});

// CertOps UI authority changes require real component regressions, while native
// browser journeys remain explicitly dispatched and frontend-only pushes avoid DB/Windows.
test("CertOps frontend paths trigger tooling with actual console authority tests and no native lanes",()=>{
 const path=require("node:path"),yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 const paths=workflow.on.push.paths;
 const examples=[
  ["apps/dashboard/src/components/certops/**","apps/dashboard/src/components/certops/AgentShellConsole.jsx"],
  ["apps/dashboard/src/pages/certops/**","apps/dashboard/src/pages/certops/CertOpsJobs.jsx"],
  ...["hooks/useCertOpsUrlState.js","components/RequireManagerRoute.jsx","utils/WorkspaceContext.jsx","utils/apiClient.js","utils/lastWorkspacePreference.js","App.jsx"].map(file=>[`apps/dashboard/src/${file}`,`apps/dashboard/src/${file}`]),
  ...["AgentShellConsole","RequireManagerRoute","WorkspaceContext","useCertOpsUrlState"].map(name=>[`apps/dashboard/tests/unit/${name}.test.jsx`,`apps/dashboard/tests/unit/${name}.test.jsx`])
 ];
 for(const [pattern,file] of examples){assert.ok(paths.includes(pattern),pattern);assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});}
 assert.equal(paths.includes("apps/dashboard/**"),false);
 const step=workflow.jobs.tooling.steps.find(item=>item.name==="CertOps console and route authority regressions");assert.ok(step);
 for(const name of ["AgentShellConsole","RequireManagerRoute","WorkspaceContext","useCertOpsUrlState"])assert.ok(step.run.includes(`tests/unit/${name}.test.jsx`));
 assert.match(step.run,/^pnpm --dir apps\/dashboard test /);
});

// Supporting PowerShell filesystem coverage belongs in the existing selected
// Windows lane; it must not silently depend on an opt-in full SCM journey.
test("installer swap regression runs under Windows PowerShell 5.1 in the selective supporting lane",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 const step=workflow.jobs.windows.steps.find(item=>item.name==="Installer activation filesystem regression (supporting only)");
 assert.ok(step);assert.equal(step.shell,"powershell");assert.equal(step.if,undefined);assert.notEqual(step["continue-on-error"],true);
 assert.match(step.run,/PSVersionTable\.PSVersion\.Major -ne 5/);assert.match(step.run,/PSVersionTable\.PSVersion\.Minor -ne 1/);
 assert.match(step.run,/& \.\/scripts\/certops-installer-swap\.test\.ps1/);
 assert.deepEqual(selectFiles(["scripts/certops-installer-swap.test.ps1"]),{tooling:true,windows:true,stack:false,reason:"changed-files"});
 assert.equal(selectFiles(["packages/agent/scripts/install-agent.ps1"]).windows,true);
 for(const file of ["scripts/certops-installer-second-rename-support.js","scripts/certops-installer-startup-support.js","tests/e2e/helpers/certops-windows-contained-process.js","tests/e2e/helpers/certops-windows-contained-process.ps1","tests/e2e/helpers/certops-windows-second-rename.js","tests/e2e/helpers/certops-windows-second-rename-driver.ps1"])assert.equal(selectFiles([file]).windows,true,file);
 assert.equal(selectFiles(["packages/agent/scripts/host-gate.js"]).windows,true);
 const ci=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/ci.yml"),"utf8"));
 const ordinary=ci.jobs.certops_tooling.steps.find(item=>item.name==="Exercise installer activation using owned temporary files");
 assert.ok(ordinary);assert.equal(ordinary.shell,"powershell");assert.equal(ordinary.if,"runner.os == 'Windows'");assert.notEqual(ordinary["continue-on-error"],true);
 assert.match(ordinary.run,/& \.\/scripts\/certops-installer-swap\.test\.ps1/);
 assert.match(ordinary.run,/PSExecutionPolicyPreference = 'Restricted'/);assert.match(ordinary.run,/node scripts\/certops-installer-second-rename-support\.js/);assert.match(ordinary.run,/LASTEXITCODE -ne 0/);
 assert.deepEqual(ci.jobs.certops_tooling.strategy.matrix.os,["ubuntu-24.04","windows-2022","windows-2025"]);
 assert.match(ordinary.run,/node scripts\/certops-installer-startup-support\.js/);
 const caDiagnostic=ci.jobs.certops_tooling.steps.find(item=>item.name==="Check bounded CA observation diagnostics");
 assert.ok(caDiagnostic);assert.equal(caDiagnostic.shell,"powershell");assert.equal(caDiagnostic.if,"runner.os == 'Windows'");assert.match(caDiagnostic.run,/certops-adcs-issued-observation\.test\.ps1/);
 const credentialControl=ci.jobs.certops_tooling.steps.find(item=>item.name==="Exercise temporary credential ACL refusal");
 assert.ok(credentialControl);assert.equal(credentialControl.if,"runner.os == 'Windows'");assert.equal(credentialControl.env.CERTOPS_WINDOWS_DISPOSABLE_HOST,"1");assert.match(credentialControl.run,/certops-credential-weak-acl-support\.js/);
 assert.equal(selectFiles(["scripts/certops-credential-weak-acl-support.js"]).windows,true);
});

test("benign response barrier changes select the existing Windows lane and execute supporting controls",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 for(const file of ["scripts/certops-response-barrier-driver.ps1","scripts/certops-response-barrier-worker.ps1","scripts/certops-response-barrier-support.js","scripts/certops-response-barrier-support.test.js"]){
  assert.deepEqual(selectFiles([file]),{tooling:true,windows:true,stack:false,reason:"changed-files"});
  assert.ok(workflow.on.push.paths.includes("scripts/certops-*"));
 }
 for(const file of ["scripts/certops-response-barrier-unrelated.js",".github/maintainers/certops/e2e-qualification.md"]){assert.equal(selectFiles([file]).windows,false);}
 const step=workflow.jobs.windows.steps.find(item=>item.name==="Temporary file response barriers (supporting only)");
 assert.ok(step);assert.equal(step.shell,"pwsh");assert.equal(step.env.CERTOPS_RESPONSE_BARRIER_SUPPORT,"1");
 assert.equal(step.if,undefined);assert.notEqual(step["continue-on-error"],true);
 assert.match(step.run,/node scripts\/certops-response-barrier-support\.js/);assert.match(step.run,/LASTEXITCODE -ne 0/);
 assert.equal(workflow.jobs.windows.if,"github.ref == 'refs/heads/main' && needs.selection.outputs.windows == 'true'");
});

test("native helper image controls build both architecture packages before selected Windows execution",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 const steps=workflow.jobs.windows.steps;
 const control=steps.findIndex(step=>step.name==="Installer native helper image regression (supporting only)");assert.ok(control>=0);
 for(const script of ["build-windows-chain-helper.js","build-windows-service-host.js"]){
  const build=steps.findIndex(step=>step.run===`node packages/agent/scripts/${script}`);assert.ok(build>=0&&build<control,script);
  assert.equal(steps[build].if,undefined);assert.notEqual(steps[build]["continue-on-error"],true);
  // The builder's no-argument contract generates AMD64 and ARM64, with no
  // single-architecture override that would leave the PE control unprepared.
  const builder=require(`../packages/agent/scripts/${script}`);assert.deepEqual(builder.TARGET_ARCHES,["amd64","arm64"]);
 }
 assert.equal(steps[control].shell,"powershell");assert.equal(steps[control].if,undefined);assert.notEqual(steps[control]["continue-on-error"],true);
 assert.match(steps[control].run,/& \.\/scripts\/certops-installer-pe\.test\.ps1/);
 assert.deepEqual(selectFiles(["scripts/certops-installer-pe.test.ps1"]),{tooling:true,windows:true,stack:false,reason:"changed-files"});
});

test("retention owner collection import changes explicitly trigger only tooling",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 assert.ok(workflow.on.push.paths.includes("scripts/certops_retention24h_collection.py"));
 assert.ok(workflow.on.push.paths.includes("scripts/certops_retention_policy_expiry.py"));
 assert.deepEqual(selectFiles(["scripts/certops_retention_policy_expiry.py"]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
 assert.equal(workflow.on.push.paths.includes("scripts/**"),false);
 assert.deepEqual(selectFiles(["scripts/certops_retention24h_collection.py"]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
});

test("SAN public temporary file controls select cheap Windows without the domain lab",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 for(const file of ["infra/certops-adcs/issued-san-fault.ps1","scripts/certops-adcs-issued-san-file.test.ps1"]){assert.deepEqual(selectFiles([file]),{tooling:true,windows:true,stack:false,reason:"changed-files"});assert.ok(workflow.on.push.paths.includes(file.startsWith("infra/")?"infra/certops-adcs/**":"scripts/certops-*"));}
 for(const file of ["infra/certops-adcs/issued-template-fault.ps1","scripts/certops-adcs-issued-san-unrelated.ps1",".github/maintainers/certops/e2e-qualification.md"])assert.equal(selectFiles([file]).windows,false);
 const step=workflow.jobs.windows.steps.find(item=>item.name==="SAN public temporary file ownership (supporting only)");assert.ok(step);assert.equal(step.shell,"powershell");assert.equal(step.if,undefined);assert.notEqual(step["continue-on-error"],true);assert.match(step.run,/& \.\/scripts\/certops-adcs-issued-san-file\.test\.ps1/);assert.match(step.run,/LASTEXITCODE -ne 0/);assert.doesNotMatch(step.run,/issued-san-fault|certreq|setextension|workflow_dispatch/);
});

test("ARM64 native fixture changes select supporting tooling without dispatching AMD64 or paid labs",()=>{for(const file of ["scripts/certops-arm64-scm-runtime.js","scripts/certops-arm64-scm-native.ps1","scripts/certops-arm64-scm-proof.js",".github/workflows/certops-windows-arm64-scm.yml",".github/workflows/certops-windows-arm64-host.yml"]){const result=selectFiles([file]);assert.equal(result.tooling,true);assert.equal(result.windows,false);assert.equal(result.stack,false);}});

test("bounded ARM64 installed source selects tooling and retains explicit manual native dispatch",()=>{for(const file of ["tests/e2e/helpers/certops-arm64-installed-journey.js","scripts/certops-arm64-installed-agent.js","scripts/certops-arm64-installed-driver.ps1","scripts/certops-arm64-postgres.js","scripts/certops-arm64-postgres-lock.json",".github/workflows/certops-windows-arm64-agent.yml"]){const result=selectFiles([file]);assert.equal(result.tooling,true);assert.equal(result.windows,false);assert.equal(result.stack,false);}});


test("Linux backup DAC Python proof changes select tooling only and explicitly trigger CI",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 const file="scripts/certops_linux_backup_dac_proof.py";
 assert.ok(workflow.on.push.paths.includes(file));
 assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
});

test("concurrent filesystem Python projection selects tooling only and explicitly triggers CI",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 const file="scripts/certops_filesystem_concurrent_proof.py";
 assert.ok(workflow.on.push.paths.includes(file));
 assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
});

test("independent native trust Python projection selects only tooling",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));const file="scripts/certops_linux_trust_independent_proof.py";assert.ok(workflow.on.push.paths.includes(file));assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
});

// The Python owner authenticator affects cheap tooling, never auto-provisions a forest.
test("installed timer collector path is explicitly triggered without native lanes",()=>{
 const file="scripts/certops_retention_cadence_collection.py";
 assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
 const source=fs.readFileSync(require("node:path").resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8");
 assert.ok(source.includes("- '"+file+"'"));
});

test("daemon native proof projection changes select tooling and explicitly trigger CI",()=>{const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");const w=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));const f="scripts/certops_daemon_coordinator_proof.py";assert.ok(w.on.push.paths.includes(f));assert.deepEqual(selectFiles([f]),{tooling:true,windows:false,stack:false,reason:"changed-files"});});

test("ACME stage projection module explicitly selects tooling only",()=>{const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");const w=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));const f="scripts/certops_acme_stage_proof.py";assert.ok(w.on.push.paths.includes(f));assert.deepEqual(selectFiles([f]),{tooling:true,windows:false,stack:false,reason:"changed-files"});});

// Python worker proof changes select tooling without provisioning native stacks.
test("Linux background worker projection has an exact cheap CI trigger",()=>{
 const file="scripts/certops_acme_background_proof.py";
 assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
 assert.ok(fs.readFileSync(require("node:path").resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8").includes("- '"+file+"'"));
});
test("native console projection selects tooling without automatic native lanes",()=>{
 const file="scripts/certops_acme_native_console_proof.py";
 assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml"),workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 assert.ok(workflow.on.push.paths.includes(file));
 const native=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-acme-native-console.yml"),"utf8"));
 assert.deepEqual(Object.keys(native.on),["workflow_dispatch"]);assert.equal(native.jobs["native-console"].if,"github.ref == 'refs/heads/main'");
});

test("served-leaf proof projection selects tooling only",()=>{const file="scripts/certops_daemon_served_leaf_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});

test("native bulk proof projection selects tooling only",()=>{const file="scripts/certops_acme_bulk_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});

test("stopped offline collector-only proof selects tooling without native dispatch",()=>{
 const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
 const workflow=yaml.load(fs.readFileSync(path.resolve(__dirname,"../.github/workflows/certops-qualification.yml"),"utf8"));
 assert.ok(workflow.on.push.paths.includes("scripts/certops_windows_stop_offline_proof.py"));
 assert.deepEqual(selectFiles(["scripts/certops_windows_stop_offline_proof.py"]),{tooling:true,windows:false,stack:false,reason:"changed-files"});
});

test("native renewal setup projection selects tooling only",()=>{const file="scripts/certops_acme_native_adoption_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});

test("certificate outbox projection selects tooling only",()=>{const file="scripts/certops_acme_certificate_outbox_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});
test("native OCSP projection selects tooling without provisioning a domain lab",()=>{const file="scripts/certops_adcs_ocsp_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});

test("disabled-profile projection selects tooling only",()=>{const file="scripts/certops_acme_disabled_profile_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});
test("renewal-failure SMTP projection selects tooling only",()=>{const file="scripts/certops_acme_renewal_alert_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});
test("certificate signing rotation projection selects tooling only",()=>{const file="scripts/certops_acme_certificate_signing_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});

test("alive default-grace projection changes select tooling only with exact push trigger",()=>{assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes("- 'scripts/certops_windows_alive_grace_proof.py'"));assert.deepEqual(selectFiles(["scripts/certops_windows_alive_grace_proof.py"]),{tooling:true,windows:false,stack:false,reason:"changed-files"});});
test("AD CS result outbox projection selects tooling without a native domain lab",()=>{const file="scripts/certops_adcs_result_outbox_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});
test("installed failed-rollback projection selects tooling without native dispatch",()=>{const file="scripts/certops_windows_failed_rollback_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});

test("signed Linux trust projection selects tooling without native execution",()=>{const file="scripts/certops_linux_signed_trust_proof.py";assert.deepEqual(selectFiles([file]),{tooling:true,windows:false,stack:false,reason:"changed-files"});assert.ok(fs.readFileSync(".github/workflows/certops-qualification.yml","utf8").includes(`- '${file}'`));});

test("shared Linux setup changes select supporting checks without native Windows execution",()=>{const selected=require("./certops-ci-selection").selectFiles([".github/actions/certops-node-setup/action.yml"]);assert.equal(selected.tooling,true);assert.equal(selected.stack,true);assert.equal(selected.windows,false);});
