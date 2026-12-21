"use strict";
/* Verify the immutable public Linux predecessor and the candidate's real release
 * archive before extracting either into a fresh disposable runner directory.
 * Never substitutes source-built history or Windows binaries into a published asset.
 */
const assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto"),{spawnSync}=require("node:child_process");
const baseline=Object.freeze({tag:"v0.17.2",version:"0.17.2",assetId:612562598,size:410054,sha256:"c602fe36825c74d423c2c9b89680df3b1ac76542f71804de14dc5e2ec5aa85bf",url:"https://github.com/tokentimerch/tokentimer-core/releases/download/v0.17.2/tokentimer-agent-0.17.2.tgz"});
const baseline022 = Object.freeze({
  tag: "v0.22.0", version: "0.22.0", assetId: 895357538, size: 19904029,
  sha256: "24c9b6ade92416fd739e2b862f5225b96abfe7baf4b244e4c87284a84d0c00db",
  url: "https://github.com/tokentimerch/tokentimer-core/releases/download/v0.22.0/tokentimer-agent-0.22.0.tgz",
});

function baselineForTag(tag = baseline.tag) {
  if (tag === baseline.tag) return baseline;
  if (tag === baseline022.tag) return baseline022;
  throw new Error("Unknown published Linux upgrade baseline");
}
const sha=file=>crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
// Git's tar treats Windows drive letters as remote archive syntax. Bind the
// native Windows tool even when Git supplies OpenSSL earlier on PATH.
function run(args){const tar=process.platform==="win32"?path.join(process.env.SystemRoot,"System32","tar.exe"):"tar";const result=spawnSync(tar,args,{encoding:"utf8",timeout:60000,maxBuffer:4*1024*1024});assert.ifError(result.error);assert.equal(result.status,0,"Release archive inspection/extraction failed");return result.stdout;}
function validateMembers(members){assert.ok(members.length>0);assert.equal(new Set(members).size,members.length,"Duplicate archive members are refused");for(const name of members)assert.ok(name.startsWith("package/")&&!name.includes("\\")&&!name.split("/").includes("..")&&!/[\x00-\x1f]/.test(name),"Unsafe release archive member");}
// Read every regular file without following links. Names/hashes come from a
// separately extracted verified archive, never from the caller's source tree.
function treeInventory(directory){
 assert.equal(fs.lstatSync(directory).isDirectory(),true);assert.equal(fs.lstatSync(directory).isSymbolicLink(),false);const files=[];
 const walk=(current)=>{for(const name of fs.readdirSync(current).sort()){const full=path.join(current,name),stat=fs.lstatSync(full),relative=path.relative(directory,full).split(path.sep).join("/");assert.equal(stat.isSymbolicLink(),false,"Release tree links are refused");if(stat.isDirectory())walk(full);else{assert.equal(stat.isFile(),true,"Release tree special entries are refused");files.push({file:relative,sha256:sha(full),size:stat.size});}}};walk(directory);return files.sort((a,b)=>a.file.localeCompare(b.file));
}
function archiveInventory(archive){
 const directory=fs.mkdtempSync(path.join(require("node:os").tmpdir(),"certops-archive-inventory-"));
 try{run(["-xzf",archive,"--strip-components=1","--no-same-owner","--no-same-permissions","-C",directory]);const files=treeInventory(directory);assert.ok(files.length>0);return files;}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
}
function verifyTree(directory,inventory,{installed=false}={}){
 assert.ok(Array.isArray(inventory)&&inventory.length>0);
 // install-agent.sh excludes exactly the package root's ./node_modules. It
 // atomically replaces the app tree, so extra installed runtime files fail.
 const expected=installed?inventory.filter(entry=>entry.file.split("/")[0]!=="node_modules"):inventory;
 assert.deepEqual(treeInventory(directory),expected,"Extracted/installed release tree differs from the verified archive");return true;
}
function laterVersion(candidate, predecessor = baseline){assert.match(candidate,/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:beta|rc)\.(?:0|[1-9]\d*))?$/);const left=candidate.split("-")[0].split(".").map(Number),right=predecessor.version.split(".").map(Number);const index=left.findIndex((value,i)=>value!==right[i]);assert.ok(index>=0&&left[index]>right[index],"Candidate must be a true later version than the published baseline");return candidate;}
function inspect(archive,checksum,published=false,predecessor=baseline){
 const actual=sha(archive),name=path.basename(archive),line=fs.readFileSync(checksum,"utf8").trim();assert.equal(line,`${actual}  ${name}`,"Archive checksum file mismatch");
 const members=run(["-tzf",archive]).split(/\r?\n/).filter(Boolean);validateMembers(members);
 const types=run(["-tvzf",archive]).split(/\r?\n/).filter(Boolean);assert.ok(types.every(line=>line[0]==="-"||line[0]==="d"),"Archive links or special entries are not accepted");
 const pkg=JSON.parse(run(["-xOf",archive,"package/package.json"]));assert.deepEqual(pkg.dependencies||{},{});assert.equal(pkg.name,"@tokentimer/agent");
 for(const file of ["bin/tokentimer-agent.js","src/index.js","src/config/index.js","scripts/install-agent.sh","scripts/tokentimer-agent.service","scripts/host-sandbox.js","scripts/validate-server-url.js","vendor/contracts/agent-protocol-validator.generated.js"])assert.ok(members.includes(`package/${file}`),`Linux runtime archive prerequisite missing: ${file}`);
 if(published){assert.equal(name,`tokentimer-agent-${predecessor.version}.tgz`);assert.equal(actual,predecessor.sha256);assert.equal(fs.statSync(archive).size,predecessor.size);assert.equal(pkg.version,predecessor.version);}else laterVersion(pkg.version,predecessor);
 return {version:pkg.version,archiveSha256:actual,archiveSize:fs.statSync(archive).size,fileInventory:archiveInventory(archive)};
}
function inspectLinuxCandidate(archive, receipt, provider = "vault-kv2", staging = false, { distribution = false, sourceKind = "workflow-checkout" } = {}) {
  const linuxCase = require("./certops-linux-cleanup-case.cjs");
  const scenario = linuxCase(provider, staging);
  const candidate = distribution ? linuxCase.distribution : scenario;
  assert.ok(distribution || !(staging && scenario.store === "openbao"), "OpenBao staging requires the shared Linux distribution candidate");
  assert.equal(receipt.schemaVersion, 1);
  assert.equal(receipt.buildMode, candidate.buildMode);
  assert.equal(receipt.sourceKind, sourceKind);
  assert.match(receipt.candidateSha, /^[a-f0-9]{40}$/);
  assert.match(receipt.sha256, /^[a-f0-9]{64}$/);
  assert.match(receipt.nodeVersion, /^v24\.\d+\.\d+$/);
  assert.match(receipt.npmVersion, /^\d+\.\d+\.\d+$/);
  const release = require("../packages/agent/package.json");
  const { version } = release;
  assert.equal(receipt.version, version);
  if (distribution) assert.equal(receipt.packageVersion, version);
  assert.equal(receipt.archive, `tokentimer-agent-${distribution ? "" : "linux-"}${version}.tgz`);
  assert.equal(path.basename(archive), receipt.archive);
  assert.equal(receipt.packagerSha256, sha(path.resolve(__dirname, "../packages/agent/scripts/pack-release.js")));
  const baseline = require("../packages/agent/src/capabilities/qualified-capabilities.json").qualified;
  const added = candidate.capabilities ?? [candidate.capability];
  assert.ok(added.every(capability => !baseline.includes(capability)));
  assert.deepEqual(receipt.capabilities, [...baseline, ...added]);
  const inspected = inspect(archive, archive + ".sha256");
  assert.equal(inspected.archiveSha256, receipt.sha256);
  assert.equal(inspected.version, version);
  const pkg = JSON.parse(run(["-xOf", archive, "package/package.json"]));
  assert.equal(pkg.private, true);
  assert.deepEqual(pkg.os, distribution ? release.os : ["linux"]);
  if (distribution) {
    assert.deepEqual(pkg.files, release.files);
    for (const file of release.files.filter(name => /\.exe$|install-agent\.ps1$/i.test(name))) {
      assert.ok(inspected.fileInventory.some(entry => entry.file === file), `Missing release package member: ${file}`);
    }
  } else assert.ok(inspected.fileInventory.every(entry => !/\.exe$|install-agent\.ps1$/i.test(entry.file)));
  const embedded = run(["-xOf", archive, "package/src/capabilities/qualified-capabilities.generated.js"]);
  assert.equal(embedded, require("../packages/agent/scripts/build-qualified-capabilities").renderGeneratedModule(receipt.capabilities));
  return inspected;
}
function prepareVaultCleanupCandidate(provider = "vault-kv2", staging = false) {
  require("./certops-linux-systemd-ownership").validateHostedEnvironment(process.env);
  assert.equal(process.env.GITHUB_REF, "refs/heads/main");
  assert.match(process.env.TT_CLEANUP_ARTIFACT_ID || "", /^[1-9]\d{0,15}$/);
  const root = fs.realpathSync(process.env.RUNNER_TEMP);
  const linuxCase = require("./certops-linux-cleanup-case.cjs");
  const distribution = process.env.TT_CLEANUP_DISTRIBUTION_CANDIDATE === "1";
  const candidate = distribution ? linuxCase.distribution : linuxCase(provider, staging);
  const candidateDir = path.join(root, candidate.directory);
  const artifactDir = path.join(candidateDir, "artifacts");
  const receipt = JSON.parse(fs.readFileSync(path.join(distribution ? artifactDir : candidateDir, "artifact.json"), "utf8"));
  assert.equal(receipt.candidateSha, process.env.GITHUB_SHA);
  assert.equal(receipt.sha256, process.env.TT_CLEANUP_ARTIFACT_SHA256);
  assert.equal(receipt.archive, path.basename(receipt.archive));
  if (distribution) assert.deepEqual(fs.readdirSync(artifactDir).sort(), ["artifact.json", receipt.archive, receipt.archive + ".sha256"].sort());
  const archive = path.join(artifactDir, receipt.archive);
  const inspected = inspectLinuxCandidate(archive, receipt, provider, staging, { distribution });
  const directory = path.join(candidateDir, "installed-input");
  fs.mkdirSync(directory, { mode: 0o755 });
  run(["-xzf", archive, "--strip-components=1", "--no-same-owner", "-C", directory]);
  verifyTree(directory, inspected.fileInventory);
  return { ...inspected, directory, receipt, staging, distribution, artifactId: process.env.TT_CLEANUP_ARTIFACT_ID };
}
function verifyReleaseMetadata(value, predecessor = baseline){assert.equal(value.tag_name,predecessor.tag);assert.equal(value.draft,false);assert.equal(value.prerelease,false);const matches=value.assets.filter(asset=>asset.id===predecessor.assetId);assert.equal(matches.length,1);const asset=matches[0];assert.equal(asset.name,`tokentimer-agent-${predecessor.version}.tgz`);assert.equal(asset.size,predecessor.size);assert.equal(asset.digest,`sha256:${predecessor.sha256}`);assert.equal(asset.browser_download_url,predecessor.url);return true;}

function requireExactCandidate(candidate, predecessor, env = process.env) {
  if (predecessor === baseline) return;
  assert.equal(env.GITHUB_REF, "refs/heads/main");
  assert.match(env.CERTOPS_LINUX_UPGRADE_CANDIDATE_SHA || "", /^[a-f0-9]{40}$/);
  assert.equal(env.CERTOPS_LINUX_UPGRADE_CANDIDATE_SHA, env.GITHUB_SHA);
  assert.match(env.CERTOPS_LINUX_UPGRADE_ARCHIVE_SHA256 || "", /^[a-f0-9]{64}$/);
  assert.equal(candidate.archiveSha256, env.CERTOPS_LINUX_UPGRADE_ARCHIVE_SHA256);
}

function verifySignedCandidateCapabilities(archive) {
  // The signed release profile is the checked-out qualified set. The separate
  // distribution qualification artifact temporarily adds Linux capabilities.
  const expected = require("../packages/agent/src/capabilities/qualified-capabilities.json").qualified;
  const read = member => run(["-xOf", archive, `package/src/capabilities/${member}`]);
  assert.deepEqual(JSON.parse(read("qualified-capabilities.json")).qualified, expected);
  assert.equal(read("qualified-capabilities.generated.js"), require("../packages/agent/scripts/build-qualified-capabilities").renderGeneratedModule(expected));
}

function prepare(oldArchive,oldChecksum,newArchive,newChecksum,output){
 assert.equal(process.platform,"linux");require("./certops-linux-systemd-ownership").validateHostedEnvironment(process.env);assert.match(process.env.GITHUB_SHA||"",/^[a-f0-9]{40}$/);
 const temp=fs.realpathSync(process.env.RUNNER_TEMP),directory=path.resolve(output);assert.equal(path.dirname(directory),temp);assert.equal(path.basename(directory),"certops-linux-published-upgrade");assert.equal(fs.lstatSync(directory,{throwIfNoEntry:false}),undefined);
 const predecessor=baselineForTag(process.env.CERTOPS_LINUX_UPGRADE_BASELINE);
 const old=inspect(oldArchive,oldChecksum,true,predecessor),candidate=inspect(newArchive,newChecksum,false,predecessor);assert.equal(candidate.version,require("../packages/agent/package.json").version);
 requireExactCandidate(candidate,predecessor);
 if (predecessor !== baseline) verifySignedCandidateCapabilities(newArchive);
 fs.mkdirSync(directory,{mode:0o700});for(const [name,archive] of [["published",oldArchive],["candidate",newArchive]]){const target=path.join(directory,name);fs.mkdirSync(target,{mode:0o755});run(["-xzf",archive,"--strip-components=1","--no-same-owner","--no-same-permissions","-C",target]);}
 verifyTree(path.join(directory,"published"),old.fileInventory);verifyTree(path.join(directory,"candidate"),candidate.fileInventory);
 const manifest={schemaVersion:1,baseline:{...predecessor,...old,directory:path.join(directory,"published"),archive:path.resolve(oldArchive),checksum:path.resolve(oldChecksum)},candidate:{...candidate,directory:path.join(directory,"candidate"),archive:path.resolve(newArchive),checksum:path.resolve(newChecksum),candidateSha:process.env.GITHUB_SHA}};
 fs.writeFileSync(path.join(directory,"inputs.json"),JSON.stringify(manifest),{flag:"wx",mode:0o600});return manifest;
}
function loadManifest(file){
 require("./certops-linux-systemd-ownership").validateHostedEnvironment(process.env);const directory=path.join(fs.realpathSync(process.env.RUNNER_TEMP),"certops-linux-published-upgrade");assert.equal(path.resolve(file),path.join(directory,"inputs.json"));assert.equal(fs.lstatSync(file).isSymbolicLink(),false);
 assert.equal(fs.lstatSync(directory).isSymbolicLink(),false);assert.equal(fs.lstatSync(file).isFile(),true);const value=JSON.parse(fs.readFileSync(file,"utf8"));assert.equal(value.schemaVersion,1);assert.equal(value.baseline.directory,path.join(directory,"published"));assert.equal(value.candidate.directory,path.join(directory,"candidate"));assert.equal(value.candidate.candidateSha,process.env.GITHUB_SHA);
 const predecessor=baselineForTag(process.env.CERTOPS_LINUX_UPGRADE_BASELINE);
 assert.equal(value.baseline.tag,predecessor.tag);
 for(const [key,published] of [["baseline",true],["candidate",false]]){assert.equal(fs.lstatSync(value[key].directory).isSymbolicLink(),false);const actual=inspect(value[key].archive,value[key].checksum,published,predecessor);assert.equal(actual.version,value[key].version);assert.equal(actual.archiveSha256,value[key].archiveSha256);assert.equal(actual.archiveSize,value[key].archiveSize);assert.equal(JSON.parse(fs.readFileSync(path.join(value[key].directory,"package.json"))).version,actual.version);verifyTree(value[key].directory,actual.fileInventory);value[key].fileInventory=actual.fileInventory;}
 assert.equal(value.baseline.assetId,predecessor.assetId);assert.equal(value.baseline.sha256,predecessor.sha256);assert.equal(value.candidate.version,require("../packages/agent/package.json").version);requireExactCandidate(value.candidate,predecessor);return value;
}
if(require.main===module){try{if(process.argv[2]==="--verify-release")verifyReleaseMetadata(JSON.parse(fs.readFileSync(process.argv[3],"utf8")),baselineForTag(process.env.CERTOPS_LINUX_UPGRADE_BASELINE));else prepare(...process.argv.slice(2));}catch(error){console.error(error.message);process.exitCode=1;}}
module.exports={baseline,baselineForTag,inspect,prepare,loadManifest,validateMembers,laterVersion,verifyReleaseMetadata,requireExactCandidate,verifySignedCandidateCapabilities,treeInventory,verifyTree,inspectLinuxCandidate,prepareVaultCleanupCandidate};
