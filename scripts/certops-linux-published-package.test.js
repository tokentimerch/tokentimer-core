"use strict";
// Public archive provenance/extraction and upgrade oracles are portable here.
// These checks never execute either installer or mutate a real service.
const {test}=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path");
const {baseline,baselineForTag,validateMembers,laterVersion,verifyReleaseMetadata,requireExactCandidate}=require("./certops-linux-published-package");
const {verifyProof}=require("../tests/e2e/helpers/linux-systemd-published-upgrade");
test("signed candidate binds embedded capabilities to reviewed checkout scope", t => {
  const { execFileSync } = require("node:child_process");
  const { verifySignedCandidateCapabilities } = require("./certops-linux-published-package");
  const root = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "tt-capabilities-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, "package/src/capabilities"); fs.mkdirSync(dir, { recursive: true });
  const expected = require("../packages/agent/src/capabilities/qualified-capabilities.json").qualified;
  const generated = require("../packages/agent/scripts/build-qualified-capabilities").renderGeneratedModule(expected);
  const archive = path.join(root, "candidate.tgz");
  const tar = process.platform === "win32" ? path.join(process.env.SystemRoot, "System32", "tar.exe") : "tar";
  const pack = () => execFileSync(tar, ["-czf", archive, "-C", root, "package"]);
  fs.writeFileSync(path.join(dir, "qualified-capabilities.json"), JSON.stringify({ qualified: expected }));
  fs.writeFileSync(path.join(dir, "qualified-capabilities.generated.js"), generated); pack();
  assert.doesNotThrow(() => verifySignedCandidateCapabilities(archive));
  fs.writeFileSync(path.join(dir, "qualified-capabilities.json"), JSON.stringify({ qualified: expected.slice(1) })); pack();
  assert.throws(() => verifySignedCandidateCapabilities(archive));
  fs.writeFileSync(path.join(dir, "qualified-capabilities.json"), JSON.stringify({ qualified: expected }));
  fs.writeFileSync(path.join(dir, "qualified-capabilities.generated.js"), generated + "// changed"); pack();
  assert.throws(() => verifySignedCandidateCapabilities(archive));
  const qualification = [...expected, ...require("./certops-linux-cleanup-case.cjs").distribution.capabilities];
  fs.writeFileSync(path.join(dir, "qualified-capabilities.json"), JSON.stringify({ qualified: qualification }));
  fs.writeFileSync(path.join(dir, "qualified-capabilities.generated.js"), require("../packages/agent/scripts/build-qualified-capabilities").renderGeneratedModule(qualification)); pack();
  assert.throws(() => verifySignedCandidateCapabilities(archive));
});
test("native OpenBao packaging refuses a Vault candidate before extraction", () => {
  const { inspectLinuxCandidate } = require("./certops-linux-published-package");
  const cleanupCase = require("./certops-linux-cleanup-case.cjs");
  assert.equal(cleanupCase("vault-kv2").capability, "material-cleanup-vault-kv2-v1");
  assert.equal(cleanupCase("openbao-kv2").capability, "material-cleanup-openbao-kv2-v1");
  assert.throws(() => cleanupCase("azure-key-vault"), /Unsupported native Linux cleanup provider/);
  assert.throws(() => inspectLinuxCandidate("unused", {
    schemaVersion: 1, buildMode: cleanupCase("vault-kv2").buildMode,
  }, "openbao-kv2"), /linux-openbao-cleanup-candidate/);
});
test("native staging keeps the Vault candidate separate and requires the shared archive for OpenBao", () => {
  const { inspectLinuxCandidate } = require("./certops-linux-published-package");
  const cleanupCase = require("./certops-linux-cleanup-case.cjs");
  assert.equal(cleanupCase("vault-kv2", true).capability, "material-consumer-staging-v1");
  assert.equal(cleanupCase("openbao-kv2", true).suite, "linux-openbao-staging-restart");
  assert.equal(cleanupCase("openbao-kv2", true).proofField, "nativeLinuxStagingRestart");
  assert.throws(() => inspectLinuxCandidate("unused", {}, "openbao-kv2", true), /shared Linux distribution candidate/);
  assert.throws(() => inspectLinuxCandidate("unused", {
    schemaVersion: 1, buildMode: cleanupCase("vault-kv2").buildMode,
  }, "vault-kv2", true), /linux-staging-candidate/);
  assert.throws(() => inspectLinuxCandidate("unused", {
    schemaVersion: 1, buildMode: cleanupCase("vault-kv2", true).buildMode,
  }, "openbao-kv2", true, { distribution: true }), /release-distribution-candidate/);
  assert.deepEqual(cleanupCase.distribution.capabilities, [
    "material-cleanup-vault-kv2-v1", "material-cleanup-openbao-kv2-v1",
    "material-consumer-staging-v1",
  ]);
});
test("exact release candidate requires a digest and rejects changed tarball bytes", t => {
  const { digest, verifyReleaseDistributionCandidate } = require("./certops-agent-package");
  const root = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "tt-release-distribution-digest-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const versions = { nodeVersion: "24.22.3", npmVersion: "11.19.1", goVersion: "1.26.10" };
  assert.throws(() => verifyReleaseDistributionCandidate(root, undefined, versions), /expected package SHA-256 is required/);

  const version = require("../packages/agent/package.json").version;
  const archive = `tokentimer-agent-${version}.tgz`;
  const candidateSha = "a".repeat(40);
  const artifacts = path.join(root, "artifacts");
  const tarball = path.join(artifacts, archive);
  fs.mkdirSync(artifacts);
  fs.writeFileSync(tarball, "synthetic package bytes");
  const sha256 = digest(tarball);
  fs.writeFileSync(path.join(root, "artifact.json"), JSON.stringify({ archive, candidateSha, sha256, packageVersion: version,
    nodeVersion: `v${versions.nodeVersion}`, npmVersion: versions.npmVersion }));
  fs.writeFileSync(path.join(root, "native-provenance.json"), JSON.stringify({ archive, status: "passed",
    sourceSha: candidateSha, archiveSha256: sha256, goVersion: `go${versions.goVersion}` }));
  assert.equal(verifyReleaseDistributionCandidate(root, sha256, versions), sha256);
  assert.throws(() => verifyReleaseDistributionCandidate(root, sha256, { ...versions, npmVersion: "11.19.0" }), /Unexpected candidate npm version/);
  fs.writeFileSync(tarball, "different package bytes");
  assert.throws(() => verifyReleaseDistributionCandidate(root, sha256, versions), /tarball bytes differ from the expected SHA-256/);
});
test("published predecessor is exact and true upgrade rejects same/older candidate versions",()=>{assert.equal(baseline.assetId,612562598);assert.equal(baseline.sha256,"c602fe36825c74d423c2c9b89680df3b1ac76542f71804de14dc5e2ec5aa85bf");assert.equal(laterVersion("0.17.3"),"0.17.3");assert.equal(laterVersion("0.17.3-rc.1"),"0.17.3-rc.1");assert.equal(laterVersion("0.17.3-beta.1"),"0.17.3-beta.1");assert.equal(laterVersion("1.0.0"),"1.0.0");for(const value of ["0.17.2","0.17.2-rc.1","0.17.1","0.16.9","0.17.3-beta","0.17.3-rc.01","latest","v0.17.3"])assert.throws(()=>laterVersion(value));});
test("archive member guard rejects traversal roots alternate separators control text and duplicates",()=>{validateMembers(["package/package.json","package/scripts/install-agent.sh"]);for(const members of [[],["/etc/passwd"],["package/../escape"],["package/a\\b"],["package/a\nfile"],["package/a","package/a"]])assert.throws(()=>validateMembers(members));});
function proof(){return {baselineVersion:"0.17.2",publishedAssetId:baseline.assetId,publishedArchiveSha256:baseline.sha256,publishedArchiveSize:baseline.size,candidateVersion:require("../packages/agent/package.json").version,candidateArchiveSha256:"a".repeat(64),publishedFilesVerified:true,baselineJobExecuted:true,candidateFilesVerified:true,configBytesPreserved:true,credentialBytesPreserved:true,sameRegistration:true,bootstrapUnconsumed:true,freshHeartbeat:true,candidateJobExecuted:true,oldJobHistoryUnchanged:true,oldReplayEntryPreserved:true,privatePermissionsPreserved:true,originalConfigRestored:true,beforePid:123,afterPid:456,rollbackClaimed:false};}
test("published upgrade proof refuses invented archive identity history authority or same process",()=>{assert.equal(verifyProof(proof()),true);for(const field of Object.keys(proof()).filter(key=>proof()[key]===true))assert.throws(()=>verifyProof({...proof(),[field]:false}));for(const change of [{publishedAssetId:1},{publishedArchiveSha256:"a".repeat(64)},{candidateVersion:"0.17.2"},{candidateVersion:"99.0.0"},{afterPid:123},{rollbackClaimed:true}])assert.throws(()=>verifyProof({...proof(),...change}));});
test("published workflow uploads only independent upgrade and installed discovery reports",()=>{const yaml=require("node:module").createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml"),workflow=yaml.load(fs.readFileSync(path.join(__dirname,"../.github/workflows/certops-linux-published-upgrade.yml"),"utf8")),job=workflow.jobs["linux-systemd"],steps=job.steps;assert.deepEqual(job.strategy.matrix.os,["ubuntu-22.04","ubuntu-24.04"]);assert.equal(job.if,"github.ref == 'refs/heads/main'");assert.ok(steps.some(step=>step.run?.includes("node packages/agent/scripts/pack-release.js")));assert.ok(steps.some(step=>step.run?.includes("CERTOPS_LINUX_PUBLISHED_INPUTS=")));const upload=steps.find(step=>step.uses?.startsWith("actions/upload-artifact@"));assert.deepEqual(upload.with.path.trim().split(/\r?\n/).map(value=>value.trim()),["qualification-results/linux-systemd-published-upgrade.json","qualification-results/linux-installed-file-discovery.json"]);assert.ok(steps.some(step=>step.if==="always()"&&step.run?.includes("certops-linux-systemd-cleanup.js")));});

test("official release metadata must retain the exact published asset ID hash size and URL",()=>{const value={tag_name:baseline.tag,draft:false,prerelease:false,assets:[{id:baseline.assetId,name:`tokentimer-agent-${baseline.version}.tgz`,size:baseline.size,digest:`sha256:${baseline.sha256}`,browser_download_url:baseline.url}]};assert.equal(verifyReleaseMetadata(value),true);for(const field of ["id","size","digest","browser_download_url"]){const changed=structuredClone(value);changed.assets[0][field]="foreign";assert.throws(()=>verifyReleaseMetadata(changed));}assert.throws(()=>verifyReleaseMetadata({...value,draft:true}));});

test("0.22 qualification requires a newer version and an independently pinned main archive", () => {
  const predecessor = baselineForTag("v0.22.0");
  assert.equal(predecessor.assetId, 895357538);
  assert.equal(laterVersion("0.23.0-rc.1", predecessor), "0.23.0-rc.1");
  assert.throws(() => laterVersion("0.22.0", predecessor));
  assert.throws(() => baselineForTag("latest"));
  const candidate = { archiveSha256: "c".repeat(64) };
  const sha = "a".repeat(40);
  const env = {
    GITHUB_REF: "refs/heads/main", GITHUB_SHA: sha,
    CERTOPS_LINUX_UPGRADE_CANDIDATE_SHA: sha,
    CERTOPS_LINUX_UPGRADE_ARCHIVE_SHA256: candidate.archiveSha256,
  };
  assert.doesNotThrow(() => requireExactCandidate(candidate, predecessor, env));
  for (const [key, value] of [
    ["GITHUB_REF", "refs/heads/feat/local"],
    ["GITHUB_SHA", "b".repeat(40)],
    ["CERTOPS_LINUX_UPGRADE_CANDIDATE_SHA", ""],
    ["CERTOPS_LINUX_UPGRADE_ARCHIVE_SHA256", "d".repeat(64)],
  ]) assert.throws(() => requireExactCandidate(candidate, predecessor, { ...env, [key]: value }));
});

// Use the real replay producer and its persisted file, not a fabricated expiry
// field: the historical/candidate qualification reads this same disk schema.
test("upgrade oracle consumes production persisted replay epoch deadline",()=>{
 const {createReplayCache}=require("../packages/agent/src/replay"),{assertReplayWindow}=require("../tests/e2e/helpers/linux-systemd-published-upgrade");
 const directory=fs.mkdtempSync(path.join(require("node:os").tmpdir(),"certops-upgrade-replay-"));
 try{const now=Date.now(),storePath=path.join(directory,"replay-store.json"),cache=createReplayCache({storePath});assert.equal(cache.consume({nonce:"fixture-only-nonce",jobId:"fixture-only-job",expiresAt:now+240000}).allowed,true);const entry=JSON.parse(fs.readFileSync(storePath,"utf8")).entries[0];assert.equal(entry.expiresAt,undefined);assert.equal(typeof entry.expiresAtMs,"number");assert.equal(assertReplayWindow(entry,180000,now),true);assert.throws(()=>assertReplayWindow(entry,180000,now+60000));assert.throws(()=>assertReplayWindow(entry,0,entry.expiresAtMs));for(const expiresAtMs of [undefined,Infinity,"2099-01-01",NaN])assert.throws(()=>assertReplayWindow({...entry,expiresAtMs},0,now));}
 finally{fs.rmSync(directory,{recursive:true,force:true});}
});

// A real tar fixture establishes immutable archive bytes; mutate each extracted
// runtime family afterward to prove the oracle covers files beyond the CLI.
test("full archive fidelity rejects platform signing vendor changes and extra installed files",()=>{
 const {inspect,verifyTree}=require("./certops-linux-published-package"),{spawnSync}=require("node:child_process"),crypto=require("node:crypto");
 const root=fs.mkdtempSync(path.join(require("node:os").tmpdir(),"certops-upgrade-tree-")),source=path.join(root,"source"),pkg=path.join(source,"package"),extracted=path.join(root,"extracted"),archive=path.join(root,"tokentimer-agent-0.17.3.tgz");
 const files=["bin/tokentimer-agent.js","src/index.js","src/config/index.js","scripts/install-agent.sh","scripts/tokentimer-agent.service","scripts/host-sandbox.js","scripts/validate-server-url.js","vendor/contracts/agent-protocol-validator.generated.js","src/platform/index.js","src/signing/index.js","node_modules/fixture-only/index.js"];
 try{fs.mkdirSync(pkg,{recursive:true});for(const file of files){fs.mkdirSync(path.dirname(path.join(pkg,file)),{recursive:true});fs.writeFileSync(path.join(pkg,file),"archive fixture "+file);}fs.writeFileSync(path.join(pkg,"package.json"),JSON.stringify({name:"@tokentimer/agent",version:"0.17.3",dependencies:{}}));
 const tar=process.platform==="win32"?path.join(process.env.SystemRoot,"System32","tar.exe"):"tar";const packed=spawnSync(tar,["-czf",archive,"-C",source,"package"]);assert.equal(packed.status,0);const checksum=archive+".sha256";fs.writeFileSync(checksum,crypto.createHash("sha256").update(fs.readFileSync(archive)).digest("hex")+"  "+path.basename(archive)+"\n");const evidence=inspect(archive,checksum);fs.mkdirSync(extracted);assert.equal(spawnSync(tar,["-xzf",archive,"--strip-components=1","-C",extracted]).status,0);assert.equal(verifyTree(extracted,evidence.fileInventory),true);
 for(const file of ["src/platform/index.js","src/signing/index.js","vendor/contracts/agent-protocol-validator.generated.js"]){const full=path.join(extracted,file),original=fs.readFileSync(full);fs.writeFileSync(full,"substituted source");assert.throws(()=>verifyTree(extracted,evidence.fileInventory));fs.writeFileSync(full,original);}
 fs.rmSync(path.join(extracted,"node_modules"),{recursive:true});assert.throws(()=>verifyTree(extracted,evidence.fileInventory));assert.equal(verifyTree(extracted,evidence.fileInventory,{installed:true}),true);fs.writeFileSync(path.join(extracted,"injected-runtime.js"),"extra");assert.throws(()=>verifyTree(extracted,evidence.fileInventory,{installed:true}));fs.unlinkSync(path.join(extracted,"injected-runtime.js"));fs.unlinkSync(path.join(extracted,"src/platform/index.js"));assert.throws(()=>verifyTree(extracted,evidence.fileInventory,{installed:true}));
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
