"use strict";
/* Portable negative evidence checks only. These fabricated reports cannot prove
 * SCM upgrade; native authenticated version/state/TLS observations must come
 * from the dedicated trusted Windows workflow and matching source fingerprints. */
const {test}=require("node:test"),assert=require("node:assert/strict");
const {verifyUpgradeFacts,verifySourceUpgradeReport,historicalDryRunNoop,requiredScenarios}=require("../e2e/helpers/certops-windows-source-upgrade");
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const {historical}=require("../../scripts/certops-historical-windows-package");
function facts(){return {provenance:"historical-source-build",publishedArchiveUsedForInstallation:false,historicalCommit:historical.commit,historicalVersion:historical.version,historicalArchiveSha256:"a".repeat(64),historicalHelpers:{amd64:"b".repeat(64),arm64:"c".repeat(64)},candidateVersion:require("../../packages/agent/package.json").version,werPolicyPreserved:true,schedulerHistoryPreserved:true,distinctVersionObserved:true,configurationPreserved:true,credentialPreserved:true,signingKeyPinPreserved:true,sameAgentIdentity:true,authenticatedCandidateHeartbeat:true,candidateHelperActivated:true,nonExportableCngKeyPreserved:true,iisBindingPreserved:true,trustedTlsPreserved:true,serviceIdentityPreserved:true,ownedFixtureRemoved:true};}
test("the Windows upgrade workflow and receipt pin the same sealed predecessor", () => {
 const workflow = fs.readFileSync(path.resolve(__dirname, "../../.github/workflows/certops-windows-e2e.yml"), "utf8");
 assert.equal(historical.tag, "v" + historical.version);
 assert.ok(workflow.includes("ref: " + historical.commit));
 assert.ok(workflow.includes("/git/tags/" + historical.tagObject));
 assert.ok(workflow.includes("$tag.tag -ne '" + historical.tag + "'"));
 assert.ok(workflow.includes("$tag.object.sha -ne '" + historical.commit + "'"));
 assert.throws(() => verifyUpgradeFacts({ ...facts(), historicalVersion: "0.17.2" }));
});
test("complete distinct-source migration observations pass bounded verifier",()=>assert.equal(verifyUpgradeFacts(facts()),true));
test("same version, substituted source or falsely published provenance cannot qualify",()=>{for(const change of [{candidateVersion:historical.version},{candidateVersion:"99.0.0"},{historicalCommit:"a".repeat(40)},{historicalVersion:"0.17.3"},{publishedArchiveUsedForInstallation:true},{provenance:"published-release-archive"},{historicalArchiveSha256:"invalid"},{historicalHelpers:{amd64:"a".repeat(64)}}])assert.throws(()=>verifyUpgradeFacts({...facts(),...change}));});
test("loss of identity, actual history, CNG, binding, trust or cleanup fails migration proof",()=>{for(const field of Object.keys(facts()).filter(key=>facts()[key]===true))assert.throws(()=>verifyUpgradeFacts({...facts(),[field]:false}),field);});
test("source-upgrade report requires the primary harness fingerprint as well as supporting sources",()=>{
 const sources=["tests/e2e/helpers/certops-windows-source-upgrade.js","tests/e2e/windows-real-journey.js","scripts/certops-historical-windows-package.js"].map(file=>({file,sha256:crypto.createHash("sha256").update(fs.readFileSync(path.join(__dirname,"../..",file))).digest("hex")}));
 const report={suite:"windows-historical-source-upgrade",status:"passed",strict:true,requiredScenarios,scenarios:[{id:requiredScenarios[0],status:"passed"}],cleanup:{status:"passed"},candidateSha:"a".repeat(40),qualificationEnvironment:{osFamily:"windows",osVersion:"2022",measurement:"native",identity:"LocalSystem"},fixtureSource:sources[0],fixtureSources:sources,sourceUpgrade:facts()};
 assert.equal(verifySourceUpgradeReport(report,{expectedSha:report.candidateSha}),true);
 for(const primary of [undefined,{...sources[0],sha256:"0".repeat(64)},sources[1]])assert.throws(()=>verifySourceUpgradeReport({...report,fixtureSource:primary},{expectedSha:report.candidateSha}));
});

test("historical noop accepts only a completed claimed dry run",()=>{
 const row={id:"owned",operation:"noop",mode:"dry_run",status:"dry_run_complete",completed_at:new Date(),claimed_by_agent_id:"agent",result_metadata:{}};
 assert.equal(historicalDryRunNoop(row,"owned"),row);
 for(const status of ["pending_approval","approved","pending","claimed","running"])assert.equal(historicalDryRunNoop({...row,status},"owned"),null);
 assert.equal(historicalDryRunNoop(null,"owned"),null);
 for(const status of ["succeeded","failed","rejected","blocked","cancelled","orphaned_unknown_effect","awaiting_issuer","unexpected"])assert.throws(()=>historicalDryRunNoop({...row,status},"owned"));
 for(const patch of [{id:"other"},{operation:"renew"},{mode:"real"},{completed_at:null},{claimed_by_agent_id:null}])assert.throws(()=>historicalDryRunNoop({...row,...patch},"owned"));
});

// Synthetic execution exercises the real report producer and both consumers. It
// does not claim Windows execution or modify a native qualification receipt.
test("source-upgrade HostGate classification satisfies both report verifiers",async()=>{
 const {createHostGate}=require("../../packages/agent/scripts/host-gate");
 const {runSourceUpgradeScenario}=require("../e2e/helpers/certops-windows-source-upgrade");
 const {verifyReport}=require("../../scripts/certops-qualification-report");
 const candidateSha="a".repeat(40),caps=["windows","system","scm","api","historicalSource"];
 const sources=["tests/e2e/helpers/certops-windows-source-upgrade.js","tests/e2e/windows-real-journey.js","scripts/certops-historical-windows-package.js"].map(file=>({file,sha256:crypto.createHash("sha256").update(fs.readFileSync(path.join(__dirname,"../..",file))).digest("hex")}));
 const gate=createHostGate({suite:"windows-historical-source-upgrade",strict:true,evidenceLevel:"e2e",candidateSha,fixtureSource:sources[0],reportPath:null,requiredCapabilities:caps,probeCapabilities:()=>Object.fromEntries(caps.map(name=>[name,{available:true}]))});
 await gate.preflight();
 await runSourceUpgradeScenario(gate,async()=>{});
 Object.assign(gate.report,{qualificationEnvironment:{osFamily:"windows",osVersion:"2022",measurement:"native",identity:"LocalSystem"},fixtureSources:sources,sourceUpgrade:facts()});
 const report=await gate.finish({requiredScenarios,cleanup:{status:"passed"}});
 assert.equal(verifySourceUpgradeReport(report,{expectedSha:candidateSha}),true);
 assert.deepEqual(verifyReport(report,undefined,{expectedSha:candidateSha}),[]);
 const wrongLevel=structuredClone(report);wrongLevel.scenarios[0].evidenceLevel="real-host";
 assert.ok(verifyReport(wrongLevel,undefined,{expectedSha:candidateSha}).some(error=>error.includes("classification differs")));
 const wrongSuite=structuredClone(report);wrongSuite.evidenceLevel="real-host";
 assert.ok(verifyReport(wrongSuite,undefined,{expectedSha:candidateSha}).includes("Unsupported qualification evidence level"));
 const missing=structuredClone(report);missing.scenarios=[];
 assert.ok(verifyReport(missing,undefined,{expectedSha:candidateSha}).some(error=>error.includes("Missing required scenario")));
 assert.throws(()=>verifySourceUpgradeReport(missing,{expectedSha:candidateSha}));
 assert.ok(verifyReport(report,undefined,{expectedSha:"b".repeat(40)}).includes("Report candidate differs from requested commit"));
 assert.throws(()=>verifySourceUpgradeReport(report,{expectedSha:"b".repeat(40)}));
});
