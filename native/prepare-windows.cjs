"use strict";

// Produce one disposable test beside the pinned Core IIS journey. All product
// files, the installer, the PowerShell probes and the token client stay intact.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");
const { Script } = require("node:vm");
const coreSha = "bf87d2a0d1c8a058087c6eed33d28c2bb446269e";
const destination = "scripts/automation-iis-trial.js";

function pinnedFile(file, digest) {
  const source = fs.readFileSync(file, "utf8").replaceAll("\r\n", "\n");
  assert.equal(crypto.createHash("sha256").update(source).digest("hex"), digest, file);
  return source;
}

function generate() {
  let source = pinnedFile("scripts/windows-bundle-acme-iis.js",
    "62a68a575c096e549c70a0cfd1abdff4d71a46b1ff4cd8ad2e07a3ae43d2093b");
  pinnedFile("tests/e2e/http01-webroot/automation-renewal.js",
    "9bae300d046a4abdd3e7aa52c07ebac3f5dc656278f338ce046cd37ea080a4e5");
  function replace(old, revised) {
    assert.equal(source.split(old).length, 2, "Unexpected IIS test anchor: " + old.slice(0, 80));
    source = source.replace(old, () => revised);
  }
  replace("const root = path.resolve", `const { renewByToken } = require("../tests/e2e/http01-webroot/automation-renewal");
const { TT_TRIAL_EDITION: edition, TT_TRIAL_CORE_SHA: coreSha, TT_TRIAL_EDITION_SHA: editionSha } = process.env;
const plan = edition === "cloud" ? process.env.TT_TRIAL_PLAN : null;
const root = path.resolve`);

  replace("  const api = await startApi();\n  owned.stopApi = api.stop;", `  report.stage = "api";
  const api = edition === "core" ? await startApi()
    : await require(path.resolve(process.env.GITHUB_WORKSPACE, "harness/native/edition-api.cjs")).startApi();
  owned.stopApi = () => api.stop();
  assert.equal(new URL(api.url).hostname, "127.0.0.1");
  report.stage = "users";`);
  replace("  const bootstrap = await request", `  const reviewer = await createApiFixture(api.url);
  owned.reviewer = reviewer;
  assert.notEqual(fixture.userId, reviewer.userId);
  await pool.query("INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES ($1,$2,'workspace_manager')",
    [workspaceId, reviewer.userId]);
  await pool.query("UPDATE workspaces SET certops_require_approval_always=false WHERE id=$1", [workspaceId]);
  report.stage = "bootstrap";
  const bootstrap = await request`);
  replace('  windows("install",', '  report.stage = "install";\n  windows("install",');
  replace("  const issue = buildPublicWindowsIssue", '  report.stage = "issue";\n  const issue = buildPublicWindowsIssue');
  replace("    return { ...describe(certificate), key };", `    const fingerprintSha256 = crypto.createHash("sha256").update(certificate.raw).digest("hex");
    const inventory = await pool.query("SELECT fingerprint_sha256 FROM managed_certificates WHERE workspace_id=$1 AND id=$2",
      [workspaceId, created.body.job.subjectId]);
    assert.equal(inventory.rows[0].fingerprint_sha256.replaceAll(":", "").toLowerCase(), fingerprintSha256);
    return { ...describe(certificate), fingerprintSha256, key };`);
  const scheduler = source.slice(source.indexOf("  // The scheduler decides"), source.indexOf("  assert.deepEqual(await witnessState()"));
  assert.ok(scheduler.includes("await sweep(worker"));
  replace(scheduler, `  if (edition === "core") {
    report.stage = "scheduler";
    await delay(1100);
` + scheduler.trimEnd().replace(/^ +/gm, "  $&") + `
  }

  // Require a second human session for the token request. No synthetic job,
  // trust material or clock is substituted for an actual deployment.
  report.stage = "token-request";
  const previous = (report.renewal || report.issue).certificate;
  const certificateId = created.body.job.subjectId;
  await pool.query("UPDATE workspaces SET certops_require_approval_always=true WHERE id=$1", [workspaceId]);
  const usage = async () => Number((await pool.query("SELECT used FROM get_certops_renewal_usage($1)", [workspaceId])).rows[0].used);
  const beforeUsage = edition === "cloud" ? await usage() : null;
  await delay(1100);
  let job;
  const jobId = await renewByToken({
    origin: api.url, owner: fixture, reviewer, certificateId,
    finishedJob: async id => {
      report.stage = "token-job";
      job = await finished("automation token renewal", id);
      assert.equal(job.operation, "renew");
      assert.equal(job.source, "api");
      report.stage = "token-status";
      return job;
    },
  });
  report.stage = "token-evidence";
  const approved = await pool.query(
    "SELECT approved_by_user_id,mode FROM certificate_jobs WHERE workspace_id=$1 AND id=$2 AND subject_id=$3",
    [workspaceId, jobId, String(certificateId)]);
  assert.equal(approved.rowCount, 1);
  assert.equal(String(approved.rows[0].approved_by_user_id), String(reviewer.userId));
  assert.equal(approved.rows[0].mode, "real");
  if (edition === "cloud") {
    report.usageDelta = await usage() - beforeUsage;
    assert.equal(report.usageDelta, 1, "A replay must not consume a second renewal");
  }
  report.stage = "token-deployment";
  const certificate = await deployed();
  for (const field of ["serial", "thumbprint", "publicKeySha256", "fingerprintSha256"]) {
    assert.notEqual(certificate[field], previous[field], "Token renewal retained " + field);
    assert.notEqual(certificate[field], report.issue.certificate[field], "Token renewal reused original " + field);
  }
  report.tokenRenewal = {
    job: { ...job, id: jobId, claimedByInstalledAgent: true, mode: approved.rows[0].mode }, certificate,
    replayed: true, selfApprovalDenied: true, independentApproval: true,
    tokenStatus: "succeeded", auditEventCount: 1, tokenRevoked: true,
  };
  report.stage = "witness-and-service";
`);
  replace("  await attempt(() => owned.stopApi?.());", `  await attempt(() => owned.reviewer?.cleanup());
  await attempt(() => owned.stopApi?.());`);
  replace("  const report = {", `  assert.equal(process.env.TT_WINDOWS_BUNDLE_DISPOSABLE_HOST, "1");
  assert.equal(process.env.CERTOPS_CSR_DISPOSABLE_STACK, "1");
  assert.equal(args.unsigned, true, "This trial accepts unsigned test bundles only");
  assert.equal(coreSha, "` + coreSha + `");
  assert.equal(args["source-commit"], coreSha);
  assert.ok(["core", "cloud", "enterprise"].includes(edition));
  assert.match(editionSha, /^[a-f0-9]{40}$/);
  if (edition === "core") assert.equal(editionSha, coreSha);
  if (edition === "cloud") assert.ok(["pro", "team"].includes(plan));
  const report = {
    coreSha, editionSha, edition, plan, stage: "prepare", cleanup: false,`);
  replace('kind: "windows-bundled-agent-acme-iis"', 'kind: "windows-bundled-agent-acme-iis-automation-token"');
  replace("      await cleanup(owned).catch(error => errors.push(error));", `      if (!errors.length) report.stage = "cleanup";
      await cleanup(owned).then(() => { report.cleanup = true; }, error => errors.push(error));`);
  replace('    report.status = "passed";', '    report.stage = "complete";\n    report.status = "passed";');
  // Error objects may contain HTTP request bodies, child output or credentials.
  // Emit fixed filenames and numeric source locations only.
  replace("  console.error(error);", `  const failure = error.errors?.[0] || error;
  const locations = String(failure.stack || "").match(/(?:automation-iis-trial|automation-renewal|certops-api-fixture|edition-api)\\.[cm]?js:\\d+:\\d+/g) || [];
  console.error("Windows automation trial failed", locations.slice(0, 4));`);
  new Script(source, { filename: destination });
  return source;
}

if (require.main === module) {
  assert.equal(execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim(), coreSha);
  assert.equal(process.env.TT_TRIAL_CORE_SHA, coreSha);
  const source = generate();
  fs.writeFileSync(destination, source, { flag: "wx" });
  console.log("Prepared IIS automation trial", coreSha, crypto.createHash("sha256").update(source).digest("hex"));
}

module.exports = { generate };
