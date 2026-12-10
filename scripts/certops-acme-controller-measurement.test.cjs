const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const test = require("node:test");
const pins = require("../infra/certops-adcs/store-noiis-controller-pins.json");
const { verifyControllerSource } = require("../infra/certops-adcs/store-noiis-controller-source.cjs");
const { readContext } = require("../infra/certops-adcs/store-noiis-qualification-inputs.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const source = "1".repeat(40);
const workflowCommit = "2".repeat(40);
const packageCommit = "3".repeat(40);
const launcherCommit = "4".repeat(40);
const ref = "feat/acme-fixture";
const sha = "a".repeat(64);
const repo = { full_name: "tokentimerch/tokentimer-core" };

function setup() {
  const baseCommit = "5".repeat(40);
  const sourceTree = "6".repeat(40);
  const custody = {
    channel: "windows-amd64-fresh-install-lab-only", sourceCommit: source,
    packageWorkflowCommit: packageCommit, launcherWorkflowCommit: launcherCommit,
    policySha256: sha, issuerSha256: sha, packagePublisherLeafSha256: sha, launcherPublisherLeafSha256: sha,
    packageOfflinePublisherNotAfterUtc: "2099-01-01T00:00:00Z",
  };
  const official = {};
  const reviewed = { version: "0.21.0-rc.2", qualificationCapabilitiesSha256: sha,
    packageWorkflowCommit: packageCommit, launcherWorkflowCommit: launcherCommit };
  for (const [type, commit, id] of [["package", packageCommit, 91], ["launcher", launcherCommit, 92]]) {
    const isLauncher = type === "launcher";
    const path = ".github/workflows/windows-agent-" + (isLauncher ? "launcher-" : "") + "signing-pilot.yml";
    const text = [
      "          - product-acme-store",
      "  PILOT_VERSION: '0.21.0-rc.2'",
      "  PILOT_SOURCE: ${{ inputs.signing_route == 'calibration' && '40a91d891bd0453b1dd2a26971f5a2039cb24940' || '" + source + "' }}",
      "  PILOT_QUALIFICATION_PROFILE: ${{ inputs.signing_route == 'product-adcs-proof-only' && 'adcs-proof-only' || " +
        "inputs.signing_route == 'product-acme-store' && 'acme-store' || 'adcs-iis' }}",
      isLauncher ? "  PILOT_LAUNCHER_MODE: ${{ inputs.signing_route == 'calibration' && 'store-calibration-publication' || 'standard' }}" :
        "  PILOT_ACME_STORE_CAPABILITIES_SHA256: '" + sha + "'",
    ].join("\n");
    reviewed[type + "WorkflowSha256"] = hash(text);
    official["contents/" + path + "?ref=" + commit] = { encoding: "base64", content: Buffer.from(text).toString("base64") };
    official["commits/" + commit] = { sha: commit, commit: { verification: { verified: true } } };
    official["actions/runs/" + id + "/attempts/1"] = {
      id, run_attempt: 1, path, head_repository: repo, head_sha: commit, head_branch: "main",
      event: "workflow_dispatch", status: "completed", conclusion: "success",
    };
    const artifactId = id + 100;
    const artifactDigest = "sha256:" + sha;
    official["actions/artifacts/" + artifactId] = {
      id: artifactId, workflow_run: { id }, name: isLauncher ? "windows-amd64-launcher-sealed-1" : "windows-amd64-pilot-sealed-1",
      digest: artifactDigest, expired: false, expires_at: "2099-01-01T00:00:00Z",
    };
    for (const [field, value] of Object.entries({ Run: String(id), Attempt: "1", ArtifactId: String(artifactId),
      ArtifactDigest: artifactDigest, Sha256: sha, ReceiptSha256: sha })) custody[type + field] = value;
  }
  const bytes = Buffer.from(JSON.stringify(custody));
  reviewed.receiptSha256 = hash(bytes);
  const pin = { pull: 947, baseRef: "main", baseCommit, headRef: ref, ciRun: 123, sourceTree,
    schema: "certops-adcs-store-controller-v2", apiTree: "7".repeat(40), packagesTree: "8".repeat(40),
    preparationOnly: true, acmeMeasurement: reviewed };
  const commit = { sha: source, parents: [{ sha: baseCommit }],
    commit: { tree: { sha: sourceTree }, verification: { verified: true } } };
  const metadata = {
    "/pulls/947": { state: "open", base: { repo, ref: "main", sha: baseCommit }, head: { repo, ref, sha: source } },
    "/git/ref/heads/main": { ref: "refs/heads/main", object: { type: "commit", sha: workflowCommit } },
    ["/commits/" + source]: commit,
    "/actions/runs/123": { id: 123, run_attempt: 1, repository: repo, head_repository: repo,
      head_branch: ref, head_sha: source, path: ".github/workflows/ci.yml", status: "completed", conclusion: "success" },
  };
  official["commits/" + source] = commit;
  const env = { GITHUB_SHA: workflowCommit, STORE_EXPECTED_SHA: workflowCommit, STORE_MEDIA_SOURCE: source,
    STORE_RECOVERY_INFRASTRUCTURE: "1", STORE_ACME_CONTROLLER_MEASUREMENT: "1",
    STORE_ACME_CUSTODY_BASE64: bytes.toString("base64"), STORE_MEDIA_RECEIPT_SHA: reviewed.receiptSha256 };
  return { pin, env, metadata, official };
}

test("protected ACME preparation requires exact source, custody, attempt, route bytes and active artifacts", async () => {
  const fixture = setup();
  const verify = item => verifyControllerSource(item.env, route => item.metadata[route],
    () => assert.fail("No private artifact may be downloaded"), route => item.official[route]);
  await assert.rejects(verify(fixture), /Exact reviewed ACME measurement pin/);

  try {
    pins[source] = fixture.pin;
    assert.equal(await verify(fixture), fixture.pin.acmeMeasurement.receiptSha256);
    for (const [mutate, expected] of [
      [x => { x.env.STORE_ACME_CONTROLLER_MEASUREMENT = "0"; }, /explicit mode/],
      [x => { x.env.STORE_RECOVERY_INFRASTRUCTURE = "0"; }, /needs the recovery controller/],
      [x => { delete x.env.STORE_ACME_CUSTODY_BASE64; }, /pair custody bytes/],
      [x => { x.env.STORE_MEDIA_RECEIPT_SHA = sha; }, /Exact approved ACME Store custody/],
      [x => { x.env.STORE_ACME_CUSTODY_BASE64 = "e30="; }, /custody metadata is invalid/],
      [x => { x.metadata["/pulls/947"].state = "closed"; }, /must still be open/],
      [x => { x.metadata["/pulls/947"].base.sha = packageCommit; }, /reviewed candidate base changed/],
      [x => { x.metadata["/git/ref/heads/main"].object.sha = packageCommit; }, /no longer matches official main/],
      [x => { x.metadata["/commits/" + source].parents = [{ sha: packageCommit }]; }, /not an original candidate parent/],
      [x => { x.metadata["/actions/runs/123"].head_sha = packageCommit; }, /different candidate/],
      [x => { x.official["actions/artifacts/191"].expired = true; }, /expired/],
      [x => { x.official["actions/runs/92/attempts/1"].run_attempt = 2; }, /exact protected signing attempt/],
      [x => { x.official[Object.keys(x.official)[0]].content = "e30="; }, /reviewed route/],
      [x => { x.pin.preparationOnly = false; }, /only for preparation/],
    ]) {
      const invalid = setup();
      mutate(invalid);
      pins[source] = invalid.pin;
      await assert.rejects(verify(invalid), expected);
    }
  } finally {
    delete pins[source];
  }
});

test("an ACME measurement admits only read-only preparation verification", () => {
  const fixture = setup();
  const preflight = ".github/workflows/certops-adcs-store-qualification-preflight.yml";
  const receiver = ".github/workflows/certops-adcs-store-private-receiver.yml";
  const workflowRef = file => repo.full_name + "/" + file + "@refs/heads/main";
  const env = {
    ...fixture.env, GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: "workflow_dispatch",
    GITHUB_REPOSITORY: repo.full_name, GITHUB_REPOSITORY_ID: "5", GITHUB_REF: "refs/heads/main",
    GITHUB_WORKFLOW_REF: workflowRef(preflight), GITHUB_WORKFLOW_SHA: workflowCommit, GITHUB_RUN_ID: "8",
    GH_TOKEN: "fixture", STORE_REVIEWED_WORKFLOW_SHA: workflowCommit, STORE_PREPARE_WORKFLOW_SHA: workflowCommit,
    STORE_PREPARE_RUN_ID: "7", STORE_PREPARE_ATTEMPT: "1", STORE_REGISTRATION_ARTIFACT_ID: "9",
    STORE_PREPARATION_ARTIFACT_ID: "10",
  };
  pins[source] = fixture.pin;
  try {
    assert.equal(readContext(env).mediaSource, source);
    assert.throws(() => readContext({ ...env, GITHUB_WORKFLOW_REF: workflowRef(receiver) }, receiver),
      /only available for read-only preparation verification/);
    assert.throws(() => readContext({ ...env, STORE_NATIVE_REVIEW_RECEIPT: "fixture" }),
      /only available for read-only preparation verification/);
    assert.throws(() => readContext({ ...env, STORE_MEDIA_RECEIPT_SHA: sha }), /custody digest changed/);
  } finally {
    delete pins[source];
  }
});
