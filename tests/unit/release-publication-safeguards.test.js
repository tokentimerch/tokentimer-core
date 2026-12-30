"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const { releaseCommit, releaseVersion, pushCiStatus, verifyCurrentTag } = require("../../scripts/check-release-provenance.cjs");
const { selectBaseline, findReceiptArtifact, restoreBaseline } = require("../../scripts/select-release-upgrade-baseline.cjs");
const { manualImageTags, manualSource } = require("../../scripts/manual-image-tags.cjs");
const { planPublication } = require("../../scripts/check-release-registry-version.cjs");

const sha = "a".repeat(40);
const otherCommit = "b".repeat(40);
const annotatedTag = "c".repeat(40);
const ref = "refs/tags/v1.2.3-beta.1";
const repo = "tokentimerch/tokentimer-core";
const event = { GITHUB_EVENT_NAME: "push", GITHUB_REF: ref, GITHUB_SHA: sha };

test("release gate peels the tag and checks the exact commit on the release branch", () => {
  const calls = [];
  const replies = [sha, sha, sha, otherCommit, ""];
  const git = args => { calls.push(args); return replies.shift(); };

  assert.equal(releaseCommit({ ...event, GITHUB_SHA: annotatedTag }, git), sha);
  assert.deepEqual(calls, [
    ["rev-parse", "--verify", `${annotatedTag}^{commit}`],
    ["rev-parse", "--verify", "HEAD^{commit}"],
    ["rev-parse", "--verify", `${ref}^{commit}`],
    ["rev-parse", "--verify", "refs/remotes/origin/main^{commit}"],
    ["merge-base", "--is-ancestor", sha, otherCommit],
  ]);
});

test("release gate rejects manual dispatch, non-version refs, and a moved tag", () => {
  const unexpected = () => assert.fail("Git should not run for an unsupported event or ref");
  for (const changes of [
    { GITHUB_EVENT_NAME: "workflow_dispatch" },
    { GITHUB_REF: "refs/heads/main" },
    { GITHUB_REF: "refs/tags/vnext" },
  ]) {
    assert.throws(() => releaseCommit({ ...event, ...changes }, unexpected), /version tag push/);
  }
  const replies = [sha, sha, otherCommit];
  assert.throws(() => releaseCommit(event, () => replies.shift()), /SHA mismatch/);
});

test("release gate fails when ancestry cannot be proved", () => {
  assert.throws(() => releaseCommit(event, (args, message) => {
    if (args[0] === "merge-base") throw new Error(message);
    return sha;
  }), /branch ancestry.*origin\/main/);
});

test("only a successful completed push run of the repository's exact CI qualifies", () => {
  const run = {
    id: 42,
    head_sha: sha,
    head_branch: "main",
    head_repository: { full_name: repo },
    path: ".github/workflows/ci.yml",
    event: "push",
    status: "completed",
    conclusion: "success",
  };
  const unrelated = [
    { ...run, head_sha: otherCommit },
    { ...run, head_branch: "master" },
    { ...run, head_repository: { full_name: "fork/tokentimer-core" } },
    { ...run, path: ".github/workflows/other.yml" },
    { ...run, event: "workflow_dispatch" },
  ];
  const candidate = (...runs) => pushCiStatus({ workflow_runs: [...unrelated, ...runs] }, repo, sha);
  const missing = candidate();
  assert.equal(missing.passed, false);
  assert.match(missing.message, /is missing/);
  assert.match(missing.message, /actions\/workflows\/ci\.yml/);
  for (const result of [
    { ...run, status: "in_progress", conclusion: null },
    { ...run, conclusion: "cancelled" },
    { ...run, conclusion: "failure" },
  ]) {
    const outcome = candidate(result);
    assert.equal(outcome.passed, false);
    assert.ok(outcome.message.includes(result.conclusion || result.status));
    assert.match(outcome.message, /actions\/runs\/42/);
  }
  assert.equal(candidate({ ...run, id: 43, conclusion: "failure" }, run).passed, true);
  assert.throws(() => pushCiStatus({}, repo, sha), /invalid response/);
});

test("published upgrade uses the highest eligible stable release as of the original run", () => {
  const published = (tag, date = "2026-01-01T00:00:00Z") => ({
    tag_name: tag, draft: false, prerelease: false, published_at: date,
  });
  const releases = [
    published("v1.9.0"),
    published("v1.10.0"),
    published("v1.11.0", "2026-01-03T00:00:00Z"),
    published("v1.10.1-rc.1"),
    { ...published("v1.10.1"), draft: true },
    { ...published("v1.10.2"), prerelease: true },
    published("v1.12.0"),
    published("v2.0.0"),
  ];
  const candidate = { version: "1.12.0-rc.1", source: sha, startedAt: "2026-01-02T00:00:00Z" };
  assert.deepEqual(selectBaseline(releases, candidate, tag => {
    assert.equal(tag, "v1.10.0");
    return otherCommit;
  }), { tag: "v1.10.0", commit: otherCommit });
  const stable = { ...candidate, version: "1.12.0" };
  assert.deepEqual(selectBaseline(releases, stable, tag => tag === "v1.12.0" ? sha : otherCommit),
    { tag: "v1.10.0", commit: otherCommit });
  assert.throws(() => selectBaseline([], candidate, () => otherCommit), /No earlier published Core release/);
});

test("upgrade retries reuse the receipt instead of choosing from changed release metadata", () => {
  const run = { runId: "10", source: sha };
  const receipt = { ...run, tag: "v1.12.0", commit: otherCommit };
  assert.deepEqual(restoreBaseline(receipt, run, tag => {
    assert.equal(tag, receipt.tag);
    return otherCommit;
  }), { tag: receipt.tag, commit: otherCommit });
  assert.throws(() => restoreBaseline(receipt, { ...run, runId: "11" }, () => otherCommit), /different run/);
  assert.throws(() => restoreBaseline(receipt, run, () => annotatedTag), /saved baseline commit/);
});

test("an upgrade rerun needs its original receipt once saved, even after cancellation", () => {
  const path = "repos/example/core/actions/runs/10";
  const query = (artifacts, jobs) => endpoint => {
    if (endpoint === path + "/artifacts?name=core-upgrade-baseline&per_page=2") return { artifacts };
    assert.equal(endpoint, path + "/jobs?filter=all&per_page=100");
    return [{ jobs: [] }, { jobs }];
  };
  const artifact = { id: 42, name: "core-upgrade-baseline", expired: false, digest: "sha256:" + "a".repeat(64) };
  const previousJob = {
    name: "Published Upgrade and Signed Protocol Acceptance",
    conclusion: "cancelled",
    steps: [{ name: "Save the Core upgrade baseline", conclusion: "success" }],
  };
  assert.equal(findReceiptArtifact(query([artifact]), path), 42);
  assert.throws(() => findReceiptArtifact(query([artifact, { ...artifact, id: 43 }]), path), /ambiguous/);
  assert.throws(() => findReceiptArtifact(query([{ ...artifact, expired: true }]), path), /expired/);
  assert.throws(() => findReceiptArtifact(query([], [previousJob]), path), /saved Core upgrade baseline is missing/);
  const cancelledBeforeSave = { ...previousJob, steps: [{ ...previousJob.steps[0], conclusion: "skipped" }] };
  assert.equal(findReceiptArtifact(query([], [cancelledBeforeSave]), path), "");
});

test("upgrade CI saves a fresh receipt before testing and restores an exact artifact on retry", () => {
  const yaml = require("node:module").createRequire(require.resolve("mocha/package.json"))("js-yaml");
  const ci = yaml.load(readFileSync(join(__dirname, "../../.github/workflows/ci.yml"), "utf8"));
  const steps = ci.jobs.release_acceptance.steps;
  const find = steps.find(step => step.id === "prior_baseline");
  const download = steps.find(step => step.name === "Download the saved Core upgrade baseline");
  const save = steps.find(step => step.name === "Save the Core upgrade baseline");
  const verify = steps.find(step => step.env?.TT_RELEASE_UPGRADE_BASE_SHA);
  assert.equal(find.if, "github.run_attempt != '1'");
  assert.match(find.run, /--find-receipt$/);
  assert.equal(download.with["artifact-ids"], "${{ steps.prior_baseline.outputs.artifact-id }}");
  assert.equal(download.with["digest-mismatch"], "error");
  assert.equal(save.with.name, "core-upgrade-baseline");
  assert.equal(save.with.overwrite, undefined);
  assert.equal(save.with["if-no-files-found"], "error");
  assert.ok(steps.indexOf(find) < steps.indexOf(download) && steps.indexOf(download) < steps.indexOf(save) &&
    steps.indexOf(save) < steps.indexOf(verify));
});

test("release classification skips GitHub publication for every accepted prerelease suffix", () => {
  assert.deepEqual(releaseVersion("refs/tags/v1.2.3"), { prerelease: false });
  for (const suffix of ["alpha", "beta.1", "rc.2", "preview.3", "custom-rc.0"]) {
    assert.deepEqual(releaseVersion(`refs/tags/v1.2.3-${suffix}`), { prerelease: true });
  }
  assert.equal(releaseVersion("refs/tags/v1.2.3-01"), null);
  assert.equal(releaseVersion("refs/tags/v1.2.3-beta.01"), null);
  assert.deepEqual(releaseVersion(`refs/tags/v1.2.3-${"a".repeat(122)}`), { prerelease: true });
  assert.equal(releaseVersion(`refs/tags/v1.2.3-${"a".repeat(123)}`), null);
});

test("publication requires the exact verified signed annotated tag and commit", () => {
  const publication = { GITHUB_REF: ref, GITHUB_REPOSITORY: repo,
    EXPECTED_RELEASE_COMMIT: sha, EXPECTED_RELEASE_TAG_OBJECT: annotatedTag };
  const response = (changes = {}) => ([, endpoint]) => {
    if (endpoint.includes("/commits/")) return changes.commit || sha;
    if (endpoint.includes("/git/ref/")) return JSON.stringify({ object: { type: changes.type || "tag", sha: changes.refSha || annotatedTag } });
    return JSON.stringify({ sha: changes.tagSha || annotatedTag, tag: changes.name || "v1.2.3-beta.1",
      object: { type: changes.targetType || "commit", sha: changes.target || sha },
      verification: changes.verification || { verified: true, reason: "valid" } });
  };
  assert.doesNotThrow(() => verifyCurrentTag(publication, response()));
  for (const changes of [
    { commit: otherCommit }, { type: "commit" }, { refSha: otherCommit }, { tagSha: otherCommit },
    { name: "v1.2.3" }, { targetType: "tag" }, { target: otherCommit },
    { verification: { verified: false, reason: "unsigned" } },
    { verification: { verified: false, reason: "invalid" } },
    { verification: { verified: true, reason: "unknown_key" } },
  ]) assert.throws(() => verifyCurrentTag(publication, response(changes)));
  assert.throws(() => verifyCurrentTag({ ...publication, EXPECTED_RELEASE_TAG_OBJECT: "" }, response()), /original annotated/);
  assert.throws(() => verifyCurrentTag({ ...publication, EXPECTED_RELEASE_COMMIT: "" }, response()), /verified release tag and commit/);
});

test("manual images preserve the exact SHA and safely namespace branch, tag and staging aliases", () => {
  const publish = manualImageTags({ ref: "refs/heads/feature/test", sha, extra: "staging-latest" });
  assert.equal(publish.sha, sha);
  assert.equal(publish.extraTag, "staging-latest");
  assert.match(publish.refTag, /^debug-ref-feature-test-[a-f0-9]{16}$/);
  const normalizedCollision = manualImageTags({ ref: "refs/heads/feature-test", sha });
  assert.notEqual(publish.refTag, normalizedCollision.refTag);
  assert.match(manualImageTags({ ref: "refs/heads/latest", sha }).refTag, /^debug-ref-latest-/);
  assert.match(manualImageTags({ ref, sha }).refTag, /^debug-ref-v1\.2\.3-beta\.1-/);
  assert.ok(manualImageTags({ ref: `refs/heads/${"a".repeat(300)}`, sha }).refTag.length <= 128);
});

test("manual images reject release tags, malformed aliases, and explicit latest requests", () => {
  for (const extra of ["latest", "Latest", "v1.2.3", "1.2.3-rc.2", "production", "debug-ref-owned",
    "staging-one staging-two", "staging-good\nother=latest", "debug-slash/tag", `debug-${"a".repeat(123)}`]) {
    assert.throws(() => manualImageTags({ ref, sha, extra }), /staging-\* or debug-\*/);
  }
  assert.throws(() => manualImageTags({ ref, sha, pushLatest: true }), /cannot push latest/);
  assert.throws(() => manualImageTags({ ref, sha: "main" }), /exact commit SHA/);
});

test("manual dispatch validates on main and separately pins a requested development source", () => {
  const dispatch = {
    GITHUB_EVENT_NAME: "workflow_dispatch",
    GITHUB_REPOSITORY: repo,
    GITHUB_REF: "refs/heads/main",
    GITHUB_SHA: sha,
  };
  const unexpected = () => assert.fail("Source resolution should not run");
  assert.deepEqual(manualSource(dispatch, unexpected), { ref: "refs/heads/main", sha });
  assert.deepEqual(manualSource({ ...dispatch, SOURCE_REF: ref }, (actualRepo, actualRef) => {
    assert.equal(actualRepo, repo);
    assert.equal(actualRef, ref);
    return otherCommit;
  }), { ref, sha: otherCommit });
  assert.throws(() => manualSource({ ...dispatch, GITHUB_REF: "refs/heads/debug" }, unexpected), /Dispatch Publish Images from main/);
  assert.throws(() => manualSource({ ...dispatch, SOURCE_REF: "v1.2.3" }, unexpected), /fully qualified source_ref/);
});

test("privileged workflow jobs use the verified source and keep the release preflight in their dependency chain", () => {
  const yaml = require("node:module").createRequire(require.resolve("mocha/package.json"))("js-yaml");
  const workflow = name => yaml.load(readFileSync(
    join(__dirname, "../../.github/workflows", name + ".yml"), "utf8",
  )).jobs;
  const release = workflow("release");
  const verifiedCommit = "${{ needs.verify-provenance.outputs.commit }}";
  const verifiedTag = "${{ needs.verify-provenance.outputs.tag-object }}";
  for (const name of ["build-and-push-docker", "build-helm-chart", "pack-agent", "sign-images", "publish-helm-chart", "create-release"]) {
    const job = release[name];
    assert.ok([job.needs].flat().includes("verify-provenance"), name);
    assert.equal(job.steps.find(step => step.uses?.startsWith("actions/checkout@")).with.ref, verifiedCommit, name);
  }
  for (const name of ["build-and-push-docker", "sign-images", "publish-helm-chart", "create-release"]) {
    const step = release[name].steps.find(step => step.run?.includes("check-release-provenance.cjs --verify-tag"));
    assert.equal(step.env.EXPECTED_RELEASE_COMMIT, verifiedCommit, name);
    assert.equal(step.env.EXPECTED_RELEASE_TAG_OBJECT, verifiedTag, name);
  }
  assert.equal(release["create-release"].if, "needs.verify-provenance.outputs.prerelease == 'false'");
  const createRelease = release["create-release"].steps.find(step => step.run?.includes("gh release create"));
  const upload = createRelease.run.slice(createRelease.run.indexOf("gh release create"));
  assert.match(upload, /--verify-tag/);
  // The locked bundle list is empty unless the publication switch is enabled.
  assert.equal(upload.trim().split("\n").at(-1).trim(), '"$AGENT_ARCHIVE" "${AGENT_ARCHIVE}.sha256" "$AGENT_INVENTORY" "${AGENT_INVENTORY}.p7" agent-dist/windows-authenticode.json agent-dist/verify-agent.ps1 "${bundle_attach[@]}"');
  const packageUpload = release["pack-agent"].steps.find(step => step.id === "upload-agent");
  for (const file of ["windows-authenticode.json", "*.inventory.json", "*.inventory.json.p7", "verify-agent.ps1"]) {
    assert.ok(packageUpload.with.path.split(/\s+/).includes(`agent-dist/${file}`), file);
  }
  assert.doesNotMatch(upload, /agent-dist\/\*.(?:tgz|sha256)/);
  assert.equal(createRelease.env.EXPECTED_ARCHIVE_SHA256, "${{ needs.verify-release.outputs.agent-archive-sha256 }}");
  assert.equal(createRelease.env.EXPECTED_INVENTORY_SHA256, "${{ needs.pack-agent.outputs.inventory-sha256 }}");
  assert.equal(createRelease.env.EXPECTED_INVENTORY_SIGNATURE_SHA256, "${{ needs.pack-agent.outputs.inventory-signature-sha256 }}");
  assert.equal(createRelease.env.EXPECTED_VERIFY_SCRIPT_SHA256, "${{ needs.pack-agent.outputs.verify-script-sha256 }}");
  assert.match(createRelease.run, /"\$EXPECTED_VERIFY_SCRIPT_SHA256" agent-dist\/verify-agent\.ps1 \| sha256sum --strict -c -/);
  const manual = workflow("publish");
  assert.equal(manual["validate-tags"].permissions.contents, "read");
  assert.equal(manual["validate-tags"].permissions.packages, undefined);
  assert.equal(manual.publish.needs, "validate-tags");
  assert.equal(manual.publish.steps[0].with.ref, "${{ needs.validate-tags.outputs.sha }}");
  for (const [job, label] of [
    ["build-and-push-docker", "Publish the scanned OCI archive"],
    ["publish-helm-chart", "Push chart to OCI registry"],
  ]) {
    const publish = release[job].steps.find(step => step.name === label);
    assert.match(publish.run, /check-release-registry-version\.cjs[\s\S]+if \[ "\$DECISION" = "publish" \]/);
  }
  const chart = release["build-helm-chart"];
  const agent = release["pack-agent"];
  const setupGo = agent.steps.find(step => step.uses?.startsWith("actions/setup-go@"));
  assert.equal(setupGo.with["go-version"], "${{ env.GO_VERSION }}");
  assert.equal(agent.steps.some(step => step.run?.includes("certops-agent-acceptance.cjs")), false);
  const resolveSigned = agent.steps.find(step => step.id === "signed-agent");
  assert.equal(resolveSigned.if, undefined);
  assert.equal(resolveSigned.env.EXPECTED_RELEASE_COMMIT, verifiedCommit);
  assert.equal(resolveSigned.env.EXPECTED_RELEASE_TAG_OBJECT, verifiedTag);
  assert.match(resolveSigned.run, /--verify-tag\s+node scripts\/check-agent-signing-handoff\.cjs resolve/);
  const downloadSigned = agent.steps.find(step => step.name === "Download the exact verified generic agent archive");
  const verifySigned = agent.steps.find(step => step.name === "Require the final archive's Windows signature evidence");
  assert.equal(downloadSigned.if, undefined);
  assert.equal(verifySigned.if, undefined);
  assert.equal(downloadSigned.with["run-id"], "${{ steps.signed-agent.outputs.run-id }}");
  assert.equal(downloadSigned.with["artifact-ids"], "${{ steps.signed-agent.outputs.artifact-id }}");
  assert.equal(downloadSigned.with["digest-mismatch"], "error");
  assert.match(verifySigned.run, /check-agent-signing-handoff\.cjs receipt agent-dist/);
  // Without a package profile, the handoff requires the signed release inventory.
  assert.equal(verifySigned.env.TT_PACKAGE_PROFILE, undefined);
  assert.equal(release["pack-agent"].outputs["inventory-sha256"], "${{ steps.receipt.outputs.inventory-sha256 }}");
  assert.equal(verifySigned.id, "receipt");
  const signInventory = workflow("windows-agent-release-signing").sign.steps
    .find(step => step.run?.includes("windows-inventory-signing.ps1"));
  assert.equal(signInventory.if, "inputs.package_profile == 'release'");
  // The verification script is signed with the package and published only with a release.
  const signSteps = workflow("windows-agent-release-signing").sign.steps;
  const stageScript = signSteps.find(step => step.run?.includes("Copy-Item -LiteralPath scripts/verify-agent.ps1"));
  const signFiles = signSteps.find(step => step.uses === "./.github/actions/windows-agent-sign");
  const inventoryIndex = signSteps.findIndex(step => step.run?.includes("windows-inventory-signing.ps1"));
  assert.equal(stageScript.if, signInventory.if);
  assert.ok(signSteps.indexOf(stageScript) < signSteps.indexOf(signFiles) && signSteps.indexOf(signFiles) < inventoryIndex);
  assert.equal(signFiles.with["standalone-script"],
    "${{ inputs.package_profile == 'release' && format('{0}/verify-agent.ps1', steps.stage.outputs.path) || '' }}");
  assert.match(signInventory.run, /-SignedFile \(@\(\$files\) \+ \$verifyScript\.FullName\)/);
  assert.equal(release["pack-agent"].outputs["verify-script-sha256"], "${{ steps.receipt.outputs.verify-script-sha256 }}");
  assert.equal(agent.steps.some(step => step.run?.includes("pack-release.js")), false);
  const verifyNative = agent.steps.find(step => step.name === "Verify shipped native toolchain and provenance");
  const ordered = [setupGo, resolveSigned, downloadSigned, verifySigned, verifyNative].map(step => agent.steps.indexOf(step));
  assert.ok(ordered.every((index, i) => index >= 0 && (!i || index > ordered[i - 1])));
  assert.equal(verifyNative.env.TT_AGENT_PRODUCER_ATTEMPT, "${{ steps.signed-agent.outputs.run-attempt }}");
  assert.match(verifyNative.run, /--go-version "\$GO_VERSION"/);
  const signing = workflow("windows-agent-release-signing");
  const signingGo = signing.build.steps.find(step => step.uses?.startsWith("actions/setup-go@"));
  assert.equal(agent.env.GO_VERSION, signingGo.with["go-version"]);
  const checkSource = signing.build.steps.find(step => step.run?.includes("--verify-signing-source"));
  const buildUnsigned = signing.build.steps.find(step => step.id === "archive");
  assert.ok(checkSource && buildUnsigned && signing.build.steps.indexOf(checkSource) < signing.build.steps.indexOf(buildUnsigned));
  assert.match(buildUnsigned.run, /test "\$\(git rev-parse HEAD\)" = "\$GITHUB_SHA"/);
  assert.match(buildUnsigned.run, /node packages\/agent\/scripts\/pack-release\.js/);
  assert.equal(signing.sign.needs, "build");
  assert.deepEqual(signing.verify.needs, ["build", "sign"]);
  const expression = value => "${{ " + value + " }}";
  for (const [job, uploader, name] of [
    [chart, "upload-chart", "helm-chart"],
    [agent, "upload-agent", "agent-release"],
  ]) {
    assert.equal(job.outputs["artifact-id"], expression(`steps.${uploader}.outputs.artifact-id`));
    assert.equal(job.steps.find(step => step.id === uploader).with.name, `${name}-attempt-` + expression("github.run_attempt"));
  }
  for (const [job, label, expected] of [
    ["verify-release", "Download Helm package artifact", "needs.build-helm-chart.outputs.artifact-id"],
    ["verify-release", "Download agent release artifacts", "needs.pack-agent.outputs.artifact-id"],
    ["publish-helm-chart", "Download Helm package artifact", "needs.verify-release.outputs.chart-artifact-id"],
    ["create-release", "Download agent release artifacts", "needs.verify-release.outputs.agent-artifact-id"],
  ]) {
    const download = release[job].steps.find(step => step.name === label);
    assert.equal(download.with["artifact-ids"], expression(expected));
    assert.equal(download.with.name, undefined);
  }
});

const version = "1.2.3";
const repository = "tokentimerch/charts/tokentimer";
const digest = content => "sha256:" + createHash("sha256").update(content).digest("hex");

function registryResponse(status, content) {
  return async (url, options) => {
    if (url instanceof URL) {
      assert.equal(url.host, "ghcr.io");
      assert.equal(url.searchParams.get("scope"), `repository:${repository}:pull`);
      return Response.json({ token: "synthetic-read-token" });
    }
    assert.equal(url, `https://ghcr.io/v2/${repository}/manifests/${version}`);
    assert.equal(options.headers.authorization, "Bearer synthetic-read-token");
    assert.equal(options.redirect, "error");
    return new Response(content, { status });
  };
}

test("an image retry reuses only an exact registry manifest or publishes if the registry confirms absence", async () => {
  const manifest = '{"schemaVersion":2,"manifests":[]}';
  const image = { kind: "image", repository, version, expectedDigest: digest(manifest) };
  assert.deepEqual(await planPublication(image, registryResponse(200, manifest)), {
    action: "reuse",
    manifestDigest: image.expectedDigest,
  });
  assert.deepEqual(await planPublication(image, registryResponse(404, '{"errors":[{"code":"MANIFEST_UNKNOWN"}]}')), {
    action: "publish",
  });
  await assert.rejects(
    planPublication(image, registryResponse(200, '{"schemaVersion":2,"manifests":[{}]}')),
    /published image version has digest/,
  );
});

test("a chart retry compares the Helm archive layer and rejects ambiguous missing responses", async () => {
  const chart = { kind: "chart", repository, version, expectedDigest: digest("chart-bytes") };
  const layer = { mediaType: "application/vnd.cncf.helm.chart.content.v1.tar+gzip", digest: chart.expectedDigest };
  const manifest = JSON.stringify({ schemaVersion: 2, layers: [layer] });
  assert.deepEqual(await planPublication(chart, registryResponse(200, manifest)), {
    action: "reuse",
    manifestDigest: digest(manifest),
  });
  await assert.rejects(
    planPublication(chart, registryResponse(200, JSON.stringify({ schemaVersion: 2, layers: [layer, layer] }))),
    /no unique Helm archive digest/,
  );
  await assert.rejects(
    planPublication({ ...chart, expectedDigest: digest("other-bytes") }, registryResponse(200, manifest)),
    /published chart version has digest/,
  );
  for (const status of [401, 403, 404, 500]) {
    await assert.rejects(planPublication(chart, registryResponse(status, '{"errors":[{"code":"DENIED"}]}')),
      /Unable to inspect the current registry version/);
  }
});

test("CI runs the archive binding and signing policy suites in full", () => {
  const yaml = require("node:module").createRequire(require.resolve("mocha/package.json"))("js-yaml");
  const ci = yaml.load(readFileSync(join(__dirname, "../../.github/workflows/ci.yml"), "utf8"));
  const runs = ci.jobs.backend_quality.steps.map(step => step.run).filter(Boolean);
  assert.ok(runs.some(run => run.trim() === "python3 scripts/windows-release-artifact-binding.test.py -v"));
  const policy = ci.jobs.certops_tooling.steps.find(step => step.run === "./scripts/windows-inventory-policy.test.ps1");
  assert.equal(policy.shell, "pwsh");
  assert.equal(policy.if, "runner.os == 'Windows'");
  const suites = runs.find(run => run.includes("scripts/windows-bundle.test.js")).split(/\s+/);
  for (const file of ["scripts/check-agent-signing-handoff.test.js", "scripts/windows-signing-targets.test.cjs"]) {
    assert.ok(suites.includes(file), file);
  }
});

test("the Windows bundle publication lock is closed by default and runs only from the signed tag lines", () => {
  const yaml = require("node:module").createRequire(require.resolve("mocha/package.json"))("js-yaml");
  const release = yaml.load(readFileSync(join(__dirname, "../../.github/workflows/release.yml"), "utf8"));
  assert.equal(release.env.WINDOWS_BUNDLE_PUBLICATION, "withheld");
  const packAgent = release.jobs["pack-agent"].steps;
  const byName = name => packAgent.find(step => step.name === name);
  const resolve = byName("Resolve the optional Windows bundle publication lock");
  assert.equal(resolve.run, "node scripts/check-windows-bundle-publication.cjs resolve");
  const required = byName("Require the enabled Windows bundle before publishing a stable release");
  assert.equal(packAgent.indexOf(required), packAgent.indexOf(resolve) + 1);
  assert.equal(required.if, "env.WINDOWS_BUNDLE_PUBLICATION == 'enabled' && needs.verify-provenance.outputs.prerelease == 'false' && steps.bundle.outputs.present != 'true'");
  assert.match(required.run, /^exit 1$/m);
  for (const name of ["Download the signed Windows bundle candidate", "Download the Windows bundle qualification record"]) {
    const step = byName(name);
    assert.equal(step.if, "steps.bundle.outputs.present == 'true'", name);
    assert.equal(step.with["digest-mismatch"], "error", name);
  }
  const verify = byName("Verify the Windows bundle candidate against its qualification");
  assert.equal(verify.if, "steps.bundle.outputs.present == 'true'");
  assert.equal(verify.run, "node scripts/check-windows-bundle-publication.cjs verify windows-bundle/candidate windows-bundle/qualification");
  assert.ok(packAgent.indexOf(verify) < packAgent.indexOf(byName("Upload agent release artifacts")), "lock must precede the upload");
  assert.deepEqual(release.jobs["pack-agent"].permissions, { contents: "read", actions: "read" });
});

test("only an enabled switch downloads or attaches the locked bundle, and the default never uploads it", () => {
  const yaml = require("node:module").createRequire(require.resolve("mocha/package.json"))("js-yaml");
  const release = yaml.load(readFileSync(join(__dirname, "../../.github/workflows/release.yml"), "utf8"));
  const create = release.jobs["create-release"];
  assert.deepEqual(create.permissions, { contents: "write", actions: "read" });
  assert.ok([create.needs].flat().includes("pack-agent"));
  const downloads = create.steps.filter(step => step.name?.startsWith("Download the locked Windows bundle"));
  assert.equal(downloads.length, 2);
  for (const step of downloads) {
    assert.equal(step.if, "env.WINDOWS_BUNDLE_PUBLICATION == 'enabled' && needs.pack-agent.outputs.bundle-present == 'true'");
  }
  const publish = create.steps.find(step => step.name === "Create GitHub Release with agent tarball attached");
  assert.equal(publish.env.WINDOWS_BUNDLE_PUBLICATION, "${{ env.WINDOWS_BUNDLE_PUBLICATION }}");
  assert.match(publish.run, /case "\$WINDOWS_BUNDLE_PUBLICATION" in\n\s+withheld\)/);
  assert.match(publish.run, /bundle_attach=\(\)/);
});
