"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createRequire } = require("node:module");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
const root = join(__dirname, "..");
const read = file => readFileSync(join(root, file), "utf8");
const measurePath = ".github/workflows/windows-store-collector-measure.yml";
const measureText = read(measurePath);
const measure = yaml.load(measureText);
const signer = yaml.load(read(".github/workflows/windows-store-collector-signing.yml"));
const BUILD = "go build -trimpath -buildvcs=false -ldflags=-buildid= -tags $tags -o $file ./cmd/store-installed-observer";
const TESTS = "go test -tags $tags -run $tests . ./cmd/store-installed-observer";
const STORE_TAGS = "$tags = 'reviewedrecoveryexperiment'";
const STORE_TESTS = "$tests = '^Test(StoreCheckpointVerifier|StoreObservationPipe|StoreWitness)'";
const IIS_TAGS = "$tags = 'reviewedrecoveryexperiment,reviewediisobservation'";
const IIS_TESTS = "$tests = '^Test(SignedIIS|StoreCheckpointVerifier|StoreObservationPipe|StoreMediaWitness)'";

// Measured values for verified-extraction tree
// 975f1084fe3e6253538da0ef277c5e1e20b49099. The IIS hash is the signer pin.
// Neither value is a measurement-workflow input.
const LOCAL_STORE_SHA256 = "dfa489a2e3debe52edad44d464663ced744a671e8760e4d234d9634d08525de5";
const LOCAL_IIS_SHA256 = "eea1760cd3ec18663084e26a342328b398248d55cc4d32611900fdc6878421f4";
const PRODUCT_SOURCE = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21";
const ACME_PRODUCT_SOURCE = "ef2efc77e0fa97904f7077c3352820f9dbfb986b";
const IIS_PRODUCT_ARCHIVE = "9ac7761bac5b03cae029d7a96abb0df84a601d0f7078084b5d85c222c6a9dfc3";
const CALIBRATION_SOURCE = "40a91d891bd0453b1dd2a26971f5a2039cb24940";
const HELPER_SOURCE = "eedcd34b70aab65f0e32284fd3ec72daa728f482";

test("the collector measurement cannot gain an identity token, signing step, expected hash, or pull request trigger", () => {
  assert.equal(measurePath.startsWith(".github/workflows/certops-"), false);
  assert.deepEqual(Object.keys(measure.on), ["workflow_dispatch"]);
  assert.equal(measure.on.pull_request, undefined);
  assert.equal(measure.on.workflow_call, undefined);
  assert.equal(measure.on.workflow_run, undefined);
  assert.deepEqual(Object.keys(measure.on.workflow_dispatch.inputs), ["reviewed_main_sha"]);
  assert.equal(measure.on.workflow_dispatch.inputs.reviewed_main_sha.required, true);
  assert.equal(measure.concurrency["cancel-in-progress"], false);
  assert.equal(measure.concurrency.group, "windows-store-collector-measure-${{ github.sha }}");
  assert.deepEqual(measure.permissions, { contents: "read" });
  assert.deepEqual(Object.keys(measure.jobs), ["measure"]);
  const job = measure.jobs.measure;
  assert.equal(job.environment, undefined);
  assert.deepEqual(job.permissions, { contents: "read" });
  assert.equal(job["runs-on"], "windows-2025");
  assert.equal(job.strategy["fail-fast"], false);
  assert.deepEqual(job.strategy.matrix.include, [
    { component: "collector" },
    { component: "iisCollector" },
  ]);
  const uses = job.steps.map(step => step.uses).filter(Boolean);
  assert.deepEqual(uses.map(value => value.split("@")[0]), [
    "actions/checkout",
    "actions/setup-go",
    "actions/upload-artifact",
  ]);
  for (const forbidden of ["id-token", "pull_request", "azure/", "Authenticode", "artifact-signing",
    "unsigned_sha256", "secrets.", "oidc", "id_token", "environment:"]) {
    assert.equal(measureText.toLowerCase().includes(forbidden.toLowerCase()), false, forbidden);
  }
});

test("both collector measurements use the signer toolchain and build flags", () => {
  const signerBuild = signer.jobs.build;
  const job = measure.jobs.measure;
  const compiled = signerBuild.steps.find(step => step.id === "collector-build");
  const measured = job.steps.find(step => step.id === "measure");
  assert.equal(job.if, signerBuild.if);
  assert.equal(job.steps[0].uses, signerBuild.steps[0].uses);
  assert.deepEqual(job.steps[0].with, { ref: "${{ github.sha }}", "persist-credentials": false });
  const setup = steps => steps.find(step => step.uses?.startsWith("actions/setup-go@"));
  assert.equal(setup(job.steps).uses, "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5");
  assert.deepEqual(setup(job.steps).with, setup(signerBuild.steps).with);
  assert.equal(setup(job.steps).with["go-version"], "1.26.11");
  assert.equal(setup(job.steps).with.cache, false);
  assert.equal(measured["working-directory"], "packages/agent/reference/verified-extraction");
  assert.equal(measured.env.GH_TOKEN, "${{ github.token }}");
  assert.equal(measured.env.STORE_COMPONENT, "${{ matrix.component }}");
  assert.equal(measured.env.STORE_UNSIGNED_SHA256, undefined);
  for (const key of ["GOTOOLCHAIN", "GOOS", "GOARCH", "GOAMD64", "CGO_ENABLED"]) {
    assert.equal(measured.env[key], compiled.env[key], key);
  }
  for (const command of [STORE_TAGS, STORE_TESTS, IIS_TAGS, IIS_TESTS, TESTS, BUILD]) {
    assert.ok(compiled.run.includes(command), command);
    assert.ok(measured.run.includes(command), command);
  }
  const verifyAt = measured.run.indexOf(".commit.verification.verified");
  const dropAt = measured.run.indexOf("Remove-Item Env:GH_TOKEN");
  const testAt = measured.run.indexOf(TESTS);
  const buildAt = measured.run.indexOf(BUILD);
  assert.ok(verifyAt >= 0 && verifyAt < dropAt && dropAt < testAt && testAt < buildAt);
  assert.match(measured.run, /Get-FileHash -LiteralPath \$file -Algorithm SHA256/);
  assert.match(measured.run, /"sourceSha":/);
  assert.match(measured.run, /"tags":/);
  assert.match(measured.run, /"goVersion":/);
  assert.match(measured.run, /"flags":/);
  assert.match(measured.run, /"sha256":/);
  assert.match(measured.run, /"component":/);
  assert.doesNotMatch(measured.run, /STORE_UNSIGNED_SHA256|REVIEWED_IIS_COLLECTOR_UNSIGNED_SHA256/);
  const upload = job.steps.find(step => step.uses?.startsWith("actions/upload-artifact@"));
  assert.equal(upload.with["retention-days"], 1);
  assert.equal(upload.with["if-no-files-found"], "error");
  assert.match(upload.with.path, /store-collector-measure\/$/);
  assert.match(upload.with.name, /matrix\.component/);
});

test("package and launcher pins stay recorded and are not reused as measurement inputs", () => {
  const packagePilot = yaml.load(read(".github/workflows/windows-agent-signing-pilot.yml"));
  const launcherPilot = yaml.load(read(".github/workflows/windows-agent-launcher-signing-pilot.yml"));
  const launcherScript = read("scripts/windows-signing-pilot-launcher.ps1");
  const sourceChoice = "${{ inputs.signing_route == 'calibration' && '" + CALIBRATION_SOURCE +
    "' || inputs.signing_route == 'product-acme-store' && '" + ACME_PRODUCT_SOURCE +
    "' || '" + PRODUCT_SOURCE + "' }}";
  assert.equal(packagePilot.env.PILOT_SOURCE, sourceChoice);
  assert.equal(launcherPilot.env.PILOT_SOURCE, sourceChoice);
  assert.match(packagePilot.jobs.build.if, new RegExp(CALIBRATION_SOURCE));
  assert.match(packagePilot.jobs.build.if, new RegExp(ACME_PRODUCT_SOURCE));
  assert.match(packagePilot.jobs.build.if, new RegExp(PRODUCT_SOURCE));
  assert.match(packagePilot.jobs["sign-amd64"].if, new RegExp(CALIBRATION_SOURCE));
  assert.match(packagePilot.jobs["sign-amd64"].if, new RegExp(ACME_PRODUCT_SOURCE));
  assert.match(packagePilot.jobs["sign-amd64"].if, new RegExp(PRODUCT_SOURCE));
  assert.match(launcherScript, /'product-store-publication'/);
  assert.deepEqual([...launcherScript.matchAll(/\$sourceCommit = '([a-f0-9]{40})'/g)].map(match => match[1]), [
    CALIBRATION_SOURCE, PRODUCT_SOURCE, PRODUCT_SOURCE, ACME_PRODUCT_SOURCE, PRODUCT_SOURCE,
  ]);
  assert.equal(signer.env.REVIEWED_STORE_HELPER_SOURCE, HELPER_SOURCE);
  assert.equal(signer.env.REVIEWED_IIS_PRODUCT_SOURCE, PRODUCT_SOURCE);
  assert.equal(signer.env.REVIEWED_IIS_PRODUCT_ARCHIVE_SHA256, IIS_PRODUCT_ARCHIVE);
  assert.equal(signer.env.REVIEWED_IIS_COLLECTOR_UNSIGNED_SHA256, LOCAL_IIS_SHA256);
  assert.notEqual(LOCAL_STORE_SHA256, LOCAL_IIS_SHA256);
  for (const value of [LOCAL_STORE_SHA256, LOCAL_IIS_SHA256, IIS_PRODUCT_ARCHIVE, PRODUCT_SOURCE,
    ACME_PRODUCT_SOURCE, CALIBRATION_SOURCE, HELPER_SOURCE, "ab51605894e314bb7796157cb1d816023c0456b8"]) {
    assert.equal(measureText.includes(value), false, value);
  }
});
