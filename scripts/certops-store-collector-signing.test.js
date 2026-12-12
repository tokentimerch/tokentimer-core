"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createRequire } = require("node:module");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
const workflow = yaml.load(readFileSync(join(__dirname, "../.github/workflows/windows-store-collector-signing.yml"), "utf8"));
const COLLECTORS = "inputs.component == 'collector' || inputs.component == 'iisCollector'";
const HELPERS = "inputs.component == 'scmController' || inputs.component == 'processWitness'";
const READERS = "inputs.component == 'securityObserver' || inputs.component == 'etwReader'";

test("the Store collector signer is confined to the exact independently reviewed main commit", () => {
  assert.deepEqual(Object.keys(workflow.on), ["workflow_dispatch"]);
  assert.deepEqual(workflow.on.workflow_dispatch.inputs.component.options, ["collector", "iisCollector", "scmController", "processWitness", "securityObserver", "etwReader"]);
  assert.equal(workflow.on.workflow_dispatch.inputs.component.default, "collector");
  assert.equal(workflow.concurrency.group, "windows-store-collector-signing-${{ github.sha }}-${{ inputs.component }}");
  assert.deepEqual(workflow.permissions, {});
  assert.deepEqual(Object.keys(workflow.jobs), ["build", "sign", "verify"]);
  const { build, sign, verify } = workflow.jobs;
  assert.equal(build.if, "github.repository == 'tokentimerch/tokentimer-core' && github.ref == 'refs/heads/main' && github.sha == inputs.reviewed_main_sha");
  assert.equal(sign.needs, "build");
  assert.equal(sign.if, undefined);
  assert.equal(sign.environment, "windows-agent-signing");
  assert.equal(verify.needs, "sign");
  assert.equal(verify.if, undefined);
  for (const [job, permissions] of [[build, { contents: "read" }], [sign, {
    contents: "read", actions: "read", "id-token": "write",
  }], [verify, { contents: "read", actions: "read" }]]) {
    assert.deepEqual(job.permissions, permissions);
    assert.match(job.steps[0].uses, /^actions\/checkout@[a-f0-9]{40}$/);
    assert.deepEqual(job.steps[0].with, { ref: "${{ github.sha }}", "persist-credentials": false });
    assert.equal(job["runs-on"], "windows-2025");
    for (const step of job.steps.filter(step => step.uses)) assert.match(step.uses, /^[\w-]+\/[\w-]+@[a-f0-9]{40}$/);
  }
  const compiled = build.steps.find(step => step.name?.startsWith("Build and check"));
  assert.equal(compiled.if, COLLECTORS);
  assert.equal(compiled.env.STORE_UNSIGNED_SHA256, "${{ inputs.unsigned_sha256 }}");
  assert.match(compiled.run, /\.commit\.verification\.verified/);
  assert.match(compiled.run, /\$tags = 'reviewedrecoveryexperiment'/);
  assert.match(compiled.run, /go build -trimpath -buildvcs=false -ldflags=-buildid= -tags \$tags -o \$file \.\/cmd\/store-installed-observer/);
  assert.match(compiled.run, /Get-FileHash.*-cne \$env:STORE_UNSIGNED_SHA256/);
});

test("the signed archive is independently reconstructed from the single approved PE", () => {
  const { build, sign, verify } = workflow.jobs;
  const upload = job => job.steps.filter(step => step.uses?.startsWith("actions/upload-artifact@"));
  assert.equal(upload(build).length, 1);
  assert.equal(upload(build)[0].with.path,
    "${{ (" + COLLECTORS + ") && format('{0}/store-collector.exe', runner.temp) || (" + READERS + ") && format('{0}/store-reader.exe', runner.temp) || format('{0}/store-helper-unsigned/', runner.temp) }}");
  assert.equal(upload(sign).length, 1);
  assert.equal(upload(sign)[0].with.path, "${{ steps.bind.outputs.artifact-path }}");
  for (const [job, previous] of [[sign, "build"], [verify, "sign"]]) {
    const downloads = job.steps.filter(step => step.uses?.startsWith("actions/download-artifact@"));
    assert.equal(downloads.length, 1);
    assert.equal(downloads[0].with["artifact-ids"], "${{ needs." + previous + ".outputs.artifact-id }}");
    assert.equal(downloads[0].with["digest-mismatch"], "error");
  }
  const bind = sign.steps.findIndex(step => step.id === "bind");
  const login = sign.steps.findIndex(step => step.uses?.startsWith("azure/login@"));
  const signing = sign.steps.findIndex(step => step.uses?.startsWith("azure/artifact-signing-action@"));
  assert.ok(bind > 0 && bind < login && login < signing);
  assert.match(sign.steps[bind].run, /Get-FileHash.*-cne \$env:STORE_UNSIGNED_SHA256/);
  assert.match(sign.steps[bind].run, /NotSigned/);
  assert.equal(sign.steps[signing].with.files, "${{ steps.bind.outputs.file }}");
  assert.equal(sign.steps[signing].with["file-digest"], "SHA256");
  assert.equal(sign.steps[signing].with["timestamp-digest"], "SHA256");
  assert.match(verify.steps[2].run, /verify-windows-store-collector\.ps1/);
  assert.equal(verify.steps[2].if, COLLECTORS);
  assert.equal(upload(verify)[0].with.name, "certops-store-${{ inputs.component }}-signed-attempt-${{ github.run_attempt }}");
  assert.equal(upload(verify)[0].with.path, "${{ runner.temp }}/store-collector-verified/");
  assert.equal(upload(verify)[0].with["retention-days"], "${{ (" + COLLECTORS + ") && 1 || 3 }}");
});

test("the helper branch retains the original unsigned build receipt through independent verification", () => {
  const { build, sign, verify } = workflow.jobs;
  const builder = build.steps.find(step => step.name?.includes("approved unsigned helper"));
  const binder = sign.steps.find(step => step.id === "bind");
  const independent = verify.steps.find(step => step.name?.includes("signed helper receipt"));
  assert.match(builder.run, /-cnotin @\('scmController','processWitness'\)/);
  assert.match(builder.run, /\.commit\.verification\.verified/);
  assert.match(workflow.env.REVIEWED_STORE_HELPER_SOURCE, /^[a-f0-9]{40}$/);
  const checkout = build.steps.find(step => step.with?.path === "reviewed-store-helper");
  assert.equal(checkout.if, HELPERS);
  assert.equal(builder.if, HELPERS);
  assert.equal(independent.if, HELPERS);
  assert.equal(checkout.with.ref, "${{ env.REVIEWED_STORE_HELPER_SOURCE }}");
  assert.equal(checkout.with["persist-credentials"], false);
  assert.match(builder.run, /build-store-calibration-helper\.ps1 -Role \$env:STORE_COMPONENT -SourceCommit \$env:REVIEWED_STORE_HELPER_SOURCE/);
  for (const step of [builder, binder, independent]) {
    assert.equal(step.env.STORE_COMPONENT, "${{ inputs.component }}");
    assert.match(step.run, /windows-store-calibration-helper-receipt\.ps1/);
  }
  assert.equal(sign.outputs["unsigned-build-sha256"], "${{ steps.bind.outputs.unsigned-build-sha256 }}");
  assert.equal(independent.env.STORE_UNSIGNED_BUILD, "${{ needs.sign.outputs.unsigned-build-sha256 }}");
  assert.equal(independent.env.STORE_SIGNED_PE, "${{ needs.sign.outputs.sha256 }}");
  const reader = build.steps.find(step => step.name?.includes("approved unsigned reader"));
  assert.equal(reader.if, READERS);
  assert.match(reader.run, /security-observer-reader/);
  assert.match(reader.run, /protected-etw-store-reader/);
  assert.match(reader.run, /go build -trimpath -buildvcs=false -ldflags=-buildid= -tags reviewedrecoveryexperiment,storequalificationcontrol -o \$file \$cmd/);
  assert.match(sign.steps.find(step => step.id === "bind").run, /store-reader\.exe/);
  assert.equal(verify.steps.find(step => step.name?.includes("signed Store reader")).if, READERS);
  assert.match(independent.run, /-UnsignedBuildSha256 \$env:STORE_UNSIGNED_BUILD/);
  assert.match(independent.run, /-PublisherLeafSha256 \$env:STORE_PUBLISHER/);
});

test("IIS signing requires the pinned variant and same-attempt producer and preserves a separate build receipt", () => {
  const { build, sign, verify } = workflow.jobs;
  const compiled = build.steps.find(step => step.id === "collector-build");
  const binder = sign.steps.find(step => step.id === "bind");
  const independent = verify.steps.find(step => step.name?.includes("exact Authenticode archive"));
  assert.equal(workflow.env.REVIEWED_IIS_COLLECTOR_UNSIGNED_SHA256,
    "eea1760cd3ec18663084e26a342328b398248d55cc4d32611900fdc6878421f4");
  assert.equal(workflow.env.REVIEWED_IIS_PRODUCT_SOURCE, "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21");
  assert.equal(workflow.env.REVIEWED_IIS_PRODUCT_ARCHIVE_SHA256,
    "9ac7761bac5b03cae029d7a96abb0df84a601d0f7078084b5d85c222c6a9dfc3");
  assert.match(compiled.run, /\$env:STORE_COMPONENT -ceq 'iisCollector'/);
  assert.match(compiled.run, /\$env:STORE_UNSIGNED_SHA256 -cne \$env:REVIEWED_IIS_COLLECTOR_UNSIGNED_SHA256/);
  assert.match(compiled.run, /\$tags = 'reviewedrecoveryexperiment,reviewediisobservation'/);
  assert.match(compiled.run, /iis-build-attempt=\$env:GITHUB_RUN_ATTEMPT/);
  assert.equal(build.outputs["iis-build-attempt"], "${{ steps.collector-build.outputs.iis-build-attempt }}");
  assert.equal(binder.env.IIS_BUILD_ATTEMPT, "${{ needs.build.outputs.iis-build-attempt }}");
  assert.match(binder.run, /\$env:IIS_BUILD_ATTEMPT -cne \$env:GITHUB_RUN_ATTEMPT/);
  assert.match(binder.run, /\$env:STORE_UNSIGNED_SHA256 -cne \$env:REVIEWED_IIS_COLLECTOR_UNSIGNED_SHA256/);
  assert.equal(sign.outputs["iis-build-attempt"], "${{ steps.bind.outputs.iis-build-attempt }}");
  assert.equal(independent.env.IIS_BUILD_ATTEMPT, "${{ needs.sign.outputs.iis-build-attempt }}");
  assert.match(independent.run, /\$env:IIS_BUILD_ATTEMPT -cne \$env:GITHUB_RUN_ATTEMPT/);
  assert.match(independent.run, /verify-windows-store-collector\.ps1[\s\S]*if \(\$env:STORE_COMPONENT -ceq 'iisCollector'\)/);
  assert.match(independent.run, /\$env:STORE_UNSIGNED_BUILD -cne \$env:REVIEWED_IIS_COLLECTOR_UNSIGNED_SHA256/);
  assert.match(independent.run, /sourceCommit = \$env:GITHUB_SHA[\s\S]*productArchiveSha256 = \$env:REVIEWED_IIS_PRODUCT_ARCHIVE_SHA256/);
  assert.match(independent.run, /signedPeSha256 = \$env:STORE_COLLECTOR_SHA256/);
  assert.match(independent.run, /iis-collector-build\.json/);
});
