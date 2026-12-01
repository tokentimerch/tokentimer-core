"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createRequire } = require("node:module");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
const workflow = yaml.load(readFileSync(join(__dirname, "../.github/workflows/windows-store-collector-signing.yml"), "utf8"));

test("the Store collector signer is confined to the exact independently reviewed main commit", () => {
  assert.deepEqual(Object.keys(workflow.on), ["workflow_dispatch"]);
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
  assert.equal(compiled.env.STORE_UNSIGNED_SHA256, "${{ inputs.unsigned_sha256 }}");
  assert.match(compiled.run, /\.commit\.verification\.verified/);
  assert.match(compiled.run, /go build .* -tags reviewedrecoveryexperiment -o \$file \.\/cmd\/store-installed-observer/);
  assert.match(compiled.run, /Get-FileHash.*-cne \$env:STORE_UNSIGNED_SHA256/);
});

test("the signed archive is independently reconstructed from the single approved PE", () => {
  const { build, sign, verify } = workflow.jobs;
  const upload = job => job.steps.filter(step => step.uses?.startsWith("actions/upload-artifact@"));
  assert.equal(upload(build).length, 1);
  assert.equal(upload(build)[0].with.path, "${{ runner.temp }}/store-collector.exe");
  assert.equal(upload(sign).length, 1);
  assert.equal(upload(sign)[0].with.path, "${{ steps.bind.outputs.file }}");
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
  assert.equal(upload(verify)[0].with.name, "certops-store-collector-signed-attempt-${{ github.run_attempt }}");
  assert.deepEqual(upload(verify)[0].with.path.trim().split("\n"), [
    "${{ runner.temp }}/store-collector-verified/store-collector.exe",
    "${{ runner.temp }}/store-collector-verified/authenticode.json",
  ]);
});
