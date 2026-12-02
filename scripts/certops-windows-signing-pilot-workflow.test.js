"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const { test } = require("node:test");

const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
const workflow = yaml.load(fs.readFileSync(
  path.join(__dirname, "../.github/workflows/windows-agent-signing-pilot.yml"),
  "utf8",
));
const build = workflow.jobs.build;
const sign = workflow.jobs["sign-amd64"];

test("pilot requires one exact reviewed source and protected main workflow SHA", () => {
  assert.deepEqual(workflow.permissions, {});
  assert.deepEqual(Object.keys(workflow.on), ["workflow_dispatch"]);
  assert.deepEqual(Object.keys(workflow.jobs), ["build", "sign-amd64"]);
  assert.match(workflow.env.PILOT_SOURCE, /^[a-f0-9]{40}$/);
  const context = "github.repository == 'tokentimerch/tokentimer-core' && github.ref == 'refs/heads/main' && github.sha == inputs.expected_main_sha";
  assert.equal(build.if, context + " && inputs.reviewed_source_sha == '" + workflow.env.PILOT_SOURCE + "'");
  assert.equal(sign.if, build.if);
  assert.deepEqual(build.permissions, { contents: "read" });
  assert.equal(build.environment, undefined);
  const checkout = build.steps.find(step => step.uses?.startsWith("actions/checkout@"));
  assert.deepEqual(checkout.with, { ref: "${{ env.PILOT_SOURCE }}", "persist-credentials": false });
  assert.match(build.steps[0].run, /\.commit\.verification\.verified == true/);
  const packageCommands = build.steps.find(step => step.id === "package").run;
  assert.match(packageCommands, /pack-release\.js[^\n]*--windows-store-iis-qualification/);
  assert.match(packageCommands, /windows-store-only-adcs-v1", "windows-store-iis-consumers-v1/);
  assert.match(packageCommands, /assert\.equal\(read\("qualified-capabilities\.generated\.js"\), renderGeneratedModule\(expected\)\)/);
  assert.match(packageCommands, /test "\$\(git rev-parse HEAD\)" = "\$PILOT_SOURCE"/);
  const restore = packageCommands.match(/^git restore --source="\$PILOT_SOURCE" --worktree -- \\\n  packages\/agent\/bin\/tokentimer-observed-revocation-linux-amd64 \\\n  packages\/agent\/bin\/tokentimer-observed-revocation-linux-arm64$/m);
  assert.ok(restore);
  assert.ok(packageCommands.indexOf("node packages/agent/scripts/pack-release.js") < restore.index);
  assert.ok(restore.index < packageCommands.indexOf("node scripts/verify-agent-native-package.js"));
});

test("launcher and package pilots use one exact reviewed source", () => {
  const launcher = yaml.load(fs.readFileSync(
    path.join(__dirname, "../.github/workflows/windows-agent-launcher-signing-pilot.yml"),
    "utf8",
  ));
  const sourceBuilder = fs.readFileSync(path.join(__dirname, "windows-signing-pilot-launcher.ps1"), "utf8");
  const builderPin = sourceBuilder.match(/^\$sourceCommit = '([a-f0-9]{40})'/m);
  assert.equal(launcher.env.PILOT_SOURCE, workflow.env.PILOT_SOURCE);
  assert.equal(builderPin?.[1], workflow.env.PILOT_SOURCE);
  assert.equal(launcher.env.PILOT_VERSION, workflow.env.PILOT_VERSION);
  assert.ok(["0.20.0", "0.21.0-rc.2", "0.21.0"].includes(workflow.env.PILOT_VERSION));
  for (const job of [workflow, launcher]) {
    assert.ok(Object.keys(job.on.workflow_dispatch.inputs).every(input => !input.includes("version")));
  }
  const custody = fs.readFileSync(path.join(__dirname, "windows-signing-pilot-launcher-custody.ps1"), "utf8");
  assert.match(sourceBuilder, /\$policy\.version -cne \$pilotVersion/);
  assert.match(custody, /\$receipt\.version -cne \$pilotVersion/);
  assert.match(custody, /\$receipt\.archive -cne \$packageName/);
  assert.match(build.steps.find(step => step.uses?.startsWith("actions/upload-artifact@")).with.path,
    /tokentimer-agent-\$\{\{ env\.PILOT_VERSION \}\}-windows-amd64\.tgz/);
});

test("only the protected signer handles pinned main code and the exact same-run input", () => {
  assert.equal(sign.environment, "windows-agent-signing");
  assert.deepEqual(sign.permissions, { contents: "read", "id-token": "write" });
  assert.equal(sign.needs, "build");
  assert.deepEqual(sign.steps[0].with, { ref: "${{ github.sha }}", "persist-credentials": false });
  const download = sign.steps.find(step => step.uses?.startsWith("actions/download-artifact@"));
  assert.equal(download.with["artifact-ids"], "${{ needs.build.outputs.artifact_id }}");
  assert.equal(download.with["digest-mismatch"], "error");
  assert.equal(download.with.name, undefined);
  const packageSign = sign.steps.find(step => step.uses === "./.github/actions/windows-agent-sign");
  assert.equal(packageSign.with.architecture, "amd64");
  assert.ok(sign.steps.indexOf(download) < sign.steps.indexOf(packageSign));
  const inventorySign = sign.steps.find(step => step.run?.includes("-Operation SignInventory"));
  assert.equal(inventorySign.env.PILOT_INVENTORY_SHA256, "${{ steps.inventory.outputs.sha256 }}");
  const pilotScript = fs.readFileSync(path.join(__dirname, "windows-signing-pilot.ps1"), "utf8");
  assert.match(pilotScript, /& \$dotnet \(Join-Path \$build 'InventoryCmsSigner\.dll'\) \$publisherPins\[0\]/);
  assert.match(pilotScript, /restore \.\/InventoryCmsSigner\.csproj --configfile \.\/NuGet\.Config --locked-mode/);
  assert.match(pilotScript, /Confirm-WindowsInventoryCms @cmsArguments[\s\S]*Assert-WindowsSigningChain[\s\S]*Confirm-WindowsInventoryCms @cmsArguments/);
});

test("the inventory CMS signer uses the same closed version list as the package pilot", () => {
  const pilot = fs.readFileSync(path.join(__dirname, "windows-signing-pilot.ps1"), "utf8");
  const signer = fs.readFileSync(path.join(__dirname, "windows-inventory-cms-signer/Program.cs"), "utf8");
  const pilotGate = pilot.match(/\$env:PILOT_VERSION -cnotin @\(([^)]+)\)/);
  const signerGate = signer.match(/version is not \(([^)]+)\)/);
  assert.ok(pilotGate && signerGate, "Both stages must enforce closed pilot version lists");
  const pilotVersions = [...pilotGate[1].matchAll(/'([^']+)'/g)].map(([, version]) => version);
  const signerVersions = signerGate[1].split(" or ").map((value) => JSON.parse(value));
  assert.deepEqual(signerVersions, pilotVersions);
  assert.ok(signerVersions.includes(workflow.env.PILOT_VERSION));
});

test("signed output leaves the Windows worker only as the encrypted handoff", () => {
  assert.equal(sign.env.PILOT_LAB_RECIPIENT, "${{ vars.WINDOWS_SIGNING_LAB_RECIPIENT }}");
  const uploads = sign.steps.filter(step => step.uses?.startsWith("actions/upload-artifact@"));
  assert.equal(uploads.length, 1);
  assert.equal(uploads[0], sign.steps.at(-1));
  assert.equal(uploads[0].with.path.trim(), [
    "${{ steps.stage.outputs.path }}/sealed/windows-amd64-pilot.zip.age",
    "${{ steps.stage.outputs.path }}/sealed/receipt.json",
  ].join("\n"));
  assert.equal(uploads[0].with["if-no-files-found"], "error");
  assert.equal(uploads[0].if, undefined);
  assert.match(sign.steps.at(-2).run, /-Operation Seal/);
});


test("Store preparation launcher mode stays in reviewed configuration and travels through signing custody", () => {
  const launcher = yaml.load(fs.readFileSync(
    path.join(__dirname, "../.github/workflows/windows-agent-launcher-signing-pilot.yml"), "utf8",
  ));
  assert.equal(launcher.env.PILOT_LAUNCHER_MODE, "store-calibration-publication");
  assert.ok(Object.keys(launcher.on.workflow_dispatch.inputs).every(input => !input.includes("mode")));
  assert.match(launcher.jobs.build.steps.find(step => step.id === "build").run,
    /-LauncherMode \$env:PILOT_LAUNCHER_MODE/);
  assert.deepEqual(launcher.jobs.build.permissions, { actions: "read", contents: "read" });
  assert.equal(launcher.jobs["sign-launcher"].environment, "windows-agent-signing");

  const builder = fs.readFileSync(path.join(__dirname, "windows-signing-pilot-launcher.ps1"), "utf8");
  assert.match(builder, /store_preparation_lease_windows\.go[\s\S]*-X main\.storePreparationLeaseBuild=true/);
  assert.match(builder, /-X main\.storePreparationLeaseBuild=qualification-native-publication/);
  assert.match(builder, /Invoke-OfflineGo @\('tool','nm',\$output\)/);
  const custody = fs.readFileSync(path.join(__dirname, "windows-signing-pilot-launcher-custody.ps1"), "utf8");
  assert.match(custody, /function Assert-ProducerReceipt[\s\S]*Assert-LauncherBuildMode \$receipt/);
  assert.match(custody, /'RecordBuild' \{[\s\S]*Assert-LauncherBuildMode \$receipt/);
  assert.match(custody, /'Seal' \{[\s\S]*Assert-ProducerReceipt[\s\S]*\$custody\.launcherMode = \$env:PILOT_LAUNCHER_MODE/);
});

test("Windows custody refuses a missing or substituted Store preparation build mode", {
  skip: process.platform !== "win32",
}, () => {
  const result = spawnSync("pwsh.exe", ["-NoProfile", "-NonInteractive", "-Command", [
    "$ErrorActionPreference = 'Stop'",
    "$children = $null; $errors = $null",
    "$script = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path 'scripts/windows-signing-pilot-launcher-custody.ps1').Path,[ref]$children,[ref]$errors)",
    "if($errors){throw 'Cannot parse mode guard'}",
    "$function = $script.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Assert-LauncherBuildMode' }, $true)",
    ". ([scriptblock]::Create($function.Extent.Text))",
    "$standard = [pscustomobject]@{}; $prepared = [pscustomobject]@{launcherMode='store-preparation'}; $publication = [pscustomobject]@{launcherMode='store-calibration-publication'}",
    "function Expect-Refused($receipt) { $failed=$false; try { Assert-LauncherBuildMode $receipt } catch { $failed=$true }; if(!$failed){throw 'Unexpected signing custody admission'} }",
    "$env:PILOT_LAUNCHER_MODE='standard'; Assert-LauncherBuildMode $standard; Expect-Refused $prepared; Expect-Refused $publication",
    "$env:PILOT_LAUNCHER_MODE='store-preparation'; Assert-LauncherBuildMode $prepared; Expect-Refused $standard; Expect-Refused $publication",
    "$env:PILOT_LAUNCHER_MODE='store-calibration-publication'; Assert-LauncherBuildMode $publication; Expect-Refused $standard; Expect-Refused $prepared",
    "Expect-Refused ([pscustomobject]@{launcherMode='other'})",
    "$env:PILOT_LAUNCHER_MODE='unknown'; Expect-Refused $standard",
  ].join("\n")], { cwd: path.resolve(__dirname, ".."), windowsHide: true, timeout: 15000, encoding: "utf8" });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
});
