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
const calibrationSource = "40a91d891bd0453b1dd2a26971f5a2039cb24940";
const productSource = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21";
const acmeProductSource = "ef2efc77e0fa97904f7077c3352820f9dbfb986b";
const acmeCapabilities = "eb38f7e468647683886bd4e3b4dd1fe60e2b80231545760b6a0bcb24f5a947e0";
const routes = ["calibration", "product-adcs-proof-only", "product-adcs-iis", "product-acme-store"];
const launcherRoutes = [...routes, "product-store-publication"];
const publicationMode = "${{ (inputs.signing_route == 'calibration' || inputs.signing_route == 'product-store-publication') && 'store-calibration-publication' || 'standard' }}";
const mainContext = "github.repository == 'tokentimerch/tokentimer-core' && github.ref == 'refs/heads/main' && github.sha == inputs.expected_main_sha";
const sourceChoice = "${{ inputs.signing_route == 'calibration' && '" + calibrationSource +
  "' || inputs.signing_route == 'product-acme-store' && '" + acmeProductSource + "' || '" + productSource + "' }}";
const profileChoice = "${{ inputs.signing_route == 'product-adcs-proof-only' && 'adcs-proof-only' || " +
  "inputs.signing_route == 'product-acme-store' && 'acme-store' || 'adcs-iis' }}";

test("pilot requires an exact reviewed route, matching source, and protected main workflow SHA", () => {
  assert.deepEqual(workflow.permissions, {});
  assert.deepEqual(Object.keys(workflow.on), ["workflow_dispatch"]);
  assert.deepEqual(Object.keys(workflow.jobs), ["build", "sign-amd64"]);
  assert.equal(workflow.env.PILOT_SOURCE, sourceChoice);
  assert.equal(workflow.env.PILOT_QUALIFICATION_PROFILE, profileChoice);
  assert.equal(build.if, mainContext + " && " +
    "((inputs.signing_route == 'calibration' && inputs.reviewed_source_sha == '" + calibrationSource + "') || " +
    "(inputs.signing_route == 'product-acme-store' && inputs.reviewed_source_sha == '" + acmeProductSource + "') || " +
    "((inputs.signing_route == 'product-adcs-proof-only' || inputs.signing_route == 'product-adcs-iis') && " +
    "inputs.reviewed_source_sha == '" + productSource + "'))");
  assert.equal(sign.if, build.if);
  assert.deepEqual(build.permissions, { contents: "read" });
  assert.equal(build.environment, undefined);
  const checkout = build.steps.find(step => step.uses?.startsWith("actions/checkout@"));
  assert.deepEqual(checkout.with, { ref: "${{ env.PILOT_SOURCE }}", "persist-credentials": false });
  const reviewedTooling = build.steps.find(step => step.with?.path === "reviewed-tooling");
  assert.equal(reviewedTooling.if, "env.PILOT_QUALIFICATION_PROFILE != 'adcs-iis'");
  assert.deepEqual(reviewedTooling.with, { ref: "${{ github.sha }}", path: "reviewed-tooling", "persist-credentials": false });
  assert.match(build.steps[0].run, /\.commit\.verification\.verified == true/);
  assert.match(build.steps[0].run, /case "\$PILOT_SIGNING_ROUTE" in\s+calibration\|product-adcs-proof-only\|product-adcs-iis\|product-acme-store\) ;;\s+\*\).*exit 1/);
  const packageCommands = build.steps.find(step => step.id === "package").run;
  assert.match(packageCommands, /adcs-iis\) pack_args=\(--windows-store-iis-qualification\)/);
  assert.match(packageCommands, /pack-release\.js[^\n]*"\$\{pack_args\[@\]\}"/);
  assert.match(packageCommands, /adcs-proof-only\|acme-store\)[\s\S]*test "\$\(git -C reviewed-tooling rev-parse HEAD\)" = "\$GITHUB_SHA"/);
  assert.match(packageCommands, /profile_args=\(--qualification-profile "\$PILOT_QUALIFICATION_PROFILE"\)/);
  assert.match(packageCommands, /windows-store-only-adcs-v1", "windows-store-iis-consumers-v1/);
  assert.match(packageCommands, /assert\.equal\(read\("qualified-capabilities\.generated\.js"\), renderGeneratedModule\(expected\)\)/);
  assert.match(packageCommands, /test "\$\(git rev-parse HEAD\)" = "\$PILOT_SOURCE"/);
  assert.equal(workflow.env.PILOT_ACME_STORE_CAPABILITIES_SHA256, acmeCapabilities);
  const acmePin = packageCommands.match(/if \[\[ "\$PILOT_SIGNING_ROUTE" == product-acme-store && "\$capability_pin" != "\$PILOT_ACME_STORE_CAPABILITIES_SHA256" \]\]; then[\s\S]*?exit 1\s+fi/);
  assert.ok(acmePin);
  assert.ok(acmePin.index < packageCommands.indexOf('> "$output/producer.json"'));
  const restore = packageCommands.match(/^git restore --source="\$PILOT_SOURCE" --worktree -- \\\n  packages\/agent\/bin\/tokentimer-observed-revocation-linux-amd64 \\\n  packages\/agent\/bin\/tokentimer-observed-revocation-linux-arm64$/m);
  assert.ok(restore);
  assert.ok(packageCommands.indexOf("node packages/agent/scripts/pack-release.js") < restore.index);
  assert.ok(restore.index < packageCommands.indexOf('node "$verifier" --archive'));
});

test("launcher and package pilots share the same closed source and profile routes", () => {
  const launcher = yaml.load(fs.readFileSync(
    path.join(__dirname, "../.github/workflows/windows-agent-launcher-signing-pilot.yml"),
    "utf8",
  ));
  const sourceBuilder = fs.readFileSync(path.join(__dirname, "windows-signing-pilot-launcher.ps1"), "utf8");
  const builderPin = sourceBuilder.match(/^\$sourceCommit = '([a-f0-9]{40})'/m);
  assert.equal(launcher.env.PILOT_SOURCE, workflow.env.PILOT_SOURCE);
  assert.equal(builderPin?.[1], calibrationSource);
  assert.equal(launcher.env.PILOT_VERSION, workflow.env.PILOT_VERSION);
  assert.equal(launcher.env.PILOT_QUALIFICATION_PROFILE, workflow.env.PILOT_QUALIFICATION_PROFILE);
  assert.equal(workflow.env.PILOT_VERSION, "0.21.0-rc.2");
  for (const [job, options] of [[workflow, routes], [launcher, launcherRoutes]]) {
    const inputs = job.on.workflow_dispatch.inputs;
    assert.ok(Object.keys(inputs).every(input => !/version|profile|mode/.test(input)));
    assert.deepEqual(inputs.signing_route, {
      description: inputs.signing_route.description, required: true, type: "choice", default: "calibration", options,
    });
    assert.equal(job.env.PILOT_SIGNING_ROUTE, "${{ inputs.signing_route }}");
  }
  const custody = fs.readFileSync(path.join(__dirname, "windows-signing-pilot-launcher-custody.ps1"), "utf8");
  assert.match(sourceBuilder, /\$policy\.version -cne \$pilotVersion/);
  assert.match(custody, /\$receipt\.version -cne \$pilotVersion/);
  assert.match(custody, /\$receipt\.archive -cne \$packageName/);
  assert.match(build.steps.find(step => step.uses?.startsWith("actions/upload-artifact@")).with.path,
    /windows-pilot-unsigned\/\$\{\{ steps\.package\.outputs\.archive_name \}\}/);
  assert.equal(sign.env.PILOT_QUALIFICATION_CAPABILITIES_SHA256, "${{ needs.build.outputs.qualification_capabilities_sha256 }}");
  assert.match(sourceBuilder, /\$trust\.qualifiedArchiveName = \$policy\.archive/);
  assert.match(sourceBuilder, /\$trust\.qualifiedManifestSHA256 = \$policy\.cmsSha256/);
  assert.match(custody, /Assert-PilotLauncherPackageBinding \$receipt \$selection \$policy/);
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
  assert.match(pilotScript, /Invoke-PilotPython \$archiveScript \(@\('extract'\) \+ \$archiveArgs\)[\s\S]*Assert-PilotStagedQualification/);
  assert.match(pilotScript, /'--qualification-profile', \$selection\.Profile, '--qualification-capabilities-sha256', \$capabilitiesSha/);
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
  assert.match(signer, /"adcs-proof-only" or "acme-store" when version != "0\.20\.0" => \$"-qualification-\{qualificationProfile\}"/);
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
  const sealedReceipt = fs.readFileSync(path.join(__dirname, "windows-signing-pilot.ps1"), "utf8");
  assert.match(sealedReceipt, /launcherPolicySha256 = Get-Sha \$launcherPolicy[\s\S]*launcherPolicyBase64 = \[Convert\]::ToBase64String\(\[IO\.File\]::ReadAllBytes\(\$launcherPolicy\)\)/);
  assert.match(sealedReceipt, /Package receipt exceeds the launcher custody limit/);
});


test("Store preparation launcher mode stays in reviewed configuration and travels through signing custody", () => {
  const launcher = yaml.load(fs.readFileSync(
    path.join(__dirname, "../.github/workflows/windows-agent-launcher-signing-pilot.yml"), "utf8",
  ));
  assert.equal(launcher.env.PILOT_LAUNCHER_MODE, publicationMode);
  assert.equal(launcher.jobs.build.if, mainContext + " && (" +
    launcherRoutes.map(route => "inputs.signing_route == '" + route + "'").join(" || ") + ")");
  assert.equal(launcher.jobs["sign-launcher"].if, launcher.jobs.build.if);
  assert.match(launcher.jobs.build.steps.find(step => step.id === "stage").run,
    /\$env:PILOT_SIGNING_ROUTE -cnotin @\('calibration','product-adcs-proof-only','product-adcs-iis','product-acme-store','product-store-publication'\)/);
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

test("Windows launcher policy admits only the reviewed source, profile, mode and ACME capability pin", {
  skip: process.platform !== "win32",
}, () => {
  const script = String.raw`
$ErrorActionPreference = 'Stop'
. ./scripts/windows-signing-pilot-package.ps1
$calibrationSource = '${calibrationSource}'
$productSource = '${productSource}'
$acmeProductSource = '${acmeProductSource}'
$acmeCapabilities = '${acmeCapabilities}'
$version = '0.21.0-rc.2'
$policy = [IO.Path]::GetTempFileName()
function Write-Policy([string]$Source, [string]$Profile, [string]$Capabilities = ('d' * 64)) {
    $fields = [ordered]@{
        publisherLeafSha256 = 'a' * 64
        upstreamRuntimePublisherLeafSha256 = 'b' * 64
        installerSha256 = 'c' * 64
        sourceCommit = $Source
        version = $version
        architecture = 'amd64'
        publisherNotAfterUtc = [DateTimeOffset]::UtcNow.AddHours(1).ToString('o')
        firstPartyLeaves = [ordered]@{}
    }
    foreach ($path in @('scripts/install-agent.ps1','src/acme/windows-command.ps1','src/windows-material/connector.ps1',
            'src/windows-cert-store/find-predecessor.ps1','src/windows-cert-store/inspect-pending-request.ps1',
            'src/windows-cert-store/inspect-store.ps1')) {
        $fields.firstPartyLeaves[$path] = $fields.publisherLeafSha256
    }
    foreach ($arch in @('amd64','arm64')) {
        foreach ($family in @('tokentimer-adcs-chain','tokentimer-adcs-cmc','tokentimer-agent-host','tokentimer-observed-revocation-windows')) {
            $fields.firstPartyLeaves["bin/$family-$arch.exe"] = $fields.publisherLeafSha256
        }
    }
    if ($Profile -cin @('adcs-proof-only','acme-store')) {
        $fields.qualificationProfile = $Profile
        $fields.qualificationCapabilitiesSha256 = $Capabilities
        $fields.archive = (Get-PilotPackageSelection $version $Profile).Archive
        $fields.archiveSha256 = 'e' * 64
        $fields.inventorySha256 = 'f' * 64
        $fields.cmsSha256 = '1' * 64
    }
    $fields | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath $policy -Encoding utf8NoBOM
}
function Validate-Policy {
    $sha = (Get-FileHash -LiteralPath $policy -Algorithm SHA256).Hash.ToLowerInvariant()
    & ./scripts/windows-signing-pilot-launcher.ps1 -PolicyPath $policy -ExpectedPolicySha256 $sha -ValidatePolicy
}
function Expect-Refused([scriptblock]$Check) {
    $failed = $false
    try { & $Check | Out-Null } catch { $failed = $true }
    if (!$failed) { throw 'Unexpected launcher route admission' }
}
try {
    $env:PILOT_VERSION = $version
    $env:PILOT_SIGNING_ROUTE = 'calibration'
    $env:PILOT_SOURCE = $calibrationSource
    $env:PILOT_QUALIFICATION_PROFILE = 'adcs-iis'
    $env:PILOT_LAUNCHER_MODE = 'store-calibration-publication'
    Write-Policy $calibrationSource 'adcs-iis'
    if ((Validate-Policy).sourceCommit -cne $calibrationSource) { throw 'Calibration source changed' }
    $env:PILOT_SIGNING_ROUTE = 'product-adcs-iis'
    $env:PILOT_SOURCE = $productSource
    $env:PILOT_LAUNCHER_MODE = 'standard'
    Expect-Refused { Validate-Policy }
    Write-Policy $productSource 'adcs-iis'
    if ((Validate-Policy).sourceCommit -cne $productSource) { throw 'IIS source changed' }
    $env:PILOT_LAUNCHER_MODE = 'store-calibration-publication'
    Expect-Refused { Validate-Policy }
    $env:PILOT_LAUNCHER_MODE = 'standard'
    $env:PILOT_SIGNING_ROUTE = 'product-store-publication'
    Expect-Refused { Validate-Policy }
    $env:PILOT_LAUNCHER_MODE = 'store-calibration-publication'
    if ((Validate-Policy).sourceCommit -cne $productSource) { throw 'Publication product source changed' }
    $env:PILOT_SOURCE = $calibrationSource
    Expect-Refused { Validate-Policy }
    $env:PILOT_SOURCE = $productSource
    $env:PILOT_LAUNCHER_MODE = 'standard'
    $env:PILOT_SIGNING_ROUTE = 'product-adcs-proof-only'
    Expect-Refused { Validate-Policy }
    $env:PILOT_QUALIFICATION_PROFILE = 'adcs-proof-only'
    Expect-Refused { Validate-Policy }
    Write-Policy $productSource 'adcs-proof-only'
    if ((Validate-Policy).qualificationProfile -cne 'adcs-proof-only') { throw 'Proof-only profile changed' }
    $env:PILOT_LAUNCHER_MODE = 'store-calibration-publication'
    Expect-Refused { Validate-Policy }
    $env:PILOT_LAUNCHER_MODE = 'standard'
    $env:PILOT_VERSION = '0.21.0'
    Expect-Refused { Validate-Policy }
    $env:PILOT_VERSION = $version
    $env:PILOT_SOURCE = $calibrationSource
    Expect-Refused { Validate-Policy }
    $env:PILOT_SOURCE = $productSource
    $env:PILOT_SIGNING_ROUTE = 'PRODUCT-ADCS-PROOF-ONLY'
    Expect-Refused { Validate-Policy }
    $env:PILOT_SIGNING_ROUTE = 'product-acme-store'
    Expect-Refused { Validate-Policy }
    $env:PILOT_QUALIFICATION_PROFILE = 'acme-store'
    Expect-Refused { Validate-Policy }
    Write-Policy $productSource 'acme-store' $acmeCapabilities
    Expect-Refused { Validate-Policy }
    $env:PILOT_SOURCE = $acmeProductSource
    Expect-Refused { Validate-Policy }
    Write-Policy $acmeProductSource 'acme-store'
    Expect-Refused { Validate-Policy }
    Write-Policy $acmeProductSource 'acme-store' $acmeCapabilities
    $approved = Validate-Policy
    if ($approved.qualificationProfile -cne 'acme-store' -or $approved.qualificationCapabilitiesSha256 -cne $acmeCapabilities) {
        throw 'ACME profile or capability pin changed'
    }
    $env:PILOT_LAUNCHER_MODE = 'store-calibration-publication'
    Expect-Refused { Validate-Policy }
    $env:PILOT_LAUNCHER_MODE = 'standard'
    $env:PILOT_SOURCE = $calibrationSource
    Expect-Refused { Validate-Policy }
    $env:PILOT_SOURCE = $productSource
    Expect-Refused { Validate-Policy }
    $env:PILOT_SOURCE = $acmeProductSource
    $env:PILOT_VERSION = '0.21.0'
    Expect-Refused { Validate-Policy }
    $env:PILOT_VERSION = $version
    $env:PILOT_SIGNING_ROUTE = 'PRODUCT-ACME-STORE'
    Expect-Refused { Validate-Policy }
    $env:PILOT_SIGNING_ROUTE = 'acme-store'
    Expect-Refused { Validate-Policy }
} finally {
    Remove-Item -LiteralPath $policy
}
`;
  const result = spawnSync("pwsh.exe", ["-NoProfile", "-NonInteractive", "-Command", script],
    { cwd: path.resolve(__dirname, ".."), windowsHide: true, timeout: 15000, encoding: "utf8" });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
});

test("Windows pilot custody refuses foreign opt-in receipts and preserves the historical archive", {
  skip: process.platform !== "win32",
}, () => {
  const script = String.raw`
$ErrorActionPreference = 'Stop'
. ./scripts/windows-signing-pilot-package.ps1
function Expect-Refused([scriptblock]$Check) {
    $failed = $false
    try { & $Check } catch { $failed = $true }
    if (!$failed) { throw 'Unexpected qualification custody admission' }
}
$version = '0.21.0-rc.2'
$legacy = Get-PilotPackageSelection $version 'adcs-iis'
if ($legacy.OptIn -or $legacy.Archive -cne "tokentimer-agent-$version-windows-amd64.tgz") { throw 'Historical stem changed' }
Assert-PilotQualificationReceipt @{} $legacy ''
Expect-Refused { Get-PilotPackageSelection '0.20.0' 'acme-store' }
Expect-Refused { Get-PilotPackageSelection $version 'ACME-STORE' }
Expect-Refused { Get-PilotPackageSelection $version 'other' }
foreach ($profile in @('adcs-proof-only','acme-store')) {
    $selection = Get-PilotPackageSelection $version $profile
    if (!$selection.OptIn -or $selection.Archive -cne "tokentimer-agent-$version-windows-amd64-qualification-$profile.tgz") {
        throw 'Wrong exact profile stem'
    }
    $policy = @{
        qualificationProfile = $profile
        qualificationCapabilitiesSha256 = 'a' * 64
        archive = $selection.Archive
        archiveSha256 = 'b' * 64
        inventorySha256 = 'c' * 64
        cmsSha256 = 'd' * 64
    }
    Assert-PilotLauncherPackageBinding $policy.Clone() $selection $policy
    Expect-Refused { Assert-PilotLauncherPackageBinding @{} $selection $policy }
    Expect-Refused { Assert-PilotLauncherPackageBinding $policy.Clone() $legacy $policy }
    $forged = $policy.Clone()
    $forged.qualificationProfile = if ($profile -ceq 'acme-store') { 'adcs-proof-only' } else { 'acme-store' }
    Expect-Refused { Assert-PilotLauncherPackageBinding $forged $selection $policy }
    foreach ($field in @('qualificationCapabilitiesSha256','archive','archiveSha256','inventorySha256','cmsSha256')) {
        $forged = $policy.Clone()
        $forged[$field] = 'e' * 64
        Expect-Refused { Assert-PilotLauncherPackageBinding $forged $selection $policy }
    }
}
`;
  const result = spawnSync("pwsh.exe", ["-NoProfile", "-NonInteractive", "-Command", script],
    { cwd: path.resolve(__dirname, ".."), windowsHide: true, timeout: 15000, encoding: "utf8" });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
});

test("launcher source verification accepts the current GitHub commit signing key", () => {
  const fingerprint = "968479A1AFF927E37D1A566BB5690EEEBB952194";
  const launcher = fs.readFileSync(path.join(__dirname, "windows-signing-pilot-launcher.ps1"), "utf8");
  const keyPath = path.join(__dirname, "github-commit-signing.asc");
  assert.match(launcher, /gpg --batch --import \$githubKey[\s\S]*'VALIDSIG ' \+ \$expectedFingerprint \+ '\\b'/);
  assert.match(launcher, new RegExp(fingerprint));
  assert.equal(fs.readFileSync(keyPath, "utf8").includes("PRIVATE KEY"), false);
  const shown = spawnSync("gpg", ["--show-keys", "--with-colons", keyPath], { encoding: "utf8" });
  assert.equal(shown.status, 0, shown.stderr);
  assert.match(shown.stdout, new RegExp("^fpr:::::::::" + fingerprint + ":$", "m"));
});
