'use strict';
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { createHash, X509Certificate } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const infra = path.resolve(__dirname, '../infra/certops-adcs');
const guard = path.join(infra, 'store-noiis-prepare-guard.ps1');
const platformFile = 'store-noiis-platforms.json';
const platforms = require('../infra/certops-adcs/store-noiis-platforms.json');
const files = ['provision-lab.ps1', 'store-noiis-prepare-guard.ps1', 'store-noiis-clean-member.ps1', 'store-noiis-registration.ps1'];
const controllerPins = require('../infra/certops-adcs/store-noiis-controller-pins.json');
const calibrationSource = '40a91d891bd0453b1dd2a26971f5a2039cb24940';
const checkpointSource = '12f570fdc8fc617c821a422ae0e189f916ba46c2';
const supersededSource = '15afd51dcc6386f19635094723c5c1c526823d82';
const uuid = '11111111-1111-1111-1111-111111111111';
const provision = '22222222-2222-2222-2222-222222222222';
const cleanup = '33333333-3333-3333-3333-333333333333';
const env = {
  GITHUB_ACTIONS: 'true',
  GITHUB_REPOSITORY: 'tokentimerch/tokentimer-core',
  GITHUB_WORKFLOW_REF: 'tokentimerch/tokentimer-core/.github/workflows/certops-adcs-store-noiis-prepare.yml@refs/heads/main',
  GITHUB_REF: 'refs/heads/main',
  GITHUB_EVENT_NAME: 'workflow_dispatch',
  GITHUB_SHA: 'a'.repeat(40),
  GITHUB_RUN_ID: '1234',
  GITHUB_RUN_ATTEMPT: '2',
  STORE_WINDOWS_VERSION: '2022',
  AZURE_SUBSCRIPTION_ID: uuid,
  AZURE_CLIENT_ID: provision,
};
const sha256 = (text) => createHash('sha256').update(text).digest('hex');
const fixtureRoot = process.env.TT_STORE_TEST_TEMP_ROOT ?? os.tmpdir();
const ps = (text, values = {}, cwd) => {
  const setup = cwd ? "Set-Location -LiteralPath $env:TT_FIXTURE_CWD\n" : "";
  // Assert the exception text, which PowerShell's console renderer can truncate.
  const script = `
    $ErrorActionPreference = 'Stop'
    try {
      ${setup}${text}
    } catch {
      [Console]::Error.WriteLine($_.Exception.Message)
      exit 1
    }
  `;
  return spawnSync('pwsh', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(script, 'utf16le').toString('base64')],
  { env: { ...process.env, ...env, ...values, TT_FIXTURE_CWD: cwd }, encoding: 'utf8', timeout: 60000 });
};

function fixture(options = {}) {
  const now = Date.now();
  const receipt = Object.assign({
    schema: 'certops-adcs-store-registration-v2',
    windowsVersion: '2022',
    language: 'en-US',
    resourceGroup: 'tt-certops-1234-2',
    subscriptionSha256: sha256(uuid),
    location: 'swedencentral',
    workflowCommit: env.GITHUB_SHA,
    runId: '1234',
    runAttempt: '2',
    mediaSourceCommit: 'b'.repeat(40),
    mediaReceiptSha256: 'c'.repeat(64),
    registrationNonce: 'd'.repeat(64),
    createdAt: new Date(now - 120000).toISOString(),
    expiresAt: new Date(now + (238 * 60000)).toISOString(),
    observedAt: new Date(now - 30000).toISOString(),
    cleanupClientSha256: sha256(cleanup),
    provisionClientSha256: sha256(provision),
    workflowOwnedGroupVerified: true,
    independentExpiryVerified: true,
    janitorRunId: '6789',
    janitorCommit: 'f'.repeat(40),
  }, options.receipt);
  const group = {
    id: '/subscriptions/' + uuid + '/resourceGroups/tt-certops-1234-2',
    name: 'tt-certops-1234-2',
    location: 'swedencentral',
    properties: { provisioningState: 'Succeeded' },
    tags: {
      purpose: 'certops-adcs-qualification',
      candidateSha: env.GITHUB_SHA,
      createdAt: receipt.createdAt,
      expiresAt: receipt.expiresAt,
      storePrepareRun: '1234',
      storePrepareAttempt: '2',
      storePrepareNonce: receipt.registrationNonce,
      ...options.tags,
    },
    ...options.group,
  };
  return { receipt, group, members: options.members ?? [], deployments: options.deployments ?? [] };
}

function removeFixture(directory) {
  const relative = path.relative(fs.realpathSync.native(fixtureRoot), fs.realpathSync.native(directory));
  assert.match(relative, /^tt-store-(?:bootstrap|registration|prepare)-test-[a-zA-Z0-9_-]+$/);
  fs.rmSync(directory, { recursive: true, force: true });
}
function exercise(options = {}) {
  const { receipt, group, members, deployments } = fixture(options);
  const temp = fs.mkdtempSync(path.join(fixtureRoot, 'tt-store-bootstrap-test-'));
  const file = path.join(temp, 'pinned-receipt.json');
  const bytes = JSON.stringify(receipt);
  fs.writeFileSync(file, bytes);
  try {
    const values = {
      TT_GUARD: guard, TT_FILE: file,
      TT_SHA: options.digest ?? createHash('sha256').update(bytes).digest('hex'),
      TT_GROUP: JSON.stringify(group),
      TT_MEMBERS: JSON.stringify(members),
      TT_DEPLOYMENTS: JSON.stringify(deployments),
      ...options.env,
    };
    return ps(String.raw`
      . $env:TT_GUARD
      function az {
        $global:LASTEXITCODE = 0
        switch ("$($args[0]) $($args[1]) $(if($args[0] -eq 'deployment'){$args[2]})".Trim()){
          'account show' { return $env:AZURE_SUBSCRIPTION_ID }
          'group show' { return $env:TT_GROUP }
          'resource list' { return $env:TT_MEMBERS }
          'deployment group list' { return $env:TT_DEPLOYMENTS }
          default { throw "Unexpected Azure call in offline receipt validation" }
        }
      }
      $r = Read-CertOpsStoreRegistration -Path $env:TT_FILE -ExpectedSha256 $env:TT_SHA -ResourceGroup 'tt-certops-1234-2' -Location 'swedencentral' -WindowsVersion $env:STORE_WINDOWS_VERSION
      Assert-CertOpsStoreRegistrationScope -Registration $r
      Write-Output 'ready-for-provision-only'
    `, values);
  } finally {
    removeFixture(temp);
  }
}

function passed(result) {
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), 'ready-for-provision-only');
}

function refused(options, message) {
  const result = exercise(options);
  assert.ifError(result.error);
  assert.notEqual(result.status, 0, result.stdout);
  assert.match(result.stderr, message);
}

test('all preparation PowerShell sources parse', () => {
  for (const name of files) {
    const result = ps(`
      $tokens = $null
      $errors = $null
      $null = [Management.Automation.Language.Parser]::ParseFile($env:TT_FILE, [ref]$tokens, [ref]$errors)
      if($errors.Count){throw ($errors.Message -join '; ')}
    `, { TT_FILE: path.join(infra, name) });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
  }
});

test('fresh exact independent registration and empty Azure group pass the pre-deployment readback', () => {
  passed(exercise());
});

test('old or foreign workflow, altered digest and different run fail before deployment', () => {
  refused({ env: { GITHUB_WORKFLOW_REF: env.GITHUB_WORKFLOW_REF.replace('/main', '/old') } }, /Protected Store preparation/);
  refused({ digest: 'e'.repeat(64) }, /receipt digest mismatch/);
  refused({ receipt: { runAttempt: '1' } }, /not bound to this exact owned run/);
});

test('the registered platform must match the dispatcher selection before any VM deployment', () => {
  for (const windowsVersion of ['2019', '2022', '2025']) {
    passed(exercise({ receipt: { windowsVersion }, env: { STORE_WINDOWS_VERSION: windowsVersion } }));
  }
  refused({ receipt: { windowsVersion: '2019' } }, /registration platform differs/);
  refused({ receipt: { windowsVersion: 2022 } }, /registration platform differs/);
  refused({ receipt: { language: 'de-DE' } }, /registration platform differs/);
  refused({ env: { STORE_WINDOWS_VERSION: '2026' } }, /Supported Store member versions/);
});

test('requires a distinct cleanup principal and proof of its expiry and workflow ownership', () => {
  refused({ receipt: { cleanupClientSha256: sha256(provision) } }, /independent cleanup/);
  refused({ receipt: { independentExpiryVerified: 'true' } }, /independent cleanup/);
  refused({ receipt: { workflowOwnedGroupVerified: false } }, /independent cleanup/);
});

test('rejects expired, stale and extended registrations', () => {
  refused({ receipt: {
    createdAt: '2026-11-16T11:00:00.000Z', observedAt: '2026-11-16T11:00:01.000Z',
    expiresAt: '2026-11-16T15:00:00.000Z',
  } }, /fresh independent readback/);
  refused({ receipt: { observedAt: new Date(Date.now() - 180000).toISOString() } }, /fresh independent readback/);
  refused({ receipt: { expiresAt: new Date(Date.now() + 5 * 3600000).toISOString() } }, /approved lease/);
});

test('rejects a foreign group, modified ownership or deployment/resource preexistence', () => {
  refused({ group: { id: '/subscriptions/foreign/resourceGroups/tt-certops-1234-2' } }, /exact registered/);
  refused({ tags: { storePrepareNonce: 'e'.repeat(64) } }, /owner or expiry changed/);
  refused({ members: ['/foreign/child'] }, /empty before the first deployment/);
  refused({ deployments: ['/foreign/deployment'] }, /empty before the first deployment/);
});

test('default Store preparation stops before templates and every Store mode stops before trust or agent activation', () => {
  const source = fs.readFileSync(path.join(infra, files[0]), 'utf8');
  assert.match(source, /\$StoreNoIisPrepare='0'/);
  assert.match(source, /if\(-not \$storeRegistration\)\{\s*\$existing = az group exists/);
  assert.ok(source.indexOf('Assert-CertOpsStoreRegistrationScope') < source.indexOf('az deployment group create'));
  const start = source.indexOf("  if($storeRegistration){\n    $originalVmId = Read-CertOpsStoreMemberVmId");
  const stop = source.indexOf('\n  $templateStagePath=', start);
  assert.ok(start > 0 && stop > start);
  const prepare = source.slice(start, stop);
  assert.match(prepare, /'IisMode=absent'/);
  assert.match(prepare, /'store-noiis-clean-member\.ps1'/);
  assert.match(prepare, /'store-noiis-infrastructure-prepared'\s+return/);
  assert.doesNotMatch(prepare, /domain-verify|windows-tools|Start-ControlPlane|service|install/i);
  assert.match(source.slice(stop), /Start-ControlPlane\s+if\(\$storeRegistration\)\{[\s\S]*?'store-noiis-recovery-infrastructure-prepared'\s+return\s+\}/);
  assert.match(source.slice(stop), /Invoke-Stage 'windows-agent'.*'domain-member\.ps1'.*DomainPassword=\$password"\)/);
  const probes = fs.readFileSync(path.join(infra, files[2]), 'utf8');
  assert.match(probes, /20348/);
  assert.match(probes, /S-1-5-18/);
  assert.match(probes, /Get-WindowsFeature -Name Web-Server/);
  assert.match(probes, /Get-CimInstance Win32_Service/);
  assert.match(probes, /certutil\.exe.*-ping/);
  assert.doesNotMatch(probes, /-addstore|Start-Service|Set-Item|Install-WindowsFeature|New-Service/);
});

function simulateRegistration(mode, options = {}) {
  const temp = fs.mkdtempSync(path.join(fixtureRoot, 'tt-store-registration-test-'));
  const { receipt, group } = fixture({ receipt: options.receipt });
  const { observedAt, cleanupClientSha256, workflowOwnedGroupVerified, independentExpiryVerified, janitorRunId, janitorCommit, ...registered } = receipt;
  const output = path.join(temp, 'outputs.txt');
  const trace = path.join(temp, 'trace.txt');
  const manualRun = {
    id: 9876, workflow_id: 46, path: '.github/workflows/certops-adcs-lab-janitor.yml',
    event: 'workflow_dispatch', head_sha: env.GITHUB_SHA, head_branch: 'main',
    head_repo: 'tokentimerch/tokentimer-core', status: 'completed', conclusion: 'success',
    run_attempt: 2, ...options.manualRun,
  };
  const cleanupJob = {
    name: 'cleanup', head_sha: env.GITHUB_SHA, status: 'completed', conclusion: 'success',
    completed_at: new Date(Date.now() - 30000).toISOString(),
    steps: ['Authenticate isolated lab subscription with OIDC', 'Remove only expired owned qualification groups']
      .map((name) => ({ name, status: 'completed', conclusion: 'success' })),
    ...options.cleanupJob,
  };
  for (const file of [files[1], files[3], platformFile, 'store-noiis-controller-pins.json'])
    fs.copyFileSync(path.join(infra, file), path.join(temp, file));
  fs.writeFileSync(path.join(temp, 'assert-lab-capacity.ps1'), '');
  fs.writeFileSync(path.join(temp, 'arm-operation.ps1'), String.raw`
      function Invoke-CertOpsArmRequest {
        param($Uri,$Method,$Body,$SubscriptionId,$RefreshAuthentication)
        Add-Content -LiteralPath $env:TT_TRACE -Value 'ARM PUT'
        if($Method -cne 'PUT' -or $Uri.AbsolutePath -cnotmatch '/resourceGroups/tt-certops-1234-2$'){
          throw 'Unexpected ARM request'
        }
        if($env:TT_LOST_REPLY -eq 'true'){throw 'mock lost reply'}
        $body = $Body | ConvertFrom-Json -DateKind String
        if($body.tags.purpose -cne 'certops-adcs-store-registration-pending'){throw 'Cleanup tagged before empty readback'}
        $global:registered.tags = $body.tags
        return @{StatusCode=([int]$env:TT_ARM_STATUS)}
      }
  `);
  try {
    const result = ps(String.raw`
      $ErrorActionPreference='Stop'
      $global:registered = $env:TT_GROUP | ConvertFrom-Json -DateKind String
      $global:janitorReplyIndex = 0
      function Start-Sleep {
        param($Seconds)
        Add-Content -LiteralPath $env:TT_TRACE -Value "wait $Seconds"
      }
      function git {
        $global:LASTEXITCODE = 0
        if(($args -join ' ') -cne 'rev-parse HEAD'){throw 'Unexpected git operation'}
        return $env:GITHUB_SHA
      }
      function gh {
        $global:LASTEXITCODE = 0
        switch -Regex ($args[1]){
          '/commits/[a-f0-9]{40}$' {
            return @{sha=($args[1] -split '/')[-1];verified=$true}|ConvertTo-Json -Compress
          }
          '/actions/workflows/certops-adcs-lab-janitor\.yml$' {
            return @{id=46;state=$env:TT_JANITOR_STATE}|ConvertTo-Json -Compress
          }
          '/actions/runs/9876$' { return $env:TT_MANUAL_RUN }
          '/actions/runs/9876/attempts/2/jobs$' {
            if($env:TT_MANUAL_ATTEMPT_ERRORS){
              $errors = $env:TT_MANUAL_ATTEMPT_ERRORS -split ','
              if($global:janitorReplyIndex -lt $errors.Count){
                $status = $errors[$global:janitorReplyIndex]
                $global:janitorReplyIndex++
                Add-Content -LiteralPath $env:TT_TRACE -Value "janitor read $status"
                if($status -ceq 'empty'){
                  $projection = $env:TT_MANUAL_ATTEMPT | ConvertFrom-Json -AsHashtable
                  $projection.jobs[0].steps = @()
                  return $projection | ConvertTo-Json -Depth 8 -Compress
                }
                $global:LASTEXITCODE = 1
                return "gh: Server Error (HTTP $status)"
              }
              Add-Content -LiteralPath $env:TT_TRACE -Value 'janitor read success'
            }
            return $env:TT_MANUAL_ATTEMPT
          }
          '/runs\?' {
            return @{id=6789;head_sha=('f'*40);event='schedule';status='completed';conclusion='success';head_branch='main';
              updated_at=[DateTimeOffset]::UtcNow.AddMinutes(-5).ToString('o')}|ConvertTo-Json -Compress
          }
          default { throw 'Unexpected GitHub operation' }
        }
      }
      function az {
        $global:LASTEXITCODE = 0
        $call = "$($args[0]) $($args[1])"
        Add-Content -LiteralPath $env:TT_TRACE -Value $call
        switch ($call){
          'account show' { return $env:AZURE_SUBSCRIPTION_ID }
          'group exists' { return 'false' }
          'resource list' { return $env:TT_MEMBERS }
          'deployment group' { return '[]' }
          'tag update' { $global:registered.tags.purpose = 'certops-adcs-qualification' }
          'group show' { return $global:registered | ConvertTo-Json -Depth 5 -Compress }
          default { throw 'Unexpected Azure operation' }
        }
      }
      & $env:TT_SCRIPT -Mode $env:TT_MODE
    `, {
      TT_SCRIPT: path.join(temp, files[3]), TT_MODE: mode, TT_TRACE: trace,
      TT_GROUP: JSON.stringify(group), TT_LOST_REPLY: String(options.lost ?? false),
      TT_ARM_STATUS: String(options.armStatus ?? 201), TT_MEMBERS: JSON.stringify(options.members ?? []),
      TT_JANITOR_STATE: options.janitor ?? 'active',
      TT_MANUAL_RUN: JSON.stringify(manualRun),
      TT_MANUAL_ATTEMPT: JSON.stringify({ total_count: 1, jobs: [cleanupJob] }),
      TT_MANUAL_ATTEMPT_ERRORS: (options.manualAttemptErrors ?? []).join(','),
      STORE_MANUAL_JANITOR_RUN_ID: options.manualRunId ?? '',
      STORE_GROUP: receipt.resourceGroup, STORE_LOCATION: receipt.location,
      STORE_EXPECTED_SHA: env.GITHUB_SHA, STORE_MEDIA_SOURCE: receipt.mediaSourceCommit,
      STORE_MEDIA_RECEIPT_SHA: receipt.mediaReceiptSha256, STORE_REGISTRATION: JSON.stringify(registered),
      GITHUB_OUTPUT: output, AZURE_CLIENT_ID: mode === 'verify' ? cleanup : provision,
    }, temp);
    return {
      result,
      trace: fs.existsSync(trace) ? fs.readFileSync(trace, 'utf8').trim().split(/\r?\n/) : [],
      output: fs.existsSync(output) ? fs.readFileSync(output, 'utf8').trim().split(/\r?\n/) : [],
    };
  } finally {
    removeFixture(temp);
  }
}

test('provision identity registers only an empty group and fails closed on a lost reply', () => {
  const good = simulateRegistration('register');
  assert.equal(good.result.status, 0, good.result.stderr);
  assert.deepEqual(good.trace, ['account show','group exists','ARM PUT','account show','group show','resource list','deployment group','tag update','group show']);
  const r = JSON.parse(good.output[0].slice('registration='.length));
  assert.equal(Date.parse(r.expiresAt) - Date.parse(r.createdAt), 4 * 3600000);
  assert.match(r.registrationNonce, /^[a-f0-9]{64}$/);
  const lost = simulateRegistration('register', { lost: true });
  assert.notEqual(lost.result.status, 0);
  assert.match(lost.result.stderr, /failed or is uncertain; do not retry/);
  assert.deepEqual(lost.trace, ['account show','group exists','ARM PUT']);
  assert.deepEqual(lost.output, []);
  const collision = simulateRegistration('register', { armStatus: 200 });
  assert.notEqual(collision.result.status, 0);
  assert.match(collision.result.stderr, /not newly created/);
  assert.deepEqual(collision.trace, lost.trace);
  assert.deepEqual(collision.output, []);
  const occupied = simulateRegistration('register', { members: ['/foreign/child'] });
  assert.notEqual(occupied.result.status, 0);
  assert.match(occupied.result.stderr, /empty before the first deployment/);
  assert.doesNotMatch(occupied.trace.join('\n'), /tag update/);
  assert.deepEqual(occupied.output, []);
});

test('independent cleanup identity reads only group expiry and pins the exact receipt', () => {
  const good = simulateRegistration('verify');
  assert.equal(good.result.status, 0, good.result.stderr);
  assert.deepEqual(good.trace, ['account show','group show']);
  const encoded = good.output[0].slice('receipt='.length);
  assert.equal(good.output[1], 'receipt_sha256=' + sha256(encoded));
  const r = JSON.parse(encoded);
  assert.equal(r.cleanupClientSha256, sha256(cleanup));
  assert.equal(r.independentExpiryVerified, true);
  assert.equal(r.janitorRunId, '6789');
  assert.equal(r.janitorCommit, 'f'.repeat(40));
  const disabled = simulateRegistration('verify', { janitor: 'disabled_manually' });
  assert.notEqual(disabled.result.status, 0);
  assert.match(disabled.result.stderr, /janitor is not active/);
  assert.deepEqual(disabled.trace, ['account show']);
  assert.deepEqual(disabled.output, []);
});

test('eight-hour origin is admitted only for the exact pinned Store calibration media', () => {
  const media = { mediaSourceCommit: calibrationSource,
    mediaReceiptSha256: controllerPins[calibrationSource].calibrationMediaReceiptSha256 };
  const registered = simulateRegistration('register', { receipt: media });
  assert.equal(registered.result.status, 0, registered.result.stderr);
  const lease = JSON.parse(registered.output[0].slice('registration='.length));
  assert.equal(Date.parse(lease.expiresAt) - Date.parse(lease.createdAt), 8 * 3600000);
  const original = { ...media, createdAt: lease.createdAt, expiresAt: lease.expiresAt,
    observedAt: new Date().toISOString() };
  passed(exercise({ receipt: original }));
  refused({ receipt: { ...original, mediaReceiptSha256: 'c'.repeat(64) } }, /approved lease/);
  refused({ receipt: { ...original, mediaSourceCommit: checkpointSource } }, /approved lease/);
  refused({ receipt: { ...original, expiresAt: new Date(Date.parse(lease.expiresAt) + 1000).toISOString() } }, /approved lease/);
});

test('the exact fresh manual janitor attempt yields the same independently pinned registration', () => {
  const { result, trace, output } = simulateRegistration('verify', { manualRunId: '9876' });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(trace, ['account show', 'group show']);
  const encoded = output[0].slice('receipt='.length);
  assert.equal(output[1], 'receipt_sha256=' + sha256(encoded));
  const receipt = JSON.parse(encoded);
  assert.equal(receipt.janitorRunId, '9876');
  assert.equal(receipt.janitorCommit, env.GITHUB_SHA);
  assert.equal(receipt.cleanupClientSha256, sha256(cleanup));
});

test('the exact manual janitor attempt retries transient GitHub failures with a bounded delay', () => {
  const retry = simulateRegistration('verify', { manualRunId: '9876', manualAttemptErrors: [502, 503] });
  assert.equal(retry.result.status, 0, retry.result.stderr);
  assert.deepEqual(retry.trace, ['account show', 'janitor read 502', 'wait 1', 'janitor read 503', 'wait 2',
    'janitor read success', 'group show']);
  assert.equal(JSON.parse(retry.output[0].slice('receipt='.length)).janitorRunId, '9876');

  const delayedSteps = simulateRegistration('verify', { manualRunId: '9876', manualAttemptErrors: ['empty'] });
  assert.equal(delayedSteps.result.status, 0, delayedSteps.result.stderr);
  assert.deepEqual(delayedSteps.trace, ['account show', 'janitor read empty', 'wait 1', 'janitor read success', 'group show']);

  for (const [failed, expected] of [
    [[502, 502, 502, 502], ['janitor read 502', 'wait 1', 'janitor read 502', 'wait 2',
      'janitor read 502', 'wait 4', 'janitor read 502']],
    [[403], ['janitor read 403']],
  ]) {
    const refused = simulateRegistration('verify', { manualRunId: '9876', manualAttemptErrors: failed });
    assert.notEqual(refused.result.status, 0);
    assert.match(refused.result.stderr, /Could not read the selected manual expiry janitor attempt/);
    assert.deepEqual(refused.trace, ['account show', ...expected]);
    assert.deepEqual(refused.output, []);
  }
});

test('manual janitor proof fails closed for foreign, stale, skipped or malformed evidence', () => {
  const cases = [
    [{ manualRunId: '../9876' }, /exact manual expiry janitor run ID/],
    [{ manualRun: { workflow_id: 47 } }, /exact reviewed main commit/],
    [{ manualRun: { path: '.github/workflows/other.yml' } }, /exact reviewed main commit/],
    [{ manualRun: { head_repo: 'other/tokentimer-core' } }, /exact reviewed main commit/],
    [{ manualRun: { head_branch: 'dev' } }, /exact reviewed main commit/],
    [{ manualRun: { head_sha: 'f'.repeat(40) } }, /exact reviewed main commit/],
    [{ manualRun: { conclusion: 'failure' } }, /exact reviewed main commit/],
    [{ cleanupJob: { conclusion: 'skipped' } }, /cleanup job did not succeed/],
    [{ cleanupJob: { completed_at: new Date(Date.now() - 91 * 60000).toISOString() } }, /within the last 90 minutes/],
    [{ cleanupJob: { steps: [] } }, /authentication or cleanup step did not succeed/],
  ];
  for (const [options, expected] of cases) {
    const { result, trace, output } = simulateRegistration('verify', { manualRunId: '9876', ...options });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, expected);
    const waits = options.cleanupJob?.steps?.length === 0 ? ['wait 1', 'wait 2', 'wait 4'] : [];
    assert.deepEqual(trace, ['account show', ...waits]);
    assert.deepEqual(output, []);
  }
});

test('protected workflow requires independent proof before any VM path and keeps failed cleanup separate', () => {
  const wf = fs.readFileSync(path.join(__dirname,
    '../.github/workflows/certops-adcs-store-noiis-prepare.yml'), 'utf8');
  const [, register, verify, prepare, cleanup] = wf.split(/\n  (?:register|verify|prepare|cleanup-failed):\n/);
  assert.match(register, /github\.ref == 'refs\/heads\/main'/);
  assert.match(register, /environment: certops-adcs-lab/);
  assert.match(register, /store-noiis-registration\.ps1 -Mode register/);
  assert.doesNotMatch(register, /provision-lab\.ps1/);
  assert.match(verify, /needs: register/);
  assert.match(verify, /environment: certops-adcs-cleanup/);
  assert.match(verify, /STORE_MANUAL_JANITOR_RUN_ID: \$\{\{ inputs\.manual_janitor_run_id \}\}/);
  assert.doesNotMatch(prepare, /STORE_MANUAL_JANITOR_RUN_ID/);
  assert.match(verify, /store-noiis-registration\.ps1 -Mode verify/);
  assert.doesNotMatch(verify, /provision-lab\.ps1/);
  assert.match(prepare, /needs: \[register, verify\]/);
  assert.match(prepare, /needs\.verify\.outputs\.receipt_sha256/);
  assert.match(wf, /options: \['2019', '2022', '2025'\]/);
  assert.match(wf, /STORE_WINDOWS_VERSION: \$\{\{ inputs\.windows_version \}\}/);
  assert.match(prepare, /provision-lab\.ps1 .* -WindowsVersion \$env:STORE_WINDOWS_VERSION .* -StoreNoIisPrepare 1/);
  assert.doesNotMatch(prepare, /provision-lab\.ps1 .* -Hours /);
  assert.match(cleanup, /if: always\(\) && needs\.verify\.result == 'success' && needs\.prepare\.result != 'success' && needs\.prepare\.outputs\.cleanup_activation != ''/);
  assert.match(cleanup, /path: qualification-results\/enterprise-adcs-cleanup\.json/);
  assert.match(verify, /qualification-results\/store-noiis-registration\.sha256/);
  assert.match(cleanup, /environment: certops-adcs-cleanup/);
  assert.match(cleanup, /store-noiis-registration\.ps1 -Mode remove/);
});

function simulatePreparation(preexistingDeployment, replaceMember = false, {
  recoveryInfra = false, missingFinalReceipt = false, mediaSource = 'b'.repeat(40),
  controllerReceipt = 'valid', controllerFailure = '', controllerOverrides = {},
  calibrationMode = '', acmeMode = '', admittedMode = false,
  windowsVersion = '2022', registeredVersion = windowsVersion, guestOverrides = {},
} = {}) {
  const temp = fs.mkdtempSync(path.join(fixtureRoot, 'tt-store-prepare-test-'));
  const { receipt, group } = fixture({ receipt: { mediaSourceCommit: mediaSource, windowsVersion: registeredVersion } });
  const file = path.join(temp, 'registration.json');
  const trace = path.join(temp, 'trace.txt');
  const output = path.join(temp, 'activation.txt');
  const memberId = '44444444-4444-4444-4444-444444444444';
  const guest = JSON.stringify({scope:'store-noiis-clean-member-readiness',windowsBuild:platforms.builds[windowsVersion],
    language:'en-US',architecture:'x64',localSystem:true,ownedDomain:true,iisAbsent:true,agentServiceAbsent:true,caRpcPing:true,
    ...guestOverrides});
  const controllerPem = fs.readFileSync(path.resolve(__dirname, '../packages/agent/src/verify/fixtures/selfsigned.crt.pem'), 'utf8');
  const vm = {id:group.id + '/providers/Microsoft.Compute/virtualMachines/windows-agent',
    vmId:memberId,provisioningState:'Succeeded',tags:group.tags};
  const repoFiles = [files[0], files[1], platformFile, 'store-noiis-controller-pins.json', 'store-controller-source-review-pins.json'];
  for (const name of repoFiles) fs.copyFileSync(path.join(infra, name), path.join(temp, name));
  const fixturePins = { ...controllerPins };
  if (calibrationMode) {
    const { apiTree, packagesTree } = controllerPins[checkpointSource];
    fs.writeFileSync(path.join(temp, 'store-controller-source-review-pins.json'), JSON.stringify({
      selectedCalibrationSource: mediaSource, calibrationSources: { [mediaSource]: { apiTree, packagesTree } },
    }));
    if (calibrationMode !== 'source-only') {
      fixturePins[mediaSource] = { ...controllerPins[checkpointSource],
        calibrationMediaReceiptSha256: calibrationMode === 'wrong-custody' ? 'a'.repeat(64) : receipt.mediaReceiptSha256 };
      fs.writeFileSync(path.join(temp, 'store-noiis-controller-pins.json'), JSON.stringify(fixturePins));
    }
  }
  if (acmeMode) {
    const { apiTree, packagesTree } = controllerPins[checkpointSource];
    fixturePins[mediaSource] = { schema: 'certops-adcs-store-controller-v2', apiTree, packagesTree,
      preparationOnly: true, acmeMeasurement: { receiptSha256: receipt.mediaReceiptSha256 } };
    fs.writeFileSync(path.join(temp, 'store-noiis-controller-pins.json'), JSON.stringify(fixturePins));
  }
  for (const stub of ['assert-lab-capacity.ps1','report-error.ps1','login-oidc.ps1']) {
    fs.writeFileSync(path.join(temp, stub), '');
  }
  const stages = {
    'domain-forest.ps1': 'CERTOPS_STAGE=forest-created-reboot-required',
    'domain-ca.ps1': 'CERTOPS_STAGE=enterprise-ca-service-running',
    'domain-member.ps1': 'CERTOPS_STAGE=member-joined-reboot-required',
    'store-noiis-clean-member.ps1': 'CERTOPS_STAGE=store-noiis-clean-member-ready',
  };
  for (const [name, marker] of Object.entries(stages)) fs.writeFileSync(path.join(temp, name), marker);
  if (recoveryInfra) {
    fs.writeFileSync(path.join(temp, 'templates.ps1'), 'CERTOPS_STAGE=isolated-template-matrix-published');
    fs.writeFileSync(path.join(temp, 'safety-cases.json'), '{}');
    fs.writeFileSync(path.join(temp, 'control-plane.sh'), 'CERTOPS_STAGE=private-https-control-plane-running' +
      (calibrationMode || acmeMode || admittedMode ? '\n__TT_PINNED_STORE_CALIBRATION_SOURCE__' : ''));
  }
  fs.writeFileSync(path.join(temp, 'arm-operation.ps1'), String.raw`
    function Invoke-CertOpsArmOperation {
      param($Uri,$Method,$Body,$SubscriptionId,$RefreshAuthentication,$TimeoutSeconds)
      if($Uri -notmatch '/(?:restart\?|runCommands/ttready[a-f0-9]+\?)'){throw 'Unexpected ARM operation'}
      if($SubscriptionId -ne $env:AZURE_SUBSCRIPTION_ID){throw 'Unexpected subscription'}
      return $null
    }
    function Invoke-CertOpsVmRunCommand {
      param($SubscriptionId,$ResourceGroup,$Machine,$Script,$Parameters,$TimeoutSeconds,$RefreshAuthentication)
      if($SubscriptionId -ne $env:AZURE_SUBSCRIPTION_ID -or $ResourceGroup -ne 'tt-certops-1234-2'){
        throw 'Unexpected owned run scope'
      }
      if($Script -ceq 'CERTOPS_STAGE=member-joined-reboot-required' -and 'IisMode=absent' -cnotin $Parameters){
        throw 'No-IIS selector absent'
      }
      if($env:TT_INFRA -eq '1' -and $Machine -ceq 'domain-ca' -and $Script.Contains('CERTOPS_STAGE=isolated-template-matrix-published')){
        if($TimeoutSeconds -gt 3600 -or $Parameters.Count -ne 1 -or $Parameters[0] -notmatch '^DomainPassword='){
          throw 'Unexpected template preparation parameters'
        }
        Add-Content -LiteralPath $env:TT_TRACE -Value 'CERTOPS_STAGE=isolated-template-matrix-published'
        return @{value=@(@{message='CERTOPS_STAGE=isolated-template-matrix-published'})}
      }
      if($env:TT_INFRA -eq '1' -and $Machine -ceq 'control-plane' -and $Script.StartsWith('CERTOPS_STAGE=private-https-control-plane-running')){
        $stage = 'CERTOPS_STAGE=private-https-control-plane-running'
        $expectedScript = if($env:TT_CALIBRATION -eq '1'){$stage + [char]10 + $env:TT_CONTROLLER_SOURCE}else{$stage}
        if($Script -cne $expectedScript){throw 'Controller script did not materialize the exact trusted source'}
        if($TimeoutSeconds -gt 3600 -or "candidate=$env:TT_CONTROLLER_SOURCE" -cnotin $Parameters){
          throw 'Unexpected control-plane preparation parameters'
        }
        if($env:TT_CONTROLLER_REQUIRED -ceq 'true'){
          if($Parameters.Count -ne 4 -or 'controller_measure=1' -cnotin $Parameters){throw 'Exact candidate measurement selector missing'}
          Add-Content -LiteralPath $env:TT_TRACE -Value ($Parameters -join ',')
        } elseif($Parameters.Count -ne 3 -or 'controller_measure=1' -cin $Parameters){throw 'Unexpected controller measurement'}
        Add-Content -LiteralPath $env:TT_TRACE -Value $stage
        if($env:TT_CONTROLLER_FAILURE){return @{value=@(@{message=$env:TT_CONTROLLER_FAILURE})}}
        if($env:TT_CONTROLLER_PROOF){return @{value=@(@{message=('CERTOPS_CONTROLLER=' + $env:TT_CONTROLLER_PROOF)},@{message=$stage},@{message=$env:TT_PEM})}}
        return @{value=@(@{message=$stage},@{message=$env:TT_PEM})}
      }
      if($Script -cnotin @('CERTOPS_STAGE=forest-created-reboot-required','CERTOPS_STAGE=enterprise-ca-service-running',
        'CERTOPS_STAGE=member-joined-reboot-required','CERTOPS_STAGE=store-noiis-clean-member-ready')){
        throw 'Unexpected guest write or service activation'
      }
      Add-Content -LiteralPath $env:TT_TRACE -Value $Script
      if($Script -ceq 'CERTOPS_STAGE=store-noiis-clean-member-ready'){
        if($Parameters.Count -ne 1 -or $Parameters[0] -cne ('ExpectedWindowsBuild=' + $env:TT_BUILD)){
          throw 'Unexpected guest readiness platform parameters'
        }
        $global:guestReads++
        if($global:guestReads -eq 2 -and $env:TT_MISSING_FINAL -eq 'true'){return @{value=@(@{message=$Script})}}
        return @{value=@(@{message=$Script},@{message=('CERTOPS_STORE_NOIIS_RECEIPT=' + $env:TT_GUEST)})}
      }
      return @{value=@(@{message=$Script})}
    }
  `);
  const bytes = JSON.stringify(receipt);
  const admittedTrees = { apiTree: '1'.repeat(40), packagesTree: '2'.repeat(40) };
  if (admittedMode) {
    fs.writeFileSync(path.join(temp, 'store-admitted-main-candidate.json'), JSON.stringify({
      admission: 'ready', candidateCommit: mediaSource, calibrationMediaReceiptSha256: receipt.mediaReceiptSha256,
      controllerSchema: 'certops-adcs-store-controller-v2', ...admittedTrees,
    }));
  }
  const pin = fixturePins[mediaSource];
  const measured = Boolean((pin?.schema && recoveryInfra) || (admittedMode && recoveryInfra));
  const controller = measured && controllerReceipt !== 'missing' ? Buffer.from(JSON.stringify({
    schema: admittedMode ? 'certops-adcs-store-controller-v2' : pin.schema,
    sourceCommit: controllerReceipt === 'wrong-source' ? 'e'.repeat(40) : mediaSource,
    apiTree: admittedMode ? admittedTrees.apiTree : pin.apiTree,
    packagesTree: admittedMode ? admittedTrees.packagesTree : pin.packagesTree,
    apiImageId: 'sha256:' + 'a'.repeat(64),
    ...((admittedMode || pin.preparationOnly) && { apiContainerId: 'b'.repeat(64) }),
    ...controllerOverrides,
  })).toString('base64') : '';
  fs.writeFileSync(file, bytes);
  try {
    const result = ps(String.raw`
      $global:memberReads = 0
      $global:guestReads = 0
      function az {
        $global:LASTEXITCODE = 0
        $call = "$($args[0]) $($args[1]) $(if($args[0] -eq 'deployment'){$args[2]})".Trim()
        Add-Content -LiteralPath $env:TT_TRACE -Value $call
        switch ($call){
          'account show' { return $env:AZURE_SUBSCRIPTION_ID }
          'group show' { return $env:TT_GROUP }
          'resource list' { return '[]' }
          'deployment group list' { return $env:TT_DEPLOYMENTS }
          'deployment group create' {
            $i=[array]::IndexOf($args,'--subscription')
            if($i -lt 0 -or $args[$i+1] -cne $env:AZURE_SUBSCRIPTION_ID){throw 'No pinned subscription'}
            $p=[array]::IndexOf($args,'--parameters')
            if($p -lt 0){throw 'Expected deployment parameters'}
            $parameters=Get-Content -LiteralPath $args[$p+1].Substring(1) -Raw | ConvertFrom-Json
            if($parameters.windowsVersion.value -cne $env:STORE_WINDOWS_VERSION){throw 'Wrong member image selector'}
          }
          'deployment group show' { return 'Succeeded' }
          'vm get-instance-view' { return 'ProvisioningState/succeeded' }
          'vm show' {
            $global:memberReads++
            $record = $env:TT_VM | ConvertFrom-Json -DateKind String
            if($global:memberReads -eq 2 -and $env:TT_REPLACE_VM -eq 'true'){$record.vmId='66666666-6666-6666-6666-666666666666'}
            return $record | ConvertTo-Json -Depth 5 -Compress
          }
          default { throw 'Unexpected Azure call in preparation' }
        }
      }
      & $env:TT_PROVISION -ResourceGroup 'tt-certops-1234-2' -Location 'swedencentral' -WindowsVersion $env:STORE_WINDOWS_VERSION -StoreNoIisPrepare 1 -StoreRegistrationReceipt $env:TT_FILE -StoreRegistrationSha256 $env:TT_DIGEST -StoreRecoveryInfrastructure $env:TT_INFRA
    `, {
      STORE_WINDOWS_VERSION: windowsVersion, TT_BUILD: platforms.builds[windowsVersion],
      RUNNER_TEMP: temp, TT_PROVISION: path.join(temp, files[0]), TT_TRACE: trace, TT_FILE: file,
      TT_DIGEST: sha256(bytes), TT_GROUP: JSON.stringify(group), GITHUB_OUTPUT: output,
      TT_VM: JSON.stringify(vm), TT_REPLACE_VM: String(replaceMember), TT_GUEST: Buffer.from(guest).toString('base64'),
      TT_INFRA: recoveryInfra ? '1' : '0', TT_PEM: controllerPem, TT_MISSING_FINAL: String(missingFinalReceipt),
      TT_CALIBRATION: calibrationMode || acmeMode || admittedMode ? '1' : '0',
      STORE_ACME_CONTROLLER_MEASUREMENT: acmeMode && acmeMode !== 'disabled' ? '1' : '0',
      STORE_ACME_VERIFIED_CUSTODY_SHA256: acmeMode === 'verified' ? receipt.mediaReceiptSha256 :
        acmeMode === 'foreign' ? 'a'.repeat(64) : '',
      TT_CONTROLLER_REQUIRED: String(measured),
      TT_CONTROLLER_FAILURE: controllerFailure,
      TT_CONTROLLER_SOURCE: measured ? mediaSource : env.GITHUB_SHA,
      TT_CONTROLLER_PROOF: controller,
      TT_DEPLOYMENTS: preexistingDeployment ? '["prior-deployment"]' : '[]',
    }, temp);
    const report = path.join(temp, 'qualification-results', 'store-noiis-infrastructure.json');
    const traceLines = fs.existsSync(trace) ? fs.readFileSync(trace, 'utf8').trim().split(/\r?\n/) : [];
    const activation = fs.existsSync(output) ? fs.readFileSync(output, 'utf8').trim() : null;
    return { result, trace: traceLines, activation, memberId, guest, controllerPem, receipt,
      report: fs.existsSync(report) ? JSON.parse(fs.readFileSync(report, 'utf8')) : null };
  } finally {
    removeFixture(temp);
  }
}

test('mocked prepare-only flow works without a collector and never stages or starts the agent', () => {
  const { result, trace, report, activation, memberId, guest } = simulatePreparation(false);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(trace.slice(0, 5), ['account show','group show','resource list','deployment group list','deployment group create']);
  assert.deepEqual(trace.slice(-2), ['CERTOPS_STAGE=store-noiis-clean-member-ready','vm show']);
  assert.equal(trace.filter(entry => entry === 'vm show').length, 2);
  assert.equal(activation, 'cleanup_activation=' + report.registrationSha256);
  assert.equal(report.memberVmId, memberId);
  assert.equal(report.memberReadinessSha256, sha256(guest));
  assert.equal(report.status, 'store-noiis-infrastructure-prepared');
  assert.equal(report.qualificationPassed, false);
  assert.equal(report.agentInstalledByPreparation, false);
});

test('2019 and 2025 use the selected member image and require matching observed no-IIS platform evidence', () => {
  for (const windowsVersion of ['2019', '2025']) {
    const { result, report } = simulatePreparation(false, false, { windowsVersion, recoveryInfra: true });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(report.windowsVersion, windowsVersion);
    assert.equal(report.windowsBuild, platforms.builds[windowsVersion]);
    assert.equal(report.language, 'en-US');
    assert.equal(report.qualificationPassed, false);
  }
  for (const guestOverrides of [{ windowsBuild: '20348' }, { language: 'de-DE' }, { iisAbsent: false }, { agentServiceAbsent: false }]) {
    const { result, report } = simulatePreparation(false, false, { windowsVersion: '2025', guestOverrides });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Store member readiness receipt differs/);
    assert.equal(report.qualificationPassed, false);
  }
  const differentRegistration = simulatePreparation(false, false, { windowsVersion: '2019', registeredVersion: '2022' });
  assert.match(differentRegistration.result.stderr, /Store registration platform differs/);
  assert.deepEqual(differentRegistration.trace, []);
  const diagnostic = simulatePreparation(false, false, {
    windowsVersion: '2025', recoveryInfra: true, mediaSource: checkpointSource,
  });
  assert.match(diagnostic.result.stderr, /Pinned diagnostic Store preparation requires the original Windows Server 2022/);
  assert.deepEqual(diagnostic.trace, []);
});

test('uncertain prior resource reconciliation stops actual provision entry before Bicep or guest activity', () => {
  const { result, trace, report, activation } = simulatePreparation(true);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /empty before the first deployment/);
  assert.deepEqual(trace, ['account show','group show','resource list','deployment group list']);
  assert.equal(activation, null);
  assert.equal(report.status, 'failed');
  assert.equal(report.qualificationPassed, false);
});

test('replaced immutable VM identity cannot yield a guest preparation receipt', () => {
  const { result, report } = simulatePreparation(false, true);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /replaced during guest readiness/);
  assert.equal(report.status, 'failed');
  assert.equal(report.memberReadinessSha256, null);
});

test('explicit recovery preparation reuses the isolated CA and API stages and rechecks the still-clean agent', () => {
  const { result, trace, report, controllerPem } = simulatePreparation(false, false, { recoveryInfra: true });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(trace.slice(-6), [
    'CERTOPS_STAGE=store-noiis-clean-member-ready', 'vm show',
    'CERTOPS_STAGE=isolated-template-matrix-published', 'CERTOPS_STAGE=private-https-control-plane-running',
    'CERTOPS_STAGE=store-noiis-clean-member-ready', 'vm show',
  ]);
  assert.equal(report.status, 'store-noiis-recovery-infrastructure-prepared');
  assert.equal(report.controllerTlsCertificateSha256, sha256(new X509Certificate(controllerPem).raw));
  assert.equal(report.agentInstalledByPreparation, false);
  assert.equal(report.qualificationPassed, false);
});

test('recovery preparation cannot replay the first clean-member receipt after controller setup', () => {
  const { result, report } = simulatePreparation(false, false, { recoveryInfra: true, missingFinalReceipt: true });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Bounded Store member readiness receipt required/);
  assert.equal(report.status, 'failed');
  assert.equal(report.memberReadinessSha256, null);
  assert.equal(report.controllerTlsCertificateSha256, undefined);
});

test('admitted candidate recovery records the measured controller for that receipt', () => {
  const source = '3'.repeat(40);
  const { result, report, trace } = simulatePreparation(false, false, {
    recoveryInfra: true, mediaSource: source, admittedMode: true,
  });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(trace.includes('candidate=' + source + ',journal_phase=none,adcs_ttl24h=0,controller_measure=1'));
  assert.deepEqual(report.controller, {
    schema: 'certops-adcs-store-controller-v2', sourceCommit: source,
    apiTree: '1'.repeat(40), packagesTree: '2'.repeat(40),
    apiImageId: 'sha256:' + 'a'.repeat(64), apiContainerId: 'b'.repeat(64),
  });
  assert.equal(report.agentInstalledByPreparation, false);
});

test('exact candidate recovery records the measured controller and leaves the agent absent', () => {
  const source = '64cbed03a2b6186f40f5da4373e1b6e1920b8076';
  const { result, report, trace } = simulatePreparation(false, false, { recoveryInfra: true, mediaSource: source });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(trace.includes('candidate=' + source + ',journal_phase=none,adcs_ttl24h=0,controller_measure=1'));
  assert.deepEqual(report.controller, {
    schema: 'certops-adcs-store-controller-v1', sourceCommit: source,
    apiTree: 'c998cf11a7f3a520a77808e9b87f820c338410b2', packagesTree: 'ff04990cb69c33dff84d0b90a7112b9f6b480790',
    apiImageId: 'sha256:' + 'a'.repeat(64),
  });
  assert.equal(report.agentInstalledByPreparation, false);
  assert.equal(report.status, 'store-noiis-recovery-infrastructure-prepared');
});

test('exact candidate recovery rejects missing or wrong-source controller proof', () => {
  for (const controllerReceipt of ['missing', 'wrong-source']) {
    const { result, report } = simulatePreparation(false, false, {
      recoveryInfra: true, mediaSource: '64cbed03a2b6186f40f5da4373e1b6e1920b8076', controllerReceipt,
    });
    assert.notEqual(result.status, 0, controllerReceipt);
    assert.match(result.stderr, /controller measurement/i);
    assert.equal(report.status, 'failed');
    assert.equal(report.controller, undefined);
  }
});

test('checkpoint preparation binds the measured container to the same custody and lease without installing the agent', () => {
  const { result, report, receipt, trace } = simulatePreparation(false, false, {
    recoveryInfra: true, mediaSource: checkpointSource,
  });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(trace.includes('candidate=' + checkpointSource + ',journal_phase=none,adcs_ttl24h=0,controller_measure=1'));
  assert.deepEqual(report.controller, {
    schema: 'certops-adcs-store-controller-v2', sourceCommit: checkpointSource,
    apiTree: 'c998cf11a7f3a520a77808e9b87f820c338410b2', packagesTree: '493a77a828c2d14f38f15a764f8dd5437a7e1e04',
    apiImageId: 'sha256:' + 'a'.repeat(64), apiContainerId: 'b'.repeat(64),
  });
  assert.equal(report.expiresAt, receipt.expiresAt);
  assert.equal(report.mediaReceiptSha256, receipt.mediaReceiptSha256);
  assert.equal(report.registrationSha256, sha256(JSON.stringify(receipt)));
  assert.equal(report.agentInstalledByPreparation, false);
  assert.equal(report.qualificationPassed, false);
});

test('checkpoint preparation rejects another packages tree or missing container identity', () => {
  for (const controllerOverrides of [
    { packagesTree: 'ff04990cb69c33dff84d0b90a7112b9f6b480790' },
    { apiContainerId: undefined },
    { apiContainerId: ['b'.repeat(64)] },
  ]) {
    const { result, report } = simulatePreparation(false, false, {
      recoveryInfra: true, mediaSource: checkpointSource, controllerOverrides,
    });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /controller measurement/i);
    assert.equal(report.status, 'failed');
    assert.equal(report.controller, undefined);
  }
  const missingSelector = simulatePreparation(false, false, { mediaSource: checkpointSource });
  assert.notEqual(missingSelector.result.status, 0);
  assert.match(missingSelector.result.stderr, /requires recovery infrastructure for controller measurement/);
  assert.ok(!missingSelector.trace.includes('deployment group create'));
});

test('calibration preparation materializes only the final pinned source and custody before controller measurement', () => {
  const source = '7'.repeat(40);
  for (const calibrationMode of ['source-only', 'wrong-custody']) {
    const { result, trace } = simulatePreparation(false, false, { recoveryInfra: true, mediaSource: source, calibrationMode });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /final repository pin and exact media custody/);
    assert.ok(!trace.includes('deployment group create'));
  }
  const { result, report } = simulatePreparation(false, false,
    { recoveryInfra: true, mediaSource: source, calibrationMode: 'final' });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(report.controller.sourceCommit, source);
  assert.equal(report.agentInstalledByPreparation, false);
});

test('ACME preparation measures the stock controller only after the same approved pair was verified', () => {
  const source = '9'.repeat(40);
  for (const acmeMode of ['disabled', 'missing', 'foreign']) {
    const { result, trace } = simulatePreparation(false, false, { recoveryInfra: true, mediaSource: source, acmeMode });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /ACME measurement pin|approved pair from the protected registration/);
    assert.ok(!trace.includes('deployment group create'));
  }
  const { result, report, trace, receipt } = simulatePreparation(false, false,
    { recoveryInfra: true, mediaSource: source, acmeMode: 'verified' });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(trace.includes('candidate=' + source + ',journal_phase=none,adcs_ttl24h=0,controller_measure=1'));
  assert.equal(report.controller.sourceCommit, source);
  assert.match(report.controller.apiContainerId, /^[a-f0-9]{64}$/);
  assert.equal(report.mediaReceiptSha256, receipt.mediaReceiptSha256);
  assert.equal(report.qualificationPassed, false);
  assert.equal(report.agentInstalledByPreparation, false);
});

test('refuses preparation of the superseded checkpoint before any deployment', () => {
  for (const recoveryInfra of [false, true]) {
    const { result, trace } = simulatePreparation(false, false, { mediaSource: supersededSource, recoveryInfra });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /superseded checkpoint source is not admitted/i);
    assert.ok(!trace.includes('deployment group create'));
  }
});

test('controller selector accepts positional and exact named forms before any setup', () => {
  const source = fs.readFileSync(path.join(infra, 'control-plane.sh'), 'utf8');
  const end = source.indexOf('api_certificate_days=1');
  assert.ok(end > 0);
  const prefix = source.slice(0, end) + '\nprintf \"PREFIX_OK:%s\\n\" \"$measure\"\n';
  const bash = process.platform === 'win32' ? 'C:\\Program Files\\Git\\bin\\bash.exe' : 'bash';
  const candidate = '64cbed03a2b6186f40f5da4373e1b6e1920b8076';
  for (const [value, expected] of [['0', '0'], ['1', '1'], ['controller_measure=0', '0'], ['controller_measure=1', '1']]) {
    const result = spawnSync(bash, ['-s', '--', candidate, 'none', '0', value], { input: prefix, encoding: 'utf8' });
    assert.ifError(result.error); assert.equal(result.status, 0, result.stderr); assert.equal(result.stdout.trim(), 'PREFIX_OK:' + expected);
  }
  for (const value of ['foreign=1', 'controller_measure=2', '2', 'other=0']) {
    const result = spawnSync(bash, ['-s', '--', candidate, 'none', '0', value], { input: prefix, encoding: 'utf8' });
    assert.ifError(result.error); assert.notEqual(result.status, 0); assert.equal(result.stdout, '');
    assert.match(result.stderr, /^CERTOPS_CONTROLLER_FAILURE=arguments:1\s*$/);
  }
  const trapped = spawnSync(bash, ['-s', '--', candidate, 'none', '0', '1'], {
    input: prefix + '\ncontroller_phase=checkout\nfalse\n', encoding: 'utf8',
  });
  assert.notEqual(trapped.status, 0); assert.match(trapped.stderr, /^CERTOPS_CONTROLLER_FAILURE=checkout:1\s*$/);
  for (const source of ['a'.repeat(40), supersededSource]) {
    const wrongSource = spawnSync(bash, ['-s', '--', source, 'none', '0', '1'], { input: prefix, encoding: 'utf8' });
    assert.ifError(wrongSource.error); assert.notEqual(wrongSource.status, 0);
    assert.match(wrongSource.stderr, /CERTOPS_CONTROLLER_FAILURE=arguments:1/);
  }
  const selected = '7'.repeat(40);
  const rendered = prefix.replace('__TT_PINNED_STORE_CALIBRATION_SOURCE__', selected);
  const selectedResult = spawnSync(bash, ['-s', '--', selected, 'none', '0', '1'], { input: rendered, encoding: 'utf8' });
  assert.ifError(selectedResult.error);
  assert.equal(selectedResult.status, 0, selectedResult.stderr);
  const other = spawnSync(bash, ['-s', '--', '8'.repeat(40), 'none', '0', '1'], { input: rendered, encoding: 'utf8' });
  assert.ifError(other.error);
  assert.notEqual(other.status, 0);
  const checkpoint = spawnSync(bash, ['-s', '--', checkpointSource, 'none', '0', '1'], { input: prefix, encoding: 'utf8' });
  assert.ifError(checkpoint.error); assert.equal(checkpoint.status, 0, checkpoint.stderr);
  for (const [phase, ttl] of [
    ['prepared', '0'], ['accepted-before-bind', '0'], ['bound-before-complete', '0'], ['none', '1'],
  ]) {
    const refused = spawnSync(bash, ['-s', '--', checkpointSource, phase, ttl, '1'], { input: prefix, encoding: 'utf8' });
    assert.ifError(refused.error); assert.notEqual(refused.status, 0);
    assert.match(refused.stderr, /CERTOPS_CONTROLLER_FAILURE=arguments:1/);
  }
});

test('controller failure exposes only allowlisted bounded stage diagnostics', () => {
  const mediaSource = '64cbed03a2b6186f40f5da4373e1b6e1920b8076';
  for (const [marker, shown] of [['checkout:7', true], ['checkout:999', false], ['other:1', false]]) {
    const { result, report } = simulatePreparation(false, false, {
      recoveryInfra: true, mediaSource, controllerFailure: 'PRIVATE_FIXTURE_SECRET\nCERTOPS_CONTROLLER_FAILURE=' + marker,
    });
    assert.notEqual(result.status, 0); assert.equal(report.status, 'failed');
    assert.equal(result.stdout.includes('CERTOPS_CONTROLLER_FAILURE=' + marker), shown);
    assert.doesNotMatch(result.stdout + result.stderr, /PRIVATE_FIXTURE_SECRET/);
  }
});
