[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$candidate = '64cbed03a2b6186f40f5da4373e1b6e1920b8076'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
if ((node --version) -notmatch '^v24\.') { throw 'The Store pilot requires Node.js 24.' }
$resolvedCandidate = git --no-replace-objects -C $repo rev-parse --verify "$candidate^{commit}"
if ($resolvedCandidate -cne $candidate) { throw 'The exact #873 source is required.' }

$parent = [IO.Path]::TrimEndingDirectorySeparator((Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).Path)
$scratch = Join-Path $parent ('tt-certops-store-offline-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $scratch
$envNames = @('CERTOPS_PILOT_SOURCE_ROOT', 'NODE_PATH', 'NODE_OPTIONS', 'NODE_TEST_CONTEXT', 'NODE_ENV', 'TEMP', 'TMP')
$previous = @{}
foreach ($name in $envNames) { $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

try {
    $source = (New-Item -ItemType Directory -Path (Join-Path $scratch 'source')).FullName
    $fixtures = (New-Item -ItemType Directory -Path (Join-Path $scratch 'fixtures')).FullName
    $archive = Join-Path $scratch 'source.tar'
    git --no-replace-objects -C $repo archive --format=tar --output=$archive $candidate
    tar -xf $archive -C $source

    foreach ($name in @('NODE_PATH', 'NODE_OPTIONS', 'NODE_TEST_CONTEXT')) {
        Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue
    }
    $env:NODE_ENV = 'test'
    $env:CERTOPS_PILOT_SOURCE_ROOT = $source
    $env:TEMP = $env:TMP = $fixtures

    pnpm --dir $source --filter '@tokentimer/api...' --filter '@tokentimer/agent...' install --offline --frozen-lockfile --ignore-scripts

    $tap = Join-Path $scratch 'qualification.tap'
    $tests = @(
        (Join-Path $PSScriptRoot 'recovery.test.js')
        (Join-Path $PSScriptRoot 'replay.test.js')
        (Join-Path $source 'tests/unit/certops-store-terminal-evidence-replay.test.js')
    )
    node --test --test-reporter=tap @tests | Tee-Object -FilePath $tap
    $summary = Get-Content -LiteralPath $tap -Tail 9
    if ($summary -notcontains '# tests 7' -or $summary -notcontains '# pass 7' -or
        $summary -notcontains '# fail 0' -or $summary -notcontains '# cancelled 0' -or
        $summary -notcontains '# skipped 0') {
        throw 'The Store pilot must execute all seven checks.'
    }

    $result = [ordered] @{
        scope = 'offline-synthetic'
        candidateSha = $candidate
        result = 'passed'
        nativeGuard = 'refused'
        nativeQualification = 'not-run'
    }
} finally {
    foreach ($name in $envNames) {
        if ($null -eq $previous[$name]) {
            Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue
        } else {
            Set-Item -LiteralPath "Env:$name" -Value $previous[$name]
        }
    }
    $resolvedScratch = (Resolve-Path -LiteralPath $scratch).Path
    if ($resolvedScratch -ne $scratch -or (Split-Path -Parent $resolvedScratch) -ne $parent) {
        throw 'The temporary pilot directory cannot be safely removed.'
    }
    Remove-Item -LiteralPath $resolvedScratch -Recurse -Force
}

$result | ConvertTo-Json
