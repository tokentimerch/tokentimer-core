#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('scmController','processWitness',IgnoreCase=$false)][string]$Role,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$', Options='None')][string]$SourceCommit,
    [Parameter(Mandatory)][string]$SourceCheckout,
    [Parameter(Mandatory)][string]$StageParent,
    [string]$GoExecutable,
    [ValidatePattern('^[a-f0-9]{64}$', Options='None')][string]$GoExecutableSha256,
    [string]$OfflineModuleCache
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'The Store helper release build requires Windows x64'
}

function Get-Digest([string]$Path) {
    (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

$source = (Resolve-Path -LiteralPath $SourceCheckout).Path
$parent = (Resolve-Path -LiteralPath $StageParent).Path
$stage = Join-Path $parent $Role
if (Test-Path -LiteralPath $stage) { throw 'Choose a new stage for this helper role' }
$goModule = 'packages/agent/reference/verified-extraction'
[string[]]$pathSet = if ($Role -ceq 'scmController') {
    if (!$GoExecutable -or !$GoExecutableSha256 -or !$OfflineModuleCache) {
        throw 'The SCM build requires the reviewed Go executable and offline module cache'
    }
    $go = (Resolve-Path -LiteralPath $GoExecutable).Path
    if ((Get-Digest $go) -cne $GoExecutableSha256) { throw 'The SCM Go executable differs from its independent pin' }
    @($goModule)
} else {
    if ($GoExecutable -or $GoExecutableSha256 -or $OfflineModuleCache) {
        throw 'The process witness build uses the existing C# producer'
    }
    @('scripts/build-store-process-witness.ps1','infra/certops-adcs/OriginalStoreProcesses.cs','infra/certops-adcs/StoreProcessWitness.cs')
}
$git = @('--no-replace-objects','-C',$source,'-c',"gpg.ssh.allowedSignersFile=$PSScriptRoot/windows-signing-pilot-source.allowed-signers")
& git @git verify-commit $SourceCommit
if ($LASTEXITCODE -ne 0) { throw 'The helper source commit is not verified' }
$entries = @(& git @git ls-tree -r $SourceCommit -- @pathSet)
if ($LASTEXITCODE -ne 0 -or !$entries.Count -or @($entries | Where-Object {
    $_ -cnotmatch '^100644 blob [a-f0-9]{40}\t[A-Za-z0-9_./-]+$'
}).Count) { throw 'The helper source tree has unexpected entry types' }
New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
$archive = Join-Path $stage 'source.tar'
& git @git archive --format=tar "--output=$archive" $SourceCommit -- @pathSet
if ($LASTEXITCODE -ne 0) { throw 'The exact helper source could not be exported' }
$export = Join-Path $stage 'source'
[IO.Directory]::CreateDirectory($export) | Out-Null
& (Join-Path $env:SystemRoot 'System32/tar.exe') -xf $archive -C $export
if ($LASTEXITCODE -ne 0) { throw 'The exact helper source could not be materialized' }
foreach ($entry in $entries) {
    $header, $relative = $entry -split '\t', 2
    $bytes = [IO.File]::ReadAllBytes((Join-Path $export $relative))
    $blob = [Text.Encoding]::ASCII.GetBytes("blob $($bytes.Length)"+[char]0) + $bytes
    if ([Convert]::ToHexString([Security.Cryptography.SHA1]::HashData([byte[]]$blob)).ToLowerInvariant() -cne ($header -split ' ')[-1]) {
        throw 'The exported helper source differs from its signed Git blob'
    }
}

if ($Role -ceq 'processWitness') {
    $output = Join-Path $stage 'store-process-witness.exe'
    $producerJson = & (Join-Path $export 'scripts/build-store-process-witness.ps1') -Output $output
    $producer = ConvertFrom-Json -AsHashtable -InputObject $producerJson
    if ($producer.scope -cne 'unsigned-store-process-witness-build' -or
        $producer.executable.sha256 -cne (Get-Digest $output)) { throw 'C# witness build record differs from its executable' }
} else {
    $output = Join-Path $stage 'store-scm-controller.exe'
    $moduleRoot = Join-Path $export $goModule
    $moduleProxy = Join-Path $stage 'proxy/cache/download/golang.org/x/sys/@v'
    [IO.Directory]::CreateDirectory($moduleProxy) | Out-Null
    foreach ($extension in @('info','mod','zip')) {
        $filename = "v0.28.0.$extension"
        [IO.File]::Copy((Join-Path $OfflineModuleCache "cache/download/golang.org/x/sys/@v/$filename"), (Join-Path $moduleProxy $filename))
    }
    $info = [Diagnostics.ProcessStartInfo]::new($go)
    $info.WorkingDirectory = $moduleRoot
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.Environment.Clear()
    foreach ($name in @('SystemRoot','WINDIR')) { $info.Environment[$name] = [Environment]::GetEnvironmentVariable($name) }
    $proxy = (Resolve-Path -LiteralPath (Join-Path $stage 'proxy/cache/download')).Path
    $toolEnvironment = @{
        TMP=$stage; TEMP=$stage; GOTOOLCHAIN='local'; GOENV='off'; GOWORK='off'
        GOPROXY=([Uri]::new($proxy)).AbsoluteUri; GOSUMDB='off'
        GOMODCACHE=(Join-Path $stage 'go-modules'); GOCACHE=(Join-Path $stage 'go-cache')
        GOTELEMETRYDIR=(Join-Path $stage 'telemetry'); GOOS='windows'; GOARCH='amd64'; CGO_ENABLED='0'
    }
    foreach ($field in $toolEnvironment.Keys) { $info.Environment[$field] = $toolEnvironment[$field] }
    function Invoke-OfflineHelperGo([string[]]$Arguments) {
        $info.ArgumentList.Clear()
        foreach ($arg in $Arguments) { $info.ArgumentList.Add($arg) }
        $process = [Diagnostics.Process]::Start($info)
        try {
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (!$process.WaitForExit(240000)) {
                $process.Kill($true)
                throw 'Offline SCM helper build timed out'
            }
            $null = $stderr.GetAwaiter().GetResult()
            if ($process.ExitCode -ne 0) { throw "Offline SCM Go $($Arguments[0]) failed ($($process.ExitCode))" }
            $stdout.GetAwaiter().GetResult()
        } finally {
            $process.Dispose()
        }
    }
    $goSum = Join-Path $moduleRoot 'go.sum'
    $checksums = Get-Digest $goSum
    if ((Invoke-OfflineHelperGo @('env','GOVERSION')).Trim() -cne 'go1.26.11') { throw 'Use the scoped Go 1.26.11 toolchain' }
    $null = Invoke-OfflineHelperGo @('mod','download','golang.org/x/sys')
    $null = Invoke-OfflineHelperGo @('mod','verify')
    $tags = 'reviewedrecoveryexperiment,storequalificationcontrol'
    $null = Invoke-OfflineHelperGo @('build','-mod=readonly','-trimpath','-buildvcs=false','-tags',$tags,'-o',$output,'./cmd/store-scm-controller')
    $buildInfo = Invoke-OfflineHelperGo @('version','-m',$output)
    if ((Get-Digest $goSum) -cne $checksums -or $buildInfo -cnotmatch '(?m)^\s+path\ttokentimer-verified-extraction/cmd/store-scm-controller\r?$' -or
        $buildInfo -cnotmatch '\bGOOS=windows\b' -or $buildInfo -cnotmatch '\bGOARCH=amd64\b' -or
        $buildInfo -cnotmatch '\bCGO_ENABLED=0\b' -or !$buildInfo.Contains("-tags=$tags")) {
        throw 'The SCM output differs from its reviewed build plan'
    }
    $goroot = (Invoke-OfflineHelperGo @('env','GOROOT')).Trim()
    $producer = [ordered]@{
        toolchain='go1.26.11'
        goExeSha256=$GoExecutableSha256
        compileExeSha256=Get-Digest (Join-Path $goroot 'pkg/tool/windows_amd64/compile.exe')
        linkExeSha256=Get-Digest (Join-Path $goroot 'pkg/tool/windows_amd64/link.exe')
        moduleSumSha256=$checksums
        tags=$tags
    }
}

$record = [ordered]@{
    schema = 'certops-adcs-store-calibration-helper-unsigned-build-v1'
    role = $Role
    sourceCommit = $SourceCommit
    platform = 'windows/amd64'
    sourceArchiveSha256 = Get-Digest $archive
    executable = [IO.Path]::GetFileName($output)
    unsignedPeSha256 = Get-Digest $output
    producer = $producer
}
$receipt = Join-Path $stage 'unsigned-helper-build.json'
[IO.File]::WriteAllText($receipt, ($record | ConvertTo-Json -Compress -Depth 8), [Text.UTF8Encoding]::new($false))
$record
