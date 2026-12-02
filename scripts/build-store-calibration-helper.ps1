#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('scmController','processWitness')][string]$Role,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$SourceCommit,
    [Parameter(Mandatory)][string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Windows x64 helper build required' }
if ($Role -cnotin @('scmController','processWitness')) { throw 'Exact Store helper role required' }
$root = Get-Item -LiteralPath $OutputDirectory
if (!$root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) -or @(Get-ChildItem -LiteralPath $root.FullName -Force).Count) {
    throw 'A new empty helper output directory is required'
}
$name = if ($Role -ceq 'scmController') { 'store-scm-controller.exe' } else { 'store-process-witness.exe' }
$file = Join-Path $root.FullName $name
function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

if ($Role -ceq 'scmController') {
    $go = (Get-Command go.exe -CommandType Application | Select-Object -First 1).Source
    $version = & $go version
    if ($LASTEXITCODE -ne 0 -or $version -cne 'go version go1.26.11 windows/amd64') { throw 'Exact Go 1.26.11 Windows x64 required' }
    $module = Join-Path $PSScriptRoot '../packages/agent/reference/verified-extraction'
    Push-Location -LiteralPath $module
    try {
        & $go build -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= -tags 'reviewedrecoveryexperiment,storequalificationcontrol' -o $file ./cmd/store-scm-controller
        if ($LASTEXITCODE -ne 0) { throw 'Store SCM controller build failed' }
        $toolchain = [ordered]@{
            go = $version
            goModSha256 = Get-Sha256 'go.mod'
            goSumSha256 = Get-Sha256 'go.sum'
            tags = @('reviewedrecoveryexperiment', 'storequalificationcontrol')
        }
    } finally { Pop-Location }
} else {
    $toolchain = & (Join-Path $PSScriptRoot 'build-store-process-witness.ps1') -Output $file | ConvertFrom-Json -AsHashtable
    if ($toolchain.scope -cne 'unsigned-store-process-witness-build' -or $toolchain.executable.name -cne $name -or
        $toolchain.executable.sha256 -cne (Get-Sha256 $file)) { throw 'Unexpected native witness build receipt' }
}
$receipt = [ordered]@{
    schema = 'certops-adcs-store-helper-unsigned-build-v1'
    role = $Role
    sourceCommit = $SourceCommit
    platform = 'windows/amd64'
    file = $name
    unsignedPeSha256 = Get-Sha256 $file
    recipeSha256 = Get-Sha256 $PSCommandPath
    toolchain = $toolchain
}
[IO.File]::WriteAllText((Join-Path $root.FullName 'unsigned-build.json'), ($receipt | ConvertTo-Json -Compress -Depth 10), [Text.UTF8Encoding]::new($false))
