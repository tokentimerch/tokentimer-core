#Requires -Version 7.4
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Output)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'The Store process witness build requires Windows x64' }
$target = [IO.Path]::GetFullPath($Output)
if ([IO.Path]::GetFileName($target) -cne 'store-process-witness.exe' -or
    ![IO.Directory]::Exists([IO.Path]::GetDirectoryName($target)) -or (Test-Path -LiteralPath $target)) {
    throw 'Choose a new store-process-witness.exe in an existing output directory'
}

$dotnet = (Get-Command dotnet.exe -CommandType Application | Select-Object -First 1).Source
$sdk = & $dotnet --version
if ($LASTEXITCODE -ne 0 -or $sdk -cnotmatch '^\d+\.\d+\.\d+$') { throw 'An installed .NET SDK is required for the compiler' }
$sdks = & $dotnet --list-sdks
if ($LASTEXITCODE -ne 0) { throw 'Could not resolve the installed Roslyn compiler' }
$sdkMatch = @($sdks | Select-String ('^' + [regex]::Escape($sdk) + ' \[(.+)\]$'))
if ($sdkMatch.Count -ne 1) { throw 'Could not bind the selected SDK to a unique compiler' }
$compiler = Join-Path $sdkMatch[0].Matches[0].Groups[1].Value "$sdk\Roslyn\bincore\csc.dll"
if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'The selected SDK has no Roslyn compiler' }

$framework = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$referenceFiles = 'mscorlib.dll', 'System.dll', 'System.Core.dll', 'System.Web.Extensions.dll' | ForEach-Object {
    Join-Path $framework $_
}
$sourceRoot = (Resolve-Path (Join-Path $PSScriptRoot '../infra/certops-adcs')).Path
$sourceFiles = 'OriginalStoreProcesses.cs', 'StoreProcessWitness.cs' | ForEach-Object { Join-Path $sourceRoot $_ }
$compilerArgs = @('exec', $compiler, '/nologo', '/noconfig', '/nostdlib+', '/deterministic+', '/debug-',
    '/optimize+', '/target:exe', '/platform:x64', '/langversion:5', '/warnaserror+', "/pathmap:$sourceRoot=certops-adcs", "/out:$target")
foreach ($reference in $referenceFiles) { $compilerArgs += "/reference:$reference" }
& $dotnet @compilerArgs @sourceFiles
if ($LASTEXITCODE -ne 0 -or ![IO.File]::Exists($target)) { throw 'Store process witness build failed' }

function Get-RelativeDigest([string]$File) {
    [ordered]@{ name = [IO.Path]::GetFileName($File); sha256 = (Get-FileHash -LiteralPath $File).Hash.ToLowerInvariant() }
}
[ordered]@{
    scope = 'unsigned-store-process-witness-build'
    compiler = Get-RelativeDigest $compiler
    sdk = $sdk
    references = @($referenceFiles | ForEach-Object { Get-RelativeDigest $_ })
    sources = @($sourceFiles | ForEach-Object { Get-RelativeDigest $_ })
    executable = Get-RelativeDigest $target
} | ConvertTo-Json -Compress -Depth 5
