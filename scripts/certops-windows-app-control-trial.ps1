#Requires -Version 5.1
# Trial only. Enforces an App Control for Business policy on a disposable Windows host. In one
# folder, only programs signed with the given certificate may start. Everywhere else, every
# program stays allowed, so that the host keeps working. Script enforcement is off: this policy
# proves the signature of the programs, it does not qualify the whole agent under App Control.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('enable', 'disable')][string]$Action,
    [Parameter(Mandatory)][string]$WorkDir,
    [string]$RestrictedFolder,
    [string]$SignerCertificate,
    # Writes the policy files without applying them.
    [switch]$BuildOnly
)
$ErrorActionPreference = 'Stop'
$allowAll = Join-Path $env:windir 'schemas\CodeIntegrity\ExamplePolicies\AllowAll.xml'
$namespace = 'urn:schemas-microsoft-com:sipolicy'
$ciTool = Join-Path $env:windir 'System32\CiTool.exe'
# Server 2022 has no CiTool.exe. It takes one policy, in the older single-policy format.
$multiplePolicies = Test-Path -LiteralPath $ciTool
$idFile = Join-Path $WorkDir 'policy-id.txt'
$nothingBlocked = Join-Path $WorkDir 'nothing-blocked.p7b'

# Every folder and drive except the restricted one, as path rules.
function Get-AllowedPath([string]$Restricted) {
    foreach ($drive in Get-PSDrive -PSProvider FileSystem) {
        if (-not $Restricted.StartsWith($drive.Root, [StringComparison]::OrdinalIgnoreCase)) { "$($drive.Root)*" }
    }
    $current = [IO.Path]::GetPathRoot($Restricted)
    foreach ($next in $Restricted.Substring($current.Length).Split('\')) {
        foreach ($folder in Get-ChildItem -LiteralPath $current -Directory -Force) {
            if ($folder.Name -ine $next -and -not ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) { "$($folder.FullName)\*" }
        }
        $current = Join-Path $current $next
    }
}

function Set-PolicyIdentity([xml]$Policy, [string]$Id) {
    foreach ($name in 'PolicyID', 'BasePolicyID') {
        $node = $Policy.SiPolicy.SelectSingleNode("*[local-name()='$name']")
        if ($multiplePolicies) { $node.InnerText = $Id } else { $Policy.SiPolicy.RemoveChild($node) | Out-Null }
    }
    if (-not $multiplePolicies) {
        $Policy.SiPolicy.RemoveAttribute('PolicyType')
        $type = $Policy.CreateElement('PolicyTypeID', $namespace)
        $type.InnerText = '{A244370E-44C9-4C06-B551-F6016E563076}'
        $Policy.SiPolicy.InsertAfter($type, $Policy.SiPolicy.SelectSingleNode("*[local-name()='VersionEx']")) | Out-Null
    }
}

function Publish-Policy([string]$binary) {
    if ($multiplePolicies) {
        & $ciTool --update-policy $binary -json
        if ($LASTEXITCODE) { throw "CiTool refused the policy: $LASTEXITCODE" }
    } else {
        $target = Join-Path $env:windir 'System32\CodeIntegrity\SiPolicy.p7b'
        Copy-Item -LiteralPath $binary -Destination $target -Force
        $result = Invoke-CimMethod -Namespace root\Microsoft\Windows\CI -ClassName PS_UpdateAndCompareCIPolicy -MethodName Update -Arguments @{ FilePath = $target }
        if ($result.ReturnValue) { throw "Windows refused the policy: $($result.ReturnValue)" }
    }
    Start-Sleep -Seconds 3
}

New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
if ($Action -ceq 'disable') {
    if ($multiplePolicies) {
        & $ciTool --remove-policy (Get-Content -LiteralPath $idFile) -json
        if ($LASTEXITCODE) { throw "CiTool could not remove the policy: $LASTEXITCODE" }
        Start-Sleep -Seconds 3
    } else {
        # The enforced policy restricts PowerShell on this version: only cmdlets work here.
        Publish-Policy $nothingBlocked
        Remove-Item -LiteralPath (Join-Path $env:windir 'System32\CodeIntegrity\SiPolicy.p7b') -Force
    }
    'App Control policy removed'
    return
}

Import-Module ConfigCI
if (-not $multiplePolicies) {
    # This version cannot remove the only policy without a restart. A policy without the
    # option that covers programs replaces it.
    [xml]$policy = Get-Content -Raw -LiteralPath $allowAll
    Set-PolicyIdentity $policy
    $covered = $policy.SiPolicy.Rules.Rule | Where-Object { $_.Option -ceq 'Enabled:UMCI' }
    $policy.SiPolicy.Rules.RemoveChild($covered) | Out-Null
    $xml = Join-Path $WorkDir 'nothing-blocked.xml'
    $policy.Save($xml)
    ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath $nothingBlocked | Out-Null
}
[xml]$policy = Get-Content -Raw -LiteralPath $allowAll
$id = "{$([Guid]::NewGuid().ToString().ToUpperInvariant())}"
Set-PolicyIdentity $policy $id
# Folders that a standard user can write count too: the runner itself works from such folders.
$rule = $policy.CreateElement('Rule', $namespace)
$option = $policy.CreateElement('Option', $namespace)
$option.InnerText = 'Disabled:Runtime FilePath Rule Protection'
$rule.AppendChild($option) | Out-Null
$policy.SiPolicy.Rules.AppendChild($rule) | Out-Null
# Drivers stay allowed. For programs, path rules replace the rule that allows everything.
$fileRules = $policy.SiPolicy.FileRules
$programs = $policy.SiPolicy.SigningScenarios.SigningScenario | Where-Object { $_.Value -eq '12' }
$references = $programs.ProductSigners.FileRulesRef
$fileRules.RemoveChild(($fileRules.Allow | Where-Object { $_.ID -ceq 'ID_ALLOW_A_2' })) | Out-Null
$references.RemoveChild($references.FileRuleRef) | Out-Null
$allowed = @(Get-AllowedPath $RestrictedFolder.TrimEnd('\'))
for ($i = 0; $i -lt $allowed.Count; $i++) {
    $allow = $policy.CreateElement('Allow', $namespace)
    $allow.SetAttribute('ID', "ID_ALLOW_PATH_$i")
    $allow.SetAttribute('FriendlyName', "Path rule $i")
    $allow.SetAttribute('MinimumFileVersion', '0.0.0.0')
    $allow.SetAttribute('FilePath', $allowed[$i])
    $fileRules.AppendChild($allow) | Out-Null
    $reference = $policy.CreateElement('FileRuleRef', $namespace)
    $reference.SetAttribute('RuleID', "ID_ALLOW_PATH_$i")
    $references.AppendChild($reference) | Out-Null
}
$xml = Join-Path $WorkDir 'policy.xml'
$policy.Save($xml)
Add-SignerRule -FilePath $xml -CertificatePath $SignerCertificate -User
Set-Content -LiteralPath $idFile -Value $id
$binary = Join-Path $WorkDir $(if ($multiplePolicies) { "$id.cip" } else { 'SiPolicy.p7b' })
ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath $binary | Out-Null
"policy file: $((Get-Item -LiteralPath $binary).Length) bytes"
if ($BuildOnly) { return }
Publish-Policy $binary
"App Control enforced: $($allowed.Count) folders allowed by path, only the given signer in $RestrictedFolder"
