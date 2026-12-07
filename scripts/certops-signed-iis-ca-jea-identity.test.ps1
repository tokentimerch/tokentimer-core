$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../infra/certops-adcs/signed-iis/signed-iis-ca-jea-identity.ps1')

function Assert-Rejected([scriptblock]$Operation, [string]$ExpectedError) {
    try { & $Operation | Out-Null }
    catch {
        if ($_.Exception.Message -cne $ExpectedError) { throw }
        return
    }
    throw "Expected refusal: $ExpectedError"
}

# Ask Windows only about this PowerShell process. No JEA registration,
# remote connection, computer identity query, or lab token is used.
Import-SignedIisCaNativeIdentity
$primary = [TokenTimer.SignedIisCaNativeIdentity]::PrimaryToken()
try {
    if ($primary.User -isnot [Security.Principal.SecurityIdentifier] -or $null -eq $primary.Groups) {
        throw 'Primary process token API did not return a Windows identity'
    }
} finally { $primary.Dispose() }

Assert-Rejected { Read-SignedIisCaLiveEndpoint } 'Original restricted IIS CA Kerberos session required'
$PSSenderInfo = [pscustomobject]@{ ConfigurationName = 'TokenTimerSignedIisCa-420-1' }
try {
    Assert-Rejected { Read-SignedIisCaLiveEndpoint } 'Original restricted IIS CA Kerberos session required'
} finally { Remove-Variable -Name PSSenderInfo }

foreach ($entry in @(
    @{ Sid = 'S-1-5-32-544'; Administrative = $true },
    @{ Sid = 'S-1-5-21-1-2-3-512'; Administrative = $true },
    @{ Sid = 'S-1-5-21-1-2-3-518'; Administrative = $true },
    @{ Sid = 'S-1-5-21-1-2-3-519'; Administrative = $true },
    @{ Sid = 'S-1-5-21-1-2-3-1006'; Administrative = $false }
)) {
    $groups = [Security.Principal.IdentityReferenceCollection]::new()
    $groups.Add([Security.Principal.SecurityIdentifier]::new($entry.Sid))
    if ((Test-SignedIisCaAdminGroups $groups) -cne $entry.Administrative) { throw 'Unexpected role group classification' }
}
Assert-Rejected { Test-SignedIisCaAdminGroups $null } 'Original IIS CA token groups unavailable'

# Fixture fields exercise the projection and the successive readback. They
# never satisfy the real Get-Variable PSSenderInfo path above.
$modulePath = Join-Path $PSScriptRoot ('iis-role-fixture-' + [Guid]::NewGuid().ToString('N') + '.txt')
$file = $null
try {
    [IO.File]::WriteAllText($modulePath, 'IIS role module test bytes')
    $file = [IO.File]::Open($modulePath, 'Open', 'Read', 'Read')
    $binding = [pscustomobject]@{
        EndpointName = 'TokenTimerSignedIisCa-420-1'; MemberSid = 'S-1-5-21-1-2-3-1006'
        CaVmId = '10000000-0000-4000-8000-000000000002'
        RoleModuleSha256 = (Get-FileHash -LiteralPath $modulePath).Hash.ToLowerInvariant()
    }
    $fixture = [ordered]@{
        runspaceId = '10000000-0000-4000-8000-000000000003'; endpointName = $binding.EndpointName
        languageMode = 'NoLanguage'; authenticationType = 'Kerberos'
        callerSid = $binding.MemberSid; effectiveSid = $binding.MemberSid; primarySid = $binding.MemberSid
        administrativeGroups = $false
    }
    $state = [pscustomobject]@{ Binding = $binding; ModuleFile = $file; CaVmId = $binding.CaVmId; RunspaceId = $fixture.runspaceId }
    function Read-SignedIisCaLiveEndpoint { return [pscustomobject]$fixture }
    $readback = Read-SignedIisCaEndpointIdentity $state
    $expectedFields = 'runspaceId,endpointName,languageMode,authenticationType,callerSid,effectiveSid,primarySid,caVmId,roleModuleSha256,administrativeGroups'
    if (($readback.Keys -join ',') -cne $expectedFields -or $readback.runspaceId -cne $state.RunspaceId -or
        $readback.caVmId -cne $binding.CaVmId -or $readback.roleModuleSha256 -cne $binding.RoleModuleSha256) {
        throw 'IIS CA identity projection differs from the held session fixture'
    }
    foreach ($different in @(
        @{ Field = 'runspaceId'; Value = '10000000-0000-4000-8000-000000000004' },
        @{ Field = 'endpointName'; Value = 'TokenTimerStoreCalibrationCa' },
        @{ Field = 'languageMode'; Value = 'FullLanguage' },
        @{ Field = 'authenticationType'; Value = 'Negotiate' },
        @{ Field = 'callerSid'; Value = 'S-1-5-21-1-2-3-1000' },
        @{ Field = 'effectiveSid'; Value = 'S-1-5-18' },
        @{ Field = 'primarySid'; Value = 'S-1-5-18' },
        @{ Field = 'administrativeGroups'; Value = $true }
    )) {
        $original = $fixture[$different.Field]
        $fixture[$different.Field] = $different.Value
        Assert-Rejected { Read-SignedIisCaEndpointIdentity $state } 'Original limited IIS CA endpoint identity differs'
        $fixture[$different.Field] = $original
    }
    $state.CaVmId = '10000000-0000-4000-8000-000000000004'
    Assert-Rejected { Read-SignedIisCaEndpointIdentity $state } 'Original IIS CA VM or role module differs'
    $state.CaVmId = $binding.CaVmId
    $binding.RoleModuleSha256 = 'b' * 64
    Assert-Rejected { Read-SignedIisCaEndpointIdentity $state } 'Original IIS CA VM or role module differs'
} finally {
    if ($null -ne $file) { $file.Dispose() }
    if (Test-Path -LiteralPath $modulePath) { Remove-Item -LiteralPath $modulePath -ErrorAction Stop }
}

'Signed IIS CA JEA identity checks passed'
