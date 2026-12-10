function Confirm-AcmeStoreMemberAcl([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {
        throw 'Unexpected ACME member path owner'
    }
    if (@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted
    }).Count) { throw 'Unexpected ACME member path trustee' }
}

function Confirm-AcmeStoreMemberDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Original protected ACME directory required'
    }
    Confirm-AcmeStoreMemberAcl $Path
}

function Confirm-AcmeStoreMemberRunDirectory([string]$Run) {
    $roleRoot = 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration'
    if ($Run -cne [IO.Path]::GetFullPath($Run) -or [IO.Path]::GetDirectoryName($Run) -cne $roleRoot -or
        [IO.Path]::GetFileName($Run) -cnotmatch '^run-[a-f0-9]{32}$') {
        throw 'Original protected ACME run directory required'
    }
    Confirm-AcmeStoreMemberDirectory $roleRoot
    Confirm-AcmeStoreMemberDirectory $Run
    if (-not (Get-Acl -LiteralPath $roleRoot).AreAccessRulesProtected) {
        throw 'ACME member role root must be protected'
    }
}

function Read-AcmeMemberMetadata([string]$Name) {
    Invoke-RestMethod -TimeoutSec 5 -Headers @{Metadata='true'} `
        -Uri "http://169.254.169.254/metadata/instance/compute/${Name}?api-version=2021-02-01&format=text"
}

function Confirm-AcmeStoreMember([string]$VmId, [string]$ResourceId, [DateTimeOffset]$ExpiresAt) {
    if ([DateTimeOffset]::UtcNow -ge $ExpiresAt -or
        (Read-AcmeMemberMetadata 'vmId') -ine $VmId -or
        (Read-AcmeMemberMetadata 'resourceId') -ine $ResourceId -or
        (Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test' -or
        (Get-CimInstance Win32_OperatingSystem).BuildNumber -cne '20348' -or
        [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64' -or
        (Get-WindowsFeature -Name Web-Server).Installed -or (Get-Service TokenTimerAgent -ErrorAction SilentlyContinue)) {
        throw 'Original uninstalled no-IIS ACME member required'
    }
}
