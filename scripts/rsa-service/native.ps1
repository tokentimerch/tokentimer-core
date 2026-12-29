param([Parameter(Mandatory)][ValidateSet('Stage','Install','Pause','Start','Verify','Stop')][string]$Step)
$ErrorActionPreference = 'Stop'
# Report static checkpoints and error locations only. Never relay raw installer logs.
$script:Checkpoint = 'guard'
trap {
    $line = [int]$_.InvocationInfo.ScriptLineNumber
    $kind = $_.Exception.GetType().Name
    $origin = if ($_.InvocationInfo.ScriptName -like '*install-agent.ps1') { 'installer' } else { 'lab' }
    [Console]::Error.WriteLine("LAB_FAULT $script:Checkpoint $origin $line $kind")
    exit 1
}
if ($env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:GITHUB_REPOSITORY -cne 'tokentimerch/tokentimer-core' -or $env:GITHUB_REF -cne 'refs/heads/test/rsa-service-windows-024' -or
    $env:GITHUB_EVENT_NAME -ne 'push' -or $env:TT_CASE -cnotmatch '^[0-9a-f]{24}$' -or $env:ProgramData -ine 'C:\ProgramData') { throw 'Disposable runner required' }
$lab = Join-Path $env:ProgramFiles "TokenTimerRsa-$env:TT_CASE"
$root = 'C:\ProgramData\TokenTimerAgent'
$state = Join-Path $root 'state'
$service = 'TokenTimerAgent'
function New-PrivateDirectory([string]$Path) {
    if (Test-Path -LiteralPath $Path) { throw 'Fresh destination required' }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    $null = [IO.FileSystemAclExtensions]::CreateDirectory($acl, $Path)
}
function Assert-TestService {
    $info = Get-CimInstance -ClassName Win32_Service -Filter "Name='TokenTimerAgent'"
    if (!$info -or $info.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or
        !$info.PathName.StartsWith('"' + $root + '\app\bin\tokentimer-agent-host-amd64.exe" "' + $lab + '\node.exe"', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Unexpected service or runtime'
    }
}
function Confirm-Leaf([switch]$Absent) {
    if ($env:TT_LEAF -cnotmatch '^[a-f0-9]{64}$') { throw 'Expected a SHA-256 fingerprint' }
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('My', 'LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        $certs = @($store.Certificates | Where-Object {
            $_.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -ieq $env:TT_LEAF
        })
    } finally { $store.Close() }
    if ($Absent) {
        if ($certs.Count) { throw 'Leaf already present' }
        return
    }
    if ($certs.Count -ne 1 -or !$certs[0].HasPrivateKey) { throw 'Missing or duplicate imported leaf' }
    $private = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certs[0])
    $public = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certs[0])
    try {
        if ($private -isnot [Security.Cryptography.RSACng] -or $private.KeySize -ne 2048 -or
            !$private.Key.IsMachineKey -or $private.Key.IsEphemeral -or $private.Key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) {
            throw 'Unexpected Windows key custody'
        }
        $property = $private.Key.GetProperty('Security Descr',[Security.Cryptography.CngPropertyOptions]4)
        $sd = [Security.AccessControl.RawSecurityDescriptor]::new($property.GetValue(),0)
        $sids = @($sd.DiscretionaryAcl | ForEach-Object {
            if ($_.IsInherited -or $_.AceQualifier -ne 'AccessAllowed') { throw 'Unexpected key ACL' }
            $_.SecurityIdentifier.Value
        })
        if ((Compare-Object @('S-1-5-18','S-1-5-32-544') $sids)) { throw 'Unexpected key access' }
        $nonce = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
        $sha = [Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
        $signature = $private.SignData($nonce,$sha,$padding)
        if (!$public.VerifyData($nonce,$signature,$sha,$padding)) { throw 'Certificate/key mismatch' }
    } finally {
        if ($private) { $private.Dispose() }
        if ($public) { $public.Dispose() }
    }
}
if ($Step -eq 'Stage') {
    if ((Get-Service -Name $service -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $root)) { throw 'Runner contains an agent' }
    New-PrivateDirectory $lab
    Copy-Item -LiteralPath (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source -Destination "$lab\node.exe"
    $source = (Resolve-Path ./packages/agent).Path
    $rc = & {
        $PSNativeCommandUseErrorActionPreference = $false
        & robocopy.exe $source "$lab\package" /E /XD node_modules .git /XJ /R:0 /W:0 /NFL /NDL /NP | Out-Null
        $LASTEXITCODE
    }
    if ($rc -lt 0 -or $rc -ge 8) { throw 'Unable to stage local agent' }
    & icacls.exe $lab /setowner '*S-1-5-32-544' /T /Q | Out-Null
    if ($LASTEXITCODE) { throw 'Unable to secure local agent' }
    # https://releases.hashicorp.com/vault/1.21.4/vault_1.21.4_SHA256SUMS
    $archive = Join-Path $lab 'vault.zip'
    Invoke-WebRequest 'https://releases.hashicorp.com/vault/1.21.4/vault_1.21.4_windows_amd64.zip' -OutFile $archive -TimeoutSec 120
    if ((Get-FileHash $archive).Hash -ine 'eaee599df806d467c14f572fdede45c7a5ae3948386343e9db0fe5ce921d4e0a') { throw 'Vault digest mismatch' }
    Expand-Archive -LiteralPath $archive -DestinationPath "$lab\vault"
    return
}
if ($Step -eq 'Install') {
    if ((Get-Service $service -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $root)) { throw 'Agent already present' }
    $script:Checkpoint = 'leaf'
    Confirm-Leaf -Absent
    # Seed the guide's protected token file before the service takes custody of state.
    $script:Checkpoint = 'root'
    New-PrivateDirectory $root
    $script:Checkpoint = 'state'
    New-PrivateDirectory $state
    $script:Checkpoint = 'token'
    $tokenFile = "$state\material-store-token"
    [IO.File]::WriteAllText($tokenFile,$env:TT_CONSUMER_TOKEN)
    $env:TT_CONSUMER_TOKEN = $null
    $script:Checkpoint = 'permissions'
    & icacls.exe $tokenFile /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' | Out-Null
    if ($LASTEXITCODE) { throw 'Failed to secure test token' }
    & icacls.exe $tokenFile /setowner '*S-1-5-32-544' | Out-Null
    if ($LASTEXITCODE) { throw 'Failed to establish token owner' }
    $script:Checkpoint = 'runtime'
    $env:Path = "$lab;$env:Path"
    $arguments = @('--api-url',$env:TT_API,'--workspace-id',$env:TT_WORKSPACE,'--ca-bundle',"$lab\ca.pem")
    $script:Checkpoint = 'installer'
    # Use the native Windows PowerShell installer environment. The install
    # lock calls the .NET Framework Mutex constructor with a security descriptor.
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $env:PSModulePath = $null
    & $powershell -NoProfile -NonInteractive -File "$lab\package\scripts\install-agent.ps1" @arguments
    if ($LASTEXITCODE) { throw 'Installer failed' }
    return
}
if ($Step -eq 'Stop' -and !(Get-Service $service -ErrorAction SilentlyContinue)) { return }
Assert-TestService
if ($Step -in @('Pause','Stop')) {
    $script:Checkpoint = 'stopping'
    Stop-Service -Name $service -ErrorAction Stop
    (Get-Service $service).WaitForStatus('Stopped',[timespan]::FromSeconds(30))
} elseif ($Step -eq 'Start') {
    $script:Checkpoint = 'leaf'
    Confirm-Leaf -Absent
    $script:Checkpoint = 'starting'
    Start-Service -Name $service
    (Get-Service $service).WaitForStatus('Running',[timespan]::FromSeconds(30))
} else {
    if ((Get-Service $service).Status -ne 'Running') { throw 'Service not running' }
    $script:Checkpoint = 'readback'
    Confirm-Leaf
}
