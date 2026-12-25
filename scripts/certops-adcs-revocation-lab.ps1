# Trial qualification for the observed-revocation agent path (PR 1137).
# Provision: a standalone AD CS root on a disposable GitHub-hosted Windows runner, HTTP CDP and AIA
# served by IIS on a private IPv4 address, base and delta CRLs, certificates for every AD CS
# revocation reason, an unhold, a LDAP-only and a LDAP-then-HTTP certificate, a CRL signed by a
# different CA, an expired CRL, unreachable addresses and the Windows Online Responder. Cleanup: removes only what the state file records as owned.
# This is a single-tier hierarchy (StandaloneRootCA); no enterprise, template or domain behaviour is covered.
param(
  [Parameter(Mandatory)][ValidateSet('Provision', 'Cleanup')][string]$Mode,
  [string]$OutDirectory = 'qualification-results/adcs-revocation'
)
$ErrorActionPreference = 'Stop'
$Lab = 'C:\certops-revocation-lab'
$Out = [IO.Path]::GetFullPath($OutDirectory)
$StatePath = Join-Path $Out 'state.json'
$script:state = $null

function Native([string]$Executable, [string[]]$Arguments) {
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try { $output = & $Executable @Arguments 2>&1 } finally { $ErrorActionPreference = $previous }
  $text = ($output | Out-String)
  if ($LASTEXITCODE -ne 0) { throw "$Executable failed ($LASTEXITCODE): $($text.Trim())" }
  return $text
}

function Save-State {
  New-Item -ItemType Directory -Force -Path $Out | Out-Null
  $script:state | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $StatePath -Encoding utf8
}

function Assert-DisposableRunner {
  if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Requires a disposable GitHub-hosted Windows runner' }
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $admin) { throw 'Elevation required' }
}

function Set-Publication([string[]]$Crl, [string[]]$Aia) {
  # Flags: 2 = include in issued certificates' CDP, 4 = include in CRL CDP, 16/32 = delta references,
  # 1 = publish base CRL to the path, 64 = publish delta CRL to the path. %9 expands to "+" for delta files.
  Native certutil @('-setreg', 'CA\CRLPublicationURLs', ($Crl -join '\n')) | Out-Null
  Native certutil @('-setreg', 'CA\CACertPublicationURLs', ($Aia -join '\n')) | Out-Null
  Restart-Service -Name CertSvc
}

function Request-Certificate([string]$Name, [string]$Config, [string[]]$Extensions) {
  $dir = Join-Path $Out 'certificates'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $inf = Join-Path $dir "$Name.inf"
  $csr = Join-Path $dir "$Name.req"
  $cer = Join-Path $dir "$Name.cer"
  $dns = "$Name.lab.invalid"
  $lines = @(
    '[Version]', 'Signature="$Windows NT$"', '[NewRequest]',
    "Subject=`"CN=$dns`"", 'KeyLength=2048', 'KeyAlgorithm=RSA',
    'ProviderName="Microsoft Software Key Storage Provider"', 'MachineKeySet=TRUE', 'Exportable=FALSE',
    'RequestType=PKCS10', $(if ($Name -eq 'ocsp-signer') { 'KeyUsage=0x80' } else { 'KeyUsage=0xa0' }),
    "KeyContainer=CertOpsRevocation-$Name-$([Guid]::NewGuid().ToString('N'))",
    '[Extensions]') + $Extensions
  Set-Content -LiteralPath $inf -Value $lines -Encoding ascii
  Native certreq @('-new', '-q', $inf, $csr) | Out-Null
  $request = New-Object -ComObject CertificateAuthority.Request
  # The service reports "running" before its request interface answers after a restart.
  $disposition = $null
  foreach ($attempt in 1..20) {
    try { $disposition = $request.Submit(0x100, (Get-Content -LiteralPath $csr -Raw), '', $Config); break }
    catch { if ($attempt -eq 20 -or $_.Exception.Message -notmatch '0x800706ba') { throw }; Start-Sleep -Seconds 3 }
  }
  $requestId = $request.GetRequestId()
  if ($disposition -ne 5 -or $requestId -le 0) { throw "Expected a pending request for ${Name}: disposition=$disposition request=$requestId" }
  Native certutil @('-config', $Config, '-resubmit', "$requestId") | Out-Null
  Native certreq @('-retrieve', '-q', '-config', $Config, "$requestId", $cer) | Out-Null
  return $cer
}

function Issue-Certificate([string]$Name, [string]$Phase, [string]$Config) {
  $dns = "$Name.lab.invalid"
  $cer = Request-Certificate -Name $Name -Config $Config -Extensions @('2.5.29.17="{text}"', "_continue_=`"dns=$dns`"", '2.5.29.37="{text}1.3.6.1.5.5.7.3.1"')
  $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)
  $dump = Native certutil @('-dump', $cer)
  $serial = [regex]::Match($dump, 'Serial Number:\s*([0-9a-fA-F]+)').Groups[1].Value
  if (-not $serial) { throw "No serial for $Name" }
  $script:state.certs += [ordered]@{ name = $Name; phase = $Phase; serial = $serial; dns = $dns; derBase64 = [Convert]::ToBase64String($certificate.RawData) }
  Save-State
}

function Get-Serial([string]$Name) {
  $entry = $script:state.certs | Where-Object { $_.name -eq $Name }
  if (-not $entry) { throw "Unknown certificate $Name" }
  return $entry.serial
}

function Probe([string]$Url) {
  try { $response = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec 20; return [int]$response.StatusCode }
  catch { if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode.value__ }; return -1 }
}

function Remove-OwnedCaCertificates([string]$CaName) {
  # The certificate provider's Remove-Item has no -DeleteKey parameter in PowerShell 7; use the store API.
  foreach ($storeName in @('Root', 'My', 'CA')) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($storeName, 'LocalMachine')
    $store.Open('ReadWrite')
    try {
      foreach ($certificate in @($store.Certificates | Where-Object { $_.Subject -eq "CN=$CaName" })) { $store.Remove($certificate) }
      if (@($store.Certificates | Where-Object { $_.Subject -eq "CN=$CaName" }).Count) { throw "Owned CA certificate remains in $storeName" }
    } finally { $store.Close() }
  }
}

if ($Mode -eq 'Provision') {
  Assert-DisposableRunner
  if ((Test-Path -LiteralPath $StatePath) -or (Test-Path -LiteralPath $Lab)) { throw 'Previous lab state exists; refusing to reuse' }
  if ((Get-WindowsFeature ADCS-Cert-Authority).Installed -or (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration')) { throw 'Existing CA detected; refusing changes' }
  $ip = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -match '^10\.' -or $_.IPAddress -match '^192\.168\.' -or $_.IPAddress -match '^172\.(1[6-9]|2\d|3[01])\.' } | Select-Object -First 1 -ExpandProperty IPAddress
  if (-not $ip) { throw 'No private IPv4 address is available for the CDP responder' }
  $caName = 'CertOpsRevocationLab-' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
  $siteName = 'CertOpsRevocation-' + [Guid]::NewGuid().ToString('N')
  $www = Join-Path $Lab 'www'
  $script:state = [ordered]@{
    scope = 'adcs-revocation-trial'; candidateSha = $env:GITHUB_SHA; image = $env:ImageVersion
    ip = $ip; caName = $caName; siteName = $siteName; www = $www; siteId = $null; logDir = $null
    caDerBase64 = $null; otherCaPem = $null; ocspLogDir = $null; certs = @(); probes = [ordered]@{}; crlFiles = @(); ocsp = $null
    owned = [ordered]@{ lab = $false; webRole = $false; adcsRole = $false; ca = $false; site = $false; defaultSiteStopped = $false; onlineRole = $false }
    cleanup = 'pending'; cleanupErrors = @()
  }
  $script:state.owned.lab = $true
  New-Item -ItemType Directory -Path $Lab, $www, (Join-Path $www 'cdp'), (Join-Path $www 'wrong'), (Join-Path $www 'stale') | Out-Null
  Save-State

  $script:state.owned.webRole = -not (Get-WindowsFeature Web-Server).Installed
  Save-State
  $web = Install-WindowsFeature Web-Server -IncludeManagementTools
  if (-not $web.Success -or $web.RestartNeeded -ne 'No') { throw 'IIS installation requires a reboot or failed' }

  $script:state.owned.adcsRole = $true
  Save-State
  $adcs = Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools
  if (-not $adcs.Success -or $adcs.RestartNeeded -ne 'No') { throw 'AD CS installation requires a reboot or failed' }
  Install-AdcsCertificationAuthority -CAType StandaloneRootCA -CACommonName $caName -CryptoProviderName 'RSA#Microsoft Software Key Storage Provider' -KeyLength 2048 -HashAlgorithmName SHA256 -ValidityPeriod Years -ValidityPeriodUnits 2 -Force | Out-Null
  $script:state.owned.ca = $true
  Save-State
  $config = "$env:COMPUTERNAME\$caName"

  # CRL period and delta period (delta CRLs are what the agent checks after the base CRL).
  Native certutil @('-setreg', 'CA\CRLPeriodUnits', '2') | Out-Null
  Native certutil @('-setreg', 'CA\CRLPeriod', 'Days') | Out-Null
  Native certutil @('-setreg', 'CA\CRLDeltaPeriodUnits', '1') | Out-Null
  Native certutil @('-setreg', 'CA\CRLDeltaPeriod', 'Days') | Out-Null
  Restart-Service -Name CertSvc

  Import-Module WebAdministration
  $default = Get-Website -Name 'Default Web Site' -ErrorAction SilentlyContinue
  if ($default -and $default.State -eq 'Started') { Stop-Website -Name 'Default Web Site'; $script:state.owned.defaultSiteStopped = $true; Save-State }
  New-Website -Name $siteName -PhysicalPath $www -IPAddress $ip -Port 80 | Out-Null
  $script:state.owned.site = $true
  # Windows Server 2022 images already map .crl; only a duplicate-entry error is tolerated.
  try { Add-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/staticContent' -Name '.' -Value @{ fileExtension = '.crl'; mimeType = 'application/pkix-crl' } }
  catch { if ($_.Exception.Message -notmatch 'duplicate') { throw } }
  $site = Get-Website -Name $siteName
  $script:state.siteId = $site.Id
  $script:state.logDir = Join-Path ([Environment]::ExpandEnvironmentVariables('%SystemDrive%')) "inetpub\logs\LogFiles\W3SVC$($site.Id)"
  Save-State

  $ldap = 'ldap:///CN=%7%8,CN=CDP,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=invalid'
  $aia = @("1:$www\cdp\%1_%3%4.crt", "2:http://$ip/cdp/%1_%3%4.crt")
  $httpCrl = "54:http://$ip/cdp/%3%8%9.crl"
  $localCrl = "65:$www\cdp\%3%8%9.crl"

  # Phase A: LDAP only in the certificate CDP.
  Set-Publication -Crl @($localCrl, "2:$ldap") -Aia $aia
  Issue-Certificate -Name 'ldap-only' -Phase 'A' -Config $config

  # Phase B: LDAP first, HTTP second (the common AD CS default order).
  Set-Publication -Crl @("2:$ldap", $httpCrl, $localCrl) -Aia $aia
  Issue-Certificate -Name 'ldap-first-http' -Phase 'B' -Config $config

  # Phase C: HTTP only. Good, one certificate per reason code, and a hold that is released.
  Set-Publication -Crl @($httpCrl, $localCrl) -Aia $aia
  Issue-Certificate -Name 'good' -Phase 'C' -Config $config
  $reasonNames = @{ 0 = 'reason-0-unspecified'; 1 = 'reason-1-keyCompromise'; 2 = 'reason-2-cACompromise'; 3 = 'reason-3-affiliationChanged'; 4 = 'reason-4-superseded'; 5 = 'reason-5-cessationOfOperation'; 6 = 'reason-6-certificateHold' }
  foreach ($reason in 0..6) { Issue-Certificate -Name $reasonNames[$reason] -Phase 'C' -Config $config }
  Issue-Certificate -Name 'hold-released' -Phase 'C' -Config $config

  $caCer = Join-Path $Out 'ca.cer'
  Native certutil @('-config', $config, '-ca.cert', $caCer) | Out-Null
  $script:state.caDerBase64 = [Convert]::ToBase64String([Security.Cryptography.X509Certificates.X509Certificate2]::new($caCer).RawData)
  Save-State

  foreach ($reason in 0..5) { Native certutil @('-config', $config, '-revoke', (Get-Serial $reasonNames[$reason]), "$reason") | Out-Null }
  Native certutil @('-config', $config, '-revoke', (Get-Serial $reasonNames[6]), '6') | Out-Null
  Native certutil @('-config', $config, '-revoke', (Get-Serial 'hold-released'), '6') | Out-Null
  Native certutil @('-config', $config, '-crl') | Out-Null
  # Release the hold (reason 8 = removeFromCRL); the delta must then show the removal.
  Native certutil @('-config', $config, '-revoke', (Get-Serial 'hold-released'), '8') | Out-Null
  Native certutil @('-config', $config, '-crl') | Out-Null

  $base = Join-Path $www "cdp\$caName.crl"
  $delta = Join-Path $www "cdp\$caName+.crl"
  if (-not (Test-Path -LiteralPath $base)) { throw 'Base CRL was not published to the CDP directory' }
  if (-not (Test-Path -LiteralPath $delta)) { throw 'Delta CRL with a "+" in its name was not published' }
  Native certutil @('-dump', $base) | Set-Content -LiteralPath (Join-Path $Out 'crl-base.txt') -Encoding utf8
  Native certutil @('-dump', $delta) | Set-Content -LiteralPath (Join-Path $Out 'crl-delta.txt') -Encoding utf8
  $script:state.crlFiles = @(Get-ChildItem -LiteralPath (Join-Path $www 'cdp') | ForEach-Object { $_.Name })
  $script:state.probes = [ordered]@{
    base = Probe "http://$ip/cdp/$caName.crl"
    deltaPlus = Probe "http://$ip/cdp/$caName+.crl"
    deltaEncodedPlus = Probe "http://$ip/cdp/$caName%2B.crl"
  }
  Save-State

  # Phase D: a CDP that is served from a directory we overwrite with a CRL from another CA.
  Set-Publication -Crl @("54:http://$ip/wrong/%3%8%9.crl", "65:$www\wrong\%3%8%9.crl") -Aia $aia
  Issue-Certificate -Name 'wrong-ca' -Phase 'D' -Config $config

  # Phase E: an expired CRL signed by this CA, a refused connection and a missing file.
  Set-Publication -Crl @("54:http://$ip/stale/%3%8%9.crl", $localCrl) -Aia $aia
  Issue-Certificate -Name 'stale-crl' -Phase 'E' -Config $config
  Set-Publication -Crl @("54:http://${ip}:8099/closed/%3%8%9.crl", $localCrl) -Aia $aia
  Issue-Certificate -Name 'unreachable-crl' -Phase 'E' -Config $config
  Set-Publication -Crl @("54:http://$ip/missing/%3%8%9.crl", $localCrl) -Aia $aia
  Issue-Certificate -Name 'missing-crl' -Phase 'E' -Config $config
  $caThumbprint = [Security.Cryptography.X509Certificates.X509Certificate2]::new($caCer).Thumbprint
  # certutil -sign returned a list that was still valid, so build it with the authority's own key.
  $caWithKey = Get-Item -LiteralPath "Cert:\LocalMachine\My\$caThumbprint"
  $number = [System.Numerics.BigInteger]::Zero
  $builder = [Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::Load([IO.File]::ReadAllBytes($base), [ref]$number)
  $expired = $builder.Build($caWithKey, $number, [DateTimeOffset]::UtcNow.AddDays(-5), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1, [DateTimeOffset]::UtcNow.AddDays(-10))
  [IO.File]::WriteAllBytes((Join-Path $www "stale\$caName.crl"), $expired)
  Native certutil @('-dump', (Join-Path $www "stale\$caName.crl")) | Set-Content -LiteralPath (Join-Path $Out 'crl-stale.txt') -Encoding utf8
  Get-Content -LiteralPath (Join-Path $Out 'crl-stale.txt') | Select-String -Pattern 'ThisUpdate|NextUpdate|CRL Number' | ForEach-Object { Write-Host "expired list: $($_.Line.Trim())" }

  # Phase F: the Windows Online Responder, with a signing certificate issued by this CA.
  $ocspRole = Install-WindowsFeature ADCS-Online-Cert -IncludeManagementTools
  $script:state.owned.onlineRole = [bool]$ocspRole.Success
  Save-State
  if (-not $ocspRole.Success -or $ocspRole.RestartNeeded -ne 'No') { throw 'Online Responder installation requires a reboot or failed' }
  Install-AdcsOnlineResponder -Force | Out-Null
  # The responder web proxy lives in the default site. A separate port keeps its requests countable.
  $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
  Native $appcmd @('set', 'site', 'Default Web Site', "/bindings:http/${ip}:8085:") | Out-Null
  Native $appcmd @('start', 'site', 'Default Web Site') | Out-Null
  Native $appcmd @('list', 'app') | Write-Host
  $script:state.ocspLogDir = Join-Path ([Environment]::ExpandEnvironmentVariables('%SystemDrive%')) "inetpub\logs\LogFiles\W3SVC$((Get-Website -Name 'Default Web Site').Id)"
  Native certutil @('-setreg', 'policy\EditFlags', '+EDITF_ENABLEOCSPREVNOCHECK') | Out-Null
  $ocspAia = $aia + "32:http://${ip}:8085/ocsp"
  Set-Publication -Crl @($httpCrl, $localCrl) -Aia $aia
  $signerFile = Request-Certificate -Name 'ocsp-signer' -Config $config -Extensions @('2.5.29.37="{text}1.3.6.1.5.5.7.3.9"', '1.3.6.1.5.5.7.48.1.5=Empty')
  Native certreq @('-accept', '-q', '-machine', $signerFile) | Out-Null
  $signerThumbprint = [Security.Cryptography.X509Certificates.X509Certificate2]::new($signerFile).Thumbprint
  $signer = Get-Item -LiteralPath "Cert:\LocalMachine\My\$signerThumbprint"
  $signerDump = Native certutil @('-dump', $signerFile)
  $signerDump | Set-Content -LiteralPath (Join-Path $Out 'ocsp-signer.txt') -Encoding utf8
  # Only the responder's service account may read its signing key.
  $keyName = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($signer).Key.UniqueName
  $keyFile = Join-Path $env:ProgramData "Microsoft\Crypto\Keys\$keyName"
  if (-not (Test-Path -LiteralPath $keyFile)) { throw 'The OCSP signing key file was not found' }
  Native icacls @($keyFile, '/grant', '*S-1-5-20:R') | Out-Null

  Set-Publication -Crl @($localCrl) -Aia $ocspAia
  foreach ($name in 'ocsp-good', 'ocsp-revoked') { Issue-Certificate -Name $name -Phase 'F' -Config $config }
  Set-Publication -Crl @($httpCrl, $localCrl) -Aia $ocspAia
  Issue-Certificate -Name 'ocsp-and-crl' -Phase 'F' -Config $config
  Set-Publication -Crl @($httpCrl, $localCrl) -Aia $aia
  Issue-Certificate -Name 'revoked-in-delta-only' -Phase 'G' -Config $config
  Native certutil @('-config', $config, '-revoke', (Get-Serial 'ocsp-revoked'), '1') | Out-Null
  Native certutil @('-config', $config, '-crl') | Out-Null
  # Phase G: revoked after the base CRL, published in the delta CRL alone.
  Native certutil @('-config', $config, '-revoke', (Get-Serial 'revoked-in-delta-only'), '1') | Out-Null
  Native certutil @('-config', $config, '-crl', 'delta') | Out-Null
  $deltaSerial = Get-Serial 'revoked-in-delta-only'
  $baseText = Native certutil @('-dump', $base); $deltaText = Native certutil @('-dump', $delta)
  if ($baseText -match $deltaSerial -or $deltaText -notmatch $deltaSerial) { throw 'The delta-only revocation is not in the delta CRL alone' }

  $admin = New-Object -ComObject 'CertAdm.OCSPAdmin'
  [void]$admin.GetConfiguration($env:COMPUTERNAME, $false)
  $entry = $admin.OCSPCAConfigurationCollection.CreateCAConfiguration('certops-lab', [byte[]][Convert]::FromBase64String($script:state.caDerBase64))
  # Silent, signer issued by the CA, signer assigned by hand, responder identified by its key.
  $entry.SigningFlags = [int]0x69
  $entry.SigningCertificate = [byte[]]$signer.RawData
  $entry.HashAlgorithm = 'SHA256'
  $entry.ProviderCLSID = '{4956d17f-88fd-4198-b287-1e6e65883b19}'
  $properties = [Array]::CreateInstance([object], 1, 2)
  $properties[0, 0] = 'BaseCrlUrls'
  $properties[0, 1] = [string[]]@("http://$ip/cdp/$caName.crl")
  $entry.ProviderProperties = $properties
  [void]$admin.SetConfiguration($env:COMPUTERNAME, $false)
  Restart-Service -Name OCSPSvc -Force
  $code = $null
  foreach ($attempt in 1..20) {
    Start-Sleep -Seconds 3
    $check = New-Object -ComObject 'CertAdm.OCSPAdmin'
    [void]$check.GetConfiguration($env:COMPUTERNAME, $false)
    $entries = @(foreach ($item in $check.OCSPCAConfigurationCollection) { $item })
    if ($entries.Count -ne 1) { Write-Host "Online Responder configurations: $($entries.Count)"; continue }
    $code = [int]$entries[0].ErrorCode
    Write-Host "Online Responder error code: 0x$($code.ToString('X8'))"
    if ($code -eq 0) { break }
  }
  $script:state.ocsp = [ordered]@{ url = "http://${ip}:8085/ocsp"; errorCode = $code; noCheck = [bool]($signerDump -match '1\.3\.6\.1\.5\.5\.7\.48\.1\.5') }
  Save-State
  if ($code -ne 0) {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-OnlineResponder*' } -MaxEvents 10 -ErrorAction SilentlyContinue | Format-List TimeCreated, Id, Message | Out-String | Write-Host
    throw "The Online Responder reports error $code"
  }

  $openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
  if (-not $openssl) { $openssl = 'C:\Program Files\Git\usr\bin\openssl.exe' }
  if (-not (Test-Path -LiteralPath $openssl)) { throw 'openssl is unavailable for the other-CA case' }
  $otherDir = Join-Path $Lab 'other-ca'
  New-Item -ItemType Directory -Path $otherDir | Out-Null
  Push-Location $otherDir
  try {
    Native $openssl @('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'other.key', '-out', 'other.pem', '-subj', '/CN=Other Lab CA', '-days', '2') | Out-Null
    # openssl rejects an index with a stray blank line, so write a zero-byte file.
    [IO.File]::WriteAllBytes((Join-Path $otherDir 'other-index.txt'), [byte[]]@())
    Set-Content -LiteralPath 'other-crlnumber.txt' -Value '1000' -Encoding ascii
    $cnf = @('[ ca ]', 'default_ca = CA_default', '[ CA_default ]', 'database = other-index.txt', 'crlnumber = other-crlnumber.txt',
      'default_md = sha256', 'default_crl_days = 1', 'certificate = other.pem', 'private_key = other.key')
    Set-Content -LiteralPath 'other.cnf' -Value $cnf -Encoding ascii
    Native $openssl @('ca', '-config', 'other.cnf', '-gencrl', '-out', 'other-crl.pem') | Out-Null
    Native $openssl @('crl', '-in', 'other-crl.pem', '-outform', 'DER', '-out', 'other.crl') | Out-Null
    Copy-Item -LiteralPath 'other.crl' -Destination (Join-Path $www "wrong\$caName.crl") -Force
  } finally { Pop-Location }

  $script:state.otherCaPem = Get-Content -LiteralPath (Join-Path $otherDir 'other.pem') -Raw
  $script:state.certs = @($script:state.certs)
  Save-State
  Write-Host "Provisioned $($script:state.certs.Count) certificates for $caName on $ip"
}

if ($Mode -eq 'Cleanup') {
  if (-not (Test-Path -LiteralPath $StatePath)) { Write-Host 'No state file; nothing owned to clean up'; exit 0 }
  $script:state = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json -AsHashtable
  $owned = $script:state.owned
  $actions = @(
    { if ($owned.site) { Import-Module WebAdministration; if (Get-Website -Name $script:state.siteName -ErrorAction SilentlyContinue) { Remove-Website -Name $script:state.siteName } } },
    { if ($owned.ca) { Uninstall-AdcsCertificationAuthority -Force | Out-Null } },
    { Remove-OwnedCaCertificates -CaName $script:state.caName },
    { if ($owned.onlineRole) { Uninstall-AdcsOnlineResponder -Force | Out-Null } },
    { if ($owned.onlineRole) { $removed = Uninstall-WindowsFeature ADCS-Online-Cert; if (-not $removed.Success) { throw 'Online Responder removal failed' } } },
    { if ($owned.adcsRole) { $removed = Uninstall-WindowsFeature ADCS-Cert-Authority; if (-not $removed.Success) { throw 'AD CS removal failed' } } },
    { if ($owned.webRole) { $removed = Uninstall-WindowsFeature Web-Server; if (-not $removed.Success) { throw 'IIS removal failed' } } },
    { if ($owned.lab -and $Lab -eq 'C:\certops-revocation-lab') { Remove-Item -LiteralPath $Lab -Recurse -Force } }
  )
  foreach ($action in $actions) {
    try { & $action } catch { $script:state.cleanupErrors += $_.Exception.Message }
  }
  $script:state.cleanup = if ($script:state.cleanupErrors.Count) { 'failed' } else { 'completed' }
  $script:state | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $StatePath -Encoding utf8
  if ($script:state.cleanupErrors.Count) { throw "Owned resource cleanup failed: $($script:state.cleanupErrors -join '; ')" }
  Write-Host 'Owned lab resources removed'
}
