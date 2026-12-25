# Trial qualification for the observed-revocation agent path (PR 1137).
# Provision: a standalone AD CS root on a disposable GitHub-hosted Windows runner, HTTP CDP and AIA
# served by IIS on a private IPv4 address, base and delta CRLs, certificates for every AD CS
# revocation reason, an unhold, a LDAP-only and a LDAP-then-HTTP certificate, and a CRL signed by a
# different CA. Cleanup: removes only what the state file records as owned.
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

function Issue-Certificate([string]$Name, [string]$Phase, [string]$Config) {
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
    'RequestType=PKCS10', 'KeyUsage=0xa0',
    "KeyContainer=CertOpsRevocation-$Name-$([Guid]::NewGuid().ToString('N'))",
    '[Extensions]', '2.5.29.17="{text}"', "_continue_=`"dns=$dns`"", '2.5.29.37="{text}1.3.6.1.5.5.7.3.1"')
  Set-Content -LiteralPath $inf -Value $lines -Encoding ascii
  Native certreq @('-new', '-q', $inf, $csr) | Out-Null
  $request = New-Object -ComObject CertificateAuthority.Request
  $disposition = $request.Submit(0x100, (Get-Content -LiteralPath $csr -Raw), '', $Config)
  $requestId = $request.GetRequestId()
  if ($disposition -ne 5 -or $requestId -le 0) { throw "Expected a pending request for ${Name}: disposition=$disposition request=$requestId" }
  Native certutil @('-config', $Config, '-resubmit', "$requestId") | Out-Null
  Native certreq @('-retrieve', '-q', '-config', $Config, "$requestId", $cer) | Out-Null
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
    caDerBase64 = $null; certs = @(); probes = [ordered]@{}; crlFiles = @(); ocsp = $null
    owned = [ordered]@{ lab = $false; webRole = $false; adcsRole = $false; ca = $false; site = $false; defaultSiteStopped = $false; onlineRole = $false }
    cleanup = 'pending'; cleanupErrors = @()
  }
  $script:state.owned.lab = $true
  New-Item -ItemType Directory -Path $Lab, $www, (Join-Path $www 'cdp'), (Join-Path $www 'wrong') | Out-Null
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
  Set-Publication -Crl @($httpCrl, $localCrl) -Aia $aia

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

  try {
    $ocsp = Install-WindowsFeature ADCS-Online-Cert -IncludeManagementTools
    $script:state.owned.onlineRole = [bool]$ocsp.Success
    $script:state.ocsp = [ordered]@{ success = [bool]$ocsp.Success; restartNeeded = [string]$ocsp.RestartNeeded; exitCode = [string]$ocsp.ExitCode; configured = $false; note = 'Responder role installed only; no revocation configuration or OCSP signing certificate in this trial' }
  } catch { $script:state.ocsp = [ordered]@{ success = $false; error = $_.Exception.Message; configured = $false } }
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
    { if ($owned.defaultSiteStopped) { Import-Module WebAdministration; Start-Website -Name 'Default Web Site' } },
    { if ($owned.ca) { Uninstall-AdcsCertificationAuthority -Force | Out-Null } },
    { Remove-OwnedCaCertificates -CaName $script:state.caName },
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
