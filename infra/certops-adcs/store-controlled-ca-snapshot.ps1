<#
Read the dedicated qualification CA locally under the reviewed lab observer.
Retain the JSON privately. This performs no submissions or service changes.
Use the before snapshot's throughRecordId as AfterRecordId for the after pass.
#>
param(
    [Parameter(Mandatory)][ValidateSet('before', 'after')][string]$Phase,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ManifestSha256,
    [Parameter(Mandatory)][guid]$ExpectedCaVmId,
    [Parameter(Mandatory)][ValidatePattern('^certops-adcs-(?:[a-f0-9]{10}-[a-z0-9]+|[a-f0-9]{16,32}-store)\.example\.test$')][string]$Subject,
    [Parameter(Mandatory)][long]$ExpiresUnixMs,
    [long]$AfterRecordId,
    [switch]$OutputUtf8
)
$ErrorActionPreference = 'Stop'
$caConfig = 'tt-ca.lab.certops.test\TTQualificationRoot'
$root = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$clock = [Diagnostics.Stopwatch]::StartNew()
$started = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()

function Assert-ObservationWindow {
    if ($clock.ElapsedMilliseconds -ge 30000 -or [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -ge $ExpiresUnixMs) {
        throw 'Controlled CA observation exceeded its window'
    }
}

function Get-PublicSha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-CaIdentity {
    if ((Get-ItemPropertyValue -LiteralPath $root -Name Active) -cne 'TTQualificationRoot') {
        throw 'Original active lab CA required'
    }
    $properties = Get-ItemProperty -LiteralPath "$root\TTQualificationRoot"
    $thumb = @($properties.CACertHash)
    if ($thumb.Count -ne 1 -or $thumb[0] -notmatch '^[a-f0-9]{40}$' -or $properties.AuditFilter -ne 127) {
        throw 'Original CA certificate and configured audit filter required'
    }
    $certificate = Get-Item -LiteralPath "Cert:\LocalMachine\My\$($thumb[0])"
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='CertSvc'"
        if ($service.State -cne 'Running' -or $service.ProcessId -lt 1) { throw 'Original CertSvc is not running' }
        $process = Get-Process -Id $service.ProcessId
        try {
            $creation = $process.StartTime.ToUniversalTime().ToFileTimeUtc()
            if ($process.HasExited -or $process.ProcessName -ine 'certsrv') { throw 'Original CertSvc lifetime is unavailable' }
            [ordered]@{
                config = $caConfig
                vmId = $vmId.ToString('D')
                pid = [int]$service.ProcessId
                creationFileTime = [string]$creation
                certificateDerB64 = [Convert]::ToBase64String($certificate.RawData)
            }
        } finally { $process.Dispose() }
    } finally { $certificate.Dispose() }
}

function Get-SecurityPosition {
    Assert-ObservationWindow
    $session = [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $pathType = [Diagnostics.Eventing.Reader.PathType]::LogName
    $log = [Diagnostics.Eventing.Reader.EventLogConfiguration]::new('Security')
    try { if (-not $log.IsEnabled) { throw 'Security log is disabled' } }
    finally { $log.Dispose() }
    $info = $session.GetLogInformation('Security', $pathType)
    if (-not $info.CreationTime -or $info.OldestRecordNumber -lt 1) { throw 'Security log identity unavailable' }
    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new('Security', $pathType)
    $query.ReverseDirection = $true
    $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    try {
        $entry = $reader.ReadEvent([TimeSpan]::FromSeconds(2))
        try {
            if (-not $entry -or $entry.RecordId -lt $info.OldestRecordNumber) { throw 'Security log tail unavailable' }
            [ordered]@{
                logCreatedFileTime = [string]$info.CreationTime.ToUniversalTime().ToFileTimeUtc()
                oldestRecordId = [long]$info.OldestRecordNumber
                throughRecordId = [long]$entry.RecordId
            }
        } finally { if ($entry) { $entry.Dispose() } }
    } finally { $reader.Dispose() }
}

function Read-SecurityInterval([long]$Floor, [long]$Tail) {
    if ($Floor -eq $Tail) { return }
    $pathType = [Diagnostics.Eventing.Reader.PathType]::LogName
    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new('Security', $pathType,
        "*[System[(EventRecordID > $Floor) and (EventRecordID <= $Tail)]]")
    $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    try {
        for ($id = $Floor + 1; $id -le $Tail; $id++) {
            Assert-ObservationWindow
            $entry = $reader.ReadEvent([TimeSpan]::FromSeconds(2))
            try {
                if (-not $entry -or $entry.RecordId -ne $id -or $entry.LogName -cne 'Security') {
                    throw 'Security log sequence gap'
                }
                $record = [ordered]@{ recordId = [string]$id; eventId = [int]$entry.Id }
                if ($entry.Id -in 4886, 4887, 4888, 4889) {
                    if ($entry.ProviderName -cne 'Microsoft-Windows-Security-Auditing') {
                        throw 'Unexpected CA audit provider'
                    }
                    $text = $entry.ToXml()
                    $bytes = $utf8.GetBytes($text)
                    if ($bytes.Length -gt 32768) { throw 'CA audit XML exceeded its bound' }
                    $xml = [xml]$text
                    $requestField = @($xml.Event.EventData.Data | Where-Object { $_.GetAttribute('Name') -ieq 'RequestId' })
                    if ($requestField.Count -ne 1 -or $requestField[0].InnerText -notmatch '^[1-9][0-9]{0,9}$') {
                        throw 'Native CA audit RequestId unavailable'
                    }
                    $record.requestId = [int]$requestField[0].InnerText
                    $record.xmlSha256 = Get-PublicSha256 $bytes
                    $record.xml = $text
                }
                $record
            } finally { if ($entry) { $entry.Dispose() } }
        }
        $remaining = $reader.ReadEvent([TimeSpan]::FromSeconds(2))
        if ($remaining) { $remaining.Dispose(); throw 'Unexpected Security log results' }
        $status = @($reader.LogStatus)
        if ($status.Count -ne 1 -or $status[0].StatusCode -ne 0) { throw 'Security log query failed' }
    } finally { $reader.Dispose() }
}

function Read-OptionalPublicDer([string]$Value) {
    if (-not $Value) { return $null }
    if ($Value.Length -gt 87384) { throw 'Public CA row exceeded its bound' }
    $bytes = [Convert]::FromBase64String($Value)
    if ($bytes.Length -gt 65536) { throw 'Public CA row exceeded its bound' }
    return ,$bytes
}

function Get-CaRows {
    $view = New-Object -ComObject CertificateAuthority.View
    $rows = $null
    try {
        $null = $view.OpenConnection($caConfig)
        $names = @('RequestID', 'CommonName', 'RequesterName', 'Disposition', 'RawRequest', 'RawCertificate')
        $view.SetResultColumnCount($names.Count)
        foreach ($name in $names) {
            if ($name -eq 'Disposition') {
                $indices = @(foreach ($alias in 'Request.Disposition', 'Disposition') {
                    try { $view.GetColumnIndex($false, $alias) } catch {}
                })
                $unique = @($indices | Select-Object -Unique)
                if ($unique.Count -ne 1) { throw 'Native disposition column unavailable or ambiguous' }
                $view.SetResultColumn($unique[0])
            } else { $view.SetResultColumn($view.GetColumnIndex($false, $name)) }
        }
        $rows = $view.OpenView()
        $count = 0
        while ($rows.Next() -ne -1) {
            Assert-ObservationWindow
            if (++$count -gt 2048) { throw 'CA request view exceeded the isolated qualification bound' }
            $columns = $rows.EnumCertViewColumn()
            $values = @()
            try {
                while ($columns.Next() -ne -1) {
                    $format = if ($values.Count -ge 4) { 1 } else { 0 }
                    $values += ,$columns.GetValue($format)
                }
            } finally { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($columns) }
            if ($values.Count -ne 6 -or $values[0] -le 0) { throw 'Malformed native CA row' }
            $rawRequest = Read-OptionalPublicDer $values[4]
            $rawCertificate = Read-OptionalPublicDer $values[5]
            $owned = [string]$values[1] -ieq $Subject
            if ($owned -and [string]$values[2] -ine 'TTQUAL\tt-agent$') { throw 'Foreign requester for the campaign subject' }
            [ordered]@{
                requestId = [int]$values[0]
                commonName = [string]$values[1]
                requester = [string]$values[2]
                disposition = [int]$values[3]
                requestSha256 = if ($rawRequest) { Get-PublicSha256 $rawRequest } else { $null }
                certificateSha256 = if ($rawCertificate) { Get-PublicSha256 $rawCertificate } else { $null }
                requestDerB64 = if ($owned -and $rawRequest) { [Convert]::ToBase64String($rawRequest) } else { $null }
                certificateDerB64 = if ($owned -and $rawCertificate) { [Convert]::ToBase64String($rawCertificate) } else { $null }
            }
        }
    } finally {
        if ($rows) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($rows) }
        $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
}

Assert-ObservationWindow
if ([Environment]::MachineName -ine 'tt-ca' -or (Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test') {
    throw 'Run the controlled CA observer on the original dedicated CA'
}
$request = [Net.HttpWebRequest]::Create('http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01&format=text')
$request.Proxy = $null
$request.AllowAutoRedirect = $false
$request.Timeout = 3000
$request.ReadWriteTimeout = 3000
$request.Headers.Add('Metadata', 'true')
$response = $request.GetResponse()
try {
    if ($response.ContentLength -gt 64) { throw 'Unexpected CA VM identity response' }
    $identityReader = [IO.StreamReader]::new($response.GetResponseStream(), $utf8)
    try {
        $identityBuffer = [char[]]::new(65)
        $size = $identityReader.ReadBlock($identityBuffer, 0, 65)
        if ($size -gt 64) { throw 'Unexpected CA VM identity response' }
        $vmId = [guid]::Parse([string]::new($identityBuffer, 0, $size).Trim())
    } finally { $identityReader.Dispose() }
} finally { $response.Dispose() }
if ($vmId -ne $ExpectedCaVmId) { throw 'CA VM differs from the registered campaign' }

if (-not ('StoreControlledCaAudit' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class StoreControlledCaAudit {
    [StructLayout(LayoutKind.Sequential)]
    private struct Policy {
        public Guid Subcategory;
        public uint Mask;
        public Guid Category;
    }
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AuditQuerySystemPolicy(ref Guid category, uint count, out IntPtr result);
    [DllImport("advapi32.dll")]
    private static extern void AuditFree(IntPtr result);
    public static uint Read() {
        var category = new Guid("0cce9221-69ae-11d9-bed3-505054503030");
        IntPtr result;
        if (!AuditQuerySystemPolicy(ref category, 1, out result))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try {
            var policy = (Policy)Marshal.PtrToStructure(result, typeof(Policy));
            if (policy.Subcategory != category) throw new InvalidOperationException("Unexpected audit subcategory");
            return policy.Mask;
        } finally { AuditFree(result); }
    }
}
'@
}

if ([StoreControlledCaAudit]::Read() -ne 3) { throw 'Effective Certification Services audit policy is required' }
$original = Get-CaIdentity
$rows = @(Get-CaRows)
$position = Get-SecurityPosition
$floor = if ($Phase -ceq 'before' -and $AfterRecordId -eq 0) { $position.throughRecordId } else { $AfterRecordId }
if (($Phase -ceq 'before' -and $AfterRecordId -ne 0) -or
    $floor -lt $position.oldestRecordId -or $floor -gt $position.throughRecordId -or
    $position.throughRecordId - $floor -gt 4096) {
    throw 'Original Security cursor was unavailable or outside the bounded observation window'
}
$records = @(Read-SecurityInterval $floor $position.throughRecordId)
$confirmed = Get-SecurityPosition
if ($confirmed.logCreatedFileTime -cne $position.logCreatedFileTime -or
    $confirmed.oldestRecordId -gt $floor -or $confirmed.throughRecordId -lt $position.throughRecordId -or
    [StoreControlledCaAudit]::Read() -ne 3 -or
    (Get-CaIdentity | ConvertTo-Json -Compress) -cne ($original | ConvertTo-Json -Compress)) {
    throw 'CA identity, audit policy or Security cursor changed during the observation'
}
Assert-ObservationWindow
$json = [ordered]@{
    schema = 'certops-adcs-store-controlled-ca-snapshot-v1'
    phase = $Phase
    manifestSha256 = $ManifestSha256
    subject = $Subject
    startedUnixMs = $started
    observedUnixMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    ca = $original
    rows = $rows
    audit = [ordered]@{
        enabled = $true
        policyMask = 3
        caFilter = 127
        logCreatedFileTime = $position.logCreatedFileTime
        oldestRecordId = [string]$confirmed.oldestRecordId
        throughRecordId = [string]$position.throughRecordId
        afterRecordId = [string]$floor
        records = $records
    }
} | ConvertTo-Json -Depth 7 -Compress
if ($utf8.GetByteCount($json) -gt 2097152) { throw 'Controlled CA export exceeded its private retention bound' }
Assert-ObservationWindow
if ($OutputUtf8) {
    [Console]::OutputEncoding = $utf8
    [Console]::Out.Write($json)
} else {
    Write-Output $json
}
