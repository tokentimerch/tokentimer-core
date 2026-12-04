<#
Read-only bounded CertView export of the isolated CA request population. Run before and after
the protected scenario. Raw requests and certificates stay on the CA; only their hashes leave it.
#>
param([Parameter(Mandatory)][ValidatePattern('^certops-adcs-[a-f0-9]{16,32}-store\.example\.test$')][string]$CommonName)
$ErrorActionPreference='Stop'
if((Get-CimInstance Win32_ComputerSystem).Domain -ne 'lab.certops.test' -or -not $env:CERTOPS_ADCS_OFFICER_PASSWORD){throw 'Native CA checkpoint requires isolated forest credentials'}
$credential=[PSCredential]::new('TTQUAL\tt-lab-admin',(ConvertTo-SecureString $env:CERTOPS_ADCS_OFFICER_PASSWORD -AsPlainText -Force))
Invoke-Command -ComputerName 'tt-ca.lab.certops.test' -Credential $credential -ArgumentList $CommonName -ScriptBlock {
 param([string]$CommonName)
 $ErrorActionPreference='Stop';$view=New-Object -ComObject CertificateAuthority.View
 $previousUiCulture=$null;$previousThreadLanguage=0;$threadLanguageChanged=$false
 try{
  try {$null=$view.OpenConnection('tt-ca.lab.certops.test\TTQualificationRoot')}
  catch {
   $originalFailure=$_;$exception=$_.Exception;$fileNotFound=$false
   for($i=0;$i -lt 8 -and $null -ne $exception;$i++){
    if([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$exception.HResult),0) -eq [uint32]2147942402){$fileNotFound=$true;break}
    $exception=$exception.InnerException
   }
   if(-not $fileNotFound){throw}
   try {
    if(-not ('TTQualificationThreadLanguage' -as [type])){Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public static class TTQualificationThreadLanguage { [DllImport("kernel32.dll")] public static extern ushort GetThreadUILanguage(); [DllImport("kernel32.dll")] public static extern ushort SetThreadUILanguage(ushort language); }'}
    $previousUiCulture=[Threading.Thread]::CurrentThread.CurrentUICulture
    $previousThreadLanguage=[TTQualificationThreadLanguage]::GetThreadUILanguage()
    if([TTQualificationThreadLanguage]::SetThreadUILanguage(1033) -eq 0){throw 'Thread language fallback unavailable'}
    $threadLanguageChanged=$true
    [Threading.Thread]::CurrentThread.CurrentUICulture=[Globalization.CultureInfo]::GetCultureInfo('en-US')
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view);$view=$null
    $view=New-Object -ComObject CertificateAuthority.View
    $null=$view.OpenConnection('tt-ca.lab.certops.test\TTQualificationRoot')
   } catch {throw $originalFailure}
  }
  $activePath='HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
  $activeBefore=(Get-ItemProperty -LiteralPath $activePath -Name Active).Active
  if($env:COMPUTERNAME -ine 'tt-ca' -or $activeBefore -cne 'TTQualificationRoot'){throw 'Unexpected CA identity'}
  $names=@('RequestID','CommonName','RequesterName','Disposition','RawRequest','RawCertificate')
  $view.SetResultColumnCount($names.Count)
  foreach($name in $names){
    if($name -eq 'Disposition'){
      $indices=@();foreach($alias in @('Request.Disposition','Disposition')){try{$indices+=,$view.GetColumnIndex($false,$alias)}catch{}}
      $unique=@($indices | Select-Object -Unique);if($unique.Count -ne 1){throw 'Native disposition column unavailable or ambiguous'}
      $view.SetResultColumn($unique[0])
    }else{$view.SetResultColumn($view.GetColumnIndex($false,$name))}
  }
  $sha=[Security.Cryptography.SHA256]::Create()
  try {
    $rows=$view.OpenView();$records=@();$ids=@{}
    while($rows.Next() -ne -1){
      if($records.Count -ge 2048){throw 'Actual CA export exceeds isolated qualification bound'}
      $columns=$rows.EnumCertViewColumn();$values=@()
      while($columns.Next() -ne -1){$values+=,$columns.GetValue($(if($values.Count -in @(4,5)){1}else{0}))}
      if($values.Count -ne 6){throw 'Malformed native CA row'}
      $id=[long]$values[0];if($id -lt 1 -or $id -gt 2147483647 -or $ids.ContainsKey($id)){throw 'Invalid or duplicate CA RequestId'}
      $ids[$id]=$true
      $csr=[Convert]::FromBase64String([string]$values[4]);if($csr.Length -lt 100 -or $csr.Length -gt 65536){throw 'Original public request unavailable'}
      $cert=$null;if($values[5]){$cert=[Convert]::FromBase64String([string]$values[5]);if($cert.Length -lt 100 -or $cert.Length -gt 65536){throw 'Invalid public CA certificate'}}
      $disposition=[int]$values[3];if($disposition -eq 20 -and $null -eq $cert){throw 'Issued CA row has no original certificate'}
      $csrHash=[BitConverter]::ToString($sha.ComputeHash($csr)).Replace('-','').ToLowerInvariant()
      $certHash=if($cert){[BitConverter]::ToString($sha.ComputeHash($cert)).Replace('-','').ToLowerInvariant()}else{$null}
      $nameHash=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$values[1]))).Replace('-','').ToLowerInvariant()
      $requesterHash=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(([string]$values[2]).ToLowerInvariant()))).Replace('-','').ToLowerInvariant()
      $records+=@{requestId=$id;commonNameSha256=$nameHash;requesterSha256=$requesterHash;disposition=$disposition;csrSha256=$csrHash;certificateSha256=$certHash}
    }
    $activeAfter=(Get-ItemProperty -LiteralPath $activePath -Name Active).Active
    if($activeAfter -cne $activeBefore){throw 'CA identity changed during export'}
    $targetHash=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($CommonName))).Replace('-','').ToLowerInvariant()
    $export=@{scope='isolated-ca-request-export-v1';caConfig='tt-ca.lab.certops.test\TTQualificationRoot';observedAt=[DateTimeOffset]::UtcNow.ToString('o');targetCommonNameSha256=$targetHash;rowCount=$records.Count;rows=@($records|Sort-Object requestId)}|ConvertTo-Json -Depth 5 -Compress
    if([Text.Encoding]::UTF8.GetByteCount($export) -gt 400KB){throw 'CA export exceeds authenticated retention bound'}
    $export
  } finally {$sha.Dispose()}
 }finally{
  try {if($view){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)}}
  finally {if($null -ne $previousUiCulture){[Threading.Thread]::CurrentThread.CurrentUICulture=$previousUiCulture};if($threadLanguageChanged){[void][TTQualificationThreadLanguage]::SetThreadUILanguage($previousThreadLanguage)}}
 }
}
