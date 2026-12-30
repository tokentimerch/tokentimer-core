<# Synthetic policy and ordering tests only. The actual installer functions
are extracted from its AST; filesystem, registry, SCM and directory creation
are simulated. No installer, service, publisher check or native API executes. #>
param([switch]$LegacyParentCheck)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$installer = Join-Path $PSScriptRoot '..\packages\agent\scripts\install-agent.ps1'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Installer syntax errors' }
# Evaluate only the module-loading policy, with its import boundary mocked.
& {
    $script:modulePaths = @()
    function Import-Module {
        param([string]$Name, [switch]$NoClobber, $ErrorAction)
        if (!$NoClobber -or $ErrorAction -ne 'Stop') { throw 'unexpected module load policy' }
        $script:modulePaths += $Name
    }
    $PSModuleAutoLoadingPreference = 'All'
    foreach ($stmt in $ast.EndBlock.Statements) {
        if ($stmt.Extent.Text.StartsWith('$LegacyInstallRoot =')) { break }
        if ($stmt.Extent.Text.StartsWith('$PSModuleAutoLoadingPreference =') -or $stmt.Extent.Text.StartsWith('foreach ($moduleName in ')) {
            . ([scriptblock]::Create($stmt.Extent.Text))
        }
    }
    if ($PSModuleAutoLoadingPreference -ne 'None' -or $script:modulePaths.Count -ne 4) { throw 'module discovery is not restricted' }
    foreach ($name in 'Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Security', 'CimCmdlets') {
        if ($script:modulePaths -notcontains [IO.Path]::Combine($PSHOME, 'Modules', $name, "$name.psd1")) { throw "missing bundled module $name" }
    }
}
$names = @('Assert-ProtectedIntentDirectory','Test-FreshPathExists','Assert-FreshInstallDirectoryAccess',
    'Assert-FreshInstallParents','Assert-NoGenericInstallation','Assert-BundledFreshMachine','Assert-FreshAgentServiceRegistry','New-BundledFreshInstallRoot','Activate-StagedPackage')
foreach ($name in $names) {
    $definitions = @($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name}, $true))
    if ($definitions.Count -ne 1) { throw "Missing unique product function: $name" }
    Invoke-Expression $definitions[0].Extent.Text
}
# Compile the actual interop declaration to catch language/marshalling syntax
# errors, but never call CreateDirectoryW in these synthetic tests.
$native = $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'New-FreshInstallDirectoryNative'}, $true)[0]
$declaration = @($native.FindAll({param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value.Contains('namespace TokenTimer')}, $true))
if ($declaration.Count -ne 1) { throw 'Expected actual interop declaration' }
Add-Type -TypeDefinition $declaration[0].Value

$LegacyInstallRoot = 'C:\ProgramData\TokenTimerAgent'
$InstallParent = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
$InstallRoot = Join-Path $InstallParent 'TokenTimerAgent'
$BundledInstallRoot = $InstallRoot
$script:StoreObservationStageOnly = $false
$ServiceName = 'TokenTimerAgent'
$AppDir = Join-Path $InstallRoot 'app'; $StateDir = Join-Path $InstallRoot 'state'
$script:AuthorizedLauncherTransaction = 'synthetic-owned-transaction'
$standard = 'O:SYG:SYD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;;0x100004;;;BU)(A;OICIIO;FA;;;CO)'
$protected = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$script:scenario = ''; $script:rootCreated = $false; $script:nativeCalls = 0; $script:renames = 0; $script:checks = 0
$script:sddl = $standard
function Get-Item {
    param($LiteralPath,[switch]$Force,$ErrorAction)
    if ($script:scenario -eq 'unreadable-parent' -and $LiteralPath -eq $InstallParent) { throw 'parent unreadable' }
    if ($LiteralPath -eq $LegacyInstallRoot -and $script:scenario -ne 'existing-legacy-root') {
        Write-Error 'missing legacy root' -Category ObjectNotFound -ErrorAction Stop
    }
    if ($LiteralPath -eq $InstallRoot -and -not $script:rootCreated) {
        if ($script:scenario -eq 'unreadable-root') { Write-Error 'root unreadable' -Category PermissionDenied -ErrorAction Stop }
        if ($script:scenario -ne 'existing-root') { Write-Error 'missing' -Category ObjectNotFound -ErrorAction Stop }
    }
    $linked = $script:scenario -eq 'linked-parent' -and $LiteralPath -eq $InstallParent
    return [pscustomobject]@{PSIsContainer=($script:scenario -ne 'file-parent'); Attributes=$(if($linked){[IO.FileAttributes]::ReparsePoint}else{[IO.FileAttributes]::Directory})}
}
function Get-Acl {
    param($LiteralPath,$ErrorAction)
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $value = if ($LiteralPath -eq $InstallRoot) { $protected } else { $script:sddl }
    $acl.SetSecurityDescriptorSddlForm($value)
    return $acl
}
function Get-ChildItem {
    param($LiteralPath,[switch]$Force,$ErrorAction)
    if ($LiteralPath -eq $InstallRoot) {
        if ($script:scenario -eq 'populated-root') { return [pscustomobject]@{Name='unexpected-child'} }
        return
    }
    if ($script:scenario -eq 'registry-error') { throw 'registry unavailable' }
    if ($script:scenario -eq 'registry-service') { return [pscustomobject]@{PSChildName=$ServiceName} }
    if ($script:scenario -eq 'registry-generation') { return [pscustomobject]@{PSChildName="$ServiceName-any-generation"} }
    return [pscustomobject]@{PSChildName='UnrelatedService'}
}
function Get-CimInstance {
    param($ClassName,$Filter,$ErrorAction)
    if ($Filter -notmatch 'LIKE') { throw 'generation service query missing' }
    if ($script:scenario -eq 'scm-error') { throw 'SCM unavailable' }
    if ($script:scenario -in @('scm-service','scm-generation')) { return [pscustomobject]@{Name='occupied-slot'} }
}
function New-FreshInstallDirectoryNative {
    param($Directory,[byte[]]$Descriptor)
    $script:nativeCalls++
    $actual = [Security.AccessControl.RawSecurityDescriptor]::new($Descriptor,0)
    $expected = [Security.AccessControl.RawSecurityDescriptor]::new($protected)
    if ($actual.GetSddlForm('All') -cne $expected.GetSddlForm('All')) { throw 'creation descriptor is not protected' }
    if ($script:scenario -eq 'create-race') { throw 'ERROR_ALREADY_EXISTS' }
    $script:rootCreated = $true
}
function Test-Path { param($LiteralPath) return $LiteralPath -eq $AppDir }
function Rename-Item { param($LiteralPath,$NewName,$ErrorAction) $script:renames++ }
function Check([string]$Name,[bool]$Allowed,[scriptblock]$Operation) {
    $accepted = $false
    try { & $Operation; $accepted = $true } catch { if ($Allowed) { throw } }
    if ($accepted -ne $Allowed) { throw "Unexpected policy decision: $Name" }
    $script:checks++
}
if ($LegacyParentCheck) {
    # Reproduce the earlier prototype's parent-policy error by applying the
    # unchanged intent guard to ProgramData. This is not a full install repro.
    Assert-ProtectedIntentDirectory -Directory 'C:\ProgramData'
    throw 'Legacy control unexpectedly accepted standard ProgramData'
}

Check 'protected Program Files' $true { Assert-FreshInstallParents }
$script:sddl = $standard.Replace('0x100004','0x4')
Check 'subdirectory creation without replacement' $true { Assert-FreshInstallParents }
foreach ($mask in @('0x2','0x100','0x40','0x10000','0x40000','0x80000','0x10000000','0x40000000')) {
    $script:sddl = $standard + "(A;;$mask;;;BU)"
    Check "untrusted ancestor mutation $mask" $false { Assert-FreshInstallParents }
}
$script:sddl = $standard.Replace('O:SY','O:BU')
Check 'untrusted ancestor owner' $false { Assert-FreshInstallParents }
$script:sddl = 'O:SYG:SYD:NO_ACCESS_CONTROL'
Check 'null DACL' $false { Assert-FreshInstallParents }
$script:sddl = $standard
foreach ($case in @('linked-parent','file-parent','unreadable-parent','existing-root','existing-legacy-root','unreadable-root',
    'registry-error','registry-service','registry-generation','scm-error','scm-service','scm-generation')) {
    $script:scenario = $case
    Check $case $false { Assert-BundledFreshMachine }
}
$script:scenario = ''; Check 'empty machine slot' $true { Assert-BundledFreshMachine }
Check 'create protected root' $true { New-BundledFreshInstallRoot }
if (-not $script:rootCreated -or $script:nativeCalls -ne 1) { throw 'exclusive creation was not used' }
Check 'second create refuses root' $false { New-BundledFreshInstallRoot }
if ($script:nativeCalls -ne 1) { throw 'existing root reached creation' }
$script:rootCreated = $false; $script:scenario = 'create-race'
Check 'raced root is not adopted' $false { New-BundledFreshInstallRoot }
if ($script:rootCreated) { throw 'raced root was adopted' }
$script:StoreObservationStageOnly = $true
$script:scenario = 'scm-error'
Check 'private staging does not query CIM' $true { Assert-BundledFreshMachine }
$script:scenario = 'registry-generation'
Check 'private staging refuses a reserved service generation' $false { Assert-BundledFreshMachine }
$script:scenario = 'existing-root'
Check 'private staging refuses an occupied real install root' $false { Assert-BundledFreshMachine }
$script:StoreObservationStageOnly = $false
$script:scenario = 'populated-root'
Check 'unexpected root content' $false { New-BundledFreshInstallRoot }
$script:scenario = ''; $script:rootCreated = $true
$originalProtected = $protected
$badRootDescriptors = @(
    $originalProtected.Replace('D:P','D:')
    ($originalProtected+'(A;OICI;FA;;;BU)')
    $originalProtected.Replace('(A;OICI;FA;;;BA)','')
    $originalProtected.Replace('O:BA','O:BU')
    $originalProtected.Replace('OICI','OICIIO')
)
foreach ($sddl in $badRootDescriptors) {
    $protected = $sddl
    Check "root ACL refuses drift: $sddl" $false { Assert-FreshInstallDirectoryAccess -Directory $InstallRoot -ProtectedRoot }
}
$protected = $originalProtected
$script:sddl = $standard
Check 'existing app is never renamed for fresh install' $false {
    Activate-StagedPackage -AppDirectory $AppDir -StagingDirectory "$AppDir.staging.$PID" -PreviousDirectory "$AppDir.previous.$PID" -FreshOnly
}
if ($script:renames -ne 0) { throw 'fresh installation renamed an existing app' }

$source = [IO.File]::ReadAllText($installer)
$gate = $source.IndexOf('try { Assert-BundledFreshMachine }')
$lock = $source.IndexOf('Enter-AgentInstallLock }')
$recovery = $source.IndexOf('            Recover-InterruptedUpgrade')
$slotCheck = $source.IndexOf('try { Assert-BundledInstallSlot }')
if ($gate -le $lock -or $slotCheck -le $gate -or $recovery -le $slotCheck) { throw 'fresh guard must precede state/recovery mutations under the install lock' }
$genericRoot = 'Initialize-ProtectedPackageRoot -Path $InstallRoot'
if (-not $source.Contains($genericRoot) -or -not $source.Contains('-FreshOnly:$script:RequiresBundledRuntime')) { throw 'generic path or fresh-only activation flag missing' }
$serviceBlock = [regex]::Match($source,'(?s)if \(\$script:RequiresBundledRuntime\) \{\s*# New-Service fails.*?\n\} else \{')
if (-not $serviceBlock.Success -or $serviceBlock.Value.Contains('Set-ServiceBinaryPath')) { throw 'bundled installation must exclusively create the service' }
if ($source.Contains("bundled package supports first installation only")) { throw 'bundled uninstall refusal is still present' }
$dispatch = $source.IndexOf("    if (`$script:RequiresBundledRuntime) {`r`n        Invoke-BundledUninstall`r`n        exit 0")
if ($dispatch -lt 0) { $dispatch = $source.IndexOf("    if (`$script:RequiresBundledRuntime) {`n        Invoke-BundledUninstall`n        exit 0") }
if ($dispatch -le $source.IndexOf('if ($script:Uninstall) {') -or $dispatch -ge $source.IndexOf('function Get-PackageDirectoryIdentity')) { throw 'bundled uninstall dispatch missing' }

# ---- Bundled uninstall and enrolled repair (synthetic; boundaries are mocked) ----
$bundledNames = @('Get-CurrentUserSid','Get-InstalledPackageRecordPath','Wait-BoundedCondition','Get-BundledServiceRecord',
    'Test-ServiceRegistryAbsent','Get-AppDirProcesses','Invoke-ServiceDelete','Get-ServiceCommandNodeInfo','Test-BundledServiceOwnership',
    'Assert-NoLinkedTree','Assert-BundledUninstallLauncherState','Assert-BundledUninstallTarget','Remove-BundledInstallation',
    'Invoke-BundledUninstall','Assert-BundledPackageIdentity','Assert-InstalledPackageRecord','Assert-BundledRepairShape','Assert-RestoredOriginMatches',
    'Assert-BundledRepairEnrollment','Assert-BundledInstallSlot','Resolve-BundledRepair','Test-BundledPackageVersion')
foreach ($name in $bundledNames) {
    $definitions = @($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name}, $true))
    if ($definitions.Count -ne 1) { throw "Missing unique bundled function: $name" }
    Invoke-Expression $definitions[0].Extent.Text
}
$script:log = @(); $script:checks0 = $script:checks
$script:svc = $null; $script:procs = @(); $script:svcOccupied = @(); $script:registryPresent = $false; $script:deleteCode = 0
$script:present = @(); $script:rootEntries = @(); $script:appEntries = @(); $script:parentsBad = $false; $script:rootError = ''
$script:linkedPath = ''; $script:removeFails = $false; $script:quarantine = $false; $script:restoreError = ''
$script:restoredUrl = 'https://ex.test'; $script:apiUrl = 'https://ex.test'; $script:record = $null
$script:trusted = @(); $script:DryRun = $false; $script:AllowInsecureLocalHttp = $false; $script:BundledRepair = $false
$script:AuthorizedLauncherTransaction = $null; $script:ObservationRunId = ''; $script:CaBundle = ''; $script:BootstrapToken = ''
$script:WorkspaceId = 'ws-1'; $script:ApiUrl = 'https://ex.test'
$package = [pscustomobject]@{ version = '0.23.0' }; $runtimeArch = 'amd64'; $sourceFingerprint = ('A1' * 32)
$ValidateServerUrlJs = 'validate-server-url.js'; $StateDir = Join-Path $InstallRoot 'state'; $AppDir = Join-Path $InstallRoot 'app'
$recordPath = Join-Path $InstallRoot 'installed-package.json'
$ownPath = '"{0}\bin\tokentimer-agent-host-amd64.exe" "{0}\runtime\amd64\node.exe" "{0}\bin\tokentimer-agent.js"' -f $AppDir
function Fail([string]$Message) { throw $Message }
function Write-Log([string]$Message) { $script:log += "log:$Message" }
function Start-Sleep { param($Seconds,$Milliseconds) if ($script:stateQueue.Count -and $script:svc) { $script:svc.State = $script:stateQueue[0]; $script:stateQueue = @($script:stateQueue | Select-Object -Skip 1) } }
function Get-NativeProgramFiles { return $InstallParent }
function Get-CimInstance {
    param($ClassName,$Filter,$ErrorAction)
    if ($ClassName -eq 'Win32_Process') { return @($script:procs) }
    if ($Filter -like '*LIKE*') { return @($script:svcOccupied) }
    return $script:svc
}
function Test-Path { param($LiteralPath,$ErrorAction) return [bool]$script:registryPresent }
function Test-FreshPathExists { param($Path) return (@($script:present) -contains $Path) }
function Get-ChildItem {
    param($LiteralPath,[switch]$Force,$ErrorAction)
    if ($LiteralPath -eq $InstallRoot) { return @($script:rootEntries) }
    if ($LiteralPath -eq $AppDir) { return @($script:appEntries) }
    return @()
}
function Get-UnlinkedInstallItem {
    param($Path,[switch]$Directory)
    if ($Path -eq $script:linkedPath) { throw 'refusing linked or unexpected installation path' }
    return [pscustomobject]@{ PSIsContainer = $true; Length = 0; FullName = $Path; Attributes = [IO.FileAttributes]::Directory }
}
function Assert-FreshInstallParents { if ($script:parentsBad) { throw 'untrusted ancestor' } }
function Assert-FreshInstallDirectoryAccess { param($Directory,[switch]$ProtectedRoot) if ($script:rootError) { throw $script:rootError } }
function Assert-FreshAgentServiceRegistry { if ($script:registryPresent) { throw 'existing agent service registry state is present' } }
function Assert-ProtectedIntentDirectory { param($Directory) }
function Assert-NoQuarantinedLauncherIntent { param($LauncherParent) if ($script:quarantine) { throw 'recovery_required: a launcher execution remains quarantined' } }
function Stop-Service { param($Name,[switch]$Force,[switch]$NoWait,$ErrorAction) $script:log += 'stop-service'; if ($script:svc) { $script:svc.State = if ($script:stateQueue.Count) { 'Stop Pending' } else { 'Stopped' } } }
function Stop-Process { param($Id,[switch]$Force,$ErrorAction) $script:log += "kill:$Id"; $script:procs = @() }
function Invoke-ServiceDelete { $script:log += 'sc-delete'; if ($script:deleteCode -eq 0) { $script:svc = $null; $script:registryPresent = $false }; return $script:deleteCode }
function Remove-Item { param($LiteralPath,[switch]$Recurse,[switch]$Force,$ErrorAction) $script:log += "remove:$LiteralPath"; if ($script:removeFails) { throw 'access denied' }; $script:present = @($script:present | Where-Object { $_ -ne $LiteralPath }) }
$PackageDir = Join-Path $InstallParent 'synthetic-package'
$arch = 'AMD64'
function Assert-TrustedInstallAncestors { param($Path) if ($Path -ne $PackageDir) { throw 'unexpected source directory' } }
function Get-ProtectedPackageFingerprint {
    param($Directory,[switch]$SourceTree)
    if ($Directory -ne $PackageDir -or !$SourceTree) { throw 'expected a protected source' }
    return $sourceFingerprint
}
function Get-Content {
    param($LiteralPath,[switch]$Raw,$ErrorAction)
    if ($LiteralPath -ne (Join-Path $PackageDir 'package.json') -or !$Raw) { throw 'unexpected input file' }
    return '{"version":"0.23.0","windowsBundledRuntime":true}'
}
function Read-InstalledPackageRecord { return $script:record }
function Read-RestoredPreparationConfig { param([string[]]$AdditionalTrustedSids = @()) $script:trusted = @($AdditionalTrustedSids); $script:UncheckedStateEntries = @($script:privateEntries); if ($script:restoreError) { throw $script:restoreError }; return [pscustomobject]@{ serverUrl = $script:restoredUrl } }
function Invoke-PackagedNode { param([string[]]$NodeArguments) $global:LASTEXITCODE = 0; return ([string]$NodeArguments[1]).TrimEnd('/') }
function Expect-Refusal([string]$Name,[string]$Pattern,[scriptblock]$Operation) {
    try { & $Operation } catch {
        if ($_.Exception.Message -cnotmatch $Pattern) { throw "Wrong refusal for ${Name}: $($_.Exception.Message)" }
        $script:checks++; return
    }
    throw "Accepted but refusal was expected: $Name"
}
function Expect-Accept([string]$Name,[scriptblock]$Operation) { & $Operation; $script:checks++ }
function Reset-BundledScenario {
    $script:stateQueue = @(); $script:log = @(); $script:procs = @(); $script:svcOccupied = @(); $script:registryPresent = $false; $script:deleteCode = 0
    $script:svc = [pscustomobject]@{ State = 'Running'; PathName = $ownPath }
    $script:present = @($InstallRoot, $StateDir, $AppDir, $recordPath, (Join-Path $StateDir "credential"))
    $script:rootEntries = @([pscustomobject]@{ Name = 'state'; PSIsContainer = $true }, [pscustomobject]@{ Name = 'installed-package.json'; PSIsContainer = $false })
    $script:appEntries = @([pscustomobject]@{ Name = 'bin'; PSIsContainer = $true; FullName = (Join-Path $AppDir 'bin'); Attributes = [IO.FileAttributes]::Directory })
    $script:parentsBad = $false; $script:rootError = ''; $script:linkedPath = ''; $script:removeFails = $false; $script:quarantine = $false
    $script:privateEntries = @(); $script:UncheckedStateEntries = @()
    $script:restoreError = ''; $script:restoredUrl = 'https://ex.test'; $script:DryRun = $false; $script:BundledRepair = $false
    $script:BootstrapToken = ''; $script:CaBundle = ''; $script:AuthorizedLauncherTransaction = $null; $script:ObservationRunId = ''
    $script:record = [pscustomobject]@{ schemaVersion = 1; version = '0.23.0'; architecture = 'amd64'; packageFingerprint = ('a1' * 32); installedBy = 'S-1-5-21-1-2-3-1001' }
}

# A different package must not stop a working service, including when both
# archives carry the same version but have different fingerprints.
foreach ($field in @('version', 'architecture', 'packageFingerprint')) {
    Reset-BundledScenario
    $script:record.$field = @{ version = '0.22.0'; architecture = 'arm64'; packageFingerprint = ('b2' * 32) }[$field]
    $script:rootEntries += [pscustomobject]@{ Name = 'app'; PSIsContainer = $true }
    Expect-Refusal "different $field before repair" 'Do not uninstall to change versions' { Assert-BundledRepairShape }
    Expect-Refusal "different $field before uninstall" 'Do not uninstall to change versions' { Invoke-BundledUninstall }
    if ($script:log.Count -or $script:svc.State -ne 'Running') { throw 'a package mismatch changed the installation' }
}
Reset-BundledScenario
$script:rootEntries += [pscustomobject]@{ Name = 'app.staging.123'; FullName = (Join-Path $InstallRoot 'app.staging.123'); PSIsContainer = $true }
Expect-Refusal 'interrupted copy' 'unfinished package copy.*Preserve the folder' { Assert-BundledRepairShape }
if ($script:log.Count) { throw 'interrupted staging was modified' }
Reset-BundledScenario
$script:present += $LegacyInstallRoot
Expect-Refusal 'generic root, even if empty' ([regex]::Escape($LegacyInstallRoot)) { Assert-NoGenericInstallation }
if ($script:log.Count) { throw 'generic installation was modified' }

# Uninstall: accepted and refused conditions.
Reset-BundledScenario
Expect-Refusal 'foreign service path' 'does not run from this bundled installation' { $script:svc.PathName = '"C:\Evil\tokentimer-agent-host-amd64.exe" "C:\Evil\node.exe" "C:\Evil\tokentimer-agent.js"'; Invoke-BundledUninstall }
if (@($script:log | Where-Object { $_ -notlike 'log:*' }).Count) { throw 'foreign service was changed' }
Reset-BundledScenario
Expect-Refusal 'traversal in service path' 'does not run from this bundled installation' { $script:svc.PathName = ('"{0}\bin\tokentimer-agent-host-amd64.exe" "{0}\..\..\Evil\node.exe" "{0}\bin\tokentimer-agent.js"' -f $AppDir); Invoke-BundledUninstall }
Reset-BundledScenario
Expect-Accept 'damaged application folder is removed' { Invoke-BundledUninstall; if (-not ($script:log -contains "remove:$AppDir")) { throw 'damaged app not removed' } }
if (-not ($script:log -contains 'sc-delete')) { throw 'service not deleted' }
if (@($script:present) -contains $AppDir) { throw 'application remained after uninstall' }
if (-not (@($script:present) -contains $StateDir) -or -not (@($script:present) -contains $recordPath)) { throw 'uninstall removed kept state or record' }
Reset-BundledScenario
$script:present = @($InstallRoot, $StateDir, $recordPath); $script:appEntries = @()
Expect-Accept 'missing application folder with service removes the service only' { Invoke-BundledUninstall }
if (-not ($script:log -contains 'sc-delete')) { throw 'missing-app service not deleted' }
Reset-BundledScenario
$script:svc = $null; $script:present = @($InstallRoot, $StateDir, $recordPath)
$script:appEntries = @()
Expect-Accept 'repair case: no service and no application folder finishes the removal' { Invoke-BundledUninstall }
Reset-BundledScenario
$script:present = @(); $script:rootEntries = @(); $script:svc = $null
Expect-Accept 'nothing installed is a no-op' { Invoke-BundledUninstall }
if (@($script:log | Where-Object { $_ -like 'remove:*' -or $_ -eq 'sc-delete' }).Count) { throw 'no-op changed something' }
Reset-BundledScenario
Expect-Refusal 'quarantine marker present' 'recovery_required.*keep the files and contact support' { $script:quarantine = $true; Invoke-BundledUninstall }
Reset-BundledScenario
Expect-Refusal 'linked root' 'fresh installation requires an unlinked directory' { $script:rootError = 'fresh installation requires an unlinked directory'; Invoke-BundledUninstall }
Reset-BundledScenario
Expect-Refusal 'weak root ACL' 'fresh installation root must grant only' { $script:rootError = 'fresh installation root must grant only inheritable SYSTEM and Administrators access'; Invoke-BundledUninstall }
Reset-BundledScenario
Expect-Refusal 'linked application folder' 'refusing linked or unexpected installation path' { $script:linkedPath = $AppDir; Invoke-BundledUninstall }
Reset-BundledScenario
$script:appEntries = @([pscustomobject]@{ Name = 'link'; PSIsContainer = $true; FullName = (Join-Path $AppDir 'link'); Attributes = [IO.FileAttributes]::ReparsePoint })
Expect-Refusal 'linked content inside application folder' 'refusing linked content' { Invoke-BundledUninstall }
if (@($script:log | Where-Object { $_ -like 'remove:*' -or $_ -eq 'sc-delete' -or $_ -eq 'stop-service' }).Count) { throw 'linked content refusal changed something' }
Reset-BundledScenario
$script:DryRun = $true
Expect-Accept 'dry-run changes nothing' { Invoke-BundledUninstall }
if (@($script:log | Where-Object { $_ -notlike 'log:*' }).Count) { throw 'dry-run mutated state' }
$script:DryRun = $false
Reset-BundledScenario
$script:deleteCode = 5
Expect-Refusal 'partial deletion: service deletion failed' 'uninstall did not finish' { Invoke-BundledUninstall }
if ($script:log -contains "remove:$AppDir") { throw 'application removed after failed service deletion' }
$script:deleteCode = 0; $script:svc = $null; $script:registryPresent = $false
Expect-Accept 'partial deletion: rerun finishes the application removal' { Invoke-BundledUninstall }
Reset-BundledScenario
$script:removeFails = $true; $script:svc = $null
Expect-Refusal 'partial deletion: application folder not removed' 'uninstall did not finish' { Invoke-BundledUninstall }
Reset-BundledScenario
$script:procs = @([pscustomobject]@{ ProcessId = 4242; ExecutablePath = (Join-Path $AppDir 'runtime\amd64\node.exe') })
Expect-Accept 'process under the application folder is stopped' { Invoke-BundledUninstall }
if (-not ($script:log -contains 'kill:4242')) { throw 'application process was not stopped' }
Reset-BundledScenario
$script:procs = @([pscustomobject]@{ ProcessId = 7; ExecutablePath = 'C:\Windows\System32\cmd.exe' })
Expect-Accept 'unrelated process is never stopped' { Invoke-BundledUninstall }
if (@($script:log | Where-Object { $_ -like 'kill:*' }).Count) { throw 'unrelated process was stopped' }

# Repair: refused and accepted conditions.
Reset-BundledScenario
$script:DryRun = $false
Expect-Refusal 'repair: application folder in root' 'application folder is still present' { $script:rootEntries += [pscustomobject]@{ Name = 'app'; PSIsContainer = $true }; Assert-BundledRepairShape }
Reset-BundledScenario
$script:rootEntries = @($script:rootEntries | Where-Object { $_.Name -ne 'app' })
Expect-Refusal 'repair: extra entry (leftover helper script)' 'unexpected entry in the installation root: tokentimer-acl' { $script:rootEntries += [pscustomobject]@{ Name = 'tokentimer-acl-1.js'; PSIsContainer = $false }; Assert-BundledRepairShape }
Reset-BundledScenario
$script:rootEntries = @($script:rootEntries | Where-Object { $_.Name -ne 'app' }); $script:present = @($InstallRoot, $StateDir, $recordPath)
Expect-Accept 'repair: state and record only (repair shape)' { Assert-BundledRepairShape }
Reset-BundledScenario
$script:present = @($InstallRoot, $recordPath); $script:rootEntries = @($script:rootEntries | Where-Object { $_.Name -ne 'state' })
Expect-Refusal 'repair: no state directory' 'no state directory' { Assert-BundledRepairShape }
Reset-BundledScenario
$script:present = @($InstallRoot, $StateDir, $recordPath, $LegacyInstallRoot)
Expect-Refusal 'repair: legacy root present' 'TokenTimerAgent already exists' { Assert-BundledRepairShape }
Reset-BundledScenario
$script:svcOccupied = @([pscustomobject]@{ Name = 'TokenTimerAgent' })
Expect-Refusal 'repair: service present' 'existing agent service is present' { Assert-BundledRepairShape }
Reset-BundledScenario
$script:registryPresent = $true
Expect-Refusal 'repair: registry entry present' 'existing agent service registry state is present' { Assert-BundledRepairShape }
Reset-BundledScenario
$script:rootError = 'fresh installation requires an unlinked directory'
Expect-Refusal 'repair: linked root' 'unlinked' { Resolve-BundledRepair }
Reset-BundledScenario
$script:rootError = 'fresh installation root must grant only inheritable SYSTEM and Administrators access'
Expect-Refusal 'repair: weak root ACL' 'must grant only' { Resolve-BundledRepair }
Reset-BundledScenario
$script:present = @($InstallRoot, $StateDir, $recordPath, $AppDir); $script:rootEntries += [pscustomobject]@{ Name = 'app'; PSIsContainer = $true }
Expect-Refusal 'repair: application folder present (damaged or not)' 'application folder is still present' { Resolve-BundledRepair }
Reset-BundledScenario
$script:present = @($InstallRoot, $StateDir); $script:rootEntries = @([pscustomobject]@{ Name = 'state'; PSIsContainer = $true })
Expect-Refusal 'repair: no install record' 'no install record' { Resolve-BundledRepair }
Reset-BundledScenario
$script:record.packageFingerprint = ('b2' * 32)
Expect-Refusal 'repair: wrong fingerprint' 'differs from this package' { Resolve-BundledRepair }
Reset-BundledScenario
$script:record.version = '0.22.0'
Expect-Refusal 'repair: wrong version' 'Do not uninstall to change versions' { Resolve-BundledRepair }
Reset-BundledScenario
$script:record.architecture = 'arm64'
Expect-Refusal 'repair: wrong architecture' 'architecture differs' { Resolve-BundledRepair }
Reset-BundledScenario
$script:present = @($InstallRoot, $StateDir, $recordPath)
Expect-Refusal 'repair: enrolled state without credential' 'no stored credential' { Resolve-BundledRepair }
Reset-BundledScenario
$script:restoreError = 'restored agent configuration must identify the requested workspace, server and agent'
Expect-Refusal 'repair: mismatched workspace' 'requested workspace' { Resolve-BundledRepair }
Reset-BundledScenario
$script:restoredUrl = 'https://other.test'
Expect-Refusal 'repair: mismatched server' 'does not match --api-url' { Resolve-BundledRepair }
Reset-BundledScenario
$script:privateEntries = @("$StateDir\outbox")
Expect-Accept 'repair: names the state entries that it could not check' { Resolve-BundledRepair }
if (@($script:log | Where-Object { $_ -like "log:Not checked*$StateDir\outbox" }).Count -ne 1) { throw 'unchecked state entries were not reported' }
Reset-BundledScenario
Expect-Accept 'repair: enrolled state accepted without any token' { Resolve-BundledRepair }
if (-not $script:BundledRepair -or $script:BootstrapToken -ne '') { throw 'enrolled repair did not select repair mode without a token' }
if (@($script:trusted).Count -ne 2 -or $script:trusted[0] -cne (Get-CurrentUserSid) -or $script:trusted[1] -cne 'S-1-5-21-1-2-3-1001') { throw 'repair did not trust the current and the recorded administrator' }
Reset-BundledScenario
$script:record.installedBy = 'Everyone'
Expect-Refusal 'repair: malformed installing account' 'account is malformed' { Resolve-BundledRepair }
Reset-BundledScenario
$script:BootstrapToken = 'ttboot_synthetic'
Expect-Accept 'repair: a supplied token is dropped, not used' { Resolve-BundledRepair }
if ($script:BootstrapToken -ne '') { throw 'token was kept for an enrolled repair' }
Reset-BundledScenario
$script:CaBundle = 'C:\ca.pem'
Expect-Refusal 'repair: ca bundle refused' 'cannot change an enrolled installation' { Resolve-BundledRepair }
Reset-BundledScenario
$script:AuthorizedLauncherTransaction = 'a' * 32
Expect-Refusal 'repair: launcher route is fresh-only' 'supports fresh installation only' { Resolve-BundledRepair }

# Service path, record and helper checks.
Reset-BundledScenario
Expect-Accept 'own service command is accepted' { Test-BundledServiceOwnership -PathName $ownPath -Application $AppDir }
Expect-Refusal 'foreign service command refused' 'does not run from this bundled installation' { Test-BundledServiceOwnership -PathName '"C:\X\tokentimer-agent-host-amd64.exe" "C:\X\node.exe" "C:\X\tokentimer-agent.js"' -Application $AppDir }
Expect-Refusal 'malformed service command refused' 'unsupported|must|previous' { Test-BundledServiceOwnership -PathName 'notepad.exe' -Application $AppDir }
Expect-Refusal 'wait with zero attempts reports failure' 'x' { if (-not (Wait-BoundedCondition -Seconds 0 -Condition { $false })) { throw 'x' } }
Expect-Accept 'wait returns as soon as the condition holds' { if (-not (Wait-BoundedCondition -Seconds 0 -Condition { $true })) { throw 'no' } }
Expect-Accept 'record with matching fields is accepted' { Assert-InstalledPackageRecord -Record $script:record -Version '0.23.0' -Architecture 'amd64' -Fingerprint ('A1' * 32) }
Expect-Refusal 'record with unsupported schema refused' 'unsupported schema' { Assert-InstalledPackageRecord -Record ([pscustomobject]@{ schemaVersion = 2; version = '0.23.0'; architecture = 'amd64'; packageFingerprint = ('a1' * 32); installedBy = 'S-1-5-18' }) -Version '0.23.0' -Architecture 'amd64' -Fingerprint ('A1' * 32) }
Expect-Refusal 'incomplete record refused' 'incomplete' { Assert-InstalledPackageRecord -Record ([pscustomobject]@{ schemaVersion = 1 }) -Version '0.23.0' -Architecture 'amd64' -Fingerprint ('A1' * 32) }
# Stop requests: a service still starting is stopped once it runs; a stopping service is only awaited.
Reset-BundledScenario
$script:svc.State = 'Start Pending'; $script:stateQueue = @('Running', 'Stopped')
Expect-Accept 'service in start pending is stopped once it reaches Running' { Invoke-BundledUninstall }
if (@($script:log | Where-Object { $_ -eq 'stop-service' }).Count -ne 1) { throw 'stop request count is wrong for start pending' }
Reset-BundledScenario
$script:svc.State = 'Stop Pending'; $script:stateQueue = @('Stopped')
Expect-Accept 'service in stop pending is only awaited' { Invoke-BundledUninstall }
if ($script:log -contains 'stop-service') { throw 'stop requested for a stopping service' }
# Pre-release versions are accepted; malformed versions are refused before any change.
if (-not (Test-BundledPackageVersion -Version '0.24.0-rc.1')) { throw 'pre-release version refused' }
foreach ($bad in @('0.24', 'v0.24.0', '0.24.0 x', '..\0.24.0', '0.24.0-')) {
    if (Test-BundledPackageVersion -Version $bad) { throw "malformed version accepted: $bad" }
}
$script:checks++
$versionCheck = $source.IndexOf('if ($script:RequiresBundledRuntime -and -not $script:DryRun -and -not (Test-BundledPackageVersion')
$firstChange = $source.IndexOf('try { New-BundledFreshInstallRoot }')
if ($versionCheck -lt 0 -or $firstChange -le $versionCheck) { throw 'version check must precede the first installation change' }
$script:checks++
$script:checks = $script:checks
$script:syntheticBundled = $script:checks - $script:checks0
[ordered]@{syntheticDecisions=$script:checks;actualInteropCompiled=$true;nativeCreateDirectoryCalled=$false;installerOrServiceExecuted=$false;publisherVerificationPerformed=$false} | ConvertTo-Json -Compress
