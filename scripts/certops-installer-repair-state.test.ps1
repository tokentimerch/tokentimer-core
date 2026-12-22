<# Reads a kept agent state with the actual installer functions and real Windows
access rules, in an owned temporary folder. No installation or service is involved. #>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$installer = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\packages\agent\scripts\install-agent.ps1')).Path
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$null, [ref]$null)
foreach ($name in 'Get-UnlinkedInstallItem', 'Assert-TrustedInstallAccess', 'Read-RestoredPreparationConfig') {
    $definitions = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name }, $true))
    if ($definitions.Count -ne 1) { throw "Missing unique installer function: $name" }
    Invoke-Expression $definitions[0].Extent.Text
}
$script:SystemSid = 'S-1-5-18'; $script:AdministratorsSid = 'S-1-5-32-544'
$script:TrustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$script:WorkspaceId = [Guid]::NewGuid().ToString()
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$base = Join-Path ([IO.Path]::GetTempPath()) ('tokentimer-repair-state-' + [Guid]::NewGuid().ToString('N'))
$privateFolders = New-Object 'Collections.Generic.List[string]'
$hiddenEntries = New-Object 'Collections.Generic.List[string]'
$open = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$me)"
# The agent runs as SYSTEM and grants only SYSTEM. Administrators own the entry, so
# they can read its access rules but not its content.
$private = 'D:P(A;OICI;FA;;;SY)'
# Here the owner cannot read the access rules either. It can only delete the entry,
# which lets this test clean up.
$hidden = 'D:P(A;OICI;FA;;;SY)(A;;0x110080;;;OW)'

function Set-Access([string]$Path, [string]$Sddl) {
    $folder = [IO.Directory]::Exists($Path)
    $item = if ($folder) { New-Object IO.DirectoryInfo $Path } else { New-Object IO.FileInfo $Path }
    $security = if ($folder) { New-Object Security.AccessControl.DirectorySecurity } else { New-Object Security.AccessControl.FileSecurity }
    $security.SetSecurityDescriptorSddlForm($Sddl, 'Access')
    if ($PSVersionTable.PSEdition -eq 'Desktop') { $item.SetAccessControl($security) }
    else { [IO.FileSystemAclExtensions]::SetAccessControl($item, $security) }
}
function Set-Private([string]$Path, [string]$Sddl = $private) { Set-Access $Path $Sddl; $privateFolders.Add($Path) }
function Set-Hidden([string]$Path) { Set-Access $Path $hidden; $hiddenEntries.Add($Path) }

$checks = 0
function Test-State([string]$Name, [scriptblock]$Change, [string]$Refusal, [string[]]$Unchecked = @(), [bool]$Repair = $true) {
    $script:StateDir = Join-Path $base ([Guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($StateDir)
    Set-Access $StateDir $open
    $null = [IO.Directory]::CreateDirectory("$StateDir\outbox")
    [IO.File]::WriteAllText("$StateDir\outbox\entry.json", '{}')
    [IO.File]::WriteAllText("$StateDir\replay.json", '{}')
    [IO.File]::WriteAllText("$StateDir\credential", 'test')
    [IO.File]::WriteAllText("$StateDir\config.json", (@{ agentId = 'agent-1'; workspaceId = $script:WorkspaceId; serverUrl = 'https://ex.test' } | ConvertTo-Json))
    . $Change
    $message = $null; $config = $null
    try { $config = Read-RestoredPreparationConfig -AdditionalTrustedSids @($me) -AgentPrivateEntriesMayBeUnreadable:$Repair } catch { $message = $_.Exception.Message }
    if ($Refusal) {
        if (!$message -or $message -notmatch $Refusal) { throw "${Name}: expected '$Refusal', got '$message'" }
    } else {
        if ($message -or $config.agentId -cne 'agent-1') { throw "${Name}: refused with '$message'" }
        $expected = @($Unchecked | ForEach-Object { "$StateDir\$_" })
        if (($expected -join '|') -cne (@($script:UncheckedStateEntries | Sort-Object) -join '|')) {
            throw "${Name}: reported '$($script:UncheckedStateEntries -join ', ')' instead of '$($expected -join ', ')'"
        }
    }
    $script:checks++
}

$denied = 'access control cannot be verified'
try {
    Test-State 'readable state' { }
    Test-State 'unreadable file' { Set-Hidden "$StateDir\replay.json" } -Unchecked 'replay.json'
    Test-State 'folder with unreadable rules' { [IO.File]::Delete("$StateDir\outbox\entry.json"); Set-Hidden "$StateDir\outbox" } -Unchecked 'outbox'
    Test-State 'folder that cannot be listed' { Set-Private "$StateDir\outbox" } -Unchecked 'outbox'
    Test-State 'several private entries' {
        Set-Private "$StateDir\outbox"
        Set-Hidden "$StateDir\replay.json"
    } -Unchecked 'outbox', 'replay.json'
    Test-State 'unreadable file outside repair' { Set-Hidden "$StateDir\replay.json" } $denied -Repair $false
    Test-State 'private folder outside repair' { Set-Private "$StateDir\outbox" } $denied -Repair $false
    Test-State 'state folder that cannot be listed' { Set-Private $StateDir } $denied
    Test-State 'folder open to other users' { Set-Access "$StateDir\outbox" "$open(A;OICI;FR;;;BU)" } 'refusing'
    Test-State 'private folder open to other users' { Set-Private "$StateDir\outbox" "$private(A;OICI;WD;;;BU)" } 'refusing'
} finally {
    foreach ($path in $hiddenEntries) { if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path) } else { [IO.File]::Delete($path) } }
    foreach ($path in $privateFolders) { Set-Access $path $open }
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
"Installer repair state: $checks checks passed (PowerShell $($PSVersionTable.PSVersion))"
