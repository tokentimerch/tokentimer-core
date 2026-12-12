# Private helper for the original IIS CA endpoint. The role module calls this
# inside its own NoLanguage runspace, never with client-supplied identity.

function Import-SignedIisCaNativeIdentity {
    if ('TokenTimer.SignedIisCaNativeIdentity' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace TokenTimer {
    public static class SignedIisCaNativeIdentity {
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);

        [StructLayout(LayoutKind.Sequential)]
        private struct PrimaryDomainInfo {
            public int MachineRole;
            public uint Flags;
            public IntPtr DomainNameFlat;
            public IntPtr DomainNameDns;
            public IntPtr DomainForestName;
            public Guid DomainGuid;
        }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint DsRoleGetPrimaryDomainInformation(string server, int level, out IntPtr buffer);
        [DllImport("netapi32.dll", ExactSpelling = true)]
        private static extern void DsRoleFreeMemory(IntPtr buffer);

        public static WindowsIdentity PrimaryToken() {
            const uint TokenQuery = 0x0008;
            SafeAccessTokenHandle token;
            if (!OpenProcessToken(new IntPtr(-1), TokenQuery, out token))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using (token) return new WindowsIdentity(token.DangerousGetHandle());
        }

        public static bool IsOriginalCaHost() {
            IntPtr buffer;
            uint result = DsRoleGetPrimaryDomainInformation(null, 1, out buffer);
            try {
                if (result != 0) throw new Win32Exception(unchecked((int)result));
                if (buffer == IntPtr.Zero) return false;
                var domain = (PrimaryDomainInfo)Marshal.PtrToStructure(buffer, typeof(PrimaryDomainInfo));
                return (domain.MachineRole == 4 || domain.MachineRole == 5) &&
                    String.Equals(Environment.MachineName, "tt-ca", StringComparison.OrdinalIgnoreCase) &&
                    String.Equals(Marshal.PtrToStringUni(domain.DomainNameFlat), "TTQUAL", StringComparison.OrdinalIgnoreCase) &&
                    String.Equals(Marshal.PtrToStringUni(domain.DomainNameDns), "lab.certops.test", StringComparison.OrdinalIgnoreCase);
            } finally { if (buffer != IntPtr.Zero) DsRoleFreeMemory(buffer); }
        }
    }
}
'@ -ErrorAction Stop
}

function Test-SignedIisCaAdminGroups([Security.Principal.IdentityReferenceCollection]$Groups) {
    if ($null -eq $Groups) { throw 'Original IIS CA token groups unavailable' }
    foreach ($group in $Groups) {
        if ($group.Value -ceq 'S-1-5-32-544' -or $group.Value -cmatch '^S-1-5-21-(?:[0-9]+-){3}(?:512|518|519)$') {
            return $true
        }
    }
    return $false
}

function Read-SignedIisCaLiveEndpoint {
    $sender = Get-Variable -Name PSSenderInfo -ValueOnly -ErrorAction SilentlyContinue
    $runspace = [Management.Automation.Runspaces.Runspace]::DefaultRunspace
    if ($sender -isnot [Management.Automation.Remoting.PSSenderInfo] -or !$sender.UserInfo -or !$runspace) {
        throw 'Original restricted IIS CA Kerberos session required'
    }
    $remote = $sender.UserInfo.Identity
    if (!$remote -or !$remote.IsAuthenticated -or $remote.AuthenticationType -ine 'Kerberos' -or
        $remote.Name -ine 'TTQUAL\tt-agent$' -or $sender.ConfigurationName -cnotmatch '^TokenTimerSignedIisCa-[1-9][0-9]{0,15}-[1-9][0-9]{0,15}$' -or
        $runspace.InitialSessionState.LanguageMode -ne [Management.Automation.PSLanguageMode]::NoLanguage) {
        throw 'Original restricted IIS CA Kerberos session required'
    }

    Import-SignedIisCaNativeIdentity
    $primary = [TokenTimer.SignedIisCaNativeIdentity]::PrimaryToken()
    $effective = $null
    try {
        $effective = [Security.Principal.WindowsIdentity]::GetCurrent()
        $caller = [Security.Principal.NTAccount]::new($remote.Name)
        $callerSid = $caller.Translate([Security.Principal.SecurityIdentifier]).Value
        $admin = (Test-SignedIisCaAdminGroups $primary.Groups) -or (Test-SignedIisCaAdminGroups $effective.Groups)
        return [pscustomobject]@{
            runspaceId = $runspace.InstanceId.ToString('D'); endpointName = $sender.ConfigurationName
            languageMode = [string]$runspace.InitialSessionState.LanguageMode; authenticationType = 'Kerberos'
            callerSid = $callerSid; effectiveSid = $effective.User.Value; primarySid = $primary.User.Value
            administrativeGroups = $admin
        }
    } finally {
        if ($null -ne $effective) { $effective.Dispose() }
        $primary.Dispose()
    }
}

function Get-SignedIisCaOriginalVmId {
    if (![TokenTimer.SignedIisCaNativeIdentity]::IsOriginalCaHost()) { throw 'Original dedicated IIS CA host required' }
    $request = [Net.HttpWebRequest]::Create('http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01&format=text')
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 4000
    $request.ReadWriteTimeout = 4000
    $request.Headers['Metadata'] = 'true'
    $response = $request.GetResponse()
    try {
        $read = [IO.StreamReader]::new($response.GetResponseStream(), [Text.UTF8Encoding]::new($false, $true))
        try {
            $chars = [char[]]::new(37)
            if ($read.ReadBlock($chars, 0, $chars.Length) -ne 36) { throw 'Original IIS CA VM ID required' }
            return (-join $chars[0..35])
        } finally { $read.Dispose() }
    } finally { $response.Dispose() }
}

function Assert-SignedIisCaEndpointSession($Binding, $Live, [string]$OriginalRunspaceId) {
    if ($Binding.EndpointName -cnotmatch '^TokenTimerSignedIisCa-[1-9][0-9]{0,15}-[1-9][0-9]{0,15}$' -or
        $Binding.MemberSid -cnotmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$' -or
        $Live.runspaceId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
        ($OriginalRunspaceId -and $Live.runspaceId -cne $OriginalRunspaceId) -or
        $Live.endpointName -cne $Binding.EndpointName -or $Live.languageMode -cne 'NoLanguage' -or
        $Live.authenticationType -cne 'Kerberos' -or $Live.administrativeGroups -isnot [bool] -or
        $Live.administrativeGroups -or $Live.callerSid -cne $Binding.MemberSid -or
        $Live.effectiveSid -cne $Binding.MemberSid -or $Live.primarySid -cne $Binding.MemberSid) {
        throw 'Original limited IIS CA endpoint identity differs'
    }
}

function Get-SignedIisCaEndpointModuleDigest([IO.FileStream]$File) {
    if (!$File.CanRead -or $File.CanWrite -or $File.Length -lt 1 -or $File.Length -gt 32768) {
        throw 'Bounded held IIS CA role module required'
    }
    $File.Position = 0
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($File)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Open-SignedIisCaEndpointIdentity($Binding) {
    $live = Read-SignedIisCaLiveEndpoint
    Assert-SignedIisCaEndpointSession $Binding $live ''
    if ($Binding.CaVmId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
        $Binding.RoleModuleSha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Original IIS CA role pins required' }
    $path = 'C:\ProgramData\TokenTimer\CertOpsSignedIis\ca\SignedIisCaObservationServer.psm1'
    $sourceModule = $MyInvocation.MyCommand.Module
    if (!$sourceModule -or $sourceModule.Path -cne $path) { throw 'Original loaded IIS CA role module required' }
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if ($item -isnot [IO.FileInfo] -or $item.FullName -cne $path -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Original IIS CA module path required' }
    for ($directory = $item.Directory; $null -ne $directory; $directory = $directory.Parent) {
        if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Original IIS CA module directory required' }
    }
    $file = [IO.File]::Open($path, 'Open', 'Read', 'Read')
    try {
        if ((Get-SignedIisCaEndpointModuleDigest $file) -cne $Binding.RoleModuleSha256) {
            throw 'Original IIS CA role module digest differs'
        }
        $vm = Get-SignedIisCaOriginalVmId
        if ($vm -cne $Binding.CaVmId) { throw 'Original IIS CA VM differs' }
        return [pscustomobject]@{ Binding = $Binding; RunspaceId = $live.runspaceId; CaVmId = $vm; ModuleFile = $file }
    } catch {
        $file.Dispose()
        throw
    }
}

# Use in the current JEA command before forwarding an action and again
# before sending its result back. The caller closes the held module on exit.
function Read-SignedIisCaEndpointIdentity($State) {
    $live = Read-SignedIisCaLiveEndpoint
    Assert-SignedIisCaEndpointSession $State.Binding $live $State.RunspaceId
    $digest = Get-SignedIisCaEndpointModuleDigest $State.ModuleFile
    if ($State.CaVmId -cne $State.Binding.CaVmId -or $digest -cne $State.Binding.RoleModuleSha256) {
        throw 'Original IIS CA VM or role module differs'
    }
    return [ordered]@{
        runspaceId = $live.runspaceId; endpointName = $live.endpointName
        languageMode = $live.languageMode; authenticationType = $live.authenticationType
        callerSid = $live.callerSid; effectiveSid = $live.effectiveSid; primarySid = $live.primarySid
        caVmId = $State.CaVmId; roleModuleSha256 = $digest; administrativeGroups = $live.administrativeGroups
    }
}
