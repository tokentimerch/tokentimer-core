[CmdletBinding()]
param(
    [Parameter(Mandatory)][uint32]$ProcessId,
    [Parameter(Mandatory)][string]$Image
)

$ErrorActionPreference = 'Stop'
if ($env:CERTOPS_ADCS_DISPOSABLE_LAB -cne '1' -or [IntPtr]::Size -ne 8) {
    throw 'Original disposable Windows amd64 member required'
}

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace TokenTimer.CertOps.Qualification
{
    public sealed class HeldStoreCollectorProcess : IDisposable
    {
        private const uint QueryAndSynchronize = 0x00001000 | 0x00100000;
        private const uint TokenQuery = 0x0008;
        private const uint WaitTimeout = 258;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeWaitHandle OpenProcess(uint access, bool inherit, uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetProcessId(SafeWaitHandle process);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(SafeWaitHandle process,
            out long creation, out long exit, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(SafeWaitHandle process,
            uint flags, StringBuilder image, ref uint length);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(SafeWaitHandle process, uint milliseconds);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(SafeWaitHandle process, uint access, out SafeAccessTokenHandle token);

        private readonly SafeWaitHandle handle;
        private readonly uint expectedPid;
        private readonly string expectedImage;

        public HeldStoreCollectorProcess(uint pid, string image)
        {
            if (pid == 0 || !Path.IsPathFullyQualified(image) ||
                !String.Equals(image, Path.GetFullPath(image), StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Exact original collector PID and image required");
            expectedPid = pid;
            expectedImage = image;
            handle = OpenProcess(QueryAndSynchronize, false, pid);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error);
            }
        }

        public sealed class Identity
        {
            public uint pid { get; set; }
            public string createdFileTime { get; set; }
            public string sid { get; set; }
            public string image { get; set; }
        }

        public Identity Read(string expectedSid)
        {
            if (WaitForSingleObject(handle, 0) != WaitTimeout || GetProcessId(handle) != expectedPid)
                throw new InvalidOperationException("Original collector is no longer live");
            long created, exited, kernel, user;
            if (!GetProcessTimes(handle, out created, out exited, out kernel, out user))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var image = new StringBuilder(32768);
            uint length = (uint)image.Capacity;
            if (!QueryFullProcessImageName(handle, 0, image, ref length))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            string actualImage = image.ToString();
            if (!String.Equals(expectedImage, actualImage, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Original collector image differs");
            SafeAccessTokenHandle token;
            if (!OpenProcessToken(handle, TokenQuery, out token))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            string sid;
            using (token)
            using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                sid = identity.User.Value;
            if (created <= 0 || exited != 0 || sid != expectedSid || WaitForSingleObject(handle, 0) != WaitTimeout)
                throw new InvalidOperationException("Original collector lifetime or SID differs");
            return new Identity { pid = expectedPid, createdFileTime = created.ToString("x16", CultureInfo.InvariantCulture),
                sid = sid, image = actualImage };
        }

        public void Dispose() { handle.Dispose(); }
    }
}
'@

[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false, $true)
$held = [TokenTimer.CertOps.Qualification.HeldStoreCollectorProcess]::new($ProcessId, $Image)
try {
    [Console]::Out.WriteLine(($held.Read('S-1-5-18') | ConvertTo-Json -Compress))
    [Console]::Out.Flush()
    $command = [Console]::ReadLine()
    if ($null -eq $command) { return }
    if ($command -cne 'recheck') { throw 'Original collector recheck required' }
    [Console]::Out.WriteLine(($held.Read('S-1-5-18') | ConvertTo-Json -Compress))
    [Console]::Out.Flush()
    if ($null -ne [Console]::ReadLine()) { throw 'Unexpected original collector readback request' }
} finally { $held.Dispose() }
