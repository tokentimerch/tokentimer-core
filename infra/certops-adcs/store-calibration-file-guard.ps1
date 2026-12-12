# Shared staging custody for the private member and the stock installer.
if (-not ('TokenTimer.CertOps.StoreCalibrationFile' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace TokenTimer.CertOps
{
    public sealed class StoreCalibrationFile : IDisposable
    {
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 1;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        private const int FileAttributeTagInfo = 9;

        [StructLayout(LayoutKind.Sequential)]
        private struct AttributeTag
        {
            public FileAttributes Attributes;
            public uint ReparseTag;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint sharing,
            IntPtr security, uint disposition, uint flags, IntPtr templateFile);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass,
            out AttributeTag info, uint size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path,
            uint size, uint flags);

        private readonly List<SafeFileHandle> directories;
        public FileStream Stream { get; }

        private StoreCalibrationFile(List<SafeFileHandle> directories, FileStream stream)
        {
            this.directories = directories;
            Stream = stream;
        }

        private static SafeFileHandle OpenComponent(string path, bool directory)
        {
            var canonical = @"\\?\" + path;
            var flags = FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0);
            // A real read/list handle denies both write and delete sharing. Holding
            // ancestors top-down also denies a rename of the containing path.
            var handle = CreateFileW(canonical, GENERIC_READ, FILE_SHARE_READ,
                IntPtr.Zero, OPEN_EXISTING, flags, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error, "Unable to hold the staged path");
            }

            try
            {
                if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, out var info, 8))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to inspect the held path");
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Reparse point in staged media");
                if (((info.Attributes & FileAttributes.Directory) != 0) != directory)
                    throw new IOException("Unexpected type in staged path");

                var actual = new StringBuilder(32768);
                uint size = GetFinalPathNameByHandleW(handle, actual, (uint)actual.Capacity, 0);
                if (size == 0 || size >= actual.Capacity ||
                    !String.Equals(actual.ToString(), canonical, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("The held path differs from the canonical staged path");
                return handle;
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        public static StoreCalibrationFile Open(string path)
        {
            string root = Path.GetPathRoot(path);
            if (root == null || root.Length != 3 || new DriveInfo(root).DriveType != DriveType.Fixed ||
                !String.Equals(path, Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase))
                throw new IOException("An exact path on a local fixed volume is required");

            var directories = new List<SafeFileHandle>();
            SafeFileHandle file = null;
            try
            {
                directories.Add(OpenComponent(root, true));
                string[] components = path.Substring(root.Length).Split('\\');
                string current = root;
                for (int index = 0; index < components.Length; index++)
                {
                    string component = components[index];
                    if (component.Length == 0 || component.EndsWith(".") || component.EndsWith(" ") ||
                        component.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                        throw new IOException("An unambiguous staged path is required");
                    current = Path.Combine(current, component);
                    if (index + 1 < components.Length)
                        directories.Add(OpenComponent(current, true));
                }
                file = OpenComponent(current, false);
                return new StoreCalibrationFile(directories, new FileStream(file, FileAccess.Read));
            }
            catch
            {
                file?.Dispose();
                CloseDirectories(directories);
                throw;
            }
        }

        private static void CloseDirectories(List<SafeFileHandle> directories)
        {
            for (int index = directories.Count - 1; index >= 0; index--)
                directories[index].Dispose();
        }

        public void Dispose()
        {
            try { Stream.Dispose(); }
            finally { CloseDirectories(directories); }
        }
    }
}
'@
}

function Open-VerifiedStoreCalibrationFile([string]$Path, [string]$Sha256, [long]$MaximumBytes = [long]::MaxValue) {
    if ($Sha256 -cnotmatch '^[0-9a-f]{64}$' -or $Path -cnotmatch '^[a-zA-Z]:\\[^:/\\][^:/]*$' -or
        $Path.Substring(3).IndexOfAny([IO.Path]::GetInvalidPathChars()) -ge 0) {
        throw 'An exact SHA-256 and local staged file are required'
    }
    $lease = [TokenTimer.CertOps.StoreCalibrationFile]::Open($Path)
    try {
        if ($lease.Stream.Length -le 0 -or $lease.Stream.Length -gt $MaximumBytes -or
            [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($lease.Stream)).ToLowerInvariant() -cne $Sha256) {
            throw 'Staged Store media digest or length differs'
        }
        $lease.Stream.Position = 0
        return $lease
    } catch {
        $lease.Dispose()
        throw
    }
}

function Confirm-StoreCalibrationAmd64Program([IO.FileStream]$Stream) {
    $dosHeader = [byte[]]::new(64)
    $Stream.ReadExactly($dosHeader, 0, $dosHeader.Length)
    $offset = [BitConverter]::ToUInt32($dosHeader, 60)
    if ([BitConverter]::ToUInt16($dosHeader, 0) -ne 0x5a4d -or $offset -lt 64 -or $offset + 26L -gt $Stream.Length) {
        throw 'The staged program lacks a valid PE header'
    }
    $Stream.Position = $offset
    $header = [byte[]]::new(26)
    $Stream.ReadExactly($header, 0, $header.Length)
    $optionalBytes = [BitConverter]::ToUInt16($header, 20)
    $characteristics = [BitConverter]::ToUInt16($header, 22)
    if ([BitConverter]::ToUInt32($header, 0) -ne 0x4550 -or [BitConverter]::ToUInt16($header, 4) -ne 0x8664 -or
        [BitConverter]::ToUInt16($header, 6) -eq 0 -or
        $optionalBytes -lt 2 -or $offset + 24L + $optionalBytes -gt $Stream.Length -or
        ($characteristics -band 2) -eq 0 -or ($characteristics -band 0x2000) -ne 0 -or
        [BitConverter]::ToUInt16($header, 24) -ne 0x20b) {
        throw 'The staged program is not a Windows amd64 PE executable'
    }
}

function Confirm-StoreCalibrationPublisher([string]$Path, [string]$ExpectedLeaf) {
    if ($ExpectedLeaf -cnotmatch '^[0-9a-f]{64}$') { throw 'Exact admitted Authenticode leaf required' }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.TimeStamperCertificate -or
        $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant() -cne $ExpectedLeaf) {
        throw 'The Authenticode identity differs from the admitted Store media'
    }
}
