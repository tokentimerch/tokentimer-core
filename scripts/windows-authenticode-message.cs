using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class WindowsAuthenticodeMessage
{
    private const uint FileObject = 1;
    private const uint EmbeddedSigned = 1u << 10;
    private const uint BinaryFormat = 1u << 1;
    private const uint EncodedMessage = 29;

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptQueryObject(uint objectType, string path, uint contentFlags,
        uint formatFlags, uint flags, IntPtr encoding, IntPtr contentType, IntPtr formatType,
        IntPtr store, out IntPtr message, IntPtr context);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptMsgGetParam(IntPtr message, uint parameter, uint index,
        [Out] byte[] data, ref uint size);

    [DllImport("crypt32.dll")]
    private static extern bool CryptMsgClose(IntPtr message);

    public static byte[] Read(string path)
    {
        if (!CryptQueryObject(FileObject, path, EmbeddedSigned, BinaryFormat, 0,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out var message, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        try
        {
            uint size = 0;
            if (!CryptMsgGetParam(message, EncodedMessage, 0, null, ref size))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (size == 0 || size > 1024 * 1024)
                throw new InvalidOperationException("Invalid embedded Authenticode message size.");
            var data = new byte[size];
            if (!CryptMsgGetParam(message, EncodedMessage, 0, data, ref size))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (size != data.Length)
                throw new InvalidOperationException("Embedded Authenticode message size changed.");
            return data;
        }
        finally
        {
            CryptMsgClose(message);
        }
    }
}
