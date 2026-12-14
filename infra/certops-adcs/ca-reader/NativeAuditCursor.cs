using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

// Forward Security channel read from a consumed record id. A missing id is a
// gap. This does not identify an ESE generation.
public sealed class NativeAuditCursor
{
    public const int MaximumRecords = 256;

    public sealed class Record
    {
        public int EventId;
        public long RecordId;
    }

    private static readonly HashSet<int> Invalidating = new HashSet<int> {
        1100, 1101, 1102, 1104, 1108, 4719, 4875, 4878, 4879,
        4880, 4881, 4882, 4884, 4885, 4891, 4892, 4896,
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdentity
    {
        public ulong Volume, Low, High;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind, out FileIdentity identity, uint size);

    private readonly string computer;

    public NativeAuditCursor(string computer)
    {
        if (String.IsNullOrWhiteSpace(computer) || computer.Length > 256)
            throw new ArgumentException("invalid-security-log-computer");
        this.computer = computer;
    }

    public Record[] ReadForward(long afterRecordId, long throughRecordId, int timeoutMs)
    {
        var records = ReadChannel(afterRecordId, throughRecordId, timeoutMs);
        return RequireWindow(records, afterRecordId, throughRecordId);
    }

    public static Record[] ReadFixture(Record[] records, long afterRecordId, long throughRecordId)
    {
        if (records == null) throw new ArgumentException("invalid-security-cursor-request");
        long count = CheckedSpan(afterRecordId, throughRecordId);
        var index = new Dictionary<long, Record>();
        foreach (var row in records) {
            if (row == null || row.RecordId < 1) throw new InvalidOperationException("security-log-record-gap");
            if (row.RecordId <= afterRecordId || row.RecordId > throughRecordId) continue;
            if (index.ContainsKey(row.RecordId)) throw new InvalidOperationException("security-log-record-gap");
            index.Add(row.RecordId, row);
        }
        var window = new Record[count];
        for (long id = afterRecordId + 1; id <= throughRecordId; id++) {
            Record row;
            if (!index.TryGetValue(id, out row)) throw new InvalidOperationException("security-log-record-gap");
            window[id - afterRecordId - 1] = row;
        }
        return RequireWindow(window, afterRecordId, throughRecordId);
    }

    // SHA-256 of the 24-byte FILE_ID_INFO for the live Security.evtx file.
    public static string ReadSecurityLogFileIdentitySha256()
    {
        var path = Path.Combine(Environment.SystemDirectory, "Winevt", "Logs", "Security.evtx");
        var attributes = File.GetAttributes(path);
        if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new InvalidOperationException("security-log-file-is-not-ordinary");
        var handle = CreateFile(path, 0x80, 7, IntPtr.Zero, 3, 0x200000, IntPtr.Zero);
        if (handle.IsInvalid) {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error);
        }
        try {
            FileIdentity identity;
            if (!GetFileInformationByHandleEx(handle, 18, out identity, 24))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var bytes = new byte[24];
            Buffer.BlockCopy(BitConverter.GetBytes(identity.Volume), 0, bytes, 0, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(identity.Low), 0, bytes, 8, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(identity.High), 0, bytes, 16, 8);
            using (var sha = SHA256.Create())
                return ToHex(sha.ComputeHash(bytes));
        } finally { handle.Dispose(); }
    }

    private Record[] ReadChannel(long afterRecordId, long throughRecordId, int timeoutMs)
    {
        long count = CheckedSpan(afterRecordId, throughRecordId);
        if (timeoutMs < 1 || timeoutMs > 250) throw new ArgumentException("invalid-security-cursor-request");
        if (count == 0) return new Record[0];
        var clock = Stopwatch.StartNew();
        var queryText = String.Format(CultureInfo.InvariantCulture,
            "*[System[(EventRecordID > {0}) and (EventRecordID <= {1})]]", afterRecordId, throughRecordId);
        var query = new EventLogQuery("Security", PathType.LogName, queryText) {
            ReverseDirection = false, TolerateQueryErrors = false, Session = EventLogSession.GlobalSession,
        };
        var window = new Record[count];
        using (var reader = new EventLogReader(query)) {
            for (long id = afterRecordId + 1; id <= throughRecordId; id++) {
                using (var entry = reader.ReadEvent(TimeSpan.FromMilliseconds(Remaining(clock, timeoutMs)))) {
                    if (entry == null || !entry.RecordId.HasValue || entry.RecordId.Value != id ||
                        entry.LogName != "Security" ||
                        !String.Equals(entry.MachineName, computer, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("security-log-record-gap");
                    window[id - afterRecordId - 1] = new Record { EventId = entry.Id, RecordId = id };
                }
            }
            long left = timeoutMs - clock.ElapsedMilliseconds;
            if (left > 0) {
                using (var extra = reader.ReadEvent(TimeSpan.FromMilliseconds(Math.Min(20, left)))) {
                    if (extra != null) throw new InvalidOperationException("security-log-record-gap");
                }
            }
        }
        return window;
    }

    private static Record[] RequireWindow(Record[] records, long afterRecordId, long throughRecordId)
    {
        long count = CheckedSpan(afterRecordId, throughRecordId);
        if (records == null || records.Length != count) throw new InvalidOperationException("security-log-record-gap");
        for (int index = 0; index < records.Length; index++) {
            var row = records[index];
            if (row == null || row.RecordId != afterRecordId + index + 1)
                throw new InvalidOperationException("security-log-record-gap");
            if (row.EventId <= 0 || row.EventId > 65535)
                throw new InvalidOperationException("security-log-event-id-invalid");
            if (Invalidating.Contains(row.EventId))
                throw new InvalidOperationException("security-log-invalidating-event");
        }
        return records;
    }

    private static long CheckedSpan(long afterRecordId, long throughRecordId)
    {
        if (afterRecordId < 1 || throughRecordId < afterRecordId)
            throw new ArgumentException("invalid-security-cursor-request");
        long count = throughRecordId - afterRecordId;
        if (count > MaximumRecords) throw new ArgumentException("security-cursor-window-too-large");
        return count;
    }

    private static int Remaining(Stopwatch clock, int timeoutMs)
    {
        long remaining = timeoutMs - clock.ElapsedMilliseconds;
        if (remaining <= 0) throw new TimeoutException("security-log-cursor-expired");
        return (int)remaining;
    }

    private static string ToHex(byte[] bytes)
    {
        var chars = new char[bytes.Length * 2];
        for (int index = 0; index < bytes.Length; index++)
            bytes[index].ToString("x2", CultureInfo.InvariantCulture).CopyTo(0, chars, index * 2, 2);
        return new string(chars);
    }
}
