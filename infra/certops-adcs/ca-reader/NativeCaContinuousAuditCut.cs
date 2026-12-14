using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

// One Security-log cut for the original CertSvc process. The database lifetime
// proves that process and database file stayed put. It does not attest an ESE
// generation. The wire file hash is the Security log file identity.
public sealed class NativeCaContinuousAuditCut : IDisposable
{
    private const int PollMs = 100;
    private const int MaximumGapMs = 400;
    private static readonly Regex LongText = new Regex("^[1-9][0-9]{0,18}$", RegexOptions.CultureInvariant);
    private static readonly Regex IdentityText = new Regex("^[a-f0-9]{32}$", RegexOptions.CultureInvariant);
    private static readonly Regex HashText = new Regex("^[a-f0-9]{64}$", RegexOptions.CultureInvariant);
    private static readonly Guid CertificationServices = new Guid("0cce9221-69ae-11d9-bed3-505054503030");

    [StructLayout(LayoutKind.Sequential)]
    private struct AuditPolicy
    {
        public Guid Subcategory;
        public uint Mask;
        public Guid Category;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AuditQuerySystemPolicy(ref Guid subcategory, uint count, out IntPtr buffer);
    [DllImport("advapi32.dll")]
    private static extern void AuditFree(IntPtr buffer);

    private readonly int pid;
    private readonly long creationFileTime;
    private readonly long floor;
    private readonly long logCreationUtcTicks;
    private readonly string fileIdentitySha256;
    private readonly NativeCaServiceDatabaseLifetime service;
    private readonly NativeAuditLogBounds bounds;
    private readonly NativeAuditCursor cursor;
    private bool disposed;

    private NativeCaContinuousAuditCut(int pid, long creationFileTime, long floor, long logCreationUtcTicks,
        string fileIdentitySha256, NativeCaServiceDatabaseLifetime service, NativeAuditLogBounds bounds,
        NativeAuditCursor cursor)
    {
        this.pid = pid;
        this.creationFileTime = creationFileTime;
        this.floor = floor;
        this.logCreationUtcTicks = logCreationUtcTicks;
        this.fileIdentitySha256 = fileIdentitySha256;
        this.service = service;
        this.bounds = bounds;
        this.cursor = cursor;
    }

    public static string ReadyLine(string lifetimeId, string floor)
    {
        RequireIdentity(lifetimeId);
        RequireLong(floor);
        return "{\"scope\":\"native-ca-audit-cut-ready-v1\",\"lifetimeId\":\"" + lifetimeId
            + "\",\"last\":\"" + floor + "\",\"auditMask\":3,\"filter\":127,\"nativeAdmission\":false}";
    }

    public static NativeCaContinuousAuditCut Open(string databasePath, int pid, long creationFileTime, int lifetimeMs,
        string computer, long floor, long logCreationUtcTicks, string fileIdentitySha256)
    {
        if (pid <= 0 || creationFileTime <= 0 || floor < 1 || logCreationUtcTicks < 1 || lifetimeMs <= MaximumGapMs ||
            lifetimeMs > 8 * 60 * 60 * 1000 || !HashText.IsMatch(fileIdentitySha256 ?? ""))
            throw new ArgumentException("invalid-ca-audit-binding");
        var path = DiscoverDatabasePath(databasePath);
        RequireAuditPolicy();
        NativeCaServiceDatabaseLifetime service = null;
        try {
            service = new NativeCaServiceDatabaseLifetime(path, pid, creationFileTime, PollMs, MaximumGapMs, lifetimeMs);
            var sample = service.ReadCurrent();
            if (sample.OriginalPid != pid || sample.OriginalCreationFileTime != creationFileTime)
                throw new InvalidOperationException("original-certsvc-identity-differs");
            var cursor = new NativeAuditCursor(computer);
            var bounds = new NativeAuditLogBounds("Security", computer);
            var observed = bounds.Read(floor, 1200);
            if (observed.LogCreatedUtcTicks != logCreationUtcTicks)
                throw new InvalidOperationException("security-log-creation-differs");
            if (!String.Equals(NativeAuditCursor.ReadSecurityLogFileIdentitySha256(), fileIdentitySha256, StringComparison.Ordinal))
                throw new InvalidOperationException("security-log-file-identity-differs");
            RequireAuditPolicy();
            sample = service.ReadCurrent();
            if (sample.OriginalPid != pid || sample.OriginalCreationFileTime != creationFileTime)
                throw new InvalidOperationException("original-certsvc-identity-differs");
            return new NativeCaContinuousAuditCut(pid, creationFileTime, floor, logCreationUtcTicks,
                fileIdentitySha256, service, bounds, cursor);
        } catch {
            if (service != null) service.Dispose();
            throw;
        }
    }

    public string Cut(string lifetimeId, int sequence, string nonce, string afterRecordId)
    {
        if (disposed) throw new ObjectDisposedException("NativeCaContinuousAuditCut");
        long after = RequireLong(afterRecordId);
        if (after < floor) throw new InvalidOperationException("security-log-cursor-regressed");
        RequireService();
        var observed = bounds.Read(after, 160);
        if (observed.LogCreatedUtcTicks != logCreationUtcTicks)
            throw new InvalidOperationException("security-log-creation-differs");
        if (!String.Equals(NativeAuditCursor.ReadSecurityLogFileIdentitySha256(), fileIdentitySha256, StringComparison.Ordinal))
            throw new InvalidOperationException("security-log-file-identity-differs");
        RequireAuditPolicy();
        if (observed.NewestRecordId < after) throw new InvalidOperationException("security-log-cursor-regressed");
        long through = WindowEnd(after, observed.NewestRecordId);
        var records = cursor.ReadForward(after, through, 120);
        RequireService();
        return Format(lifetimeId, sequence, nonce, afterRecordId, through, observed.OldestRecordId,
            logCreationUtcTicks.ToString(CultureInfo.InvariantCulture), pid,
            creationFileTime.ToString(CultureInfo.InvariantCulture), fileIdentitySha256, records);
    }

    public static string FixtureCut(string lifetimeId, int sequence, string nonce, string afterRecordId,
        string oldestRecordId, string logCreationUtcTicks, int originalPid, string originalCreationFileTime,
        string fileIdentitySha256, long[] recordIds, int[] eventIds)
    {
        long after = RequireLong(afterRecordId);
        long oldest = RequireLong(oldestRecordId);
        long ticks = RequireLong(logCreationUtcTicks);
        long created = RequireLong(originalCreationFileTime);
        if (oldest > after || originalPid <= 0 || !HashText.IsMatch(fileIdentitySha256 ?? ""))
            throw new ArgumentException("invalid-ca-audit-binding");
        if (recordIds == null || eventIds == null || recordIds.Length != eventIds.Length || recordIds.Length > 4096)
            throw new ArgumentException("invalid-fixture-records");
        long tail = after;
        var records = new NativeAuditCursor.Record[recordIds.Length];
        for (int index = 0; index < recordIds.Length; index++) {
            if (recordIds[index] < 1 || eventIds[index] <= 0 || eventIds[index] > 65535)
                throw new InvalidOperationException("security-log-record-gap");
            if (recordIds[index] > tail) tail = recordIds[index];
            records[index] = new NativeAuditCursor.Record { RecordId = recordIds[index], EventId = eventIds[index] };
        }
        if (tail < after) throw new InvalidOperationException("security-log-cursor-regressed");
        long through = WindowEnd(after, tail);
        var window = NativeAuditCursor.ReadFixture(records, after, through);
        return Format(lifetimeId, sequence, nonce, afterRecordId, through, oldest,
            ticks.ToString(CultureInfo.InvariantCulture), originalPid,
            created.ToString(CultureInfo.InvariantCulture), fileIdentitySha256, window);
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        if (service != null) service.Dispose();
    }

    private void RequireService()
    {
        var sample = service.ReadCurrent();
        if (sample.OriginalPid != pid || sample.OriginalCreationFileTime != creationFileTime)
            throw new InvalidOperationException("original-certsvc-identity-differs");
    }

    private static long WindowEnd(long after, long tail)
    {
        long span = tail - after;
        if (span > NativeAuditCursor.MaximumRecords) span = NativeAuditCursor.MaximumRecords;
        return after + span;
    }

    private static string Format(string lifetimeId, int sequence, string nonce, string afterRecordId,
        long through, long oldest, string logCreationUtcTicks, int originalPid, string originalCreationFileTime,
        string fileIdentitySha256, NativeAuditCursor.Record[] records)
    {
        RequireIdentity(lifetimeId);
        RequireNonce(nonce);
        if (sequence < 1 || sequence > 1000000) throw new ArgumentException("invalid-ca-audit-sequence");
        RequireLong(afterRecordId);
        RequireLong(logCreationUtcTicks);
        RequireLong(originalCreationFileTime);
        if (oldest < 1 || !HashText.IsMatch(fileIdentitySha256 ?? ""))
            throw new ArgumentException("invalid-ca-audit-binding");
        var body = new string[records.Length];
        for (int index = 0; index < records.Length; index++) {
            var row = records[index];
            body[index] = "{\"eventId\":" + row.EventId.ToString(CultureInfo.InvariantCulture)
                + ",\"recordId\":\"" + row.RecordId.ToString(CultureInfo.InvariantCulture) + "\"}";
        }
        return "{\"scope\":\"native-ca-audit-cut-response-v1\",\"lifetimeId\":\"" + lifetimeId
            + "\",\"sequence\":" + sequence.ToString(CultureInfo.InvariantCulture)
            + ",\"nonce\":\"" + nonce + "\",\"afterRecordId\":\"" + afterRecordId
            + "\",\"throughRecordId\":\"" + through.ToString(CultureInfo.InvariantCulture)
            + "\",\"oldestRecordId\":\"" + oldest.ToString(CultureInfo.InvariantCulture)
            + "\",\"logCreationUtcTicks\":\"" + logCreationUtcTicks
            + "\",\"originalPid\":" + originalPid.ToString(CultureInfo.InvariantCulture)
            + ",\"originalCreationFileTime\":\"" + originalCreationFileTime
            + "\",\"fileIdentitySha256\":\"" + fileIdentitySha256
            + "\",\"auditMask\":3,\"filter\":127,\"records\":[" + String.Join(",", body)
            + "],\"nativeAdmission\":false}";
    }

    private static void RequireAuditPolicy()
    {
        if (ReadCertificationServicesMask() != 3) throw new InvalidOperationException("certification-services-audit-mask-differs");
        if (ReadAuditFilter() != 127) throw new InvalidOperationException("certsvc-audit-filter-differs");
    }

    private static uint ReadCertificationServicesMask()
    {
        var subcategory = CertificationServices;
        IntPtr buffer;
        if (!AuditQuerySystemPolicy(ref subcategory, 1, out buffer))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            var policy = (AuditPolicy)Marshal.PtrToStructure(buffer, typeof(AuditPolicy));
            if (policy.Subcategory != subcategory)
                throw new InvalidOperationException("certification-services-audit-subcategory-differs");
            return policy.Mask;
        } finally { AuditFree(buffer); }
    }

    private static long ReadAuditFilter()
    {
        using (var config = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration", false)) {
            if (config == null) throw new InvalidOperationException("certsvc-configuration-missing");
            var active = config.GetValue("Active") as string;
            if (String.IsNullOrWhiteSpace(active) || active.IndexOfAny(new[] { '\\', '/' }) >= 0)
                throw new InvalidOperationException("certsvc-active-ca-missing");
            using (var ca = config.OpenSubKey(active, false)) {
                if (ca == null) throw new InvalidOperationException("certsvc-active-ca-missing");
                var filter = ca.GetValue("AuditFilter");
                if (filter == null) throw new InvalidOperationException("certsvc-audit-filter-differs");
                return Convert.ToInt64(filter, CultureInfo.InvariantCulture);
            }
        }
    }

    private static string DiscoverDatabasePath(string expected)
    {
        using (var config = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration", false)) {
            if (config == null) throw new InvalidOperationException("certsvc-configuration-missing");
            var active = config.GetValue("Active") as string;
            if (String.IsNullOrWhiteSpace(active) || active.IndexOfAny(new[] { '\\', '/', ':' }) >= 0)
                throw new InvalidOperationException("certsvc-active-ca-missing");
            using (var ca = config.OpenSubKey(active, false)) {
                if (ca == null) throw new InvalidOperationException("certsvc-active-ca-missing");
                var directory = ca.GetValue("DBDirectory") as string;
                if (String.IsNullOrWhiteSpace(directory))
                    throw new InvalidOperationException("certsvc-database-directory-missing");
                var candidate = Path.GetFullPath(Path.Combine(directory, active + ".edb"));
                if (!File.Exists(candidate)) {
                    var found = Directory.GetFiles(directory, "*.edb");
                    if (found.Length != 1) throw new InvalidOperationException("certsvc-database-file-ambiguous");
                    candidate = Path.GetFullPath(found[0]);
                }
                if (!String.IsNullOrWhiteSpace(expected) &&
                    !String.Equals(Path.GetFullPath(expected), candidate, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("certsvc-database-path-differs");
                return candidate;
            }
        }
    }

    private static void RequireIdentity(string value)
    {
        if (value == null || !IdentityText.IsMatch(value)) throw new ArgumentException("invalid-ca-audit-lifetime");
    }

    private static void RequireNonce(string value)
    {
        if (value == null || !HashText.IsMatch(value)) throw new ArgumentException("invalid-ca-audit-nonce");
    }

    private static long RequireLong(string value)
    {
        if (value == null || !LongText.IsMatch(value)) throw new ArgumentException("invalid-ca-audit-decimal");
        long parsed;
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed) || parsed < 1)
            throw new ArgumentException("invalid-ca-audit-decimal");
        return parsed;
    }
}
