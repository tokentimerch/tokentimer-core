using System;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;

// Proves bounded log metadata and a positively identified tail record. It does
// not prove the audit policy, CA or ESE lifetime, or any transport retention.
public sealed class NativeAuditLogBounds
{
    public sealed class Cut
    {
        public long OldestRecordId;
        public long NewestRecordId;
        public long LogCreatedUtcTicks;
    }

    private readonly object gate = new object();
    private readonly string channel;
    private readonly string computer;
    private Cut previous;
    private bool terminal;

    public NativeAuditLogBounds(string channel, string computer)
    {
        if ((channel != "Application" && channel != "Security") || String.IsNullOrWhiteSpace(computer))
            throw new ArgumentException("invalid-local-audit-log-binding");
        this.channel = channel;
        this.computer = computer;
    }

    public Cut Read(long bookmark, int timeoutMs)
    {
        lock (gate) {
            if (terminal) throw new InvalidOperationException("audit-log-bounds-lifetime-ended");
            try {
                if (bookmark < 1 || timeoutMs < 1 || timeoutMs > 1500)
                    throw new ArgumentException("invalid-audit-log-bounds-request");
                var clock = Stopwatch.StartNew();
                var local = EventLogSession.GlobalSession;
                var before = local.GetLogInformation(channel, PathType.LogName);
                RequireEnabled(local);
                var query = new EventLogQuery(channel, PathType.LogName, "*") {
                    ReverseDirection = true, TolerateQueryErrors = false, Session = local,
                };
                long newest;
                using (var reader = new EventLogReader(query))
                using (var tail = reader.ReadEvent(TimeSpan.FromMilliseconds(Remaining(clock, timeoutMs)))) {
                    if (tail == null || !tail.RecordId.HasValue || tail.LogName != channel ||
                        !String.Equals(tail.MachineName, computer, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("independent-audit-log-tail-refused");
                    newest = tail.RecordId.Value;
                }
                var after = local.GetLogInformation(channel, PathType.LogName);
                RequireEnabled(local);
                Remaining(clock, timeoutMs);
                Cut observed = VerifyBounds(bookmark, newest, before, after);
                if (previous != null && (observed.OldestRecordId < previous.OldestRecordId ||
                    observed.NewestRecordId < previous.NewestRecordId ||
                    observed.LogCreatedUtcTicks != previous.LogCreatedUtcTicks))
                    throw new InvalidOperationException("independent-audit-log-identity-or-bounds-regressed");
                previous = new Cut {
                    OldestRecordId = observed.OldestRecordId, NewestRecordId = observed.NewestRecordId,
                    LogCreatedUtcTicks = observed.LogCreatedUtcTicks,
                };
                return observed;
            } catch { terminal = true; throw; }
        }
    }

    private void RequireEnabled(EventLogSession session)
    {
        using (var configuration = new EventLogConfiguration(channel, session)) {
            if (!configuration.IsEnabled)
                throw new InvalidOperationException("independent-audit-log-disabled");
        }
    }

    private static int Remaining(Stopwatch clock, int timeoutMs)
    {
        long remaining = timeoutMs - clock.ElapsedMilliseconds;
        if (remaining <= 0) throw new TimeoutException("independent-audit-log-cut-expired");
        return (int)remaining;
    }

    private static Cut VerifyBounds(long bookmark, long newest, EventLogInformation before, EventLogInformation after)
    {
        long? oldest = after.OldestRecordNumber;
        long? oldestBefore = before.OldestRecordNumber;
        DateTime? created = after.CreationTime;
        if (!oldest.HasValue || !oldestBefore.HasValue || oldestBefore.Value < 1 ||
            oldest.Value < oldestBefore.Value || before.RecordCount.GetValueOrDefault() < 1 ||
            after.RecordCount.GetValueOrDefault() < 1 || !created.HasValue || created != before.CreationTime)
            throw new InvalidOperationException("independent-audit-log-metadata-unavailable-or-changed");
        // The reverse query positively identified a tail between these two
        // reads. New records can append during the reads. The original strict
        // cursor, not the volume count, proves every row through that tail.
        if (oldest.Value > bookmark || bookmark > newest)
            throw new InvalidOperationException("independent-audit-log-bounds-unavailable-or-changed");
        return new Cut {
            OldestRecordId = oldest.Value, NewestRecordId = newest, LogCreatedUtcTicks = created.Value.ToUniversalTime().Ticks,
        };
    }
}
