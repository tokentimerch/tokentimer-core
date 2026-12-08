using System;

// Read-only SCM, original process and physical file observation. CA audit
// coverage and database generation are served by separate evidence sources.
public sealed class NativeCaServiceDatabaseLifetime : IDisposable
{
    private readonly NativeDatabaseIdentityLifetime database;

    public NativeCaServiceDatabaseLifetime(string path,int pid,long creationFileTime,
        int pollMs,int maximumSampleGapMs,int lifetimeMs)
        : this("CertSvc",true,path,pid,creationFileTime,pollMs,maximumSampleGapMs,lifetimeMs) { }

    internal NativeCaServiceDatabaseLifetime(string serviceName,bool requireOwnProcess,string path,int pid,
        long creationFileTime,int pollMs,int maximumSampleGapMs,int lifetimeMs)
    {
        var scm=ReadOnlyServiceStatus.RetainOriginalRunningService(serviceName,pid,requireOwnProcess);
        try {
            database=new NativeDatabaseIdentityLifetime(path,pid,creationFileTime,pollMs,
                maximumSampleGapMs,lifetimeMs,() => scm.RequireRunning(),scm.Dispose);
        } catch {
            scm.Dispose();
            throw;
        }
    }

    public NativeDatabaseIdentityLifetime.Sample ReadCurrent()
    {
        return database.ReadCurrent();
    }

    public void Dispose()
    {
        database.Dispose();
    }
}
