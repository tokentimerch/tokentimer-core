using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

// This observes the identity of the open file and original CA process. It
// supplies no in-place restore, purge, or ESE generation exclusion claim.
public sealed class NativeDatabaseIdentityLifetime : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdentity { public ulong Volume, Low, High; }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTag { public uint Attributes, Tag; }

    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int kind,out FileIdentity identity,uint size);
    [DllImport("kernel32.dll",EntryPoint="GetFileInformationByHandleEx",SetLastError=true)]
    private static extern bool GetFileAttributeTag(SafeFileHandle file,int kind,out AttributeTag tag,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern SafeWaitHandle OpenProcess(uint access,bool inherit,int pid);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern bool GetProcessTimes(SafeWaitHandle process,out long birth,out long exit,out long kernel,out long user);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern uint WaitForSingleObject(SafeWaitHandle handle,uint timeout);

    public sealed class Sample
    {
        public string FileIdentityHex;
        public int OriginalPid;
        public long OriginalCreationFileTime;
        public long Sequence;
        public long MonotonicMilliseconds;
    }

    private readonly object gate=new object();
    private readonly Stopwatch clock=Stopwatch.StartNew();
    private readonly string path;
    private readonly int pid;
    private readonly long birth;
    private readonly int maximumSampleGapMs;
    private readonly int lifetimeMs;
    private readonly Action requireOriginalService;
    private readonly Action closeOriginalService;
    private SafeFileHandle file;
    private SafeWaitHandle process;
    private Timer timer;
    private FileIdentity original;
    private long lastSample;
    private long sequence;
    private Exception terminal;

    public NativeDatabaseIdentityLifetime(string path,int pid,long birth,int pollMs,int maximumSampleGapMs,int lifetimeMs)
        : this(path,pid,birth,pollMs,maximumSampleGapMs,lifetimeMs,null,null) { }

    internal NativeDatabaseIdentityLifetime(string path,int pid,long birth,int pollMs,int maximumSampleGapMs,
        int lifetimeMs,Action requireOriginalService,Action closeOriginalService)
    {
        if(String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path) ||
           pid<=0 || birth<=0 || pollMs<=0 || maximumSampleGapMs<=pollMs || lifetimeMs<=maximumSampleGapMs)
            throw new ArgumentException("invalid-native-database-lifetime");
        this.path=path;
        this.pid=pid;
        this.birth=birth;
        this.maximumSampleGapMs=maximumSampleGapMs;
        this.lifetimeMs=lifetimeMs;
        this.requireOriginalService=requireOriginalService;
        this.closeOriginalService=closeOriginalService;
        try {
            file=OpenMetadata(path);
            original=Identity(file);
            process=OpenProcess(0x00100000|0x00001000,false,pid);
            if(process.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            CheckOriginal();
            timer=new Timer(_ => Poll(),null,pollMs,pollMs);
        } catch { Dispose(); throw; }
    }

    private static SafeFileHandle OpenMetadata(string path)
    {
        if((File.GetAttributes(path)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0)
            throw new InvalidOperationException("native-database-file-is-not-ordinary");
        // Open existing, read attributes only, share including delete, no link following.
        var h=CreateFile(path,0x80,7,IntPtr.Zero,3,0x200000,IntPtr.Zero);
        if(!h.IsInvalid) {
            try {
                AttributeTag tag;
                if(!GetFileAttributeTag(h,9,out tag,8))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if((tag.Attributes & 0x410)!=0)
                    throw new InvalidOperationException("native-database-open-handle-is-not-ordinary");
                return h;
            } catch {h.Dispose(); throw;}
        }
        int err=Marshal.GetLastWin32Error();
        h.Dispose();
        throw new Win32Exception(err);
    }

    private static FileIdentity Identity(SafeFileHandle h)
    {
        FileIdentity identity;
        if(!GetFileInformationByHandleEx(h,18,out identity,24))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return identity;
    }

    private static bool Same(FileIdentity a,FileIdentity b)
    {
        return a.Volume==b.Volume && a.Low==b.Low && a.High==b.High;
    }

    private void CheckOriginal()
    {
        long now=clock.ElapsedMilliseconds;
        if(now>=lifetimeMs || now-lastSample>maximumSampleGapMs)
            throw new InvalidOperationException("native-database-lifetime-or-timing-lost");
        if(requireOriginalService!=null) requireOriginalService();
        long created,exited,kernel,user;
        // A running process's exit FILETIME is undefined. The original
        // retained handle supplies both sides of the liveness check.
        if(WaitForSingleObject(process,0)!=258 || !GetProcessTimes(process,out created,out exited,out kernel,out user) ||
           created!=birth || WaitForSingleObject(process,0)!=258)
            throw new InvalidOperationException("original-ca-process-lost");
        using(var current=OpenMetadata(path)) {
            if(!Same(original,Identity(file)) || !Same(original,Identity(current)))
                throw new InvalidOperationException("original-ca-database-file-replaced");
        }
        if(requireOriginalService!=null) {
            requireOriginalService();
            if(WaitForSingleObject(process,0)!=258)
                throw new InvalidOperationException("original-ca-process-lost");
        }
        long finished=clock.ElapsedMilliseconds;
        if(finished>=lifetimeMs || finished-lastSample>maximumSampleGapMs)
            throw new InvalidOperationException("native-database-sample-finished-after-deadline");
        lastSample=finished;
        sequence++;
    }

    private void Poll()
    {
        lock(gate) {
            if(terminal!=null) return;
            try { CheckOriginal(); } catch(Exception error) { Close(error); }
        }
    }

    public Sample ReadCurrent()
    {
        lock(gate) {
            if(terminal!=null) throw new InvalidOperationException("native-database-source-ended",terminal);
            try {
                CheckOriginal();
                return new Sample {
                    FileIdentityHex=original.Volume.ToString("x16")+original.Low.ToString("x16")+original.High.ToString("x16"),
                    OriginalPid=pid, OriginalCreationFileTime=birth, Sequence=sequence, MonotonicMilliseconds=lastSample
                };
            } catch(Exception error) { Close(error); throw; }
        }
    }

    private void Close(Exception reason)
    {
        if(terminal!=null) return;
        terminal=reason;
        if(timer!=null) {timer.Dispose();timer=null;}
        if(process!=null) {process.Dispose();process=null;}
        if(file!=null) {file.Dispose();file=null;}
        if(closeOriginalService!=null) closeOriginalService();
    }

    public void Dispose()
    {
        lock(gate) { Close(new OperationCanceledException("native-database-identity-lifetime-closed")); }
    }
}
