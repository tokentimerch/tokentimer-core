using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class ReadOnlyServiceStatus
{
    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Status
    {
        public uint ServiceType;
        public uint State;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceExitCode;
        public uint Checkpoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern ServiceHandle OpenSCManager(string machine,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern ServiceHandle OpenService(ServiceHandle manager,string name,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]
    private static extern bool QueryServiceStatusEx(ServiceHandle service,int infoLevel,out Status state,int bufferSize,out uint needed);
    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);

    private static ServiceHandle OpenLocalQueryHandle(string name)
    {
        if (String.IsNullOrWhiteSpace(name) || name.Length>256 || name.IndexOfAny(new[]{'/', '\\', '\0'})>=0)
            throw new ArgumentException("local-service-name-required");
        using(var manager=OpenSCManager(null,null,1)) { // SC_MANAGER_CONNECT
            if(manager.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            var service=OpenService(manager,name,4); // SERVICE_QUERY_STATUS
            if(!service.IsInvalid) return service;
            int error=Marshal.GetLastWin32Error();
            service.Dispose();
            throw new Win32Exception(error);
        }
    }

    private static Status Query(ServiceHandle service)
    {
        Status state;
        uint needed;
        if(!QueryServiceStatusEx(service,0,out state,Marshal.SizeOf(typeof(Status)),out needed))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return state;
    }

    public static Status Read(string name)
    {
        using(var service=OpenLocalQueryHandle(name)) { return Query(service); }
    }

    // One independently held query-only SCM handle for the entire observation.
    public sealed class OriginalRunningService : IDisposable
    {
        private readonly object gate = new object();
        private readonly uint pid;
        private readonly bool requireOwnProcess;
        private readonly uint originalType;
        private ServiceHandle service;

        internal OriginalRunningService(string name,int expectedPid,bool requireOwnProcess)
        {
            if(expectedPid<=0) throw new ArgumentException("original-service-pid-required");
            pid=(uint)expectedPid;
            this.requireOwnProcess=requireOwnProcess;
            service=OpenLocalQueryHandle(name);
            try { originalType=RequireRunning().ServiceType; } catch { Dispose(); throw; }
        }

        public Status RequireRunning()
        {
            lock(gate) {
                if(service==null) throw new InvalidOperationException("original-service-observation-ended");
                try {
                    var state=Query(service);
                    if(state.State!=4 || state.ProcessId!=pid || (requireOwnProcess && state.ServiceType!=0x10))
                        throw new InvalidOperationException("original-service-running-state-or-process-changed");
                    return state;
                } catch { Dispose(); throw; }
            }
        }

        // Query the original service object after the retained process handles
        // have signaled. The SCM process ID is undefined after a stop.
        public Status RequireStoppedAfterDrain()
        {
            lock(gate) {
                if(service==null) throw new InvalidOperationException("original-service-observation-ended");
                try {
                    var state=Query(service);
                    if(state.State!=1 || state.ServiceType!=originalType)
                        throw new InvalidOperationException("original-service-stopped-state-or-type-differs");
                    return state;
                } finally { Dispose(); }
            }
        }

        public Status WaitForStoppedAfterDrain(int timeoutMilliseconds)
        {
            if(timeoutMilliseconds<1 || timeoutMilliseconds>30000)
                throw new ArgumentOutOfRangeException("timeoutMilliseconds");
            lock(gate) {
                if(service==null) throw new InvalidOperationException("original-service-observation-ended");
                try {
                    var clock=Stopwatch.StartNew();
                    while(true) {
                        var state=Query(service);
                        if(state.ServiceType!=originalType ||
                            (state.State!=1 && state.State!=3 && (state.State!=4 || state.ProcessId!=pid)))
                            throw new InvalidOperationException("original-service-drain-state-or-type-differs");
                        long remaining=timeoutMilliseconds-clock.ElapsedMilliseconds;
                        if(remaining<=0) throw new TimeoutException("original-service-still-running-or-stopping");
                        if(state.State==1) return state;
                        Thread.Sleep((int)Math.Min(10,remaining));
                    }
                } finally { Dispose(); }
            }
        }

        public void Dispose()
        {
            lock(gate) {
                if(service!=null) {service.Dispose();service=null;}
            }
        }
    }

    public static OriginalRunningService RetainOriginalRunningService(string name,int pid,bool requireOwnProcess)
    {
        return new OriginalRunningService(name,pid,requireOwnProcess);
    }

    public static Status RequireOriginalTokenTimerRunning(int expectedPid)
    {
        if(expectedPid<=0) throw new ArgumentException("original-service-pid-required");
        var state=Read("TokenTimerAgent");
        if(state.State!=4 || state.ProcessId!=(uint)expectedPid)
            throw new InvalidOperationException("original-tokentimer-service-not-running");
        return state;
    }

}
