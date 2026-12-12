using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace TokenTimer.CertOps.Qualification
{
    // This reader only opens query/synchronization handles. The protected
    // observer supplies the authenticated host and worker lifetimes and uses
    // its original ETW session to establish containment of descendants.
    public sealed class OriginalStoreProcesses : IDisposable
    {
        private const uint QueryAndSynchronize = 0x00001000 | 0x00100000;
        private const uint WaitTimeout = 258;
        private const uint WaitFailed = 0xffffffff;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeWaitHandle OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(SafeWaitHandle handle, out long creation,
            out long exit, out long kernel, out long user);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(SafeWaitHandle handle, uint flags,
            StringBuilder image, ref uint length);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForMultipleObjects(uint count, IntPtr[] handles,
            bool waitAll, uint milliseconds);

        [DllImport("kernel32.dll")]
        private static extern void GetSystemTimePreciseAsFileTime(out long time);

        private readonly object gate = new object();
        private readonly ProcessLifetime host;
        private readonly ProcessLifetime worker;
        private bool closed;

        public sealed class ProcessLifetime
        {
            internal readonly SafeWaitHandle Handle;
            public int Pid { get; private set; }
            public long CreationFileTime { get; private set; }
            public string Image { get; private set; }

            internal ProcessLifetime(int pid, long creation, string expectedImage)
            {
                if (pid <= 0 || creation <= 0 || !Path.IsPathRooted(expectedImage) ||
                    !String.Equals(expectedImage, Path.GetFullPath(expectedImage), StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException("An exact original process lifetime and image are required");

                var handle = OpenProcess(QueryAndSynchronize, false, pid);
                try
                {
                    if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                    long actualCreation, exit, kernel, user;
                    if (!GetProcessTimes(handle, out actualCreation, out exit, out kernel, out user))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    if (actualCreation != creation || WaitForSingleObject(handle, 0) != WaitTimeout)
                        throw new InvalidOperationException("Original process lifetime is absent or differs");
                    var actualImage = new StringBuilder(32768);
                    uint length = (uint)actualImage.Capacity;
                    if (!QueryFullProcessImageName(handle, 0, actualImage, ref length))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    if (!String.Equals(expectedImage, actualImage.ToString(), StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Original process image differs");

                    Handle = handle;
                    Pid = pid;
                    CreationFileTime = creation;
                    Image = actualImage.ToString();
                }
                catch
                {
                    handle.Dispose();
                    throw;
                }
            }

            internal long ReadExit(long earliest, long latest)
            {
                long creation, exit, kernel, user;
                if (!GetProcessTimes(Handle, out creation, out exit, out kernel, out user))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (creation != CreationFileTime || exit < earliest || exit > latest)
                    throw new InvalidOperationException("Original process exit is outside the observed interval");
                return exit;
            }
        }

        public sealed class ExitWitness
        {
            public ProcessLifetime Host { get; internal set; }
            public ProcessLifetime Worker { get; internal set; }
            public long HostExitFileTime { get; internal set; }
            public long WorkerExitFileTime { get; internal set; }
        }

        public OriginalStoreProcesses(int hostPid, long hostCreation, string hostImage,
            int workerPid, long workerCreation, string workerImage)
        {
            if (hostPid == workerPid || workerCreation < hostCreation)
                throw new ArgumentException("Host and worker must have distinct original lifetimes");
            host = new ProcessLifetime(hostPid, hostCreation, hostImage);
            try
            {
                worker = new ProcessLifetime(workerPid, workerCreation, workerImage);
                if (WaitForSingleObject(host.Handle, 0) != WaitTimeout ||
                    WaitForSingleObject(worker.Handle, 0) != WaitTimeout)
                    throw new InvalidOperationException("Original process pair exited while arming");
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        public static long CurrentFileTime()
        {
            long now;
            GetSystemTimePreciseAsFileTime(out now);
            return now;
        }

        public ExitWitness WaitForExit(long observedFileTime, int timeoutMs)
        {
            lock (gate)
            {
                if (closed) throw new ObjectDisposedException("OriginalStoreProcesses");
                if (observedFileTime <= worker.CreationFileTime || observedFileTime > CurrentFileTime() ||
                    timeoutMs < 1 || timeoutMs > 30000)
                    throw new ArgumentException("A bounded wait after the authenticated observation is required");

                try
                {
                    var handles = new[] { host.Handle.DangerousGetHandle(), worker.Handle.DangerousGetHandle() };
                    uint wait = WaitForMultipleObjects(2, handles, true, (uint)timeoutMs);
                    if (wait == WaitFailed) throw new Win32Exception(Marshal.GetLastWin32Error());
                    if (wait != 0) throw new TimeoutException("Original service host and worker did not both exit");
                    long completed = CurrentFileTime();
                    return new ExitWitness {
                        Host = host, Worker = worker,
                        HostExitFileTime = host.ReadExit(observedFileTime, completed),
                        WorkerExitFileTime = worker.ReadExit(observedFileTime, completed),
                    };
                }
                finally { Dispose(); }
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (closed) return;
                closed = true;
                if (worker != null) worker.Handle.Dispose();
                if (host != null) host.Handle.Dispose();
            }
        }
    }
}
