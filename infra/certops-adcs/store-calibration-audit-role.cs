using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

public sealed class ProtectedRolePipeProcess : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool Inherit;
    }

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    private struct Startup
    {
        public int Size;
        public string Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
        public ushort Show, ReservedSize;
        public IntPtr Reserved2, Stdin, Stdout, Stderr;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedStartup
    {
        public Startup Startup;
        public IntPtr Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Child
    {
        public IntPtr Process, Thread;
        public int ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool CreatePipe(out SafeFileHandle read, out SafeFileHandle write, ref SecurityAttributes security, uint size);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool SetHandleInformation(SafeFileHandle handle, uint mask, uint flags);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr bytes);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attach, IntPtr value, IntPtr bytes,
        IntPtr old, IntPtr returned);
    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool LogonUser(string name, string domain, IntPtr password, int type, int provider, out IntPtr token);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool CreateProcessAsUser(IntPtr token, string app, StringBuilder command, IntPtr processAttributes,
        IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory, ref ExtendedStartup start, out Child child);
    [DllImport("userenv.dll", SetLastError=true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);
    [DllImport("userenv.dll")]
    private static extern bool DestroyEnvironmentBlock(IntPtr environment);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern uint WaitForSingleObject(IntPtr process, uint timeoutMs);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    public StreamWriter Input { get; private set; }
    public StreamReader Output { get; private set; }
    public StreamReader Error { get; private set; }
    public int ProcessId { get; private set; }
    private IntPtr process;

    public string CreationFileTime()
    {
        long created, exited, kernel, user;
        if (WaitForSingleObject(process, 0) != 258)
            throw new InvalidOperationException("original-audit-process-exited-before-binding");
        if (!GetProcessTimes(process, out created, out exited, out kernel, out user))
            throw Failure("original-audit-process-time");
        if (created <= 0 || WaitForSingleObject(process, 0) != 258)
            throw new InvalidOperationException("original-audit-process-birth-is-unavailable");
        return created.ToString("x16");
    }

    // EOF closes the original reader input while the parent retains its process handle.
    public int Relay(Stream input, Stream output, Stream error, int remainingMs)
    {
        if (remainingMs < 1 || remainingMs > 14400000) throw new ArgumentException("bounded-audit-role-lease-required");
        var fromChild = PumpAsync(Output.BaseStream, output);
        var errors = PumpAsync(Error.BaseStream, error);
        Task.Run(async () => {
            try { await PumpAsync(input, Input.BaseStream).ConfigureAwait(false); }
            catch (IOException) {}
            finally {
                try { Input.Dispose(); }
                catch (IOException) {}
            }
        });
        uint wait = WaitForSingleObject(process, (uint)remainingMs);
        if (wait == 258) throw new TimeoutException("original-audit-role-lease-expired");
        uint code;
        if (wait != 0 || !GetExitCodeProcess(process, out code)) throw Failure("original-audit-role-exit");
        if (!Task.WaitAll(new[] {fromChild, errors}, 5000))
            throw new TimeoutException("original-audit-role-output-not-drained");
        output.Flush();
        error.Flush();
        return unchecked((int)code);
    }

    private static async Task PumpAsync(Stream source, Stream destination)
    {
        byte[] buffer = new byte[4096];
        int read;
        while ((read = await source.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false)) > 0)
        {
            await destination.WriteAsync(buffer, 0, read).ConfigureAwait(false);
            await destination.FlushAsync().ConfigureAwait(false);
        }
    }

    private static Win32Exception Failure(string step)
    {
        int code = Marshal.GetLastWin32Error();
        return new Win32Exception(code, step);
    }

    public static ProtectedRolePipeProcess Start(string name, string expectedSid, IntPtr password,
        string application, string arguments, string ownedDirectory)
    {
        using(var owner=WindowsIdentity.GetCurrent()) {
            if(!owner.User.IsWellKnown(WellKnownSidType.LocalSystemSid))
                throw new InvalidOperationException("stock-role-launcher-requires-local-system");
        }
        if(!System.Text.RegularExpressions.Regex.IsMatch(name ?? "","^tt[a-z][0-9a-f]{4,24}$") ||
           !System.Text.RegularExpressions.Regex.IsMatch(expectedSid ?? "","^S-1-5-21-(?:[0-9]+-){3}[0-9]+$") ||
           password==IntPtr.Zero || !Path.IsPathRooted(application) || !Path.IsPathRooted(ownedDirectory) ||
           application.IndexOf('"')>=0 || arguments==null || arguments.Length>2048 || !Directory.Exists(ownedDirectory))
            throw new ArgumentException("exact-stock-role-argument-refused");

        IntPtr token=IntPtr.Zero, environment=IntPtr.Zero, list=IntPtr.Zero, listBytes=IntPtr.Zero, handles=IntPtr.Zero;
        bool listReady=false;
        SafeFileHandle inputRead=null,inputWrite=null,outputRead=null,outputWrite=null,errorRead=null,errorWrite=null;
        var result=new ProtectedRolePipeProcess();
        try {
            if(!LogonUser(name,Environment.MachineName,password,8,0,out token)) throw Failure("stock-role-logon");
            using(var identity=new WindowsIdentity(token)) {
                var principal=new WindowsPrincipal(identity);
                if(identity.User.Value!=expectedSid || principal.IsInRole(WindowsBuiltInRole.Administrator) ||
                   identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid)) throw new InvalidOperationException("stock-role-token-differs");
            }
            if(!CreateEnvironmentBlock(out environment,token,false)) throw Failure("stock-role-environment");
            var security=new SecurityAttributes { Length=Marshal.SizeOf(typeof(SecurityAttributes)), Inherit=true };
            if(!CreatePipe(out inputRead,out inputWrite,ref security,4096) ||
               !CreatePipe(out outputRead,out outputWrite,ref security,4096) ||
               !CreatePipe(out errorRead,out errorWrite,ref security,4096)) throw Failure("stock-role-stdio-pipes");
            if(!SetHandleInformation(inputWrite,1,0) || !SetHandleInformation(outputRead,1,0) || !SetHandleInformation(errorRead,1,0))
                throw Failure("stock-role-parent-pipes");

            InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref listBytes);
            if(listBytes.ToInt64()<1 || listBytes.ToInt64()>16384) throw Failure("stock-role-attribute-list-size");
            list=Marshal.AllocHGlobal(listBytes);
            if(!InitializeProcThreadAttributeList(list,1,0,ref listBytes)) throw Failure("stock-role-attribute-list");
            listReady=true;
            handles=Marshal.AllocHGlobal(IntPtr.Size*3);
            Marshal.WriteIntPtr(handles,0,inputRead.DangerousGetHandle());
            Marshal.WriteIntPtr(handles,IntPtr.Size,outputWrite.DangerousGetHandle());
            Marshal.WriteIntPtr(handles,IntPtr.Size*2,errorWrite.DangerousGetHandle());
            if(!UpdateProcThreadAttribute(list,0,new IntPtr(0x00020002),handles,new IntPtr(IntPtr.Size*3),IntPtr.Zero,IntPtr.Zero))
                throw Failure("stock-role-specific-inherited-handles");

            var start=new ExtendedStartup {
                Startup=new Startup { Size=Marshal.SizeOf(typeof(ExtendedStartup)), Flags=0x100,
                    Stdin=inputRead.DangerousGetHandle(), Stdout=outputWrite.DangerousGetHandle(), Stderr=errorWrite.DangerousGetHandle() },
                Attributes=list
            };
            Child child;
            if(!CreateProcessAsUser(token,application,new StringBuilder("\""+application+"\" "+arguments),IntPtr.Zero,IntPtr.Zero,true,
                0x08080400,environment,ownedDirectory,ref start,out child)) throw Failure("stock-role-start");
            result.process=child.Process;
            result.ProcessId=child.ProcessId;
            CloseHandle(child.Thread);
            result.Input=new StreamWriter(new FileStream(inputWrite,FileAccess.Write,4096,false),new UTF8Encoding(false)) { AutoFlush=true };
            inputWrite=null;
            result.Output=new StreamReader(new FileStream(outputRead,FileAccess.Read,4096,false),new UTF8Encoding(false));
            outputRead=null;
            result.Error=new StreamReader(new FileStream(errorRead,FileAccess.Read,4096,false),new UTF8Encoding(false));
            errorRead=null;
            return result;
        } catch {
            result.Dispose();
            throw;
        } finally {
            foreach(var pipe in new [] {inputRead,inputWrite,outputRead,outputWrite,errorRead,errorWrite}) if(pipe!=null) pipe.Dispose();
            if(listReady) DeleteProcThreadAttributeList(list);
            if(list!=IntPtr.Zero) Marshal.FreeHGlobal(list);
            if(handles!=IntPtr.Zero) Marshal.FreeHGlobal(handles);
            if(environment!=IntPtr.Zero) DestroyEnvironmentBlock(environment);
            if(token!=IntPtr.Zero) CloseHandle(token);
        }
    }

    public int WaitForExit(int timeoutMs)
    {
        if(process==IntPtr.Zero || timeoutMs<1 || timeoutMs>30000) throw new ArgumentException("bounded-original-role-wait-required");
        uint state=WaitForSingleObject(process,(uint)timeoutMs);
        if(state==258) throw new TimeoutException("original-stock-role-did-not-drain");
        if(state!=0) throw Failure("original-stock-role-wait");
        uint code;
        if(!GetExitCodeProcess(process,out code)) throw Failure("original-stock-role-exit");
        return unchecked((int)code);
    }

    public void Dispose()
    {
        try {
            if(process!=IntPtr.Zero && WaitForSingleObject(process,0)==258) {
                if(!TerminateProcess(process,74) || WaitForSingleObject(process,5000)!=0)
                    throw new InvalidOperationException("owned-stock-role-could-not-be-drained");
            }
        } finally {
            if(process!=IntPtr.Zero) {CloseHandle(process);process=IntPtr.Zero;}
            foreach(var stream in new IDisposable[] {Input,Output,Error}) {
                try {if(stream!=null) stream.Dispose();}
                catch(IOException) { /* Closed peer pipe owns no remaining buffered work. */ }
            }
        }
    }
}
