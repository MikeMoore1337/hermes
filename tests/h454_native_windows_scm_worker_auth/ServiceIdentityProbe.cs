// Disposable CI fixture, deliberately excluded from the production service build.
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace HermesCommander.NativeService.Tests;

internal static class ServiceIdentityProbe
{
    private const string Name = "HermesCommanderNative";
    private static string[] command = [];

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void MainCallback(uint argc, IntPtr argv);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint ControlCallback(uint control, uint kind, IntPtr data, IntPtr context);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Entry
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? Name;
        [MarshalAs(UnmanagedType.FunctionPtr)] public MainCallback? Main;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Status
    {
        public uint Type, State, Controls, Win32Code, SpecificCode, Checkpoint, WaitHint;
    }
    [DllImport("advapi32.dll", EntryPoint = "StartServiceCtrlDispatcherW", CharSet = CharSet.Unicode)]
    private static extern bool Dispatch([In] Entry[] entries);
    [DllImport("advapi32.dll", EntryPoint = "RegisterServiceCtrlHandlerExW", CharSet = CharSet.Unicode)]
    private static extern IntPtr Register(string name, ControlCallback handler, IntPtr context);
    [DllImport("advapi32.dll", EntryPoint = "SetServiceStatus")]
    private static extern bool Report(IntPtr handle, ref Status status);

    private static readonly MainCallback Callback = Run;
    private static readonly ControlCallback Control = (_, _, _, _) => 120;

    internal static int Start(string[] args)
    {
        if (args.Length != 3 || args.Any(value => !Path.IsPathFullyQualified(value))) return 2;
        command = args;
        return Dispatch([new Entry { Name = Name, Main = Callback }, new Entry()]) ? 0 : 2;
    }

    private static void Run(uint argc, IntPtr argv)
    {
        IntPtr handle = Register(Name, Control, IntPtr.Zero);
        if (handle == IntPtr.Zero) return;
        var status = new Status { Type = 0x10, State = 2, Checkpoint = 1, WaitHint = 95000 };
        if (!Report(handle, ref status)) return;
        uint result = 1;
        try
        {
            if (!NativeHostAdmission.HasRestrictedServiceToken() ||
                !NativeWorkerSupervisor.ContainServiceProcess()) return;
            var start = new ProcessStartInfo(command[0])
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Path.GetDirectoryName(command[1])!,
            };
            start.ArgumentList.Add("-B");
            start.ArgumentList.Add(command[1]);
            start.ArgumentList.Add(command[2]);
            using Process? child = Process.Start(start);
            if (child is null) return;
            if (!child.WaitForExit(60000))
            {
                child.Kill(entireProcessTree: true);
                child.WaitForExit(5000);
                return;
            }
            if (child.ExitCode != 0)
            {
                result = (uint)(100 + child.ExitCode);
                return;
            }
            // Same service-owned protected local pipe as production, but
            // exchange only fixed synthetic bytes on this disposable runner.
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            using var pipe = NativeProvisionPipe.CreateServer();
            pipe.WaitForConnectionAsync(timeout.Token).GetAwaiter().GetResult();
            byte[] challenge = NativeProvisionPipe.ReadFrame(pipe, 64, timeout.Token).GetAwaiter().GetResult();
            if (!challenge.AsSpan().SequenceEqual("synthetic"u8)) { result = 201; return; }
            NativeProvisionPipe.WriteFrame(pipe, "fixture-ok"u8.ToArray(), timeout.Token).GetAwaiter().GetResult();
            result = 0;
        }
        catch { }
        finally
        {
            status = new Status { Type = 0x10, State = 1,
                Win32Code = result == 0 ? 0u : 1066u, SpecificCode = result };
            Report(handle, ref status);
        }
    }
}
