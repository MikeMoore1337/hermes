// One-shot administrator-to-service DPAPI provisioning. Not an MCP tool.
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace HermesCommander.NativeService;

internal static class NativeProvisionPipe
{
    internal const string PipeName = @"\\.\pipe\HermesCommanderNativeProvision";
    private const int RequestLimit = 4096;
    private const int ResponseLimit = 8192;

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr Descriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool Inheritable;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string text, uint revision, out IntPtr descriptor, IntPtr size);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipeW(string name, uint openMode,
        uint pipeMode, uint instances, uint outputSize, uint inputSize,
        uint defaultTimeout, ref SecurityAttributes attributes);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

    internal static NamedPipeServerStream CreateServer()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        string sid = identity.User?.Value ?? throw new InvalidOperationException();
        // A protected DACL with enabled local Administrators, SYSTEM and the
        // exact service identity. Reject remote SMB pipe clients at the kernel.
        string sddl = $"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1,
                out IntPtr descriptor, IntPtr.Zero))
            throw new InvalidOperationException();
        try
        {
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor,
            };
            // DUPLEX | FIRST_PIPE_INSTANCE | OVERLAPPED; REJECT_REMOTE_CLIENTS.
            SafePipeHandle pipe = CreateNamedPipeW(PipeName, 3 | 0x80000 | 0x40000000,
                8, 1, ResponseLimit, RequestLimit, 0, ref attributes);
            if (pipe.IsInvalid)
            {
                pipe.Dispose();
                throw new InvalidOperationException();
            }
            try { return new NamedPipeServerStream(PipeDirection.InOut, true, false, pipe); }
            catch { pipe.Dispose(); throw; }
        }
        finally { LocalFree(descriptor); }
    }

    internal static async Task<byte[]> ReadFrame(Stream stream, int limit, CancellationToken stop)
    {
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, stop);
        int size = BinaryPrimitives.ReadInt32BigEndian(header);
        if (size < 1 || size > limit) throw new InvalidOperationException();
        byte[] data = new byte[size];
        try
        {
            await stream.ReadExactlyAsync(data, stop);
            return data;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(data);
            throw;
        }
    }

    internal static async Task WriteFrame(Stream stream, byte[] data, CancellationToken stop)
    {
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, data.Length);
        await stream.WriteAsync(header, stop);
        await stream.WriteAsync(data, stop);
        await stream.FlushAsync(stop);
    }

    internal static async Task<bool> Run(string revision)
    {
        byte[]? request = null;
        Process? child = null;
        try
        {
            if (!NativeHostAdmission.HasRestrictedServiceToken() ||
                !NativeHostAdmission.PrivateStateIsConfined(provisioning: true))
                return false;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            using var pipe = CreateServer();
            await pipe.WaitForConnectionAsync(timeout.Token);
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) || pid == 0)
                return false;
            request = await ReadFrame(pipe, RequestLimit, timeout.Token);
            child = NativeWorkerSupervisor.TryLaunch(revision, provisioning: true);
            if (child is null) return false;
            await WriteFrame(child.StandardInput.BaseStream, request, timeout.Token);
            CryptographicOperations.ZeroMemory(request);
            child.StandardInput.Close();
            byte[] result = await ReadFrame(child.StandardOutput.BaseStream, ResponseLimit, timeout.Token);
            await child.WaitForExitAsync(timeout.Token);
            if (child.ExitCode != 0) return false;
            await WriteFrame(pipe, result, timeout.Token);
            return true;
        }
        catch { return false; }
        finally
        {
            if (request is not null) CryptographicOperations.ZeroMemory(request);
            NativeWorkerSupervisor.StopWorker(child);
            child?.Dispose();
        }
    }
}
