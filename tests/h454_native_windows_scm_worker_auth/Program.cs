// Synthetic policy-only CI. No UAC, live worker, host files, network, or SCM.
using System.Text.Json;
using System.Diagnostics;
using System.ComponentModel;

namespace HermesCommander.NativeService.Tests;

internal static class CiReceiptTests
{
    private static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--service-fixture")
            return ServiceIdentityProbe.Start(args[1..]);
        if (args is ["--job-fixture-hold"])
        {
            Thread.Sleep(15000);
            return 0;
        }
        const string sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        string service = new('b', 64);
        string worker = new('c', 64);
        var record = new Dictionary<string, object?>
        {
            ["schema"] = "h454-signed-msi-receipt-v1",
            ["source_sha"] = sha,
            ["msi_sha256"] = new string('d', 64),
            ["exe_sha256"] = service,
            ["worker_sha256"] = worker,
            ["signer_thumbprint"] = new string('E', 40),
            ["msi_valid"] = true,
            ["exe_valid"] = true,
            ["worker_valid"] = true,
            ["installed_on_owner_host"] = false,
        };
        byte[] raw = JsonSerializer.SerializeToUtf8Bytes(record);
        bool accepted = NativeWorkerSupervisor.ReceiptMatches(raw, sha,
            service, worker);
        if (!accepted) return 2;
        foreach (string bad in new [] {
            sha[..39] + "f", "NOT_A_SHA",
        })
            if (NativeWorkerSupervisor.ReceiptMatches(raw, bad, service, worker))
                return 3;
        if (NativeWorkerSupervisor.ReceiptMatches(
            raw, sha, new string('e',64), worker)) return 4;
        if (NativeWorkerSupervisor.ReceiptMatches(
            raw, sha, service, new string('f',64))) return 5;
        foreach (string field in new [] {
            "msi_valid","exe_valid","worker_valid",
        })
        {
            record[field] = false;
            if (NativeWorkerSupervisor.ReceiptMatches(
                JsonSerializer.SerializeToUtf8Bytes(record),sha,service,worker))
                return 6;
            record[field] = true;
        }
        record["unexpected_root"] = "C:\\";
        if (NativeWorkerSupervisor.ReceiptMatches(
            JsonSerializer.SerializeToUtf8Bytes(record),sha,service,worker))
            return 7;
        record.Remove("unexpected_root");
        string duplicate = JsonSerializer.Serialize(record);
        duplicate = duplicate.Replace("\"msi_valid\":true",
            "\"msi_valid\":false,\"msi_valid\":true");
        if (NativeWorkerSupervisor.ReceiptMatches(
            System.Text.Encoding.UTF8.GetBytes(duplicate),sha,service,worker))
            return 8;
        var local = new Dictionary<string, string>
        {
            ["schema"] = "h454-personal-receipt-v1",
            ["source_sha"] = sha,
            ["exe_sha256"] = service,
            ["worker_sha256"] = worker,
        };
        byte[] localRaw = JsonSerializer.SerializeToUtf8Bytes(local);
        if (!NativeWorkerSupervisor.ReceiptMatches(localRaw, sha, service, worker, true) ||
            NativeWorkerSupervisor.ReceiptMatches(localRaw, sha, service, worker) ||
            NativeWorkerSupervisor.ReceiptMatches(raw, sha, service, worker, true) ||
            NativeWorkerSupervisor.ReceiptMatches(localRaw, sha, new string('e',64), worker, true) ||
            NativeWorkerSupervisor.ReceiptMatches(localRaw, sha, service, new string('f',64), true) ||
            NativeWorkerSupervisor.ReceiptMatches(localRaw, sha[..39] + "f", service, worker, true)) return 9;
        local["unexpected_root"] = "C:\\";
        if (NativeWorkerSupervisor.ReceiptMatches(JsonSerializer.SerializeToUtf8Bytes(local), sha, service, worker, true)) return 10;
        local.Remove("unexpected_root");
        string duplicateLocal = JsonSerializer.Serialize(local).Replace("\"source_sha\":", "\"source_sha\":\"bad\",\"source_sha\":");
        if (NativeWorkerSupervisor.ReceiptMatches(System.Text.Encoding.UTF8.GetBytes(duplicateLocal), sha, service, worker, true)) return 11;
        Console.WriteLine("H454_WIN32_PERSONAL_RELEASE_RECEIPT=PASS");
        if (!NativeWorkerSupervisor.ContainServiceProcess()) return 12;
        var executable = Environment.ProcessPath ?? throw new InvalidOperationException();
        var children = new List<Process>();
        try
        {
            // Three total job members: this fixture and two frozen-worker
            // equivalents. A fourth member must be rejected by the kernel.
            for (int i = 0; i < 2; i++)
                children.Add(Process.Start(new ProcessStartInfo(executable, "--job-fixture-hold")
                    { UseShellExecute = false }) ?? throw new InvalidOperationException());
            try
            {
                var extra = Process.Start(new ProcessStartInfo(executable, "--job-fixture-hold")
                    { UseShellExecute = false });
                if (extra is not null) children.Add(extra);
                return 13;
            }
            catch (Win32Exception error) when (error.NativeErrorCode is 5 or 1816)
            {
                Console.WriteLine("H454_WIN32_NATIVE_JOB_PROCESS_LIMIT=PASS");
            }
        }
        finally
        {
            foreach (Process child in children)
            {
                if (!child.HasExited) child.Kill();
                child.WaitForExit(5000);
                child.Dispose();
            }
        }
        // Invalid fields never permit worker launch; no test executable
        // can ever invoke NativeWorkerSupervisor.TryLaunch.
        Console.WriteLine("H454_WIN32_SIGNED_RELEASE_RECEIPT=PASS");
        Console.WriteLine("H454_WINDOWS_NATIVE_AGENT_STARTED=NO");
        return 0;
    }
}
