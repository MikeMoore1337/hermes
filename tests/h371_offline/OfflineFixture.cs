namespace HermesCommander.NativeService;

// Dedicated SCM test build. No path arguments, worker, pairing or transport.
// A successful write-open is tested without modifying even the control file.
internal static class OfflineFixture
{
    private static bool Denied(string path, FileAccess access)
    {
        try
        {
            using var handle = File.OpenHandle(path, FileMode.Open, access, FileShare.Read);
            return false;
        }
        catch (UnauthorizedAccessException e) when (e.HResult == unchecked((int)0x80070005))
        {
            return true;
        }
    }

    internal static uint Check()
    {
        try
        {
            if (!NativeHostAdmission.HasRestrictedServiceToken()) return 3711;
            string root = Path.Combine(AppContext.BaseDirectory, "H371Fixture");
            if (File.GetAttributes(root).HasFlag(FileAttributes.ReparsePoint)) return 3712;
            string Sample(string folder)
            {
                string dir = Path.Combine(root, folder);
                if (File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint))
                    throw new IOException();
                string path = Path.Combine(dir, "sample.bin");
                if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                    throw new IOException();
                return path;
            }
            string read = Sample("read");
            using (var stream = File.OpenRead(read))
                if (stream.ReadByte() != 71 || stream.ReadByte() != -1) return 3713;
            if (!Denied(read, FileAccess.Write)) return 3714;
            string blocked = Sample("blocked");
            if (!Denied(blocked, FileAccess.Read) || !Denied(blocked, FileAccess.Write)) return 3715;
            using var control = File.OpenHandle(Sample("control"), FileMode.Open, FileAccess.Write);
            return 3710;
        }
        catch { return 3718; }
    }
}
