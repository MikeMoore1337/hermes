// H454: real Windows native-service SID, private-state DACL, and original-root
// read-only HANDLE preflight. This is an OS kernel gate, not a model allowlist.
// No credentials are decrypted, no original project file contents are read,
// no files are created, no process or network is started from this module.
// Future runtime must ALSO require owner-paired BRC+DPAPI and revocation.
using Microsoft.Win32.SafeHandles;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace HermesCommander.NativeService;

internal static class NativeHostAdmission
{
    internal const string ExpectedAccount = @"NT SERVICE\HermesCommanderNative";
    private static readonly string[] Roots =
    [
        @"D:\Pet-projects\hermes",
        @"D:\Pet-projects\your-fitness-coach",
        @"D:\Pet-projects\financial-horizon",
        @"D:\Pet-projects\second-brain-workspace\second-brain",
    ];
    private const string ExcludedPilotRoot = @"D:\Pet-projects\ai-development-toolkit";
    private const uint FILE_READ_ATTRIBUTES = 0x00000080;
    private const uint FILE_WRITE_EA = 0x00000010;
    private const uint FILE_DELETE_CHILD = 0x00000040;
    private const int ERROR_ACCESS_DENIED = 5;
    internal const string ReadProfile = "HermesCommanderNativeRead";
    private const uint FILE_ADD_FILE = 0x00000002;
    private const uint FILE_ADD_SUBDIRECTORY = 0x00000004;
    private const uint FILE_WRITE_ATTRIBUTES = 0x00000100;
    private const uint DELETE_RIGHT = 0x00010000;
    private const uint WRITE_DAC = 0x00040000;
    private const uint WRITE_OWNER = 0x00080000;
    private const uint SHARE_READ_WRITE_DELETE = 0x00000007;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    private const uint FLAGS = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW",
        CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle OpenRoot(
        string path, uint desiredAccess, uint shareMode, IntPtr sec,
        uint creation, uint flags, IntPtr template);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool IsTokenRestricted(SafeAccessTokenHandle token);
    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint Low;
        public int High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LuidAttributes
    {
        public Luid Value;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token,
        int informationClass, IntPtr data, uint capacity, out uint size);

    private static bool HasOnlyTraversalPrivilege(SafeAccessTokenHandle token)
    {
        // TokenPrivileges=3. Reject even disabled powerful privileges:
        // a compromised service must not be able to enable them later.
        GetTokenInformation(token, 3, IntPtr.Zero, 0, out uint size);
        if (size < 4 || size > 65536 ||
            !LookupPrivilegeValueW(null, "SeChangeNotifyPrivilege", out Luid traversal))
            return false;
        IntPtr data = Marshal.AllocHGlobal((int)size);
        try
        {
            if (!GetTokenInformation(token, 3, data, size, out size) || size < 4) return false;
            int count = Marshal.ReadInt32(data);
            int stride = Marshal.SizeOf<LuidAttributes>();
            if (count < 0 || count > (size - 4) / stride || count > 1) return false;
            if (count == 0) return true;
            var privilege = Marshal.PtrToStructure<LuidAttributes>(IntPtr.Add(data, 4));
            return privilege.Value.Low == traversal.Low && privilege.Value.High == traversal.High;
        }
        finally { Marshal.FreeHGlobal(data); }
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(
        string name, out IntPtr sid);
    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr sid);

    private static SecurityIdentifier? ExpectedReadSid()
    {
        IntPtr sid = IntPtr.Zero;
        try
        {
            if (DeriveAppContainerSidFromAppContainerName(ReadProfile, out sid) != 0 ||
                sid == IntPtr.Zero) return null;
            return new SecurityIdentifier(sid);
        }
        finally { if (sid != IntPtr.Zero) FreeSid(sid); }
    }

    internal static bool IsServiceContext(int session, int elevated, bool serviceLogon) =>
        session == 0 && elevated == 0 && serviceLogon;

    internal static bool HasServiceContext(WindowsIdentity identity)
    {
        // TokenSessionId and TokenElevation are DWORDs. Reject unknown values.
        IntPtr data = Marshal.AllocHGlobal(sizeof(int));
        try
        {
            if (!GetTokenInformation(identity.AccessToken, 12, data, 4, out uint size)
                || size != 4) return false;
            int session = Marshal.ReadInt32(data);
            if (!GetTokenInformation(identity.AccessToken, 20, data, 4, out size)
                || size != 4) return false;
            var service = new SecurityIdentifier(WellKnownSidType.ServiceSid, null);
            return IsServiceContext(session, Marshal.ReadInt32(data),
                new WindowsPrincipal(identity).IsInRole(service));
        }
        finally { Marshal.FreeHGlobal(data); }
    }

    internal static bool HasRestrictedServiceToken()
    {
        try
        {
            if (!MatchesServiceUser()) return false;
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return HasServiceContext(identity)
                && IsTokenRestricted(identity.AccessToken)
                && HasOnlyTraversalPrivilege(identity.AccessToken)
                && !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    internal static bool IsExplicitAccessDenial(bool invalidHandle, int error) =>
        invalidHandle && error == ERROR_ACCESS_DENIED;

    private static SecurityIdentifier ExpectedSid()
    {
        return (SecurityIdentifier)new NTAccount(ExpectedAccount)
            .Translate(typeof(SecurityIdentifier));
    }

    internal static bool MatchesServiceUser()
    {
        try
        {
            if (!OperatingSystem.IsWindows()) return false;
            using WindowsIdentity user = WindowsIdentity.GetCurrent();
            SecurityIdentifier expected = ExpectedSid();
            return user.User is not null && user.User.Equals(expected)
                && !user.IsSystem && !user.IsGuest && !user.IsAnonymous;
        }
        catch { return false; }
    }

    // Explicitly deny ALL service-account write, execute and discretionary
    // access-control rights, even when ReadData is also granted in one ACE.
    // This is for the PRIVATE device/manifest state, not owner projects.
    internal static bool RestrictedDaclForIdentity(
        FileSystemSecurity sec, SecurityIdentifier serviceSid)
    {
        try
        {
            if (!sec.AreAccessRulesProtected) return false;
            string service = serviceSid.Value;
            FileSystemRights unsafeRights =
                FileSystemRights.WriteData |
                FileSystemRights.AppendData |
                FileSystemRights.WriteExtendedAttributes |
                FileSystemRights.WriteAttributes |
                FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles |
                FileSystemRights.ChangePermissions |
                FileSystemRights.TakeOwnership |
                FileSystemRights.ExecuteFile;
            string system = new SecurityIdentifier(
                WellKnownSidType.LocalSystemSid, null).Value;
            string admins = new SecurityIdentifier(
                WellKnownSidType.BuiltinAdministratorsSid, null).Value;
            string owner = ((SecurityIdentifier)sec.GetOwner(
                typeof(SecurityIdentifier))).Value;
            if (owner != system && owner != admins) return false;
            bool serviceRead = false;
            foreach (FileSystemAccessRule rule in sec.GetAccessRules(
                true, true, typeof(SecurityIdentifier)))
            {
                string id = ((SecurityIdentifier)rule.IdentityReference).Value;
                if (rule.IsInherited || rule.AccessControlType != AccessControlType.Allow
                    || (id != system && id != admins && id != service))
                    return false;
                if (id == service)
                {
                    if ((rule.FileSystemRights & unsafeRights) != 0)
                        return false;
                    if ((rule.FileSystemRights & FileSystemRights.ReadData) != 0)
                        serviceRead = true;
                }
            }
            return serviceRead;
        }
        catch { return false; }
    }

    private static bool RestrictedDacl(FileSystemSecurity sec) =>
        RestrictedDaclForIdentity(sec, ExpectedSid());

    private static bool IsOrdinaryFile(FileInfo file)
    {
        try
        {
            file.Refresh();
            if (!file.Exists ||
                (file.Attributes & FileAttributes.ReparsePoint) != 0 ||
                !file.Directory!.Exists || file.Length < 1 || file.Length > 8192)
                return false;
            FileSecurity sec = FileSystemAclExtensions.GetAccessControl(
                file, AccessControlSections.Access | AccessControlSections.Owner);
            return RestrictedDacl(sec);
        }
        catch { return false; }
    }

    internal static bool ProtectedStateFile(FileInfo file) =>
        MatchesServiceUser() && IsOrdinaryFile(file);

    internal static string? ReleaseReceiptPath(string state)
    {
        try
        {
            FileInfo signed = new(Path.Combine(state, "signed-release.json"));
            FileInfo personal = new(Path.Combine(state, "personal-release.json"));
            if (signed.Exists == personal.Exists) return null;
            FileInfo selected = signed.Exists ? signed : personal;
            return IsOrdinaryFile(selected) ? selected.FullName : null;
        }
        catch { return null; }
    }

    internal static bool PrivateStateIsConfined(bool provisioning = false)
    {
        try
        {
            if (!MatchesServiceUser()) return false;
            string programData = Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(programData)) return false;
            DirectoryInfo state = new(Path.Combine(programData, "HermesCommanderNative"));
            state.Refresh();
            if (!state.Exists || (state.Attributes & FileAttributes.ReparsePoint) != 0)
                return false;
            DirectorySecurity sec = FileSystemAclExtensions.GetAccessControl(
                state, AccessControlSections.Access | AccessControlSections.Owner);
            if (!RestrictedDacl(sec)) return false;
            bool deviceReady = provisioning
                ? !Directory.EnumerateFileSystemEntries(state.FullName, "device.json",
                    SearchOption.TopDirectoryOnly).Any()
                : IsOrdinaryFile(new FileInfo(Path.Combine(state.FullName, "device.json")));
            return IsOrdinaryFile(new FileInfo(Path.Combine(state.FullName, "manifest.json")))
                && deviceReady
                && IsOrdinaryFile(new FileInfo(Path.Combine(state.FullName, "ca.crt")))
                && IsOrdinaryFile(new FileInfo(Path.Combine(state.FullName, "ca.sha256")))
                && ReleaseReceiptPath(state.FullName) is not null;
        }
        catch { return false; }
    }

    private static bool ReadWithoutWrite(string root)
    {
        try
        {
            DirectoryInfo directory = new(root);
            directory.Refresh();
            if (!directory.Exists || (directory.Attributes & FileAttributes.ReparsePoint) != 0)
                return false;
            using SafeFileHandle read = OpenRoot(root, FILE_READ_ATTRIBUTES,
                SHARE_READ_WRITE_DELETE, IntPtr.Zero, OPEN_EXISTING, FLAGS, IntPtr.Zero);
            if (read.IsInvalid) return false;
            // Probe all directory-modification rights, not just FILE_ADD_FILE.
            // These OPEN_EXISTING probes never modify original project data.
            uint[] writes =
            [
                FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
                FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE_RIGHT, WRITE_DAC, WRITE_OWNER,
            ];
            foreach (uint requested in writes)
            {
                using SafeFileHandle forbiddenWrite = OpenRoot(root, requested,
                    SHARE_READ_WRITE_DELETE, IntPtr.Zero, OPEN_EXISTING, FLAGS, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!IsExplicitAccessDenial(forbiddenWrite.IsInvalid, error))
                    return false;
            }
            return true;
        }
        catch { return false; }
    }

    internal static bool OriginalRootsAreKernelReadOnly()
    {
        return HasRestrictedServiceToken() && Roots.All(ReadWithoutWrite) && ExcludedPilotRootDenied();
    }

    private static bool ExcludedPilotRootDenied()
    {
        // The owner approved this four-root pilot. Absence or a kernel
        // access denial is acceptable; a newly accessible ADT root is not.
        uint[] rights = [FILE_READ_ATTRIBUTES, 1, 0x80000000,
            FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_WRITE_EA, FILE_DELETE_CHILD,
            FILE_WRITE_ATTRIBUTES, DELETE_RIGHT, WRITE_DAC, WRITE_OWNER];
        foreach (uint requested in rights)
        {
            using SafeFileHandle handle = OpenRoot(ExcludedPilotRoot, requested,
                SHARE_READ_WRITE_DELETE, IntPtr.Zero, OPEN_EXISTING, FLAGS, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();
            if (!handle.IsInvalid || error is not (2 or 3 or ERROR_ACCESS_DENIED)) return false;
        }
        return true;
    }

    // In-memory DACL policy is separately exercised by real Windows ACL
    // APIs on disposable hosted CI before any owner-machine provisioning.
    internal static bool WritableWorkerTempDaclForIdentity(
        DirectorySecurity sec, SecurityIdentifier serviceSid, SecurityIdentifier? readSid = null)
    {
        try
        {
            if (!sec.AreAccessRulesProtected) return false;
            string service = serviceSid.Value;
            string system = new SecurityIdentifier(
                WellKnownSidType.LocalSystemSid, null).Value;
            string admins = new SecurityIdentifier(
                WellKnownSidType.BuiltinAdministratorsSid, null).Value;
            string owner = ((SecurityIdentifier)sec.GetOwner(
                typeof(SecurityIdentifier))).Value;
            if (owner != system && owner != admins) return false;
            bool serviceCanWrite = false;
            bool serviceCanRead = false;
            bool readCanWrite = false;
            bool readCanRead = false;
            foreach (FileSystemAccessRule rule in sec.GetAccessRules(
                true, true, typeof(SecurityIdentifier)))
            {
                string sid = ((SecurityIdentifier)rule.IdentityReference).Value;
                if (rule.IsInherited || rule.AccessControlType != AccessControlType.Allow
                    || (sid != system && sid != admins && sid != service && sid != readSid?.Value))
                    return false;
                if (sid == service || sid == readSid?.Value)
                {
                    if ((rule.FileSystemRights &
                        (FileSystemRights.ChangePermissions |
                         FileSystemRights.TakeOwnership)) != 0)
                        return false;
                    bool canWrite = (rule.FileSystemRights & FileSystemRights.WriteData) != 0;
                    bool canRead = (rule.FileSystemRights & FileSystemRights.ReadData) != 0;
                    if (sid == service)
                    {
                        serviceCanWrite |= canWrite;
                        serviceCanRead |= canRead;
                    }
                    else
                    {
                        readCanWrite |= canWrite;
                        readCanRead |= canRead;
                    }
                }
            }
            return serviceCanWrite && serviceCanRead &&
                (readSid is null || (readCanWrite && readCanRead));
        }
        catch { return false; }
    }

    internal static bool PrivateWorkerTempIsConfined()
    {
        // One-file PyInstaller extraction must never use global TEMP.
        // The unprivileged service can write ONLY to the dedicated
        // owner-provisioned Temp leaf, not to signed-release state.
        try
        {
            if (!MatchesServiceUser()) return false;
            string basePath = Path.Combine(Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
                "HermesCommanderNative");
            DirectoryInfo temp = new(Path.Combine(basePath, "Temp"));
            temp.Refresh();
            if (!temp.Exists || (temp.Attributes & FileAttributes.ReparsePoint) != 0)
                return false;
            DirectorySecurity sec = FileSystemAclExtensions.GetAccessControl(
                temp, AccessControlSections.Access | AccessControlSections.Owner);
            if (!WritableWorkerTempDaclForIdentity(sec, ExpectedSid())) return false;
            DirectoryInfo replayDir = new(Path.Combine(basePath, "Replay"));
            replayDir.Refresh();
            if (!replayDir.Exists || (replayDir.Attributes & FileAttributes.ReparsePoint) != 0 ||
                !WritableWorkerTempDaclForIdentity(FileSystemAclExtensions.GetAccessControl(
                    replayDir, AccessControlSections.Access | AccessControlSections.Owner), ExpectedSid()))
                return false;
            DirectoryInfo readTemp = new(Path.Combine(Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData), "HermesCommanderNativeReadTemp"));
            readTemp.Refresh();
            if (!readTemp.Exists || (readTemp.Attributes & FileAttributes.ReparsePoint) != 0)
                return false;
            var readSid = ExpectedReadSid();
            return readSid is not null && WritableWorkerTempDaclForIdentity(
                FileSystemAclExtensions.GetAccessControl(readTemp,
                    AccessControlSections.Access | AccessControlSections.Owner), ExpectedSid(), readSid);
        }
        catch { return false; }
    }

    internal static bool InstallDaclForIdentity(FileSystemSecurity sec, SecurityIdentifier serviceSid,
        SecurityIdentifier? readSid = null)
    {
        try
        {
            if (!sec.AreAccessRulesProtected) return false;
            string system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value;
            string admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value;
            var owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner is null || (owner.Value != system && owner.Value != admins)) return false;
            bool serviceRead = false;
            bool readerRead = false;
            FileSystemRights unsafeRights = FileSystemRights.Write | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
                FileSystemRights.TakeOwnership;
            foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                string id = ((SecurityIdentifier)rule.IdentityReference).Value;
                if (rule.IsInherited || rule.AccessControlType != AccessControlType.Allow ||
                    (id != system && id != admins && id != serviceSid.Value && id != readSid?.Value)) return false;
                if (id == serviceSid.Value || id == readSid?.Value)
                {
                    if ((rule.FileSystemRights & unsafeRights) != 0) return false;
                    if ((rule.FileSystemRights & FileSystemRights.ReadData) != 0)
                    {
                        if (id == serviceSid.Value) serviceRead = true;
                        else readerRead = true;
                    }
                }
            }
            return serviceRead && (readSid is null || readerRead);
        }
        catch { return false; }
    }

    internal static bool InstallBinaryIsReadOnly(string path)
    {
        // The virtual service account must not be able to replace the
        // source-pinned worker or create a new executable in Program Files.
        try
        {
            if (!MatchesServiceUser()) return false;
            FileInfo file = new(path);
            file.Refresh();
            if (!file.Exists ||
                (file.Attributes & FileAttributes.ReparsePoint) != 0)
                return false;
            string? parent = file.DirectoryName;
            if (parent is null || !ReadWithoutWrite(parent)) return false;
            var sections = AccessControlSections.Access | AccessControlSections.Owner;
            var reader = ExpectedReadSid();
            if (reader is null ||
                !InstallDaclForIdentity(FileSystemAclExtensions.GetAccessControl(file, sections), ExpectedSid(), reader) ||
                !InstallDaclForIdentity(FileSystemAclExtensions.GetAccessControl(new DirectoryInfo(parent), sections), ExpectedSid(), reader))
                return false;
            using SafeFileHandle read = OpenRoot(path, FILE_READ_ATTRIBUTES,
                SHARE_READ_WRITE_DELETE, IntPtr.Zero, OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (read.IsInvalid) return false;
            foreach (uint right in new uint[]
                { FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY,
                  FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES, DELETE_RIGHT, WRITE_DAC, WRITE_OWNER })
            {
                using SafeFileHandle writable = OpenRoot(path, right,
                    SHARE_READ_WRITE_DELETE, IntPtr.Zero, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!IsExplicitAccessDenial(writable.IsInvalid, error)) return false;
            }
            return true;
        }
        catch { return false; }
    }
}
