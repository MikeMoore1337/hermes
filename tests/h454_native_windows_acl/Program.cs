// H454: real Windows ACL API tests on disposable GitHub-hosted Windows.
// The test uses only an IN-MEMORY DirectorySecurity descriptor, never
// touches owner PC, filesystem ACLs, service accounts or production data.
using System;
using System.Security.AccessControl;
using System.Security.Principal;
using HermesCommander.NativeService;

internal static class NativeAclFixture
{
    private static DirectorySecurity SafeAcl(SecurityIdentifier service)
    {
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        acl.SetOwner(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
        acl.AddAccessRule(new FileSystemAccessRule(
            service, FileSystemRights.Read, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, AccessControlType.Allow));
        return acl;
    }

    private static void Require(bool value, string code)
    {
        if (!value) throw new InvalidOperationException("H454_ACL_FIXTURE_" + code);
    }

    public static int Main()
    {
        if (!OperatingSystem.IsWindows()) return 2;
        try
        {
            using var user = WindowsIdentity.GetCurrent();
            SecurityIdentifier sid = user.User ??
                throw new InvalidOperationException("NO_TEST_SID");
            Require(NativeHostAdmission.IsExplicitAccessDenial(true, 5), "ACCESS_DENIED_REFUSED");
            foreach (int error in new[] { 0, 2, 3, 32, 87 })
                Require(!NativeHostAdmission.IsExplicitAccessDenial(true, error), "UNRELATED_OPEN_FAILURE_ACCEPTED");
            Require(!NativeHostAdmission.IsExplicitAccessDenial(false, 5), "SUCCESSFUL_WRITE_OPEN_ACCEPTED");
            Require(!NativeHostAdmission.HasRestrictedServiceToken(), "NON_SERVICE_TOKEN_ACCEPTED");
            Require(NativeHostAdmission.IsServiceContext(0, 0, true), "SERVICE_CONTEXT");
            Require(!NativeHostAdmission.IsServiceContext(1, 0, true), "INTERACTIVE_SESSION");
            Require(!NativeHostAdmission.IsServiceContext(0, 1, true), "ELEVATED");
            Require(!NativeHostAdmission.IsServiceContext(0, 0, false), "NO_SERVICE_LOGON");
            if (Environment.UserInteractive)
                Require(!NativeHostAdmission.HasServiceContext(user), "INTERACTIVE_CONTEXT");
            DirectorySecurity baseline = SafeAcl(sid);
            Require(NativeHostAdmission.RestrictedDaclForIdentity(
                baseline, sid), "SAFE_READ_REFUSED");
            foreach (FileSystemRights unsafeRight in new[]
            {
                FileSystemRights.FullControl,
                FileSystemRights.Modify,
                FileSystemRights.Write,
                FileSystemRights.WriteData,
                FileSystemRights.CreateDirectories,
                FileSystemRights.WriteAttributes,
                FileSystemRights.ChangePermissions,
                FileSystemRights.TakeOwnership,
                FileSystemRights.ExecuteFile,
                FileSystemRights.Delete,
            })
            {
                DirectorySecurity acl = SafeAcl(sid);
                acl.AddAccessRule(new FileSystemAccessRule(
                    sid, unsafeRight, AccessControlType.Allow));
                Require(!NativeHostAdmission.RestrictedDaclForIdentity(
                    acl, sid), "SERVICE_WRITE_ALLOWED_" + unsafeRight);
            }
            var otherUser = SafeAcl(sid);
            otherUser.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.Read, AccessControlType.Allow));
            Require(!NativeHostAdmission.RestrictedDaclForIdentity(
                otherUser, sid), "WORLD_READ_ALLOWED");
            var inherited = SafeAcl(sid);
            inherited.SetAccessRuleProtection(isProtected:false,
                                               preserveInheritance:false);
            Require(!NativeHostAdmission.RestrictedDaclForIdentity(
                inherited, sid), "INHERITED_DACL_ALLOWED");
            var foreignOwner = SafeAcl(sid);
            foreignOwner.SetOwner(sid);
            Require(!NativeHostAdmission.RestrictedDaclForIdentity(
                foreignOwner, sid), "FOREIGN_OWNER_ALLOWED");
            var install = SafeAcl(sid);
            install.AddAccessRule(new FileSystemAccessRule(
                sid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            Require(NativeHostAdmission.InstallDaclForIdentity(install, sid), "INSTALL_READ_EXECUTE_REFUSED");
            var installWritable = SafeAcl(sid);
            installWritable.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.Write, AccessControlType.Allow));
            Require(!NativeHostAdmission.InstallDaclForIdentity(installWritable, sid), "INSTALL_SERVICE_WRITE_ALLOWED");
            var installForeign = SafeAcl(sid);
            installForeign.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.Write, AccessControlType.Allow));
            Require(!NativeHostAdmission.InstallDaclForIdentity(installForeign, sid), "INSTALL_WORLD_WRITE_ALLOWED");
            Require(!NativeHostAdmission.InstallDaclForIdentity(inherited, sid), "INSTALL_INHERITANCE_ALLOWED");
            Require(!NativeHostAdmission.InstallDaclForIdentity(foreignOwner, sid), "INSTALL_FOREIGN_OWNER_ALLOWED");
            var package = new SecurityIdentifier("S-1-15-2-123456789");
            Require(!NativeHostAdmission.InstallDaclForIdentity(install, sid, package),
                "INSTALL_PACKAGE_MISSING_ALLOWED");
            var packageInstall = SafeAcl(sid);
            packageInstall.AddAccessRule(new FileSystemAccessRule(
                package, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            Require(NativeHostAdmission.InstallDaclForIdentity(packageInstall, sid, package),
                "INSTALL_PACKAGE_READ_REFUSED");
            packageInstall.AddAccessRule(new FileSystemAccessRule(
                package, FileSystemRights.WriteData, AccessControlType.Allow));
            Require(!NativeHostAdmission.InstallDaclForIdentity(packageInstall, sid, package),
                "INSTALL_PACKAGE_WRITE_ALLOWED");
            var credential = SafeAcl(sid);
            credential.AddAccessRule(new FileSystemAccessRule(
                package, FileSystemRights.Read, AccessControlType.Allow));
            Require(!NativeHostAdmission.RestrictedDaclForIdentity(credential, sid),
                "CREDENTIAL_PACKAGE_READ_ALLOWED");
            // PyInstaller's private Temp is the ONLY writable service
            // folder. Validate protected DACL, owner and exact principals.
            var privateTemp = SafeAcl(sid);
            privateTemp.AddAccessRule(new FileSystemAccessRule(
                sid, FileSystemRights.Write, AccessControlType.Allow));
            Require(NativeHostAdmission.WritableWorkerTempDaclForIdentity(
                privateTemp, sid), "SAFE_TEMP_WRITE_REFUSED");
            Require(!NativeHostAdmission.WritableWorkerTempDaclForIdentity(privateTemp, sid, package),
                "READER_TEMP_PACKAGE_MISSING_ALLOWED");
            var readerTemp = SafeAcl(sid);
            readerTemp.AddAccessRule(new FileSystemAccessRule(
                sid, FileSystemRights.Write, AccessControlType.Allow));
            readerTemp.AddAccessRule(new FileSystemAccessRule(
                package, FileSystemRights.Read | FileSystemRights.Write, AccessControlType.Allow));
            Require(NativeHostAdmission.WritableWorkerTempDaclForIdentity(readerTemp, sid, package),
                "READER_TEMP_PACKAGE_WRITE_REFUSED");
            Require(!NativeHostAdmission.WritableWorkerTempDaclForIdentity(readerTemp, sid),
                "PRIVATE_TEMP_PACKAGE_ACCESS_ALLOWED");
            Require(!NativeHostAdmission.WritableWorkerTempDaclForIdentity(
                SafeAcl(sid), sid), "TEMP_MISSING_WRITE_ALLOWED");
            var writeOnlyTemp = new DirectorySecurity();
            writeOnlyTemp.SetAccessRuleProtection(
                isProtected:true,preserveInheritance:false);
            writeOnlyTemp.SetOwner(new SecurityIdentifier(
                WellKnownSidType.LocalSystemSid,null));
            writeOnlyTemp.AddAccessRule(new FileSystemAccessRule(
                sid,FileSystemRights.WriteData,AccessControlType.Allow));
            writeOnlyTemp.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),
                FileSystemRights.FullControl,AccessControlType.Allow));
            Require(!NativeHostAdmission.WritableWorkerTempDaclForIdentity(
                writeOnlyTemp,sid),"TEMP_MISSING_READ_ALLOWED");

            foreach (FileSystemRights forbidden in new[]
            {
                FileSystemRights.ChangePermissions,
                FileSystemRights.TakeOwnership,
            })
            {
                var escalated = SafeAcl(sid);
                escalated.AddAccessRule(new FileSystemAccessRule(
                    sid, FileSystemRights.Write | forbidden, AccessControlType.Allow));
                Require(!NativeHostAdmission.WritableWorkerTempDaclForIdentity(
                    escalated, sid), "TEMP_PRIVILEGE_ESCALATION_" + forbidden);
            }
            var worldTemp = SafeAcl(sid);
            worldTemp.AddAccessRule(new FileSystemAccessRule(
                sid, FileSystemRights.Write, AccessControlType.Allow));
            worldTemp.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.Read, AccessControlType.Allow));
            Require(!NativeHostAdmission.WritableWorkerTempDaclForIdentity(
                worldTemp, sid), "WORLD_TEMP_ACCESS_ALLOWED");
            var inheritedTemp = SafeAcl(sid);
            inheritedTemp.SetAccessRuleProtection(
                isProtected:false, preserveInheritance:false);
            Require(!NativeHostAdmission.WritableWorkerTempDaclForIdentity(
                inheritedTemp, sid), "INHERITED_TEMP_ALLOWED");
            var foreignOwnerTemp = SafeAcl(sid);
            foreignOwnerTemp.AddAccessRule(new FileSystemAccessRule(
                sid, FileSystemRights.Write, AccessControlType.Allow));
            foreignOwnerTemp.SetOwner(sid);
            Require(!NativeHostAdmission.WritableWorkerTempDaclForIdentity(
                foreignOwnerTemp, sid), "FOREIGN_OWNER_TEMP_ALLOWED");
            Console.WriteLine("H454_WIN32_PRIVATE_TEMP_ACL=PASS");
            Console.WriteLine("H454_WIN32_PRIVATE_DACL_WRITE_DENIAL=PASS");
            Console.WriteLine("H454_OWNER_WINDOWS_HOST=NOT_RUN");
            return 0;
        }
        catch
        {
            Console.WriteLine("H454_WIN32_PRIVATE_DACL_WRITE_DENIAL=FAIL");
            return 2;
        }
    }
}
