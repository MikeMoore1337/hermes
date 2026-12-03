# Windows hardlink filter lab

This x64 minifilter prototype is for a disposable Windows VM with two extra
NTFS volumes. It registers only a pre-operation handler for
`IRP_MJ_SET_INFORMATION`. The handler rejects the four hardlink-creation
information classes before NTFS processes them. It handles fast I/O by asking
Filter Manager to retry as an IRP. Ordinary create, write, rename, and delete
requests pass through. [Microsoft FILE_INFORMATION_CLASS reference](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ne-wdm-_file_information_class)

The demand-start driver accepts manual attachment only to one local NTFS
volume. Its exact kernel volume GUID comes from the service's
`Parameters\LabVolumeGuid` registry value. An absent or invalid value prevents
registration. Driver initialization requires Windows build 26100 or later.
The INF template disables automatic attachment. It has no
default volume or altitude.

## Build

Run `build.ps1` with the MSVC toolset directory, the WDK root containing
`Include` and `Lib`, the installed Windows SDK root, and a scratch output
directory. The script compiles the driver with warnings as errors, links the
unsigned x64 native image, and runs the classification test against all 256
information-class values. The driver also asserts that the four policy values
match the WDK headers at build time.

The lab build uses Microsoft WDK 10.0.26100.6584. The build directory contains
the compiled image and test program. Keep the WDK package and generated
binaries outside the checkout. [Microsoft WDK download and NuGet instructions](https://learn.microsoft.com/en-us/windows-hardware/drivers/install-the-wdk-using-nuget)

## Isolated VM verification

1. Use a disposable x64 Windows VM, build 26100 or later, with host folder
   sharing, clipboard redirects, and networking disabled. Create two empty
   data volumes on VM-only virtual disks and confirm neither is an OS or
   system partition.
2. Render `lab.inf.in` with the exact guarded volume GUID in the kernel
   format `\??\Volume{GUID}`, a valid version and date, and an altitude
   reserved for the lab. Validate the rendered INF with `InfVerif` and check
   signability with `Inf2Cat` for the guest OS. Generate and test-sign the
   package in the guest. Keep the signing identity and trust
   in the VM. [Microsoft minifilter INF requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/creating-an-inf-file-for-a-minifilter-driver)
3. Load the signed package in the VM and attach its instance manually to the
   guarded volume. Keep the control volume unguarded. Run `verify_lab.ps1`
   with those two drive letters and their GUIDs. It checks where Filter
   Manager attached the instance, checks the same-directory hardlink refusal
   against a working control, and runs a normal write and rename through
   Windows cmd. The script creates and removes only its own fixtures.
4. Record the guest build, driver digest, load and attachment results, and
   test output. Unload the test instance before discarding the VM.

## Stage 2B release boundary

This prototype prevents creation of new hardlinks through the intercepted
requests on the guarded volume. It does not neutralize hardlinks already on a
volume, prevent importing an existing multiply linked object by rename, or
enforce that a running Hermes process stops on filter loss. An empty volume
lets the lab isolate this first kernel enforcement check.

The original Windows project tree has no verified kernel boundary yet.
Terminal release still requires a design and tests for existing objects,
namespace changes, attachment lifetime, descendant processes, and positive
Hermes terminal operations using original project files. Lab package
compilation and CI cannot satisfy those gates on their own.
