# Windows hardlink filter lab

The x64 minifilter rejects the four hardlink-creation information classes on
the selected NTFS volume. When project protection is configured it also
mediates renames, removal of project boundaries, and reparse-point changes.
Ordinary files can be created, updated, deleted, and moved within an admitted
project. [Microsoft FILE_INFORMATION_CLASS reference](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ne-wdm-_file_information_class)

The configured kernel volume GUID comes from `Parameters\LabVolumeGuid`.
Driver initialization requires Windows build 26100 or later. A configuration
with just a volume GUID uses the original manual-attachment lab mode.

## Protected project terminals

The project mode uses `Parameters\GuardedRoots` (REG_MULTI_SZ of exact,
normalized volume-relative roots) and `Parameters\GuardOwnerSid` (the binary
SID of the dedicated worker's trusted Windows account). It attaches when the
selected local NTFS volume is newly mounted. The terminal checks the driver's
volume and full root list before scanning. The writable scope is the approved
projects. Each top-level `.artifacts` is excluded by both PSEC and the filter.

The driver freezes project renames before initial admission so an existing
linked file cannot move between directories during the scan. Admission requires
a complete scan with single-link files and regular directories. Afterward the
filter keeps project roots and their ancestors in place, bars renames across
project boundaries, and blocks new links and reparse-point changes on the
volume. Paths lacking a resolvable boundary are refused for the relevant
namespace operation.

The broker holds its lease from before the scan until its Windows Job is empty.
An unload request revokes readiness and defers the unload while leases exist.
The broker checks both the port and the mounted NTFS volume. On revocation,
loss of the port, or loss of its mount, the broker terminates the job and
waits for its active process count to reach zero. A disconnect without an acknowledged
empty job keeps the guard closed to admission and prevents a voluntary unload.
A remount after teardown stays quarantined until the filter is reloaded and a
fresh scan succeeds. The configured owner and kernel are trusted.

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

## Prepare a signing package

Run `build.ps1 -PackageSymbols` for the package build. This requires complete
project settings before the driver registers with Filter Manager. It produces
`HermesProjectGuard.sys`, its public PDB, a private PDB for local troubleshooting,
and the build receipt. Run `stage-project-guard.ps1` with those build outputs,
the WDK's `InfVerif.exe` and `Inf2Cat.exe`, and a fresh output directory. Set
`SourceCommit` to the verified source SHA used for the build. Supply the
release date, four-part version, and selected Activity Monitor altitude.
The verification uses the Windows 11 24H2 x64 catalog target.

The staging script checks the build receipt against the current sources and
the copied SYS and public PDB. It validates `project-guard.inf.in` after
rendering and generates the catalog and unsigned signing-input CAB. The
package uses Driver Store paths and a demand-start `HermesProjectGuard`
service. Retain the package receipt and the private PDB locally. Choose the
appropriate Microsoft signing route for the intended distribution and target
Windows policy. [Minifilter INF requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/creating-an-inf-file-for-a-minifilter-driver)
· [Driver signing options](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings)

For an approved installation, provision all three device-specific values in
`Services\HermesProjectGuard\Parameters` while this service is stopped.
Use the approved volume's kernel GUID as `LabVolumeGuid`, the exact normalized
volume-relative paths as `GuardedRoots`, and the worker account's binary SID
as `GuardOwnerSid`. Verify the values together before loading and newly
mounting the protected volume. Keep terminal admission closed until the worker
confirms the ready project guard and its full scope. Verify the signed package
in the target Windows configuration before applying it to original projects.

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

For project mode, seed the fixtures in `verify_projects.py` before mounting the
guarded volume with the loaded driver. Run it with the lab's guarded project,
outside fixture path, and lab marker directory. The script exercises admission,
within-project and cross-boundary moves, a PSEC terminal where the API is
available, and job termination on both unload and disk dismount.

Stage 2B deployment requires the approved original volume to start under the
guard, the signed driver and worker to use the same normalized scope, and
ordinary operations to pass on the owner's devices. The lab installs its
short-lived trust and test-signed package only inside the disposable VM.
