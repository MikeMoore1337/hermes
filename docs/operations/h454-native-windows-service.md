# H454 Stage 2A - genuine Windows SCM executable (OFFLINE)

**Scope: SCM lifecycle only. Source candidate, not a signed installer or active native host agent.**

`deploy/h454/native-windows-service/` contains a self-contained .NET 10
Windows x64 Service Control Manager executable using documented native
Win32 service APIs. It has **no third-party packages**, network client,
filesystem operations, token storage, process/shell, registry, UAC, service
installation APIs, owner-directory access, or MCP registration.

- Service key: `HermesCommanderNative`. Proposed future identity:
  `NT SERVICE\\HermesCommanderNative`; this code does NOT create it.
- The binary exposes only `--self-test <exact 40-hex source SHA>` and
  `--service`; direct invocation of `--service` without SCM refuses.
- Under SCM it reports START_PENDING and then deliberately STOPPED with
  `NATIVE_NOT_PROVISIONED=454`, never RUNNING, because no owner-approved
  identity, ACL, DPAPI state, native pairing or relay routing exists yet.
- Build must be pinned to the GitHub SHA. SHA is **source version metadata**,
  not a code signature or owner installation approval.
- Windows Actions compiles the real EXE, validates correct/wrong SHA and
  direct-service refusal, then creates a **disabled** disposable SCM service
  under LocalService only on Microsoft's temporary hosted Windows runner,
  verifies Disabled/Stopped, changes **only this disposable CI fixture** to
  manual start, starts it once and requires a real SCM refusal with
  `ERROR_SERVICE_SPECIFIC_ERROR=1066` and `NATIVE_NOT_PROVISIONED=454`.
  It then resets Disabled and deletes the service in a finally block.
  No owner Windows system is contacted. LocalService on a CI fixture is
  not the proposed owner-PC service SID.
- The workflow deliberately publishes no unsigned service EXE artifact.
  No Windows runner permission can change the user's original PC.

## Required before any user-PC installation

1. An actually reviewed GUI installer with immutable binary/source
   provenance and appropriate Authenticode signing. Do not bypass
   SmartScreen or claim the SHA-256 receipt is a trusted publisher.
2. The installer must create the disabled service under an approved,
   non-admin `NT SERVICE\\HermesCommanderNative` virtual identity;
   verify exact service executable and service DACL, source location,
   ProgramData ACL, Windows SID, profile/DPAPI CurrentUser identity,
   service privileges and rollback. LocalService is **not** acceptable
   for the actual owner-PC deployment.
3. Fresh owner-authenticated pairing with existing Hermes MCP, actual
   server-side revocation and a working confidential relay transport.
   The original paused/revoked Win32 identity must remain revoked.
4. Only then consider a separately reviewed runtime implementation
   integrating Win32 handle-bound READ, DPAPI, owner/OS trust gates and
   bounded existing WSS. A service that enters RUNNING without these
   controls is a security regression. Original-host writes/processes
   require separate one-use authorization and OS sandboxing.

This source can merge without granting any new host access. On all three
owner machines: `NATIVE_HOST_PASS=NOT_RUN`,
`PRODUCTION_NATIVE_DEPLOY=NOT_RUN`, `RUNTIME_NO_GO`. Keep #454 OPEN.

## Real OS service admission (source, still disabled)

The Windows SCM binary now calls NativeHostAdmission before it can
ever proceed beyond START_PENDING. The actual Windows logon token user
SID must match NT SERVICE\\HermesCommanderNative. A LocalService or SYSTEM
process running under the same service key is refused with 1066/455.
The owner and protected ACL of the private ProgramData/HermesCommanderNative
directory and two private manifest/device files are inspected through
Windows FileSystemAclExtensions. Broad/inherited rules and junction or
reparse targets are refused. Each of the four owner-approved pilot original
project root DIRECTORY handles must be kernel-readable but not openable
with FILE_ADD_FILE. No content reads, account changes or write operations
are performed by these checks.

Even if all these OS checks succeed, the service reports 1066/456
(NATIVE_RUNTIME_NOT_READY) because a full authenticated BRC device
worker, DPAPI service identity and live revocation integration still
must pass separate gates. No source-only check activates a service.
On disposable Windows CI the LocalService fixture proves refusal 455;
the actual virtual-account MSI CI must still refuse 454 when no private
state exists. Real original PC and VPS checks remain NOT_RUN.


## Corrected private NTFS DACL admission (2026-11-10)

Security audit identified a critical missing negative condition: an explicit
private state service ACE containing ReadData AND WriteData could previously
satisfy the weaker ReadData-only test. NativeHostAdmission now refuses
any service SID ACE granting write, append, create, delete, ownership,
permissions changes or execute rights, even if the same ACE also contains
ReadData. SYSTEM and Administrators remain trusted for maintenance only.
The DACL must be protected from inheritance, allowlisted exactly by SID and
owned by SYSTEM/Administrators.

The existing Win32 original-root preflight also checks denial of
FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_WRITE_ATTRIBUTES, DELETE,
WRITE_DAC and WRITE_OWNER kernel access-open requests, rather than
testing only creating a file in the directory. All are OPEN_EXISTING
metadata-rights probes, never file writes or content reads.

A dedicated C# fixture on an ephemeral GitHub Windows runner constructs
actual in-memory Windows DirectorySecurity/NTAccount descriptors and
asserts Read-only ALLOW plus write/create/execute/ACL/owner/inherited/world
DENY cases. This is genuine Windows ACL API behavior, but still not real
owner-PC service/children permissions acceptance. No host installation,
PowerShell ACL modification, BRC/WSS activation or signer release occurs.


## SCM launches the owner-paired worker only after real OS and signed receipt gates

The SCM service contains a supervised Windows worker lifecycle. It does not
enable, start, pair or install itself. A separately approved manual start
must pass all of these checks BEFORE it launches the bundled worker:

1. Actual Windows service process user SID matches
   `NT SERVICE\HermesCommanderNative`. ProgramData/HermesCommanderNative
   must have protected non-inherited ACL and three read-only state files:
   `manifest.json`, `device.json`, `signed-release.json`.
2. Kernel OPEN_EXISTING checks deny write/create/delete/owner rights on
   all four explicitly approved pilot project root directories, on
   the installed worker binary and on the Program Files install folder.
3. The protected signed-release receipt, originally emitted only after
   SignPath triple-Authenticode verification, pins the exact running
   service SHA-256 and frozen worker SHA-256 to the source commit.
   Its signature-valid flags are NOT live PKI checks. A trusted owner
   install must independently validate actual signatures and install
   the receipt with the correct service read-only ACL. The service cannot
   create or modify it.
4. SCM launches one fixed `HermesCommanderNativeWorker.exe` from Program
   Files via ProcessStartInfo (no shell, custom executable path or caller
   supplied token/URL/argv), with a minimal environment. The worker
   inherits the nonadministrator service identity, checks DPAPI
   CurrentUser and current owner-bound BRC revocation and uses existing
   Win32 handle-bound native READ only.
5. Only a validated authenticated BRC WSS `welcome` triggers the
   exact `H454_NATIVE_BRC_SESSION_READY=YES` child stdout marker.
   SCM reports SERVICE_RUNNING only after that marker and rechecking
   SID, ACL and root access. STOP/SHUTDOWN terminate and reap the child.
   No unpaired/offline/revoked/fake reply can imply RUNNING.

Hosted Windows CI compiles the real service and a standalone C#
signed-release receipt rejection harness. The MSI remains disabled and
unsigned until owner-approved signing. No owner-original host acceptance
has been performed. A positive real native READY requires protected
owner credentials and a functioning relay, never a synthetic CI PASS.


## PyInstaller private extraction directory

The worker is a frozen one-file PyInstaller binary. It requires a
temporary extraction directory. Before any child start, SCM now checks
an owner-provisioned `C:\ProgramData\HermesCommanderNative\Temp`
directory: no reparse point, protected DACL, SYSTEM/Administrators
owner, no foreign principals, only the service SID allowed to write.
The protected parent `ProgramData\HermesCommanderNative` and
the exact three signed-release/device/manifest files remain
read-only for the service. SCM sets only `TEMP` and `TMP` to
this private directory and refuses to fall back to a shared
Windows temporary directory. The service account cannot create the
directory or change its ACL; owner provisioning must do so and verify
it before any native host launch.

PyInstaller may leave extraction files after abrupt forced termination.
No automatic recursive cleanup runs on owner state; cleanup requires
a separate reviewed owner host operation with symlink/inode checks.

## Owner-only local integrity candidate

For the owner's explicitly approved personal installation, the service accepts
one protected `personal-release.json` instead of `signed-release.json`. Its
strict `h454-personal-receipt-v1` schema contains only `schema`, `source_sha`,
`exe_sha256` and `worker_sha256`. It must match the exact running source
revision and both installed binary hashes; duplicates, extra fields, wrong
hashes, missing receipts and simultaneous receipt types fail closed. The
receipt lives in the same administrator-owned, service-read-only state as the
device and manifest. It proves local integrity only, not a trusted publisher.

The install directory and both executables must have protected, non-inherited
DACLs owned by SYSTEM or Administrators, and allow only those principals and
the read/execute-only service SID. This also prevents other unprivileged users
from replacing a binary between its hash check and process creation. The
receipt format does not create, provision, pair or start the service: a trusted
administrator must establish and verify the build inputs, ACLs, state and
service identity. Native Windows enrollment, DPAPI provisioning, recovery
and original-host end-to-end tests remain unverified.

## #371 restricted runtime admission

The owner approved a four-root service pilot on 2026-12-19. AI Development
Toolkit's original Windows root was absent (WinError 2), and the existing
native route returned a refusal. The pilot manifest must contain exactly
Hermes, Your Fitness Coach, Financial Horizon and the Second Brain application
root. The service and read AppContainer explicitly deny the excluded ADT root
even if a directory later appears there. The native reader's tool schema lists
only the four project identifiers. Reinstating ADT requires separate review and
approval. The legacy Windows policy and Linux roots retain their own contracts.

The live owner-session READ worker was observed with an unrestricted
owner token and write access to project files. Use the existing SCM
candidate for a separate least-privilege deployment. Before provisioning,
the administrator must configure the disabled service with
`sc.exe sidtype HermesCommanderNative restricted` and independently
verify the service account, service DACL and actual token. This command is
a proposed operation for separate approval, not an instruction to run it now.

The admission gate rejects a service token without restricting SIDs or
with enabled administrator membership. A denied kernel open counts as
write denial only for ERROR_ACCESS_DENIED, not sharing violations, missing
paths, or unexpected I/O errors. Directory probes include extended attributes
and deletion of children. These checks cover selected roots and binaries;
a write-restricted service SID alone does not enforce a complete read
boundary or all descendant ACLs.

Before any activation, verify protected installation/state, a service-bound
DPAPI credential, fixed read-only descendants, denied synthetic outside
paths, reparse and rename races, process containment, and actual native
MCP behavior. A separately reviewed provisioning and rollback transaction
must preserve the existing owner-session reader and previous release until
the replacement is accepted. No live change follows from this source gate.

The worker checks the actual restricting SID list and requires the exact
service SID before any protected-state or DPAPI read. Its credential
envelope uses a dedicated SCM domain and DPAPI CurrentUser. The
`prepare_service_device_config` primitive validates the pinned manifest,
fresh owner-paired device and expiry before sealing. The older owner-session
envelope cannot be admitted by this worker. Source-only one-time
provisioning is available through the protected local pipe; the existing
owner-authenticated pairing remains a separate authorized operation.

Before launching the frozen worker, SCM attaches its own process to a
Windows Job with kill-on-close, a five-process limit (SCM plus two
PyInstaller launcher/interpreter pairs), and a 512 MiB aggregate memory limit.
Breakaway is disabled. A failure to configure or join the Job prevents launch.
The disposable SCM CI fixture exercises a real restricted virtual service
account, read-only and denied synthetic files, service DPAPI round-trip and
cross-identity denial. This does not establish access to every original
project descendant, the production credential transfer, or owner-host
rollback and live revocation.

The service transport broker and the file handler are separate processes.
The broker uses the protected `ca.crt` and `ca.sha256` files in
ProgramData/HermesCommanderNative to connect only through the existing
private TLS loopback. Provision the exact already approved CA and hash;
the broker has no public transport fallback. The credential-free file
handler runs the existing bounded MCP stdio reader as the fixed,
zero-capability `HermesCommanderNativeRead` AppContainer. It receives
only JSON-RPC requests through inherited pipes. The broker fails closed
before an authenticated welcome if the isolated reader cannot initialize.
The file process verifies its actual package SID, base service user SID,
Session 0 token, root read and mutation
rights, and denial of the protected device file without opening its data.
The trusted broker proves the DOS and normalized NT volume names of the
approved roots and scratch on the same live handles. The isolated reader
uses the corresponding full normalized NT device path to preserve physical
volume identity when Windows denies DOS volume-name queries to AppContainers.
Within the AppContainer, target opens are relative to the verified project
or directory handle with reparse traversal disabled. Directory enumeration is
performed on that handle and returned entries are checked against their file
identity. This avoids granting access to listing the ancestors outside the
approved project merely to enumerate a project directory.
Session 0 startup uses a separate noninteractive desktop within the verified
service-owned logon window station. Only that station receives the exact
package SID and low mandatory label for the child lifetime. The broker's
default desktop ACL is preserved, and the child must be denied access to
that desktop, changes to desktop/station security, and creation of additional
desktops. The broker restores and compares the original station DACL
and label when the reader job closes. Interactive stations are ineligible.

An approved installation needs the AppContainer profile in the service
identity, read/execute grants on the pinned binaries, a distinct
administrator-owned low-integrity `C:\ProgramData\HermesCommanderNativeReadTemp`
scratch directory writable by the service and package, and package RX
only on approved source objects. Do not grant the package access to the
private service state or Temp. The pinned Windows bootloader uses the
private `HERMES_NATIVE_TMP` variable set by each trusted launcher because
Windows redirects the standard TMP/TEMP variables when entering an
AppContainer. The extracted runtime must resolve under its own fixed scratch
before it processes requests. Provision a separate protected
`C:\ProgramData\HermesCommanderNative\Replay` directory writable only
by the service and administrators. A bounded SQLite journal reserves
each request before dispatch and refuses the same request after process
restart. The AppContainer has no access to the journal. Establish safe ACLs for protected
descendants and newly created files; broad inherited package access on
the whole workspace would invalidate this boundary. The fresh hosted
Windows fixture tests the package on a disposable directory and synthetic
credential. Owner-machine ACL/profile provisioning and a protected
one-time transfer of a new owner-approved pairing still require a
separately reviewed transaction.
On ordinary reader shutdown the broker closes the request pipe, allowing the
bootloader to remove its own extraction directory before the bounded job
teardown. Forced termination can leave a private extraction directory; retain
evidence and reconcile only the confirmed inactive, owner-approved scratch.

### One-time owner-local service provisioning

The proposed owner transaction uses an exact reviewed release and a
disabled `HermesCommanderNative` service under its virtual account.
Before any start, the administrator must verify the binary/receipt/state
ACLs, exact existing private CA pin, project/package ACL plan and rollback.
The source admission requires `sc.exe sidtype HermesCommanderNative restricted`
and `sc.exe privs HermesCommanderNative SeChangeNotifyPrivilege`, with
actual kernel token verification. These commands require the separate
owner approval for the specific host and release.

After a separately approved fresh owner-bound pairing and with no
`device.json` present, a concrete administrative `sc.exe start
HermesCommanderNative --provision` opens one local, remote-rejecting,
administrator-only pipe for at most 60 seconds. The source-pinned
operator `python -B -m scripts.h371_native_windows_provision
--release-sha <approved-release> --manifest-sha256 <approved-manifest>
--service-sha256 <approved-service-binary>` requires an elevated private
interactive Windows terminal. It verifies the pipe's actual SCM PID and
binary hash, uses identification-only SQOS, accepts the already paired
credential through non-echoed input, and exclusively writes only the
encrypted service-bound result. The service creates the fixed package
profile and durable replay journal once; existing or interrupted
profile/config/replay state is a HOLD.
The service never receives an administrative impersonation token and
does not open a public provisioning endpoint.

Provisioning stops the service. Confirm the protected state and the
service-bound DPAPI check before requesting a separate normal-start
approval. The first grant expires after at most one hour. Reconcile
incomplete pairing/profile/config state before another attempt; never
reuse the old revoked identity or silently replace the existing owner
reader. On failure retain evidence, keep the service disabled, and use
the existing owner reader until the new isolated route is accepted.

### Financial Horizon service verification (#853)

The relay source supports an explicit `host=windows-scm` selector on
`native_file_stat` and `native_file_read` for `project=financial-horizon`.
The original `host=windows` still selects the existing reader. Neither
selector falls back to the other. The restricted service must have its
own unique owner-bound record, the expected Win32 identity and four-tool
HELLO, and the same authenticated socket through the audit. List, search,
other projects and caller-supplied device IDs are refused on this route.

A source release alone cannot enable the selector. Use a reviewed BRC
build with separate deployment and rollback approval. Keep the existing
reader and do not start or pair a service as part of a source update.
After authorized provisioning and activation, refresh the MCP catalog in
both clients. Verify the service selector with `relative=README.md` on
both tools, comparing the file size and digest with a trusted local
measurement. Correlate each request with the service record in the private
relay audit. Test refusal during a separately authorized service outage
while the original reader is still available. Keep credentials, raw device
IDs and file contents out of the acceptance report.

The relay test in `scripts/h454_native_three_read_route_e2e.mjs` uses
synthetic devices. It cannot certify the original root, Git origin, branch,
effective service and AppContainer ACLs, or a live two-client run. Verify
these independently before accepting the Windows connection.
