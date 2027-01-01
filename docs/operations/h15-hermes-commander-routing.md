# Hermes Commander: workspace routing and client acceptance (#454)

## Stage 2B source candidate: recoverable calls (#1063)

This section describes a **source candidate**, not an installed runtime or
production acceptance. A client can reserve an ID with
`prepare_remote_tool_call`, start it once with `start_remote_tool_call`, and
use `get_tool_result` or `list_remote_tool_calls` after a client disconnect.
The operation list can be filtered by a currently owned device without exposing
records for foreign devices or a rotated grant.
The reserved ID is passed through the relay to the device's existing replay
protection. An operation can be cancelled only before it starts. A started,
interrupted or expired operation must not be repeated automatically.
The relay binds each reserved operation to the grant that originally allowed
it. If an active grant at dispatch differs from that reservation, the original
ID is consumed and the journal records `not_started`. A new grant never inherits an earlier
queued call. The same owner and the current grant are still required to read
the operation.
`running` means dispatch was initiated; it does not attest that the device
has started execution. `success` reflects the device response, not an
independent verification of any filesystem or process effect.

The existing relay SQLite database gains a `hermes_remote_calls` metadata
table when the operation tools are first used. It contains no arguments or
tool result bodies. At most 4096 operation records are accepted, with at most
1024 per owner; inactive
records older than 24 hours are removed opportunistically. The result body is
held only in relay process memory for at most 15 minutes and at most 64 KiB
per operation. The cache holds at most 128 results, with at most 64 per owner;
an oversized, expired or evicted result is explicitly unavailable.
Input arguments are limited to 128 KiB, with at most four running calls per
device; a busy refusal leaves the reserved operation waiting and unexecuted.
Because the personal dispatcher handles one request synchronously, relay
heartbeat expiry can be deferred for a bounded in-flight call on the same
socket, subject to a fixed maximum silence period. Device and owner grants are
still checked independently; connection status is not proof of responsiveness.
Relay restart drops cached bodies and marks in-flight calls `unknown`. These
limits are not ChatGPT or Codex quotas. A deployment requires the separate
exact-SHA approval, database backup/migration review and rollback plan.

For personal devices, the same worker keeps up to 64 results of explicitly
reserved recoverable calls in memory for up to 15 minutes, with a 60 KiB
per-result bound. Ordinary direct tool calls are not retained in this cache.
After a device reconnects,
`get_tool_result` can request a read-only lookup by the original operation ID;
it never repeats the operation. A later poll can return the recovered result.
If the worker restarted, the entry expired, or its size exceeded the bound,
the result remains `unknown`. Owner/device grant and live-socket checks still
apply. No result body is written to the replay journal or SQLite.

`get_recent_tool_calls` is a filtered view of the latest 100 existing audit
entries for currently owned devices; it is not the operation result store.
It also returns a separate bounded snapshot of recoverable operation metadata
for the selected device and current owner/grant. For new recoverable calls,
the relay records the actual operation ID in its audit row and returns it only
after rechecking the owner, device and original grant against the operation
journal. Existing audit rows remain unlinked; no match is guessed from timestamps.
The audit schema gains a nullable `operation_id` column at relay startup; older
relay INSERTs name their columns and can ignore it. Back up the database and
verify the deployed downgrade procedure before release. If the operation journal
has not yet been initialized or cannot be read, that section is unavailable;
reading history does not create or clean the journal. Operation arguments and
result bodies are excluded. States are stored snapshots and may be stale;
`get_tool_result` performs the normal expiry handling. Grant pause or rotation
can hide older operations.
`get_usage_stats` can report the age of an owner's current relay connection;
an optional `deviceId` limits the snapshot and counts to one currently owned device.
Its selected-device observation is `NO_DATA` for a missing, duplicate or invalid
snapshot; `connected` never establishes device responsiveness.
`last_relay_touch_ms` is the latest timestamp saved by the relay for that
device, or null if absent, invalid or in the future. It can reflect connection
or a tool response and is not a heartbeat, historical uptime or proof that the
device is currently responsive.
this is a connection snapshot, not responsiveness or historical uptime.
Its per-device call counts cover only currently owned device entries among the
latest 100 owner audit entries; the sanitized error-category counts have the
same scope. They are not lifetime totals or quota usage.
Elapsed-time summaries use only entries with a valid nonnegative relay audit
duration, grouped by success, error or unknown status; empty groups report null
values. The mean is rounded down to whole milliseconds. These are elapsed times
observed by the relay, not verified execution times on the device; a timeout or
unknown result does not establish when the underlying work stopped.
`who_am_i` reports an unknown connection as `online: null` if its current
grant and relay socket cannot be reconciled. A verified relay connection is
still a snapshot, not proof that the device responds to a command.
Device availability counts exclude duplicate, transferred and inconsistent
grant snapshots, including online sockets with a rotated credential, and report
how many were omitted; they still describe a
momentary relay observation, not a complete historical registry.
`who_am_i` lists up to 100 currently owned device grants; these do not attest
effective OS permissions or permission to perform a particular operation.
`get_config` reads the connected personal worker's declared project roots,
their original host paths and advertised operations after owner, grant and
socket checks. Linux access paths are the worker's `/workspace` or
`/projects/...` mounts, not host paths. The host paths describe what the worker
was configured to mount; they do not attest that a later path lookup still
resolves to the mounted inode. These declarations
do not prove the effective OS permissions. The read and write line settings,
telemetry flag, configured blocked-command names and a recognized shell basename
are read from the local dispatcher. These values are dispatcher settings, not
proof of hard enforcement, the shell used by a separate terminal broker or OS
resource ceilings. Other configuration is `NO_DATA`. This read changes no settings.
The agent version and configured release SHA are self-reported; neither is
independent evidence of the installed files or their release SHA.
When available, `startup_verified_manifest_sha256` is the worker's report of
the bundle manifest digest verified during its startup. It is not a Git commit,
an independent attestation, or evidence that files remain unchanged afterward.
Older workers return a null digest.
The worker also self-reports its message-size bound, maximum claimed calls per
connection and idle receive timeout. These are transport settings, not file
size limits, a lifetime call quota, process execution timeouts, or OS CPU and
memory ceilings. Older workers report these values as `NO_DATA`.
Deploy a relay that accepts these optional fields before a worker that sends
them; an older strict relay may refuse the configuration snapshot.
The source candidate exposes `set_config_value` for six independent settings:
`max_calls_per_connection` from 1 to 64, and `idle_receive_timeout_seconds`
from 5 to 50, `max_tool_result_bytes` and `max_tool_request_bytes` from 8192 to 1048576,
Windows `max_terminal_sessions` from 1 to 8, and the relay's
`max_running_recoverable_calls` from 1 to 4. Read the
corresponding `worker_session_settings.revision`,
`worker_idle_session_settings.revision`, `worker_result_session_settings.revision`,
`worker_request_session_settings.revision`, `worker_terminal_session_settings.revision`
or `relay_operation_settings.revision`
with `get_config`, then provide it as `expected_revision` with the desired value.
`editable_settings` lists the settings supported by the device connection that
returned the snapshot. Each entry includes `key`, `min`, `max`, `revision`,
`configured_value`, `active_value`, and `applies_after_reconnect`. A setting
is listed when its configured value and revision are available. An active
value of `null` means the current connection did not report it. Roots, operation
permissions, the shell, command restrictions, and dispatcher diagnostics
remain owner-managed or read-only in this interface.
Each setting has its own revision; the snapshots are not an atomic combined observation.
To preview a change, call `review_device_call` with `operation: "set_config_value"`,
an explicit `deviceId`, and the same `key`, `value`, and `expected_revision`.
The reply shows the configured value, proposed value, active value on the
observed connection, revision, scope, and whether a reconnect is needed.
A matching revision describes a preview.
`requested_value_observed` means the next revision now has the proposed
configured value. It does not identify who changed it or prove the worker
has reconnected. A different revision without a matching value requires a
fresh review. The review does not apply the change, grant approval, or
authorize retrying after an unknown result.
The relay limit is stored and audited in the existing relay database, applies
immediately to new recoverable calls, and does not cancel already running work.
Operations with an unknown outcome also occupy a relay slot until their result
is recovered or the 24-hour journal retention expires; expiry does not prove
that work has stopped. Direct calls and OS resources are outside that limit.
A missing or corrupted
previously provisioned limit, or a rotated grant, fails closed for new recoverable
calls until owner recovery; it is not silently reset to four. Older relays ignore
this setting, so a rollback to one can widen a narrowed limit. The missing-setting
check relies on a marker in the existing operation journal; loss of that journal
and both setting tables together cannot be detected by this check and also loses
operation replay metadata. Protect and restore the relay database as a unit.
The worker persists
the other settings in its owner-protected state, then requests
a new connection. The returned active value describes the old connection; use
a later `get_config` to observe the new connection. These are a per-connection
call limit, receive idle timeout, serialized result-frame bound and compact
UTF-8 JSON tool-argument bound, not a
lifetime quota, request execution timeout, file-size limit or OS resource boundary.
The Windows terminal setting limits new managed terminal sessions; lowering it
does not terminate sessions already running. It does not limit independent OS
processes, child processes or Linux terminal sessions. Older or unsupported
workers report the setting as `NO_DATA` and cannot change it. When the ceiling
is reached, a new start returns `HERMES_TERMINAL_SESSION_LIMIT_REACHED_BEFORE_START`
without starting a process.
The argument limit is checked before invoking the device tool, after claiming
the call ID. Oversized calls return `HERMES_TOOL_REQUEST_SIZE_LIMIT_EXCEEDED_BEFORE_DISPATCH`
and are not dispatched; command processes and prior file contents are governed
separately. Internal configuration and recovery requests remain usable.
Arguments that cannot be serialized as finite JSON are refused before dispatch
with `HERMES_TOOL_REQUEST_INVALID_BEFORE_DISPATCH`; their claimed call ID is
not reusable.
When a compatible settings store exists, the worker enforces its saved idle,
result and argument limits even if a mixed-version caller omits their optional
configuration tools. In that case the omitted setting may not be visible or
editable through that session.
The result bound includes the JSON envelope and escaped output bytes; internal
configuration replies remain available for recovery. Oversized results are
replaced with `H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY` and
`HERMES_TOOL_RESULT_SIZE_LIMIT_EXCEEDED`; the tool
may already have changed state, so do not repeat it automatically. Cached
result retrieval is also bounded. A shorter idle timeout can
increase reconnections; it does not cancel a running request.
The prior value can be restored by a new versioned change. History is
limited to 128 changes per setting and stores numeric values, timestamps and
hashed request IDs, not call contents. Relay audit stores only a fixed outcome code. If a
response is lost, malformed, or the device reports a conflict, the relay marks
the outcome unknown and must not automatically retry; inspect current settings
before an owner decides what to do. A corrupt or incomplete settings database
fails closed and requires local owner recovery; do not delete it automatically.
First provisioning records a reserved marker in the existing durable replay
journal before creating the settings database. A missing database after that
marker is not recreated, because that would silently reset a previous limit.
The private state directory is a trusted host boundary. Database files with
reparse points or multiple hard links are refused; this does not prove safety
against an independently privileged process racing path or link changes.
The worker migrates the settings database from schema v1, v2, v3 or v4 to v5 in one
transaction after validating the prior schema. It preserves existing limits,
initializes the idle timeout to 50 seconds when upgrading v1, and initializes
the result and argument limits to the prior 1048576-byte transport bound and
the terminal session limit to eight. The preceding v1, v2, v3 and v4
workers reject v5, so rolling back without a proven compatible recovery
procedure is unavailable. A still older
worker that does not read the settings store can silently restore its built-in
64-call limit, 50-second idle timeout and larger result bound. Verify and preserve the settings and replay journals together,
and block such a rollback while a narrower value would be lost unless a
separately approved compatible recovery procedure has been proven.

For Windows personal workers, `python -m scripts.h1063_personal_settings_rollback_guard`
can rehearse v5 to v4 on a private pair of SQLite backups prepared together after
the worker has stopped. Supply the directory with `--copies` and the expected
device with `--device-id`. The check validates the settings identity and the
replay journal, including the provisioning marker and the claims associated
with the retained settings changes. It permits the in-memory projection only
if the Windows terminal setting has never changed. Returning it to eight still
leaves a revision history that v4 would discard. A pass covers the supplied
copies and the schema projection. Service shutdown, backup consistency and an
approved runtime restore require separate verification.

An older agent without the internal read capability returns unavailable.
`get_more_search_results` accepts an integer offset and a page length from 1
to 1000. A negative offset starts at that many results from the end; length
still limits the returned page. Reading a tail page refreshes its retention
clock, and the response notes when more results remain in that tail window.

`list_searches` includes retained running and completed search sessions until
they are cleaned up. A listed session alone does not establish that its process
is still running.

`stop_search` reports an error if the session is absent, already complete, or
a stop signal cannot be requested. A successful response means the signal was
accepted for the associated search process; inspect search status separately to
confirm completion. The retained results are marked incomplete after an
accepted cancellation, and must not be interpreted as a complete search. It
does not prove that other processes were stopped.

For the pinned Windows personal build, these search changes require a matching
manager and handler pair. The offline helper
`python -m scripts.h1063_personal_search_upgrade --manager <absolute-manager> --handlers <absolute-handlers> --output-dir <new-absolute-directory>`
accepts only the previously hardened input hashes and writes two new files to
a new directory; it does not install them. Candidate assembly must place both
files in their respective bundle paths, regenerate and verify the complete
bundle manifest, and retain the prior bundle for an approved rollback. The
Windows runner checks both new file hashes before starting a process. A prior
bundle therefore cannot be mixed with the new runner. This preparation is not
an authorization or evidence of delivery, and the same transformation is not
claimed to cover a different Linux personal bundle.

Before a disconnect, call `review_device_call` with `operation: "shutdown"` and
the exact device ID. It reports the scope, whether a Pause is required or
already visible on the grant, and the next step. Review reads the grant without
changing it or touching the device connection. `shutdown` independently checks
the current grant again, so a Resume invalidates the earlier Pause observation.
Only `shutdown` has this review workflow. Requests to approve arbitrary actions
or to supply a claimed approval are refused.

The `shutdown` tool provides an owner-guided pause and disconnect workflow for an
explicitly selected owned device. If its grant is active, it returns the device
ID and asks the owner to use Pause on the existing authenticated `/admin` page;
it does not interpret a client argument as approval and does not change the
grant itself. Once the grant is paused, the tool checks the live device ID,
owner and socket-bound grant before requesting that socket be terminated. It
records `shutdown_request` in the local audit before that request and rechecks
the grant and socket afterward; if audit is unavailable it does not request
disconnection. The audit entry records intent, not confirmed closure. It
reports `disconnect_unconfirmed` until the socket is observed closed or absent;
`access_disabled` means the grant was paused and no open socket was observed
at that moment, not a guarantee against a later state change. Already running
work may continue, and an uncertain operation must not be retried automatically.
The tool does not stop the computer. The owner can use Resume in the same admin
page to restore remote access; the agent must reconnect. The grant snapshot is
not proof of who clicked Pause or that in-flight work finished.

The three local support tools use fixed troubleshooting articles and record
user-reported support outcomes in the local audit. Recent-call history returns
the recognized article and bounded outcome without free-form notes; it does not
independently verify that a reported problem was resolved.
Searching either `HERMES_TOOL_REQUEST_SIZE_LIMIT_EXCEEDED_BEFORE_DISPATCH`
or `HERMES_TOOL_REQUEST_INVALID_BEFORE_DISPATCH` finds guidance for inspecting
the result for the same operation ID; an unknown outcome must not be retried.
Outcomes not associated with a device appear in unfiltered owner history, but
are excluded from per-device counts and device-filtered history.
An article can include an owner-scoped relay snapshot:
a paused grant is an observed fact, while the cause of an offline or connected
state remains unknown. They do not test responsiveness or send data to a
third-party support service.

The personal adapters mark an upstream `read_multiple_files` reply as an
error when any requested file failed; content successfully read from other
files remains in the response. Missing or denied directory listings are also
marked as errors. With the patched upstream binary handler, a file detected as
generic binary returns a JSON base64 page, using byte `offset` and `length`
from 1 to 8192. Its `metadataVersion` fingerprints file metadata, not file
contents; matching versions across pages does not prove an unchanged file.
If the opened file has multiple links when its metadata is checked before or
after the read, the handler refuses the page. The Windows native read helper
also checks the link count on its opened handle again before returning bytes.
Binary detection remains upstream content-based and older device bundles may
still return `H454_PERSONAL_UNSUPPORTED_BINARY_READ`. Supported image and
document handlers remain distinct. These flags do not prove safe concurrent writes or
atomic replacement against independent writers.
For text `edit_block`, the patched upstream reader checks that the original
bytes are valid UTF-8 before any edit write. Non-UTF-8 input is refused
with `HERMES_TEXT_EDIT_ENCODING_UNSUPPORTED`; valid UTF-8 including a BOM, CRLF
and an actual replacement character remains valid. Immediately before handing
off to the writer, `edit_block` rechecks the resolved path, file identity,
single-link status, and original byte length and digest. A changed or removed source returns
`HERMES_TEXT_EDIT_SOURCE_CHANGED`. A failed read returns
`HERMES_TEXT_EDIT_SOURCE_UNVERIFIED`. Read the current file before preparing a
new edit. Another process can still change the file between the check and the
write. The check covers plain-text edits and does not apply to document handlers.

Personal adapters refuse `write_file` and `edit_block` on `.xls`, `.xlsm`, `.xlsb`,
`.xltm` and `.xlam`; the pinned sandbox workbook handler also refuses `.xls` and
`.xlsm`: the upstream writer does not establish
lossless preservation, and a synthetic `.xlsm` archive lost its macro entry
when edited before this guard. Ordinary `.xlsx` cell edits are supported, but
preservation of all nonstandard workbook parts is not proven. The personal
adapters and pinned sandbox handler inspect existing `.xlsx` archives for common VBA and XLM
parts and reject malformed, oversized, hard-linked or uninspectable workbooks
before these two tools dispatch. This also detects an `.xlsm` renamed `.xlsx`
when it contains a conventional `xl/vbaProject.bin` entry. The check cannot
identify every possible macro representation, and an independent writer can
still change the workbook between inspection and dispatch. The guard
does not restrict independently permitted terminal commands.
For XLSX range edits, a supplied cell range is a hard boundary: matrices that
would spill beyond it are refused before the workbook is saved. Lowercase
cell coordinates are normalized. DOCX edits replace text or fragments in the
underlying XML, so literal XML special characters must be escaped (for example,
`&amp;`). Before rewriting the archive, the candidate checks that the edited
XML is well formed; malformed XML or an unavailable parser causes an error
without writing the file. This check is not a full Office schema or lossless
round-trip validation. Edits replace an exact fragment in the original XML part,
preserving all other bytes of that part; a pretty-printed fragment that does not
also match the raw XML, or an XML part that cannot round-trip as UTF-8, is refused.
Matching text in more than one of `document.xml` or
the numbered `headerN.xml` / `footerN.xml` parts is refused without a write;
at most 128 such header/footer parts are inspected. Other DOCX parts are not
included in this ambiguity check. Unsupported DOCX range edits are refused.

For personal agents, `list_processes` retains at most 256 eligible OS process
handles for 30 seconds and returns a `snapshotId`. `kill_process` requires the
PID and that exact ID; another listing, expiry, a worker restart or an absent
handle causes refusal. It signals the retained process handle, never reopening
the PID, so a recycled PID cannot retarget that request. CPU and memory values
come from the preceding inventory sample, not the retained handle. Managed
terminal sessions use `force_terminate`. This does not prove the executable or
the process's purpose stayed unchanged while the handle was retained.
In the Windows worker, a failed confinement check ends the current worker and
closes its dispatcher and terminal sessions even if a later scan would succeed.
Project scans remain point-in-time checks. The filesystem boundary during a
running command requires separate verification.

**Windows personal worker recovery (#454, #1063).** Compare the last run time
and result of `HermesCommanderYfcPersonal` with the local UTC evidence below.
The task still runs at owner logon. No scheduler-wide restart rule applies.

| Result | Operator interpretation |
|---|---|
| `0` | An established session observed an inactive grant. Leave it stopped. |
| `20` | Owner changed. Check the task identity before any new launch. |
| `21` | Isolation was lost. Resolve the confinement failure before restarting. |
| `2` | Startup, verification, unexpected failure or exhausted startup retries. Check the recorded stage. |

After the updated pinned bootstrap runs, the existing owner-protected
`%LOCALAPPDATA%\HermesCommanderPersonalPsec\worker-private` directory can hold
three small local snapshots. `worker-last-failure.json` records the last exit
with code 2. `worker-last-retry.json` records the last scheduled in-process retry.
`worker-last-isolation.json` records the last exit with code 21, without
overwriting either of the other snapshots. Older releases do not record exit 21.
Each file is replaced atomically. Fields are `schema`, UTC `at`, allowlisted
`stage`, `exit_code` (null on retry) and `retry` (zero on exit). No exception
text, token, identity, project path, tool arguments or command output is saved.
The files are never sent to the relay. They are historical, never a health
signal. A pre-bootstrap pin failure, unsafe directory, failed write or abrupt
process termination can leave old or missing evidence. Never infer the cause
of an earlier exit from a later snapshot.

- For exit 21, compare the UTC timestamp with the task's last start. A matching
  `scan_missing` means a path was absent during a check. It cannot establish why.
  `scan_permissions` and `scan_io` identify access or I/O errors.
  `scan_entry_limit` and `scan_deadline` identify exhausted scan budgets.
  `scan_root`, `scan_directory`, `scan_file`, `scan_reparse` and `scan_link_count`
  identify failed metadata checks. `scan_invalid` is an unclassified scan refusal.
  `dispatcher_confinement`, `dispatcher_state` and `dispatcher_exited` describe
  the dispatcher check. An unavailable category is recorded as `unknown`.
  Do not resume a failed session or restart the task on the strength of a later
  successful scan. Revalidate independently before an authorized recovery.
- `manifest`, `verifier`, `bundle`, `dependency` and `search_pins` require
  checking the approved release and pins. `configuration`, `ca`, `unseal`,
  `grant`, `replay`, `job` and `isolation_probe` identify the last check reached.
  A rejected initial grant or invalid TLS identity stops startup. A TLS EOF
  while checking status supplies no authorization and follows the existing
  temporary outage path. Reconnection requires a fresh positive grant.
- `dispatcher_exited` is eligible only after observed child exit before any
  ready-frame bytes and before a session opens. The entry point waits 5, 15
  and 60 seconds, at most three retries per process. It checks owner SID,
  configuration, manifest and CA again, then repeats bundle, isolation and
  grant checks. Drift stops the retry at `retry_state`. A partial or invalid
  handshake and unknown failures stop without this retry. A failed project
  reload retains its checked configuration rollback.
- The existing `dispatcher_failed` and `reconnect_exhausted` paths wait 60
  seconds per cycle. The same OS job and durable replay journal remain in
  use. Recovery never resends a tool call or restores a terminal session.

Deployment requires separate Windows owner approval. Preserve the existing
task action, bootstrap, release and sealed state privately for rollback.
Stage the matched bootstrap and release, regenerate the manifest and action
pins, and verify the limited interactive owner task before a controlled start.
Preserve the device identity, CA, SSH tunnel and replay journal. Confirm fresh
authenticated presence, including after a synthetic recovery rehearsal.
On failure stop the candidate and restore the matching previous action and
release without reverting replay claims. A repository update alone cannot
restart an already stopped Windows process.

On the Windows personal terminal, termination is requested against the retained
job handle, and success requires observing the terminal process exited and the
job's active-process count at zero. An unconfirmed request reports
`H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY`; cleanup still releases
the session. This observation covers the job, not processes outside it.
For a Windows personal terminal, `read_process_output` and
`interact_with_process` return the observed exit code in a separate text block
when output is returned after the process has exited. The first block remains
the unmodified output page; buffered output can still require further reads.
An exit code describes the observed terminal process, not unrelated processes.

This release excludes starting a terminal and sending terminal input on the
Windows personal device. The relay checks both explicitly selected and default
devices before dispatch and rejects recoverable terminal starts for the same
device. Existing grants still govern reading output, stopping existing sessions,
and using structured file tools. Windows workspace discovery uses the worker's
structured configuration when present. Git observations that require a Windows
shell report unavailable.

**Current state (2026-10-24):** the owner-authorized Hermes BRC Docker relay
is deployed with authenticated native MCP tools `list_workspaces` and
`resolve_workspace`. Their presence was verified via exact pinned OCI CI,
then by **real ChatGPT and Codex client calls**. Baseline 2-client ×
3-sandbox file/edit/search/move/Node isolation E2E PASS; additional
onboarding/recovery remains OPEN. Original Windows READ-only E2E passed
separately and the temporary credential was revoked; no native host write/exec.

See [native MCP workspace contract and live evidence](h15-brc-workspaces-mcp.md),
including the exact source SHA, CI run, both client acceptance records,
sanctioned roots, per-command Git safe.directory handling and remaining gates.

In the Stage 2B candidate, both `FH Windows` and `financial-horizon-windows`
select the Windows personal route if the approved project is discoverable. Known
aliases also work with `Hermes VPS` and `YFC VPS` qualifiers. A qualified route
checks that the selected device can currently inspect the directory, even if it
already reported the path in its configured roots. An unavailable directory
returns `personal_project_unavailable`. The explicit sandbox alias selects the
sandbox separately.

For project selection, the candidate reads configured roots through the worker's
structured configuration tool when supported. The relay verifies the current
owner, device and grant before using those roots. Only older workers that omit
this capability use the bounded terminal discovery command. An invalid,
unavailable or refused configuration reply stops discovery. The chosen
directory still receives its availability check. Git metadata verification
remains a separate observation.

## Workspace registry and trust boundaries

The Stage 2B candidate changes unqualified project lookup: it inspects the
currently connected, approved personal devices and prefers a unique matching
original root, then verifies that the root is a directory. Multiple matches,
an unavailable discovery response or a missing original are refused instead
of silently choosing a sandbox. An offline personal device is not searched;
an explicit device-qualified name can select among available devices. Use
`<project>-sandbox` (for example `fh-sandbox`) to select the existing
sandbox intentionally. Existing clients that relied on an unqualified name
selecting a sandbox must use that suffix. A resolved personal root also gets
a bounded read-only Git metadata probe inside the existing confinement when
its fixed system executables are available: `/usr/bin/python3` and `/usr/bin/git`
on Linux, system PowerShell without profiles and Git under Program Files on
Windows. The relay never searches the project directory or PATH for them and
does not use a Python launcher or install a runtime. The probe
reports a public HTTPS GitHub origin only when present in local Git config,
plus the current branch and HEAD; unsafe or credential-bearing origins are
redacted. Global Git URL rewrites are not applied. Missing tools, Git trust
refusal, unsupported origin or malformed output do not make up metadata. The
probe retains an existing matching `safe.directory` grant but creates no new
one. These values are a point-in-time observation, not an identity attestation,
clean-tree check or permission to write; repeat the necessary checks before
writing. This is source/CI behavior only until a separately approved runtime
release is tested.

`deploy/h15/workspace-registry.json` now allowlists five public sandbox clones (fifth added 2026-11-08):
Hermes (`main`), YFC (`master`), Second Brain (`main`) and
AI Development Toolkit (`main`). The native relay tools resolve aliases
using the authenticated user's currently paired device list; the selected
Windows sandbox must be unique, online and not paused. The tool returns
`git_verified=false`. The caller must still verify actual origin, branch,
HEAD and clean working-tree status **before any write**.

`scripts/h15_workspace_router.py` remains a separate *read-only local
verification aid*, not an additional MCP tool or authorization boundary.
It checks Git origin, branch, repository SHA and unsafe/missing paths.
In a disposable exact-source checkout, it verified all four real existing
sandbox clones; the standalone script is not guaranteed to be present in
old workspace clones. In the actual Codex client, YFC Git verification
passed using the returned path and a temporary
`git -c safe.directory=/workspace/projects/your-fitness-coach`.
The initial unqualified Git call was refused with `dubious ownership`,
which is expected for a different container UID; do not globally disable
this protection.

**Never** infer owner permission from an MCP catalog response:
`/workspace/projects` is a confined sandbox, not the owner's native
Windows checkout or either VPS host. No implicit mounts of drives,
Docker sockets, secrets, private Second Brain vault or production
databases. Keep branch/PR/review and rollback controls.

## Remaining issue scope

See the [evidence-based Desktop Commander parity matrix](h15-brc-parity-acceptance.md)
for the live 2-clients × 3-devices scope and remaining failure-mode tests.


The workspace discovery/resolution milestone is accepted for both real
clients. Other #454 goals remain in progress:

- Baseline 2-client × 3-sandbox file/edit/search/Node/cleanup PASS (2026-10-24).
  Remaining scope: extended binary payload, concurrent-write/replay/failure
  scenarios and runtime availability differences. See #454 evidence.
- Complete #455 authenticated metadata collector and onboarding; the
  owner already accepted the scoped Project Explorer layout, but no broader
  unapproved UI modification or host permission is implied.
- Verify device/agent reconnect, safe self-heal and Windows login/reboot
  recovery under an approved maintenance window (#445).
- The original four native Windows read roots were approved in October; a fifth
  (`financial-horizon`) was approved on 2026-11-08 for the same READ-only policy.
  The earlier read-only E2E covered only the four original folders, not
  Financial Horizon. The one-shot agent remains paused with its token revoked.
  Every future host command, write or re-enrollment requires a separate owner gate.

See [#454](https://github.com/MikeMoore1337/hermes/issues/454) for the
authoritative full acceptance criteria and linked E2E evidence.
