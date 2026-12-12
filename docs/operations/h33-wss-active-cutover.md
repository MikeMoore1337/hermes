# H-33 WSS active-sidecar transaction

Status: **draft; no production execution authorization**. The intended target is the exact current WSS baseline in `h33_wss_host.py`. A changed container, source, marker, lock, profile or release is HOLD. The historical root pins and proxy remain protected; the candidate uses `h33-active` and a separately validated GC selector. Neither a green PR nor this document authorizes deployment or interruption.

## Before proposing execution

- Review the final change and complete the remaining interruption and host-admission evidence. Establish and document an adequate free-space budget for the release, sidecar transaction, possible rollback and other running services. The operator requires a positive reviewed reserve and checks it against the pins, configuration and Docker filesystems, but **does not prove the reserve is adequate**. No production reserve has been established. At the last observation approximately 227 MiB was available; H-01 independently requires 5120 MiB and space for its exact image restore.
- The earlier candidate preflight did not inspect top-level `/var/lib/hermes-h454-*-cutover.pending` markers. A later read-only inventory found 29 such markers. Their existence is not proof of an active operation or of completion. The corrected candidate refuses WSS admission and paired GC while any remains unresolved; preserve them and investigate their identities and recovery evidence before execution.
- Obtain approval for the exact cumulative `main` SHA and use the separately gated release workflow. Verify the resulting deployed SHA, receipt and source parity. Do not execute a branch SHA as a production release.
- Obtain a separate maintenance window covering a brief WSS interruption and, if necessary, restoration of the previous WSS. Verify the relay, dependent services, connected-device health, existing timers and the original rollback anchor immediately before the window. Stop if anything differs.
- Do not delete the `capacity-1031-cutover.pending` marker on the strength of its contents alone. Establish its provenance and completion separately. There is currently no approved executable marker-resolution procedure in this change.

Read-only provenance observed on 2026-12-05: the installed #1031 switch script has SHA-256 `48f4a4ca8c30b00f2288b2cf5a03df7d7f67d98fff36fab18b979022fa71e5c2`, matches the local historical copy, and leaves its marker in place after its success path. Its exact old proxy is retained as `capacity-1031-rollback`; its exact new proxy is retained as `h454-personal-1035-rollback`. The installed #1035 cutover script has SHA-256 `c808b0f1695880bf8983d5f1f157e62f32869aefd709d2dd0fe8e105d716af61`, matches its historical local copy and requires that #1031 proxy to be the running original. The recorded [capacity delivery](https://github.com/MikeMoore1337/hermes/issues/454#issuecomment-7223070400) and [subsequent #1035 delivery](https://github.com/MikeMoore1337/hermes/issues/454#issuecomment-7227687608) support that sequence. These facts are stronger provenance evidence, but do not by themselves resolve every retained host marker or authorize their removal.

The `h33_marker_files.py` and `h33_marker_journal.py` modules are isolated, no-CLI primitives for sealing a plan, acquiring guards, and retaining exact marker inodes. They are not a marker-resolution operator: host admission, exclusive maintenance, verified off-host backup, production guard lifecycle, and host-level interruption recovery remain unimplemented. Never invoke them directly on production or treat their unit tests as an execution permit.

The [marker-resolution design](h33-marker-resolution-design.md) records the separate capacity-marker conflict, the evidence and interruption requirements, and the remaining work before an executable procedure can be proposed.

New WSS evidence binds the capacity marker's inode, device, ownership, mode, link count, size and timestamps in addition to its bytes. Evidence read or rollback refuses a replaced or changed marker even when its bytes are unchanged. Existing evidence without `capacity-identity.json` is not silently upgraded: it remains HOLD and requires a separately reviewed recovery with its matching previous release. This check is not proof of capacity completion or authorization for GC.

Before enabling the active-pins selector and again before releasing the task guard, completion also compares the saved candidate pins with the locked active pins and the recorded candidate identity. Immediately before guard release it rereads the journal and capacity identity. A mismatch retains the task guard so damaged rollback evidence cannot be declared complete. These repeated checks do not exclude non-cooperating writers between syscalls.

The experimental `h33_socket_fence.py` is a no-CLI pathname and recovery primitive, not a production exclusion mechanism. Existing socket connections survive the fence, and alternate listeners, active clients, service impact and host admission are not yet verified by an operator. Its transient local watchdog uses a bounded pidfd deadline and never controls remote services. Creating a new POSIX session does not leave the SSH control group: the live session uses KillMode=control-group, so termination of that group can kill both owner and watchdog. An isolated local fixture showed that a separate temporary systemd scope survives termination of an outer scope, but that arrangement has not been validated on the VPS. Do not apply this primitive to a live Docker socket without a complete reviewed admission and recovery path.

## Read-only plan and approved cutover

On the intended host, after installing the separately approved release, assign `H33_RELEASE_SHA` to that exact 40-character SHA and `H33_REQUIRED_FREE_BYTES` to the independently reviewed positive reserve. Do not select a value merely to pass the check. The following uses the installed root-owned code with Python isolated mode and no bytecode cache:

```sh
/usr/bin/python3 -I -B /opt/hermes-agent-owner/scripts/h33_wss_operator.py plan \
  --release-sha "$H33_RELEASE_SHA" --required-free-bytes "$H33_REQUIRED_FREE_BYTES"
```

Review the returned baseline and `plan_sha256`. Re-run the plan immediately before the approved window; a changed plan, any HOLD or missing headroom cancels execution. Assign the returned hash to `H33_PLAN_SHA256`. Only after the separate SHA and window approvals, and while all admission facts still hold:

```sh
/usr/bin/python3 -I -B /opt/hermes-agent-owner/scripts/h33_wss_operator.py cutover \
  --release-sha "$H33_RELEASE_SHA" --required-free-bytes "$H33_REQUIRED_FREE_BYTES" \
  --plan-hash "$H33_PLAN_SHA256" --execute
```

The command binds the reserve and filesystem identities to the plan and rechecks available blocks under locks immediately before stopping WSS. It stops only the exact old WSS, retains it as a checkpoint and verifies the candidate, TLS, device health and unchanged reconciler. The comparison is not a guarantee against concurrent disk consumption, and a passing comparison does not establish that the chosen reserve was adequate. Its successful result is `WSS_SWITCHED_GC_STILL_BLOCKED`: the capacity marker remains, and neither GC nor H-01 is accepted by that result.

## Failure and rollback

Keep the journal, task/reconciler guards, candidate and old checkpoint. Do not retry an uncertain Docker request, remove a marker, change pins manually or delete a container to obtain a green status. Inspect the record without mutation:

```sh
/usr/bin/python3 -I -B /opt/hermes-agent-owner/scripts/h33_wss_operator.py status \
  --release-sha "$H33_RELEASE_SHA"
```

Review the phase and assign its returned `record_sha256` to `H33_RECORD_SHA256`. For a known incomplete phase, use `recover` with the exact current record hash; for a completed switch, use `rollback` with the exact current record hash. Both require `--execute` and restore only the identified previous WSS; run them within the approved recovery scope. For example:

```sh
/usr/bin/python3 -I -B /opt/hermes-agent-owner/scripts/h33_wss_operator.py recover \
  --release-sha "$H33_RELEASE_SHA" --record-hash "$H33_RECORD_SHA256" --execute
```

Replace `recover` with `rollback` only for `COMPLETE`. If an operation's Docker outcome is ambiguous, recovery returns HOLD and preserves guards. Stop for identity-based operator investigation; this tool does not automatically resolve that state. Successful rollback verifies the original running baseline independently, but the historical pins still do not prove reconciler readiness.

## GC and H-01 remain separate

Legacy cutover scripts use each original marker path as a replay guard and do
not honor the H-33 aggregate guards. The journal refuses to release those
guards with markers archived; moving the markers still requires independently
verified exclusion of legacy operators. Neither that exclusion nor a complete
production marker-admission mechanism is provided by this PR.

A local offline fixture using the exact VPS Docker CLI showed that a fake
daemon can complete an already received request after the client is stopped
and the public socket path is removed. Client freezing and pathname fencing
therefore do not prove that the real daemon has drained in-flight requests.
Do not invoke the socket experiment on production without a verified drain and
exclusion mechanism covering every applicable control path.

After the WSS transaction, prove the exact capacity transaction completed before any marker change. The paired policy must be present and validated before the H-01 archive receipt can permit cleanup; run and inspect the real paired dry-run and protected references before any approved GC apply. Measure actual recovered bytes and verify the service, next timer and protected objects. Preserve the existing retention limits.

Restore only the independently verified H-01 image if measured space, restore headroom and the existing 5120 MiB minimum all pass. Check the real timer, resource/network guards and natural candidate. A useful real turn and the required observation period cannot be replaced with synthetic incidents or a forced model call.
