# H-33 WSS active-sidecar transaction

Status: **draft; no production execution authorization**. The intended target is the exact current WSS baseline in `h33_wss_host.py`. A changed container, source, marker, lock, profile or release is HOLD. The historical root pins and proxy remain protected; the candidate uses `h33-active` and a separately validated GC selector. Neither a green PR nor this document authorizes deployment or interruption.

## Before proposing execution

- Review the final change and complete the remaining interruption and host-admission evidence. Establish and document an adequate free-space budget for the release, sidecar transaction, possible rollback and other running services. **The current operator preflight does not establish a disk budget.** At the last observation approximately 227 MiB was available; H-01 independently requires 5120 MiB and space for its exact image restore.
- Obtain approval for the exact cumulative `main` SHA and use the separately gated release workflow. Verify the resulting deployed SHA, receipt and source parity. Do not execute a branch SHA as a production release.
- Obtain a separate maintenance window covering a brief WSS interruption and, if necessary, restoration of the previous WSS. Verify the relay, dependent services, connected-device health, existing timers and the original rollback anchor immediately before the window. Stop if anything differs.
- Do not delete the `capacity-1031-cutover.pending` marker on the strength of its contents alone. Establish its provenance and completion separately. There is currently no approved executable marker-resolution procedure in this change.

## Read-only plan and approved cutover

On the intended host, after installing the separately approved release, assign `H33_RELEASE_SHA` to that exact 40-character SHA. The following uses the installed root-owned code with Python isolated mode and no bytecode cache:

```sh
/usr/bin/python3 -I -B /opt/hermes-agent-owner/scripts/h33_wss_operator.py plan \
  --release-sha "$H33_RELEASE_SHA"
```

Review the returned baseline and `plan_sha256`. Re-run the plan immediately before the approved window; a changed plan, any HOLD or missing headroom cancels execution. Assign the returned hash to `H33_PLAN_SHA256`. Only after the separate SHA and window approvals, and while all admission facts still hold:

```sh
/usr/bin/python3 -I -B /opt/hermes-agent-owner/scripts/h33_wss_operator.py cutover \
  --release-sha "$H33_RELEASE_SHA" --plan-hash "$H33_PLAN_SHA256" --execute
```

The command rechecks the baseline under locks. It stops only the exact old WSS, retains it as a checkpoint and verifies the candidate, TLS, device health and unchanged reconciler. Its successful result is `WSS_SWITCHED_GC_STILL_BLOCKED`: the capacity marker remains, and neither GC nor H-01 is accepted by that result.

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

After the WSS transaction, prove the exact capacity transaction completed before any marker change. The paired policy must be present and validated before the H-01 archive receipt can permit cleanup; run and inspect the real paired dry-run and protected references before any approved GC apply. Measure actual recovered bytes and verify the service, next timer and protected objects. Preserve the existing retention limits.

Restore only the independently verified H-01 image if measured space, restore headroom and the existing 5120 MiB minimum all pass. Check the real timer, resource/network guards and natural candidate. A useful real turn and the required observation period cannot be replaced with synthetic incidents or a forced model call.
