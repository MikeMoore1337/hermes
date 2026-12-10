# H-01 bounded diagnostic projection (source candidate)

`control_center.h01_diagnostic_contract.project` is an offline, read-only
projection of the existing Control Center infrastructure and systemd snapshots.
It neither reads files nor runs commands, starts services, opens a network
connection, changes permissions or attaches itself to Commander. The caller must
provide the two existing snapshot objects and an aware UTC-compatible clock.

Only fresh, allowlisted values are projected. Swap use comes from the existing
infrastructure snapshot. The existing disk observation is
for the collector's root filesystem and does not prove that the Hermes data
directory is there. The optional fixed `hermes_h01_local_observation_v1` input
defines fields for the Hermes mount, H-01 image, Docker GC and related services,
last-success times, fixed error codes, the separate H-01 guard filesystem's
available bytes, observed guard limits, and a separately timestamped GC dry-run
and pin result; there is no producer for this input in this change. Limits are
observations, not hardcoded defaults or an admission decision. Without that
input those fields remain `unknown` or null. An active
network guard service is not proof of effective rules. Missing, invalid, stale
or ambiguous values do not become healthy values.

`provenance=NOT_VERIFIED` is unconditional. Source and host labels in supplied
JSON are not authentication or evidence of installed code, runtime identity,
host mount namespace or a real VPS. This candidate alone cannot unblock #33.
Before a future integration, separately design and approve a fixed-scope
authenticated reader and provenance, assess freshness and exact host mount,
and obtain the required production authorization. No additional H-01 agent
permissions or Docker socket access are implied.

Run offline: `python -m unittest discover -s tests -p test_h01_diagnostic_contract.py`.
