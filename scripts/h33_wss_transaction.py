"""Fail-closed orchestration for the H-33 WSS recovery transaction.

This module intentionally has no host adapter or CLI.  The executor must
provide the protocol below and prove each operation against exact identities.
Consequently this module cannot change production by itself.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import ContextManager, Protocol


class Hold(RuntimeError):
    """The transaction stopped; retained guards require inspection/recovery."""


@dataclass(frozen=True)
class Baseline:
    relay_id: str
    old_sidecar_id: str
    pins_sha256: str
    old_profile_sha256: str
    old_source_sha256: str
    new_source_sha256: str
    device_count: int


@dataclass(frozen=True)
class Record:
    baseline: Baseline
    phase: str
    candidate_id: str = ""


class Backend(Protocol):
    """A durable, identity-checking implementation is required for every method.

    Journal writes must be atomic, file- and directory-fsynced. Guard creation
    is exclusive and no-follow. No method may mutate the relay or a foreign
    object. A timed-out Docker request must raise without an implicit retry.
    """

    def outer_locks(self) -> ContextManager[None]: ...
    def pins_lock(self) -> ContextManager[None]: ...
    def checked_baseline(self) -> Baseline: ...
    def assert_no_transaction(self) -> None: ...
    def persist_evidence(self, baseline: Baseline) -> None: ...
    def write_record(self, record: Record) -> None: ...
    def read_record(self) -> Record: ...
    def acquire_guard(self, record: Record, *, existing_ok: bool) -> None: ...
    def release_guard(self, record: Record) -> None: ...
    def stop_old(self, record: Record) -> None: ...
    def checkpoint_old(self, record: Record) -> None: ...
    def install_source(self, record: Record) -> None: ...
    def create_candidate(self, record: Record) -> str: ...
    def install_candidate_pins(self, record: Record) -> None: ...
    def start_candidate(self, record: Record) -> None: ...
    def verify_candidate_locked(self, record: Record) -> None: ...
    def verify_reconciler(self, record: Record) -> None: ...
    def complete(self, record: Record) -> None: ...
    def verify_recovery_admission(self, record: Record) -> None: ...
    def quarantine_candidate(self, record: Record) -> None: ...
    def restore_source_and_pins(self, record: Record) -> None: ...
    def restore_old_sidecar(self, record: Record) -> None: ...
    def verify_old_baseline_locked(self, record: Record) -> None: ...
    def finish_recovery(self, record: Record) -> None: ...


def _record(backend: Backend, previous: Record, phase: str, candidate_id: str | None = None) -> Record:
    updated = Record(previous.baseline, phase,
                     previous.candidate_id if candidate_id is None else candidate_id)
    backend.write_record(updated)
    return updated


def cutover(backend: Backend, expected: Baseline) -> Record:
    """Run once; any failure leaves durable evidence and never retries a mutation.

    Failures before a guard is installed may leave an evidence directory only.
    All later failures retain a guard and journal, except that a failure of the
    final reconciler check occurs after guard removal: in that case we reacquire
    it while holding the pins lock. If reacquisition itself fails, report HOLD
    and rely on the persistent task journal and original capacity marker.
    """
    with backend.outer_locks():
        backend.assert_no_transaction()
        with backend.pins_lock():
            baseline = backend.checked_baseline()
            if baseline != expected:
                raise Hold("BASELINE_DRIFT")
            backend.persist_evidence(baseline)
            current = Record(baseline, "PREPARED")
            backend.write_record(current)
            backend.acquire_guard(current, existing_ok=False)
            for phase, operation in (
                ("STOPPING_OLD", backend.stop_old),
                ("CHECKPOINTING_OLD", backend.checkpoint_old),
                ("INSTALLING_SOURCE", backend.install_source),
            ):
                current = _record(backend, current, phase)
                operation(current)
            current = _record(backend, current, "CREATING_CANDIDATE")
            candidate_id = backend.create_candidate(current)
            if not isinstance(candidate_id, str) or len(candidate_id) != 64 or any(
                ch not in "0123456789abcdef" for ch in candidate_id
            ):
                raise Hold("CANDIDATE_ID_AMBIGUOUS")
            current = _record(backend, current, "CANDIDATE_CREATED", candidate_id)
            for phase, operation in (
                ("INSTALLING_PINS", backend.install_candidate_pins),
                ("STARTING_CANDIDATE", backend.start_candidate),
                ("VERIFYING_CANDIDATE", backend.verify_candidate_locked),
            ):
                current = _record(backend, current, phase)
                operation(current)
            current = _record(backend, current, "RELEASING_GUARD")
            backend.release_guard(current)
        try:
            backend.verify_reconciler(current)
        except Exception as exc:
            with backend.pins_lock():
                backend.acquire_guard(current, existing_ok=True)
            raise Hold("RECONCILER_FAILED_RECOVERY_REQUIRED") from exc
        current = _record(backend, current, "COMPLETE")
        backend.complete(current)
        return current


def recover(backend: Backend, expected: Record) -> Record:
    """Restore the independently verified pre-existing sidecar, never guess IDs."""
    with backend.outer_locks():
        with backend.pins_lock():
            current = backend.read_record()
            if current != expected:
                raise Hold("RECOVERY_RECORD_CHANGED")
            backend.verify_recovery_admission(current)
            backend.acquire_guard(current, existing_ok=True)
            if current.phase == "CREATING_CANDIDATE" and not current.candidate_id:
                # The remote Docker API may have accepted create before the
                # response or journal update was lost. Absence of an ID is not
                # evidence that no container exists or that the call has ended.
                raise Hold("CANDIDATE_ID_AMBIGUOUS")
            if current.phase in {"STOPPING_OLD", "CHECKPOINTING_OLD", "STARTING_CANDIDATE",
                                 "QUARANTINING_CANDIDATE", "RESTORING_OLD"}:
                # The intent is durable before dispatch; a lost response or a
                # process death leaves no durable acknowledgement. An operator
                # must resolve any possible still-running Docker operation.
                raise Hold("DOCKER_OUTCOME_AMBIGUOUS")
            current = _record(backend, current, "RECOVERY_BEGIN")
            if current.candidate_id:
                current = _record(backend, current, "QUARANTINING_CANDIDATE")
                backend.quarantine_candidate(current)
            current = _record(backend, current, "RESTORING_FILES")
            backend.restore_source_and_pins(current)
            current = _record(backend, current, "RESTORING_OLD")
            backend.restore_old_sidecar(current)
            current = _record(backend, current, "VERIFYING_OLD")
            backend.verify_old_baseline_locked(current)
            current = _record(backend, current, "RECOVERED")
            backend.release_guard(current)
            backend.finish_recovery(current)
            return current
