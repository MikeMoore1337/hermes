"""Connect one confined Linux personal Commander to its authenticated relay.

Provisioning, the grant-status check, TLS pinning, trusted bundle verification,
and the durable call journal are the responsibility of the parent supervisor.
No configuration or bearer is sent to the project-scoped dispatcher.
"""
from __future__ import annotations

import re
import time
from typing import Any, Callable

from device_fabric.linux_personal_sandbox import start
from device_fabric.personal_session_alias import SessionPidGuard, advertised_tools, dispatch as dispatch_alias
from device_fabric.windows_personal_commander_pipe import PersonalCommanderPipe
from device_fabric.windows_personal_commander_transport import (
    CONFIG_IDLE_SCHEMA, CONFIG_REQUEST_SCHEMA, CONFIG_RESULT_SCHEMA, CONFIG_SCHEMA, CONFIG_SET_SCHEMA, LOCAL_LIMITS_TOOL,
    PersonalResultCache, PersonalTransportDenied, RECOVERY_SCHEMA, run_session,
)


class LinuxPersonalWorkerDenied(ValueError):
    """A sanitized failure without paths, credentials, or child output."""


def serve_once(*, target: str, device_id: str, bearer: str, project: str, bundle: str,
               connector: Callable[..., Any], is_active: Callable[[], bool],
               claim_call: Callable[[str], bool], verify_bundle: Callable[[], bool],
               additional_projects: tuple[tuple[str, str], ...] = (),
               grant_state: Callable[[], bool | None] | None = None,
               sleep: Callable[[float], None] = time.sleep,
               config_release_sha: str | None = None,
               config_bundle_sha256: str | None = None,
               session_settings_factory: Callable[[], Any] | None = None) -> str:
    """Run one bounded session; an external supervisor may reconnect later.

    The supplied callbacks and arguments must come from protected local state,
    never a network request. A failed or revoked session closes the sandbox.
    """
    process = None
    bridge = None
    result_cache = None
    session_guard = None
    try:
        if (target not in ('hermes-vps', 'yfc-vps') or
                not all(callable(value) for value in (connector, is_active, claim_call, verify_bundle)) or
                (config_release_sha is not None and (type(config_release_sha) is not str or
                 re.fullmatch(r'[a-f0-9]{40}', config_release_sha) is None)) or
                (config_bundle_sha256 is not None and (type(config_bundle_sha256) is not str or
                 re.fullmatch(r'[a-f0-9]{64}', config_bundle_sha256) is None)) or
                (grant_state is not None and not callable(grant_state)) or not callable(sleep) or
                (session_settings_factory is not None and not callable(session_settings_factory)) or
                is_active() is not True or verify_bundle() is not True):
            raise ValueError()
        session_settings = session_settings_factory() if session_settings_factory is not None else None
        result_cache = PersonalResultCache()
        if additional_projects:
            process = start(project, bundle, ['/opt/commander/run'], additional_projects=additional_projects)
        else:
            process = start(project, bundle, ['/opt/commander/run'])
        bridge = PersonalCommanderPipe(process, ['/workspace'] + ['/projects/' + name for name, _ in additional_projects])
        dispatcher_failed = False
        session_guard = SessionPidGuard()
        def dispatch(name: str, args: dict) -> dict:
            nonlocal dispatcher_failed
            try:
                return dispatch_alias(name, args, bridge.dispatch, session_guard)
            except Exception:
                # The pipe closes itself on failure. Reconnecting that same
                # closed pipe cannot recover; let the service supervisor
                # restart the worker without repeating the claimed call.
                dispatcher_failed = True
                raise
        while True:
            try:
                result = run_session(target=target, device_id=device_id, bearer=bearer,
                                     tools=advertised_tools(bridge.tools) + [RECOVERY_SCHEMA, CONFIG_SCHEMA]
                                     + ([CONFIG_SET_SCHEMA] if session_settings is not None else [])
                                     + ([CONFIG_IDLE_SCHEMA] if session_settings is not None
                                        and callable(getattr(session_settings, 'read_idle', None))
                                        and callable(getattr(session_settings, 'set_idle', None)) else [])
                                     + ([CONFIG_RESULT_SCHEMA] if session_settings is not None
                                        and callable(getattr(session_settings, 'read_result', None))
                                        and callable(getattr(session_settings, 'set_result', None)) else [])
                                     + ([CONFIG_REQUEST_SCHEMA] if session_settings is not None
                                        and callable(getattr(session_settings, 'read_request', None))
                                        and callable(getattr(session_settings, 'set_request', None)) else []),
                                     connector=connector,
                                     dispatch=dispatch, is_active=is_active,
                                     claim_call=claim_call, result_cache=result_cache,
                                     config_roots=('/workspace', *('/projects/' + name for name, _ in additional_projects)),
                                     config_original_roots=(project, *(path for _, path in additional_projects)),
                                     config_limits=lambda: bridge.dispatch(LOCAL_LIMITS_TOOL, {}),
                                     config_release_sha=config_release_sha, config_bundle_sha256=config_bundle_sha256,
                                     session_settings=session_settings)
            except PersonalTransportDenied:
                if grant_state is None or dispatcher_failed:
                    raise
                # A corrupt private settings store cannot be repaired by
                # reconnecting the same worker or replaying a claimed call.
                if session_settings is not None:
                    session_settings.read()
                result = 'disconnected'
            if grant_state is None:
                return result
            if result not in ('idle_timeout', 'call_budget_exhausted', 'settings_reload_requested', 'disconnected'):
                raise ValueError()
            # Never replay a call: the durable claim remains across sessions.
            # Keep the same sandbox so a reconnect does not kill terminals.
            while True:
                state = grant_state()
                if state is False:
                    return 'grant_inactive'
                if state is True:
                    break
                if state is not None:
                    raise ValueError()
                sleep(5)
            if process.poll() is not None:
                raise ValueError()
            sleep(5 if result == 'disconnected' else 1)
    except Exception:
        raise LinuxPersonalWorkerDenied('linux_personal_worker_denied') from None
    finally:
        if session_guard is not None:
            session_guard.close()
        if result_cache is not None:
            result_cache.close()
        if bridge is not None:
            bridge.close()
        elif process is not None:
            try:
                process.kill()
                process.wait(timeout=5)
            except Exception:
                pass
