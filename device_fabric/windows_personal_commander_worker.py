"""Supervise a separately enrolled personal Windows Commander session.

The caller supplies verified local state, pinned bundle/process startup,
private-TLS connector and durable replay journal. This module by itself does
not install or activate an agent and does not access any project files.
"""
from __future__ import annotations

import subprocess
import time
from typing import Any, Callable

from device_fabric import windows_personal_commander_config as config
from device_fabric.windows_personal_appcontainer_pipe import DispatcherExited
from device_fabric.personal_session_alias import SessionPidGuard, advertised_tools, dispatch as dispatch_alias
from device_fabric.windows_personal_commander_pipe import PersonalCommanderPipe, PersonalPipeDenied
from device_fabric.windows_personal_commander_transport import (
    CONFIG_IDLE_SCHEMA, CONFIG_REQUEST_SCHEMA, CONFIG_RESULT_SCHEMA, CONFIG_SCHEMA, CONFIG_SET_SCHEMA,
    CONFIG_TERMINAL_SCHEMA, LOCAL_LIMITS_TOOL,
    PersonalResultCache, PersonalTransportDenied, RECOVERY_SCHEMA, run_session,
)
from device_fabric.windows_personal_terminal_sessions import TOOLS as TERMINAL_TOOLS
from device_fabric.windows_personal_project_import import NAME as IMPORT_TOOL, SCHEMA as IMPORT_SCHEMA
from device_fabric.windows_personal_vps_registration import NAME as VPS_TOOL, SCHEMA as VPS_SCHEMA
from device_fabric.windows_personal_project_hot_registration import NAME as PROJECT_TOOL, SCHEMA as PROJECT_SCHEMA

MAX_RECONNECTS = 5


class PersonalWorkerDenied(ValueError):
    """Constant denial without credentials, paths or process output."""


def serve(raw_config: bytes, *, current_sid: Callable[[], str], ca: bytes,
          verify_bundle: Callable[[], str], isolation_verified: Callable[[], bool],
          attach_job: Callable[[], None],
          start_dispatcher: Callable[[], subprocess.Popen],
          connector: Callable[..., Any], status_factory: Callable[[str, str], Callable[[], bool | None]],
          claim_call: Callable[[str], bool], pause: Callable[[float], Any] = time.sleep,
          decrypt: Callable[..., str] | None = None, terminal_broker: Any | None = None,
          bridge_factory: Callable[..., Any] | None = None, import_broker: Any | None = None,
          vps_broker: Any | None = None, project_broker: Any | None = None,
          session_settings_factory: Callable[[], Any] | None = None,
          checkpoint: Callable[[str], None] = lambda _: None) -> str:
    """Run bounded sessions in a dedicated, job-owned worker process.

    Owner, CA, installed bundle and independently enforced OS confinement are
    checked before unsealing. The confinement callback must inspect the actual
    worker environment; a flag supplied by the relay or MCP caller is not proof.
    A local pipe failure ends this worker so its job reaps remaining processes.
    """
    bridge = None
    process = None
    result_cache = None
    session_guard = None
    try:
        if (not all(callable(value) for value in (current_sid, verify_bundle, isolation_verified, attach_job,
                start_dispatcher, connector, status_factory, claim_call, pause))
            or (decrypt is not None and not callable(decrypt))
            or (bridge_factory is not None and not callable(bridge_factory))
            or (session_settings_factory is not None and not callable(session_settings_factory))):
            raise ValueError()
        if terminal_broker is not None and (not callable(getattr(terminal_broker, "dispatch", None))
                                            or not callable(getattr(terminal_broker, "close", None))):
            raise ValueError()
        if import_broker is not None and (not callable(getattr(import_broker, "dispatch", None))
                                          or not callable(getattr(import_broker, "close", None))):
            raise ValueError()
        if vps_broker is not None and (not callable(getattr(vps_broker, "dispatch", None))
                                       or not callable(getattr(vps_broker, "close", None))):
            raise ValueError()
        if project_broker is not None and not all(callable(getattr(project_broker, key, None))
                for key in ('dispatch', 'close', 'reload_pending')):
            raise ValueError()
        checkpoint("owner")
        candidate = config.parse_config(raw_config)
        owner = current_sid()
        checkpoint("isolation")
        if isolation_verified() is not True:
            raise ValueError()
        checkpoint("bundle")
        bundle = verify_bundle()
        checkpoint("unseal")
        options = {"decrypt": decrypt} if decrypt is not None else {}
        bearer = config.unseal(candidate, owner_sid=owner, ca=ca, bundle_sha256=bundle, **options)
        checkpoint("grant")
        status = status_factory(candidate.device_id, bearer)
        if not callable(status):
            raise ValueError()
        initial_status = status()
        if initial_status is None:
            return "reconnect_exhausted"
        if initial_status is not True:
            raise ValueError()
        checkpoint("settings")
        session_settings = session_settings_factory() if session_settings_factory is not None else None
        result_cache = PersonalResultCache()
        checkpoint("job")
        attach_job()
        checkpoint("dispatcher_start")
        process = start_dispatcher()
        checkpoint("dispatcher_handshake")
        try:
            bridge = (bridge_factory or PersonalCommanderPipe)(process,
                        list(config.roots_for(candidate.profile, roots=candidate.roots)))
        except DispatcherExited:
            return "dispatcher_exited"
        failed = False
        isolation_lost = False

        def verify_active_isolation() -> bool:
            nonlocal isolation_lost
            if not isolation_lost:
                try:
                    isolation_lost = isolation_verified() is not True
                except Exception:
                    isolation_lost = True
            return not isolation_lost

        def dispatch_inner(name: str, args: dict) -> dict:
            nonlocal failed
            try:
                if name == IMPORT_TOOL and import_broker is not None:
                    return import_broker.dispatch(args)
                if name == VPS_TOOL and vps_broker is not None:
                    return vps_broker.dispatch(args)
                if name == PROJECT_TOOL and project_broker is not None:
                    return project_broker.dispatch(args)
                if name in TERMINAL_TOOLS:
                    if terminal_broker is None:
                        return {"content": [{"type": "text", "text": "H454_PERSONAL_TERMINAL_UNAVAILABLE"}],
                                "isError": True}
                    return terminal_broker.dispatch(name, args)
                return bridge.dispatch(name, args)
            except Exception:
                failed = True
                raise PersonalPipeDenied("personal_pipe_denied") from None
        session_guard = SessionPidGuard()
        def dispatch(name: str, args: dict) -> dict:
            return dispatch_alias(name, args, dispatch_inner, session_guard)
        failures = 0
        while failures < MAX_RECONNECTS:
            checkpoint("owner")
            if current_sid() != owner:
                return "owner_changed"
            checkpoint("settings")
            active_terminal_sessions = None
            if session_settings is not None and callable(getattr(session_settings, 'read_terminal', None)):
                terminal_setting = session_settings.read_terminal()
                if (type(terminal_setting) is not dict or set(terminal_setting) != {'revision', 'max_terminal_sessions',
                        'previous_max_terminal_sessions'} or type(terminal_setting['revision']) is not int or
                        not 0 <= terminal_setting['revision'] <= 2**53 - 1 or
                        type(terminal_setting['max_terminal_sessions']) is not int or
                        not 1 <= terminal_setting['max_terminal_sessions'] <= 8 or
                        (terminal_setting['previous_max_terminal_sessions'] is not None and
                         (type(terminal_setting['previous_max_terminal_sessions']) is not int or
                          not 1 <= terminal_setting['previous_max_terminal_sessions'] <= 8)) or
                        (terminal_setting['revision'] == 0) != (terminal_setting['previous_max_terminal_sessions'] is None)):
                    raise ValueError()
                if terminal_broker is not None:
                    configure = getattr(terminal_broker, 'configure_session_limit', None)
                    current = getattr(terminal_broker, 'session_limit', None)
                    if not callable(configure) or not callable(current):
                        raise ValueError()
                    configure(terminal_setting['max_terminal_sessions'])
                    active_terminal_sessions = current()
                    if type(active_terminal_sessions) is not int or active_terminal_sessions != terminal_setting['max_terminal_sessions']:
                        raise ValueError()
            try:
                checkpoint("session")
                outcome = run_session(device_id=candidate.device_id, bearer=bearer,
                    tools=advertised_tools(bridge.tools) + ([IMPORT_SCHEMA] if import_broker is not None else [])
                    + ([VPS_SCHEMA] if vps_broker is not None else [])
                    + ([PROJECT_SCHEMA] if project_broker is not None else []) + [RECOVERY_SCHEMA, CONFIG_SCHEMA]
                    + ([CONFIG_SET_SCHEMA] if session_settings is not None else [])
                    + ([CONFIG_IDLE_SCHEMA] if session_settings is not None
                       and callable(getattr(session_settings, 'read_idle', None))
                       and callable(getattr(session_settings, 'set_idle', None)) else [])
                    + ([CONFIG_RESULT_SCHEMA] if session_settings is not None
                       and callable(getattr(session_settings, 'read_result', None))
                       and callable(getattr(session_settings, 'set_result', None)) else [])
                    + ([CONFIG_REQUEST_SCHEMA] if session_settings is not None
                       and callable(getattr(session_settings, 'read_request', None))
                       and callable(getattr(session_settings, 'set_request', None)) else [])
                    + ([CONFIG_TERMINAL_SCHEMA] if active_terminal_sessions is not None
                       and callable(getattr(session_settings, 'set_terminal', None)) else []),
                    connector=connector, dispatch=dispatch,
                    is_active=lambda: verify_active_isolation() and status() is True,
                    claim_call=claim_call,
                    reload_pending=project_broker.reload_pending if project_broker is not None else None,
                    result_cache=result_cache, config_roots=config.roots_for(candidate.profile, roots=candidate.roots),
                    config_limits=lambda: dispatch_inner(LOCAL_LIMITS_TOOL, {}),
                    config_release_sha=candidate.release_sha, config_bundle_sha256=bundle,
                    session_settings=session_settings, active_terminal_sessions=active_terminal_sessions)
                if outcome == 'reload_requested' and project_broker is not None and project_broker.reload_pending():
                    return 'reload_requested'
                if outcome not in ("idle_timeout", "call_budget_exhausted", "settings_reload_requested"):
                    raise ValueError()
                failures = 0
                pause(1)
            except PersonalTransportDenied:
                if not isolation_lost and project_broker is not None and project_broker.reload_pending():
                    return 'reload_requested'
                # The dispatcher can also die while no call is in flight. In
                # that case the isolation check fails before dispatch is ever
                # entered, so detect its observed exit separately. A fresh run
                # revalidates the bundle, grant, roots and confinement.
                poll = getattr(process, "poll", None)
                if failed or (callable(poll) and poll() is not None):
                    return "dispatcher_failed"
                # A subsequent clean snapshot must not clear an observed failure
                # while the same dispatcher and terminal sessions are still alive.
                if not verify_active_isolation():
                    return "isolation_lost"
                checkpoint("grant")
                state = status()
                if state is False:
                    return "grant_inactive"
                if state is not None and state is not True:
                    raise ValueError()
                failures += 1
                pause(min(2 ** failures, 30))
        return "reconnect_exhausted"
    except Exception:
        raise PersonalWorkerDenied("personal_worker_denied") from None
    finally:
        if session_guard is not None:
            session_guard.close()
        if result_cache is not None:
            result_cache.close()
        if project_broker is not None:
            try:
                project_broker.close()
            except Exception:
                pass
        if vps_broker is not None:
            try:
                vps_broker.close()
            except Exception:
                pass
        if import_broker is not None:
            try:
                import_broker.close()
            except Exception:
                pass
        if terminal_broker is not None:
            try:
                terminal_broker.close()
            except Exception:
                pass
        if bridge is not None:
            bridge.close()
        elif process is not None:
            try:
                closer = getattr(process, "close", None)
                if callable(closer):
                    closer()
                else:
                    process.kill()
                    process.wait(timeout=5)
            except Exception:
                pass
