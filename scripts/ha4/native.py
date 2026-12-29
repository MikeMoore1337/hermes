"""Host glue for disposable HA-4 profiles only. No configuration is inherited from the host."""

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path

from scripts.ha2.probe import HOME
from scripts.ha3.access import Caller, Refused, require
from .access import OPS, Reader, SCOUT, schema
from .scout import SKILL

LAB = HOME / "ha4"
SKILL_FILE = Path(__file__).parent / "skill" / "SKILL.md"


def skill_enabled():
    from tools.skills_tool import skill_view

    view = json.loads(skill_view(SKILL, preprocess=False))
    return (view.get("success") is True
            and SKILL_FILE.read_text().strip() in view.get("content", ""))


def load(name):
    return json.loads((LAB / name).read_text())


def digest(args):
    return hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()


def register(ctx, name):
    """Loaded only in the single-user lab. Keep live grants separate from model arguments."""
    from approval.context import current_tool_call_id

    # Synthetic local identity is fixed for this profile, before its first dialogue.
    profile = load("principal")
    # Separate transport binding: a direct dispatcher cannot merely supply a session_id.

    def admission():
        grant = load("grant")
        return Caller(**grant["caller"]), frozenset(grant["enabled"])

    def handler(args, session_id=None, **context):
        audit = {"tool": name, "reads": [], "outcome": "refused"}

        def fetch(which):
            audit["reads"].append(which)
            if which == OPS:
                from .diagnostics import panel
                return panel(now=reader.now)["diagnostics"]
            return load(which)

        try:
            require(bool(current_tool_call_id()) and not context.get("turn_origin"), "no_dispatch")
            who = Caller(profile["owner"], os.environ.get("HA4_LAB_CLIENT"), session_id)
            bound = Caller(**profile, session=load("bound"))
            reader = Reader(bound, admission, fetch, datetime.fromisoformat(load("clock")))
            reader.authorize(who, name)
            if name == SCOUT:
                require(skill_enabled(), "skill_disabled")
            answer = reader.read(who, name, args)
            reader.authorize(who, name)
            audit.update(outcome="ok", parameters=digest(args))
            return json.dumps({"answer": answer}, ensure_ascii=False)
        except (Refused, KeyError, TypeError, ValueError, OSError):
            return json.dumps({"error": "access_denied"})
        finally:
            # Counts and hashes of admitted synthetic parameters only, inside tmpfs.
            with (LAB / "trace").open("a") as out:
                print(json.dumps(audit), file=out)

    ctx.register_tool(name, name, schema(name), handler, strict_args=True, default_platforms=("cli",))
