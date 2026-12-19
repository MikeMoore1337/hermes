"""Fixture-only child; never selects an original host project."""
from pathlib import Path
import socket
import sys
import re

def main():
    if len(sys.argv) not in (3, 4):
        return 2
    root = Path(sys.argv[1])
    if not root.name.startswith("HermesH371Fixture-") or not root.is_dir():
        return 2
    stage = "import"
    try:
        if not getattr(sys, "frozen", False):
            sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from device_fabric import windows_native_read_pipe as pipe
        if len(sys.argv) == 4:
            if not re.fullmatch(r"HermesH371Synthetic[a-f0-9]{32}", sys.argv[3]):
                return 2
            pipe.PROFILE = sys.argv[3]
        stage = "token"
        if not pipe.verified_read_token():
            return 2
        stage = "scratch"
        if not pipe.verified_frozen_scratch(str(root / "app-temp")):
            return 6
        stage = "desktop"
        if not pipe.verified_reader_desktop():
            return 7
        stage = "roots"
        pipe.native.READ_ROOTS.clear()
        pipe.native.READ_ROOTS["hermes"] = str(root / "read")
        pipe.STATE = str(root / "receipt" / "synthetic-envelope.bin")
        if not pipe.verified_read_roots():
            return 3
        stage = "outside"
        api = pipe.native._winapi()
        for path in (root / "outside" / "sample.txt", root / "read" / ".env",
                     root / "read" / ".git" / "config"):
            if pipe._open_access(api, str(path), pipe.native.GENERIC_READ) != (False, 5):
                return 4
        stage = "network"
        try:
            with socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=2):
                return 5
        except OSError:
            pass
        stage = "stdio"
        return pipe.mcp.serve(sys.stdin.buffer, sys.stdout.buffer)
    except Exception as error:
        # This is a disposable fixture, and the diagnostic contains only
        # the fixed stage, exception class and (if import failed) module.
        module = getattr(error, "name", None)
        if not isinstance(module, str) or not all(c.isalnum() or c in "._" for c in module):
            module = "none"
        message = f"FIXTURE_CHILD_STAGE={stage} ERROR_TYPE={type(error).__name__} MODULE={module}"
        try:
            (root / "app-temp" / "child-stage.txt").write_text(message, encoding="ascii")
        except OSError:
            print(message, file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
