"""Fixture-only child; never selects an original host project."""
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from device_fabric import windows_native_read_pipe as pipe


if len(sys.argv) != 3 or not pipe.verified_read_token():
    raise SystemExit(2)
root = Path(sys.argv[1])
pipe.native.READ_ROOTS.clear()
pipe.native.READ_ROOTS["hermes"] = str(root / "read")
pipe.STATE = str(root / "receipt" / "synthetic-envelope.bin")
if not pipe.verified_read_roots():
    raise SystemExit(3)
api = pipe.native._winapi()
for path in (root / "outside" / "sample.txt", root / "read" / ".env",
             root / "read" / ".git" / "config"):
    if pipe._open_access(api, str(path), pipe.native.GENERIC_READ) != (False, 5):
        raise SystemExit(4)
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=2):
        raise SystemExit(5)
except OSError:
    pass
raise SystemExit(pipe.mcp.serve(sys.stdin.buffer, sys.stdout.buffer))
