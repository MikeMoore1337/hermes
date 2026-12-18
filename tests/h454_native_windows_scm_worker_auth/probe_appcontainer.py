"""Fixture-only child; never selects an original host project."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from device_fabric import windows_native_read_pipe as pipe


if len(sys.argv) != 2 or not pipe.verified_read_token():
    raise SystemExit(2)
root = Path(sys.argv[1])
pipe.native.READ_ROOTS.clear()
pipe.native.READ_ROOTS["hermes"] = str(root / "read")
pipe.STATE = str(root / "receipt" / "synthetic-envelope.bin")
if not pipe.verified_read_roots():
    raise SystemExit(3)
api = pipe.native._winapi()
if pipe._open_access(api, str(root / "outside" / "sample.txt"),
                     pipe.native.GENERIC_READ) != (False, 5):
    raise SystemExit(4)
raise SystemExit(pipe.mcp.serve(sys.stdin.buffer, sys.stdout.buffer))
