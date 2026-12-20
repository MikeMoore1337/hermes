"""Fixture-only child; never selects an original host project."""
from pathlib import Path
import ctypes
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
        pipe.native.READ_ROOTS.clear()
        pipe.native.READ_ROOTS["hermes"] = str(root / "read")
        pipe.STATE = str(root / "receipt" / "synthetic-envelope.bin")
        stage = "volume_map"
        if not pipe.configure_reader_volumes(str(root / "app-temp")):
            return 14
        stage = "scratch"
        if not pipe.verified_frozen_scratch(str(root / "app-temp")):
            extraction = getattr(sys, "_MEIPASS", None)
            if type(extraction) is str:
                scratch = root / "app-temp"
                api = pipe.native._winapi()
                notes = [f"LEXICAL_PARENT={int(Path(extraction).parent == scratch)}"]
                for label, path in (("ROOT", scratch), ("EXTRACTION", Path(extraction))):
                    handle = None
                    try:
                        handle = pipe.native._opened(api, str(path), content=False)
                        pipe.native._metadata(api, handle)
                        final = pipe.native._final_path(api, handle)
                        expected = scratch if label == "ROOT" else Path(extraction)
                        notes.append(f"{label}_FINAL={int(Path(final) == expected)}")
                    except pipe.native.NativeReadRefused as error:
                        notes.append(f"{label}_FAIL={error} {label}_WINERROR={ctypes.get_last_error()}")
                        if handle is not None:
                            output = ctypes.create_unicode_buffer(32768)
                            for flag in (1, 2, 4, 8, 10):
                                result = api.GetFinalPathNameByHandleW(handle, output, len(output), flag)
                                notes.append(f"{label}_F{flag}={0 if result else ctypes.get_last_error()}")
                    finally:
                        if handle is not None:
                            api.CloseHandle(handle)
                (scratch / "child-stage.txt").write_text("FIXTURE_SCRATCH " + " ".join(notes), encoding="ascii")
            return 6
        stage = "desktop"
        if not pipe.verified_reader_desktop():
            return 7
        stage = "roots"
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
