"""Hermes #454: dormant, local-only MCP stdio facade for ORIGINAL Windows files.

Read-only native_file_stat/native_file_read/native_file_list, backed by Win32 handles.
No remote agent, TCP listener, arbitrary subprocess, filesystem write, policy
mutation or shell. No host activation occurs when this file is committed.

The owner must separately approve the concrete native Windows process launch.
STDIO process isolation is NOT an OS sandbox; deploy only with constrained OS
identity and verified Windows ACLs. ChatGPT cloud cannot reach this stdio
process until a separately approved authenticated transport is implemented.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys
from typing import Any, BinaryIO

from scripts import h15_native_windows_read as native
from scripts import h454_native_windows_search as search

PROTOCOL = "2025-06-18"
SERVER = {"name": "hermes-original-windows-readonly", "version": "0.1.0"}
MAX_REQUEST_BYTES = 4096
MAX_REQUESTS = 64
MAX_READS = 16
TOOLS = (
    {
        "name": "native_file_stat",
        "description": "Read file/directory metadata in an owner-approved ORIGINAL Windows project. Does not list directories or execute commands.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "enum": sorted(native.READ_ROOTS)},
                "relative": {"type": "string", "maxLength": native.MAX_PATH_LENGTH},
            },
            "required": ["project", "relative"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Windows original file metadata",
                        "readOnlyHint": True, "destructiveHint": False,
                        "openWorldHint": False},
    },
    {
        "name": "native_file_read",
        "description": "Read at most 256 KiB of one allowlisted source file on ORIGINAL Windows. Contents returned as base64; no shell or writes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "enum": sorted(native.READ_ROOTS)},
                "relative": {"type": "string", "minLength": 1, "maxLength": native.MAX_PATH_LENGTH},
            },
            "required": ["project", "relative"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Windows original file read",
                        "readOnlyHint": True, "destructiveHint": False,
                        "openWorldHint": False},
    },
    {
        "name": "native_file_list",
        "description": "List up to 64 safe source files/subdirectories within an approved ORIGINAL Windows repository; no recursion or file contents.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "enum": sorted(native.READ_ROOTS)},
                "relative": {"type": "string", "maxLength": native.MAX_PATH_LENGTH},
                "cursor": {"type": "string", "maxLength": 70,
                           "description": "Empty for first page; pass next_cursor until empty. Directory changes require restart; scans are bounded by size and time."},
            },
            "required": ["project", "relative"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Windows original project discovery",
                        "readOnlyHint": True, "destructiveHint": False,
                        "openWorldHint": False},
    },
    {
        "name": "native_file_search",
        "description": "Search approved Windows source paths with bounded depth, entries and content bytes; no writes or shell.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "enum": sorted(native.READ_ROOTS)},
                "query": {"type": "string", "minLength": 1, "maxLength": search.MAX_QUERY_BYTES},
                "mode": {"type": "string", "enum": ["names", "content"]},
                "relative_root": {"type": "string", "maxLength": native.MAX_PATH_LENGTH},
                "cursor": {"type": "string", "maxLength": 2048,
                           "description": "Empty for the first page; pass next_cursor until empty. incomplete means some content was omitted."},
            },
            "required": ["project", "query", "mode", "relative_root"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Windows original project search",
                        "readOnlyHint": True, "destructiveHint": False,
                        "openWorldHint": False},
    },
)


class ProtocolRefused(Exception):
    """Never include untrusted request content in outward error messages."""


def _unique_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ProtocolRefused("duplicate_field")
        result[key] = value
    return result


def parse_request(line: bytes) -> dict[str, Any]:
    if not isinstance(line, bytes) or not line or len(line) > MAX_REQUEST_BYTES:
        raise ProtocolRefused("invalid_input_length")
    try:
        result = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, ValueError, RecursionError, ProtocolRefused) as exc:
        raise ProtocolRefused("invalid_json") from exc
    if not isinstance(result, dict) or result.get("jsonrpc") != "2.0":
        raise ProtocolRefused("invalid_rpc_envelope")
    if set(result) - {"jsonrpc", "method", "params", "id"}:
        raise ProtocolRefused("unexpected_rpc_fields")
    if not isinstance(result.get("method"), str) or len(result["method"]) > 128:
        raise ProtocolRefused("invalid_rpc_method")
    if "id" in result:
        identifier = result["id"]
        if (type(identifier) not in (str, int) or
            isinstance(identifier, str) and (not identifier or len(identifier) > 128)):
            raise ProtocolRefused("invalid_rpc_id")
    if "params" in result and not isinstance(result["params"], dict):
        raise ProtocolRefused("invalid_rpc_parameters")
    return result


def _ok(identifier: str | int, payload: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": identifier, "result": payload}


def _error(identifier: str | int | None, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": identifier,
            "error": {"code": code, "message": message}}


def _tool_error(identifier: str | int, *, busy: bool = False) -> dict[str, Any]:
    text = ('{"status":"refused","reason":"native_file_busy",'
            '"message":"File is in use; retry after the other program closes it."}' if busy else
            '{"status":"refused","reason":"native_read_denied"}')
    return _ok(identifier, {
        "isError": True,
        "content": [{"type": "text", "text": text}]
    })


def _params_exact(params: dict[str, Any], *keys: str) -> bool:
    return set(params) == set(keys)


def _sanitized_result(value: object, project: str, relative: str,
                      operation: str, cursor: str | None = None) -> dict[str, Any]:
    """Output validation prevents a buggy native adapter widening tool scope."""
    if not isinstance(value, dict):
        raise ProtocolRefused("invalid_native_output")
    if operation == "list":
        expected = {"status", "project", "relative", "action", "kind", "entries", "truncated"}
        if cursor is not None:
            expected.add("next_cursor")
        if (set(value) != expected
            or value["status"] != "ok" or value["project"] != project
            or value["relative"] != relative
            or value["action"] != "list" or value["kind"] != "directory"
            or type(value["truncated"]) is not bool
            or type(value["entries"]) is not list
            or len(value["entries"]) > native.MAX_LIST_ENTRIES):
            raise ProtocolRefused("invalid_native_list")
        if cursor is not None:
            from device_fabric.native_list_pages import validate_next
            try:
                validate_next(cursor, value["next_cursor"], value["entries"], value["truncated"])
            except ValueError as exc:
                raise ProtocolRefused("invalid_native_list") from exc
        seen = set()
        for entry in value["entries"]:
            if type(entry) is not dict or set(entry) != {"name", "kind"}:
                raise ProtocolRefused("invalid_native_list")
            name = entry["name"]
            if (type(name) is not str or '\\' in name or '/' in name
                or entry["kind"] not in ("file", "directory")
                or name.casefold() in seen):
                raise ProtocolRefused("invalid_native_list")
            try:
                child_relative = relative + '\\' + name if relative else name
                native.build_request(project, child_relative, "stat")
            except native.NativeReadRefused as exc:
                raise ProtocolRefused("invalid_native_list") from exc
            if (entry["kind"] == "file"
                and native.ntpath.splitext(name)[1].lower()
                    not in native.ALLOWED_EXTENSIONS):
                raise ProtocolRefused("invalid_native_list")
            seen.add(name.casefold())
        return value
    base = {"status", "project", "relative", "action", "kind", "size_bytes"}
    expected = base if operation == "stat" else base | {"encoding", "sha256", "data"}
    if (set(value) != expected or value["status"] != "ok"
        or value["project"] != project or value["relative"] != relative
        or value["action"] != operation
        or value["kind"] not in ("file", "directory")):
        raise ProtocolRefused("invalid_native_output")
    size = value["size_bytes"]
    if type(size) is not int or size < 0 or size > 2**53 - 1:
        if not (operation == "stat" and value["kind"] == "directory" and size is None):
            raise ProtocolRefused("invalid_native_size")
    if operation == "read":
        if (value["kind"] != "file" or size > native.MAX_FILE_BYTES
            or value["encoding"] != "base64"
            or not isinstance(value["data"], str)
            or len(value["data"]) > 4 * ((native.MAX_FILE_BYTES + 2) // 3)
            or not isinstance(value["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", value["sha256"])):
            raise ProtocolRefused("invalid_native_content")
        try:
            data = base64.b64decode(value["data"], validate=True)
        except (binascii.Error, ValueError):
            raise ProtocolRefused("invalid_native_content") from None
        if len(data) != size or hashlib.sha256(data).hexdigest() != value["sha256"]:
            raise ProtocolRefused("native_content_integrity_failed")
    return value


def _sanitized_search(value: object, project: str, root: str, mode: str,
                      cursor: str | None = None) -> dict[str, Any]:
    expected = {"status", "project", "relative_root", "mode",
                "matches", "truncated", "entries_scanned", "bytes_scanned"}
    if cursor is not None:
        expected.update(('next_cursor', 'incomplete'))
    if (type(value) is not dict or set(value) != expected
        or value["status"] != "ok" or value["project"] != project
        or value["relative_root"] != root or value["mode"] != mode
        or type(value["truncated"]) is not bool or type(value["matches"]) is not list
        or len(value["matches"]) > search.MAX_MATCHES
        or type(value["entries_scanned"]) is not int or not 0 <= value["entries_scanned"] <= search.MAX_ENTRIES
        or type(value["bytes_scanned"]) is not int or not 0 <= value["bytes_scanned"] <= search.MAX_CONTENT_BYTES):
        raise ProtocolRefused("invalid_native_search")
    if cursor is not None:
        from device_fabric.native_search_pages import parse_search_cursor
        parse_search_cursor(value['next_cursor'])
        if type(value['incomplete']) is not bool or value['truncated'] != bool(value['next_cursor']):
            raise ProtocolRefused('invalid_native_search')
    seen = set()
    for row in value["matches"]:
        if type(row) is not dict or set(row) != ({"path", "kind"} if mode == "names" else {"path", "line"}):
            raise ProtocolRefused("invalid_native_search")
        path = row["path"]
        if (type(path) is not str or (root and not path.casefold().startswith(root.casefold() + "\\"))
            or (mode == "names" and row["kind"] not in ("file", "directory"))
            or (mode == "content" and (type(row["line"]) is not int or row["line"] < 1))):
            raise ProtocolRefused("invalid_native_search")
        try:
            native.build_request(project, path, "stat")
        except native.NativeReadRefused as exc:
            raise ProtocolRefused("invalid_native_search") from exc
        if ((mode == "content" or row["kind"] == "file")
            and native.ntpath.splitext(path)[1].lower() not in native.ALLOWED_EXTENSIONS):
            raise ProtocolRefused("invalid_native_search")
        key = (path.casefold(), row.get("line"))
        if key in seen:
            raise ProtocolRefused("invalid_native_search")
        seen.add(key)
    return value


class McpSession:
    """Connection-local handshake, rate budget and dispatch. No state on disk."""

    def __init__(self):
        self.initialized = False
        self.read_calls = 0

    def handle(self, request: dict[str, Any]) -> dict[str, Any] | None:
        identifier = request.get("id")
        method = request["method"]
        params = request.get("params", {})
        if "id" not in request:
            if method == "notifications/initialized" and self.initialized:
                return None
            # Unknown notifications never invoke read tools or return data.
            return None
        if method == "initialize":
            if self.initialized or not _params_exact(params, "protocolVersion", "capabilities", "clientInfo"):
                return _error(identifier, -32602, "Invalid params")
            if params["protocolVersion"] != PROTOCOL:
                return _error(identifier, -32602, "Unsupported protocol")
            if (not isinstance(params["capabilities"], dict) or
                not isinstance(params["clientInfo"], dict)):
                return _error(identifier, -32602, "Invalid client")
            self.initialized = True
            return _ok(identifier, {"protocolVersion": PROTOCOL,
                                    "capabilities": {"tools": {"listChanged": False}},
                                    "serverInfo": SERVER})
        if not self.initialized:
            return _error(identifier, -32000, "Not initialized")
        if method == "ping":
            return _ok(identifier, {})
        if method == "tools/list":
            if params:
                return _error(identifier, -32602, "Invalid params")
            tools = []
            for tool in TOOLS:
                schema = tool["inputSchema"]
                props = schema["properties"]
                tools.append({**tool, "inputSchema": {**schema, "properties": {
                    **props, "project": {**props["project"], "enum": sorted(native.READ_ROOTS)}}}})
            return _ok(identifier, {"tools": tools})
        if method != "tools/call":
            return _error(identifier, -32601, "Method not found")
        if not _params_exact(params, "name", "arguments"):
            return _error(identifier, -32602, "Invalid params")
        name, args = params["name"], params["arguments"]
        if name not in ("native_file_stat", "native_file_read", "native_file_list", "native_file_search") or not isinstance(args, dict):
            return _tool_error(identifier)
        if name == "native_file_search":
            paged = _params_exact(args, "project", "query", "mode", "relative_root", "cursor")
            if ((not _params_exact(args, "project", "query", "mode", "relative_root") and not paged)
                or not all(type(value) is str for value in args.values())
                or self.read_calls >= MAX_READS):
                return _tool_error(identifier)
            self.read_calls += 1
            try:
                options = {'cursor': args['cursor']} if paged else {}
                result = search.search(args["project"], args["query"], mode=args["mode"],
                                       relative_root=args["relative_root"], **options)
                result = _sanitized_search(result, args["project"], args["relative_root"], args["mode"],
                                           args.get('cursor') if paged else None)
            except (native.NativeReadRefused, ProtocolRefused, OSError, ValueError):
                return _tool_error(identifier)
            return _ok(identifier, {"content": [{"type": "text", "text": json.dumps(
                result, separators=(",", ":"), ensure_ascii=True)}], "isError": False})
        paged = name == "native_file_list" and _params_exact(args, "project", "relative", "cursor")
        if not _params_exact(args, "project", "relative") and not paged:
            return _tool_error(identifier)
        project, relative = args["project"], args["relative"]
        if type(project) is not str or type(relative) is not str:
            return _tool_error(identifier)
        if paged:
            from device_fabric.native_list_pages import parse_cursor
            try:
                parse_cursor(args["cursor"])
            except ValueError:
                return _tool_error(identifier)
        if name == "native_file_list":
            try:
                native.build_request(project, relative, "stat")
            except native.NativeReadRefused:
                return _tool_error(identifier)
        if self.read_calls >= MAX_READS:
            return _tool_error(identifier)
        self.read_calls += 1
        operation = {"native_file_stat": "stat", "native_file_read": "read",
                     "native_file_list": "list"}[name]
        try:
            # Win32 handles are the scope check. No shell/pathlib content
            # fallback and no Windows process execution.
            result = ((native.handle_native_list(project, relative, cursor=args["cursor"])
                       if paged else native.handle_native_list(project, relative))
                      if operation == "list" else
                      native.handle_native_request(project, relative, operation))
            result = _sanitized_result(result, project, relative, operation, args.get("cursor") if paged else None)
        except native.NativeReadRefused as exc:
            return _tool_error(identifier, busy=operation == "read" and str(exc) == "file_busy")
        except (ProtocolRefused, OSError, ValueError):
            return _tool_error(identifier)
        return _ok(identifier, {
            "content": [{"type": "text",
                         "text": json.dumps(result, separators=(",", ":"),
                                            ensure_ascii=True)}],
            "isError": False,
        })


def serve(source: BinaryIO, sink: BinaryIO) -> int:
    """Line-delimited MCP JSON-RPC; no network, logging or filesystem writes."""
    session = McpSession()
    for _ in range(MAX_REQUESTS):
        line = source.readline(MAX_REQUEST_BYTES + 1)
        if not line:
            return 0
        if len(line) > MAX_REQUEST_BYTES or not line.endswith(b"\n"):
            # Do not resynchronize attacker-controlled oversized JSON.
            return 2
        try:
            obj = parse_request(line)
        except ProtocolRefused:
            response = _error(None, -32700, "Invalid request")
        else:
            response = session.handle(obj)
        if response is not None:
            encoded = json.dumps(response, ensure_ascii=True,
                                 separators=(",", ":")).encode("utf-8")
            sink.write(encoded + b"\n")
            sink.flush()
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dormant owner-scoped Win32 MCP stdio")
    parser.add_argument("--serve-stdio", action="store_true",
                        help="Requires separately approved Windows process launch")
    args = parser.parse_args(argv)
    if not args.serve_stdio or os.name != "nt":
        return 2
    return serve(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
