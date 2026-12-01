"""Prepare search fixes against the exact, already hardened personal build.

This is an offline byte transformation. The caller must stage and verify a
complete candidate bundle; this module does not install or activate it.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

MANAGER_SHA256 = '14bd3140d7e239d2e84f80d2dbe987cc86755243ca9f59590fb5dad816097f5f'
HANDLERS_SHA256 = '5e703f12469aeb02ad9195f1c2bd430196364946ee7f6daf4348d0c42e775dfc'
PATCHED_MANAGER_SHA256 = '2bd067d7ebe7abc34c0c7195ccdda3df6c5dd6c2608e97eefd5ee39acc01b063'
PATCHED_HANDLERS_SHA256 = 'e958c93c4437ef348c8ec838355e20864a003948e196cec53170f9cd0a2c885e'


def _replace(source: bytes, old: bytes, new: bytes) -> bytes:
    if source.count(old) != 1:
        raise ValueError('personal_search_upgrade_denied')
    return source.replace(old, new, 1)


def patch(manager: bytes, handlers: bytes) -> tuple[bytes, bytes]:
    if (type(manager) is not bytes or type(handlers) is not bytes or
            hashlib.sha256(manager).hexdigest() != MANAGER_SHA256 or
            hashlib.sha256(handlers).hexdigest() != HANDLERS_SHA256):
        raise ValueError('personal_search_upgrade_denied')
    manager = _replace(manager,
        b'            const tailCount = Math.abs(offset);\n            const tailResults = allResults.slice(-tailCount);',
        b'            const tailStart = Math.max(0, allResults.length - Math.abs(offset));\n'
        b'            const tailResults = allResults.slice(tailStart, tailStart + length);\n'
        b'            session.lastReadTime = Date.now();')
    manager = _replace(manager,
        b'                hasMoreResults: false, // Tail always returns what\'s available',
        b'                hasMoreResults: tailStart + tailResults.length < allResults.length,')
    manager = _replace(manager,
        b'        if (!session) {\n            return false;\n        }\n'
        b'        if (!session.process.killed) {\n            session.process.kill(\'SIGTERM\');\n        }\n'
        b'        // Don\'t delete session immediately - let user read final results\n'
        b'        // It will be cleaned up by cleanup process\n        return true;',
        b'        if (!session || session.isComplete || session.process.killed) {\n            return false;\n        }\n'
        b'        const accepted = session.process.kill(\'SIGTERM\');\n'
        b'        if (accepted) {\n            session.isError = true;\n            session.wasIncomplete = true;\n'
        b'            session.error = \'HERMES_SEARCH_CANCELLED: results may be incomplete.\';\n        }\n'
        b'        return accepted;')
    handlers = _replace(handlers,
        b'        const results = searchManager.readSearchResults(parsed.data.sessionId, parsed.data.offset, parsed.data.length);',
        b'        if (!Number.isSafeInteger(parsed.data.offset) || !Number.isSafeInteger(parsed.data.length) ||\n'
        b'            parsed.data.length < 1 || parsed.data.length > 1000) {\n'
        b'            return { isError: true, content: [{ type: "text",\n'
        b'                text: \'HERMES_SEARCH_PAGE_INVALID: offset must be an integer and length must be 1..1000.\' }] };\n'
        b'        }\n'
        b'        const results = searchManager.readSearchResults(parsed.data.sessionId, parsed.data.offset, parsed.data.length);')
    handlers = _replace(handlers, b'Showing last ${results.returnedCount} results',
                        b'Showing ${results.returnedCount} results from the requested tail window')
    handlers = _replace(handlers,
        b'        if (results.isComplete) {\n            output += results.isError',
        b'        if (offset < 0 && results.hasMoreResults) {\n'
        b'            output += `\\nMore results remain in the requested tail window.`;\n        }\n'
        b'        if (results.isComplete) {\n            output += results.isError')
    handlers = _replace(handlers, b'Search session ${parsed.data.sessionId} terminated successfully.',
                        b'Termination requested for search session ${parsed.data.sessionId}.')
    handlers = _replace(handlers,
        b'            return {\n                content: [{\n                        type: "text",\n'
        b'                        text: `Search session ${parsed.data.sessionId} not found or already completed.`',
        b'            return {\n                isError: true,\n                content: [{\n                        type: "text",\n'
        b'                        text: `Search session ${parsed.data.sessionId} not found, already finished, or termination could not be requested.`')
    handlers = _replace(handlers, b'No active searches.', b'No retained search sessions.')
    handlers = _replace(handlers, b'Active Searches (${sessions.length}):', b'Retained Search Sessions (${sessions.length}):')
    if (hashlib.sha256(manager).hexdigest() != PATCHED_MANAGER_SHA256 or
            hashlib.sha256(handlers).hexdigest() != PATCHED_HANDLERS_SHA256):
        raise ValueError('personal_search_upgrade_denied')
    return manager, handlers


def stage(manager: Path, handlers: Path, output: Path) -> None:
    """Write new files to a new directory; never replace the inputs."""
    if (not all(isinstance(item, Path) and item.is_absolute() for item in (manager, handlers, output)) or
            any(item.is_symlink() or not item.is_file() or item.stat().st_size > 1024 * 1024
                for item in (manager, handlers))):
        raise ValueError('personal_search_upgrade_denied')
    upgraded = patch(manager.read_bytes(), handlers.read_bytes())
    output.mkdir(mode=0o700)
    for name, data in zip(('search-manager.js', 'search-handlers.js'), upgraded):
        with (output / name).open('xb') as stream:
            stream.write(data)


def main() -> None:
    parser = argparse.ArgumentParser(description='Stage the exact pinned personal-search upgrade offline')
    parser.add_argument('--manager', required=True, type=Path)
    parser.add_argument('--handlers', required=True, type=Path)
    parser.add_argument('--output-dir', required=True, type=Path)
    args = parser.parse_args()
    stage(args.manager, args.handlers, args.output_dir)
    print('H1063_PERSONAL_SEARCH_PAIR_STAGED_NOT_INSTALLED')


if __name__ == '__main__':
    main()
