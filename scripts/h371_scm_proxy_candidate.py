"""Build the SCM variant in memory. Private registration defaults to off."""
from scripts.h454_wss_capacity_patch import patch as capacity_patch
from scripts.h454_wss_personal_status_patch import AFTER, patch


def build(source: bytes) -> bytes:
    base = capacity_patch(patch(source))
    handler = b"(req, res) => nativeStatusResponse(req, res, upstreamPort, allowedPeer)"
    factory = b"export function createProxy({ key, cert, upstreamPort, allowedPeer }) {"
    if any(base.count(fragment) != 1 for fragment in (handler, factory, AFTER, b"upstreamPort: 3000, allowedPeer });")):
        raise ValueError("unexpected_scm_proxy_input")
    return (b"import {ownerWindow} from './h371_scm_route.mjs';\n" + base
            .replace(AFTER, AFTER.replace(b"win-native|", b"win-native|win-scm|"))
            .replace(factory, b"""export function createProxy({
                key, cert, upstreamPort, allowedPeer, registerSCM = false }) {
              let windowSCM = registerSCM === true ? ownerWindow() : null;
              if (registerSCM === 'local-once') {
                process.on('SIGUSR2', () => { if (!windowSCM) windowSCM = ownerWindow(); });
              }""")
            .replace(b"upstreamPort: 3000, allowedPeer });",
                     b"upstreamPort: 3000, allowedPeer, registerSCM: 'local-once' });")
            .replace(handler, b"""(req, res) => windowSCM &&
              (req.url === '/device/start' || req.url === '/device/poll')
              ? windowSCM(req, res, upstreamPort, allowedPeer)
              : nativeStatusResponse(req, res, upstreamPort, allowedPeer)"""))


def build_rearmable(source: bytes) -> bytes:
    """Keep the original build reproducible for historical receipts and rollback."""
    base = build(source)
    old = b"process.on('SIGUSR2', () => { if (!windowSCM) windowSCM = ownerWindow(); });"
    if base.count(old) != 1 or base.count(b"return server;") != 1:
        raise ValueError("unexpected_scm_signal_handler")
    return base.replace(old, b"""let deadline = 0;
                process.on('SIGUSR2', () => {
                  if (performance.now() < deadline) return;
                  windowSCM = ownerWindow();
                  deadline = performance.now() + 300000;
                });""")


def build_hosts(source: bytes) -> bytes:
    """Derive a separate candidate without altering the pinned recovery proxy."""
    import hashlib
    base = build_rearmable(source)
    previous = AFTER.replace(b"win-native|", b"win-native|win-scm|")
    if (hashlib.sha256(base).hexdigest() !=
            "f8257dbe8d72c18652ad1d08652532989bd91ec669cfb648a95634be1ea74d3b"
            or base.count(previous) != 1):
        raise ValueError("unexpected_host_proxy_input")
    pattern = previous.replace(b"/^h454-", b"/^(?:hc2-lin|hc4-win|h454-").replace(b")-", b"))-")
    return base.replace(previous, pattern, 1)
