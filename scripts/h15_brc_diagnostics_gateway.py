"""#1134. Add the disabled owner grant to the disposable H-15 candidate only."""
import argparse
from hashlib import sha256
from pathlib import Path

from scripts.h15_remote_commander_candidate_audit import UPSTREAM_SHA, AuditError, evaluate, safe_read

PREFIX = "packages/relay/src/"
TARGET = PREFIX + "hermes-diagnostics.ts"
TEMPLATE = "deploy/h15/hermes-diagnostics.template.ts"
# LF-normalized input immediately after the #455 patch, before the CSRF patch.
INPUTS = {
    "app.ts": "b241220f2d234d46813553f7a74911ca981ddc3fcab23f931a8bc045f0223c36",
    "auth/provider.ts": "eff6732fd0193cacfb0050208e572f4c8f5fdec4d159de620a00e5fc0e2c7df5",
    "mcp/server.ts": "7a5e50f6371fe604bb80cd358032e462f6622f68679ebac77981c6e2da4bb33d",
    "pages/html.ts": "fe146b407337a48ac0059b598e14099a507d8ef3ffa26c258516d191fafa7dca",
}


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise AuditError("diagnostics_marker_drift")
    return source.replace(old, new)


def patch_app(source):
    source = ("import { DIAGNOSTICS, diagnosticServer, mcpHandlers, paired } "
              "from './hermes-diagnostics.js';\n" + source)
    source = replace_once(source, "  const oauthMetadata = {", """  const advertised = paired(admin.id, cfg.publicUrl) ? [...SCOPES, DIAGNOSTICS] : SCOPES;
  const oauthMetadata = {""")
    source = source.replace("scopes_supported: SCOPES,", "scopes_supported: advertised,")
    source = replace_once(source, "scopesSupported: SCOPES,", "scopesSupported: advertised,")
    source = replace_once(source, "app.all('/mcp', bearer, express.json({ limit: '32mb' }),",
                          "app.all('/mcp', ...mcpHandlers(store, cfg, provider, bearer),")
    return replace_once(source, "const server = createMcpServer(hub,", """const server = auth.scopes.includes(DIAGNOSTICS)
      ? diagnosticServer(store, cfg, auth)
      : createMcpServer(hub,""")


def patch_host_profiles(source):
    """Add the two host identities only after verifying the complete #455 input.

    Keep the historical #454 patches reproducible. Change registration and
    revocation together, before writing any file or enabling the new routes.
    """
    if "hc2-lin-" in source or "hc4-win-" in source:
        raise AuditError("host_profiles_already_present")
    profiles = """      { name: 'HC-2 Hermes VPS host', platform: 'linux',
        id: /^hc2-lin-[0-9a-f]{32}$/ },
      { name: 'HC-4 Windows host', platform: 'win32',
        id: /^hc4-win-[0-9a-f]{32}$/ },"""
    for marker in ("    const nativeProfile = [", "    const profiles = ["):
        source = replace_once(source, marker, marker + "\n" + profiles)
    reserved = "    const nativeReserved = !!nativeProfile"
    return replace_once(source, reserved, reserved + """
      || /^(?:hc2-|hc4-)/.test(row.device_id ?? '')
      || (typeof device_id === 'string' && /^(?:hc2-|hc4-)/.test(device_id))
      || name?.startsWith('HC-2 ') || name?.startsWith('HC-4 ')""")


def patch_oauth(source):
    source = "import { DIAGNOSTICS, validGrant } from '../hermes-diagnostics.js';\n" + source
    source = replace_once(source, "renderConsent(res, pendingId, client, params.scopes",
                          "renderConsent(res, pendingId, { ...client, redirect_uris: [params.redirectUri] }, params.scopes")
    source = replace_once(source, "    const pendingId = randomToken(16);", """    if (!validGrant(this.deps.issuer, client.client_id, params.scopes ?? SCOPES, params.resource?.href))
      throw new InvalidRequestError('invalid diagnostics grant');
    const pendingId = randomToken(16);""")
    source = replace_once(source, "    return this.mint(client.client_id, row.user_id, row.scopes.split(' '),",
                          """    if (!validGrant(this.deps.issuer, row.client_id, row.scopes.split(' '), row.resource, row.user_id, row.expires_at - AUTH_CODE_TTL_MS))
      throw new InvalidGrantError('invalid diagnostics grant');
    return this.mint(client.client_id, row.user_id, row.scopes.split(' '),""")
    source = replace_once(source, "    this.deps.store.revokeToken(refreshToken);", """    if (!validGrant(this.deps.issuer, row.client_id, row.scopes.split(' '), row.resource, row.user_id, row.created_at))
      throw new InvalidGrantError('invalid diagnostics grant');
    this.deps.store.revokeToken(refreshToken);""")
    source = replace_once(source, "    if (row && row.client_id === client.client_id) this.deps.store.revokeToken(request.token);",
                          """    if (!row || row.client_id !== client.client_id) return;
    if (row.scopes === DIAGNOSTICS) {
      // Explicit revocation closes this diagnostic grant, not unrelated tools or another client.
      this.deps.store.db.prepare('UPDATE tokens SET revoked = 1 WHERE user_id = ? AND client_id = ? AND scopes = ?')
        .run(row.user_id, row.client_id, DIAGNOSTICS);
    } else this.deps.store.revokeToken(request.token);""")
    return replace_once(source, "    const access = ", """    if (!validGrant(this.deps.issuer, clientId, scopes, resource, userId))
      throw new InvalidGrantError('invalid diagnostics grant');
    const access = """)


def patch_server(source):
    return replace_once(source, "    const { name, arguments: args } = req.params;", """    const { name, arguments: args } = req.params;
    if (name === 'hermes_diagnostics') throw new Error('access_denied');""")


def patch_consent(source):
    original = "wants to control your paired devices through this relay."
    return replace_once(source, original,
                        "${scopes.length === 1 && scopes[0] === 'hermes:diagnostics:read' "
                        "? 'requests read-only access to the Hermes diagnostics summary.' "
                        ": '" + original + "'}")


def apply(root: Path, *, sha: str = UPSTREAM_SHA):
    evaluate(root, sha=sha)
    target = root / TARGET
    if target.is_symlink() or target.exists():
        raise AuditError("diagnostics_target_exists")
    template = safe_read(Path(__file__).resolve().parents[1], TEMPLATE)
    changes = {}
    for name, patch in (("app.ts", patch_app), ("auth/provider.ts", patch_oauth),
                        ("mcp/server.ts", patch_server), ("pages/html.ts", patch_consent)):
        text = safe_read(root, PREFIX + name)
        if sha256(text.encode()).hexdigest() != INPUTS[name]:
            raise AuditError("diagnostics_input_drift")
        changes[root / PREFIX / name] = patch(text)
    app = root / PREFIX / "app.ts"
    changes[app] = patch_host_profiles(changes[app])
    with target.open("x", encoding="utf-8", newline="\n") as out:
        out.write(template)
    for path, content in changes.items():
        path.write_text(content, encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", required=True, type=Path)
    args = parser.parse_args()
    try:
        apply(args.source_dir)
    except (AuditError, OSError) as exc:
        print("H1134_REFUSED=" + (str(exc) if isinstance(exc, AuditError) else type(exc).__name__))
        return 2
    print("H1134_DIAGNOSTICS=SOURCE_ONLY")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
