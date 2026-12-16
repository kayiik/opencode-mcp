# OAuth & identity providers

This service is an OAuth 2.1 **resource server**, plus an **authorization
facade** in front of an upstream identity provider (the pattern proven by
the OpenBot MCP's FastMCP `OAuthProxy`, reimplemented in Rust because rmcp
has no equivalent).

Why a facade? MCP clients such as ChatGPT need dynamic client registration
and their own redirect URIs. Authentik cannot do anonymous DCR, CIMD, or
RFC 8707 resource audiences, and its provider is best locked to one strict
callback. So:

- Downstream (to MCP clients): this service serves protected-resource
  metadata (`/.well-known/oauth-protected-resource/mcp` and the root
  fallback), authorization-server metadata, DCR at `/register` (redirect
  allowlist enforced), `/authorize` with a consent page, `/token`
  (authorization code + PKCE S256, refresh rotation, `client_credentials`
  for provisioned machine clients), and `/revoke`.
- Upstream (to the IdP): one dedicated public PKCE client with a single
  strict redirect URI, `$BASE_URL/auth/callback`. The facade forwards PKCE,
  exchanges the code, and validates the upstream JWT against the IdP JWKS
  (issuer exact, audience = the dedicated client id or the resource URL,
  expiry, ID-token shapes rejected).
- Downstream access tokens are short-lived JWTs issued by this service
  (audience = resource URL). The upstream token is never forwarded anywhere,
  and the MCP token is never sent to OpenCode servers.

## Scopes and entitlement claims

Two scopes: `opencode.use` (operate sessions) and `opencode.admin`
(registry management; implies use). The 401 challenge requests only
`opencode.use`; admin tools return `403 insufficient_scope` for step-up.

With Authentik, create scope mappings named `opencode.use` and
`opencode.admin` whose expressions emit boolean claims `opencode_use` /
`opencode_admin` from group membership. **When those claims are present
they are authoritative** — the scope string alone may merely echo what was
requested, so it never grants admin by itself. With a generic IdP that
issues real scope grants and no such claims, the `scope`/`scp` claim is
used. Either way, enforcement is server-side per tool.

## Machine-to-machine

Three supported shapes, in order of preference:

1. **Trusted issuer JWTs**: a confidential IdP provider (e.g. Authentik
   client-credentials with per-agent service accounts) listed in
   `OPENCODE_MCP_TRUSTED_ISSUERS`. Per-agent `sub`, revocable at the IdP.
2. **Provisioned machine clients**: `machine-clients.json` in the secrets
   directory (`client_id`, `secret_sha256`, `scopes`); agents use the
   `client_credentials` grant at `/token`. Requested scopes are intersected
   with the client's allowed scopes.
3. **Static bearer keys**: `static-keys.json` (`name`, `key_sha256`,
   `scopes`) for local/unattended use. Hash keys with
   `printf %s "$KEY" | sha256sum`.

## Authentik provisioning checklist

- Dedicated application/provider slug (e.g. `opencode-mcp`), public client,
  authorization-code + refresh grants, PKCE, explicit consent flow.
- Single strict redirect URI: `https://oc-mcp.example.com/auth/callback`.
- RSA signing key selected on the provider (otherwise JWKS is empty and
  validation is impossible).
- Scope mappings `opencode.use` / `opencode.admin` emitting the boolean
  claims from group membership; application policy bindings limited to the
  intended groups. Include `openid` and `offline_access` mappings.
- Do **not** enable Authentik DCR for this provider, and do not reuse the
  provider for any other application (audience = client id must stay
  dedicated to this resource server).

Verify with a real token before go-live: issuer string (trailing slash),
`aud`, `scope`, and the two boolean claims.
