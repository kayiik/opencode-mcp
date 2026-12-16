# Security

- **Credentials never transit MCP.** Server passwords live in `0600` files
  in the secrets directory, referenced by name. They are read per request,
  sent only to the registered origin over its configured scheme, never
  logged, and never included in tool responses. Redirects from upstream
  are refused. Model/agent payloads are stripped of credential-bearing
  fields before leaving this service.
- **Token separation.** The MCP access token is never forwarded to OpenCode
  servers (confused-deputy), and upstream IdP tokens are never forwarded to
  clients. Downstream tokens are short-lived (default 300s); refresh tokens
  are stored hashed and rotated on every use.
- **Scope enforcement is server-side** per tool, with admin tools hidden
  from use-only listings. Boolean entitlement claims from the IdP are
  authoritative over the scope string.
- **Registration is admin-only** and validated: URL scheme/host checks,
  embedded credentials rejected, cloud-metadata endpoints blocked,
  credential file must exist, live auth+version probe before saving.
- **DCR is allowlisted.** Only configured redirect patterns can register;
  public clients only, PKCE S256 mandatory, consent always required.
  Auth codes and pending authorizations are single-use and short-lived;
  codes/refresh tokens are stored hashed.
- **Browser hardening:** exact Host allowlist (DNS-rebinding), `Origin`
  denied on `/mcp` by default, bounded request bodies.
- **Untrusted output:** session output is remote text. The server
  instructions tell clients never to treat it as approval; permission
  requests still require an explicit `respond_to_request` from an
  authorized caller.
- **Open servers:** if a registered OpenCode server answers
  unauthenticated, `test_server` warns — OpenCode without a password is
  fully open to anyone who can reach it. Fix that at the server, not here.
- **State:** data directory `0700`, DB and signing key `0600`. Anyone with
  the signing key can mint tokens; anyone with the secrets directory has
  every fleet password. Protect both like production credentials, keep the
  service on loopback behind your TLS proxy, and run it as its own user.
