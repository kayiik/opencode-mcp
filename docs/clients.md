# Client integration

Endpoint: `https://<your-host>/mcp` (Streamable HTTP). Authentication is
discovered from the 401 `resource_metadata` challenge / protected-resource
metadata; interactive clients run the OAuth facade flow (DCR + PKCE +
consent), unattended agents use a trusted-issuer token, a machine client,
or a static key.

## ChatGPT

Create a custom connector/app with the MCP URL and OAuth authentication.
ChatGPT registers itself via DCR (its redirect URIs must be in
`OPENCODE_MCP_ALLOWED_CLIENT_REDIRECTS`; the defaults cover
`chatgpt.com/connector_platform_oauth_redirect` and
`chatgpt.com/connector/oauth/*`), sends you through consent + your IdP
sign-in, and receives a short-lived token scoped to what your account is
entitled to. Give ChatGPT the delegation skill text
(`skills/opencode-delegation/SKILL.md`) so it retains `(server, session_id)`
and polls status instead of assuming synchronous replies.

## OpenBot

Point an OpenBot agent's MCP client at the endpoint with a machine
credential (trusted-issuer service account preferred). The agent creates a
session, delegates with return instructions naming its own OpenBot MCP
tools, and either polls `get_status`/`read_messages` or lets the OpenCode
session report back through OpenBot's MCP. No broker or coordinator is
involved; both sides keep their own context.

## OpenCode (session-to-session)

Add this server as a remote MCP server in an OpenCode session's config with
a machine credential. That session can then create/steer sessions on other
registered servers — including, if authorized, its own server. Loopback
redirect patterns in the DCR allowlist also let interactive OpenCode/CLI
clients run the OAuth flow.

## Generic MCP clients

Any Streamable HTTP client works: discovery via PRM, DCR if the client
supports it (redirect must be allowlisted — add your client's redirect
pattern to `OPENCODE_MCP_ALLOWED_CLIENT_REDIRECTS`), PKCE S256, refresh
rotation. Clients that support pre-registered clients or static bearer
tokens can use a machine client / static key instead. Legacy
`Mcp-Session-Id` clients: set `OPENCODE_MCP_LEGACY_SESSION_MODE=1`.
