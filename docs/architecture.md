# Architecture

One Rust binary (Tokio + Axum + the official `rmcp` SDK, Streamable HTTP
transport). State is a single SQLite file (server registry, registered OAuth
clients, pending authorizations, auth codes, refresh tokens). Upstream calls
go through one pooled `reqwest` client; there are no persistent connections
to OpenCode servers and no background tasks — a request to a dead server
times out on its own and never affects healthy servers.

## Request flow

1. MCP client POSTs JSON-RPC to `/mcp` with a Bearer token.
2. Auth middleware validates the token (downstream facade JWT, trusted-issuer
   JWT via JWKS, or static key), requires `opencode.use`, and enforces
   `opencode.admin` for registry-mutating tools with a spec-shaped
   `403 insufficient_scope` step-up challenge. Handlers re-check scopes.
3. The tool handler resolves the registered server, reads its credential
   file from the secrets directory (by `credential_ref`, never from MCP
   arguments), and calls the native OpenCode V2 HTTP API
   (`/api/info`, `/api/session`, `/api/session/:id/prompt`, ...) with HTTP
   Basic auth (username `opencode`). Redirects are never followed, so
   credentials cannot be forwarded to another origin.
4. Responses are bounded and sanitized: model/agent payloads have
   credential-bearing fields stripped, messages are text-projected and
   paginated.

## Status model

`get_status` derives one status from native signals: session in
`/api/session/active` = running; pending permission/form = waiting;
`Session.Info.outcome` = completed/failed/interrupted; otherwise idle.
An unreachable server reports `unavailable` instead of erroring the call.

## Idempotency

OpenCode natively deduplicates client-supplied `ses_...` session ids and
`msg_...` prompt ids. `create_session` and `send_message` accept those ids
(generating a message id when omitted), so retries are safe.

## What this service is not

No participant address book, coordinator, proprietary protocol, agent
identity system, broker, task framework, replicated conversation store,
scheduler, or extra runtime. Multiparty communication works because every
platform keeps its own intelligence and the caller passes return
instructions (e.g. "report back via the OpenBot MCP tool X") in the
assignment text. An OpenCode session can itself consume this MCP server to
talk to a session on another server.

## MCP Events (future)

Native OpenCode events (`GET /api/event` SSE: execution
succeeded/failed/interrupted, `permission.asked`, `form.created`) map to the
MCP Events extension (`io.modelcontextprotocol/events`, SEP-3415). That is
tracked separately and does not block the core release; the status/message
polling model above is the reconciliation path either way, since the native
event stream is volatile by contract.
