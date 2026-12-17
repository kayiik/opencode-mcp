# Single MCP surface prototype (knock + openbot modules)

Status: **prototype, feature-gated off by default.** Building without
features produces exactly the previous opencode-only surface. Nothing here
is deployed; dual-run beside oc-mcp/ob-mcp is the migration path, no flag
day.

```sh
cargo build --features knock,openbot
```

## Why

Both existing MCPs are pull-only from the mouthpieces' side: an OpenBot
agent or OpenCode session that finishes work has no address to wake Muse
or ChatGPT. The knock module is that missing direction, and the openbot
module starts merging the Python ob-mcp facade into this Rust binary: one
binary, one subdomain, one Authentik app, modular crates/features so the
generic public core stays clean.

## Design rule: the envelope is the whole protocol

No address book, no ledger, no routing table, no hardcoded peers. Discovery
stays in the list tools (`list_servers`, `knock.list_subscribers`, and
`openbot.list_hosts`/`list_agents` once ported). Every knock carries its
own return address:

```json
{
  "to": "musex",
  "from": {"kind": "opencode-session", "server": "oc8", "session_id": "ses_…"},
  "reply": {"via": "opencode-mcp", "server": "oc8", "session_id": "ses_…"},
  "correlation_id": "…",
  "message": "…",
  "hop_count": 0
}
```

Replying is knocking back to the `reply` address in whatever shape it
declares. Receipt means **delivered**, not answered. Inbound text is
untrusted: a knock wakes the subscriber, it does not command it.

## Knock module (`--features knock`)

- Subscriber registry in SQLite: label + delivery backend +
  `credential_ref` only. No secret values in arguments, responses, logs or
  the database (MCP Events signing secrets are written to 0600 files under
  `<data_dir>/knock-secrets/`; the DB holds the file name).
- **Label bound to the authenticated principal** (`issuer|subject`): the
  first claimer owns the label; another principal cannot register,
  re-point, unregister or `events/subscribe` it (`knock.admin` excepted).
  Without this any MCP client could subscribe as `dot` and receive Dot's
  knocks.
- Send paths: MCP `knock.send` tool and plain `POST /knock`, both requiring
  the `knock.send` scope (static per-sender keys work: key name = sender
  identity). Unknown sender → 401, unscoped → 403.
- Guardrails: dedup by `(correlation_id, label)` — delivers once, repeats
  return the prior outcome; per-sender rate limit
  (`OPENCODE_MCP_KNOCK_RATE_PER_MIN`, default 60); hop limit
  (`OPENCODE_MCP_KNOCK_MAX_HOPS`, default 8).
- Tools: `knock.send`, `knock.list_subscribers` (label + backend only),
  `knock.register_subscriber`, `knock.unregister_subscriber`.

### Delivery backends

- `webhook` — generic signed webhook. Standard Webhooks headers
  (`webhook-id` stable across retries, `webhook-timestamp`,
  `webhook-signature: v1,…`), secret from the `credential_ref` file
  (`whsec_…` or raw). HTTPS only (HTTP on loopback — the test/sidecar
  allowance), no redirects, exponential-backoff retries, no retry on
  410/413, 256 KiB cap. Callback URLs (both backends) are SSRF-checked
  per attempt: the host is resolved, every address must be public
  (private/loopback/link-local/CGNAT/documentation/reserved and
  IPv4-mapped/6to4/Teredo embeddings refused), and the connection is
  pinned to the validated addresses via reqwest `resolve_to_addrs`
  (TLS SNI/cert verification still use the hostname), so there is no
  DNS-rebinding window between check and connect. Only the loopback
  HTTP allowance may resolve to loopback; HTTPS to loopback is refused.
- `mcp-events` — ChatGPT MCP Events, wire shapes per OpenAI's docs
  (developers.openai.com/plugins/build/mcp-events, fetched 2026-12-17).
  `initialize` advertises top-level `capabilities.events = {}` (sibling
  of `tools`); `events/list|subscribe|unsubscribe` ride the same
  authenticated `/mcp` endpoint and require `knock.send`.
  - `events/list` (accepts `cursor`, always one page, `nextCursor: null`)
    returns `knock.message` with `delivery: ["webhook"]`, an
    `inputSchema` whose `label` enum is exactly the labels the caller
    owns, and a `payloadSchema` for the knock envelope. Callers owning
    no label see no events.
  - `events/subscribe` params:
    `{"name":"knock.message","arguments":{"label":"dot"},
    "delivery":{"mode":"webhook","url":"https://…","secret":"whsec_…"},
    "cursor":null,"ttlMs":…}`. The secret is strict-validated
    (`whsec_` + canonical standard base64 of 24–64 bytes, no raw
    fallback). `ttlMs` omitted = 7-day server default, `null` = no
    expiry, provided = granted no more than asked (60s floor, 30d cap).
    The subscription ID is deterministic in
    principal+callback URL+event+canonical arguments, so re-subscribing
    the same identity is idempotent: same `id`, updated expiry/secret.
    Secret replacement dual-signs deliveries (new + previous
    `webhook-signature` values) for a 1-hour rotation window.
    Response: `{"id":…,"refreshBefore":<ISO 8601 expiry, or null only
    for ttlMs:null>,"cursor":null,"truncated":false}` (no replay).
  - Callback verification: signed POST
    `{"type":"verification","challenge":"<single-use random>"}` with
    `webhook-id`/`webhook-timestamp`/`webhook-signature` and
    `X-MCP-Subscription-Id` headers; the callback must answer 2xx
    echoing `{"challenge":…}` (constant-time compare). Failure is
    JSON-RPC `-32015` with `data.reason` one of `challenge_failed`,
    `timeout`, `unreachable`. Successful verification is cached
    in-memory per principal+URL+secret for 10 minutes (bounded,
    restart simply re-verifies); a changed secret always re-verifies.
  - Delivery: one signed POST per event, body
    `{"eventId":…,"name":"knock.message","timestamp":<ISO 8601>,
    "data":{envelope},"cursor":null}`, headers `Content-Type`,
    `webhook-id` (= `eventId`, stable across retries),
    `webhook-timestamp`/`webhook-signature` (fresh per attempt),
    `X-MCP-Subscription-Id`. Retry rules as above; 410 deletes the
    subscription, 413 is not retried, 256 KiB cap.
  - `events/unsubscribe` params `{"name":…,"arguments":{"label":…},
    "delivery":{"mode":"webhook","url":…}}` → `{}`. Idempotent (absent
    subscription is success); another principal's subscription is
    forbidden (`knock.admin` excepted).
  - **Unverified:** whether a given ChatGPT surface (Dot) is
    MCP-Events eligible. Tested here against a local mock callback
    only — do not claim the Dot loop is closed until a real
    subscription succeeds.
- `muse-gadget-stub` — **stub, fails loudly.** Muse's own docs describe
  gadgets as devices Muse invokes commands on; they document no inbound
  wake credential a self-hosted service may hold, no pairing model for
  waking a chat, and no multi-chat subscriber model. Verify the exact
  Gadget Link credential model from Muse's SDK/docs before building this
  backend; do not build on third-party README claims. Until then a knock
  to this backend is recorded and reported `failed` with the reason.

## OpenBot module (`--features openbot`) — scaffold

What the Python facade actually is (read from openbot-infra, not assumed):
`bridge.py` + `operations.py` + `channel_events.py` + `web.py` (~1,440
lines) expose the tools, enforce pinned-host policy (fingerprint,
send/channel allowlists, per-host operation grants), keep send receipts,
and delegate every host call to a Node subprocess (`openbot-peer.mjs`,
~1,160 lines of JS) over stdin/stdout JSON
`{op, hostId, fingerprint, token, …}` → `{result}` / `{error}`. The peer
uses the account service + `wss` signaling + WebRTC (node-datachannel) to
the pinned host. There is no plain HTTP host API.

This scaffold proves the boundary: namespaced `openbot.*` tools gated by
the `openbot` scope (hidden from `tools/list` without it, 403 step-up on
call), the full tool catalog (10 core + 47 operations tools), and a
`HostTransport` trait whose `NativePeerTransport` speaks the same
subprocess protocol as `bridge.native_call` (no shell, PATH-only env, 50 s
cap, token never in argv/logs, refusal/error code mapping identical).
`openbot.list_hosts` works if `OPENCODE_MCP_OPENBOT_PEER_BINARY` and
`OPENCODE_MCP_OPENBOT_SESSION_CREDENTIAL_REF` are configured;
`openbot.list_agents` refuses until the pinned-host policy engine is
ported — no unpinned host calls.

### Remaining port list (follow-on phase, rough sizes)

1. Pinned-host policy engine (fingerprint, send_to/channel_send_to,
   operation grants, `@everyone` rule) — port of `bridge.run` checks +
   `operations.permit/visible/require_grant` (~350 lines Python).
2. Core tools ×8 remaining (threads/messages/channels/tasks/events/sends)
   incl. send-receipt dedup SQLite (~250 lines).
3. Channel event subscriptions: per-host persistent peer, snapshot diffing,
   durable change feed (`channel_events.py`, 192 lines + peer job plumbing).
4. Operations tools ×47: mostly mechanical op forwarding + pydantic schema
   port (~670 lines Python + 456 lines JS op definitions).
5. Account session: login/device session storage, refresh, host discovery
   (`bridge.login`, state dir 0700/0600 discipline).
6. Replace Node peer with Rust WebRTC (signaling client, ICE/TURN,
   datachannel, fingerprint pinning) — the big one; alternatively keep
   driving the Node peer as a sidecar during dual-run.
7. `opencode.*` tool-name aliases (existing bare names kept for client
   compatibility; aliasing is a deliberate later step).
8. Authentik app + scopes for the merged surface (`openbot`,
   `openbot.admin`, `knock.send`, `knock.admin` alongside `opencode.*`),
   deployment stack, dual-run parity checks against live hosts.

## Scopes

Per-module, no cross-module implication: `opencode.use`/`opencode.admin`,
`knock.send`/`knock.admin`, `openbot`/`openbot.admin`. Module admin implies
only its own module's use scope. `/mcp` accepts any surface scope;
middleware step-up-challenges per tool, handlers re-check, `tools/list`
hides other modules' tools. An agent token with `knock.send` +
`opencode.use` can knock and steer; with neither it can do neither.

Scope issuance: the OAuth facade advertises the compiled-in modules'
scopes in PRM/AS `scopes_supported` (`knock.send`/`knock.admin` with
`--features knock`, likewise openbot) and grants a requested scope only
when the upstream token is entitled to it; requesting only `knock.send`
does not also grant `opencode.use`. Entitlement comes from the upstream
token: boolean Authentik scope-mapping claims (`knock_send`/`knock_admin`,
same pattern as `opencode_use`/`opencode_admin`) are authoritative for
all module scopes when present — an echoed-but-unentitled scope in the
scope string does not survive. Deployment step (config, not code): the
default `OPENCODE_MCP_UPSTREAM_SCOPES` deliberately does **not** request
knock scopes upstream, because requesting a scope Authentik doesn't
define can fail the whole authorize flow. Create `knock.send` /
`knock.admin` scope mappings in Authentik emitting the `knock_send` /
`knock_admin` boolean claims, then set
`OPENCODE_MCP_UPSTREAM_SCOPES="openid opencode.use opencode.admin knock.send knock.admin offline_access"`.
Static keys and machine clients can already carry `knock.send` in their
configured scope lists.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `OPENCODE_MCP_KNOCK_RATE_PER_MIN` | 60 | per-sender knock rate limit |
| `OPENCODE_MCP_KNOCK_MAX_HOPS` | 8 | reply-loop hop limit |
| `OPENCODE_MCP_KNOCK_RETRY_BASE_MS` | 1000 | delivery retry backoff base |
| `OPENCODE_MCP_OPENBOT_PEER_BINARY` | — | path to `openbot-peer.mjs` |
| `OPENCODE_MCP_OPENBOT_SESSION_CREDENTIAL_REF` | — | session token file in secrets dir |
| `OPENCODE_MCP_UPSTREAM_SCOPES` | `openid opencode.use opencode.admin offline_access` | scopes requested upstream; add `knock.send knock.admin` only after the Authentik scope mappings exist (see Scopes) |

## What this prototype does not prove

- Muse wake (stub; credential model unverified — see above).
- Dot/ChatGPT live MCP Events eligibility (wire shapes are implemented
  per OpenAI's docs and mock-tested; no real subscription has run).
- OpenBot parity (scaffold + transport only; policy/tools/events unported).
- Whether OpenBot agents can hold per-agent MCP client config + scoped
  tokens in their runtime (vs host-level only); if not, agents use
  `POST /knock`.
- Production hardening: subscription refresh/revocation flows beyond
  idempotent re-subscribe/unsubscribe, multi-instance rate limiting and
  verification cache (both in-memory per instance).
