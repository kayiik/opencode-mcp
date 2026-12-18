# Single MCP surface prototype (knock + openbot + muse modules)

Status: **prototype, feature-gated off by default.** Building without
features produces exactly the previous opencode-only surface. Nothing here
is deployed. Migration is an **in-place upgrade of an existing MCP**
(Abdul, 2026-12-16): its Authentik app and subdomain stand, no third
Authentik app/config and not necessarily a third subdomain; the other
surface retires after parity. See Migration below.

```sh
cargo build --features knock,openbot,muse
```

Wake verification (Muse gadget credential, approval answering, Dot MCP
Events eligibility), the credential-custody design, and the live-test
runbooks live in [wake-verification.md](wake-verification.md).

## Why

Both existing MCPs are pull-only from the mouthpieces' side: an OpenBot
agent or OpenCode session that finishes work has no address to wake Muse
or ChatGPT. The knock module is that missing direction, and the openbot
module starts merging the Python ob-mcp facade into this Rust binary: one
binary on an **existing** subdomain behind an **existing** Authentik app
(no third config — the only users are Abdul, ChatGPT/Dot, and MuseX),
modular crates/features so the generic public core stays clean.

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
- `mcp-events` — the generic MCP Events surface of this server
  (Abdul's correction, 2026-12-16: the MCP is to have the MCP Events
  type thing, not exactly for Dot to subscribe to knock). Wire
  shapes per OpenAI's docs
  (developers.openai.com/plugins/build/mcp-events, fetched 2026-12-17).
  `initialize` advertises top-level `capabilities.events = {}` (sibling
  of `tools`); `events/list|subscribe|unsubscribe` ride the same
  authenticated `/mcp` endpoint. Event types are registered catalog
  entries (`event_catalog()` in `src/knock.rs`: name, description,
  required scope, ownership rule, filter argument, input/payload
  schemas) sharing one challenge/signing/retry machinery;
  `knock.message` — filtered by subscriber label, label bound to the
  authenticated principal, scope `knock.send` — is merely the first
  and sole v1 entry, and Dot subscribing to it is the first live
  proof of the surface, not a Dot- or knock-specific mechanism.
  Candidate future types (design, not built): muse reply /
  approval-state events, opencode session events, openbot channel
  events — each a catalog entry plus its producer, reusing the same
  registry and ownership/scope rules.
  - `events/list` (accepts `cursor`, always one page, `nextCursor: null`)
    returns the catalog filtered per type: a caller sees a type only
    if it holds that type's required scope and (label-owned types)
    owns a label to select by. For `knock.message` that is
    `delivery: ["webhook"]`, an `inputSchema` whose `label` enum is
    exactly the labels the caller owns, and a `payloadSchema` for the
    knock envelope. Callers owning no label see no events; callers
    holding no catalog event scope are refused
    (`insufficient_scope`), as before the catalog refactor.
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
- `muse-gadget-stub` — **stub, fails loudly.** The Gadget credential
  model is verified (SDK token `mgst_…` from gadgets.muse.ai + BLE
  pairing — Settings → Devices → Developer mode → Allow community
  devices, tap Allow — yields a device refresh/access token pair;
  account-wide, no per-chat grant; see
  [wake-verification.md](wake-verification.md)). The stub reason is
  therefore no longer "unverified": speaking to Muse requires a Noise
  XX + Link protocol client in Rust (fancy, not built), and
  pairing/credential custody is Abdul's decision. Until both exist, a
  knock to this backend is recorded and reported `failed` with that
  reason. The browser-mint via private auth API must be avoided; BLE
  pairing + transfer is the sanctioned-shaped path.

## Muse module (`--features muse`) — labelled stubs

Separate feature from `knock`, so this surface compiles in without the
knock delivery surface and vice versa. Final tool/scope surface, stub
backends (full rationale, custody design and runbooks in
[wake-verification.md](wake-verification.md)):

- `muse.chat` / `muse.events` (scope `muse.chat`, agent subscribers):
  validate params (`message`, optional `session_id`, optional image
  ≤ 2 MiB), audit-log, then fail loudly with a labelled stub error
  (`stub_not_implemented`). A real backend needs the unbuilt Noise XX +
  Link client plus Abdul's pairing/custody decision; nothing is sent
  or subscribed.
- `approvals.answer` (scope `approvals.answer`, **Abdul's authenticated
  client only**): `approval_id` + `decision` (`allow_once|deny`;
  `allow_always` always rejected). Backend unverified — evidence points
  no (SDK surfaces `needs_approval` state only; decision in the Muse
  app) — so it fails loudly (`stub_unverified`) and applies nothing.
  The scope is never in a default/agent set, never implied by any
  admin, stripped from static keys/machine clients without an explicit
  `"approvals_answer": true` opt-in, and granted by the facade only on
  explicit request + upstream entitlement. Hidden from `tools/list`
  without the scope; denied attempts return 403.
- Audit: every attempt (including scope-denied, invalid and
  `allow_always`-rejected) writes a `muse_audit_log` SQLite row — who,
  when, tool, outcome, session/approval id, decision, message
  hash+length, never message text or secrets. Audit-or-fail: if the
  row cannot be written, the call fails.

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
   driving the Node peer as a sidecar during the transition.
7. `opencode.*` tool-name aliases (existing bare names kept for client
   compatibility; aliasing is a deliberate later step).
8. Scope mappings for the merged surface added to the **existing**
   Authentik app (`openbot`, `openbot.admin`, `knock.send`,
   `knock.admin`, `muse.chat`, `approvals.answer` alongside
   `opencode.*` — no new app), in-place deployment of the merged
   build on the existing endpoint, parity checks against live hosts,
   then retire the other surface.

## Migration: upgrade an existing MCP in place (Abdul, 2026-12-16)

When merge time comes, update an existing MCP **in place** so its
Authentik app stands. Do **not** create a third Authentik app/config,
and not necessarily a third subdomain, for the merged surface — the
only users are Abdul, ChatGPT/Dot, and MuseX, so there is no audience
that needs a parallel surface kept pristine.

- The merged build deploys onto an existing endpoint (same subdomain,
  same Authentik app/provider, same client registrations). Streamable
  MCP clients pick up the new namespaced tools and the `events`
  capability on rescan; nobody re-registers a connector.
- New scopes are scope mappings added to that existing Authentik app
  (e.g. `knock.send` → `knock_send` boolean claim), then requested
  upstream via `OPENCODE_MCP_UPSTREAM_SCOPES` — config on the standing
  app, not a new one.
- Parity is proven against the live hosts on the upgraded endpoint;
  the other surface (the Python ob-mcp facade) retires after parity.
  No third config at any point, and no flag day for clients: the
  endpoint they already use simply grows modules.
- Same logic for the Dot live test (see wake-verification.md):
  prefer upgrading the existing ChatGPT-connected MCP endpoint in
  place, once Abdul approves deploying the merged/prototype build
  there, over a tunnel + new plugin. Dot already has access to
  Abdul's ChatGPT MCPs; what remains is events registration — Dot
  registers label `dot` under her principal and subscribes to
  `knock.message` after rescan. The tunnel path remains only a
  disposable fallback.

### End state: retire the other surfaces (Abdul, 2026-12-16)

Once the merged surface is deployed in place and parity is proven,
the end state is **one** MCP surface everywhere — not two endpoints
kept alive out of habit. Retirement checklist, in this order
(nothing is retired now; this is the recorded end state):

1. **Parity proof** on the survivor endpoint against the live hosts:
   every tool/event the retired surfaces served answers equivalently
   through the merged surface, scopes and ownership rules included.
2. **Clients re-registered/rescanned on the survivor:** MuseX's
   connector and Dot's ChatGPT plugin point at the survivor and see
   the full namespaced tool set + `events` capability after rescan;
   Dot's `knock.message` subscription (label `dot`) lives on the
   survivor.
3. **Infra retirement** of the other MCP surfaces: stacks removed,
   DNS/Apache/TLS for retired hosts removed, Authentik apps for
   retired surfaces removed. The survivor's subdomain and Authentik
   app — the ones that stood through the in-place upgrade — remain
   the only ones.
4. **Connector/plugin de-registration:** in Muse, de-register the
   redundant connector — one of `custom.opencode-mcp` /
   `custom.openbot-mcp` goes, the survivor is re-pointed/renamed as
   the single surface. In ChatGPT, de-register the redundant MCP
   plugins on Dot's side; she keeps one.
5. **Verify no client still calls retired hosts:** check survivor
   and edge/Authentik logs for traffic to retired hostnames and
   retired client registrations; only then is retirement done.

## Scopes

Per-module, no cross-module implication: `opencode.use`/`opencode.admin`,
`knock.send`/`knock.admin`, `openbot`/`openbot.admin`, `muse.chat`,
`approvals.answer`. Module admin implies only its own module's use scope;
no admin implies `muse.chat` or `approvals.answer`. `/mcp` accepts any
surface scope; middleware step-up-challenges per tool, handlers re-check,
`tools/list` hides other modules' tools. An agent token with `knock.send`
+ `opencode.use` can knock and steer; with neither it can do neither. An
agent token with `knock.send` + `muse.chat` still cannot call
`approvals.answer` (403, hidden, audit-logged) — that scope belongs to
Abdul's authenticated client alone.

Scope issuance: the OAuth facade advertises the compiled-in modules'
scopes in PRM/AS `scopes_supported` (`knock.send`/`knock.admin` with
`--features knock`, likewise openbot, `muse.chat`/`approvals.answer`
with `--features muse`) and grants a requested scope only when the
upstream token is entitled to it; requesting only `knock.send` does not
also grant `opencode.use`, and `approvals.answer` is never granted by
omission — Abdul's client must request it explicitly (same rule for
`client_credentials`). Entitlement comes from the upstream token:
boolean Authentik scope-mapping claims (`knock_send`/`knock_admin`,
`muse_chat`/`approvals_answer`, same pattern as
`opencode_use`/`opencode_admin`) are authoritative for all module scopes
when present — an echoed-but-unentitled scope in the scope string does
not survive. Deployment step (config, not code): the default
`OPENCODE_MCP_UPSTREAM_SCOPES` deliberately does **not** request
knock/muse scopes upstream, because requesting a scope Authentik doesn't
define can fail the whole authorize flow. Create the scope mappings in
Authentik first (`approvals.answer` → `approvals_answer` mapped only for
Abdul's own client/group), then extend
`OPENCODE_MCP_UPSTREAM_SCOPES` accordingly, e.g.
`"openid opencode.use opencode.admin knock.send knock.admin muse.chat approvals.answer offline_access"`.
Static keys and machine clients can carry `knock.send`/`muse.chat` in
their configured scope lists; `approvals.answer` there additionally
requires the explicit `"approvals_answer": true` opt-in on that entry
(agent entries must never set it). Operator checklist:
[wake-verification.md](wake-verification.md).

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `OPENCODE_MCP_KNOCK_RATE_PER_MIN` | 60 | per-sender knock rate limit |
| `OPENCODE_MCP_KNOCK_MAX_HOPS` | 8 | reply-loop hop limit |
| `OPENCODE_MCP_KNOCK_RETRY_BASE_MS` | 1000 | delivery retry backoff base |
| `OPENCODE_MCP_OPENBOT_PEER_BINARY` | — | path to `openbot-peer.mjs` |
| `OPENCODE_MCP_OPENBOT_SESSION_CREDENTIAL_REF` | — | session token file in secrets dir |
| `OPENCODE_MCP_OPENBOT_POLICY_PATH` | — | pinned-host policy JSON (private file, 0600); phase-1 port, issue #14 |
| `OPENCODE_MCP_UPSTREAM_SCOPES` | `openid opencode.use opencode.admin offline_access` | scopes requested upstream; add `knock.send knock.admin muse.chat approvals.answer` only after the Authentik scope mappings exist (see Scopes) |

## What this prototype does not prove

- Muse wake (stub; credential model verified, Noise XX + Link client
  not built and pairing/custody undecided — see
  [wake-verification.md](wake-verification.md)).
- Approval answering (stub; unverified, evidence points no — disposable
  pairing test in wake-verification.md settles it).
- Dot/ChatGPT live MCP Events eligibility (wire shapes are implemented
  per OpenAI's docs and mock-tested; no real subscription has run —
  live runbook in wake-verification.md).
- OpenBot parity (scaffold + transport only; policy/tools/events unported).
- Whether OpenBot agents can hold per-agent MCP client config + scoped
  tokens in their runtime (vs host-level only); if not, agents use
  `POST /knock`.
- Production hardening: subscription refresh/revocation flows beyond
  idempotent re-subscribe/unsubscribe, multi-instance rate limiting and
  verification cache (both in-memory per instance).
