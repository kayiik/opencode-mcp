# Tool reference

Every session operation takes `server` (registered name) + `session_id`
(native OpenCode id). Admin tools require `opencode.admin`; all others
require `opencode.use`. Admin tools are hidden from `tools/list` for
use-only tokens.

## Registry (admin for mutations)

| Tool | Arguments | Notes |
|---|---|---|
| `list_servers` | — | Names, URLs, enabled, last test. Never credentials. |
| `get_server` | `name` | |
| `add_server` | `name`, `url`, `credential_ref?`, `enabled=true`, `validate=true` | Validates connectivity/auth/version before saving. |
| `update_server` | `name`, `url?`, `credential_ref?`, `enabled?`, `validate=true` | |
| `remove_server` | `name` | Remote sessions/data preserved. |
| `test_server` | `name` | Version, auth, open-server warning. |

## Discovery

| Tool | Arguments | Notes |
|---|---|---|
| `list_models` | `server`, `directory?` | Polls the async catalog up to ~15s; strips `settings`/`headers`/`body`. |
| `list_agents` | `server`, `directory?` | Strips `request`/`system`/`instructions`. |
| `list_projects` | `server` | |
| `list_sessions` | `server`, `limit?`, `search?`, `roots_only?`, `directory?`, `cursor?` | Newest first, `running` overlay. |
| `get_session` | `server`, `session_id` | |

## Execution

| Tool | Arguments | Notes |
|---|---|---|
| `create_session` | `server`, `title?`, `directory?`, `agent?`, `model_id?`+`provider_id?`, `variant?`, `session_id?`, `message?` | Optional first message submitted async. Returns `server`, `session_id`, `status`. |
| `send_message` | `server`, `session_id`, `message`, `delivery?` (`steer`/`queue`), `message_id?`, `resume?` | Returns promptly: `status: "accepted"`, `message_id`. Idempotent per `message_id`. |
| `read_messages` | `server`, `session_id`, `limit?` (1–100, default 20), `cursor?`, `raw?` | Newest first, bounded text projection (tool parts summarized) unless `raw`. |
| `get_status` | `server`, `session_id` | `running`/`waiting`/`completed`/`failed`/`interrupted`/`idle`/`unavailable`, pending count, outcome, cost/tokens. |
| `interrupt_session` | `server`, `session_id` | `interrupted: bool`. |

## Interaction

| Tool | Arguments | Notes |
|---|---|---|
| `list_pending_requests` | `server`, `session_id` | Permission requests ∪ question forms, each tagged `kind`. |
| `respond_to_request` | `server`, `session_id`, `request_id`, `kind?`, `decision?` (`once`/`always`/`reject`), `answer?`, `message?` | Kind inferred from `per_`/`frm_` prefix. |

## Automations (native, experimental upstream)

| Tool | Arguments | Notes |
|---|---|---|
| `list_automations` | `server`, `session_id?`, `directory?` | |
| `create_automation` | `server`, `name`, `trigger`, `action`, `session_id?`, `directory?`, `expires?` | Native trigger/action objects, e.g. trigger `{"type":"at","at":"in 30 minutes"}`, action `{"type":"prompt","prompt":"...","to":{"session":"ses_..."}}`. |
| `update_automation` | `server`, `automation_id`, `patch` | PATCH if supported; else delete+recreate (new id reported). |
| `pause_automation` / `resume_automation` / `delete_automation` | `server`, `automation_id` | |

If a server has automations disabled in its config, upstream returns 403
and the tool surfaces that error. MCP-event-watch automations cannot be
created over plain HTTP upstream and are not exposed.

Errors carry a machine-readable `kind`: `server_unavailable`,
`upstream_auth`, `not_found`, `invalid_params`, `conflict`,
`upstream_error`, `insufficient_scope`.
