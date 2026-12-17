//! OpenBot module scaffold (feature `openbot`): module boundary, namespaced
//! tool names, per-module scope, and the host transport boundary.
//!
//! What the Python facade actually is (read from openbot-infra/mcp, not
//! assumed): `bridge.py` (440 lines) + `operations.py` (668) +
//! `channel_events.py` (192) + `web.py` (143) expose MCP tools, enforce a
//! pinned-host policy (fingerprint, send_to / channel_send_to allowlists,
//! per-host operation grants), keep send receipts in SQLite, and delegate
//! every host call to a Node subprocess (`openbot-peer.mjs`, built from
//! peer.mjs/native.mjs/channels.mjs/operations.mjs/automation.mjs, ~1,160
//! lines) over stdin/stdout JSON: `{op, hostId, fingerprint, token, ...}` →
//! `{result}` or `{error}`. The Node peer talks to the account service
//! (ob-api), signaling (wss ob-signal) and negotiates WebRTC
//! (node-datachannel) with the pinned host. There is no plain HTTP host API
//! to port against.
//!
//! So a full Rust parity port is: account session/login, signaling client,
//! WebRTC datachannel peer with fingerprint pinning, policy engine, channel
//! event subscriptions, and ~45 tools. The boundary is namespaced
//! `openbot.*` tools gated by the `openbot` scope, and a `HostTransport`
//! whose one implementation speaks the same subprocess JSON protocol as
//! `bridge.native_call` — so the existing Node peer can be driven from Rust
//! during dual-run, and replaced later without touching the tool layer.
//!
//! Phase 1 (issue #14): the pinned-host policy engine (`Policy`, `permit`,
//! `visible`, `require_grant`, and the pre-transport half of `Bridge.run`)
//! and the core read tools it unblocks are ported below with unit tests
//! mirroring the facade's own grant/receipt test matrices. The WebRTC peer
//! stays a sidecar (decision note in issue #14): the Node peer is driven
//! through `NativePeerTransport`, not reimplemented.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};

/// Live ob-mcp tools today (bridge.make_server), namespaced for the single
/// surface. `openbot.list_agents` vs the existing bare `list_agents`
/// (OpenCode) is exactly the collision namespacing exists for.
pub const CORE_TOOLS: &[&str] = &[
    "openbot.list_hosts",
    "openbot.list_agents",
    "openbot.list_threads",
    "openbot.read_messages",
    "openbot.list_channels",
    "openbot.read_channel",
    "openbot.list_channel_tasks",
    "openbot.read_channel_events",
    "openbot.send_channel_message",
    "openbot.send_message",
];

/// Grant-gated operations tools (operations.TOOLS = READS | WRITES), visible
/// per host policy in the Python facade. Port list, not yet implemented.
pub const OPERATIONS_TOOLS: &[&str] = &[
    "openbot.get_host_status",
    "openbot.list_agent_activity",
    "openbot.get_agent_profile",
    "openbot.list_models",
    "openbot.get_usage",
    "openbot.list_agent_skills",
    "openbot.list_attention",
    "openbot.list_pending_questions",
    "openbot.list_agent_waits",
    "openbot.list_queue",
    "openbot.list_archived_threads",
    "openbot.read_message_page",
    "openbot.list_routines",
    "openbot.read_routine",
    "openbot.list_routine_runs",
    "openbot.list_webhook_activity",
    "openbot.list_workflows",
    "openbot.read_workflow",
    "openbot.list_workflow_runs",
    "openbot.read_workflow_run",
    "openbot.read_pending_approval",
    "openbot.read_agent_instructions",
    "openbot.respond_to_approval",
    "openbot.answer_question",
    "openbot.update_agent_instructions",
    "openbot.update_agent_profile",
    "openbot.cancel_wait",
    "openbot.start_thread",
    "openbot.control_thread",
    "openbot.rename_thread",
    "openbot.control_turn",
    "openbot.control_queued_message",
    "openbot.reorder_queue",
    "openbot.control_channel_task",
    "openbot.update_channel",
    "openbot.set_channel_archived",
    "openbot.set_workflow_paused",
    "openbot.start_workflow",
    "openbot.stop_workflow_run",
    "openbot.retry_workflow_step",
    "openbot.decide_workflow_step",
    "openbot.create_routine",
    "openbot.update_routine",
    "openbot.test_routine",
    "openbot.delete_routine",
    "openbot.create_agent",
    "openbot.create_channel",
    "openbot.broadcast_channel_message",
];

/// Preflight refusal codes (bridge.REFUSALS): raised before any remote
/// mutation, safe to surface as-is.
fn refusal_message(code: &str) -> Option<&'static str> {
    Some(match code {
        "unsupported" => "The pinned peer did not negotiate the required capability.",
        "stale_review" => {
            "The reviewed state changed or the exact target is missing. Read it again."
        }
        "scope_denied" => {
            "Target or input is outside the grant. Inspect the exact target and host policy."
        }
        "manual_required" => "This request needs review in OpenBot. No response was submitted.",
        _ => return None,
    })
}

/// Other peer error codes (bridge.ERRORS): the call may or may not have
/// landed; never retry a write on these with a fresh request id.
fn error_message(code: &str) -> Option<&'static str> {
    Some(match code {
        "host_mismatch" => {
            "Host absent or its public key changed. Check the device before updating the pin."
        }
        "cursor_missing" => {
            "Message is outside the current snapshot. Inspect recent history before proceeding."
        }
        "write_denied" => {
            "The room is archived, the recipient is not a member, or the send was refused."
        }
        "wrong_agent" => "OpenBot returned the wrong agent.",
        "connect_failed" => "Peer connection failed. Check host availability and Signal.",
        "unexpected_signal" => "Signal endpoint did not match the private stack.",
        "threads_unsupported" => "This server cannot negotiate threads.",
        "incompatible" => "Host and client need compatible releases.",
        "request_failed" => "OpenBot refused or failed the request.",
        "invalid_response" => "OpenBot returned an incompatible response.",
        _ => return None,
    })
}

#[derive(Debug)]
pub enum OpenBotError {
    NotConfigured(String),
    Refused(String),
    Unavailable(String),
}

impl std::fmt::Display for OpenBotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenBotError::NotConfigured(m) => write!(f, "openbot module not configured: {m}"),
            OpenBotError::Refused(m) => write!(f, "{m}"),
            OpenBotError::Unavailable(m) => write!(f, "openbot adapter unavailable: {m}"),
        }
    }
}
impl std::error::Error for OpenBotError {}

impl OpenBotError {
    pub fn kind(&self) -> &'static str {
        match self {
            OpenBotError::NotConfigured(_) => "not_configured",
            OpenBotError::Refused(_) => "refused",
            OpenBotError::Unavailable(_) => "unavailable",
        }
    }
}

/// One host call: query JSON in, result JSON out. The tool layer depends on
/// this trait only; the WebRTC peer can replace the subprocess later.
pub trait HostTransport: Send + Sync {
    fn call<'a>(
        &'a self,
        query: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>>;
}

/// Drives the existing Node peer exactly as `bridge.native_call` does: no
/// shell, no inherited cloud credentials (PATH only), query on stdin, one
/// JSON answer on stdout, 50s cap, token never in argv or logs.
pub struct NativePeerTransport {
    pub binary: PathBuf,
    pub timeout: Duration,
}

impl NativePeerTransport {
    pub fn new(binary: PathBuf) -> Self {
        NativePeerTransport {
            binary,
            timeout: Duration::from_secs(50),
        }
    }
}

/// Decode a peer answer `{result}` / `{error}` the way bridge.decode_answer
/// does. Pure, so it is unit-testable without a peer.
pub fn decode_answer(answer: &Value) -> Result<Value, OpenBotError> {
    if let Some(result) = answer.get("result") {
        return Ok(result.clone());
    }
    let code = answer
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if let Some(message) = refusal_message(code) {
        return Err(OpenBotError::Refused(message.into()));
    }
    match error_message(code) {
        Some(message) => Err(OpenBotError::Unavailable(message.into())),
        None => Err(OpenBotError::Unavailable(
            "Remote call failed. Check login and connectivity.".into(),
        )),
    }
}

/// Id pattern from operations.py: `^[A-Za-z0-9_-][A-Za-z0-9._:@-]{0,127}$`.
fn is_valid_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_' || bytes[0] == b'-';
    first_ok
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
}

/// Digest pattern from operations.py: `^[0-9a-f]{64}$`.
fn is_valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const AGENT_GRANTS: &[&str] = &[
    "work",
    "routines",
    "profile",
    "instructions",
    "edit_instructions",
    "answers",
    "approvals",
    "decisions",
];
const CHANNEL_GRANTS: &[&str] = &["tasks", "routines", "settings"];
const WORKFLOW_GRANTS: &[&str] = &["control", "decisions"];

/// Per-host operation grants (operations.Operations). No wildcard, global
/// write grant or caller-supplied operation exists in the model.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationsPolicy {
    #[serde(default)]
    pub inspect: bool,
    #[serde(default)]
    pub broadcast_members: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    #[serde(default)]
    pub agents: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    #[serde(default)]
    pub channels: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    #[serde(default)]
    pub workflows: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    #[serde(default)]
    pub create_agent_names: std::collections::BTreeSet<String>,
    #[serde(default)]
    pub create_channel_members: std::collections::BTreeSet<String>,
}

/// One pinned host (bridge.Host): fingerprint pin plus allowlists/grants.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicy {
    pub fingerprint: String,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default)]
    pub operations: OperationsPolicy,
    #[serde(default)]
    pub channel_send_to: std::collections::BTreeSet<String>,
    #[serde(default)]
    pub send_to: std::collections::BTreeSet<String>,
}

fn default_true() -> bool {
    true
}

/// The pinned-host policy document (bridge.Policy): `{"hosts": {…}}`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub hosts: std::collections::BTreeMap<String, HostPolicy>,
}

impl Policy {
    /// Parse + validate exactly as the pydantic models do (patterns, grant
    /// literal sets, unknown fields rejected). Error messages name the
    /// broken rule only, never policy values.
    pub fn from_json(text: &str) -> Result<Policy, OpenBotError> {
        let policy: Policy = serde_json::from_str(text).map_err(|_| {
            OpenBotError::NotConfigured("openbot policy does not match the policy schema".into())
        })?;
        policy.validate()?;
        Ok(policy)
    }

    fn validate(&self) -> Result<(), OpenBotError> {
        let bad =
            |rule: &str| OpenBotError::NotConfigured(format!("openbot policy invalid: {rule}"));
        for (host_id, host) in &self.hosts {
            if !is_valid_id(host_id) {
                return Err(bad("host id pattern"));
            }
            if !is_valid_digest(&host.fingerprint) {
                return Err(bad("host fingerprint must be 64 lowercase hex chars"));
            }
            for id in host.send_to.iter().chain(host.channel_send_to.iter()) {
                if !is_valid_id(id) {
                    return Err(bad("allowlist id pattern"));
                }
            }
            let ops = &host.operations;
            let check_map =
                |map: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
                 grants: &[&str]|
                 -> Result<(), OpenBotError> {
                    for (key, values) in map {
                        if !is_valid_id(key) {
                            return Err(bad("grant target id pattern"));
                        }
                        for value in values {
                            if !grants.contains(&value.as_str()) {
                                return Err(bad("unknown grant literal"));
                            }
                        }
                    }
                    Ok(())
                };
            check_map(&ops.agents, AGENT_GRANTS)?;
            check_map(&ops.channels, CHANNEL_GRANTS)?;
            check_map(&ops.workflows, WORKFLOW_GRANTS)?;
            for (channel, members) in &ops.broadcast_members {
                if !is_valid_id(channel) {
                    return Err(bad("broadcast channel id pattern"));
                }
                for member in members {
                    if !is_valid_id(member) {
                        return Err(bad("broadcast member id pattern"));
                    }
                }
            }
            for id in &ops.create_channel_members {
                if !is_valid_id(id) {
                    return Err(bad("create_channel member id pattern"));
                }
            }
            for name in &ops.create_agent_names {
                let trimmed = name.trim();
                if trimmed.is_empty() || trimmed.chars().count() > 80 {
                    return Err(bad("create_agent name must be 1-80 chars"));
                }
            }
        }
        Ok(())
    }
}

/// operations.INSPECT: host-level read ops granted by `inspect` alone.
pub const INSPECT_OPS: &[&str] = &[
    "get_host_status",
    "list_agent_activity",
    "get_agent_profile",
    "list_models",
    "get_usage",
    "list_agent_skills",
    "list_attention",
    "list_pending_questions",
    "list_agent_waits",
    "list_queue",
    "list_archived_threads",
    "read_message_page",
    "list_routines",
    "read_routine",
    "list_routine_runs",
    "list_webhook_activity",
    "list_workflows",
    "read_workflow",
    "list_workflow_runs",
    "read_workflow_run",
];

/// operations.AGENT: op -> required agent grant.
const AGENT_OPS: &[(&str, &str)] = &[
    ("read_pending_approval", "approvals"),
    ("respond_to_approval", "decisions"),
    ("answer_question", "answers"),
    ("read_agent_instructions", "instructions"),
    ("update_agent_instructions", "edit_instructions"),
    ("update_agent_profile", "profile"),
    ("cancel_wait", "work"),
    ("start_thread", "work"),
    ("control_thread", "work"),
    ("rename_thread", "work"),
    ("control_turn", "work"),
    ("control_queued_message", "work"),
    ("reorder_queue", "work"),
];

/// operations.CHANNEL: op -> required channel grant.
const CHANNEL_OPS: &[(&str, &str)] = &[
    ("control_channel_task", "tasks"),
    ("update_channel", "settings"),
    ("set_channel_archived", "settings"),
];

/// operations.WORKFLOW: op -> required workflow grant.
const WORKFLOW_OPS: &[(&str, &str)] = &[
    ("set_workflow_paused", "control"),
    ("start_workflow", "control"),
    ("stop_workflow_run", "control"),
    ("retry_workflow_step", "control"),
    ("decide_workflow_step", "decisions"),
];

const ROUTINE_OPS: &[&str] = &[
    "create_routine",
    "update_routine",
    "test_routine",
    "delete_routine",
];

/// Core (non-operations) ops Bridge.run allows besides `hosts`.
const CORE_OPS: &[&str] = &[
    "agents",
    "threads",
    "read",
    "channels",
    "channel_read",
    "channel_tasks",
    "send",
    "channel_send",
];

fn grant_of(table: &'static [(&'static str, &'static str)], op: &str) -> Option<&'static str> {
    table.iter().find(|(name, _)| *name == op).map(|(_, g)| *g)
}

/// operations.READS = INSPECT | {read_pending_approval, read_agent_instructions}.
pub fn is_read_op(op: &str) -> bool {
    INSPECT_OPS.contains(&op) || matches!(op, "read_pending_approval" | "read_agent_instructions")
}

/// operations.WRITES = ((AGENT|CHANNEL|WORKFLOW|ROUTINE) - READS)
///                      | {create_agent, create_channel, broadcast_channel_message}.
pub fn is_write_op(op: &str) -> bool {
    if matches!(
        op,
        "create_agent" | "create_channel" | "broadcast_channel_message"
    ) {
        return true;
    }
    let in_sets = grant_of(AGENT_OPS, op).is_some()
        || grant_of(CHANNEL_OPS, op).is_some()
        || grant_of(WORKFLOW_OPS, op).is_some()
        || ROUTINE_OPS.contains(&op);
    in_sets && !is_read_op(op)
}

/// operations.TOOLS = READS | WRITES.
pub fn is_operation_tool(op: &str) -> bool {
    is_read_op(op) || is_write_op(op)
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}

/// Python truthiness for the JSON shapes tool args can carry.
fn arg_truthy(args: &Value, key: &str) -> bool {
    match args.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Port of operations.permit: the selected pinned host must allow the exact
/// operation and target, even on a shared server. Branch order matches the
/// Python original exactly.
pub fn permit(host: &HostPolicy, op: &str, args: &Value) -> bool {
    let policy = &host.operations;
    if !is_operation_tool(op) || !policy.inspect {
        return false;
    }
    if INSPECT_OPS.contains(&op) {
        return true;
    }
    let agent = arg_str(args, "agentId");
    let channel = arg_str(args, "channelId");
    if op == "broadcast_channel_message" {
        return channel.is_some_and(|c| host.channel_send_to.contains(c))
            && channel.is_some_and(|c| {
                policy
                    .broadcast_members
                    .get(c)
                    .is_some_and(|members| !members.is_empty())
            });
    }
    if op == "create_agent" {
        return arg_str(args, "name").is_some_and(|name| policy.create_agent_names.contains(name));
    }
    if op == "create_channel" {
        let Some(members) = args.get("members").and_then(|v| v.as_array()) else {
            return false;
        };
        if members.is_empty() {
            return false;
        }
        return members.iter().all(|m| {
            m.as_str().is_some_and(|id| {
                policy.create_channel_members.contains(id) && host.send_to.contains(id)
            })
        });
    }
    if let Some(grant) = grant_of(WORKFLOW_OPS, op) {
        return arg_str(args, "workflowId")
            .is_some_and(|id| policy.workflows.get(id).is_some_and(|g| g.contains(grant)));
    }
    if ROUTINE_OPS.contains(&op) && arg_truthy(args, "agentId") == arg_truthy(args, "channelId") {
        return false;
    }
    if grant_of(AGENT_OPS, op).is_some()
        || (ROUTINE_OPS.contains(&op) && arg_truthy(args, "agentId"))
    {
        let empty: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let grants = agent.and_then(|id| policy.agents.get(id)).unwrap_or(&empty);
        let needed = grant_of(AGENT_OPS, op).unwrap_or("routines");
        if !grants.contains(needed) {
            return false;
        }
        if op == "respond_to_approval" && !grants.contains("approvals") {
            return false;
        }
        if op == "update_agent_instructions" && !grants.contains("instructions") {
            return false;
        }
        return is_read_op(op) || agent.is_some_and(|id| host.send_to.contains(id));
    }
    if grant_of(CHANNEL_OPS, op).is_some() || ROUTINE_OPS.contains(&op) {
        if op == "update_channel" {
            // Python: args["changes"]["members"] defaults to [] when the
            // key is absent, but a missing "changes" itself is an error;
            // permit treats both as not permitted.
            let Some(changes) = args.get("changes") else {
                return false;
            };
            if let Some(members) = changes.get("members") {
                let Some(members) = members.as_array() else {
                    return false;
                };
                if !members
                    .iter()
                    .all(|m| m.as_str().is_some_and(|id| host.send_to.contains(id)))
                {
                    return false;
                }
            }
        }
        let needed = grant_of(CHANNEL_OPS, op).unwrap_or("routines");
        return channel.is_some_and(|c| host.channel_send_to.contains(c))
            && channel.is_some_and(|c| policy.channels.get(c).is_some_and(|g| g.contains(needed)));
    }
    false
}

/// Port of operations.visible: would any current grant make this tool
/// visible on this host?
pub fn visible(host: &HostPolicy, op: &str) -> bool {
    let policy = &host.operations;
    if !policy.inspect {
        return false;
    }
    if INSPECT_OPS.contains(&op) {
        return true;
    }
    if op == "create_agent" {
        return !policy.create_agent_names.is_empty();
    }
    if op == "create_channel" {
        return policy
            .create_channel_members
            .iter()
            .any(|id| host.send_to.contains(id));
    }
    if grant_of(WORKFLOW_OPS, op).is_some() {
        return policy
            .workflows
            .keys()
            .any(|id| permit(host, op, &json!({"workflowId": id})));
    }
    let agent_side = policy
        .agents
        .keys()
        .any(|id| permit(host, op, &json!({"agentId": id, "changes": {}})));
    let channel_keys: std::collections::BTreeSet<&String> = policy
        .channels
        .keys()
        .chain(policy.broadcast_members.keys())
        .collect();
    let channel_side = channel_keys
        .iter()
        .any(|id| permit(host, op, &json!({"channelId": id, "changes": {}})));
    agent_side || channel_side
}

/// Canonical UUID check (operations.require_grant): Python compares
/// `str(UUID(x)) == x`, i.e. lowercase hyphenated canonical form only.
fn is_canonical_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(b)
            }
        })
}

/// Port of operations.require_grant: deny, or annotate the query in place
/// (canonical-UUID enforcement, broadcast roster injection, `write=true`).
pub fn require_grant(host: &HostPolicy, query: &mut Value) -> Result<(), OpenBotError> {
    let op = query
        .get("op")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if !permit(host, &op, query) {
        return Err(OpenBotError::Refused(
            "Operation denied for this host or target".into(),
        ));
    }
    if is_write_op(&op) {
        let key = query
            .get("clientMessageId")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if !is_canonical_uuid(key) {
            return Err(OpenBotError::Refused(
                "Supply a canonical request UUID".into(),
            ));
        }
        if op == "broadcast_channel_message" {
            let channel = arg_str(query, "channelId").unwrap_or_default().to_string();
            let mut members: Vec<&String> = host
                .operations
                .broadcast_members
                .get(&channel)
                .map(|set| set.iter().collect())
                .unwrap_or_default();
            members.sort();
            query["approvedMembers"] = json!(members);
        }
        query["write"] = json!(true);
    }
    Ok(())
}

/// The pre-transport half of bridge.Bridge.run: pin check, fingerprint
/// injection, operation grant gate, core-op allowlist, send/channel_send
/// policy. Returns the query (without the session token; the caller adds
/// it) exactly as the facade would hand it to the peer.
pub fn prepare_query(
    policy: &Policy,
    op: &str,
    host_id: Option<&str>,
    args: Value,
) -> Result<Value, OpenBotError> {
    if op == "hosts" {
        return Ok(json!({"op": "hosts"}));
    }
    let host_id = host_id.unwrap_or_default();
    let host = policy
        .hosts
        .get(host_id)
        .ok_or_else(|| OpenBotError::Refused("Host is not pinned".into()))?;
    let mut query = match args {
        Value::Object(map) => Value::Object(map),
        _ => json!({}),
    };
    query["op"] = json!(op);
    query["hostId"] = json!(host_id);
    query["fingerprint"] = json!(host.fingerprint);
    if is_operation_tool(op) {
        require_grant(host, &mut query)?;
    } else if !CORE_OPS.contains(&op) {
        return Err(OpenBotError::Refused("Unknown operation".into()));
    }
    if op == "channel_send" {
        let text = arg_str(&query, "text").unwrap_or_default();
        if text.to_lowercase().contains("@everyone") {
            return Err(OpenBotError::Refused(
                "Use the separately granted broadcast_channel_message tool for @everyone".into(),
            ));
        }
        let channel_ok =
            arg_str(&query, "channelId").is_some_and(|c| host.channel_send_to.contains(c));
        if !channel_ok || text.trim().is_empty() {
            return Err(OpenBotError::Refused(
                "Room not allowed or empty message".into(),
            ));
        }
        query["write"] = json!(true);
    }
    if op == "send" {
        let text = arg_str(&query, "text").unwrap_or_default();
        let agent_ok = arg_str(&query, "agentId").is_some_and(|a| host.send_to.contains(a));
        if !agent_ok || text.trim().is_empty() {
            return Err(OpenBotError::Refused(
                "Send not allowed or empty message".into(),
            ));
        }
        query["write"] = json!(true);
    }
    Ok(query)
}

/// Read a file with bridge.private_text discipline: regular file, owner
/// only (mode & 0o077 == 0). Contents are trimmed. (The facade also checks
/// the owner uid; this server has no libc dependency, so mode + regular
/// file is the enforceable subset — the files live in operator-owned
/// directories.)
pub fn read_private_file(path: &std::path::Path) -> Result<String, OpenBotError> {
    let meta = std::fs::metadata(path).map_err(|_| {
        OpenBotError::NotConfigured("Expected a private, owner-only regular file".into())
    })?;
    if !meta.is_file() {
        return Err(OpenBotError::NotConfigured(
            "Expected a private, owner-only regular file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(OpenBotError::NotConfigured(
                "Expected a private, owner-only regular file".into(),
            ));
        }
    }
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|_| {
            OpenBotError::NotConfigured("Expected a private, owner-only regular file".into())
        })
}

/// Load policy from a private JSON file; any failure leaves the module
/// unconfigured for pinned calls (fail closed, like the facade).
pub fn load_policy(path: &std::path::Path) -> Option<Policy> {
    match read_private_file(path).and_then(|text| Policy::from_json(&text)) {
        Ok(policy) => Some(policy),
        Err(e) => {
            tracing::warn!(
                "openbot policy not loaded ({}): {}",
                path.display(),
                e.kind()
            );
            None
        }
    }
}

impl HostTransport for NativePeerTransport {
    fn call<'a>(
        &'a self,
        query: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>>
    {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt;
            let mut cmd = tokio::process::Command::new("node");
            cmd.arg(&self.binary)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .env_clear()
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .kill_on_drop(true);
            let mut child = cmd
                .spawn()
                .map_err(|e| OpenBotError::Unavailable(format!("cannot start peer: {e}")))?;
            let mut stdin = child.stdin.take().expect("piped stdin");
            let payload = serde_json::to_vec(&query).unwrap_or_default();
            let write = async move {
                let _ = stdin.write_all(&payload).await;
                let _ = stdin.shutdown().await;
            };
            let out = tokio::time::timeout(self.timeout, async {
                let (_, out) = tokio::join!(write, child.wait_with_output());
                out
            })
            .await
            .map_err(|_| OpenBotError::Unavailable("peer timed out".into()))?
            .map_err(|e| OpenBotError::Unavailable(format!("peer failed: {e}")))?;
            let answer: Value = serde_json::from_slice(&out.stdout).map_err(|_| {
                OpenBotError::Unavailable(
                    "Adapter unavailable. Check its build and native dependencies.".into(),
                )
            })?;
            if !out.status.success() && answer.get("result").is_none() {
                // bridge.py: nonzero exit without a result is an adapter
                // failure, not a host refusal.
                if answer.get("error").is_none() {
                    return Err(OpenBotError::Unavailable(
                        "Adapter unavailable. Check its build and native dependencies.".into(),
                    ));
                }
            }
            decode_answer(&answer)
        })
    }
}

/// State held by AppState when the feature is on. `transport` is None until
/// a peer binary is configured and `policy` is None until a policy file is
/// configured; pinned tools then answer `not_configured` instead of
/// pretending parity. The session token is read per call from the private
/// credential file, exactly as the facade reads its session file.
pub struct OpenBotModule {
    pub transport: Option<std::sync::Arc<dyn HostTransport>>,
    pub session_credential_ref: Option<String>,
    pub secrets_dir: Option<PathBuf>,
    pub policy: Option<Policy>,
}

impl OpenBotModule {
    pub fn catalog(&self) -> Value {
        json!({
            "core_tools": CORE_TOOLS,
            "operations_tools": OPERATIONS_TOOLS,
            "implemented": [
                "openbot.list_hosts", "openbot.list_agents", "openbot.list_threads",
                "openbot.read_messages", "openbot.list_channels", "openbot.read_channel",
                "openbot.list_channel_tasks",
            ],
            "transport_configured": self.transport.is_some(),
            "policy_configured": self.policy.is_some(),
            "note": "Phase 1 (issue #14): policy engine + core read tools ported. \
                     Sends/receipts, channel events, operations tools and the \
                     account login flow remain on the checklist. Listing hosts \
                     does not establish connectivity.",
        })
    }

    fn session_token(&self) -> Result<String, OpenBotError> {
        let reference = self.session_credential_ref.as_deref().ok_or_else(|| {
            OpenBotError::NotConfigured(
                "OPENCODE_MCP_OPENBOT_SESSION_CREDENTIAL_REF not set".into(),
            )
        })?;
        crate::opencode::validate_credential_ref(reference)
            .map_err(|e| OpenBotError::NotConfigured(e.to_string()))?;
        let dir = self
            .secrets_dir
            .as_ref()
            .ok_or_else(|| OpenBotError::NotConfigured("no secrets directory configured".into()))?;
        // Facade parity: the session file must be private (bridge.private_text).
        read_private_file(&dir.join(reference)).map_err(|_| {
            OpenBotError::NotConfigured(
                "Dedicated OpenBot sign-in required on the service host.".into(),
            )
        })
    }

    fn transport(&self) -> Result<&std::sync::Arc<dyn HostTransport>, OpenBotError> {
        self.transport.as_ref().ok_or_else(|| {
            OpenBotError::NotConfigured("OPENCODE_MCP_OPENBOT_PEER_BINARY not set".into())
        })
    }

    /// `hosts` op: account-level discovery, no pin required (bridge.run).
    pub async fn list_hosts(&self) -> Result<Value, OpenBotError> {
        let token = self.session_token()?;
        self.transport()?
            .call(json!({"op": "hosts", "token": token}))
            .await
    }

    /// bridge.Bridge.run for one core op: policy gate first (no I/O on a
    /// refusal), then the session token is attached and the transport is
    /// called. The facade's channel-events dispatch is not ported yet, so
    /// calls go directly to the transport (noted in issue #14).
    pub async fn run_core(
        &self,
        op: &str,
        host_id: Option<&str>,
        args: Value,
    ) -> Result<Value, OpenBotError> {
        if op == "hosts" {
            return self.list_hosts().await;
        }
        let policy = self.policy.as_ref().ok_or_else(|| {
            OpenBotError::NotConfigured(
                "openbot policy not configured (OPENCODE_MCP_OPENBOT_POLICY_PATH)".into(),
            )
        })?;
        let mut query = prepare_query(policy, op, host_id, args)?;
        let token = self.session_token()?;
        query["token"] = json!(token);
        self.transport()?.call(query).await
    }

    /// `agents` op on a pinned host (policy engine ported in phase 1).
    pub async fn list_agents(&self, host_id: &str) -> Result<Value, OpenBotError> {
        self.run_core("agents", Some(host_id), json!({})).await
    }

    pub async fn list_threads(&self, host_id: &str, agent_id: &str) -> Result<Value, OpenBotError> {
        self.run_core("threads", Some(host_id), json!({"agentId": agent_id}))
            .await
    }

    pub async fn read_messages(
        &self,
        host_id: &str,
        agent_id: &str,
        task_id: Option<&str>,
        after_message_id: Option<&str>,
        limit: u64,
    ) -> Result<Value, OpenBotError> {
        self.run_core(
            "read",
            Some(host_id),
            json!({
                "agentId": agent_id,
                "taskId": task_id,
                "afterMessageId": after_message_id,
                "limit": limit,
            }),
        )
        .await
    }

    pub async fn list_channels(
        &self,
        host_id: &str,
        include_archived: bool,
    ) -> Result<Value, OpenBotError> {
        let mut result = self
            .run_core(
                "channels",
                Some(host_id),
                json!({"includeArchived": include_archived}),
            )
            .await?;
        // Facade wrapper enrichment: canPost per channel from policy.
        if let (Some(host), Some(channels)) = (
            self.policy
                .as_ref()
                .and_then(|policy| policy.hosts.get(host_id)),
            result.get_mut("channels").and_then(|c| c.as_array_mut()),
        ) {
            for channel in channels.iter_mut() {
                let can_post = channel
                    .get("archived")
                    .and_then(|a| a.as_bool())
                    .map(|archived| !archived)
                    .unwrap_or(false)
                    && channel
                        .get("id")
                        .and_then(|i| i.as_str())
                        .is_some_and(|id| host.channel_send_to.contains(id));
                channel["canPost"] = json!(can_post);
            }
        }
        Ok(result)
    }

    pub async fn read_channel(
        &self,
        host_id: &str,
        channel_id: &str,
        before_sequence: Option<u64>,
        limit: u64,
    ) -> Result<Value, OpenBotError> {
        self.run_core(
            "channel_read",
            Some(host_id),
            json!({
                "channelId": channel_id,
                "beforeSequence": before_sequence,
                "limit": limit,
            }),
        )
        .await
    }

    pub async fn list_channel_tasks(
        &self,
        host_id: &str,
        channel_id: &str,
        owner_agent_id: Option<&str>,
        before_sequence: Option<u64>,
        offset: u64,
        limit: u64,
    ) -> Result<Value, OpenBotError> {
        self.run_core(
            "channel_tasks",
            Some(host_id),
            json!({
                "channelId": channel_id,
                "ownerAgentId": owner_agent_id,
                "beforeSequence": before_sequence,
                "offset": offset,
                "limit": limit,
            }),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_result_and_refusals() {
        assert_eq!(
            decode_answer(&json!({"result": {"hosts": []}})).unwrap(),
            json!({"hosts": []})
        );
        assert_eq!(
            decode_answer(&json!({"error": "scope_denied"}))
                .unwrap_err()
                .kind(),
            "refused"
        );
        assert_eq!(
            decode_answer(&json!({"error": "weird"}))
                .unwrap_err()
                .kind(),
            "unavailable"
        );
        assert_eq!(decode_answer(&json!({})).unwrap_err().kind(), "unavailable");
    }

    #[test]
    fn catalog_names_are_namespaced_and_unique() {
        let mut all: Vec<&str> = CORE_TOOLS.iter().chain(OPERATIONS_TOOLS).copied().collect();
        assert!(all.iter().all(|t| t.starts_with("openbot.")));
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), CORE_TOOLS.len() + OPERATIONS_TOOLS.len());
    }

    // ---- Policy engine parity (mirrors openbot-infra test_operations.py /
    // test_bridge.py fixtures: hosts "one" fully granted, "two" no
    // operations, "three" inspect-only) ----

    fn fixture_policy() -> Policy {
        let grants = json!({
            "inspect": true,
            "agents": {"a": ["work", "routines", "profile", "instructions",
                             "edit_instructions", "answers", "approvals", "decisions"]},
            "channels": {"room": ["tasks", "settings", "routines"]},
            "workflows": {"flow": ["control", "decisions"]},
            "create_agent_names": ["New"],
            "create_channel_members": ["a"],
            "broadcast_members": {"room": ["a"]},
        });
        let common = |operations: Value| {
            json!({
                "fingerprint": "d".repeat(64),
                "send_to": ["a"],
                "channel_send_to": ["room"],
                "operations": operations,
            })
        };
        Policy::from_json(
            &json!({"hosts": {
                "one": common(grants),
                "two": common(json!({})),
                "three": common(json!({"inspect": true})),
            }})
            .to_string(),
        )
        .unwrap()
    }

    #[test]
    fn policy_validation_rejects_wildcards_and_bad_shapes() {
        // operations.Operations(agents={"*": ["work"]}) -> ValidationError
        assert!(
            Policy::from_json(
                &json!({"hosts": {"h": {
                    "fingerprint": "d".repeat(64),
                    "operations": {"inspect": true, "agents": {"*": ["work"]}},
                }}})
                .to_string()
            )
            .is_err()
        );
        // Bad fingerprint, unknown field, unknown grant literal, uppercase
        // fingerprint.
        let d64 = "d".repeat(64);
        for doc in [
            r#"{"hosts": {"h": {"fingerprint": "xyz"}}}"#.to_string(),
            format!(r#"{{"hosts": {{"h": {{"fingerprint": "{d64}", "bogus": 1}}}}}}"#),
            format!(
                r#"{{"hosts": {{"h": {{"fingerprint": "{d64}", "operations": {{"agents": {{"a": ["everything"]}}}}}}}}}}"#
            ),
            format!(
                r#"{{"hosts": {{"h": {{"fingerprint": "{}"}}}}}}"#,
                "D".repeat(64)
            ),
        ] {
            assert!(Policy::from_json(&doc).is_err(), "{doc}");
        }
    }

    #[test]
    fn visible_matrix_matches_facade() {
        let policy = fixture_policy();
        let ops: Vec<&str> = OPERATIONS_TOOLS
            .iter()
            .map(|t| t.strip_prefix("openbot.").unwrap())
            .collect();
        // Host "two" (no operations): nothing visible.
        assert!(ops.iter().all(|op| !visible(&policy.hosts["two"], op)));
        // Host "three" (inspect only): exactly the INSPECT set.
        let three: Vec<&&str> = ops
            .iter()
            .filter(|op| visible(&policy.hosts["three"], op))
            .collect();
        assert_eq!(three.len(), INSPECT_OPS.len());
        assert!(three.iter().all(|op| INSPECT_OPS.contains(op)));
        // Host "one": everything in the catalog is visible.
        assert!(ops.iter().all(|op| visible(&policy.hosts["one"], op)));
    }

    #[test]
    fn permit_matrix_matches_facade() {
        let policy = fixture_policy();
        let one = &policy.hosts["one"];
        // start_thread denied across hosts / wrong target (facade matrix).
        assert!(!permit(
            &policy.hosts["two"],
            "start_thread",
            &json!({"agentId": "a"})
        ));
        assert!(!permit(
            &policy.hosts["three"],
            "start_thread",
            &json!({"agentId": "a"})
        ));
        assert!(!permit(one, "start_thread", &json!({"agentId": "other"})));
        assert!(permit(one, "start_thread", &json!({"agentId": "a"})));
        // Inspect op denied without inspect, allowed with it.
        assert!(!permit(&policy.hosts["two"], "list_attention", &json!({})));
        assert!(permit(&policy.hosts["three"], "list_attention", &json!({})));
        // Unknown op never permitted.
        assert!(!permit(one, "arbitrary_request", &json!({})));
        // Facade denial set on host "one".
        for (op, args) in [
            ("control_channel_task", json!({"channelId": "other"})),
            ("create_channel", json!({"members": ["a", "b"]})),
            ("create_agent", json!({"name": "Other"})),
            ("start_workflow", json!({"workflowId": "other"})),
            (
                "update_routine",
                json!({"agentId": "a", "channelId": "room"}),
            ),
            ("delete_routine", json!({"agentId": "other"})),
            ("set_channel_archived", json!({"channelId": "other"})),
            ("broadcast_channel_message", json!({"channelId": "other"})),
            (
                "update_channel",
                json!({"channelId": "room", "changes": {"members": ["other"]}}),
            ),
        ] {
            assert!(!permit(one, op, &args), "{op} {args}");
        }
        // Positive counterparts.
        assert!(permit(
            one,
            "broadcast_channel_message",
            &json!({"channelId": "room"})
        ));
        assert!(permit(one, "create_agent", &json!({"name": "New"})));
        assert!(permit(one, "create_channel", &json!({"members": ["a"]})));
        assert!(permit(
            one,
            "start_workflow",
            &json!({"workflowId": "flow"})
        ));
        assert!(permit(one, "update_routine", &json!({"agentId": "a"})));
        assert!(permit(one, "update_routine", &json!({"channelId": "room"})));
        // respond_to_approval needs BOTH its "decisions" map grant and the
        // separate "approvals" grant.
        assert!(permit(one, "respond_to_approval", &json!({"agentId": "a"})));
        // Clearing send_to revokes every write for that agent (facade test).
        let mut revoked = one.clone();
        revoked.send_to.clear();
        for op in OPERATIONS_TOOLS
            .iter()
            .map(|t| t.strip_prefix("openbot.").unwrap())
            .filter(|op| is_write_op(op))
        {
            assert!(
                !permit(&revoked, op, &json!({"agentId": "a", "changes": {}})),
                "{op}"
            );
        }
    }

    #[test]
    fn require_grant_annotates_and_refuses_like_facade() {
        let policy = fixture_policy();
        let one = &policy.hosts["one"];
        let uuid = "123e4567-e89b-42d3-a456-426614174000";
        // Broadcast: approvedMembers injected sorted, write=true set.
        let mut query = json!({"op": "broadcast_channel_message", "channelId": "room",
                               "clientMessageId": uuid, "text": "Question"});
        require_grant(one, &mut query).unwrap();
        assert_eq!(query["approvedMembers"], json!(["a"]));
        assert_eq!(query["write"], json!(true));
        // Non-canonical (uppercase) UUID refused.
        let mut query = json!({"op": "start_thread", "agentId": "a",
                               "clientMessageId": uuid.to_uppercase(), "text": "work"});
        let err = require_grant(one, &mut query).unwrap_err();
        assert!(err.to_string().contains("canonical request UUID"), "{err}");
        // Denied op refused with the facade's message.
        let mut query = json!({"op": "start_thread", "agentId": "other",
                               "clientMessageId": uuid, "text": "work"});
        let err = require_grant(one, &mut query).unwrap_err();
        assert!(err.to_string().contains("Operation denied"), "{err}");
        // Read ops need no clientMessageId and get no write flag.
        let mut query = json!({"op": "list_attention"});
        require_grant(one, &mut query).unwrap();
        assert!(query.get("write").is_none());
    }

    #[test]
    fn prepare_query_core_gate_matches_bridge_run() {
        let policy = fixture_policy();
        // Unpinned host refuses before anything else.
        let err = prepare_query(&policy, "agents", Some("ghost"), json!({})).unwrap_err();
        assert!(err.to_string().contains("Host is not pinned"), "{err}");
        // Unknown core op.
        let err = prepare_query(&policy, "arbitrary_request", Some("one"), json!({})).unwrap_err();
        assert!(err.to_string().contains("Unknown operation"), "{err}");
        // Pinned agents call carries pin + fingerprint, no write flag.
        let query = prepare_query(&policy, "agents", Some("one"), json!({})).unwrap();
        assert_eq!(query["fingerprint"], json!("d".repeat(64)));
        assert_eq!(query["hostId"], json!("one"));
        assert!(query.get("write").is_none());
        // send: allowlist + empty text.
        let err = prepare_query(
            &policy,
            "send",
            Some("one"),
            json!({"agentId": "other", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Send not allowed"), "{err}");
        let query = prepare_query(
            &policy,
            "send",
            Some("one"),
            json!({"agentId": "a", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap();
        assert_eq!(query["write"], json!(true));
        // channel_send: @everyone redirects to the broadcast tool.
        let err = prepare_query(
            &policy,
            "channel_send",
            Some("one"),
            json!({"channelId": "room", "text": " @Everyone Hello", "clientMessageId": "x"}),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("broadcast_channel_message"),
            "{err}"
        );
        let err = prepare_query(
            &policy,
            "channel_send",
            Some("one"),
            json!({"channelId": "other", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Room not allowed"), "{err}");
        let query = prepare_query(
            &policy,
            "channel_send",
            Some("one"),
            json!({"channelId": "room", "text": "hi", "clientMessageId": "x"}),
        )
        .unwrap();
        assert_eq!(query["write"], json!(true));
    }

    #[cfg(unix)]
    #[test]
    fn private_file_discipline_matches_facade() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("openbot-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.json");
        std::fs::write(&path, " {} ").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_file(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_private_file(&path).unwrap(), "{}");
        std::fs::remove_dir_all(&dir).ok();
    }

    struct StubTransport {
        calls: std::sync::Mutex<Vec<Value>>,
        channels_result: Value,
    }

    impl HostTransport for StubTransport {
        fn call<'a>(
            &'a self,
            query: Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>,
        > {
            Box::pin(async move {
                let op = query
                    .get("op")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                self.calls.lock().unwrap().push(query);
                if op == "channels" {
                    return Ok(self.channels_result.clone());
                }
                Ok(json!({"agents": [{"id": "a", "name": "Agent"}]}))
            })
        }
    }

    #[tokio::test]
    async fn module_read_tools_carry_pin_token_and_enrichment() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("openbot-mod-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let session = dir.join("session");
        std::fs::write(&session, "fixture-secret").unwrap();
        std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o600)).unwrap();
        let stub = std::sync::Arc::new(StubTransport {
            calls: std::sync::Mutex::new(Vec::new()),
            channels_result: json!({"channels": [
                {"id": "room", "archived": false},
                {"id": "other", "archived": false},
                {"id": "room", "archived": true},
            ]}),
        });
        let module = OpenBotModule {
            transport: Some(stub.clone() as std::sync::Arc<dyn HostTransport>),
            session_credential_ref: Some("session".into()),
            secrets_dir: Some(dir.clone()),
            policy: Some(fixture_policy()),
        };
        // list_agents: pinned query carries fingerprint + token.
        let result = module.list_agents("one").await.unwrap();
        assert_eq!(result["agents"][0]["id"], json!("a"));
        {
            let calls = stub.calls.lock().unwrap();
            let query = &calls[0];
            assert_eq!(query["op"], json!("agents"));
            assert_eq!(query["fingerprint"], json!("d".repeat(64)));
            assert_eq!(query["token"], json!("fixture-secret"));
        }
        // Unpinned host refuses with zero additional transport calls.
        let before = stub.calls.lock().unwrap().len();
        let err = module.list_agents("ghost").await.unwrap_err();
        assert!(err.to_string().contains("Host is not pinned"), "{err}");
        assert_eq!(stub.calls.lock().unwrap().len(), before);
        // list_channels: canPost only for the allowed, unarchived room.
        let result = module.list_channels("one", false).await.unwrap();
        let channels = result["channels"].as_array().unwrap();
        assert_eq!(channels[0]["canPost"], json!(true));
        assert_eq!(channels[1]["canPost"], json!(false));
        assert_eq!(channels[2]["canPost"], json!(false));
        std::fs::remove_dir_all(&dir).ok();
    }
}
