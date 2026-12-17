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
//!
//! Phase 2: the send receipts/dedup store (`OpenBotStore`, reservation
//! before I/O, digest binding, `scrub_receipt`) with `send` /
//! `channel_send` wired through it, and the channel-events feed
//! (snapshot diffing + durable change feed + `read_channel_events`)
//! whose changes also publish as the `openbot.channel_changed` MCP
//! Events type (registered in the knock module's generic catalog).
//! Still on the checklist: the operations tools, the persistent peer
//! watch jobs that produce snapshots live, and the account session
//! flow (`check_service`, login).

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

/// Grant-gated operations tools (operations.TOOLS = READS | WRITES),
/// visible per host policy in the Python facade. Ported in phase 3
/// (issue #14): reads forward through the policy gate, writes reuse
/// the receipt store; see validate_operation_args / run_operation.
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
    /// A receipted send/write whose outcome is unknown (the facade's
    /// "Delivery uncertain" / "Outcome uncertain" RuntimeErrors). The
    /// reservation stays in the store; the send is never automatically
    /// repeated. Message surfaces as-is, like a refusal.
    Uncertain(String),
}

impl std::fmt::Display for OpenBotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenBotError::NotConfigured(m) => write!(f, "openbot module not configured: {m}"),
            OpenBotError::Refused(m) => write!(f, "{m}"),
            OpenBotError::Unavailable(m) => write!(f, "openbot adapter unavailable: {m}"),
            OpenBotError::Uncertain(m) => write!(f, "{m}"),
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
            OpenBotError::Uncertain(_) => "uncertain",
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

// ---- Send receipts / dedup store (phase 2, issue #14) ----
//
// Port of the facade's receipt discipline (bridge.Bridge.run +
// operations.receipt): a send or operation write reserves its
// clientMessageId in SQLite BEFORE any I/O, bound to a digest of the
// exact query. A retry with the same id and inputs replays the stored
// receipt without touching the peer; the same id with different
// inputs is a conflict; a reservation with no receipt means the
// outcome is uncertain and the send is never automatically repeated.
// Only the digest and the (scrubbed) receipt are stored — never the
// message body, never the session token (the token is attached after
// the digest is computed, exactly as the facade's dispatch does).

/// Python `json.dumps(value, sort_keys=True)` byte shape (default
/// separators `, ` / `: `, `ensure_ascii` escaping), so a Rust digest
/// is over the same canonical form the facade digests. Covers the
/// JSON shapes queries actually carry (strings, bools, null, integer
/// numbers, arrays, objects); float formatting follows serde_json.
pub fn python_json_dumps(value: &Value) -> String {
    let mut out = String::new();
    write_python_json(value, &mut out);
    out
}

fn write_python_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_python_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_python_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (key, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_python_string(key, out);
                out.push_str(": ");
                write_python_json(val, out);
            }
            out.push('}');
        }
    }
}

fn write_python_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out.push('"');
}

/// The reservation digest: sha256 hex of the canonical query (the
/// facade's `hashlib.sha256(json.dumps(query, sort_keys=True))`).
pub fn send_digest(query: &Value) -> String {
    crate::util::sha256_hex(&python_json_dumps(query))
}

/// Port of operations.receipt: scrub an operation-write result to the
/// identifiers and accepted state that may be persisted. Anything
/// unexpected (not accepted, wrong operation/clientMessageId, target
/// mismatch, malformed or missing new identifier) is an error, which
/// the caller treats as an uncertain outcome.
pub fn scrub_receipt(query: &Value, result: &Value) -> Result<Value, OpenBotError> {
    let bad = |rule: &str| OpenBotError::Unavailable(format!("receipt: {rule}"));
    if result.get("accepted") != Some(&json!(true))
        || result.get("operation") != query.get("op")
        || result.get("clientMessageId") != query.get("clientMessageId")
    {
        return Err(bad("Unexpected operation receipt"));
    }
    let mut clean = json!({
        "operation": query.get("op").cloned().unwrap_or(Value::Null),
        "clientMessageId": query.get("clientMessageId").cloned().unwrap_or(Value::Null),
        "accepted": true,
    });
    for field in [
        "agentId",
        "channelId",
        "taskId",
        "workflowId",
        "routineId",
        "turnId",
        "deliveryId",
        "waitId",
        "runId",
        "stepId",
        "threadId",
    ] {
        if let Some(expected) = query.get(field)
            && !expected.is_null()
            && result.get(field) != Some(expected)
        {
            return Err(bad("Unexpected operation target"));
        }
        if let Some(value) = result.get(field)
            && !value.is_null()
        {
            let text = value
                .as_str()
                .filter(|s| !s.is_empty() && s.chars().count() <= 128)
                .ok_or_else(|| bad("Invalid identifier"))?;
            clean[field] = json!(text);
        }
    }
    for (op, field) in [
        ("create_agent", "agentId"),
        ("create_channel", "channelId"),
        ("create_routine", "routineId"),
        ("start_thread", "taskId"),
        ("start_workflow", "runId"),
    ] {
        if query.get("op").and_then(|v| v.as_str()) == Some(op) && clean.get(field).is_none() {
            return Err(bad("Missing new identifier"));
        }
    }
    Ok(clean)
}

/// Outcome of a reservation attempt (bridge's sends-table dance).
#[derive(Debug)]
pub enum ReserveOutcome {
    /// Newly reserved; the caller performs I/O and completes it.
    Fresh,
    /// A completed receipt exists; replay it, no I/O.
    Replay(Value),
    /// Same id, different digest: bound to a different send.
    Conflict,
    /// Reserved but never completed: outcome uncertain.
    Uncertain,
}

/// The module's SQLite store: send receipts plus the channel-events
/// feed tables, in one file (`receipts.sqlite` in the state dir),
/// mirroring the facade's single shared database.
pub struct OpenBotStore {
    conn: std::sync::Mutex<rusqlite::Connection>,
}

impl OpenBotStore {
    pub fn open(path: &std::path::Path) -> Result<OpenBotStore, OpenBotError> {
        let conn = rusqlite::Connection::open(path).map_err(|e| {
            OpenBotError::NotConfigured(format!("openbot state store unavailable: {e}"))
        })?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS sends(
               id TEXT PRIMARY KEY, digest TEXT, receipt TEXT);
             CREATE TABLE IF NOT EXISTS observed(
               host TEXT PRIMARY KEY, fingerprint TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS heartbeats(
               host TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
               seen INTEGER, rooms INTEGER, active INTEGER);
             CREATE TABLE IF NOT EXISTS roster_probes(
               host TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
               seen INTEGER, agents INTEGER);
             CREATE TABLE IF NOT EXISTS room_state(
               host TEXT, room TEXT, signature TEXT NOT NULL,
               PRIMARY KEY(host, room));
             CREATE TABLE IF NOT EXISTS changes(
               id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT,
               fingerprint TEXT, room TEXT, name TEXT, revision INTEGER,
               active INTEGER, observed INTEGER, source TEXT, kind TEXT,
               last_at TEXT);",
        )
        .map_err(|e| OpenBotError::NotConfigured(format!("openbot state schema failed: {e}")))?;
        Ok(OpenBotStore {
            conn: std::sync::Mutex::new(conn),
        })
    }

    /// Reserve (id, digest) before I/O, facade-style: INSERT OR
    /// IGNORE, then read back the existing row when not fresh.
    pub fn reserve(&self, key: &str, digest: &str) -> Result<ReserveOutcome, OpenBotError> {
        let conn = self.conn.lock().unwrap();
        let fresh = conn
            .execute(
                "INSERT OR IGNORE INTO sends VALUES (?1, ?2, NULL)",
                rusqlite::params![key, digest],
            )
            .map_err(|e| OpenBotError::Unavailable(format!("receipt store failed: {e}")))?;
        if fresh == 1 {
            return Ok(ReserveOutcome::Fresh);
        }
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT digest, receipt FROM sends WHERE id=?1",
                rusqlite::params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        match row {
            Some((previous, _)) if previous != digest => Ok(ReserveOutcome::Conflict),
            Some((_, Some(receipt))) => {
                let value = serde_json::from_str(&receipt).unwrap_or(Value::Null);
                Ok(ReserveOutcome::Replay(value))
            }
            _ => Ok(ReserveOutcome::Uncertain),
        }
    }

    /// Store the completed receipt for a reserved id.
    pub fn complete(&self, key: &str, receipt: &Value) -> Result<(), OpenBotError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sends SET receipt=?1 WHERE id=?2",
            rusqlite::params![receipt.to_string(), key],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("receipt store failed: {e}")))?;
        Ok(())
    }
}

/// One recorded channel change (channel_events `changes` row, in
/// the facade's read shape).
fn record_change(
    conn: &rusqlite::Connection,
    host: &str,
    fingerprint: &str,
    room: &Value,
    kind: &str,
    observed: i64,
    source: &str,
) -> Result<Value, OpenBotError> {
    let name: String = room
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .chars()
        .take(80)
        .collect();
    let revision = room.get("revision").and_then(|v| v.as_i64()).unwrap_or(0);
    let active = room
        .get("activeTasks")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let last_at: String = room
        .get("lastAt")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .chars()
        .take(80)
        .collect();
    let room_id = room.get("id").and_then(|v| v.as_str()).unwrap_or_default();
    conn.execute(
            "INSERT INTO changes(host,fingerprint,room,name,revision,active,observed,source,kind,last_at) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            rusqlite::params![
                host, fingerprint, room_id, name, revision, active, observed, source, kind,
                last_at
            ],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
    let id = conn.last_insert_rowid();
    Ok(json!({
        "eventId": id,
        "hostId": host,
        "channelId": room_id,
        "channelName": name,
        "revision": revision,
        "activeTasks": active,
        "observedAt": observed,
        "trigger": source,
        "kind": kind,
        "lastMessageAt": last_at,
    }))
}

/// How many change rows the durable feed retains (channel_events.KEEP).
pub const CHANNEL_FEED_KEEP: i64 = 10_000;

/// One page of channel-feed reads: (events, floor id, latest id).
pub type ChangesPage = (Vec<Value>, Option<i64>, Option<i64>);

impl OpenBotStore {
    /// Port of ChannelEvents.record: fold one peer snapshot
    /// (`{rooms: [...], trigger: "event"|"sync"}`) into the durable
    /// feed for a pinned host. The first snapshot under a fingerprint
    /// is a silent baseline (room_state reset, no changes); later
    /// signature changes append added/changed/archived records,
    /// except rooms still `streaming`, whose signature settles later.
    /// Returns the change records created (empty for a baseline), in
    /// the facade's read shape — the values an MCP Events publisher
    /// delivers for `openbot.channel_changed`.
    pub fn record_snapshot(
        &self,
        host: &str,
        fingerprint: &str,
        packet: &Value,
        now: i64,
    ) -> Result<Vec<Value>, OpenBotError> {
        let invalid = |rule: &str| OpenBotError::Unavailable(format!("channel feed: {rule}"));
        let rooms = packet
            .get("rooms")
            .and_then(|v| v.as_array())
            .ok_or_else(|| invalid("Invalid snapshot"))?;
        let source = packet
            .get("trigger")
            .and_then(|v| v.as_str())
            .filter(|s| matches!(*s, "event" | "sync"))
            .ok_or_else(|| invalid("Invalid snapshot"))?;
        // Validate every room before mutating anything (the facade
        // raises mid-transaction and rolls back; pre-validation is
        // the same net effect).
        for room in rooms {
            let id_ok = room
                .get("id")
                .and_then(|v| v.as_str())
                .is_some_and(is_valid_id);
            let sig_ok = room
                .get("signature")
                .and_then(|v| v.as_str())
                .is_some_and(is_valid_digest);
            if !id_ok || !sig_ok {
                return Err(invalid("Invalid channel"));
            }
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        let observed: Option<String> = tx
            .query_row(
                "SELECT fingerprint FROM observed WHERE host=?1",
                rusqlite::params![host],
                |r| r.get(0),
            )
            .ok();
        let fresh = observed.as_deref() != Some(fingerprint);
        if fresh {
            tx.execute(
                "DELETE FROM room_state WHERE host=?1",
                rusqlite::params![host],
            )
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
            tx.execute(
                "INSERT OR REPLACE INTO observed VALUES (?1, ?2)",
                rusqlite::params![host, fingerprint],
            )
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        }
        let mut changes = Vec::new();
        for room in rooms {
            let room_id = room.get("id").and_then(|v| v.as_str()).unwrap_or_default();
            let signature = room
                .get("signature")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let previous: Option<String> = tx
                .query_row(
                    "SELECT signature FROM room_state WHERE host=?1 AND room=?2",
                    rusqlite::params![host, room_id],
                    |r| r.get(0),
                )
                .ok();
            if previous.as_deref() == Some(signature) {
                continue;
            }
            if room.get("status").and_then(|v| v.as_str()) == Some("streaming") {
                continue;
            }
            tx.execute(
                "INSERT OR REPLACE INTO room_state VALUES (?1, ?2, ?3)",
                rusqlite::params![host, room_id, signature],
            )
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
            if !fresh {
                let archived = room
                    .get("archived")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let kind = if archived {
                    "archived"
                } else if previous.is_some() {
                    "changed"
                } else {
                    "added"
                };
                changes.push(record_change(
                    &tx,
                    host,
                    fingerprint,
                    room,
                    kind,
                    now,
                    source,
                )?);
            }
        }
        let active = rooms
            .iter()
            .filter(|r| !r.get("archived").and_then(|v| v.as_bool()).unwrap_or(false))
            .count() as i64;
        tx.execute(
            "INSERT OR REPLACE INTO heartbeats VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![host, fingerprint, now, rooms.len() as i64, active],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        tx.execute(
            "DELETE FROM changes WHERE id <= (SELECT MAX(id) FROM changes) - ?1",
            rusqlite::params![CHANNEL_FEED_KEEP],
        )
        .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        tx.commit()
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        Ok(changes)
    }

    /// Port of ChannelEvents.read's data half: change rows after
    /// `after` for the pinned (host, fingerprint) pairs, plus the
    /// feed-wide floor/latest ids the gap computation needs. Fetches
    /// one row past the page so the caller can compute `more`.
    pub fn read_changes(
        &self,
        pins: &[(String, String)],
        after: i64,
        limit: i64,
    ) -> Result<ChangesPage, OpenBotError> {
        let conn = self.conn.lock().unwrap();
        let (floor, latest): (Option<i64>, Option<i64>) = conn
            .query_row("SELECT MIN(id), MAX(id) FROM changes", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|e| OpenBotError::Unavailable(format!("channel feed store failed: {e}")))?;
        let mut events = Vec::new();
        if !pins.is_empty() {
            let where_clause = pins
                .iter()
                .map(|_| "(host=? AND fingerprint=?)")
                .collect::<Vec<_>>()
                .join(" OR ");
            let sql = format!(
                "SELECT id,host,room,name,revision,active,observed,source,kind,last_at \
                 FROM changes WHERE id>? AND ({where_clause}) ORDER BY id LIMIT ?"
            );
            let mut values: Vec<rusqlite::types::Value> =
                vec![rusqlite::types::Value::Integer(after)];
            for (host, fingerprint) in pins {
                values.push(rusqlite::types::Value::Text(host.clone()));
                values.push(rusqlite::types::Value::Text(fingerprint.clone()));
            }
            values.push(rusqlite::types::Value::Integer(limit + 1));
            let mut stmt = conn.prepare(&sql).map_err(|e| {
                OpenBotError::Unavailable(format!("channel feed store failed: {e}"))
            })?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(values.iter()), |r| {
                    Ok(json!({
                        "eventId": r.get::<_, i64>(0)?,
                        "hostId": r.get::<_, String>(1)?,
                        "channelId": r.get::<_, String>(2)?,
                        "channelName": r.get::<_, String>(3)?,
                        "revision": r.get::<_, i64>(4)?,
                        "activeTasks": r.get::<_, i64>(5)?,
                        "observedAt": r.get::<_, i64>(6)?,
                        "trigger": r.get::<_, String>(7)?,
                        "kind": r.get::<_, String>(8)?,
                        "lastMessageAt": r.get::<_, String>(9)?,
                    }))
                })
                .map_err(|e| {
                    OpenBotError::Unavailable(format!("channel feed store failed: {e}"))
                })?;
            for row in rows {
                events.push(row.map_err(|e| {
                    OpenBotError::Unavailable(format!("channel feed store failed: {e}"))
                })?);
            }
        }
        Ok((events, floor, latest))
    }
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
    /// Receipts + channel-feed store (state dir); None until
    /// OPENCODE_MCP_OPENBOT_STATE_DIR is configured and opens.
    pub store: Option<std::sync::Arc<OpenBotStore>>,
    /// Per-host channel-feed status (channel_events `status` map):
    /// in-memory only, exactly as in the facade.
    pub event_status: std::sync::Mutex<std::collections::HashMap<String, Value>>,
}

impl OpenBotModule {
    pub fn catalog(&self) -> Value {
        json!({
            "core_tools": CORE_TOOLS,
            "operations_tools": OPERATIONS_TOOLS,
            "implemented": [
                "openbot.list_hosts", "openbot.list_agents", "openbot.list_threads",
                "openbot.read_messages", "openbot.list_channels", "openbot.read_channel",
                "openbot.list_channel_tasks", "openbot.read_channel_events",
                "openbot.send_message", "openbot.send_channel_message",
                "openbot.operations (all grant-gated operations tools, phase 3)",
            ],
            "transport_configured": self.transport.is_some(),
            "policy_configured": self.policy.is_some(),
            "store_configured": self.store.is_some(),
            "note": "Phases 1-3 (issue #14): policy engine, core read tools, \
                     send receipts/dedup, the channel-events feed and all \
                     grant-gated operations tools ported; channel changes \
                     also publish as the openbot.channel_changed MCP Events \
                     type. Operations tools are listed only when a pinned \
                     host's policy makes them visible. The persistent peer \
                     watch jobs and the account login flow remain on the \
                     checklist. Listing hosts does not establish connectivity.",
        })
    }

    /// Pinned host ids from the loaded policy (the selectable values
    /// for ServerFilter event types at the MCP Events boundary).
    pub fn pinned_host_ids(&self) -> Vec<String> {
        self.policy
            .as_ref()
            .map(|policy| policy.hosts.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn store(&self) -> Result<&std::sync::Arc<OpenBotStore>, OpenBotError> {
        self.store.as_ref().ok_or_else(|| {
            OpenBotError::NotConfigured(
                "openbot state store not configured (OPENCODE_MCP_OPENBOT_STATE_DIR)".into(),
            )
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
    /// called. The facade routes calls through its persistent
    /// channel-events peer jobs when they are running (bridge.dispatch);
    /// those jobs are not ported yet (they need a long-lived framed peer
    /// process), so calls go directly to the transport, as the facade's
    /// do when no jobs exist (noted in issue #14).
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

    /// bridge.Bridge.run for a receipted op (core sends now;
    /// operation writes reuse this when their tools land): policy
    /// gate, session, then the reservation-before-I/O dance from the
    /// store. Policy is evaluated before every call, including
    /// receipt replays (operations.py's stated invariant).
    pub async fn run_receipted(
        &self,
        op: &str,
        host_id: Option<&str>,
        args: Value,
    ) -> Result<Value, OpenBotError> {
        let policy = self.policy.as_ref().ok_or_else(|| {
            OpenBotError::NotConfigured(
                "openbot policy not configured (OPENCODE_MCP_OPENBOT_POLICY_PATH)".into(),
            )
        })?;
        let mut query = prepare_query(policy, op, host_id, args)?;
        let key = query
            .get("clientMessageId")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| OpenBotError::Refused("Supply a canonical request UUID".into()))?;
        let write = is_write_op(op);
        // The facade's two uncertain messages, verbatim: writes get
        // "Outcome uncertain…", core sends get "Delivery uncertain…"
        // (yes, "thread" even for channel_send — the original's
        // wording, preserved for parity).
        let uncertain = || {
            OpenBotError::Uncertain(if write {
                "Outcome uncertain. Inspect the target before further action.".into()
            } else {
                "Delivery uncertain. Read the thread before considering a new send.".into()
            })
        };
        let token = self.session_token()?;
        let store = self.store()?;
        // Commit the reservation before doing I/O. No body or token
        // is stored: the digest binds the exact query, the receipt is
        // the peer's result (scrubbed first for operation writes).
        let digest = send_digest(&query);
        match store.reserve(&key, &digest)? {
            ReserveOutcome::Fresh => {}
            ReserveOutcome::Replay(receipt) => return Ok(receipt),
            ReserveOutcome::Conflict => {
                return Err(OpenBotError::Refused(
                    "Request ID is already bound to a different send".into(),
                ));
            }
            ReserveOutcome::Uncertain => {
                return Err(uncertain());
            }
        }
        query["token"] = json!(token);
        let result = match self.transport()?.call(query.clone()).await {
            Ok(result) => result,
            // A peer preflight refusal is safe to surface as-is; the
            // reservation stays for the same UUID + inputs.
            Err(e @ OpenBotError::Refused(_)) => return Err(e),
            Err(_) => return Err(uncertain()),
        };
        // Result validation, facade order: the peer must echo the
        // request id, then the op-specific acceptance shape. Any
        // failure lands in the same uncertain bucket as a transport
        // error — the send may have happened.
        let validated = (|| -> Result<Value, OpenBotError> {
            if result.get("clientMessageId").and_then(|v| v.as_str()) != Some(key.as_str()) {
                return Err(uncertain());
            }
            if write {
                return scrub_receipt(&query, &result).map_err(|_| uncertain());
            }
            if op == "channel_send" {
                let channel_ok = result.get("accepted") == Some(&json!(true))
                    && result.get("channelId") == query.get("channelId");
                if !channel_ok {
                    return Err(uncertain());
                }
                return Ok(result.clone());
            }
            if result
                .get("messageId")
                .is_none_or(|v| v.is_null() || v == &json!(""))
            {
                return Err(uncertain());
            }
            Ok(result.clone())
        })();
        let receipt = validated?;
        store.complete(&key, &receipt)?;
        Ok(receipt)
    }

    /// `send` op through the receipt store (facade send_message).
    /// Arg nulls are carried exactly as the facade's kwargs build
    /// them, so the reservation digest matches the facade's inputs.
    pub async fn send_message(
        &self,
        host_id: &str,
        agent_id: &str,
        request_id: &str,
        text: &str,
        task_id: Option<&str>,
    ) -> Result<Value, OpenBotError> {
        self.run_receipted(
            "send",
            Some(host_id),
            json!({
                "agentId": agent_id,
                "taskId": task_id,
                "text": text,
                "clientMessageId": request_id,
            }),
        )
        .await
    }

    /// `channel_send` op through the receipt store (facade
    /// send_channel_message). The parameter list mirrors the
    /// facade's tool kwargs one-for-one.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_channel_message(
        &self,
        host_id: &str,
        channel_id: &str,
        request_id: &str,
        text: &str,
        recipient_agent_id: Option<&str>,
        reply_to_message_id: Option<&str>,
        before_sequence: Option<u64>,
    ) -> Result<Value, OpenBotError> {
        self.run_receipted(
            "channel_send",
            Some(host_id),
            json!({
                "channelId": channel_id,
                "clientMessageId": request_id,
                "text": text,
                "recipientAgentId": recipient_agent_id,
                "replyToMessageId": reply_to_message_id,
                "beforeSequence": before_sequence,
            }),
        )
        .await
    }

    /// Port of ChannelEvents.record as an ingest API: fold one peer
    /// snapshot for a pinned host into the durable feed and refresh
    /// the host's in-memory status. Returns the change records the
    /// snapshot produced (the publisher's delivery payloads). The
    /// persistent watch loop that produces snapshots in the facade
    /// needs a long-lived framed peer process; the one-shot
    /// NativePeerTransport is unchanged this phase, so snapshots are
    /// ingested through here (tests, and the future watch job).
    pub fn ingest_snapshot(
        &self,
        host_id: &str,
        packet: &Value,
    ) -> Result<Vec<Value>, OpenBotError> {
        let policy = self.policy.as_ref().ok_or_else(|| {
            OpenBotError::NotConfigured(
                "openbot policy not configured (OPENCODE_MCP_OPENBOT_POLICY_PATH)".into(),
            )
        })?;
        let host = policy
            .hosts
            .get(host_id)
            .ok_or_else(|| OpenBotError::Refused("Host is not pinned".into()))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let changes = self
            .store()?
            .record_snapshot(host_id, &host.fingerprint, packet, now)?;
        let rooms = packet
            .get("rooms")
            .and_then(|v| v.as_array())
            .map(|r| r.len())
            .unwrap_or(0);
        let active = packet
            .get("rooms")
            .and_then(|v| v.as_array())
            .map(|rs| {
                rs.iter()
                    .filter(|r| !r.get("archived").and_then(|v| v.as_bool()).unwrap_or(false))
                    .count()
            })
            .unwrap_or(0);
        self.event_status.lock().unwrap().insert(
            host_id.to_string(),
            json!({
                "state": "connected",
                "lastSync": now,
                "channels": rooms,
                "activeChannels": active,
            }),
        );
        Ok(changes)
    }

    /// Port of the facade's read_channel_events tool:
    /// ChannelEvents.read over the durable feed. Host order is the
    /// policy's sorted host order (the facade preserves policy-file
    /// insertion order; the values are the same set).
    pub fn read_channel_events(&self, after: i64, limit: i64) -> Result<Value, OpenBotError> {
        let policy = self.policy.as_ref().ok_or_else(|| {
            OpenBotError::NotConfigured(
                "openbot policy not configured (OPENCODE_MCP_OPENBOT_POLICY_PATH)".into(),
            )
        })?;
        let limit = limit.clamp(1, 100);
        let pins: Vec<(String, String)> = policy
            .hosts
            .iter()
            .map(|(id, host)| (id.clone(), host.fingerprint.clone()))
            .collect();
        let (fetched, floor, latest) = self.store()?.read_changes(&pins, after, limit)?;
        let more = fetched.len() as i64 > limit;
        let shown: Vec<Value> = fetched.into_iter().take(limit as usize).collect();
        let next_cursor = shown
            .last()
            .and_then(|e| e.get("eventId").and_then(|v| v.as_i64()))
            .unwrap_or(after);
        let status = self.event_status.lock().unwrap();
        let hosts: Vec<Value> = pins
            .iter()
            .map(|(id, _)| {
                let mut entry = json!({"hostId": id});
                match status.get(id) {
                    Some(state) => {
                        if let (Some(entry_obj), Some(state_obj)) =
                            (entry.as_object_mut(), state.as_object())
                        {
                            for (k, v) in state_obj {
                                entry_obj.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    None => entry["state"] = json!("not_started"),
                }
                entry
            })
            .collect();
        Ok(json!({
            "events": shown,
            "more": more,
            "latestEventId": latest.unwrap_or(0),
            "nextCursor": next_cursor,
            "gap": floor.is_some_and(|f| after < f - 1),
            "hosts": hosts,
        }))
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

    /// One operations tool (operations.register): the facade's
    /// tool-layer validation runs first (validate_operation_args,
    /// including its transforms), then reads go through the plain
    /// policy gate and writes through the receipt store — the same
    /// run_receipted path as the core sends, no new send path.
    /// get_host_status additionally merges the facade wrapper's
    /// policyTools enrichment.
    pub async fn run_operation(
        &self,
        op: &str,
        host_id: &str,
        args: Value,
    ) -> Result<Value, OpenBotError> {
        if !is_valid_id(host_id) {
            return Err(invalid_arg("host_id is not a valid Id"));
        }
        let args = validate_operation_args(op, args)?;
        if op == "get_host_status" {
            let mut result = self.run_core(op, Some(host_id), args).await?;
            let policy = self.policy.as_ref().ok_or_else(|| {
                OpenBotError::NotConfigured(
                    "openbot policy not configured (OPENCODE_MCP_OPENBOT_POLICY_PATH)".into(),
                )
            })?;
            let host = policy
                .hosts
                .get(host_id)
                .ok_or_else(|| OpenBotError::Refused("Host is not pinned".into()))?;
            let mut tools: Vec<&str> = OPERATIONS_TOOLS
                .iter()
                .map(|name| name.strip_prefix("openbot.").unwrap_or(name))
                .filter(|name| visible(host, name))
                .collect();
            tools.sort_unstable();
            result["policyTools"] = json!(tools);
            return Ok(result);
        }
        if is_read_op(op) {
            return self.run_core(op, Some(host_id), args).await;
        }
        self.run_receipted(op, Some(host_id), args).await
    }
}

// ---- Operation tool argument validation (phase 3, issue #14) ----
//
// Port of the facade's tool-layer validation (operations.py register()
// signatures, the pydantic field types and the model validators).
// FastMCP validates arguments before the tool body runs, so this runs
// before the policy gate in prepare_query — a malformed call is
// refused even for an unpinned host, exactly as in the facade. It also
// performs the facade's argument transforms: request_id becomes the
// canonical clientMessageId (change() sends str(UUID)), routine owner
// fields become agentId/channelId (the owner() helper; list_routines
// is the exception and keeps ownerKind/ownerId), the answers list
// becomes the {question_id: choices} map, and strip_whitespace field
// types (Name/Title/Text, Custom.expression) are trimmed in place.
// Error strings the facade defines verbatim are preserved; generic
// field failures use a short field-named message (pydantic's own
// wording is not part of the wire behaviour).

fn invalid_arg(message: &str) -> OpenBotError {
    OpenBotError::Refused(message.into())
}

fn strict_int(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok())),
        _ => None,
    }
}

fn present<'a>(args: &'a Value, key: &str) -> Option<&'a Value> {
    args.get(key).filter(|v| !v.is_null())
}

fn check_id(value: &Value, field: &str) -> Result<(), OpenBotError> {
    match value.as_str() {
        Some(s) if is_valid_id(s) => Ok(()),
        _ => Err(invalid_arg(&format!("{field} is not a valid Id"))),
    }
}

fn check_digest(value: &Value, field: &str) -> Result<(), OpenBotError> {
    match value.as_str() {
        Some(s) if is_valid_digest(s) => Ok(()),
        _ => Err(invalid_arg(&format!("{field} is not a valid Digest"))),
    }
}

fn check_int_range(value: &Value, field: &str, min: i64, max: i64) -> Result<(), OpenBotError> {
    match strict_int(value) {
        Some(n) if (min..=max).contains(&n) => Ok(()),
        _ => Err(invalid_arg(&format!(
            "{field} must be an integer between {min} and {max}"
        ))),
    }
}

/// Sequence: 0 ..= 2^53-1 (operations.Sequence).
fn check_sequence(value: &Value, field: &str) -> Result<(), OpenBotError> {
    check_int_range(value, field, 0, 9_007_199_254_740_991)
}

fn check_text(
    value: &Value,
    field: &str,
    min: usize,
    max: usize,
    nonblank: bool,
) -> Result<(), OpenBotError> {
    match value.as_str() {
        Some(s)
            if (min..=max).contains(&s.chars().count())
                && (!nonblank || s.chars().any(|c| !c.is_whitespace())) =>
        {
            Ok(())
        }
        _ => Err(invalid_arg(&format!(
            "{field} must be between {min} and {max} characters"
        ))),
    }
}

fn check_enum(value: &Value, field: &str, allowed: &[&str]) -> Result<(), OpenBotError> {
    match value.as_str() {
        Some(s) if allowed.contains(&s) => Ok(()),
        _ => Err(invalid_arg(&format!("{field} is not an allowed value"))),
    }
}

fn check_bool(value: &Value, field: &str) -> Result<(), OpenBotError> {
    if value.is_boolean() {
        Ok(())
    } else {
        Err(invalid_arg(&format!("{field} must be a boolean")))
    }
}

fn check_pending_id(value: &Value) -> Result<(), OpenBotError> {
    match value {
        Value::String(s) if (1..=128).contains(&s.chars().count()) => Ok(()),
        Value::Number(_) => check_int_range(
            value,
            "pendingId",
            -9_007_199_254_740_991,
            9_007_199_254_740_991,
        ),
        _ => Err(invalid_arg("pendingId is not a valid PendingId")),
    }
}

fn check_hour(value: &Value, field: &str) -> Result<(), OpenBotError> {
    let ok = value.as_str().is_some_and(|s| {
        let b = s.as_bytes();
        b.len() == 5
            && b[2] == b':'
            && b[..2].iter().all(|c| c.is_ascii_digit())
            && b[3..].iter().all(|c| c.is_ascii_digit())
            && s[..2].parse::<u32>().is_ok_and(|h| h <= 23)
            && s[3..].parse::<u32>().is_ok_and(|m| m <= 59)
    });
    if ok {
        Ok(())
    } else {
        Err(invalid_arg(&format!(
            "{field} must be a 24-hour HH:MM time"
        )))
    }
}

fn valid_calendar_date(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
        || !parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let (year, month, day) = (
        parts[0].parse::<i64>().unwrap_or(0),
        parts[1].parse::<i64>().unwrap_or(0),
        parts[2].parse::<i64>().unwrap_or(0),
    );
    if !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    day <= days[(month - 1) as usize]
}

/// AwareDatetime, approximated: an ISO date + time carrying a UTC
/// offset (`Z` or ±HH:MM). Pydantic accepts more spellings; the peer
/// only ever sees the facade's own serialised form.
fn check_aware_datetime(value: &Value, field: &str) -> Result<(), OpenBotError> {
    let ok = value.as_str().is_some_and(|s| {
        let (date, rest) = match s.split_once(['T', ' ']) {
            Some(pair) => pair,
            None => return false,
        };
        if !valid_calendar_date(date) {
            return false;
        }
        let time_len = rest.find(['Z', '+', '-']).unwrap_or(usize::MAX);
        if time_len == usize::MAX {
            return false;
        }
        let (time, offset) = rest.split_at(time_len);
        let tparts: Vec<&str> = time.split(':').collect();
        let time_ok = (tparts.len() == 2 || tparts.len() == 3)
            && tparts[0].len() == 2
            && tparts[0].parse::<u32>().is_ok_and(|h| h <= 23)
            && tparts[1].len() == 2
            && tparts[1].parse::<u32>().is_ok_and(|m| m <= 59)
            && (tparts.len() == 2
                || tparts[2].split('.').next().is_some_and(|sec| {
                    sec.len() == 2 && sec.parse::<u32>().is_ok_and(|v| v <= 60)
                }));
        let offset_ok = offset == "Z" || {
            let b = offset.as_bytes();
            b.len() == 6
                && (b[0] == b'+' || b[0] == b'-')
                && b[3] == b':'
                && offset[1..3].parse::<u32>().is_ok_and(|h| h <= 23)
                && offset[4..6].parse::<u32>().is_ok_and(|m| m <= 59)
        };
        time_ok && offset_ok
    });
    if ok {
        Ok(())
    } else {
        Err(invalid_arg(&format!(
            "{field} must be a timezone-aware datetime"
        )))
    }
}

/// IANA zone check mirroring zoneinfo.ZoneInfo: the facade resolves
/// names against the system tz database (or the tzdata package); this
/// checks the same system database. Path-shaped names are rejected
/// the way ZoneInfo rejects them.
fn check_timezone(value: &Value) -> Result<(), OpenBotError> {
    let Some(name) = value.as_str() else {
        return Err(invalid_arg("timezone must be a string"));
    };
    if name.is_empty()
        || name.chars().count() > 128
        || name.starts_with('/')
        || name.contains('\\')
        || name.split('/').any(|part| part == ".." || part.is_empty())
    {
        return Err(invalid_arg("Use an IANA time zone"));
    }
    let path = std::path::Path::new("/usr/share/zoneinfo").join(name);
    if path.is_file() {
        Ok(())
    } else {
        Err(invalid_arg("Use an IANA time zone"))
    }
}

fn check_no_extra(object: &Value, allowed: &[&str], field: &str) -> Result<(), OpenBotError> {
    match object.as_object() {
        Some(map) if map.keys().all(|k| allowed.contains(&k.as_str())) => Ok(()),
        Some(_) => Err(invalid_arg(&format!("{field} has an unknown field"))),
        None => Err(invalid_arg(&format!("{field} must be an object"))),
    }
}

fn check_int_list(
    value: &Value,
    field: &str,
    min_len: usize,
    max_len: usize,
    min: i64,
    max: i64,
) -> Result<(), OpenBotError> {
    match value.as_array() {
        Some(items)
            if (min_len..=max_len).contains(&items.len())
                && items
                    .iter()
                    .all(|i| strict_int(i).is_some_and(|n| (min..=max).contains(&n))) =>
        {
            Ok(())
        }
        _ => Err(invalid_arg(&format!("{field} is not a valid list"))),
    }
}

fn check_schedule(value: &Value, field: &str) -> Result<(), OpenBotError> {
    let Some(kind) = value.get("kind").and_then(|k| k.as_str()) else {
        return Err(invalid_arg(&format!("{field} must be a schedule object")));
    };
    match kind {
        "hourly" => {
            check_no_extra(value, &["kind", "minute"], field)?;
            check_int_range(&value["minute"], "minute", 0, 59)
        }
        "daily" | "weekdays" => {
            check_no_extra(value, &["kind", "time"], field)?;
            check_hour(&value["time"], "time")
        }
        "weekly" => {
            check_no_extra(value, &["kind", "weekday", "time"], field)?;
            check_int_range(&value["weekday"], "weekday", 0, 6)?;
            check_hour(&value["time"], "time")
        }
        "monthly" => {
            check_no_extra(value, &["kind", "day", "time"], field)?;
            check_int_range(&value["day"], "day", 1, 31)?;
            check_hour(&value["time"], "time")
        }
        "once" => {
            check_no_extra(value, &["kind", "date", "time"], field)?;
            match value["date"].as_str() {
                Some(date) if valid_calendar_date(date) => {}
                _ => return Err(invalid_arg("date must be a valid calendar date")),
            }
            check_hour(&value["time"], "time")
        }
        "interval" => {
            check_no_extra(value, &["kind", "amount", "unit", "anchorAt"], field)?;
            check_int_range(&value["amount"], "amount", 1, 100_000)?;
            check_enum(&value["unit"], "unit", &["minutes", "hours", "days"])?;
            if value["unit"].as_str() == Some("minutes")
                && strict_int(&value["amount"]).is_some_and(|n| n < 3)
            {
                return Err(invalid_arg("The minimum interval is three minutes"));
            }
            check_aware_datetime(&value["anchorAt"], "anchorAt")
        }
        "custom" => {
            check_no_extra(value, &["kind", "expression"], field)?;
            check_text(&value["expression"], "expression", 1, 255, false)
        }
        "advanced" => {
            check_no_extra(value, &["kind", "months", "days", "time"], field)?;
            check_int_list(&value["months"], "months", 1, 12, 1, 12)?;
            let days = &value["days"];
            match days.get("kind").and_then(|k| k.as_str()) {
                Some("every-day") => check_no_extra(days, &["kind"], "days")?,
                Some("days-of-week") => {
                    check_no_extra(days, &["kind", "days"], "days")?;
                    check_int_list(&days["days"], "days", 1, 7, 0, 6)?;
                }
                Some("days-of-month") => {
                    check_no_extra(days, &["kind", "days"], "days")?;
                    check_int_list(&days["days"], "days", 1, 31, 1, 31)?;
                }
                _ => return Err(invalid_arg("days must be a schedule days object")),
            }
            let time = &value["time"];
            match time.get("kind").and_then(|k| k.as_str()) {
                Some("at-time") => {
                    check_no_extra(time, &["kind", "time"], "time")?;
                    check_hour(&time["time"], "time")?;
                }
                Some("every") => {
                    check_no_extra(time, &["kind", "amount", "unit"], "time")?;
                    check_int_range(&time["amount"], "amount", 1, 100_000)?;
                    check_enum(&time["unit"], "unit", &["minutes", "hours"])?;
                    if time["unit"].as_str() == Some("minutes")
                        && strict_int(&time["amount"]).is_some_and(|n| n < 3)
                    {
                        return Err(invalid_arg("The minimum interval is three minutes"));
                    }
                }
                _ => return Err(invalid_arg("time must be a schedule time object")),
            }
            Ok(())
        }
        _ => Err(invalid_arg(&format!(
            "{field} has an unknown schedule kind"
        ))),
    }
}

/// operations.Routine (create_routine's `changes` payload).
fn check_routine(value: &Value) -> Result<(), OpenBotError> {
    check_no_extra(
        value,
        &[
            "name",
            "instruction",
            "timezone",
            "schedule",
            "active",
            "runIn",
            "missedPolicy",
            "limitPolicy",
        ],
        "routine",
    )?;
    check_text(&value["name"], "name", 1, 80, false)?;
    check_text(&value["instruction"], "instruction", 1, 32_000, true)?;
    check_timezone(&value["timezone"])?;
    check_schedule(&value["schedule"], "schedule")?;
    if let Some(active) = present(value, "active") {
        check_bool(active, "active")?;
    }
    if let Some(run_in) = present(value, "runIn") {
        check_enum(run_in, "runIn", &["chat", "thread"])?;
    }
    if let Some(policy) = present(value, "missedPolicy") {
        check_enum(policy, "missedPolicy", &["skip", "run-once"])?;
    }
    if let Some(policy) = present(value, "limitPolicy") {
        check_enum(policy, "limitPolicy", &["skip", "wait"])?;
    }
    Ok(())
}

/// The Patch base rule: at least one non-null change.
fn check_patch_nonempty(value: &Value) -> Result<(), OpenBotError> {
    match value.as_object() {
        Some(map) if map.values().any(|v| !v.is_null()) => Ok(()),
        _ => Err(invalid_arg("Supply at least one change")),
    }
}

fn check_routine_patch(value: &Value) -> Result<(), OpenBotError> {
    check_no_extra(
        value,
        &[
            "name",
            "instruction",
            "active",
            "schedule",
            "runIn",
            "missedPolicy",
            "limitPolicy",
        ],
        "changes",
    )?;
    check_patch_nonempty(value)?;
    if let Some(name) = present(value, "name") {
        check_text(name, "name", 1, 80, false)?;
    }
    if let Some(instruction) = present(value, "instruction") {
        check_text(instruction, "instruction", 1, 32_000, true)?;
    }
    if let Some(active) = present(value, "active") {
        check_bool(active, "active")?;
    }
    if let Some(schedule) = present(value, "schedule") {
        check_schedule(schedule, "schedule")?;
    }
    if let Some(run_in) = present(value, "runIn") {
        check_enum(run_in, "runIn", &["chat", "thread"])?;
    }
    if let Some(policy) = present(value, "missedPolicy") {
        check_enum(policy, "missedPolicy", &["skip", "run-once"])?;
    }
    if let Some(policy) = present(value, "limitPolicy") {
        check_enum(policy, "limitPolicy", &["skip", "wait"])?;
    }
    Ok(())
}

fn check_profile_patch(value: &Value) -> Result<(), OpenBotError> {
    check_no_extra(
        value,
        &[
            "name",
            "title",
            "description",
            "notifications",
            "provider",
            "model",
            "reasoningEffort",
        ],
        "changes",
    )?;
    check_patch_nonempty(value)?;
    if let Some(name) = present(value, "name") {
        check_text(name, "name", 1, 80, false)?;
    }
    if let Some(title) = present(value, "title") {
        check_text(title, "title", 1, 120, false)?;
    }
    if let Some(description) = present(value, "description") {
        check_text(description, "description", 0, 2_000, false)?;
    }
    if let Some(notifications) = present(value, "notifications") {
        check_bool(notifications, "notifications")?;
    }
    if let Some(provider) = present(value, "provider") {
        check_id(provider, "provider")?;
    }
    if let Some(model) = present(value, "model") {
        check_text(model, "model", 1, 160, false)?;
    }
    if let Some(effort) = present(value, "reasoningEffort") {
        check_enum(
            effort,
            "reasoningEffort",
            &[
                "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra",
            ],
        )?;
    }
    if present(value, "model").is_some() != present(value, "provider").is_some() {
        return Err(invalid_arg("Specify both provider and model"));
    }
    Ok(())
}

fn check_channel_patch(value: &Value) -> Result<(), OpenBotError> {
    check_no_extra(
        value,
        &["name", "title", "instructions", "leadAgentId", "members"],
        "changes",
    )?;
    check_patch_nonempty(value)?;
    if let Some(name) = present(value, "name") {
        check_text(name, "name", 1, 80, false)?;
    }
    if let Some(title) = present(value, "title") {
        check_text(title, "title", 1, 120, false)?;
    }
    if let Some(instructions) = present(value, "instructions") {
        check_text(instructions, "instructions", 0, 2_000, false)?;
    }
    if let Some(lead) = present(value, "leadAgentId") {
        check_id(lead, "leadAgentId")?;
    }
    if let Some(members) = present(value, "members") {
        check_id_list(members, "members", 1, 100)?;
    }
    Ok(())
}

fn check_id_list(
    value: &Value,
    field: &str,
    min: usize,
    max: usize,
) -> Result<Vec<String>, OpenBotError> {
    match value.as_array() {
        Some(items) if (min..=max).contains(&items.len()) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                check_id(item, field)?;
                out.push(item.as_str().unwrap_or_default().to_string());
            }
            Ok(out)
        }
        _ => Err(invalid_arg(&format!(
            "{field} must be a list of {min} to {max} Ids"
        ))),
    }
}

/// Python UUID parsing as change() applies it: braces / urn prefix /
/// missing hyphens / upper case all canonicalise via str(UUID).
fn canonicalize_uuid(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_string();
    if let Some(rest) = s.strip_prefix("urn:uuid:") {
        s = rest.to_string();
    }
    if s.starts_with('{') && s.ends_with('}') {
        s = s[1..s.len() - 1].to_string();
    }
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let hex = hex.to_lowercase();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// Custom schedule expressions are a strip type too, nested inside
/// the schedule object.
fn trim_schedule_expression(changes: &mut Value) {
    if changes
        .get("schedule")
        .and_then(|s| s.get("kind"))
        .and_then(|k| k.as_str())
        == Some("custom")
        && let Some(schedule) = changes.get_mut("schedule")
    {
        trim_field(schedule, "expression");
    }
}

/// Trim a strip_whitespace field in place (Name/Title/Text types and
/// the broadcast text), as pydantic hands the stripped value onward.
fn trim_field(args: &mut Value, key: &str) {
    if let Some(text) = args
        .get_mut(key)
        .and_then(|v| v.as_str())
        .map(str::to_string)
    {
        args[key] = json!(text.trim());
    }
}

/// Validate + transform one operations call's arguments. `args` uses
/// the facade's query field names (camelCase), as the tool handlers
/// build them; the returned object is what prepare_query gates and
/// the peer receives.
pub fn validate_operation_args(op: &str, mut args: Value) -> Result<Value, OpenBotError> {
    if !is_operation_tool(op) {
        return Err(invalid_arg("Unknown operation"));
    }
    // Ids shared by many ops.
    for key in [
        "agentId",
        "channelId",
        "workflowId",
        "routineId",
        "taskId",
        "turnId",
        "deliveryId",
        "waitId",
        "runId",
        "stepId",
        "recipientAgentId",
        "expectedTurnId",
        "leadAgentId",
    ] {
        if let Some(value) = present(&args, key) {
            check_id(value, key)?;
        }
    }
    if let Some(digest) = present(&args, "reviewDigest") {
        check_digest(digest, "reviewDigest")?;
    }
    if let Some(pending) = present(&args, "pendingId") {
        check_pending_id(pending)?;
    }
    if let Some(offset) = present(&args, "offset") {
        check_sequence(offset, "offset")?;
    }
    // Per-op limit flavour: Page (1..10) vs Limit (1..50).
    if let Some(limit) = present(&args, "limit") {
        let max = match op {
            "list_agent_activity" | "list_pending_questions" | "list_routines" => 10,
            _ => 50,
        };
        check_int_range(limit, "limit", 1, max)?;
    }
    if let Some(revision) = present(&args, "expectedRevision") {
        check_sequence(revision, "expectedRevision")?;
    }
    if let Some(before) = present(&args, "beforeSequence") {
        check_sequence(before, "beforeSequence")?;
    }
    for key in ["name", "title", "text"] {
        trim_field(&mut args, key);
    }

    match op {
        // ---- reads ----
        "get_host_status" | "get_agent_profile" | "list_agent_skills" | "list_agent_waits"
        | "get_usage" => {}
        "list_models" | "list_workflows" => {}
        "list_attention" => {
            if let Some(kind) = present(&args, "kind") {
                check_enum(
                    kind,
                    "kind",
                    &["approval", "question", "takeover", "failed", "reply"],
                )?;
            }
        }
        "list_agent_activity" | "list_pending_questions" | "list_queue" => {}
        "list_archived_threads" => {
            if let Some(before) = present(&args, "before") {
                check_no_extra(before, &["updatedAt", "threadId"], "before")?;
                check_text(&before["updatedAt"], "updatedAt", 1, 160, false)?;
                check_id(&before["threadId"], "threadId")?;
            }
        }
        "read_message_page" => {
            if let Some(before) = present(&args, "before") {
                check_text(before, "before", 1, 1024, false)?;
            }
            if present(&args, "taskId").is_some() && present(&args, "before").is_none() {
                return Err(invalid_arg("Supply a task message ID from read_messages"));
            }
        }
        "read_agent_instructions" => {}
        "read_pending_approval" => {}
        "list_routines" => {
            check_enum(&args["ownerKind"], "ownerKind", &["agent", "channel"])?;
            if let Some(owner_id) = present(&args, "ownerId") {
                check_id(owner_id, "ownerId")?;
            }
        }
        "read_routine" | "list_routine_runs" | "list_webhook_activity" => {
            map_routine_owner(&mut args)?;
        }
        "read_workflow" => {}
        "list_workflow_runs" => {
            if let Some(before) = present(&args, "before") {
                check_text(before, "before", 1, 160, false)?;
            }
        }
        "read_workflow_run" => {}
        // ---- writes ----
        _ => {
            let raw = args
                .get("clientMessageId")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let canonical = canonicalize_uuid(&raw)
                .ok_or_else(|| invalid_arg("Input should be a valid UUID"))?;
            args["clientMessageId"] = json!(canonical);
        }
    }

    match op {
        "respond_to_approval" => {
            check_enum(&args["decision"], "decision", &["accept", "decline"])?;
        }
        "answer_question" => {
            let answers = args
                .get("answers")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if answers.is_empty() || answers.len() > 32 {
                return Err(invalid_arg("answers must be a list of 1 to 32 answers"));
            }
            let mut mapped = serde_json::Map::new();
            let mut total = 0usize;
            for answer in &answers {
                check_no_extra(answer, &["question_id", "choices"], "answers")?;
                check_id(&answer["question_id"], "question_id")?;
                let question = answer["question_id"].as_str().unwrap_or_default();
                let choices = answer
                    .get("choices")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if choices.is_empty() || choices.len() > 32 {
                    return Err(invalid_arg("choices must be a list of 1 to 32 answers"));
                }
                let mut texts = Vec::with_capacity(choices.len());
                for choice in &choices {
                    // Text strips before its length check (pydantic order).
                    let text = choice.as_str().unwrap_or_default().trim().to_string();
                    check_text(&json!(text), "choices", 1, 8000, false)?;
                    total += text.chars().count();
                    texts.push(json!(text));
                }
                if mapped.insert(question.to_string(), json!(texts)).is_some() {
                    return Err(invalid_arg("Duplicate question or answers too long"));
                }
            }
            if total > 32_000 {
                return Err(invalid_arg("Duplicate question or answers too long"));
            }
            args["answers"] = Value::Object(mapped);
        }
        "update_agent_instructions" => {
            check_text(&args["text"], "text", 1, 32_000, true)?;
        }
        "update_agent_profile" => {
            // ProfilePatch name/title are strip types: trim first.
            if let Some(changes) = args.get_mut("changes") {
                for key in ["name", "title"] {
                    trim_field(changes, key);
                }
            }
            check_profile_patch(&args["changes"])?;
        }
        "cancel_wait" | "stop_workflow_run" => {}
        "start_thread" => {
            check_text(&args["text"], "text", 1, 8000, false)?;
        }
        "control_thread" => {
            check_enum(&args["action"], "action", &["stop", "close", "reopen"])?;
        }
        "rename_thread" => {
            check_text(&args["title"], "title", 1, 120, false)?;
        }
        "control_turn" => {
            check_enum(
                &args["action"],
                "action",
                &["interrupt", "retry", "acknowledge_failure"],
            )?;
        }
        "control_queued_message" => {
            check_enum(&args["action"], "action", &["cancel", "steer", "update"])?;
            let action = args["action"].as_str().unwrap_or_default().to_string();
            let has_text = present(&args, "text").is_some();
            let has_turn = present(&args, "expectedTurnId").is_some();
            if (action == "update") != has_text || (action == "steer") != has_turn {
                return Err(invalid_arg(
                    "Supply only the fields for the selected queue action",
                ));
            }
            if let Some(text) = present(&args, "text") {
                check_text(text, "text", 1, 8000, false)?;
            }
        }
        "reorder_queue" => {
            let ids = check_id_list(&args["deliveryIds"], "deliveryIds", 1, 100)?;
            let mut unique = ids.clone();
            unique.sort();
            unique.dedup();
            if unique.len() != ids.len() {
                return Err(invalid_arg("Duplicate delivery IDs"));
            }
        }
        "control_channel_task" => {
            check_enum(
                &args["action"],
                "action",
                &["stop", "resume", "reassign", "cancel"],
            )?;
            let reassign = args["action"].as_str() == Some("reassign");
            if reassign != present(&args, "recipientAgentId").is_some() {
                return Err(invalid_arg("Specify a recipient only for reassignment"));
            }
        }
        "update_channel" => {
            if let Some(changes) = args.get_mut("changes") {
                for key in ["name", "title"] {
                    trim_field(changes, key);
                }
            }
            check_channel_patch(&args["changes"])?;
        }
        "set_channel_archived" => {
            check_bool(&args["archived"], "archived")?;
        }
        "set_workflow_paused" => {
            check_bool(&args["paused"], "paused")?;
        }
        "start_workflow" | "retry_workflow_step" => {}
        "decide_workflow_step" => {
            check_bool(&args["approved"], "approved")?;
        }
        "create_routine" => {
            let owner_kind = map_routine_owner(&mut args)?;
            if let Some(changes) = args.get_mut("changes") {
                trim_field(changes, "name");
                trim_schedule_expression(changes);
            }
            check_routine(&args["changes"])?;
            let changes = args["changes"].clone();
            if owner_kind == "channel" && present(&changes, "runIn").is_some() {
                return Err(invalid_arg("Channel routines cannot set runIn"));
            }
        }
        "update_routine" => {
            let owner_kind = map_routine_owner(&mut args)?;
            if let Some(changes) = args.get_mut("changes") {
                trim_field(changes, "name");
                trim_schedule_expression(changes);
            }
            check_routine_patch(&args["changes"])?;
            let changes = args["changes"].clone();
            if owner_kind == "channel" && present(&changes, "runIn").is_some() {
                return Err(invalid_arg("Channel routines cannot set runIn"));
            }
        }
        "test_routine" | "delete_routine" => {
            map_routine_owner(&mut args)?;
        }
        "create_agent" => {
            check_text(&args["name"], "name", 1, 80, false)?;
            check_text(&args["description"], "description", 0, 2_000, false)?;
            trim_field(&mut args, "initialMessage");
            check_text(&args["initialMessage"], "initialMessage", 1, 8000, false)?;
            if present(&args, "provider").is_some() != present(&args, "model").is_some() {
                return Err(invalid_arg("Specify both provider and model"));
            }
            if let Some(provider) = present(&args, "provider") {
                check_id(provider, "provider")?;
            }
            if let Some(model) = present(&args, "model") {
                check_text(model, "model", 1, 160, false)?;
            }
        }
        "create_channel" => {
            check_text(&args["name"], "name", 1, 80, false)?;
            check_text(&args["title"], "title", 1, 120, false)?;
            check_text(&args["instructions"], "instructions", 0, 2_000, false)?;
            let members = check_id_list(&args["members"], "members", 1, 100)?;
            let lead = args["leadAgentId"].as_str().unwrap_or_default();
            let mut unique = members.clone();
            unique.sort();
            unique.dedup();
            if !members.iter().any(|m| m == lead) || unique.len() != members.len() {
                return Err(invalid_arg("Expected distinct members including the lead"));
            }
        }
        "broadcast_channel_message" => {
            check_text(&args["text"], "text", 1, 7990, false)?;
        }
        _ => {}
    }
    Ok(args)
}

/// The facade's owner() helper for routine ops: ownerKind/ownerId
/// become exactly one of agentId/channelId in the query. Returns the
/// owner kind for the runIn rules.
fn map_routine_owner(args: &mut Value) -> Result<String, OpenBotError> {
    let kind = args
        .get("ownerKind")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    check_enum(&json!(kind), "ownerKind", &["agent", "channel"])?;
    let owner_id = args
        .get("ownerId")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    check_id(&json!(owner_id), "ownerId")?;
    if let Some(object) = args.as_object_mut() {
        object.remove("ownerKind");
        object.remove("ownerId");
        let key = if kind == "agent" {
            "agentId"
        } else {
            "channelId"
        };
        object.insert(key.to_string(), json!(owner_id));
    }
    Ok(kind)
}

/// Conditional registration (operations.register): an operations tool
/// is listed only when some pinned host's policy makes it visible.
pub fn any_host_visible(policy: Option<&Policy>, op: &str) -> bool {
    match policy {
        Some(policy) => policy.hosts.values().any(|host| visible(host, op)),
        None => false,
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
            store: Some(std::sync::Arc::new(
                OpenBotStore::open(&dir.join("receipts.sqlite")).unwrap(),
            )),
            event_status: std::sync::Mutex::new(std::collections::HashMap::new()),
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

    // ---- Phase 2: receipts/dedup, send wiring, channel feed ----

    #[test]
    fn python_json_dumps_matches_python_canonical_form() {
        // json.dumps({"b": 1, "a": [True, None, "x"]}, sort_keys=True)
        assert_eq!(
            python_json_dumps(&json!({"b": 1, "a": [true, null, "x"]})),
            "{\"a\": [true, null, \"x\"], \"b\": 1}"
        );
        // ensure_ascii: accented + astral chars become \uXXXX (surrogate pair).
        assert_eq!(
            python_json_dumps(&json!({"t": "café 😀"})),
            "{\"t\": \"caf\\u00e9 \\ud83d\\ude00\"}"
        );
        assert_eq!(
            python_json_dumps(&json!({"t": "a\"b\\c\nd"})),
            "{\"t\": \"a\\\"b\\\\c\\nd\"}"
        );
        // Digest binds inputs: same query, same digest; different text differs.
        let q = json!({"op": "send", "text": "Check"});
        assert_eq!(send_digest(&q), send_digest(&q.clone()));
        assert_ne!(
            send_digest(&q),
            send_digest(&json!({"op": "send", "text": "Other"}))
        );
    }

    #[test]
    fn scrub_receipt_matches_operations_receipt() {
        let query = json!({"op": "start_thread", "agentId": "a",
                           "clientMessageId": "123e4567-e89b-42d3-a456-426614174000"});
        let result = json!({"accepted": true, "operation": "start_thread",
                            "clientMessageId": "123e4567-e89b-42d3-a456-426614174000",
                            "agentId": "a", "taskId": "t1", "prompt": "never stored"});
        assert_eq!(
            scrub_receipt(&query, &result).unwrap(),
            json!({"operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000",
                   "accepted": true, "agentId": "a", "taskId": "t1"})
        );
        // Not accepted / wrong op / wrong target / missing new id / bad id.
        for bad in [
            json!({"accepted": false, "operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000", "taskId": "t1"}),
            json!({"accepted": true, "operation": "other",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000", "taskId": "t1"}),
            json!({"accepted": true, "operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000",
                   "agentId": "other", "taskId": "t1"}),
            json!({"accepted": true, "operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000", "agentId": "a"}),
            json!({"accepted": true, "operation": "start_thread",
                   "clientMessageId": "123e4567-e89b-42d3-a456-426614174000",
                   "agentId": "a", "taskId": "x".repeat(129)}),
        ] {
            assert!(scrub_receipt(&query, &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn receipt_store_replay_conflict_uncertain_across_reopen() {
        let dir = std::env::temp_dir().join(format!("openbot-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("receipts.sqlite");
        let _ = std::fs::remove_file(&path);
        {
            let store = OpenBotStore::open(&path).unwrap();
            assert!(matches!(
                store.reserve("k1", "d1").unwrap(),
                ReserveOutcome::Fresh
            ));
            // Reserved, never completed: uncertain on re-reserve.
            assert!(matches!(
                store.reserve("k1", "d1").unwrap(),
                ReserveOutcome::Uncertain
            ));
            store.complete("k1", &json!({"messageId": "m"})).unwrap();
        }
        // "Restart": a fresh store on the same file replays + conflicts
        // exactly like the facade's test_receipt_survives_restart.
        let store = OpenBotStore::open(&path).unwrap();
        match store.reserve("k1", "d1").unwrap() {
            ReserveOutcome::Replay(v) => assert_eq!(v, json!({"messageId": "m"})),
            other => panic!("expected replay, got {other:?}"),
        }
        assert!(matches!(
            store.reserve("k1", "d2").unwrap(),
            ReserveOutcome::Conflict
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    type Responder = Box<dyn Fn(&Value) -> Result<Value, OpenBotError> + Send + Sync>;

    struct ScriptedTransport {
        calls: std::sync::Mutex<Vec<Value>>,
        responder: Responder,
    }

    impl HostTransport for ScriptedTransport {
        fn call<'a>(
            &'a self,
            query: Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Value, OpenBotError>> + Send + 'a>,
        > {
            Box::pin(async move {
                self.calls.lock().unwrap().push(query.clone());
                (self.responder)(&query)
            })
        }
    }

    fn receipt_test_module(
        dir: &std::path::Path,
        responder: impl Fn(&Value) -> Result<Value, OpenBotError> + Send + Sync + 'static,
    ) -> (OpenBotModule, std::sync::Arc<ScriptedTransport>) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        let session = dir.join("session");
        std::fs::write(&session, "fixture-secret").unwrap();
        std::fs::set_permissions(&session, std::fs::Permissions::from_mode(0o600)).unwrap();
        let scripted = std::sync::Arc::new(ScriptedTransport {
            calls: std::sync::Mutex::new(Vec::new()),
            responder: Box::new(responder),
        });
        let module = OpenBotModule {
            transport: Some(scripted.clone() as std::sync::Arc<dyn HostTransport>),
            session_credential_ref: Some("session".into()),
            secrets_dir: Some(dir.to_path_buf()),
            policy: Some(fixture_policy()),
            store: Some(std::sync::Arc::new(
                OpenBotStore::open(&dir.join("receipts.sqlite")).unwrap(),
            )),
            event_status: std::sync::Mutex::new(std::collections::HashMap::new()),
        };
        (module, scripted)
    }

    #[tokio::test]
    async fn send_receipts_flow_matches_facade() {
        let dir = std::env::temp_dir().join(format!("openbot-send-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let uuid = "123e4567-e89b-42d3-a456-426614174000";
        let (module, scripted) = receipt_test_module(&dir, |query| {
            Ok(json!({
                "messageId": "sent",
                "clientMessageId": query["clientMessageId"],
                "deliveries": [],
            }))
        });
        // First send delivers; the query the peer saw carried the token,
        // the stored digest never does (proven by replay below).
        let first = module
            .send_message("one", "a", uuid, "Check", None)
            .await
            .unwrap();
        assert_eq!(first["messageId"], json!("sent"));
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        assert_eq!(
            scripted.calls.lock().unwrap()[0]["token"],
            json!("fixture-secret")
        );
        // Replay: same UUID + inputs returns the stored receipt, no I/O.
        let replay = module
            .send_message("one", "a", uuid, "Check", None)
            .await
            .unwrap();
        assert_eq!(replay, first);
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        // Same UUID, different text: bound to a different send.
        let err = module
            .send_message("one", "a", uuid, "different", None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("different send"), "{err}");
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        // Nothing sensitive on disk: no token, no message body.
        let db = std::fs::read(dir.join("receipts.sqlite")).unwrap();
        assert!(!db.windows(14).any(|w| w == b"fixture-secret"));
        assert!(!db.windows(5).any(|w| w == b"Check"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn uncertain_send_is_never_automatically_repeated() {
        let dir = std::env::temp_dir().join(format!("openbot-unc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let uuid = "123e4567-e89b-42d3-a456-426614174001";
        let (module, scripted) = receipt_test_module(&dir, |_| {
            Err(OpenBotError::Unavailable("private upstream details".into()))
        });
        for _ in 0..2 {
            let err = module
                .send_message("one", "a", uuid, "Check", None)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), "uncertain");
            assert!(err.to_string().contains("Delivery uncertain"), "{err}");
            assert!(!err.to_string().contains("private"), "{err}");
        }
        // One transport attempt total; the retry hit the reservation.
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn refusal_keeps_reservation_and_write_receipts_are_scrubbed() {
        let dir = std::env::temp_dir().join(format!("openbot-ref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let uuid = "123e4567-e89b-42d3-a456-426614174002";
        let (module, scripted) = receipt_test_module(&dir, |query| {
            if query["op"] == json!("send") {
                return Err(OpenBotError::Refused(
                    "The pinned peer did not negotiate the required capability.".into(),
                ));
            }
            Ok(json!({
                "accepted": true, "operation": "start_thread",
                "clientMessageId": query["clientMessageId"],
                "agentId": "a", "taskId": "t1", "prompt": "never stored",
            }))
        });
        // Peer refusal surfaces as-is, reservation kept: a retry with
        // the same UUID + inputs is uncertain, never re-sent.
        let err = module
            .send_message("one", "a", uuid, "Check", None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "refused");
        let err = module
            .send_message("one", "a", uuid, "Check", None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "uncertain");
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        // Operation write through the same path: receipt is scrubbed
        // to identifiers + accepted state (operations.receipt).
        let uuid2 = "123e4567-e89b-42d3-a456-426614174003";
        let receipt = module
            .run_receipted(
                "start_thread",
                Some("one"),
                json!({"agentId": "a", "clientMessageId": uuid2, "text": "work"}),
            )
            .await
            .unwrap();
        assert_eq!(
            receipt,
            json!({"operation": "start_thread", "clientMessageId": uuid2,
                   "accepted": true, "agentId": "a", "taskId": "t1"})
        );
        // Channel send acceptance shape is enforced (fresh store).
        let uuid3 = "123e4567-e89b-42d3-a456-426614174004";
        let dir2 = std::env::temp_dir().join(format!("openbot-chan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        let (module2, scripted2) = receipt_test_module(&dir2, |query| {
            Ok(json!({"accepted": true, "channelId": "other",
                      "clientMessageId": query["clientMessageId"]}))
        });
        let err = module2
            .send_channel_message("one", "room", uuid3, "hi", None, None, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), "uncertain");
        assert_eq!(scripted2.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&dir2).ok();
    }

    fn room(id: &str, signature: &str, archived: bool, status: Option<&str>) -> Value {
        let mut room = json!({
            "id": id, "signature": signature, "archived": archived,
            "name": format!("Room {id}"), "revision": 3, "activeTasks": 2,
            "lastAt": "2026-12-17T00:00:00Z",
        });
        if let Some(status) = status {
            room["status"] = json!(status);
        }
        room
    }

    #[test]
    fn channel_feed_record_and_read_matches_facade() {
        let dir = std::env::temp_dir().join(format!("openbot-feed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (module, _scripted) = receipt_test_module(&dir, |_| Ok(json!({})));
        let sig = |n: u8| format!("{:064x}", n);
        // Baseline snapshot: no changes, host status connected.
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("room", &sig(1), false, None)], "trigger": "sync"}),
            )
            .unwrap();
        assert!(changes.is_empty());
        let read = module.read_channel_events(0, 40).unwrap();
        assert_eq!(read["events"], json!([]));
        assert_eq!(read["hosts"][0]["state"], json!("connected"));
        assert_eq!(read["latestEventId"], json!(0));
        // Signature change -> changed; new room -> added; archived
        // room with new signature -> archived.
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [
                    room("room", &sig(2), false, None),
                    room("new", &sig(1), false, None),
                ], "trigger": "event"}),
            )
            .unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0]["kind"], json!("changed"));
        assert_eq!(changes[0]["channelId"], json!("room"));
        assert_eq!(changes[1]["kind"], json!("added"));
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("room", &sig(3), true, None)], "trigger": "event"}),
            )
            .unwrap();
        assert_eq!(changes[0]["kind"], json!("archived"));
        // Streaming rooms do not settle their signature: no change now,
        // and the same signature records once the stream settles.
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("new", &sig(9), false, Some("streaming"))],
                        "trigger": "event"}),
            )
            .unwrap();
        assert!(changes.is_empty());
        let changes = module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("new", &sig(9), false, None)], "trigger": "event"}),
            )
            .unwrap();
        assert_eq!(changes.len(), 1);
        // Read paging: limit, more, nextCursor.
        let page = module.read_channel_events(0, 2).unwrap();
        assert_eq!(page["events"].as_array().unwrap().len(), 2);
        assert_eq!(page["more"], json!(true));
        let cursor = page["nextCursor"].as_i64().unwrap();
        let rest = module.read_channel_events(cursor, 40).unwrap();
        assert_eq!(rest["events"].as_array().unwrap().len(), 2);
        assert_eq!(rest["more"], json!(false));
        assert_eq!(rest["gap"], json!(false));
        // Invalid packets refuse before any mutation.
        assert!(
            module
                .ingest_snapshot("one", &json!({"rooms": [], "trigger": "bogus"}))
                .unwrap_err()
                .to_string()
                .contains("Invalid snapshot")
        );
        assert!(
            module
                .ingest_snapshot(
                    "one",
                    &json!({"rooms": [room("room", "nothex", false, None)], "trigger": "sync"})
                )
                .unwrap_err()
                .to_string()
                .contains("Invalid channel")
        );
        let err = module
            .ingest_snapshot("ghost", &json!({"rooms": [], "trigger": "sync"}))
            .unwrap_err();
        assert!(err.to_string().contains("Host is not pinned"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn channel_feed_gap_detects_trimmed_history() {
        let dir = std::env::temp_dir().join(format!("openbot-gap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (module, _scripted) = receipt_test_module(&dir, |_| Ok(json!({})));
        let sig = |n: u8| format!("{:064x}", n);
        module
            .ingest_snapshot(
                "one",
                &json!({"rooms": [room("room", &sig(1), false, None)], "trigger": "sync"}),
            )
            .unwrap();
        for n in 2..6u8 {
            module
                .ingest_snapshot(
                    "one",
                    &json!({"rooms": [room("room", &sig(n), false, None)], "trigger": "event"}),
                )
                .unwrap();
        }
        // Simulate retention trimming the first two change rows.
        let conn = rusqlite::Connection::open(dir.join("receipts.sqlite")).unwrap();
        conn.execute("DELETE FROM changes WHERE id <= 2", [])
            .unwrap();
        drop(conn);
        let read = module.read_channel_events(0, 40).unwrap();
        assert_eq!(read["gap"], json!(true));
        assert_eq!(read["events"].as_array().unwrap().len(), 2);
        // A reader already past the floor sees no gap.
        let read = module.read_channel_events(3, 40).unwrap();
        assert_eq!(read["gap"], json!(false));
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- Phase 3: operations tools (issue #14) ----
    // Mirrors test_operations.py::test_matching_native_surface_and_annotations
    // (set sizes), test_tools_and_schedules (validators + owner mapping)
    // and the receipt cases, at the module layer.

    const TEST_UUID: &str = "123e4567-e89b-42d3-a456-426614174000";

    #[test]
    fn operation_catalog_counts_match_facade_sets() {
        // operations.TOOLS = READS (22) | WRITES (26) = 48. (Issue #14
        // says 47; the facade's own sets and register() list count 48 —
        // recorded in the issue.)
        assert_eq!(OPERATIONS_TOOLS.len(), 48);
        let reads = OPERATIONS_TOOLS
            .iter()
            .filter(|t| is_read_op(t.strip_prefix("openbot.").unwrap()))
            .count();
        let writes = OPERATIONS_TOOLS
            .iter()
            .filter(|t| is_write_op(t.strip_prefix("openbot.").unwrap()))
            .count();
        assert_eq!((reads, writes), (22, 26));
    }

    fn routine_args(schedule: Value) -> Value {
        json!({
            "ownerKind": "agent", "ownerId": "a", "clientMessageId": TEST_UUID,
            "changes": {
                "name": "R", "instruction": "Do the check",
                "timezone": "America/Mexico_City", "schedule": schedule,
            },
        })
    }

    #[test]
    fn schedule_validation_matches_facade() {
        // Good set from test_tools_and_schedules.
        for schedule in [
            json!({"kind": "hourly", "minute": 10}),
            json!({"kind": "daily", "time": "09:40"}),
            json!({"kind": "weekly", "weekday": 0, "time": "07:00"}),
            json!({"kind": "monthly", "day": 31, "time": "02:10"}),
            json!({"kind": "interval", "amount": 3, "unit": "minutes",
                   "anchorAt": "2026-12-15T12:00:00Z"}),
            json!({"kind": "once", "date": "2027-01-01", "time": "00:00"}),
            json!({"kind": "custom", "expression": "0 5 * * *"}),
            json!({"kind": "advanced", "months": [1, 2],
                   "days": {"kind": "days-of-week", "days": [0, 2]},
                   "time": {"kind": "every", "amount": 1, "unit": "hours"}}),
        ] {
            assert!(
                validate_operation_args("create_routine", routine_args(schedule.clone())).is_ok(),
                "{schedule}"
            );
        }
        // Bad set from the same facade test.
        for schedule in [
            json!({"kind": "interval", "amount": 1, "unit": "minutes",
                   "anchorAt": "2026-12-15T12:00:00Z"}),
            json!({"kind": "daily", "time": "24:00"}),
            json!({"kind": "once", "time": "12:00", "date": "2026-02-29"}),
            json!({"kind": "hourly", "minute": 1, "checkScript": "not-allowed"}),
        ] {
            assert!(
                validate_operation_args("create_routine", routine_args(schedule.clone())).is_err(),
                "{schedule}"
            );
        }
        // Bad IANA zone.
        let mut args = routine_args(json!({"kind": "hourly", "minute": 1}));
        args["changes"]["timezone"] = json!("Wrong/Zone");
        let err = validate_operation_args("create_routine", args).unwrap_err();
        assert!(err.to_string().contains("Use an IANA time zone"), "{err}");
        // Interval floor message, verbatim.
        let err = validate_operation_args(
            "create_routine",
            routine_args(json!({"kind": "interval", "amount": 2, "unit": "minutes",
                                "anchorAt": "2026-12-15T12:00:00Z"})),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("The minimum interval is three minutes"),
            "{err}"
        );
    }

    #[test]
    fn patch_and_pairing_validation_matches_facade() {
        // ProfilePatch(provider="x") and ProfilePatch(access="full")
        // and RoutinePatch() all raise in the facade test.
        let profile = |changes: Value| {
            validate_operation_args(
                "update_agent_profile",
                json!({"agentId": "a", "clientMessageId": TEST_UUID,
                       "reviewDigest": "a".repeat(64), "changes": changes}),
            )
        };
        let err = profile(json!({"provider": "x"})).unwrap_err();
        assert!(
            err.to_string().contains("Specify both provider and model"),
            "{err}"
        );
        assert!(profile(json!({"access": "full"})).is_err());
        assert!(profile(json!({"provider": "x", "model": "m"})).is_ok());
        let err = validate_operation_args(
            "update_routine",
            json!({"ownerKind": "agent", "ownerId": "a", "routineId": "r",
                   "clientMessageId": TEST_UUID, "reviewDigest": "a".repeat(64),
                   "changes": {}}),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("Supply at least one change"),
            "{err}"
        );
        // create_agent provider/model pairing, same facade message.
        let err = validate_operation_args(
            "create_agent",
            json!({"clientMessageId": TEST_UUID, "name": "New", "description": "",
                   "initialMessage": "hi", "provider": "x", "model": null}),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("Specify both provider and model"),
            "{err}"
        );
    }

    #[test]
    fn operation_validators_match_facade_rules() {
        // answer_question: duplicate question ids and the total cap.
        let answer = |answers: Value| {
            validate_operation_args(
                "answer_question",
                json!({"agentId": "a", "pendingId": 8, "clientMessageId": TEST_UUID,
                       "reviewDigest": "a".repeat(64), "answers": answers}),
            )
        };
        let ok = answer(json!([{"question_id": "q", "choices": ["fixture-answer"]}])).unwrap();
        assert_eq!(ok["answers"], json!({"q": ["fixture-answer"]}));
        let err = answer(json!([
            {"question_id": "q", "choices": ["one"]},
            {"question_id": "q", "choices": ["two"]},
        ]))
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Duplicate question or answers too long"),
            "{err}"
        );
        // control_queued_message field/action pairing.
        let queued = |extra: Value| {
            let mut base = json!({"agentId": "a", "deliveryId": "d",
                                  "clientMessageId": TEST_UUID, "action": "cancel",
                                  "text": null, "expectedTurnId": null});
            base.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            validate_operation_args("control_queued_message", base)
        };
        assert!(queued(json!({})).is_ok());
        assert!(queued(json!({"action": "steer", "expectedTurnId": "t"})).is_ok());
        let err = queued(json!({"action": "steer"})).unwrap_err();
        assert!(
            err.to_string()
                .contains("Supply only the fields for the selected queue action"),
            "{err}"
        );
        assert!(queued(json!({"action": "update"})).is_err());
        // reorder_queue duplicates.
        let err = validate_operation_args(
            "reorder_queue",
            json!({"agentId": "a", "clientMessageId": TEST_UUID,
                   "deliveryIds": ["d1", "d1"]}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Duplicate delivery IDs"), "{err}");
        // control_channel_task recipient rule.
        let err = validate_operation_args(
            "control_channel_task",
            json!({"channelId": "room", "taskId": "t", "clientMessageId": TEST_UUID,
                   "expectedRevision": 2, "action": "reassign",
                   "recipientAgentId": null, "beforeSequence": null}),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Specify a recipient only for reassignment"),
            "{err}"
        );
        // create_channel lead/membership rule.
        let err = validate_operation_args(
            "create_channel",
            json!({"clientMessageId": TEST_UUID, "name": "N", "title": "T",
                   "instructions": "", "members": ["a", "b"], "leadAgentId": "c"}),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Expected distinct members including the lead"),
            "{err}"
        );
        // Channel routines cannot set runIn (create + update).
        let err = validate_operation_args(
            "create_routine",
            json!({"ownerKind": "channel", "ownerId": "room",
                   "clientMessageId": TEST_UUID,
                   "changes": {"name": "R", "instruction": "Do it",
                               "timezone": "America/Mexico_City",
                               "schedule": {"kind": "daily", "time": "09:00"},
                               "runIn": "chat"}}),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Channel routines cannot set runIn"),
            "{err}"
        );
        // read_message_page: a task page needs its message ID cursor.
        let err = validate_operation_args(
            "read_message_page",
            json!({"agentId": "a", "taskId": "t", "before": null, "limit": 25}),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Supply a task message ID from read_messages"),
            "{err}"
        );
        // Broadcast text bound is 7990 after stripping (facade type).
        let broadcast = |text: String| {
            validate_operation_args(
                "broadcast_channel_message",
                json!({"channelId": "room", "clientMessageId": TEST_UUID,
                       "expectedRevision": 2, "text": text}),
            )
        };
        assert!(broadcast("x".repeat(7990)).is_ok());
        assert!(broadcast("x".repeat(7991)).is_err());
        // UUID canonicalisation (change() sends str(UUID)): braces and
        // upper case normalise; garbage refuses before any gate.
        let out = validate_operation_args(
            "start_thread",
            json!({"agentId": "a", "clientMessageId": "{123E4567-E89B-42D3-A456-426614174000}",
                   "text": "work"}),
        )
        .unwrap();
        assert_eq!(out["clientMessageId"], json!(TEST_UUID));
        assert!(
            validate_operation_args(
                "start_thread",
                json!({"agentId": "a", "clientMessageId": "not-a-uuid", "text": "work"}),
            )
            .is_err()
        );
    }

    #[test]
    fn operation_registration_visibility_matches_facade() {
        // operations.register: nothing registers without a granting
        // host; inspect-only hosts register exactly the INSPECT set.
        let policy = fixture_policy();
        assert!(!any_host_visible(None, "list_attention"));
        assert!(any_host_visible(Some(&policy), "list_attention"));
        let two = Policy::from_json(
            &json!({"hosts": {"two": {
                "fingerprint": "d".repeat(64), "send_to": ["a"],
                "channel_send_to": ["room"], "operations": {},
            }}})
            .to_string(),
        )
        .unwrap();
        assert!(
            OPERATIONS_TOOLS
                .iter()
                .all(|t| !any_host_visible(Some(&two), t.strip_prefix("openbot.").unwrap()))
        );
        let three = &policy.hosts["three"];
        assert!(INSPECT_OPS.iter().all(|op| visible(three, op)));
        assert!(!visible(three, "start_thread"));
    }

    #[tokio::test]
    async fn operation_reads_carry_query_shapes_and_enrichment() {
        let dir = std::env::temp_dir().join(format!("openbot-ops-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (module, scripted) = receipt_test_module(&dir, |_| Ok(json!({"version": "1"})));
        // list_routines keeps ownerKind/ownerId (facade kwargs).
        module
            .run_operation(
                "list_routines",
                "one",
                json!({"ownerKind": "channel", "ownerId": null, "offset": 0, "limit": 5}),
            )
            .await
            .unwrap();
        {
            let calls = scripted.calls.lock().unwrap();
            let query = calls.last().unwrap();
            assert_eq!(query["ownerKind"], json!("channel"));
            assert_eq!(query["op"], json!("list_routines"));
        }
        // read_routine maps the owner to agentId and drops ownerKind.
        module
            .run_operation(
                "read_routine",
                "one",
                json!({"ownerKind": "agent", "ownerId": "a", "routineId": "r", "offset": 0}),
            )
            .await
            .unwrap();
        {
            let calls = scripted.calls.lock().unwrap();
            let query = calls.last().unwrap();
            assert_eq!(query["agentId"], json!("a"));
            assert!(query.get("ownerKind").is_none());
        }
        // get_host_status enrichment: inspect-only host sees exactly
        // the INSPECT set in policyTools; the full host sees all 48.
        let three = module
            .run_operation("get_host_status", "three", json!({}))
            .await
            .unwrap();
        let tools = three["policyTools"].as_array().unwrap();
        assert_eq!(tools.len(), INSPECT_OPS.len());
        assert!(
            tools
                .iter()
                .all(|t| { INSPECT_OPS.contains(&t.as_str().unwrap_or_default()) })
        );
        let one = module
            .run_operation("get_host_status", "one", json!({}))
            .await
            .unwrap();
        assert_eq!(one["policyTools"].as_array().unwrap().len(), 48);
        // Denied read: policy gate fires, transport untouched.
        let before = scripted.calls.lock().unwrap().len();
        let err = module
            .run_operation(
                "list_attention",
                "two",
                json!({"agentId": null, "kind": null, "offset": 0, "limit": 30}),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Operation denied"), "{err}");
        assert_eq!(scripted.calls.lock().unwrap().len(), before);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn operation_writes_are_receipted_scrubbed_and_never_retried() {
        let dir = std::env::temp_dir().join(format!("openbot-opw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Facade-style fake peer: echoes Id fields + acceptance, plus a
        // confidential payload the receipt must scrub.
        let (module, scripted) = receipt_test_module(&dir, |query| {
            let mut result = json!({
                "accepted": true,
                "operation": query["op"],
                "payload": "fixture-confidential",
            });
            for (key, value) in query.as_object().unwrap() {
                if key.ends_with("Id") {
                    result[key] = value.clone();
                }
            }
            if query["op"] == json!("start_thread") {
                result["taskId"] = json!("t1");
            }
            Ok(result)
        });
        let args = json!({"agentId": "a", "clientMessageId": TEST_UUID, "text": "work"});
        let receipt = module
            .run_operation("start_thread", "one", args.clone())
            .await
            .unwrap();
        assert_eq!(
            receipt,
            json!({"operation": "start_thread", "clientMessageId": TEST_UUID,
                   "accepted": true, "agentId": "a", "taskId": "t1"})
        );
        // Replay returns the stored receipt with no second peer call.
        let replay = module
            .run_operation("start_thread", "one", args.clone())
            .await
            .unwrap();
        assert_eq!(replay, receipt);
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        // Same UUID, different inputs: conflict, still no new call.
        let err = module
            .run_operation(
                "start_thread",
                "one",
                json!({"agentId": "a", "clientMessageId": TEST_UUID, "text": "other"}),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already bound"), "{err}");
        assert_eq!(scripted.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();

        // Wrong-target write (mirrors the facade's
        // test_wrong_target_and_uncertain_write_are_never_retried):
        // uncertain on the first call and on the retry, one peer call.
        let dir2 = std::env::temp_dir().join(format!("openbot-opw2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        let (module2, scripted2) = receipt_test_module(&dir2, |query| {
            Ok(json!({
                "accepted": true,
                "operation": query["op"],
                "clientMessageId": query["clientMessageId"],
                "agentId": "other",
            }))
        });
        let args = json!({"agentId": "a", "pendingId": 7, "clientMessageId": TEST_UUID,
                          "reviewDigest": "a".repeat(64), "decision": "accept"});
        for _ in 0..2 {
            let err = module2
                .run_operation("respond_to_approval", "one", args.clone())
                .await
                .unwrap_err();
            assert!(err.to_string().contains("uncertain"), "{err}");
        }
        assert_eq!(scripted2.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir2).ok();
    }
}
