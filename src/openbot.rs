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
//! event subscriptions, and ~45 tools. That is the follow-on phase. This
//! scaffold proves the boundary instead: namespaced `openbot.*` tools gated
//! by the `openbot` scope, and a `HostTransport` whose one implementation
//! speaks the same subprocess JSON protocol as `bridge.native_call` — so the
//! existing Node peer can be driven from Rust during dual-run, and replaced
//! later without touching the tool layer.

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

/// Scaffold state held by AppState when the feature is on. `transport` is
/// None until a peer binary + session credential_ref are configured; tools
/// then answer `not_configured` instead of pretending parity.
pub struct OpenBotModule {
    pub transport: Option<NativePeerTransport>,
    pub session_credential_ref: Option<String>,
    pub secrets_dir: Option<PathBuf>,
}

impl OpenBotModule {
    pub fn catalog(&self) -> Value {
        json!({
            "core_tools": CORE_TOOLS,
            "operations_tools": OPERATIONS_TOOLS,
            "implemented": ["openbot.list_hosts", "openbot.list_agents"],
            "transport_configured": self.transport.is_some(),
            "note": "Prototype scaffold: policy engine, channel events, account \
                     session and the remaining tools are the follow-on port. \
                     Listing hosts does not establish connectivity.",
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
        std::fs::read_to_string(dir.join(reference))
            .map(|s| s.trim().to_string())
            .map_err(|_| {
                OpenBotError::NotConfigured(format!(
                    "credential_ref {reference} not found in secrets dir"
                ))
            })
    }

    /// `hosts` op: account-level discovery, no pin required (bridge.run).
    pub async fn list_hosts(&self) -> Result<Value, OpenBotError> {
        let transport = self.transport.as_ref().ok_or_else(|| {
            OpenBotError::NotConfigured(
                "OPENCODE_MCP_OPENBOT_PEER_BINARY not set; scaffold only".into(),
            )
        })?;
        let token = self.session_token()?;
        transport.call(json!({"op": "hosts", "token": token})).await
    }

    /// `agents` op. NOTE: bridge.run requires the host to be pinned in
    /// policy and adds its fingerprint; the policy engine is not ported yet,
    /// so this refuses rather than calling an unpinned host.
    pub async fn list_agents(&self, _host_id: &str) -> Result<Value, OpenBotError> {
        Err(OpenBotError::NotConfigured(
            "pinned-host policy engine not ported yet; refusing unpinned host call".into(),
        ))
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
}
