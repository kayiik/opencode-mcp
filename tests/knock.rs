//! Knock bridge + openbot scaffold tests (features knock/openbot).
//! Local mock callbacks only — no live Muse/ChatGPT/agent is ever knocked.
#![cfg(feature = "knock")]

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use serde_json::{Value, json};

use opencode_mcp::config::Config;
use opencode_mcp::util::sha256_hex;
use opencode_mcp::{AppState, build_router};

const ALICE: &str = "alice-key-0123456789abcdef"; // knock.send
const BOB: &str = "bob-key-0123456789abcdef00"; // knock.send
const SENDER: &str = "sender-key-0123456789abcde"; // knock.send (agent token)
const UNSCOPED: &str = "unscoped-key-0123456789ab"; // opencode.use only
const OPENBOT: &str = "openbot-key-0123456789abc"; // openbot only
const WHSEC: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

// ---------------- mock callback ----------------
#[derive(Default)]
struct Callback {
    hits: Vec<(HeaderMap, Value)>,
    /// Statuses to return for knock.message posts, in order; then 200.
    message_statuses: Vec<u16>,
    bad_challenge_echo: bool,
}

async fn spawn_callback(state: Arc<Mutex<Callback>>) -> String {
    let app =
        Router::new()
            .route(
                "/hook",
                post(
                    |State(s): State<Arc<Mutex<Callback>>>,
                     h: HeaderMap,
                     Json(body): Json<Value>| async move {
                        let mut s = s.lock().unwrap();
                        s.hits.push((h, body.clone()));
                        if body.get("type").and_then(|v| v.as_str()) == Some("events.challenge") {
                            let challenge = if s.bad_challenge_echo {
                                "wrong".to_string()
                            } else {
                                body.get("challenge")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default()
                                    .to_string()
                            };
                            return Json(json!({"challenge": challenge})).into_response();
                        }
                        let status = if s.message_statuses.is_empty() {
                            200
                        } else {
                            s.message_statuses.remove(0)
                        };
                        (
                            StatusCode::from_u16(status).unwrap(),
                            Json(json!({"ok": true})),
                        )
                            .into_response()
                    },
                ),
            )
            .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}/hook")
}

fn message_hits(cb: &Arc<Mutex<Callback>>) -> Vec<(HeaderMap, Value)> {
    cb.lock()
        .unwrap()
        .hits
        .iter()
        .filter(|(_, b)| b.get("type").and_then(|v| v.as_str()) == Some("knock.message"))
        .cloned()
        .collect()
}

// ---------------- harness ----------------
struct Harness {
    base: String,
    client: reqwest::Client,
    dir: std::path::PathBuf,
}

fn rand_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

async fn spawn_harness(rate_per_min: u32) -> Harness {
    let dir = std::env::temp_dir().join(format!("ocmcp-knock-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let keys = json!([
        {"name": "alice", "key_sha256": sha256_hex(ALICE), "scopes": ["knock.send"]},
        {"name": "bob", "key_sha256": sha256_hex(BOB), "scopes": ["knock.send"]},
        {"name": "agent-oc8", "key_sha256": sha256_hex(SENDER), "scopes": ["knock.send"]},
        {"name": "unscoped", "key_sha256": sha256_hex(UNSCOPED), "scopes": ["opencode.use"]},
        {"name": "openbotter", "key_sha256": sha256_hex(OPENBOT), "scopes": ["openbot"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    std::fs::write(dir.join("secrets/webhook-secret"), WHSEC).unwrap();
    let config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        static_keys_file: Some(dir.join("secrets/static-keys.json")),
        knock_rate_per_min: rate_per_min,
        knock_retry_base_ms: 1,
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    Harness {
        base: format!("http://{addr}"),
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        dir,
    }
}

impl Harness {
    async fn rpc(&self, key: &str, method: &str, params: Value) -> (u16, Value) {
        let resp = self
            .client
            .post(format!("{}/mcp", self.base))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", format!("Bearer {key}"))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(json!({"raw": text})),
        )
    }
    async fn tool(&self, key: &str, name: &str, args: Value) -> (u16, Value) {
        self.rpc(key, "tools/call", json!({"name": name, "arguments": args}))
            .await
    }
    async fn knock_post(&self, key: Option<&str>, envelope: Value) -> (u16, Value) {
        let mut req = self
            .client
            .post(format!("{}/knock", self.base))
            .json(&envelope);
        if let Some(k) = key {
            req = req.header("authorization", format!("Bearer {k}"));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(json!({"raw": text})),
        )
    }
}

fn envelope(to: &str, correlation_id: &str) -> Value {
    json!({
        "to": to,
        "from": {"kind": "opencode-session", "server": "oc8", "session_id": "ses_1"},
        "reply": {"via": "opencode-mcp", "server": "oc8", "session_id": "ses_1"},
        "correlation_id": correlation_id,
        "message": "work done",
        "hop_count": 0,
    })
}

fn structured(value: &Value) -> Value {
    value
        .pointer("/result/structuredContent")
        .cloned()
        .unwrap_or_else(|| panic!("no structuredContent in {value}"))
}

#[tokio::test]
async fn webhook_delivery_dedup_and_guardrails() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;

    // Alice claims the webhook label.
    let (status, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label": "musex", "backend": "webhook", "endpoint_url": hook,
                   "credential_ref": "webhook-secret"}),
        )
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(structured(&v)["label"], "musex");

    // Bob cannot take Alice's label.
    let (_, v) = h
        .tool(
            BOB,
            "knock.register_subscriber",
            json!({"label": "musex", "backend": "mcp-events"}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");

    // Discovery shows label+backend, no endpoint/credential.
    let (_, v) = h.tool(SENDER, "knock.list_subscribers", json!({})).await;
    let subs = structured(&v)["subscribers"].clone();
    assert_eq!(subs[0]["label"], "musex");
    assert!(subs[0].get("endpoint_url").is_none(), "{subs}");
    assert!(subs[0].get("credential_ref").is_none(), "{subs}");

    // Plain knock POST with scoped sender token delivers, signed.
    let (status, v) = h.knock_post(Some(SENDER), envelope("musex", "c1")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "delivered");
    assert_eq!(v["duplicate"], false);
    let hits = message_hits(&cb);
    assert_eq!(hits.len(), 1);
    let (headers, body) = &hits[0];
    assert_eq!(body["data"]["message"], "work done");
    assert_eq!(body["data"]["reply"]["via"], "opencode-mcp");
    let id = headers.get("webhook-id").unwrap().to_str().unwrap();
    let ts: i64 = headers
        .get("webhook-timestamp")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let sig = headers.get("webhook-signature").unwrap().to_str().unwrap();
    let expected = opencode_mcp::knock::sign(
        &opencode_mcp::knock::decode_secret(WHSEC),
        id,
        ts,
        &serde_json::to_vec(body).unwrap(),
    );
    assert_eq!(sig, expected);

    // Duplicate correlation_id delivers once.
    let (status, v) = h.knock_post(Some(SENDER), envelope("musex", "c1")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "duplicate");
    assert_eq!(message_hits(&cb).len(), 1);

    // Hop limit, unknown subscriber, unknown/unscoped sender.
    let mut looped = envelope("musex", "c2");
    looped["hop_count"] = json!(99);
    let (status, _) = h.knock_post(Some(SENDER), looped).await;
    assert_eq!(status, 400);
    let (status, _) = h.knock_post(Some(SENDER), envelope("nobody", "c3")).await;
    assert_eq!(status, 404);
    let (status, _) = h
        .knock_post(Some("no-such-key"), envelope("musex", "c4"))
        .await;
    assert_eq!(status, 401);
    let (status, _) = h.knock_post(Some(UNSCOPED), envelope("musex", "c5")).await;
    assert_eq!(status, 403);
    let (status, _) = h.knock_post(None, envelope("musex", "c6")).await;
    assert_eq!(status, 401);

    // knock.send tool path also works; knock-only token cannot reach
    // opencode tools, and tools/list hides other modules.
    let (_, v) = h
        .tool(
            SENDER,
            "knock.send",
            json!({"to": "musex", "from": {"kind": "openbot-agent", "agent_id": "a1"},
                   "reply": {"via": "openbot", "address": "a1"},
                   "correlation_id": "c7", "message": "hi"}),
        )
        .await;
    assert_eq!(structured(&v)["status"], "delivered", "{v}");
    let (status, _) = h.tool(SENDER, "list_servers", json!({})).await;
    assert_eq!(status, 403);
    let (_, v) = h.rpc(SENDER, "tools/list", json!({})).await;
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"knock.send"), "{names:?}");
    assert!(!names.contains(&"list_servers"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.starts_with("openbot.")),
        "{names:?}"
    );
}

#[tokio::test]
async fn mcp_events_subscribe_challenge_deliver_and_410() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;

    // initialize advertises the events capability.
    let (_, v) = h
        .rpc(
            ALICE,
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}),
        )
        .await;
    assert!(
        v.pointer("/result/capabilities/experimental/events")
            .is_some(),
        "{v}"
    );

    let (_, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label": "dot", "backend": "mcp-events"}),
        )
        .await;
    assert_eq!(structured(&v)["label"], "dot", "{v}");

    // Bob can neither discover nor subscribe to Alice's label.
    let (_, v) = h.rpc(BOB, "events/list", json!({})).await;
    assert_eq!(v["result"]["events"].as_array().unwrap().len(), 0, "{v}");
    let (_, v) = h
        .rpc(
            BOB,
            "events/subscribe",
            json!({"event": "knock.message", "filters": {"label": "dot"},
                   "callback_url": hook, "signing_secret": WHSEC}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");

    // Alice discovers and subscribes; challenge is verified by the mock.
    let (_, v) = h.rpc(ALICE, "events/list", json!({})).await;
    assert_eq!(v["result"]["events"][0]["name"], "knock.message", "{v}");
    let (_, v) = h
        .rpc(
            ALICE,
            "events/subscribe",
            json!({"event": "knock.message", "filters": {"label": "dot"},
                   "callback_url": hook, "signing_secret": WHSEC}),
        )
        .await;
    let sub_id = v["result"]["subscription_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no subscription in {v}"))
        .to_string();
    assert!(v["result"]["refresh_before"].as_i64().unwrap() > 0);
    // Secret value is not in the DB file.
    let db_bytes = std::fs::read(h.dir.join("data/opencode-mcp.sqlite")).unwrap();
    assert!(
        !db_bytes.windows(WHSEC.len()).any(|w| w == WHSEC.as_bytes()),
        "signing secret leaked into sqlite"
    );

    // Knock to dot arrives as a signed knock.message event.
    let (status, v) = h.knock_post(Some(SENDER), envelope("dot", "e1")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "delivered");
    let hits = message_hits(&cb);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].1["type"], "knock.message");
    assert_eq!(hits[0].1["data"]["to"], "dot");
    assert!(hits[0].0.get("webhook-signature").is_some());

    // 410 on delivery: no retry, subscription removed, next knock fails.
    cb.lock().unwrap().message_statuses = vec![410];
    let before = message_hits(&cb).len();
    let (_, v) = h.knock_post(Some(SENDER), envelope("dot", "e2")).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert_eq!(message_hits(&cb).len(), before + 1, "410 must not retry");
    let (_, v) = h.knock_post(Some(SENDER), envelope("dot", "e3")).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert!(v["detail"].as_str().unwrap().contains("no active"), "{v}");

    // Unsubscribe of a gone subscription errors; bad challenge echo rejected.
    let (_, v) = h
        .rpc(
            ALICE,
            "events/unsubscribe",
            json!({"subscription_id": sub_id}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    cb.lock().unwrap().bad_challenge_echo = true;
    let (_, v) = h
        .rpc(
            ALICE,
            "events/subscribe",
            json!({"event": "knock.message", "filters": {"label": "dot"},
                   "callback_url": hook, "signing_secret": WHSEC}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
}

#[tokio::test]
async fn webhook_retries_with_stable_event_id() {
    let h = spawn_harness(60).await;
    let cb = Arc::new(Mutex::new(Callback {
        message_statuses: vec![500, 500],
        ..Default::default()
    }));
    let hook = spawn_callback(cb.clone()).await;
    h.tool(
        ALICE,
        "knock.register_subscriber",
        json!({"label": "hooky", "backend": "webhook", "endpoint_url": hook,
               "credential_ref": "webhook-secret"}),
    )
    .await;
    let (_, v) = h.knock_post(Some(SENDER), envelope("hooky", "r1")).await;
    assert_eq!(v["status"], "delivered", "{v}");
    let hits = message_hits(&cb);
    assert_eq!(hits.len(), 3);
    let ids: Vec<&str> = hits
        .iter()
        .map(|(h, _)| h.get("webhook-id").unwrap().to_str().unwrap())
        .collect();
    assert!(ids.iter().all(|i| *i == ids[0]), "{ids:?}");
}

#[tokio::test]
async fn rate_limit_and_gadget_stub() {
    let h = spawn_harness(2).await;
    let cb = Arc::new(Mutex::new(Callback::default()));
    let hook = spawn_callback(cb.clone()).await;
    h.tool(
        ALICE,
        "knock.register_subscriber",
        json!({"label": "musex", "backend": "webhook", "endpoint_url": hook,
               "credential_ref": "webhook-secret"}),
    )
    .await;
    for i in 0..2 {
        let (status, _) = h
            .knock_post(Some(SENDER), envelope("musex", &format!("rl{i}")))
            .await;
        assert_eq!(status, 200);
    }
    let (status, v) = h.knock_post(Some(SENDER), envelope("musex", "rl2")).await;
    assert_eq!(status, 429, "{v}");

    // Gadget stub: recorded, honestly not delivered.
    let h2 = spawn_harness(60).await;
    h2.tool(
        ALICE,
        "knock.register_subscriber",
        json!({"label": "mused", "backend": "muse-gadget-stub"}),
    )
    .await;
    let (status, v) = h2.knock_post(Some(SENDER), envelope("mused", "g1")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "failed");
    assert!(v["detail"].as_str().unwrap().contains("unverified"), "{v}");
}

#[cfg(feature = "openbot")]
#[tokio::test]
async fn openbot_scope_boundary() {
    let h = spawn_harness(60).await;
    // openbot-only token sees openbot.* and nothing else.
    let (_, v) = h.rpc(OPENBOT, "tools/list", json!({})).await;
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"openbot.list_hosts"), "{names:?}");
    assert!(names.contains(&"openbot.list_agents"), "{names:?}");
    assert!(!names.contains(&"list_servers"), "{names:?}");
    assert!(!names.iter().any(|n| n.starts_with("knock.")), "{names:?}");

    // Scaffold answers not_configured with the catalog, never fake parity.
    let (_, v) = h.tool(OPENBOT, "openbot.list_hosts", json!({})).await;
    assert!(v.get("error").is_some(), "{v}");
    let text = v.to_string();
    assert!(text.contains("not_configured"), "{v}");
    assert!(text.contains("openbot.send_message"), "{v}");

    // Knock token cannot cross into openbot, openbot token cannot knock.
    let (status, _) = h.tool(SENDER, "openbot.list_hosts", json!({})).await;
    assert_eq!(status, 403);
    let (status, _) = h.knock_post(Some(OPENBOT), envelope("musex", "x1")).await;
    assert_eq!(status, 403);
}
