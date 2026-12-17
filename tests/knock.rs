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
const WHSEC2: &str = "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYX";
const WHSEC3: &str = "whsec_GBkaGxwdHh8gISIjJCUmJygpKissLS4v";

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
                        if body.get("type").and_then(|v| v.as_str()) == Some("verification") {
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
        .filter(|(_, b)| {
            // Generic webhook body has type=knock.message; MCP Events
            // delivery body has name=knock.message.
            b.get("type").and_then(|v| v.as_str()) == Some("knock.message")
                || b.get("name").and_then(|v| v.as_str()) == Some("knock.message")
        })
        .cloned()
        .collect()
}

fn challenge_hits(cb: &Arc<Mutex<Callback>>) -> Vec<(HeaderMap, Value)> {
    cb.lock()
        .unwrap()
        .hits
        .iter()
        .filter(|(_, b)| b.get("type").and_then(|v| v.as_str()) == Some("verification"))
        .cloned()
        .collect()
}

fn subscribe_params(hook: &str, secret: &str) -> Value {
    json!({"name": "knock.message", "arguments": {"label": "dot"},
           "delivery": {"mode": "webhook", "url": hook, "secret": secret},
           "cursor": null})
}

fn unsubscribe_params(hook: &str) -> Value {
    json!({"name": "knock.message", "arguments": {"label": "dot"},
           "delivery": {"mode": "webhook", "url": hook}})
}

fn verify_signature(headers: &HeaderMap, body: &Value, secret: &str) -> bool {
    let id = headers.get("webhook-id").unwrap().to_str().unwrap();
    let ts: i64 = headers
        .get("webhook-timestamp")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let expected = opencode_mcp::knock::sign(
        &opencode_mcp::knock::decode_whsec_secret(secret).unwrap(),
        id,
        ts,
        &serde_json::to_vec(body).unwrap(),
    );
    headers
        .get("webhook-signature")
        .unwrap()
        .to_str()
        .unwrap()
        .split_whitespace()
        .any(|sig| sig == expected)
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

#[tokio::test]
async fn initial_challenge_advertises_knock_send() {
    // Regression: the initial WWW-Authenticate challenge used to name only
    // opencode.use. MCP clients treat the challenge scope as authoritative
    // for the initial authorization request (scope-selection strategy), so
    // ChatGPT requested only opencode.use and knock tools never appeared.
    let h = spawn_harness(60).await;
    let resp = h
        .client
        .post(format!("{}/mcp", h.base))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    let challenge = resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        challenge.contains("scope=\"opencode.use knock.send\""),
        "{challenge}"
    );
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

    // initialize advertises top-level capabilities.events = {} (sibling of
    // tools, not under experimental).
    let (_, v) = h
        .rpc(
            ALICE,
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}),
        )
        .await;
    assert_eq!(
        v.pointer("/result/capabilities/events"),
        Some(&json!({})),
        "{v}"
    );
    assert!(v.pointer("/result/capabilities/tools").is_some(), "{v}");
    assert!(
        v.pointer("/result/capabilities/experimental/events")
            .is_none(),
        "{v}"
    );

    // PRM advertises knock scopes so OAuth clients can request them.
    let prm: Value = h
        .client
        .get(format!(
            "{}/.well-known/oauth-protected-resource/mcp",
            h.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scopes = prm["scopes_supported"].as_array().unwrap();
    for scope in [
        "opencode.use",
        "opencode.admin",
        "knock.send",
        "knock.admin",
    ] {
        assert!(scopes.iter().any(|s| s == scope), "{prm}");
    }

    let (_, v) = h
        .tool(
            ALICE,
            "knock.register_subscriber",
            json!({"label": "dot", "backend": "mcp-events"}),
        )
        .await;
    assert_eq!(structured(&v)["label"], "dot", "{v}");

    // Bob can neither discover nor subscribe to Alice's label.
    let (_, v) = h.rpc(BOB, "events/list", json!({"cursor": null})).await;
    assert_eq!(v["result"]["events"].as_array().unwrap().len(), 0, "{v}");
    let (_, v) = h
        .rpc(BOB, "events/subscribe", subscribe_params(&hook, WHSEC))
        .await;
    assert!(v.get("error").is_some(), "{v}");

    // Alice discovers knock.message with the verified events/list shape.
    let (_, v) = h.rpc(ALICE, "events/list", json!({"cursor": null})).await;
    let event = &v["result"]["events"][0];
    assert_eq!(event["name"], "knock.message", "{v}");
    assert_eq!(event["delivery"], json!(["webhook"]), "{v}");
    assert_eq!(
        event["inputSchema"]["properties"]["label"]["enum"],
        json!(["dot"]),
        "{v}"
    );
    assert_eq!(event["inputSchema"]["required"], json!(["label"]), "{v}");
    assert_eq!(event["inputSchema"]["additionalProperties"], false, "{v}");
    assert_eq!(
        event["payloadSchema"]["properties"]["message"]["type"], "string",
        "{v}"
    );
    assert_eq!(v["result"]["nextCursor"], Value::Null, "{v}");

    // Strict secret validation and SSRF refusal, before any challenge.
    for bad_secret in ["raw-secret-value", "whsec_!!!not-base64!!!", "whsec_aGk="] {
        let (_, v) = h
            .rpc(
                ALICE,
                "events/subscribe",
                subscribe_params(&hook, bad_secret),
            )
            .await;
        assert!(v.get("error").is_some(), "{bad_secret}: {v}");
    }
    for bad_url in [
        "https://127.0.0.1/hook",
        "https://10.0.0.5/hook",
        "https://192.168.1.1/hook",
        "https://[::1]/hook",
        "https://localhost/hook",
        "http://example.com/hook",
    ] {
        let (_, v) = h
            .rpc(ALICE, "events/subscribe", subscribe_params(bad_url, WHSEC))
            .await;
        assert!(v.get("error").is_some(), "{bad_url}: {v}");
    }
    assert_eq!(challenge_hits(&cb).len(), 0);

    // Alice subscribes; challenge is verified by the mock.
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC))
        .await;
    let sub_id = v["result"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no subscription in {v}"))
        .to_string();
    let refresh = v["result"]["refreshBefore"].as_str().unwrap();
    assert!(refresh.ends_with('Z') && refresh.contains('T'), "{v}");
    assert_eq!(v["result"]["cursor"], Value::Null, "{v}");
    assert_eq!(v["result"]["truncated"], false, "{v}");
    let challenges = challenge_hits(&cb);
    assert_eq!(challenges.len(), 1);
    assert_eq!(
        challenges[0].0.get("x-mcp-subscription-id").unwrap(),
        sub_id.as_str()
    );
    assert!(verify_signature(&challenges[0].0, &challenges[0].1, WHSEC));
    // Secret value is not in the DB file.
    let db_bytes = std::fs::read(h.dir.join("data/opencode-mcp.sqlite")).unwrap();
    assert!(
        !db_bytes.windows(WHSEC.len()).any(|w| w == WHSEC.as_bytes()),
        "signing secret leaked into sqlite"
    );

    // Idempotent re-subscribe: same deterministic ID, cached verification
    // (no second challenge).
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC))
        .await;
    assert_eq!(v["result"]["id"], sub_id, "{v}");
    assert_eq!(challenge_hits(&cb).len(), 1);

    // Secret rotation: same ID, re-verifies with the new secret.
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC2))
        .await;
    assert_eq!(v["result"]["id"], sub_id, "{v}");
    let challenges = challenge_hits(&cb);
    assert_eq!(challenges.len(), 2);
    assert!(verify_signature(&challenges[1].0, &challenges[1].1, WHSEC2));

    // ttlMs: null = no expiry (refreshBefore null); provided = bounded grant.
    let mut params = subscribe_params(&hook, WHSEC2);
    params["ttlMs"] = Value::Null;
    let (_, v) = h.rpc(ALICE, "events/subscribe", params).await;
    assert_eq!(v["result"]["id"], sub_id, "{v}");
    assert_eq!(v["result"]["refreshBefore"], Value::Null, "{v}");
    let mut params = subscribe_params(&hook, WHSEC2);
    params["ttlMs"] = json!(3_600_000);
    let (_, v) = h.rpc(ALICE, "events/subscribe", params).await;
    assert!(v["result"]["refreshBefore"].as_str().is_some(), "{v}");

    // Knock to dot arrives as a signed MCP Events delivery, dual-signed
    // during the rotation window (new + previous secret both verify).
    let (status, v) = h.knock_post(Some(SENDER), envelope("dot", "e1")).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"], "delivered");
    let hits = message_hits(&cb);
    assert_eq!(hits.len(), 1);
    let (headers, body) = &hits[0];
    assert_eq!(body["name"], "knock.message");
    assert_eq!(body["data"]["to"], "dot");
    assert_eq!(body["cursor"], Value::Null);
    assert!(body["timestamp"].as_str().unwrap().ends_with('Z'), "{body}");
    assert_eq!(
        headers.get("webhook-id").unwrap().to_str().unwrap(),
        body["eventId"].as_str().unwrap()
    );
    assert_eq!(
        headers.get("x-mcp-subscription-id").unwrap(),
        sub_id.as_str()
    );
    assert!(verify_signature(headers, body, WHSEC2));
    assert!(verify_signature(headers, body, WHSEC));

    // Bob cannot unsubscribe Alice's subscription; Alice can, idempotently.
    let (_, v) = h
        .rpc(BOB, "events/unsubscribe", unsubscribe_params(&hook))
        .await;
    assert!(v.get("error").is_some(), "{v}");
    let (_, v) = h
        .rpc(ALICE, "events/unsubscribe", unsubscribe_params(&hook))
        .await;
    assert_eq!(v["result"], json!({}), "{v}");
    let (_, v) = h
        .rpc(ALICE, "events/unsubscribe", unsubscribe_params(&hook))
        .await;
    assert_eq!(v["result"], json!({}), "absent unsubscribe is success: {v}");
    let (_, v) = h.knock_post(Some(SENDER), envelope("dot", "e2")).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert!(v["detail"].as_str().unwrap().contains("no active"), "{v}");

    // Re-subscribe, then 410 on delivery: no retry, subscription removed,
    // next knock fails, unsubscribe of the gone subscription still {}.
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC2))
        .await;
    assert_eq!(v["result"]["id"], sub_id, "{v}");
    cb.lock().unwrap().message_statuses = vec![410];
    let before = message_hits(&cb).len();
    let (_, v) = h.knock_post(Some(SENDER), envelope("dot", "e3")).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert_eq!(message_hits(&cb).len(), before + 1, "410 must not retry");
    let (_, v) = h.knock_post(Some(SENDER), envelope("dot", "e4")).await;
    assert_eq!(v["status"], "failed", "{v}");
    assert!(v["detail"].as_str().unwrap().contains("no active"), "{v}");
    let (_, v) = h
        .rpc(ALICE, "events/unsubscribe", unsubscribe_params(&hook))
        .await;
    assert_eq!(v["result"], json!({}), "{v}");

    // Bad challenge echo: JSON-RPC -32015 with categorized data.reason.
    // (Fresh secret so the verification cache cannot skip the challenge.)
    cb.lock().unwrap().bad_challenge_echo = true;
    let (_, v) = h
        .rpc(ALICE, "events/subscribe", subscribe_params(&hook, WHSEC3))
        .await;
    assert_eq!(v["error"]["code"], -32015, "{v}");
    assert_eq!(v["error"]["data"]["reason"], "challenge_failed", "{v}");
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

    // Gadget stub: recorded, honestly not delivered. Credential model is
    // verified now; the stub reason is the unbuilt Noise/Link client.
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
    let detail = v["detail"].as_str().unwrap();
    assert!(detail.contains("not implemented"), "{v}");
    assert!(detail.contains("Noise XX"), "{v}");
    assert!(!detail.contains("unverified"), "{v}");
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
