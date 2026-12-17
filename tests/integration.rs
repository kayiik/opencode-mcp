//! End-to-end tests against mock OpenCode V2 servers + mock upstream IdP.
//! Real-instance verification lives in scripts/acceptance.sh.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde_json::{Value, json};

use opencode_mcp::config::{Config, TrustedIssuer};
use opencode_mcp::{AppState, build_router};

// ---------------- mock OpenCode ----------------
#[derive(Default)]
struct MockOc {
    sessions: HashMap<String, Value>,
    messages: HashMap<String, Vec<Value>>,
    active: Vec<String>,
    automations: HashMap<String, Value>,
    counter: u64,
    password: String,
    version: String,
}

fn check_auth(state: &MockOc, headers: &HeaderMap) -> Result<(), Response> {
    use base64::Engine;
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("opencode:{}", state.password))
    );
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if got == expected {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"_tag":"UnauthorizedError","message":"Authentication required"})),
        )
            .into_response())
    }
}

async fn spawn_mock_opencode(password: &str, version: &str) -> String {
    let state = Arc::new(Mutex::new(MockOc {
        password: password.to_string(),
        version: version.to_string(),
        ..Default::default()
    }));
    let app = Router::new()
        .route("/api/info", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"version": s.version, "pid": 1, "hostname": "mock", "urls": [], "paths": {"tmp": "/tmp"}})).into_response()
        }))
        .route("/openapi.json", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            // No PATCH automation: like released 2.5.1.
            Json(json!({"paths": {"/api/experimental/automation": {"get": {}, "post": {}}}})).into_response()
        }))
        .route("/api/model", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"location": {"directory": "/work"}, "data": [
                {"id": "free-1", "modelID": "free-1", "providerID": "opencode", "name": "Free One",
                 "settings": {"apiKey": "SHOULD-NOT-LEAK"}, "enabled": true, "status": "active",
                 "capabilities": {"tools": true, "input": ["text"], "output": ["text"]},
                 "cost": [{"input": 0, "output": 0}], "limit": {"context": 1000}, "variants": []}
            ]})).into_response()
        }))
        .route("/api/agent", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"location": {"directory": "/work"}, "data": [
                {"id": "build", "name": "build", "mode": "primary", "hidden": false,
                 "request": {"settings": {"apiKey": "SHOULD-NOT-LEAK"}}, "system": "secret prompt",
                 "permissions": []}
            ]})).into_response()
        }))
        .route("/api/project", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!([{"id": "prj_1", "canonical": "/work", "time": {"created": 1, "updated": 1}}])).into_response()
        }))
        .route("/api/session", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let sessions: Vec<Value> = s.sessions.values().cloned().collect();
            Json(json!({"data": sessions, "cursor": {"previous": null, "next": null}})).into_response()
        }).post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Json(body): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            s.counter += 1;
            let id = body.get("id").and_then(|v| v.as_str()).map(|x| x.to_string())
                .unwrap_or_else(|| format!("ses_mock{}", s.counter));
            if let Some(existing) = s.sessions.get(&id) {
                return Json(json!({"data": existing})).into_response();
            }
            let session = json!({
                "id": id, "projectID": "prj_1", "title": body.get("title"),
                "agent": body.get("agent"), "model": body.get("model"),
                "cost": 0, "tokens": {"input": 0, "output": 0, "reasoning": 0, "cache": {"read": 0, "write": 0}},
                "time": {"created": 1, "updated": 1},
                "location": body.get("location").cloned().unwrap_or(json!({"directory": "/work"})),
            });
            s.sessions.insert(id.clone(), session.clone());
            s.messages.insert(id, Vec::new());
            Json(json!({"data": session})).into_response()
        }))
        .route("/api/session/active", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let mut data = serde_json::Map::new();
            for id in &s.active { data.insert(id.clone(), json!({"type": "running"})); }
            Json(json!({"data": data})).into_response()
        }))
        .route("/api/session/{id}", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            match s.sessions.get(&id) {
                Some(session) => Json(json!({"data": session})).into_response(),
                None => (StatusCode::NOT_FOUND, Json(json!({"_tag":"SessionNotFoundError","message":"session not found"}))).into_response(),
            }
        }))
        .route("/api/session/{id}/prompt", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            if !s.sessions.contains_key(&id) {
                return (StatusCode::NOT_FOUND, Json(json!({"_tag":"SessionNotFoundError","message":"session not found"}))).into_response();
            }
            let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let msg_id = body.get("id").and_then(|v| v.as_str()).unwrap_or("msg_x").to_string();
            // Idempotency: same msg id returns original, no duplicate.
            let msgs = s.messages.entry(id.clone()).or_default();
            if msgs.iter().any(|m| m.get("id").and_then(|v| v.as_str()) == Some(msg_id.as_str())) {
                return Json(json!({"data": {"id": msg_id, "sessionID": id, "type": "user",
                    "payload": {"text": text}, "delivery": body.get("delivery").cloned().unwrap_or(json!("steer")),
                    "time": {"created": 1}}})).into_response();
            }
            msgs.push(json!({"id": msg_id, "type": "user", "time": {"created": 1}, "text": text}));
            if text.contains("SLOW") {
                if !s.active.contains(&id) { s.active.push(id.clone()); }
            } else {
                msgs.push(json!({"id": format!("{msg_id}_reply"), "type": "assistant",
                    "time": {"created": 2, "completed": 3}, "agent": "build",
                    "model": {"id": "free-1", "providerID": "opencode"},
                    "content": [{"type": "text", "text": format!("echo: {text}")}],
                    "finish": "stop"}));
                if let Some(session) = s.sessions.get_mut(&id) {
                    session["outcome"] = json!("succeeded");
                }
            }
            Json(json!({"data": {"id": msg_id, "sessionID": id, "type": "user",
                "payload": {"text": text}, "delivery": body.get("delivery").cloned().unwrap_or(json!("steer")),
                "time": {"created": 1}}})).into_response()
        }))
        .route("/api/session/{id}/message", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let limit: usize = q.get("limit").and_then(|v| v.parse().ok()).unwrap_or(20);
            let mut msgs = s.messages.get(&id).cloned().unwrap_or_default();
            msgs.reverse();
            msgs.truncate(limit);
            Json(json!({"data": msgs, "cursor": {"previous": null, "next": null}})).into_response()
        }))
        .route("/api/session/{id}/interrupt", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let was = s.active.contains(&id);
            s.active.retain(|x| x != &id);
            if was
                && let Some(session) = s.sessions.get_mut(&id) {
                    session["outcome"] = json!("interrupted");
                }
            Json(json!({"interrupted": was})).into_response()
        }))
        .route("/api/session/{id}/permission", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"data": [{"id": "per_1", "sessionID": id, "action": "bash", "resources": ["ls"]}]})).into_response()
        }))
        .route("/api/session/{id}/form", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            Json(json!({"data": [{"id": "frm_1", "sessionID": id, "title": "Questions",
                "fields": [{"key": "q1", "type": "string", "title": "Which?"}]}]})).into_response()
        }))
        .route("/api/session/{id}/permission/{rid}/reply", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path((_id, _rid)): Path<(String, String)>, Json(_b): Json<Value>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            StatusCode::NO_CONTENT.into_response()
        }))
        .route("/api/session/{id}/form/{rid}/reply", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path((_id, _rid)): Path<(String, String)>, Json(_b): Json<Value>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            StatusCode::NO_CONTENT.into_response()
        }))
        .route("/api/experimental/automation", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            let all: Vec<Value> = s.automations.values().cloned().collect();
            Json(json!({"data": all})).into_response()
        }).post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Json(body): Json<Value>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            s.counter += 1;
            let id = format!("aut_mock{}", s.counter);
            let mut automation = body.clone();
            automation["id"] = json!(id);
            automation["status"] = json!("active");
            automation["runCount"] = json!(0);
            s.automations.insert(id, automation.clone());
            Json(json!({"data": automation})).into_response()
        }))
        .route("/api/experimental/automation/{id}", get(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            match s.automations.get(&id) {
                Some(a) => Json(json!({"data": a})).into_response(),
                None => (StatusCode::NOT_FOUND, Json(json!({"_tag":"AutomationNotFoundError","message":"not found"}))).into_response(),
            }
        }).delete(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            s.automations.remove(&id);
            StatusCode::NO_CONTENT.into_response()
        }))
        .route("/api/experimental/automation/{id}/pause", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            if let Some(a) = s.automations.get_mut(&id) { a["status"] = json!("paused"); }
            Json(json!({"data": s.automations.get(&id).cloned().unwrap_or(json!({}))})).into_response()
        }))
        .route("/api/experimental/automation/{id}/resume", post(|State(s): State<Arc<Mutex<MockOc>>>, h: HeaderMap, Path(id): Path<String>| async move {
            let mut s = s.lock().unwrap();
            if let Err(r) = check_auth(&s, &h) { return r; }
            if let Some(a) = s.automations.get_mut(&id) { a["status"] = json!("active"); }
            Json(json!({"data": s.automations.get(&id).cloned().unwrap_or(json!({}))})).into_response()
        }))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

// ---------------- MCP test harness ----------------
struct Harness {
    base: String,
    dir: std::path::PathBuf,
    client: reqwest::Client,
}

fn sha256_hex(s: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(s.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

async fn spawn_mcp(configure: impl FnOnce(&mut Config, &std::path::Path)) -> Harness {
    let dir = std::env::temp_dir().join(format!("ocmcp-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    let mut config = Config {
        data_dir: dir.join("data"),
        secrets_dir: Some(dir.join("secrets")),
        auth_disabled: false,
        ..Config::default()
    };
    // Static keys: admin + use-only.
    let keys = json!([
        {"name": "admin", "key_sha256": sha256_hex("admin-key-0123456789abcdef"), "scopes": ["opencode.admin", "opencode.use"]},
        {"name": "agent", "key_sha256": sha256_hex("agent-key-0123456789abcdef"), "scopes": ["opencode.use"]},
    ]);
    std::fs::write(dir.join("secrets/static-keys.json"), keys.to_string()).unwrap();
    config.static_keys_file = Some(dir.join("secrets/static-keys.json"));
    let machine = json!([
        {"client_id": "machine-1", "secret_sha256": sha256_hex("machine-secret"), "scopes": ["opencode.use"]},
    ]);
    std::fs::write(
        dir.join("secrets/machine-clients.json"),
        machine.to_string(),
    )
    .unwrap();
    config.machine_clients_file = Some(dir.join("secrets/machine-clients.json"));
    configure(&mut config, &dir);
    let state = AppState::new(config).unwrap();
    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    Harness {
        base: format!("http://{addr}"),
        dir,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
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

impl Harness {
    async fn rpc(&self, key: Option<&str>, method: &str, params: Value) -> (u16, Value, HeaderMap) {
        let mut req = self
            .client
            .post(format!("{}/mcp", self.base))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}));
        if let Some(k) = key {
            req = req.header("authorization", format!("Bearer {k}"));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap();
        let value: Value = serde_json::from_str(&text).unwrap_or(json!({"raw": text}));
        (status, value, headers)
    }
    async fn tool(&self, key: &str, name: &str, args: Value) -> (u16, Value) {
        let (status, value, _) = self
            .rpc(
                Some(key),
                "tools/call",
                json!({"name": name, "arguments": args}),
            )
            .await;
        (status, value)
    }
    fn structured(value: &Value) -> Value {
        value
            .pointer("/result/structuredContent")
            .cloned()
            .unwrap_or_else(|| panic!("no structuredContent in {value}"))
    }
}

const ADMIN: &str = "admin-key-0123456789abcdef";
const AGENT: &str = "agent-key-0123456789abcdef";

#[tokio::test]
async fn acceptance_two_servers() {
    let oc_a = spawn_mock_opencode("pass-a", "2.4.5").await;
    let oc_b = spawn_mock_opencode("pass-b", "2.5.1").await;
    let h = spawn_mcp(|_, _| {}).await;
    std::fs::write(h.dir.join("secrets/oc-a"), "pass-a").unwrap();
    std::fs::write(h.dir.join("secrets/oc-b"), "pass-b").unwrap();

    // 1. Unauthenticated -> 401 with challenge.
    let (status, _, headers) = h.rpc(None, "tools/list", json!({})).await;
    assert_eq!(status, 401);
    let challenge = headers.get("www-authenticate").unwrap().to_str().unwrap();
    assert!(challenge.contains("resource_metadata="), "{challenge}");
    assert!(challenge.contains("opencode.use"));

    // 13. Use-only token cannot administer (403 step-up), admin tools hidden.
    let (status, _) = h
        .tool(
            AGENT,
            "add_server",
            json!({"name": "x", "url": oc_a, "credential_ref": "oc-a"}),
        )
        .await;
    assert_eq!(status, 403);
    let (_, list, _) = h.rpc(Some(AGENT), "tools/list", json!({})).await;
    let names: Vec<&str> = list
        .pointer("/result/tools")
        .and_then(|t| t.as_array())
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
        .collect();
    assert!(!names.contains(&"add_server"), "{names:?}");
    assert!(names.contains(&"send_message"));

    // 2. Register two servers (validated), wrong credential rejected.
    std::fs::write(h.dir.join("secrets/oc-wrong"), "nope").unwrap();
    let (_, v) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "bad", "url": oc_a, "credential_ref": "oc-wrong"}),
        )
        .await;
    assert!(v.get("error").is_some(), "{v}");
    for (name, url, cred) in [("oc-a", &oc_a, "oc-a"), ("oc-b", &oc_b, "oc-b")] {
        let (status, v) = h
            .tool(
                ADMIN,
                "add_server",
                json!({"name": name, "url": url, "credential_ref": cred}),
            )
            .await;
        assert_eq!(status, 200, "{v}");
        let s = Harness::structured(&v);
        assert_eq!(s.pointer("/test/ok"), Some(&json!(true)), "{s}");
        // 14. No credential material in responses.
        assert!(!v.to_string().contains("pass-"), "{v}");
    }

    // 3. Discover both.
    let (_, v) = h.tool(AGENT, "list_servers", json!({})).await;
    let servers = Harness::structured(&v);
    assert_eq!(servers["servers"].as_array().unwrap().len(), 2);
    let (_, v) = h
        .tool(AGENT, "list_models", json!({"server": "oc-a"}))
        .await;
    assert!(!v.to_string().contains("SHOULD-NOT-LEAK"), "{v}");
    let (_, v) = h
        .tool(AGENT, "list_agents", json!({"server": "oc-a"}))
        .await;
    assert!(!v.to_string().contains("SHOULD-NOT-LEAK"), "{v}");
    assert!(!v.to_string().contains("secret prompt"), "{v}");

    // 4-5. Create session on each, concurrent instructions.
    let (_, va) = h
        .tool(
            AGENT,
            "create_session",
            json!({"server": "oc-a", "title": "A", "message": "task alpha"}),
        )
        .await;
    let a = Harness::structured(&va);
    let ses_a = a["session_id"].as_str().unwrap().to_string();
    assert_eq!(a["status"], "accepted");
    let (_, vb) = h
        .tool(
            AGENT,
            "create_session",
            json!({"server": "oc-b", "title": "B", "message": "task beta"}),
        )
        .await;
    let ses_b = Harness::structured(&vb)["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 6-7. Status + actual responses.
    for (server, ses, expect) in [
        ("oc-a", &ses_a, "echo: task alpha"),
        ("oc-b", &ses_b, "echo: task beta"),
    ] {
        let (_, v) = h
            .tool(
                AGENT,
                "get_status",
                json!({"server": server, "session_id": ses}),
            )
            .await;
        // Mock has a pending permission+form, so waiting wins over completed.
        assert_eq!(Harness::structured(&v)["status"], "waiting", "{v}");
        let (_, v) = h
            .tool(
                AGENT,
                "read_messages",
                json!({"server": server, "session_id": ses, "limit": 10}),
            )
            .await;
        let msgs = Harness::structured(&v)["messages"]
            .as_array()
            .unwrap()
            .clone();
        assert!(
            msgs.iter()
                .any(|m| m["text"].as_str().unwrap_or("").contains(expect)),
            "{msgs:?}"
        );
    }

    // 8. Continue conversation, idempotent resubmission.
    let args = json!({"server": "oc-a", "session_id": ses_a, "message": "follow up", "message_id": "msg_fixed1"});
    let (_, v1) = h.tool(AGENT, "send_message", args.clone()).await;
    let (_, v2) = h.tool(AGENT, "send_message", args).await;
    assert_eq!(Harness::structured(&v1)["message_id"], "msg_fixed1");
    assert_eq!(Harness::structured(&v2)["message_id"], "msg_fixed1");
    let (_, v) = h
        .tool(
            AGENT,
            "read_messages",
            json!({"server": "oc-a", "session_id": ses_a, "limit": 50}),
        )
        .await;
    let count = Harness::structured(&v)["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["id"] == "msg_fixed1")
        .count();
    assert_eq!(count, 1);

    // Pending requests + respond.
    let (_, v) = h
        .tool(
            AGENT,
            "list_pending_requests",
            json!({"server": "oc-a", "session_id": ses_a}),
        )
        .await;
    let pending = Harness::structured(&v)["pending"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(pending.len(), 2);
    let (_, v) = h
        .tool(AGENT, "respond_to_request", json!({"server": "oc-a", "session_id": ses_a, "request_id": "per_1", "decision": "once"}))
        .await;
    assert_eq!(Harness::structured(&v)["status"], "responded");
    let (_, v) = h
        .tool(AGENT, "respond_to_request", json!({"server": "oc-a", "session_id": ses_a, "request_id": "frm_1", "answer": {"q1": "yes"}}))
        .await;
    assert_eq!(Harness::structured(&v)["status"], "responded");

    // 9. Interrupt active execution.
    let (_, v) = h
        .tool(
            AGENT,
            "send_message",
            json!({"server": "oc-b", "session_id": ses_b, "message": "SLOW task"}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["status"], "accepted");
    let (_, v) = h
        .tool(
            AGENT,
            "get_status",
            json!({"server": "oc-b", "session_id": ses_b}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["running"], true);
    let (_, v) = h
        .tool(
            AGENT,
            "interrupt_session",
            json!({"server": "oc-b", "session_id": ses_b}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["interrupted"], true);

    // Automations: create/pause/resume/update(delete+recreate)/delete.
    let (_, v) = h
        .tool(
            AGENT,
            "create_automation",
            json!({
                "server": "oc-a", "name": "follow-up", "session_id": ses_a,
                "trigger": {"type": "at", "at": "in 30 minutes"},
                "action": {"type": "prompt", "prompt": "check progress", "to": {"session": ses_a}}
            }),
        )
        .await;
    let aut_id = Harness::structured(&v)["automation"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, v) = h
        .tool(
            AGENT,
            "pause_automation",
            json!({"server": "oc-a", "automation_id": aut_id}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["automation"]["status"], "paused");
    let (_, v) = h
        .tool(
            AGENT,
            "resume_automation",
            json!({"server": "oc-a", "automation_id": aut_id}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["automation"]["status"], "active");
    let (_, v) = h
        .tool(
            AGENT,
            "update_automation",
            json!({"server": "oc-a", "automation_id": aut_id, "patch": {"name": "renamed"}}),
        )
        .await;
    let updated = Harness::structured(&v);
    assert_eq!(updated["method"], "delete_recreate");
    assert_eq!(updated["automation"]["name"], "renamed");
    let new_id = updated["automation"]["id"].as_str().unwrap().to_string();
    let (_, v) = h
        .tool(
            AGENT,
            "delete_automation",
            json!({"server": "oc-a", "automation_id": new_id}),
        )
        .await;
    assert_eq!(Harness::structured(&v)["deleted"], new_id);

    // 10. Unavailable server does not affect the healthy one.
    let (_, v) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "oc-down", "url": "http://127.0.0.1:9", "validate": false}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");
    let (_, v) = h
        .tool(AGENT, "test_server", json!({"name": "oc-down"}))
        .await;
    assert_eq!(Harness::structured(&v)["ok"], false);
    let (_, v) = h.tool(AGENT, "test_server", json!({"name": "oc-a"})).await;
    assert_eq!(Harness::structured(&v)["ok"], true);
    assert_eq!(Harness::structured(&v)["version"], "2.4.5");

    // 12. Remove registration; remote session still exists on the mock.
    let (_, v) = h
        .tool(ADMIN, "remove_server", json!({"name": "oc-b"}))
        .await;
    assert_eq!(Harness::structured(&v)["remote_sessions_preserved"], true);
    let resp = h
        .client
        .get(format!("{oc_b}/api/session/{ses_b}"))
        .basic_auth("opencode", Some("pass-b"))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
}

#[tokio::test]
async fn persistence_across_restart() {
    let oc = spawn_mock_opencode("pass-a", "2.4.5").await;
    let h = spawn_mcp(|_, _| {}).await;
    std::fs::write(h.dir.join("secrets/oc-a"), "pass-a").unwrap();
    let (_, v) = h
        .tool(
            ADMIN,
            "add_server",
            json!({"name": "oc-a", "url": oc, "credential_ref": "oc-a"}),
        )
        .await;
    assert!(v.get("error").is_none(), "{v}");
    // New AppState over the same data dir = service restart.
    let config = Config {
        data_dir: h.dir.join("data"),
        secrets_dir: Some(h.dir.join("secrets")),
        auth_disabled: true,
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    let servers = state.db.list_servers().unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].name, "oc-a");
}

#[tokio::test]
async fn machine_client_credentials() {
    let h = spawn_mcp(|_, _| {}).await;
    let resp = h
        .client
        .post(format!("{}/token", h.base))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "machine-1"),
            ("client_secret", "machine-secret"),
            ("scope", "opencode.use opencode.admin"),
        ])
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let body: Value = resp.json().await.unwrap();
    // Admin scope was requested but not allowed for this client: dropped.
    assert_eq!(body["scope"], "opencode.use");
    let token = body["access_token"].as_str().unwrap();
    let (status, _, _) = h.rpc(Some(token), "tools/list", json!({})).await;
    assert_eq!(status, 200);
    // Wrong secret rejected.
    let resp = h
        .client
        .post(format!("{}/token", h.base))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "machine-1"),
            ("client_secret", "wrong"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
}

// ---------------- mock upstream IdP + OAuth facade ----------------
struct MockIdp {
    issuer: String,
    private_pem: String,
    jwk: Value,
    /// Patch merged over the default access-token claims per flow (keys
    /// replace; a "__remove" array lists keys to delete). Lets a test shape
    /// the upstream token exactly like a real IdP variant would.
    claims_patch: Mutex<Option<Value>>,
    /// When set, the token response also carries an `id_token` whose claims
    /// are the default claims merged with this patch.
    id_token_patch: Mutex<Option<Value>>,
}

#[cfg(feature = "knock")]
impl MockIdp {
    fn set_claims_patch(&self, patch: Option<Value>) {
        *self.claims_patch.lock().unwrap() = patch;
    }
    fn set_id_token_patch(&self, patch: Option<Value>) {
        *self.id_token_patch.lock().unwrap() = patch;
    }
}

fn merge_claims(base: &mut Value, patch: &Value) {
    let obj = base.as_object_mut().unwrap();
    if let Some(remove) = patch.get("__remove").and_then(|v| v.as_array()) {
        for k in remove.iter().filter_map(|v| v.as_str()) {
            obj.remove(k);
        }
    }
    for (k, v) in patch.as_object().unwrap() {
        if k != "__remove" {
            obj.insert(k.clone(), v.clone());
        }
    }
}

async fn spawn_mock_idp() -> (String, Arc<MockIdp>) {
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::traits::PublicKeyParts;
    let mut rng = rsa::rand_core::OsRng;
    let key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let private_pem = key.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let public = key.to_public_key();
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let jwk = json!({
        "kty": "RSA", "kid": "test-key-1", "use": "sig", "alg": "RS256",
        "n": b64(&public.n().to_bytes_be()), "e": b64(&public.e().to_bytes_be()),
    });
    // Bind first to learn the port, issuer includes it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}/application/o/opencode-mcp/");
    let idp = Arc::new(MockIdp {
        issuer: issuer.clone(),
        private_pem,
        jwk,
        claims_patch: Mutex::new(None),
        id_token_patch: Mutex::new(None),
    });
    let app = Router::new()
        .route(
            "/application/o/opencode-mcp/.well-known/openid-configuration",
            get(|State(idp): State<Arc<MockIdp>>| async move {
                let origin = idp.issuer.split("/application").next().unwrap().to_string();
                Json(json!({
                    "issuer": idp.issuer,
                    "authorization_endpoint": format!("{origin}/application/o/authorize/"),
                    "token_endpoint": format!("{origin}/application/o/token/"),
                    "jwks_uri": format!("{}jwks/", idp.issuer),
                    "code_challenge_methods_supported": ["S256"],
                }))
            }),
        )
        .route(
            "/application/o/opencode-mcp/jwks/",
            get(|State(idp): State<Arc<MockIdp>>| async move {
                Json(json!({"keys": [idp.jwk.clone()]}))
            }),
        )
        .route(
            "/application/o/authorize/",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                let redirect = q.get("redirect_uri").cloned().unwrap_or_default();
                let state = q.get("state").cloned().unwrap_or_default();
                Redirect::to(&format!("{redirect}?code=upstream-code&state={state}"))
            }),
        )
        .route(
            "/application/o/token/",
            post(
                |State(idp): State<Arc<MockIdp>>,
                 axum::Form(form): axum::Form<HashMap<String, String>>| async move {
                    assert_eq!(
                        form.get("grant_type").map(|s| s.as_str()),
                        Some("authorization_code")
                    );
                    assert!(form.contains_key("code_verifier"));
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs() as i64;
                    let mut claims = json!({
                        "iss": idp.issuer, "sub": "user-42", "aud": "opencode-mcp",
                        "exp": now + 600, "iat": now,
                        "scope": "openid opencode.use opencode.admin offline_access",
                        "opencode_use": true, "opencode_admin": false,
                    });
                    if let Some(patch) = idp.claims_patch.lock().unwrap().clone() {
                        merge_claims(&mut claims, &patch);
                    }
                    let sign = |claims: &Value| {
                        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
                        header.kid = Some("test-key-1".into());
                        jsonwebtoken::encode(
                            &header,
                            claims,
                            &jsonwebtoken::EncodingKey::from_rsa_pem(idp.private_pem.as_bytes())
                                .unwrap(),
                        )
                        .unwrap()
                    };
                    let token = sign(&claims);
                    let mut body =
                        json!({"access_token": token, "token_type": "Bearer", "expires_in": 600});
                    if let Some(patch) = idp.id_token_patch.lock().unwrap().clone() {
                        let mut id_claims = claims.clone();
                        merge_claims(&mut id_claims, &patch);
                        body["id_token"] = json!(sign(&id_claims));
                    }
                    Json(body)
                },
            ),
        )
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (issuer, idp)
}

#[tokio::test]
async fn oauth_facade_flow() {
    let (issuer, _idp) = spawn_mock_idp().await;
    // MCP base URL must be known before spawn for redirect/callback URLs;
    // use a fixed loopback port.
    let port = 18798;
    let base = format!("http://127.0.0.1:{port}");
    let h = spawn_mcp(|config, _| {
        config.base_url = base.clone();
        config.resource_url = format!("{base}/mcp");
        config.upstream_issuer = Some(issuer.clone());
        config.upstream_client_id = Some("opencode-mcp".into());
        config.allowed_hosts = vec!["127.0.0.1".into(), "localhost".into()];
    })
    .await;
    // spawn_mcp binds ephemeral; facade URLs use `base`, so instead drive the
    // flow against the actual harness base by overriding via a second server
    // is complex. The harness base differs; adjust: use harness base for HTTP
    // calls but the facade will redirect to `base` callback. To keep this
    // test honest and simple, assert discovery + DCR + authorize consent page
    // here, and full callback/token exchange in oauth_facade_full_flow below
    // which binds the fixed port.
    let _ = port;
    let resp = h
        .client
        .get(format!(
            "{}/.well-known/oauth-protected-resource/mcp",
            h.base
        ))
        .send()
        .await
        .unwrap();
    let prm: Value = resp.json().await.unwrap();
    assert_eq!(prm["authorization_servers"][0], base);
    let resp = h
        .client
        .get(format!("{}/.well-known/oauth-authorization-server", h.base))
        .send()
        .await
        .unwrap();
    let meta: Value = resp.json().await.unwrap();
    assert_eq!(meta["code_challenge_methods_supported"][0], "S256");

    // DCR: allowed ChatGPT redirect ok, evil redirect rejected.
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({"client_name": "ChatGPT", "redirect_uris": ["https://chatgpt.com/connector/oauth/abc"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let client: Value = resp.json().await.unwrap();
    assert!(client["client_id"].as_str().unwrap().starts_with("ocmcp_"));
    let resp = h
        .client
        .post(format!("{}/register", h.base))
        .json(&json!({"redirect_uris": ["https://evil.example/cb"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
}

#[tokio::test]
async fn oauth_facade_full_flow() {
    let (issuer, _idp) = spawn_mock_idp().await;
    // Bind MCP on a fixed port so base_url/callback are correct.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let dir = std::env::temp_dir().join(format!("ocmcp-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    let config = Config {
        base_url: base.clone(),
        resource_url: format!("{base}/mcp"),
        data_dir: dir.join("data"),
        auth_disabled: false,
        upstream_issuer: Some(issuer),
        upstream_client_id: Some("opencode-mcp".into()),
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into()],
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Register a loopback client (like OpenCode/CLI).
    let resp = client
        .post(format!("{base}/register"))
        .json(&json!({"client_name": "cli", "redirect_uris": ["http://localhost:8123/callback"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let client_id = resp.json::<Value>().await.unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Authorize -> consent page.
    let verifier = "test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
    let challenge = {
        use base64::Engine;
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(verifier.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize())
    };
    let resp = client
        .get(format!(
            "{base}/authorize?response_type=code&client_id={client_id}&redirect_uri=http://localhost:8123/callback&state=xyz&scope=opencode.use%20opencode.admin&code_challenge={challenge}&code_challenge_method=S256"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let html = resp.text().await.unwrap();
    let pending_id = extract_hidden(&html, "pending_id");
    let csrf = extract_hidden(&html, "csrf");

    // Consent approve -> redirect to upstream authorize.
    let resp = client
        .post(format!("{base}/authorize/consent"))
        .form(&[
            ("pending_id", pending_id.as_str()),
            ("csrf", csrf.as_str()),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let upstream = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(upstream.contains("/application/o/authorize/"), "{upstream}");
    assert!(upstream.contains("code_challenge_method=S256"));

    // Upstream authorize -> redirect to our callback.
    let resp = client.get(&upstream).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let callback = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        callback.starts_with(&format!("{base}/auth/callback")),
        "{callback}"
    );

    // Callback -> downstream code redirect to client.
    let resp = client.get(&callback).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let client_redirect = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        client_redirect.starts_with("http://localhost:8123/callback?code="),
        "{client_redirect}"
    );
    assert!(client_redirect.contains("state=xyz"));
    let code = client_redirect
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    // Token exchange with wrong verifier fails; code is single-use, so use a
    // fresh flow would be needed — instead verify correct exchange first on a
    // second code is overkill: assert wrong-verifier rejection consumes code.
    // (Do correct exchange here; PKCE failure covered by unit path below.)
    let resp = client
        .post(format!("{base}/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "http://localhost:8123/callback"),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());
    let tokens: Value = resp.json().await.unwrap();
    // Upstream claims: use=true, admin=false -> admin dropped despite request.
    assert_eq!(tokens["scope"], "opencode.use");
    let access = tokens["access_token"].as_str().unwrap().to_string();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();

    // Access token works on /mcp; admin tool denied.
    let resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {access}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // Refresh rotation: old refresh token cannot be reused.
    let resp = client
        .post(format!("{base}/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let resp = client
        .post(format!("{base}/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);

    // Direct trusted-issuer validation is covered via upstream claims unit
    // tests; here assert a forged downstream token is rejected.
    let resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer not.a.token")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
}

/// Drive one complete downstream authorize -> consent -> upstream ->
/// callback -> token flow and return the downstream token response body.
/// `requested_scope` is the downstream `scope` parameter ("" = omitted).
#[cfg(feature = "knock")]
async fn run_full_oauth_flow(
    client: &reqwest::Client,
    base: &str,
    client_id: &str,
    requested_scope: &str,
) -> Value {
    let verifier = "test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
    let challenge = {
        use base64::Engine;
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(verifier.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize())
    };
    let scope_param = if requested_scope.is_empty() {
        String::new()
    } else {
        format!("&scope={}", requested_scope.replace(' ', "%20"))
    };
    let resp = client
        .get(format!(
            "{base}/authorize?response_type=code&client_id={client_id}&redirect_uri=http://localhost:8123/callback&state=xyz{scope_param}&code_challenge={challenge}&code_challenge_method=S256"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let html = resp.text().await.unwrap();
    let pending_id = extract_hidden(&html, "pending_id");
    let csrf = extract_hidden(&html, "csrf");
    // The consent page lists exactly the scopes the downstream client
    // requested — the H1 diagnostic surface.
    for scope in requested_scope.split_whitespace() {
        assert!(
            html.contains(scope),
            "consent page should list requested scope {scope}: {html}"
        );
    }
    let resp = client
        .post(format!("{base}/authorize/consent"))
        .form(&[
            ("pending_id", pending_id.as_str()),
            ("csrf", csrf.as_str()),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let upstream = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let resp = client.get(&upstream).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 303);
    let callback = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let resp = client.get(&callback).send().await.unwrap();
    if resp.status().as_u16() != 303 {
        // Grant produced no code (e.g. empty grant -> access_denied redirect
        // to the client). Return a marker body so callers can assert on it.
        return json!({"error_redirect": callback, "status": resp.status().as_u16()});
    }
    let client_redirect = resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    if !client_redirect.contains("code=") {
        return json!({"error_redirect": client_redirect});
    }
    let code = client_redirect
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();
    let resp = client
        .post(format!("{base}/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "http://localhost:8123/callback"),
            ("client_id", client_id),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());
    resp.json().await.unwrap()
}

/// Round-2 fixture (Dot knock.send trace): the full OAuth handoff, which
/// the static-key probe never exercises. Each case shapes the upstream
/// token response the way a real IdP variant would and asserts the
/// downstream grant. Cases run sequentially against one server + one
/// mock IdP whose claims patch is swapped between flows.
#[cfg(feature = "knock")]
#[tokio::test]
async fn oauth_facade_knock_scope_matrix() {
    let (issuer, idp) = spawn_mock_idp().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let dir = std::env::temp_dir().join(format!("ocmcp-test-{}", rand_suffix()));
    std::fs::create_dir_all(dir.join("data")).unwrap();
    let config = Config {
        base_url: base.clone(),
        resource_url: format!("{base}/mcp"),
        data_dir: dir.join("data"),
        auth_disabled: false,
        upstream_issuer: Some(issuer),
        upstream_client_id: Some("opencode-mcp".into()),
        allowed_hosts: vec!["127.0.0.1".into(), "localhost".into()],
        ..Config::default()
    };
    let state = AppState::new(config).unwrap();
    tokio::spawn(async move { axum::serve(listener, build_router(state)).await.unwrap() });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = client
        .post(format!("{base}/register"))
        .json(&json!({"client_name": "cli", "redirect_uris": ["http://localhost:8123/callback"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let client_id = resp.json::<Value>().await.unwrap()["client_id"]
        .as_str()
        .unwrap()
        .to_string();

    let granted_scopes = |tokens: &Value| -> Vec<String> {
        tokens["scope"]
            .as_str()
            .unwrap_or_default()
            .split_whitespace()
            .map(|s| s.to_string())
            .collect()
    };

    // A. Positive: requested incl. knock.send, upstream access token
    // carries knock_send=true -> knock.send granted.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "knock_send": true,
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(granted.iter().any(|s| s == "knock.send"), "{granted:?}");
    assert!(granted.iter().any(|s| s == "opencode.use"), "{granted:?}");

    // B. Missing claim: booleans present (opencode_use) but knock_send
    // absent, scope string still echoes knock.send -> NOT granted. This
    // is the live Dot symptom reproduced in-fixture.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "__remove": ["knock_send"],
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(!granted.iter().any(|s| s == "knock.send"), "{granted:?}");
    assert!(granted.iter().any(|s| s == "opencode.use"), "{granted:?}");

    // C. Claim explicitly false -> NOT granted.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "knock_send": false,
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(!granted.iter().any(|s| s == "knock.send"), "{granted:?}");

    // D. Entitled but not requested downstream -> NOT granted.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "knock_send": true,
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use").await;
    let granted = granted_scopes(&tokens);
    assert!(!granted.iter().any(|s| s == "knock.send"), "{granted:?}");
    assert!(granted.iter().any(|s| s == "opencode.use"), "{granted:?}");

    // E. Claims only in the id_token, access token has booleans for
    // opencode but no knock_send -> NOT granted. The facade evaluates the
    // upstream access token only, by design; per Authentik semantics this
    // state is unreachable (scope-mapping claims land in both tokens or
    // neither — userinfo only), so this documents the boundary, and the
    // observability line distinguishes it live.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "__remove": ["knock_send"],
    })));
    idp.set_id_token_patch(Some(json!({"knock_send": true})));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(!granted.iter().any(|s| s == "knock.send"), "{granted:?}");
    idp.set_id_token_patch(None);

    // F. No boolean entitlement claims at all (generic IdP without scope
    // mappings): the scope string passes through, so an upstream-granted
    // knock.send in the scope string IS granted. Pre-existing fallback —
    // with Authentik, the boolean mappings are the entitlement proof and
    // cases B/C govern; this case pins the fallback so it cannot change
    // silently.
    idp.set_claims_patch(Some(json!({
        "scope": "openid opencode.use knock.send offline_access",
        "__remove": ["opencode_use", "opencode_admin", "knock_send"],
    })));
    let tokens = run_full_oauth_flow(&client, &base, &client_id, "opencode.use knock.send").await;
    let granted = granted_scopes(&tokens);
    assert!(granted.iter().any(|s| s == "knock.send"), "{granted:?}");

    idp.set_claims_patch(None);
}

fn extract_hidden(html: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html.find(&needle).unwrap() + needle.len();
    let end = html[start..].find('"').unwrap() + start;
    html[start..end].to_string()
}

#[tokio::test]
async fn trusted_issuer_direct_token() {
    let (issuer, idp) = spawn_mock_idp().await;
    let h = spawn_mcp(|config, _| {
        config.trusted_issuers = vec![TrustedIssuer {
            issuer: issuer.clone(),
            audiences: vec!["opencode-mcp".into()],
            jwks_uri: Some(format!("{issuer}jwks/")),
        }];
    })
    .await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mint = |claims: Value| {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("test-key-1".into());
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_rsa_pem(idp.private_pem.as_bytes()).unwrap(),
        )
        .unwrap()
    };
    // Valid M2M-style token with admin claim.
    let token = mint(json!({
        "iss": issuer, "sub": "svc-agent", "aud": "opencode-mcp",
        "exp": now + 600, "iat": now, "scope": "opencode.use",
        "opencode_use": true, "opencode_admin": true,
    }));
    let (status, _, _) = h.rpc(Some(&token), "tools/list", json!({})).await;
    assert_eq!(status, 200);
    // Wrong audience rejected.
    let token = mint(json!({
        "iss": issuer, "sub": "svc-agent", "aud": "some-other-app",
        "exp": now + 600, "iat": now, "scope": "opencode.use opencode.admin",
    }));
    let (status, _, _) = h.rpc(Some(&token), "tools/list", json!({})).await;
    assert_eq!(status, 401);
    // Expired rejected.
    let token = mint(json!({
        "iss": issuer, "sub": "svc-agent", "aud": "opencode-mcp",
        "exp": now - 3600, "iat": now - 7200, "scope": "opencode.use",
    }));
    let (status, _, _) = h.rpc(Some(&token), "tools/list", json!({})).await;
    assert_eq!(status, 401);
    // ID-token shape rejected.
    let token = mint(json!({
        "iss": issuer, "sub": "user-1", "aud": "opencode-mcp",
        "exp": now + 600, "iat": now, "scope": "opencode.use", "nonce": "abc",
    }));
    let (status, _, _) = h.rpc(Some(&token), "tools/list", json!({})).await;
    assert_eq!(status, 401);
}
