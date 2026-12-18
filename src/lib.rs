pub mod auth;
pub mod config;
pub mod db;
#[cfg(feature = "knock")]
pub mod knock;
#[cfg(feature = "muse")]
pub mod muse_chat;
pub mod oauth;
#[cfg(feature = "openbot")]
pub mod openbot;
pub mod opencode;
pub mod tools;
pub mod util;

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Value, json};

use auth::{AuthContext, JwksCache, MachineClient, SCOPE_USE, SURFACE_SCOPES, StaticKey};
use config::Config;
use db::Db;
use opencode::OcClient;

/// Adapter from the openbot module's channel-change sink to the
/// knock module's generic MCP Events publisher (phase 4 wiring):
/// durable changes recorded by the watch jobs are delivered to
/// `openbot.channel_changed` subscriptions. Best-effort by design —
/// delivery errors are logged, never propagated into the feed.
#[cfg(all(feature = "knock", feature = "openbot"))]
pub struct KnockChannelChangeSink {
    pub knock: Arc<knock::KnockService>,
}

#[cfg(all(feature = "knock", feature = "openbot"))]
impl openbot::ChannelChangeSink for KnockChannelChangeSink {
    fn publish<'a>(
        &'a self,
        host_id: &'a str,
        change: &'a Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let event_id = format!(
                "evt_{}",
                change.get("eventId").and_then(|v| v.as_i64()).unwrap_or(0)
            );
            if let Err(e) = self
                .knock
                .publish_event(
                    knock::EVENT_OPENBOT_CHANNEL_CHANGED,
                    host_id,
                    &event_id,
                    change,
                )
                .await
            {
                tracing::warn!("openbot.channel_changed publish failed: {e}");
            }
        })
    }
}

pub struct AppState {
    pub config: Config,
    pub db: Arc<Db>,
    pub http: reqwest::Client,
    pub oc: OcClient,
    pub jwks: Arc<JwksCache>,
    pub signing_key: Vec<u8>,
    pub static_keys: Vec<StaticKey>,
    pub machine_clients: Vec<MachineClient>,
    #[cfg(feature = "knock")]
    pub knock: Arc<knock::KnockService>,
    #[cfg(feature = "openbot")]
    pub openbot: Arc<openbot::OpenBotModule>,
    #[cfg(feature = "muse")]
    pub muse: Arc<muse_chat::MuseService>,
}

impl AppState {
    pub fn new(config: Config) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&config.data_dir)?;
        let db = Arc::new(Db::open(&config.db_path())?);
        Self::with_db(config, db)
    }

    pub fn with_db(config: Config, db: Arc<Db>) -> anyhow::Result<Arc<Self>> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(config.connect_timeout_secs))
            .timeout(Duration::from_secs(config.request_timeout_secs.max(60)))
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(4)
            .user_agent(concat!("opencode-mcp/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let oc = OcClient::new(
            http.clone(),
            Duration::from_secs(config.request_timeout_secs),
        );
        let signing_key = auth::load_or_create_signing_key(&config)?;
        let static_keys = auth::load_static_keys(config.static_keys_file.as_deref());
        let machine_clients = auth::load_machine_clients(config.machine_clients_file.as_deref());
        #[cfg(feature = "knock")]
        let knock = knock::KnockService::new(
            db.clone(),
            config.secrets_dir.clone(),
            config.data_dir.join("knock-secrets"),
            knock::KnockSettings {
                rate_per_min: config.knock_rate_per_min,
                max_hops: config.knock_max_hops,
                retry_base: Duration::from_millis(config.knock_retry_base_ms),
                max_attempts: 5,
            },
        )?;
        #[cfg(feature = "muse")]
        let muse = muse_chat::MuseService::new(db.clone())?;
        #[cfg(feature = "openbot")]
        let openbot = Arc::new(openbot::OpenBotModule {
            transport: config.openbot_peer_binary.clone().map(|path| {
                std::sync::Arc::new(openbot::NativePeerTransport::new(path))
                    as std::sync::Arc<dyn openbot::HostTransport>
            }),
            session_credential_ref: config.openbot_session_credential_ref.clone(),
            secrets_dir: config.secrets_dir.clone(),
            policy: config
                .openbot_policy_path
                .as_deref()
                .and_then(openbot::load_policy),
            peer_binary: config.openbot_peer_binary.clone(),
            policy_path: config.openbot_policy_path.clone(),
            store: config.openbot_state_dir.as_ref().and_then(|dir| {
                match openbot::OpenBotStore::open(&dir.join("receipts.sqlite")) {
                    Ok(store) => Some(Arc::new(store)),
                    Err(e) => {
                        tracing::warn!("openbot state store not opened: {e}");
                        None
                    }
                }
            }),
            event_status: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            watch: openbot::WatchSupervisor::default(),
            change_sink: {
                #[cfg(feature = "knock")]
                {
                    Some(std::sync::Arc::new(KnockChannelChangeSink {
                        knock: knock.clone(),
                    })
                        as std::sync::Arc<dyn openbot::ChannelChangeSink>)
                }
                #[cfg(not(feature = "knock"))]
                {
                    None
                }
            },
        });
        let state = Arc::new(AppState {
            jwks: Arc::new(JwksCache::new(http.clone())),
            config,
            db,
            http,
            oc,
            signing_key,
            static_keys,
            machine_clients,
            #[cfg(feature = "knock")]
            knock,
            #[cfg(feature = "openbot")]
            openbot,
            #[cfg(feature = "muse")]
            muse,
        });
        state.seed_servers()?;
        Ok(state)
    }

    fn seed_servers(&self) -> anyhow::Result<()> {
        let Some(path) = &self.config.seed_servers_file else {
            return Ok(());
        };
        if !path.exists() {
            tracing::warn!("seed servers file {} not present; skipping", path.display());
            return Ok(());
        }
        let content = std::fs::read_to_string(path)?;
        let entries: Vec<Value> = serde_json::from_str(&content)?;
        for e in entries {
            let name = e.get("name").and_then(|v| v.as_str()).unwrap_or_default();
            let url = e.get("url").and_then(|v| v.as_str()).unwrap_or_default();
            if name.is_empty() || url.is_empty() {
                continue;
            }
            let url = opencode::normalize_server_url(url)
                .map_err(|err| anyhow::anyhow!("seed server {name}: {err}"))?;
            let credential_ref = e.get("credential_ref").and_then(|v| v.as_str());
            let enabled = e.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            // Insert only if absent: admin changes via MCP are never overwritten.
            self.db
                .upsert_server(name, &url, credential_ref, enabled, true)?;
        }
        Ok(())
    }
}

async fn healthz() -> Json<Value> {
    Json(json!({"status": "ok", "service": "opencode-mcp", "version": env!("CARGO_PKG_VERSION")}))
}

async fn readyz(State(state): State<Arc<AppState>>) -> Response {
    match state.db.list_servers() {
        Ok(servers) => Json(json!({
            "status": "ready",
            "registered_servers": servers.len(),
            "auth": if state.config.auth_disabled { "disabled" } else { "enabled" },
            "oauth_facade": state.config.facade_enabled(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status": "not_ready", "error": e.to_string()})),
        )
            .into_response(),
    }
}

/// Scope set advertised in the initial (unauthenticated / invalid-token /
/// no-surface-scope) `WWW-Authenticate` challenge. Per the MCP authorization
/// scope-selection strategy, clients treat the challenge `scope` as
/// authoritative for the initial authorization request and only fall back to
/// PRM `scopes_supported` when the challenge carries none — so advertising
/// only `opencode.use` here made spec-compliant clients (ChatGPT) request
/// only `opencode.use`, and the knock tools never appeared because no
/// `tools/call` ever triggered a step-up (tools/list hides them). The basic
/// entitled set is therefore named up front. Entitlement is unaffected:
/// `grant_scopes` still intersects with the upstream boolean claims, and no
/// admin or human-only scope is ever advertised here.
fn initial_challenge_scope() -> &'static str {
    #[cfg(feature = "knock")]
    {
        "opencode.use knock.send"
    }
    #[cfg(not(feature = "knock"))]
    {
        SCOPE_USE
    }
}

fn challenge(state: &AppState, error: Option<&str>, scope: &str, status: StatusCode) -> Response {
    let mut value = format!(
        "Bearer resource_metadata=\"{}\", scope=\"{scope}\"",
        state.config.prm_url()
    );
    if let Some(e) = error {
        value.push_str(&format!(", error=\"{e}\""));
    }
    let mut resp = (
        status,
        Json(json!({"error": error.unwrap_or("unauthorized")})),
    )
        .into_response();
    if let Ok(v) = value.parse() {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp
}

async fn authenticate(state: &AppState, token: &str) -> Option<AuthContext> {
    if let Some(ctx) = auth::check_static_key(&state.static_keys, token) {
        return Some(ctx);
    }
    if let Ok(ctx) = auth::validate_downstream_token(&state.signing_key, &state.config, token) {
        return Some(ctx);
    }
    for issuer in &state.config.trusted_issuers {
        if let Ok(claims) = auth::validate_issuer_jwt(&state.jwks, issuer, token).await {
            return Some(AuthContext {
                subject: claims.sub.clone(),
                client_id: claims.client_id.clone().or(claims.azp.clone()),
                scopes: claims.scopes(),
                issuer: issuer.issuer.clone(),
            });
        }
    }
    None
}

/// Auth + scope middleware for /mcp. Peeks at the JSON-RPC body (bounded) to
/// enforce admin scope per tool with a spec-shaped 403 step-up challenge;
/// handlers re-check as defence in depth.
async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request<Body>,
    next: Next,
) -> Response {
    if state.config.deny_origin && headers.contains_key(header::ORIGIN) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "browser origin denied"})),
        )
            .into_response();
    }
    if state.config.auth_disabled {
        let mut request = request;
        request.extensions_mut().insert(AuthContext::dev());
        return next.run(request).await;
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|s| s.trim().to_string());
    let Some(token) = token else {
        return challenge(
            &state,
            None,
            initial_challenge_scope(),
            StatusCode::UNAUTHORIZED,
        );
    };
    let Some(auth_ctx) = authenticate(&state, &token).await else {
        return challenge(
            &state,
            Some("invalid_token"),
            initial_challenge_scope(),
            StatusCode::UNAUTHORIZED,
        );
    };
    if !SURFACE_SCOPES.iter().any(|scope| auth_ctx.has(scope)) {
        return challenge(
            &state,
            Some("insufficient_scope"),
            initial_challenge_scope(),
            StatusCode::FORBIDDEN,
        );
    }
    // Peek tool name for admin scope enforcement.
    let (parts, body) = request.into_parts();
    let bytes = match axum::body::to_bytes(body, state.config.max_body_bytes).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({"error": "body too large"})),
            )
                .into_response();
        }
    };
    if !bytes.is_empty()
        && let Ok(v) = serde_json::from_slice::<Value>(&bytes)
    {
        let tool_name = v
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or_default();
        if v.get("method").and_then(|m| m.as_str()) == Some("tools/call") {
            // Per-module scope step-up: a knock-only agent token must not
            // reach opencode tools and vice versa. Handlers re-check.
            let required: Option<(&str, &str)> = if auth::ADMIN_TOOLS.contains(&tool_name) {
                Some((auth::SCOPE_ADMIN, "opencode.admin opencode.use"))
            } else if tool_name == "approvals.answer" {
                // Human-only scope; no other scope (knock.send, muse.chat,
                // any admin) crosses into it.
                Some((auth::SCOPE_APPROVALS_ANSWER, "approvals.answer"))
            } else if tool_name.starts_with("muse.") {
                Some((auth::SCOPE_MUSE_CHAT, "muse.chat"))
            } else if tool_name.starts_with("knock.") {
                Some((auth::SCOPE_KNOCK_SEND, "knock.send"))
            } else if tool_name.starts_with("openbot.") {
                Some((auth::SCOPE_OPENBOT, "openbot"))
            } else {
                Some((SCOPE_USE, "opencode.use"))
            };
            if let Some((scope, challenge_scope)) = required
                && !auth_ctx.has(scope)
            {
                // Muse-module attempts are audit-logged even when denied
                // here, before the tool handler could run.
                #[cfg(feature = "muse")]
                if tool_name.starts_with("muse.") || tool_name == "approvals.answer" {
                    let arguments = v
                        .get("params")
                        .and_then(|p| p.get("arguments"))
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    state.muse.audit_forbidden(
                        &auth_ctx.principal(),
                        auth_ctx.client_id.as_deref(),
                        tool_name,
                        &arguments,
                    );
                }
                return challenge(
                    &state,
                    Some("insufficient_scope"),
                    challenge_scope,
                    StatusCode::FORBIDDEN,
                );
            }
        }
    }
    let mut request = Request::from_parts(parts, Body::from(bytes));
    request.extensions_mut().insert(auth_ctx);
    next.run(request).await
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let cfg = &state.config;
    let ct = tokio_util::sync::CancellationToken::new();
    let mcp_config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(cfg.allowed_hosts.clone())
        .with_legacy_session_mode(cfg.legacy_session_mode)
        .with_json_response(!cfg.legacy_session_mode)
        .with_max_request_body_bytes(cfg.max_body_bytes)
        .with_cancellation_token(ct.child_token());
    let factory_state = state.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(tools::OpenCodeMcp::new(factory_state.clone())),
        LocalSessionManager::default().into(),
        mcp_config,
    );
    let protected =
        Router::new()
            .route_service("/mcp", mcp_service)
            .layer(middleware::from_fn_with_state(
                state.clone(),
                auth_middleware,
            ));
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::authorization_server_metadata),
        )
        .route("/register", post(oauth::register))
        .route("/authorize", get(oauth::authorize))
        .route("/authorize/consent", post(oauth::consent))
        .route("/auth/callback", get(oauth::callback))
        .route("/token", post(oauth::token))
        .route("/revoke", post(oauth::revoke))
        .merge(protected);
    #[cfg(feature = "knock")]
    let router = router.route("/knock", post(knock_post));
    router.with_state(state)
}

/// Plain HTTPS knock POST for agents without an MCP client. Scoped
/// per-sender token: a static key (name = sender identity) or any token
/// carrying `knock.send`. Unknown sender → 401, unscoped → 403.
#[cfg(feature = "knock")]
async fn knock_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let auth_ctx = if state.config.auth_disabled {
        AuthContext::dev()
    } else {
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
            })
            .map(|s| s.trim().to_string());
        let Some(token) = token else {
            return challenge(
                &state,
                None,
                auth::SCOPE_KNOCK_SEND,
                StatusCode::UNAUTHORIZED,
            );
        };
        let Some(ctx) = authenticate(&state, &token).await else {
            return challenge(
                &state,
                Some("invalid_token"),
                auth::SCOPE_KNOCK_SEND,
                StatusCode::UNAUTHORIZED,
            );
        };
        ctx
    };
    if !auth_ctx.has(auth::SCOPE_KNOCK_SEND) {
        return challenge(
            &state,
            Some("insufficient_scope"),
            auth::SCOPE_KNOCK_SEND,
            StatusCode::FORBIDDEN,
        );
    }
    if body.len() > state.config.max_body_bytes {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error": "body too large"})),
        )
            .into_response();
    }
    let envelope: knock::Envelope = match serde_json::from_slice(&body) {
        Ok(e) => e,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid envelope: {e}")})),
            )
                .into_response();
        }
    };
    match state.knock.send(&auth_ctx.principal(), &envelope).await {
        Ok(receipt) => Json(json!(receipt)).into_response(),
        Err(e) => (
            StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(json!({"error": e.to_string(), "kind": e.kind()})),
        )
            .into_response(),
    }
}
