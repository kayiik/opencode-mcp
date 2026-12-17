//! Knock bridge (feature `knock`): wake delivery for mouthpieces.
//!
//! The envelope is the whole protocol — no address book, no ledger, no
//! routing table. Discovery stays in the list tools (`knock.list_subscribers`
//! here); every knock carries its own `reply` address and the receiver never
//! guesses where a reply goes. A receipt means *delivered*, not answered.
//! Inbound text is untrusted: a knock wakes the subscriber, it does not
//! command it.
//!
//! Delivery backends behind one envelope:
//! - `webhook`: generic signed webhook (Standard Webhooks headers), secret
//!   read from a `credential_ref` file in the secrets dir.
//! - `mcp-events`: ChatGPT MCP Events — `events/list|subscribe|unsubscribe`
//!   on the MCP endpoint, `knock.message` filtered by subscriber label,
//!   callback challenge verification, signed delivery. Implemented against
//!   the mechanics verified from OpenAI's docs 2026-12-16; whether a given
//!   ChatGPT surface is eligible is NOT proven by this module.
//! - `muse-gadget-stub`: clearly-labelled stub. Muse's own local docs
//!   (`~/docs/devices/gadget.md`) describe gadgets as devices Muse invokes
//!   commands on; they document no inbound wake credential a self-hosted
//!   service may hold, no pairing model for waking a chat, and no
//!   multi-chat subscriber model. Until that is verified from Muse's
//!   SDK/docs, delivery to this backend fails loudly instead of pretending.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, Mac};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::db::Db;
use crate::opencode::validate_credential_ref;
use crate::util::{ct_eq, now_secs, random_token, sha256_hex};

pub const BACKEND_WEBHOOK: &str = "webhook";
pub const BACKEND_MCP_EVENTS: &str = "mcp-events";
pub const BACKEND_MUSE_GADGET_STUB: &str = "muse-gadget-stub";
pub const EVENT_KNOCK_MESSAGE: &str = "knock.message";
/// MCP Events delivery cap (verified mechanics): one signed POST per event,
/// at most 256 KiB.
pub const MAX_EVENT_BYTES: usize = 256 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 32 * 1024;

#[derive(Debug)]
pub enum KnockError {
    Invalid(String),
    Forbidden(String),
    NotFound(String),
    RateLimited,
    Delivery(String),
}

impl std::fmt::Display for KnockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KnockError::Invalid(m) => write!(f, "invalid knock: {m}"),
            KnockError::Forbidden(m) => write!(f, "forbidden: {m}"),
            KnockError::NotFound(m) => write!(f, "not found: {m}"),
            KnockError::RateLimited => write!(f, "rate limited"),
            KnockError::Delivery(m) => write!(f, "delivery failed: {m}"),
        }
    }
}
impl std::error::Error for KnockError {}

impl KnockError {
    pub fn kind(&self) -> &'static str {
        match self {
            KnockError::Invalid(_) => "invalid_params",
            KnockError::Forbidden(_) => "forbidden",
            KnockError::NotFound(_) => "not_found",
            KnockError::RateLimited => "rate_limited",
            KnockError::Delivery(_) => "delivery_failed",
        }
    }
    pub fn status(&self) -> u16 {
        match self {
            KnockError::Invalid(_) => 400,
            KnockError::Forbidden(_) => 403,
            KnockError::NotFound(_) => 404,
            KnockError::RateLimited => 429,
            KnockError::Delivery(_) => 502,
        }
    }
}

type KResult<T> = Result<T, KnockError>;
fn invalid<T>(m: impl Into<String>) -> KResult<T> {
    Err(KnockError::Invalid(m.into()))
}

/// The knock envelope. `from`/`reply` are self-describing addresses: an
/// object with at least `kind` (from) / `via` (reply) plus whatever fields
/// that address shape needs (server + session_id, host + channel, label…).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub to: String,
    pub from: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<Value>,
    pub correlation_id: String,
    pub message: String,
    #[serde(default)]
    pub hop_count: u32,
}

pub fn validate_label(label: &str) -> KResult<()> {
    if label.is_empty()
        || label.len() > 64
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return invalid("label must be 1-64 chars of [A-Za-z0-9._-]");
    }
    Ok(())
}

impl Envelope {
    pub fn validate(&self, max_hops: u32) -> KResult<()> {
        validate_label(&self.to)?;
        if self.correlation_id.is_empty() || self.correlation_id.len() > 128 {
            return invalid("correlation_id must be 1-128 chars");
        }
        if self.message.is_empty() || self.message.len() > MAX_MESSAGE_BYTES {
            return invalid(format!("message must be 1-{MAX_MESSAGE_BYTES} bytes"));
        }
        let from_kind = self
            .from
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if from_kind.is_empty() {
            return invalid("from must be an object with a non-empty kind");
        }
        if let Some(reply) = &self.reply {
            let via = reply
                .get("via")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if via.is_empty() {
                return invalid("reply must be an object with a non-empty via");
            }
        }
        if self.hop_count > max_hops {
            return invalid(format!(
                "hop_count {} exceeds limit {max_hops} (reply loop?)",
                self.hop_count
            ));
        }
        Ok(())
    }

    /// Stable event/delivery ID: same knock to same label keeps one ID
    /// across retries and duplicate submissions.
    pub fn event_id(&self) -> String {
        format!(
            "evt_{}",
            &sha256_hex(&format!("{}|{}", self.correlation_id, self.to))[..32]
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Subscriber {
    pub label: String,
    pub backend: String,
    pub owner_principal: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Receipt {
    pub correlation_id: String,
    pub to: String,
    /// delivered | duplicate | failed — delivered means the backend accepted
    /// it, never that the subscriber answered.
    pub status: String,
    pub duplicate: bool,
    pub backend: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct KnockSettings {
    pub rate_per_min: u32,
    pub max_hops: u32,
    pub retry_base: Duration,
    pub max_attempts: u32,
}

impl Default for KnockSettings {
    fn default() -> Self {
        KnockSettings {
            rate_per_min: 60,
            max_hops: 8,
            retry_base: Duration::from_millis(1000),
            max_attempts: 5,
        }
    }
}

pub struct KnockService {
    db: Arc<Db>,
    http: reqwest::Client,
    secrets_dir: Option<PathBuf>,
    /// Where MCP Events signing secrets live as 0600 files; the DB holds
    /// only the credential_ref (file name), never the secret value.
    secret_store_dir: PathBuf,
    settings: KnockSettings,
    rate: Mutex<HashMap<String, VecDeque<Instant>>>,
}

#[allow(dead_code)]
struct EventsSubscription {
    id: String,
    label: String,
    owner_principal: String,
    callback_url: String,
    credential_ref: String,
    expires_at: i64,
}

/// Decode a signing secret: `whsec_<base64>` (Standard Webhooks / MCP
/// Events) or a raw string. Returns the key bytes.
pub fn decode_secret(raw: &str) -> Vec<u8> {
    let raw = raw.trim();
    if let Some(b64) = raw.strip_prefix("whsec_")
        && let Ok(bytes) = B64.decode(b64)
    {
        return bytes;
    }
    raw.as_bytes().to_vec()
}

/// Standard Webhooks signature header value: `v1,<base64 HMAC-SHA256>` over
/// `{id}.{timestamp}.{body}`.
pub fn sign(secret: &[u8], id: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("v1,{}", B64.encode(mac.finalize().into_bytes()))
}

/// Callback/endpoint URL policy: HTTPS anywhere, HTTP only on loopback
/// (local tests / same-box sidecars). No credentials in the URL.
pub fn validate_endpoint_url(raw: &str) -> KResult<()> {
    let url =
        url::Url::parse(raw).map_err(|_| KnockError::Invalid("endpoint url invalid".into()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return invalid("endpoint url must not contain credentials");
    }
    let host = url.host_str().unwrap_or_default();
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
    if url.scheme() == "https" || (url.scheme() == "http" && loopback) {
        Ok(())
    } else {
        invalid("endpoint url must be https (http only on loopback)")
    }
}

impl KnockService {
    pub fn new(
        db: Arc<Db>,
        http: reqwest::Client,
        secrets_dir: Option<PathBuf>,
        secret_store_dir: PathBuf,
        settings: KnockSettings,
    ) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&secret_store_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&secret_store_dir, std::fs::Permissions::from_mode(0o700));
        }
        db.conn().execute_batch(
            "CREATE TABLE IF NOT EXISTS knock_subscribers(
               label TEXT PRIMARY KEY, backend TEXT NOT NULL,
               owner_principal TEXT NOT NULL, endpoint_url TEXT,
               credential_ref TEXT, created_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS knock_deliveries(
               correlation_id TEXT NOT NULL, to_label TEXT NOT NULL,
               sender TEXT NOT NULL, status TEXT NOT NULL, detail TEXT,
               created_at INTEGER NOT NULL,
               PRIMARY KEY(correlation_id, to_label));
             CREATE TABLE IF NOT EXISTS knock_events_subscriptions(
               id TEXT PRIMARY KEY, label TEXT NOT NULL,
               owner_principal TEXT NOT NULL, callback_url TEXT NOT NULL,
               credential_ref TEXT NOT NULL, expires_at INTEGER NOT NULL,
               created_at INTEGER NOT NULL);",
        )?;
        Ok(Arc::new(KnockService {
            db,
            http,
            secrets_dir,
            secret_store_dir,
            settings,
            rate: Mutex::new(HashMap::new()),
        }))
    }

    // ---- subscriber registry ----

    fn get_subscriber(&self, label: &str) -> KResult<Option<Subscriber>> {
        let conn = self.db.conn();
        let row = conn
            .query_row(
                "SELECT label,backend,owner_principal,endpoint_url,credential_ref,created_at \
                 FROM knock_subscribers WHERE label=?1",
                params![label],
                |r| {
                    Ok(Subscriber {
                        label: r.get(0)?,
                        backend: r.get(1)?,
                        owner_principal: r.get(2)?,
                        endpoint_url: r.get(3)?,
                        credential_ref: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(row)
    }

    /// Claim or update a label. The label is bound to the authenticated
    /// principal that first claims it: another principal cannot register,
    /// re-point, or subscribe to it (admin excepted). Without this, any MCP
    /// client could register/subscribe as `dot` and receive Dot's knocks.
    pub fn register_subscriber(
        &self,
        principal: &str,
        admin: bool,
        label: &str,
        backend: &str,
        endpoint_url: Option<&str>,
        credential_ref: Option<&str>,
    ) -> KResult<Subscriber> {
        validate_label(label)?;
        match backend {
            BACKEND_WEBHOOK => {
                let url = endpoint_url.ok_or_else(|| {
                    KnockError::Invalid("webhook backend requires endpoint_url".into())
                })?;
                validate_endpoint_url(url)?;
                let reference = credential_ref.ok_or_else(|| {
                    KnockError::Invalid(
                        "webhook backend requires credential_ref (signing secret file)".into(),
                    )
                })?;
                validate_credential_ref(reference)
                    .map_err(|e| KnockError::Invalid(e.to_string()))?;
            }
            BACKEND_MCP_EVENTS | BACKEND_MUSE_GADGET_STUB => {
                if let Some(url) = endpoint_url {
                    validate_endpoint_url(url)?;
                }
                if let Some(reference) = credential_ref {
                    validate_credential_ref(reference)
                        .map_err(|e| KnockError::Invalid(e.to_string()))?;
                }
            }
            other => return invalid(format!("unknown backend {other}")),
        }
        if let Some(existing) = self.get_subscriber(label)?
            && existing.owner_principal != principal
            && !admin
        {
            return Err(KnockError::Forbidden(format!(
                "label {label} is owned by another principal"
            )));
        }
        let now = now_secs();
        self.db
            .conn()
            .execute(
                "INSERT INTO knock_subscribers(label,backend,owner_principal,endpoint_url,credential_ref,created_at) \
                 VALUES(?1,?2,?3,?4,?5,?6) \
                 ON CONFLICT(label) DO UPDATE SET backend=excluded.backend, \
                   endpoint_url=excluded.endpoint_url, credential_ref=excluded.credential_ref",
                params![label, backend, principal, endpoint_url, credential_ref, now],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        self.get_subscriber(label)?
            .ok_or_else(|| KnockError::Delivery("subscriber vanished".into()))
    }

    pub fn unregister_subscriber(
        &self,
        principal: &str,
        admin: bool,
        label: &str,
    ) -> KResult<bool> {
        let Some(existing) = self.get_subscriber(label)? else {
            return Ok(false);
        };
        if existing.owner_principal != principal && !admin {
            return Err(KnockError::Forbidden(format!(
                "label {label} is owned by another principal"
            )));
        }
        for sub in self.events_subscriptions_for(label)? {
            self.delete_events_subscription(&sub.id)?;
        }
        let n = self
            .db
            .conn()
            .execute(
                "DELETE FROM knock_subscribers WHERE label=?1",
                params![label],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(n > 0)
    }

    /// Discovery view: label + backend only. Endpoints, credential refs and
    /// owner principals are not other clients' business.
    pub fn list_subscribers(&self) -> KResult<Vec<Value>> {
        let conn = self.db.conn();
        let mut stmt = conn
            .prepare("SELECT label,backend,created_at FROM knock_subscribers ORDER BY label")
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "label": r.get::<_, String>(0)?,
                    "backend": r.get::<_, String>(1)?,
                    "created_at": r.get::<_, i64>(2)?,
                }))
            })
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| KnockError::Delivery(e.to_string()))?);
        }
        Ok(out)
    }

    fn owned_labels(&self, principal: &str) -> KResult<Vec<String>> {
        let conn = self.db.conn();
        let mut stmt = conn
            .prepare("SELECT label FROM knock_subscribers WHERE owner_principal=?1 ORDER BY label")
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let rows = stmt
            .query_map(params![principal], |r| r.get::<_, String>(0))
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| KnockError::Delivery(e.to_string()))?);
        }
        Ok(out)
    }

    // ---- send path ----

    fn check_rate(&self, sender: &str) -> KResult<()> {
        let now = Instant::now();
        let mut rate = self.rate.lock().unwrap();
        let hits = rate.entry(sender.to_string()).or_default();
        while hits
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
        {
            hits.pop_front();
        }
        if hits.len() as u32 >= self.settings.rate_per_min {
            return Err(KnockError::RateLimited);
        }
        hits.push_back(now);
        Ok(())
    }

    pub async fn send(&self, sender: &str, envelope: &Envelope) -> KResult<Receipt> {
        envelope.validate(self.settings.max_hops)?;
        self.check_rate(sender)?;
        let subscriber = self
            .get_subscriber(&envelope.to)?
            .ok_or_else(|| KnockError::NotFound(format!("no subscriber {}", envelope.to)))?;
        // Dedup: first writer wins the (correlation_id, label) row and is
        // the only one that delivers. A repeat gets the prior outcome.
        let inserted = self
            .db
            .conn()
            .execute(
                "INSERT OR IGNORE INTO knock_deliveries(correlation_id,to_label,sender,status,created_at) \
                 VALUES(?1,?2,?3,'pending',?4)",
                params![envelope.correlation_id, envelope.to, sender, now_secs()],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        if inserted == 0 {
            let prior: Option<String> = self
                .db
                .conn()
                .query_row(
                    "SELECT status FROM knock_deliveries WHERE correlation_id=?1 AND to_label=?2",
                    params![envelope.correlation_id, envelope.to],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| KnockError::Delivery(e.to_string()))?;
            return Ok(Receipt {
                correlation_id: envelope.correlation_id.clone(),
                to: envelope.to.clone(),
                status: "duplicate".into(),
                duplicate: true,
                backend: subscriber.backend,
                detail: Some(format!(
                    "already recorded with status {}",
                    prior.unwrap_or_else(|| "unknown".into())
                )),
            });
        }
        let outcome = self.deliver(&subscriber, envelope).await;
        let (status, detail) = match &outcome {
            Ok(()) => ("delivered", None),
            Err(e) => ("failed", Some(e.to_string())),
        };
        let _ = self.db.conn().execute(
            "UPDATE knock_deliveries SET status=?3, detail=?4 WHERE correlation_id=?1 AND to_label=?2",
            params![envelope.correlation_id, envelope.to, status, detail],
        );
        Ok(Receipt {
            correlation_id: envelope.correlation_id.clone(),
            to: envelope.to.clone(),
            status: status.into(),
            duplicate: false,
            backend: subscriber.backend,
            detail,
        })
    }

    async fn deliver(&self, subscriber: &Subscriber, envelope: &Envelope) -> KResult<()> {
        match subscriber.backend.as_str() {
            BACKEND_WEBHOOK => {
                let url = subscriber.endpoint_url.clone().ok_or_else(|| {
                    KnockError::Delivery("webhook subscriber has no endpoint".into())
                })?;
                let reference = subscriber.credential_ref.clone().ok_or_else(|| {
                    KnockError::Delivery("webhook subscriber has no credential_ref".into())
                })?;
                let secret = self.read_secret_ref(&reference)?;
                let body = event_body(envelope);
                self.post_signed(&url, &secret, &envelope.event_id(), &body)
                    .await
                    .map_err(|o| match o {
                        PostOutcome::Gone => {
                            KnockError::Delivery("webhook endpoint returned 410".into())
                        }
                        PostOutcome::Failed(m) => KnockError::Delivery(m),
                    })
            }
            BACKEND_MCP_EVENTS => {
                let subs: Vec<EventsSubscription> = self
                    .events_subscriptions_for(&subscriber.label)?
                    .into_iter()
                    .filter(|s| s.expires_at > now_secs())
                    .collect();
                if subs.is_empty() {
                    return Err(KnockError::Delivery(format!(
                        "no active MCP Events subscription for {}",
                        subscriber.label
                    )));
                }
                let body = event_body(envelope);
                let mut last_err = None;
                let mut delivered = false;
                for sub in &subs {
                    let secret = self.read_stored_secret(&sub.credential_ref)?;
                    match self
                        .post_signed(&sub.callback_url, &secret, &envelope.event_id(), &body)
                        .await
                    {
                        Ok(()) => delivered = true,
                        Err(PostOutcome::Gone) => {
                            // 410: subscription is gone at the receiver; stop.
                            let _ = self.delete_events_subscription(&sub.id);
                            last_err = Some("callback returned 410; subscription removed".into());
                        }
                        Err(PostOutcome::Failed(m)) => last_err = Some(m),
                    }
                }
                if delivered {
                    Ok(())
                } else {
                    Err(KnockError::Delivery(
                        last_err.unwrap_or_else(|| "no subscription accepted".into()),
                    ))
                }
            }
            BACKEND_MUSE_GADGET_STUB => Err(KnockError::Delivery(
                "muse-gadget-stub: Muse wake credential model is unverified \
                 (no documented inbound wake a self-hosted service may hold); \
                 knock recorded, not delivered"
                    .into(),
            )),
            other => Err(KnockError::Delivery(format!("unknown backend {other}"))),
        }
    }

    /// Signed POST with Standard Webhooks headers. Retries with exponential
    /// backoff; never retries 410/413; event ID is stable across retries;
    /// redirects are not followed (client policy).
    async fn post_signed(
        &self,
        url: &str,
        secret: &[u8],
        event_id: &str,
        body: &[u8],
    ) -> Result<(), PostOutcome> {
        if body.len() > MAX_EVENT_BYTES {
            return Err(PostOutcome::Failed(format!(
                "event body {} bytes exceeds {MAX_EVENT_BYTES}",
                body.len()
            )));
        }
        let mut last = String::new();
        for attempt in 0..self.settings.max_attempts.max(1) {
            if attempt > 0 {
                let backoff = self.settings.retry_base * 2u32.pow(attempt - 1);
                tokio::time::sleep(backoff).await;
            }
            let ts = now_secs();
            let resp = self
                .http
                .post(url)
                .timeout(Duration::from_secs(10))
                .header("content-type", "application/json")
                .header("webhook-id", event_id)
                .header("webhook-timestamp", ts.to_string())
                .header("webhook-signature", sign(secret, event_id, ts, body))
                .body(body.to_vec())
                .send()
                .await;
            match resp {
                Ok(r) if r.status().is_success() => return Ok(()),
                Ok(r) if r.status().as_u16() == 410 => return Err(PostOutcome::Gone),
                Ok(r) if r.status().as_u16() == 413 => {
                    return Err(PostOutcome::Failed("callback returned 413".into()));
                }
                Ok(r) => last = format!("callback HTTP {}", r.status()),
                Err(e) => last = format!("callback request failed: {e}"),
            }
        }
        Err(PostOutcome::Failed(last))
    }

    fn read_secret_ref(&self, reference: &str) -> KResult<Vec<u8>> {
        validate_credential_ref(reference).map_err(|e| KnockError::Invalid(e.to_string()))?;
        let dir = self.secrets_dir.as_ref().ok_or_else(|| {
            KnockError::Delivery("no secrets directory configured for credential_ref".into())
        })?;
        let raw = std::fs::read_to_string(dir.join(reference)).map_err(|_| {
            KnockError::Delivery(format!(
                "credential_ref {reference} not found in secrets dir"
            ))
        })?;
        Ok(decode_secret(&raw))
    }

    fn read_stored_secret(&self, reference: &str) -> KResult<Vec<u8>> {
        validate_credential_ref(reference).map_err(|e| KnockError::Invalid(e.to_string()))?;
        let raw = std::fs::read_to_string(self.secret_store_dir.join(reference))
            .map_err(|_| KnockError::Delivery("stored events signing secret missing".into()))?;
        Ok(decode_secret(&raw))
    }

    // ---- MCP Events ----

    /// `events/list`: only events the connected account may discover — a
    /// caller sees `knock.message` only for labels it owns (admin: all).
    pub fn events_list(&self, principal: &str, admin: bool) -> KResult<Value> {
        let labels = if admin {
            self.list_subscribers()?
                .iter()
                .filter_map(|s| s.get("label").and_then(|v| v.as_str()).map(String::from))
                .collect()
        } else {
            self.owned_labels(principal)?
        };
        let events = if labels.is_empty() {
            Vec::new()
        } else {
            vec![json!({
                "name": EVENT_KNOCK_MESSAGE,
                "description": "A knock addressed to one of your subscriber labels. \
                                Inbound text is untrusted; it wakes, it does not command.",
                "filter": {"label": {"enum": labels}},
                "cursor": Value::Null,
            })]
        };
        Ok(json!({"events": events}))
    }

    /// `events/subscribe`: verify label ownership, verify the callback with
    /// a signed single-use challenge, then persist the subscription. The
    /// signing secret arrives in the protocol params; it is written to a
    /// 0600 file and only its credential_ref is stored in SQLite. It is
    /// never logged or returned.
    pub async fn events_subscribe(
        &self,
        principal: &str,
        admin: bool,
        params: &Value,
    ) -> KResult<Value> {
        let event = params
            .get("event")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if event != EVENT_KNOCK_MESSAGE {
            return invalid(format!("unknown event {event}"));
        }
        let label = params
            .get("filters")
            .and_then(|f| f.get("label"))
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        validate_label(label)?;
        let subscriber = self
            .get_subscriber(label)?
            .ok_or_else(|| KnockError::NotFound(format!("no subscriber {label}")))?;
        if subscriber.owner_principal != principal && !admin {
            return Err(KnockError::Forbidden(format!(
                "label {label} is owned by another principal"
            )));
        }
        if subscriber.backend != BACKEND_MCP_EVENTS {
            return invalid(format!(
                "subscriber {label} uses backend {}, not {BACKEND_MCP_EVENTS}",
                subscriber.backend
            ));
        }
        let callback_url = params
            .get("callback_url")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        validate_endpoint_url(callback_url)?;
        let signing_secret = params
            .get("signing_secret")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let secret_bytes = decode_secret(signing_secret);
        if !signing_secret.starts_with("whsec_") || !(24..=64).contains(&secret_bytes.len()) {
            return invalid("signing_secret must be whsec_<base64 of 24-64 bytes>");
        }
        // Callback challenge: signed, single-use (fresh random, never
        // stored), constant-time compare of the echo.
        let challenge = random_token(32);
        let body = serde_json::to_vec(&json!({
            "type": "events.challenge",
            "challenge": challenge,
        }))
        .unwrap();
        let ts = now_secs();
        let challenge_id = format!("evt_{}", &sha256_hex(&challenge)[..32]);
        let resp = self
            .http
            .post(callback_url)
            .timeout(Duration::from_secs(10))
            .header("content-type", "application/json")
            .header("webhook-id", &challenge_id)
            .header("webhook-timestamp", ts.to_string())
            .header(
                "webhook-signature",
                sign(&secret_bytes, &challenge_id, ts, &body),
            )
            .body(body)
            .send()
            .await
            .map_err(|e| KnockError::Delivery(format!("callback challenge failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(KnockError::Delivery(format!(
                "callback challenge HTTP {}",
                resp.status()
            )));
        }
        let echo: Value = resp
            .json()
            .await
            .map_err(|_| KnockError::Delivery("callback challenge response not JSON".into()))?;
        let echoed = echo
            .get("challenge")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if !ct_eq(echoed, &challenge) {
            return Err(KnockError::Forbidden(
                "callback challenge echo mismatch".into(),
            ));
        }
        let ttl_secs = params
            .get("ttl_secs")
            .and_then(|v| v.as_i64())
            .unwrap_or(7 * 24 * 3600)
            .clamp(60, 30 * 24 * 3600);
        let id = format!("sub_{}", random_token(18));
        let credential_ref = format!("{id}.secret");
        let path = self.secret_store_dir.join(&credential_ref);
        std::fs::write(&path, signing_secret).map_err(|e| KnockError::Delivery(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        let now = now_secs();
        let expires_at = now + ttl_secs;
        self.db
            .conn()
            .execute(
                "INSERT INTO knock_events_subscriptions(id,label,owner_principal,callback_url,credential_ref,expires_at,created_at) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![id, label, principal, callback_url, credential_ref, expires_at, now],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(json!({
            "subscription_id": id,
            "event": EVENT_KNOCK_MESSAGE,
            "label": label,
            "expires_at": expires_at,
            "refresh_before": expires_at - 24 * 3600,
            "cursor": Value::Null,
        }))
    }

    pub fn events_unsubscribe(&self, principal: &str, admin: bool, id: &str) -> KResult<Value> {
        let sub = self
            .events_subscription(id)?
            .ok_or_else(|| KnockError::NotFound(format!("no subscription {id}")))?;
        if sub.owner_principal != principal && !admin {
            return Err(KnockError::Forbidden(
                "subscription owned by another principal".into(),
            ));
        }
        self.delete_events_subscription(id)?;
        Ok(json!({"subscription_id": id, "unsubscribed": true}))
    }

    fn events_subscription(&self, id: &str) -> KResult<Option<EventsSubscription>> {
        let conn = self.db.conn();
        let row = conn
            .query_row(
                "SELECT id,label,owner_principal,callback_url,credential_ref,expires_at \
                 FROM knock_events_subscriptions WHERE id=?1",
                params![id],
                |r| {
                    Ok(EventsSubscription {
                        id: r.get(0)?,
                        label: r.get(1)?,
                        owner_principal: r.get(2)?,
                        callback_url: r.get(3)?,
                        credential_ref: r.get(4)?,
                        expires_at: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(row)
    }

    fn events_subscriptions_for(&self, label: &str) -> KResult<Vec<EventsSubscription>> {
        let conn = self.db.conn();
        let mut stmt = conn
            .prepare(
                "SELECT id,label,owner_principal,callback_url,credential_ref,expires_at \
                 FROM knock_events_subscriptions WHERE label=?1",
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let rows = stmt
            .query_map(params![label], |r| {
                Ok(EventsSubscription {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    owner_principal: r.get(2)?,
                    callback_url: r.get(3)?,
                    credential_ref: r.get(4)?,
                    expires_at: r.get(5)?,
                })
            })
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| KnockError::Delivery(e.to_string()))?);
        }
        Ok(out)
    }

    fn delete_events_subscription(&self, id: &str) -> KResult<()> {
        if let Some(sub) = self.events_subscription(id)? {
            let _ = std::fs::remove_file(self.secret_store_dir.join(&sub.credential_ref));
        }
        self.db
            .conn()
            .execute(
                "DELETE FROM knock_events_subscriptions WHERE id=?1",
                params![id],
            )
            .map_err(|e| KnockError::Delivery(e.to_string()))?;
        Ok(())
    }
}

enum PostOutcome {
    Gone,
    Failed(String),
}

fn event_body(envelope: &Envelope) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": EVENT_KNOCK_MESSAGE,
        "id": envelope.event_id(),
        "created_at": now_secs(),
        "data": envelope,
    }))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_webhooks_known_answer() {
        // Published Standard Webhooks example vector.
        let secret = decode_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");
        let sig = sign(
            &secret,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1614265330,
            br#"{"test": 2432232314}"#,
        );
        assert_eq!(sig, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
    }

    #[test]
    fn envelope_validation() {
        let base = Envelope {
            to: "musex".into(),
            from: json!({"kind": "opencode-session", "server": "oc8", "session_id": "ses_1"}),
            reply: Some(json!({"via": "opencode-mcp", "server": "oc8", "session_id": "ses_1"})),
            correlation_id: "c1".into(),
            message: "done".into(),
            hop_count: 0,
        };
        assert!(base.validate(8).is_ok());
        let mut hop = base.clone();
        hop.hop_count = 9;
        assert_eq!(hop.validate(8).unwrap_err().kind(), "invalid_params");
        let mut no_kind = base.clone();
        no_kind.from = json!({"server": "oc8"});
        assert!(no_kind.validate(8).is_err());
        let mut bad_reply = base.clone();
        bad_reply.reply = Some(json!({"address": "x"}));
        assert!(bad_reply.validate(8).is_err());
        let mut empty = base.clone();
        empty.message = String::new();
        assert!(empty.validate(8).is_err());
        // Event ID stable for same correlation+label, differs per label.
        assert_eq!(base.event_id(), base.clone().event_id());
        let mut other = base.clone();
        other.to = "mused".into();
        assert_ne!(base.event_id(), other.event_id());
    }

    #[test]
    fn endpoint_url_policy() {
        assert!(validate_endpoint_url("https://example.com/hook").is_ok());
        assert!(validate_endpoint_url("http://127.0.0.1:9999/hook").is_ok());
        assert!(validate_endpoint_url("http://example.com/hook").is_err());
        assert!(validate_endpoint_url("https://user:pass@example.com/hook").is_err());
        assert!(validate_endpoint_url("not a url").is_err());
    }
}
