use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{Config, TrustedIssuer};
use crate::util::{ct_eq, now_secs, sha256_hex};

pub const SCOPE_USE: &str = "opencode.use";
pub const SCOPE_ADMIN: &str = "opencode.admin";
pub const ADMIN_TOOLS: &[&str] = &["add_server", "update_server", "remove_server"];
pub const SCOPE_KNOCK_SEND: &str = "knock.send";
pub const SCOPE_KNOCK_ADMIN: &str = "knock.admin";
pub const SCOPE_OPENBOT: &str = "openbot";
pub const SCOPE_OPENBOT_ADMIN: &str = "openbot.admin";
/// Agent-subscriber scope for the muse module (`muse.chat`/`muse.events`,
/// feature `muse`). Distinct from Abdul's own client: holding it never
/// implies `approvals.answer`, and no module admin implies it.
pub const SCOPE_MUSE_CHAT: &str = "muse.chat";
/// Human-only scope for `approvals.answer` (feature `muse`). Granted only
/// to Abdul's authenticated client: never in a default/agent scope set,
/// never implied by any admin scope, and stripped from static keys /
/// machine clients unless that entry explicitly opts in with
/// `"approvals_answer": true` (see `check_static_key`). The facade also
/// requires it to be explicitly requested, never granted by omission.
pub const SCOPE_APPROVALS_ANSWER: &str = "approvals.answer";
/// Any of these scopes may reach /mcp on the single surface; per-tool
/// checks then enforce the module scope a tool actually needs.
pub const SURFACE_SCOPES: &[&str] = &[
    SCOPE_USE,
    SCOPE_ADMIN,
    SCOPE_KNOCK_SEND,
    SCOPE_KNOCK_ADMIN,
    SCOPE_OPENBOT,
    SCOPE_OPENBOT_ADMIN,
    SCOPE_MUSE_CHAT,
    SCOPE_APPROVALS_ANSWER,
];

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub subject: String,
    pub client_id: Option<String>,
    pub scopes: Vec<String>,
    pub issuer: String,
}

impl AuthContext {
    pub fn has(&self, scope: &str) -> bool {
        if self.scopes.iter().any(|s| s == scope) {
            return true;
        }
        // Module admin implies the module's use scope, never another module's.
        let admin_of = match scope {
            SCOPE_USE => Some(SCOPE_ADMIN),
            SCOPE_KNOCK_SEND => Some(SCOPE_KNOCK_ADMIN),
            SCOPE_OPENBOT => Some(SCOPE_OPENBOT_ADMIN),
            _ => None,
        };
        admin_of.is_some_and(|admin| self.scopes.iter().any(|s| s == admin))
    }
    /// Stable identity a subscriber label is bound to.
    pub fn principal(&self) -> String {
        format!("{}|{}", self.issuer, self.subject)
    }
    pub fn dev() -> Self {
        AuthContext {
            subject: "dev".into(),
            client_id: None,
            // Loopback dev mode gets every module scope except the
            // human-only approvals.answer: that scope is only ever held
            // by Abdul's authenticated client, never by a default set.
            scopes: SURFACE_SCOPES
                .iter()
                .filter(|s| **s != SCOPE_APPROVALS_ANSWER)
                .map(|s| s.to_string())
                .collect(),
            issuer: "dev".into(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    #[serde(default)]
    pub aud: Value,
    #[serde(default)]
    pub exp: i64,
    #[serde(default)]
    pub iat: i64,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub scp: Option<Value>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub azp: Option<String>,
    // ID-token markers (Authentik access/ID tokens share aud=client_id)
    #[serde(default)]
    pub nonce: Option<Value>,
    #[serde(default)]
    pub at_hash: Option<Value>,
    #[serde(default)]
    pub c_hash: Option<Value>,
    // Authentik scope-mapping claims for this service
    #[serde(default)]
    pub opencode_use: Option<bool>,
    #[serde(default)]
    pub opencode_admin: Option<bool>,
    #[serde(default)]
    pub knock_send: Option<bool>,
    #[serde(default)]
    pub knock_admin: Option<bool>,
    #[serde(default)]
    pub openbot: Option<bool>,
    #[serde(default)]
    pub openbot_admin: Option<bool>,
    #[serde(default)]
    pub muse_chat: Option<bool>,
    #[serde(default)]
    pub approvals_answer: Option<bool>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl Claims {
    pub fn audiences(&self) -> Vec<String> {
        match &self.aud {
            Value::String(s) => vec![s.clone()],
            Value::Array(a) => a
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect(),
            _ => Vec::new(),
        }
    }
    pub fn scopes(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Some(s) = &self.scope {
            out.extend(s.split_whitespace().map(|x| x.to_string()));
        }
        if let Some(Value::Array(a)) = &self.scp {
            out.extend(a.iter().filter_map(|v| v.as_str().map(|x| x.to_string())));
        }
        // When the IdP emits boolean entitlement claims (Authentik scope
        // mappings), they are authoritative for every module scope: the
        // scope string alone may merely echo what was requested, so a
        // requested-but-unentitled `knock.send` must not survive just
        // because only the opencode mappings emit booleans. Operators
        // enabling a module add its boolean claim mapping (knock_send /
        // knock_admin, openbot / openbot_admin, muse_chat /
        // approvals_answer) alongside the scope. approvals_answer in
        // particular must be mapped only for Abdul's own client/group:
        // when any entitlement claim is present, an echoed
        // approvals.answer in the scope string does not survive without
        // approvals_answer=true.
        let entitlements = [
            (SCOPE_USE, self.opencode_use),
            (SCOPE_ADMIN, self.opencode_admin),
            (SCOPE_KNOCK_SEND, self.knock_send),
            (SCOPE_KNOCK_ADMIN, self.knock_admin),
            (SCOPE_OPENBOT, self.openbot),
            (SCOPE_OPENBOT_ADMIN, self.openbot_admin),
            (SCOPE_MUSE_CHAT, self.muse_chat),
            (SCOPE_APPROVALS_ANSWER, self.approvals_answer),
        ];
        if entitlements.iter().any(|(_, v)| v.is_some()) {
            out.retain(|s| !SURFACE_SCOPES.contains(&s.as_str()));
            for (scope, entitled) in entitlements {
                if entitled == Some(true) {
                    out.push(scope.into());
                }
            }
            // Module admin implies the module's use scope.
            for (admin, use_scope) in [
                (SCOPE_ADMIN, SCOPE_USE),
                (SCOPE_KNOCK_ADMIN, SCOPE_KNOCK_SEND),
                (SCOPE_OPENBOT_ADMIN, SCOPE_OPENBOT),
            ] {
                if out.iter().any(|s| s == admin) && !out.iter().any(|s| s == use_scope) {
                    out.push(use_scope.into());
                }
            }
        }
        out
    }
    pub fn is_id_token_shape(&self) -> bool {
        self.nonce.is_some() || self.at_hash.is_some() || self.c_hash.is_some()
    }
}

struct JwksEntry {
    keys: HashMap<String, DecodingKey>,
    fetched: Instant,
}

pub struct JwksCache {
    http: reqwest::Client,
    cache: Mutex<HashMap<String, JwksEntry>>,
    discovery: Mutex<HashMap<String, Value>>,
}

impl JwksCache {
    pub fn new(http: reqwest::Client) -> Self {
        JwksCache {
            http,
            cache: Mutex::new(HashMap::new()),
            discovery: Mutex::new(HashMap::new()),
        }
    }

    pub async fn discover(&self, issuer: &str) -> anyhow::Result<Value> {
        if let Some(v) = self.discovery.lock().unwrap().get(issuer) {
            return Ok(v.clone());
        }
        let base = issuer.trim_end_matches('/');
        let urls = [
            format!("{base}/.well-known/openid-configuration"),
            // RFC 8414 path insertion
            {
                if let Ok(u) = url::Url::parse(issuer) {
                    let origin = format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""));
                    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
                    format!(
                        "{origin}{port}/.well-known/oauth-authorization-server{}",
                        u.path().trim_end_matches('/')
                    )
                } else {
                    String::new()
                }
            },
        ];
        let mut last_err = anyhow::anyhow!("discovery failed");
        for url in urls.iter().filter(|u| !u.is_empty()) {
            match self
                .http
                .get(url)
                .timeout(Duration::from_secs(10))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(v) = resp.json::<Value>().await {
                        self.discovery
                            .lock()
                            .unwrap()
                            .insert(issuer.to_string(), v.clone());
                        return Ok(v);
                    }
                }
                Ok(resp) => last_err = anyhow::anyhow!("discovery HTTP {}", resp.status()),
                Err(e) => last_err = e.into(),
            }
        }
        Err(last_err)
    }

    async fn fetch_jwks(&self, jwks_uri: &str) -> anyhow::Result<HashMap<String, DecodingKey>> {
        let v: Value = self
            .http
            .get(jwks_uri)
            .timeout(Duration::from_secs(10))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let mut keys = HashMap::new();
        if let Some(arr) = v.get("keys").and_then(|k| k.as_array()) {
            for k in arr {
                let kid = k
                    .get("kid")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let kty = k.get("kty").and_then(|x| x.as_str()).unwrap_or("");
                let key = match kty {
                    "RSA" => {
                        let n = k.get("n").and_then(|x| x.as_str()).unwrap_or("");
                        let e = k.get("e").and_then(|x| x.as_str()).unwrap_or("");
                        DecodingKey::from_rsa_components(n, e).ok()
                    }
                    "EC" => {
                        let x = k.get("x").and_then(|v| v.as_str()).unwrap_or("");
                        let y = k.get("y").and_then(|v| v.as_str()).unwrap_or("");
                        DecodingKey::from_ec_components(x, y).ok()
                    }
                    _ => None,
                };
                if let Some(key) = key {
                    keys.insert(kid, key);
                }
            }
        }
        if keys.is_empty() {
            anyhow::bail!(
                "JWKS at {jwks_uri} contained no usable RSA/EC keys (signing key not configured on provider?)"
            );
        }
        Ok(keys)
    }

    pub async fn key_for(
        &self,
        issuer: &str,
        jwks_uri: Option<&str>,
        kid: Option<&str>,
    ) -> anyhow::Result<DecodingKey> {
        let uri = match jwks_uri {
            Some(u) => u.to_string(),
            None => {
                let doc = self.discover(issuer).await?;
                doc.get("jwks_uri")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("no jwks_uri in discovery for {issuer}"))?
                    .to_string()
            }
        };
        {
            let cache = self.cache.lock().unwrap();
            if let Some(entry) = cache.get(&uri)
                && entry.fetched.elapsed() < Duration::from_secs(3600)
                && let Some(k) = kid.and_then(|k| entry.keys.get(k)).or_else(|| {
                    if entry.keys.len() == 1 {
                        entry.keys.values().next()
                    } else {
                        None
                    }
                })
            {
                return Ok(k.clone());
            }
        }
        // Fetch (also on unknown kid: key rotation).
        let keys = self.fetch_jwks(&uri).await?;
        let found = kid
            .and_then(|k| keys.get(k))
            .or_else(|| {
                if keys.len() == 1 {
                    keys.values().next()
                } else {
                    None
                }
            })
            .cloned();
        self.cache.lock().unwrap().insert(
            uri,
            JwksEntry {
                keys,
                fetched: Instant::now(),
            },
        );
        found.ok_or_else(|| anyhow::anyhow!("no JWKS key for kid {kid:?}"))
    }
}

/// Validate a JWT from a trusted issuer. `audiences` is the allowlist
/// (resource URL for generic IdPs, dedicated client_id for Authentik).
pub async fn validate_issuer_jwt(
    jwks: &JwksCache,
    issuer: &TrustedIssuer,
    token: &str,
) -> anyhow::Result<Claims> {
    let header = decode_header(token)?;
    let alg = header.alg;
    if !matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::ES256
            | Algorithm::ES384
    ) {
        anyhow::bail!("disallowed alg {alg:?}");
    }
    let key = jwks
        .key_for(
            &issuer.issuer,
            issuer.jwks_uri.as_deref(),
            header.kid.as_deref(),
        )
        .await?;
    let mut validation = Validation::new(alg);
    validation.set_issuer(&[&issuer.issuer]);
    validation.validate_aud = false; // checked manually against allowlist
    validation.leeway = 60;
    let data = decode::<Claims>(token, &key, &validation)?;
    let claims = data.claims;
    if claims.sub.is_empty() {
        anyhow::bail!("empty sub");
    }
    if claims.is_id_token_shape() {
        anyhow::bail!("ID token presented as access token");
    }
    if !issuer.audiences.is_empty() {
        let auds = claims.audiences();
        if !auds.iter().any(|a| issuer.audiences.contains(a)) {
            anyhow::bail!("audience not accepted for this resource");
        }
    }
    Ok(claims)
}

pub fn issue_downstream_token(
    signing_key: &[u8],
    config: &Config,
    subject: &str,
    client_id: &str,
    scopes: &[String],
) -> anyhow::Result<String> {
    let now = now_secs();
    let claims = json!({
        "iss": config.base_url,
        "sub": subject,
        "aud": config.resource_url,
        "client_id": client_id,
        "scope": scopes.join(" "),
        "iat": now,
        "exp": now + config.access_token_ttl_secs,
    });
    let header = Header::new(Algorithm::HS256);
    Ok(encode(
        &header,
        &claims,
        &EncodingKey::from_secret(signing_key)?,
    )?)
}

pub fn validate_downstream_token(
    signing_key: &[u8],
    config: &Config,
    token: &str,
) -> anyhow::Result<AuthContext> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&[&config.base_url]);
    validation.set_audience(&[&config.resource_url]);
    validation.leeway = 60;
    let data = decode::<Claims>(token, &DecodingKey::from_secret(signing_key)?, &validation)?;
    let claims = data.claims;
    if claims.sub.is_empty() {
        anyhow::bail!("empty sub");
    }
    Ok(AuthContext {
        subject: claims.sub.clone(),
        client_id: claims.client_id.clone(),
        scopes: claims.scopes(),
        issuer: config.base_url.clone(),
    })
}

#[derive(Debug, Deserialize)]
pub struct StaticKey {
    pub name: String,
    pub key_sha256: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Explicit opt-in required before `approvals.answer` in `scopes` is
    /// honoured. Agent keys must never set this; it exists only so
    /// Abdul's own client can be configured deliberately, in two places,
    /// rather than by a stray scope string in an agent key entry.
    #[serde(default)]
    pub approvals_answer: bool,
}

#[derive(Debug, Deserialize)]
pub struct MachineClient {
    pub client_id: String,
    pub secret_sha256: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Same explicit opt-in as `StaticKey::approvals_answer`: without it,
    /// `approvals.answer` is stripped from this client's allowed scopes.
    /// Machine clients are agents; leave this unset for them.
    #[serde(default)]
    pub approvals_answer: bool,
}

impl MachineClient {
    /// Scopes this client may actually be granted (empty config = use
    /// only; approvals.answer only with the explicit opt-in flag).
    pub fn allowed_scopes(&self) -> Vec<String> {
        let scopes = if self.scopes.is_empty() {
            vec![SCOPE_USE.into()]
        } else {
            self.scopes.clone()
        };
        strip_unopted_approvals(scopes, self.approvals_answer)
    }
}

/// Remove `approvals.answer` unless the operator explicitly opted this
/// credential in. The scope string alone never grants it on a static key
/// or machine client.
pub fn strip_unopted_approvals(scopes: Vec<String>, opted_in: bool) -> Vec<String> {
    if opted_in {
        scopes
    } else {
        scopes
            .into_iter()
            .filter(|s| s != SCOPE_APPROVALS_ANSWER)
            .collect()
    }
}

pub fn load_static_keys(path: Option<&Path>) -> Vec<StaticKey> {
    let Some(path) = path else { return Vec::new() };
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
            tracing::error!("invalid static keys file {}: {e}", path.display());
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

pub fn load_machine_clients(path: Option<&Path>) -> Vec<MachineClient> {
    let Some(path) = path else { return Vec::new() };
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
            tracing::error!("invalid machine clients file {}: {e}", path.display());
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

pub fn check_static_key(keys: &[StaticKey], presented: &str) -> Option<AuthContext> {
    let hash = sha256_hex(presented);
    for k in keys {
        if ct_eq(&hash, &k.key_sha256.to_ascii_lowercase()) {
            return Some(AuthContext {
                subject: format!("static:{}", k.name),
                client_id: Some(k.name.clone()),
                scopes: strip_unopted_approvals(
                    if k.scopes.is_empty() {
                        vec![SCOPE_USE.into()]
                    } else {
                        k.scopes.clone()
                    },
                    k.approvals_answer,
                ),
                issuer: "static".into(),
            });
        }
    }
    None
}

/// Load or create the downstream signing key in the data dir (0600).
pub fn load_or_create_signing_key(config: &Config) -> anyhow::Result<Vec<u8>> {
    let path = config
        .signing_key_file
        .clone()
        .unwrap_or_else(|| config.data_dir.join("oauth-signing"));
    std::fs::create_dir_all(&config.data_dir)?;
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let key = existing.trim();
        if key.len() >= 43 {
            return Ok(key.as_bytes().to_vec());
        }
        anyhow::bail!("signing key file {} is too short", path.display());
    }
    let key = crate::util::random_token(64);
    std::fs::write(&path, &key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(v: Value) -> Claims {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn knock_scope_from_string_without_entitlements() {
        // Generic IdP / downstream token: scope string carries knock.send.
        let c = claims(json!({"iss": "i", "sub": "s", "scope": "openid knock.send"}));
        assert!(c.scopes().iter().any(|s| s == SCOPE_KNOCK_SEND));
    }

    #[test]
    fn knock_entitlement_claims_authoritative() {
        // Authentik token: requested scopes echo in the string, booleans decide.
        let c = claims(json!({
            "iss": "i", "sub": "s",
            "scope": "openid opencode.use opencode.admin knock.send knock.admin",
            "opencode_use": true, "opencode_admin": false,
            "knock_send": true, "knock_admin": false,
        }));
        let scopes = c.scopes();
        assert!(scopes.iter().any(|s| s == SCOPE_USE), "{scopes:?}");
        assert!(!scopes.iter().any(|s| s == SCOPE_ADMIN), "{scopes:?}");
        assert!(scopes.iter().any(|s| s == SCOPE_KNOCK_SEND), "{scopes:?}");
        assert!(!scopes.iter().any(|s| s == SCOPE_KNOCK_ADMIN), "{scopes:?}");
    }

    #[test]
    fn knock_admin_implies_send_and_unentitled_knock_stripped() {
        let c = claims(json!({
            "iss": "i", "sub": "s", "scope": "knock.send",
            "opencode_use": true, "knock_admin": true,
        }));
        let scopes = c.scopes();
        assert!(scopes.iter().any(|s| s == SCOPE_KNOCK_ADMIN), "{scopes:?}");
        assert!(scopes.iter().any(|s| s == SCOPE_KNOCK_SEND), "{scopes:?}");

        // Only opencode booleans present: echoed knock.send does not survive.
        let c = claims(json!({
            "iss": "i", "sub": "s", "scope": "opencode.use knock.send",
            "opencode_use": true, "opencode_admin": false,
        }));
        assert!(!c.scopes().iter().any(|s| s == SCOPE_KNOCK_SEND));
    }

    #[test]
    fn muse_and_approvals_entitlements_authoritative() {
        // Agent token: knock.send + muse.chat entitled, approvals not.
        // The echoed approvals.answer in the scope string must not survive.
        let c = claims(json!({
            "iss": "i", "sub": "agent",
            "scope": "knock.send muse.chat approvals.answer",
            "knock_send": true, "muse_chat": true, "approvals_answer": false,
        }));
        let scopes = c.scopes();
        assert!(scopes.iter().any(|s| s == SCOPE_KNOCK_SEND), "{scopes:?}");
        assert!(scopes.iter().any(|s| s == SCOPE_MUSE_CHAT), "{scopes:?}");
        assert!(
            !scopes.iter().any(|s| s == SCOPE_APPROVALS_ANSWER),
            "{scopes:?}"
        );

        // Only opencode booleans present: echoed muse/approvals stripped.
        let c = claims(json!({
            "iss": "i", "sub": "s", "scope": "opencode.use muse.chat approvals.answer",
            "opencode_use": true, "opencode_admin": false,
        }));
        let scopes = c.scopes();
        assert!(!scopes.iter().any(|s| s == SCOPE_MUSE_CHAT), "{scopes:?}");
        assert!(
            !scopes.iter().any(|s| s == SCOPE_APPROVALS_ANSWER),
            "{scopes:?}"
        );

        // Abdul's client: approvals_answer=true is what grants the scope.
        let c = claims(json!({
            "iss": "i", "sub": "abdul", "scope": "approvals.answer",
            "approvals_answer": true,
        }));
        assert!(
            c.scopes().iter().any(|s| s == SCOPE_APPROVALS_ANSWER),
            "{:?}",
            c.scopes()
        );
    }

    #[test]
    fn approvals_never_implied_and_not_in_dev() {
        for scopes in [
            vec![SCOPE_KNOCK_SEND, SCOPE_MUSE_CHAT],
            vec![SCOPE_KNOCK_ADMIN],
            vec![SCOPE_ADMIN],
            vec![SCOPE_OPENBOT_ADMIN],
            vec![SCOPE_MUSE_CHAT],
        ] {
            let ctx = AuthContext {
                subject: "agent".into(),
                client_id: None,
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
                issuer: "i".into(),
            };
            assert!(!ctx.has(SCOPE_APPROVALS_ANSWER), "{scopes:?}");
        }
        assert!(!AuthContext::dev().has(SCOPE_APPROVALS_ANSWER));
        assert!(AuthContext::dev().has(SCOPE_MUSE_CHAT));
    }

    #[test]
    fn static_key_approvals_needs_explicit_opt_in() {
        let key = |approvals_answer: bool| StaticKey {
            name: "agent".into(),
            key_sha256: sha256_hex("agent-key"),
            scopes: vec![
                SCOPE_KNOCK_SEND.into(),
                SCOPE_MUSE_CHAT.into(),
                SCOPE_APPROVALS_ANSWER.into(),
            ],
            approvals_answer,
        };
        // Scope string alone on an agent key: stripped.
        let ctx = check_static_key(&[key(false)], "agent-key").unwrap();
        assert!(ctx.has(SCOPE_KNOCK_SEND) && ctx.has(SCOPE_MUSE_CHAT));
        assert!(!ctx.has(SCOPE_APPROVALS_ANSWER));
        // Explicit two-place opt-in (Abdul's own client): honoured.
        let ctx = check_static_key(&[key(true)], "agent-key").unwrap();
        assert!(ctx.has(SCOPE_APPROVALS_ANSWER));
        // Default (empty) static key scopes never include approvals.
        let ctx = check_static_key(
            &[StaticKey {
                name: "plain".into(),
                key_sha256: sha256_hex("plain-key"),
                scopes: Vec::new(),
                approvals_answer: false,
            }],
            "plain-key",
        )
        .unwrap();
        assert_eq!(ctx.scopes, vec![SCOPE_USE.to_string()]);
    }

    #[test]
    fn machine_client_approvals_needs_explicit_opt_in() {
        let machine = |approvals_answer: bool| MachineClient {
            client_id: "agent".into(),
            secret_sha256: sha256_hex("secret"),
            scopes: vec![SCOPE_MUSE_CHAT.into(), SCOPE_APPROVALS_ANSWER.into()],
            approvals_answer,
        };
        assert!(
            !machine(false)
                .allowed_scopes()
                .iter()
                .any(|s| s == SCOPE_APPROVALS_ANSWER)
        );
        assert!(
            machine(true)
                .allowed_scopes()
                .iter()
                .any(|s| s == SCOPE_APPROVALS_ANSWER)
        );
    }
}
