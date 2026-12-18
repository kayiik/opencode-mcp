use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct TrustedIssuer {
    pub issuer: String,
    pub audiences: Vec<String>,
    pub jwks_uri: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: String,
    pub base_url: String,
    pub resource_url: String,
    pub data_dir: PathBuf,
    pub secrets_dir: Option<PathBuf>,
    pub auth_disabled: bool,
    pub upstream_issuer: Option<String>,
    pub upstream_client_id: Option<String>,
    pub upstream_authorize_url: Option<String>,
    pub upstream_token_url: Option<String>,
    pub upstream_jwks_uri: Option<String>,
    pub upstream_scopes: String,
    pub trusted_issuers: Vec<TrustedIssuer>,
    pub allowed_hosts: Vec<String>,
    pub deny_origin: bool,
    pub allowed_client_redirects: Vec<String>,
    pub static_keys_file: Option<PathBuf>,
    pub machine_clients_file: Option<PathBuf>,
    pub seed_servers_file: Option<PathBuf>,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub legacy_session_mode: bool,
    pub max_body_bytes: usize,
    pub request_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub signing_key_file: Option<PathBuf>,
    // knock module (feature "knock")
    pub knock_rate_per_min: u32,
    pub knock_max_hops: u32,
    pub knock_retry_base_ms: u64,
    // openbot module (feature "openbot"): native peer subprocess + session
    // credential_ref, mirroring the Python facade's bridge.native_call.
    pub openbot_peer_binary: Option<PathBuf>,
    pub openbot_session_credential_ref: Option<String>,
    pub openbot_policy_path: Option<PathBuf>,
    /// State dir for the receipts + channel-feed store
    /// (`receipts.sqlite` inside it), mirroring the facade's state
    /// directory. The session file itself stays a credential_ref in
    /// the secrets dir, as in phase 1.
    pub openbot_state_dir: Option<PathBuf>,
}

fn env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}
fn env_bool(key: &str, default: bool) -> bool {
    env(key)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(default)
}
fn env_list(key: &str) -> Vec<String> {
    env(key)
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}
fn trim_slash(s: &str) -> String {
    s.trim().trim_end_matches('/').to_string()
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let bind = env("OPENCODE_MCP_BIND").unwrap_or_else(|| "127.0.0.1:18765".into());
        let base_url =
            trim_slash(&env("OPENCODE_MCP_BASE_URL").unwrap_or_else(|| format!("http://{bind}")));
        let resource_url = trim_slash(
            &env("OPENCODE_MCP_RESOURCE_URL").unwrap_or_else(|| format!("{base_url}/mcp")),
        );
        let data_dir =
            PathBuf::from(env("OPENCODE_MCP_DATA_DIR").unwrap_or_else(|| "./data".into()));
        let secrets_dir = env("OPENCODE_MCP_SECRETS_DIR").map(PathBuf::from);
        let upstream_issuer = env("OPENCODE_MCP_UPSTREAM_ISSUER");
        // Trusted issuers format: issuer|aud1,aud2;issuer2|aud  (jwks discovered)
        let mut trusted_issuers = Vec::new();
        if let Some(raw) = env("OPENCODE_MCP_TRUSTED_ISSUERS") {
            for part in raw.split(';').filter(|s| !s.trim().is_empty()) {
                let mut it = part.splitn(2, '|');
                let issuer = it.next().unwrap_or("").trim().to_string();
                let audiences: Vec<String> = it
                    .next()
                    .unwrap_or("")
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !issuer.is_empty() {
                    trusted_issuers.push(TrustedIssuer {
                        issuer,
                        audiences,
                        jwks_uri: None,
                    });
                }
            }
        }
        let mut allowed_hosts = env_list("OPENCODE_MCP_ALLOWED_HOSTS");
        if allowed_hosts.is_empty() {
            if let Ok(u) = url::Url::parse(&base_url)
                && let Some(h) = u.host_str()
            {
                allowed_hosts.push(h.to_string());
            }
            for h in ["localhost", "127.0.0.1", "::1"] {
                if !allowed_hosts.iter().any(|x| x == h) {
                    allowed_hosts.push(h.into());
                }
            }
        }
        let mut allowed_client_redirects = env_list("OPENCODE_MCP_ALLOWED_CLIENT_REDIRECTS");
        if allowed_client_redirects.is_empty() {
            allowed_client_redirects = vec![
                "https://chatgpt.com/connector_platform_oauth_redirect".into(),
                "https://chatgpt.com/connector/oauth/*".into(),
                "http://localhost:*/*".into(),
                "http://127.0.0.1:*/*".into(),
            ];
        }
        let cfg = Config {
            bind,
            base_url,
            resource_url,
            data_dir,
            secrets_dir: secrets_dir.clone(),
            auth_disabled: env_bool("OPENCODE_MCP_AUTH_DISABLED", false),
            upstream_issuer,
            upstream_client_id: env("OPENCODE_MCP_UPSTREAM_CLIENT_ID"),
            upstream_authorize_url: env("OPENCODE_MCP_UPSTREAM_AUTHORIZE_URL"),
            upstream_token_url: env("OPENCODE_MCP_UPSTREAM_TOKEN_URL"),
            upstream_jwks_uri: env("OPENCODE_MCP_UPSTREAM_JWKS_URI"),
            // Safe default: knock/openbot/muse scopes are NOT requested
            // upstream until the operator creates the Authentik scope
            // mappings for them (requesting an undefined scope can fail
            // the whole upstream authorize). To let Authentik-issued
            // tokens carry knock.send, create knock.send/knock.admin
            // scope mappings emitting knock_send/knock_admin boolean
            // claims, then set OPENCODE_MCP_UPSTREAM_SCOPES="openid
            // opencode.use opencode.admin knock.send knock.admin
            // offline_access". Likewise muse.chat -> muse_chat boolean
            // for agent subscribers, and approvals.answer ->
            // approvals_answer boolean mapped ONLY for Abdul's own
            // client/group, appended only when that client must hold it
            // (docs/wake-verification.md, operator steps).
            upstream_scopes: env("OPENCODE_MCP_UPSTREAM_SCOPES")
                .unwrap_or_else(|| "openid opencode.use opencode.admin offline_access".into()),
            trusted_issuers,
            allowed_hosts,
            deny_origin: env_bool("OPENCODE_MCP_DENY_ORIGIN", true),
            allowed_client_redirects,
            static_keys_file: env("OPENCODE_MCP_STATIC_KEYS_FILE")
                .map(PathBuf::from)
                .or_else(|| {
                    secrets_dir
                        .as_ref()
                        .map(|d| d.join("static-keys.json"))
                        .filter(|p| p.exists())
                }),
            machine_clients_file: env("OPENCODE_MCP_MACHINE_CLIENTS_FILE")
                .map(PathBuf::from)
                .or_else(|| {
                    secrets_dir
                        .as_ref()
                        .map(|d| d.join("machine-clients.json"))
                        .filter(|p| p.exists())
                }),
            seed_servers_file: env("OPENCODE_MCP_SEED_SERVERS_FILE").map(PathBuf::from),
            access_token_ttl_secs: env("OPENCODE_MCP_ACCESS_TOKEN_TTL_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(300),
            refresh_token_ttl_secs: env("OPENCODE_MCP_REFRESH_TOKEN_TTL_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(30 * 24 * 3600),
            legacy_session_mode: env_bool("OPENCODE_MCP_LEGACY_SESSION_MODE", false),
            max_body_bytes: env("OPENCODE_MCP_MAX_BODY_BYTES")
                .and_then(|v| v.parse().ok())
                .unwrap_or(4 * 1024 * 1024),
            request_timeout_secs: env("OPENCODE_MCP_REQUEST_TIMEOUT_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(30),
            connect_timeout_secs: env("OPENCODE_MCP_CONNECT_TIMEOUT_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
            signing_key_file: env("OPENCODE_MCP_SIGNING_KEY_FILE").map(PathBuf::from),
            knock_rate_per_min: env("OPENCODE_MCP_KNOCK_RATE_PER_MIN")
                .and_then(|v| v.parse().ok())
                .unwrap_or(60),
            knock_max_hops: env("OPENCODE_MCP_KNOCK_MAX_HOPS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(8),
            knock_retry_base_ms: env("OPENCODE_MCP_KNOCK_RETRY_BASE_MS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000),
            openbot_peer_binary: env("OPENCODE_MCP_OPENBOT_PEER_BINARY").map(PathBuf::from),
            openbot_session_credential_ref: env("OPENCODE_MCP_OPENBOT_SESSION_CREDENTIAL_REF"),
            openbot_policy_path: env("OPENCODE_MCP_OPENBOT_POLICY_PATH").map(PathBuf::from),
            openbot_state_dir: env("OPENCODE_MCP_OPENBOT_STATE_DIR").map(PathBuf::from),
        };
        if cfg.auth_disabled {
            let host = cfg.bind.rsplit(':').nth(1).unwrap_or("");
            let loopback = matches!(host, "127.0.0.1" | "::1" | "localhost" | "[::1]");
            if !loopback {
                anyhow::bail!("OPENCODE_MCP_AUTH_DISABLED requires a loopback bind address");
            }
            tracing::warn!("authentication disabled (loopback dev mode)");
        }
        if cfg.upstream_issuer.is_some() && cfg.upstream_client_id.is_none() {
            anyhow::bail!("OPENCODE_MCP_UPSTREAM_CLIENT_ID required with upstream issuer");
        }
        Ok(cfg)
    }

    pub fn facade_enabled(&self) -> bool {
        self.upstream_issuer.is_some() && !self.auth_disabled
    }
    pub fn prm_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource/mcp", self.base_url)
    }
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("opencode-mcp.sqlite")
    }
}

impl Default for Config {
    fn default() -> Self {
        // Test-friendly default: loopback, auth disabled, temp-ish data dir set by caller.
        Config {
            bind: "127.0.0.1:0".into(),
            base_url: "http://127.0.0.1:18765".into(),
            resource_url: "http://127.0.0.1:18765/mcp".into(),
            data_dir: PathBuf::from("./data"),
            secrets_dir: None,
            auth_disabled: true,
            upstream_issuer: None,
            upstream_client_id: None,
            upstream_authorize_url: None,
            upstream_token_url: None,
            upstream_jwks_uri: None,
            upstream_scopes: "openid opencode.use opencode.admin offline_access".into(),
            trusted_issuers: Vec::new(),
            allowed_hosts: vec!["127.0.0.1".into(), "localhost".into(), "::1".into()],
            deny_origin: true,
            allowed_client_redirects: vec![
                "https://chatgpt.com/connector_platform_oauth_redirect".into(),
                "https://chatgpt.com/connector/oauth/*".into(),
                "http://localhost:*/*".into(),
                "http://127.0.0.1:*/*".into(),
            ],
            static_keys_file: None,
            machine_clients_file: None,
            seed_servers_file: None,
            access_token_ttl_secs: 300,
            refresh_token_ttl_secs: 30 * 24 * 3600,
            legacy_session_mode: false,
            max_body_bytes: 4 * 1024 * 1024,
            request_timeout_secs: 30,
            connect_timeout_secs: 10,
            signing_key_file: None,
            knock_rate_per_min: 60,
            knock_max_hops: 8,
            knock_retry_base_ms: 1000,
            openbot_peer_binary: None,
            openbot_session_credential_ref: None,
            openbot_policy_path: None,
            openbot_state_dir: None,
        }
    }
}
