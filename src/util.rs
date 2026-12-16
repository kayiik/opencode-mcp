use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use sha2::{Digest, Sha256};

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex(&h.finalize())
}

pub fn sha256_b64url(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    URL_SAFE_NO_PAD.encode(h.finalize())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time equality for equal-length inputs.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Redirect URI allowlist: exact match, or pattern ending in `/*` (prefix),
/// or containing `:*` port wildcard like `http://localhost:*/*`.
pub fn redirect_allowed(uri: &str, patterns: &[String]) -> bool {
    let Ok(parsed) = url::Url::parse(uri) else {
        return false;
    };
    if parsed.fragment().is_some() {
        return false;
    }
    // Only https, or http on loopback.
    let host = parsed.host_str().unwrap_or("");
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1");
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && loopback) {
        return false;
    }
    for pat in patterns {
        if pat == uri {
            return true;
        }
        if let Some(prefix) = pat.strip_suffix("/*") {
            // Port wildcard form: http://localhost:*
            if let Some(host_prefix) = prefix.strip_suffix(":*") {
                if let Some(rest) = uri.strip_prefix(host_prefix)
                    && let Some(after_colon) = rest.strip_prefix(':')
                {
                    let port: String = after_colon
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    if !port.is_empty() && after_colon[port.len()..].starts_with('/') {
                        return true;
                    }
                }
            } else if uri.starts_with(prefix) && uri[prefix.len()..].starts_with('/') {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redirects() {
        let pats = vec![
            "https://chatgpt.com/connector_platform_oauth_redirect".to_string(),
            "https://chatgpt.com/connector/oauth/*".to_string(),
            "http://localhost:*/*".to_string(),
        ];
        assert!(redirect_allowed(
            "https://chatgpt.com/connector_platform_oauth_redirect",
            &pats
        ));
        assert!(redirect_allowed(
            "https://chatgpt.com/connector/oauth/abc123",
            &pats
        ));
        assert!(!redirect_allowed(
            "https://chatgpt.com.evil.example/connector/oauth/x",
            &pats
        ));
        assert!(!redirect_allowed(
            "https://evil.example/connector/oauth/x",
            &pats
        ));
        assert!(redirect_allowed("http://localhost:8123/callback", &pats));
        assert!(!redirect_allowed("http://example.com:8123/callback", &pats));
        assert!(!redirect_allowed(
            "https://chatgpt.com/connector/oauth/x#frag",
            &pats
        ));
    }
}
