use std::sync::Arc;

use opencode_mcp::{AppState, build_router, config::Config};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();
    let args: Vec<String> = std::env::args().collect();
    let config = Config::from_env()?;
    if args.iter().any(|a| a == "healthcheck") {
        // Container healthcheck: unauthenticated POST /mcp must return 401
        // with a resource_metadata challenge (auth enabled), or 200/4xx from
        // the MCP layer in dev mode. No external tools assumed in the image.
        let port = config
            .bind
            .rsplit(':')
            .next()
            .unwrap_or("18765")
            .to_string();
        let host = url::Url::parse(&config.base_url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .unwrap_or_else(|| "127.0.0.1".into());
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()?;
        let resp = client
            .post(format!("http://127.0.0.1:{port}/mcp"))
            .header("host", &host)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            .send()
            .await?;
        let status = resp.status();
        let challenge = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if config.auth_disabled {
            if status.is_success() || status.as_u16() == 400 {
                println!("ok (dev mode, HTTP {status})");
                return Ok(());
            }
            anyhow::bail!("healthcheck failed: HTTP {status}");
        }
        if status.as_u16() == 401 && challenge.contains("resource_metadata=") {
            println!("ok (401 challenge)");
            return Ok(());
        }
        anyhow::bail!(
            "healthcheck failed: HTTP {status}, challenge present: {}",
            !challenge.is_empty()
        );
    }
    let state = AppState::new(config)?;
    if args.iter().any(|a| a == "check") {
        let servers = state.db.list_servers()?;
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "registered_servers": servers.iter().map(|s| &s.name).collect::<Vec<_>>(),
                "auth_disabled": state.config.auth_disabled,
                "oauth_facade": state.config.facade_enabled(),
            })
        );
        return Ok(());
    }
    let bind = state.config.bind.clone();
    let router = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(
        "opencode-mcp {} listening on {bind}, resource {}",
        env!("CARGO_PKG_VERSION"),
        state.config.resource_url
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
