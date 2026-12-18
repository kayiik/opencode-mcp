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
    #[cfg(feature = "openbot")]
    if args.iter().any(|a| a == "openbot-login") {
        // Operator-only account sign-in (bridge.login port): needs a
        // real terminal, exactly as in the facade. The email code is
        // read from the terminal and never logged or stored; only
        // the issued session token is written, to the private
        // session file behind its credential_ref.
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("Login needs a terminal");
        }
        struct TerminalPrompt;
        impl opencode_mcp::openbot::LoginPrompt for TerminalPrompt {
            fn email(&mut self) -> Result<String, opencode_mcp::openbot::OpenBotError> {
                use std::io::BufRead;
                eprint!("OpenBot account email: ");
                let stdin = std::io::stdin();
                let mut line = String::new();
                stdin
                    .lock()
                    .read_line(&mut line)
                    .map_err(|e| opencode_mcp::openbot::OpenBotError::Unavailable(e.to_string()))?;
                Ok(line)
            }
            fn code(&mut self) -> Result<String, opencode_mcp::openbot::OpenBotError> {
                use std::io::BufRead;
                // Difference from the facade, noted in issue #14:
                // getpass hides the code there; this CLI reads a
                // plain terminal line (still never logged/stored).
                eprint!("Email code: ");
                let stdin = std::io::stdin();
                let mut line = String::new();
                stdin
                    .lock()
                    .read_line(&mut line)
                    .map_err(|e| opencode_mcp::openbot::OpenBotError::Unavailable(e.to_string()))?;
                Ok(line)
            }
        }
        let reference = config
            .openbot_session_credential_ref
            .clone()
            .ok_or_else(|| {
                anyhow::anyhow!("OPENCODE_MCP_OPENBOT_SESSION_CREDENTIAL_REF not set")
            })?;
        let secrets_dir = config
            .secrets_dir
            .clone()
            .ok_or_else(|| anyhow::anyhow!("OPENCODE_MCP_SECRETS_DIR not set"))?;
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        opencode_mcp::openbot::login(
            &client,
            opencode_mcp::openbot::ACCOUNT_API_BASE,
            &secrets_dir,
            &reference,
            &mut TerminalPrompt,
        )
        .await?;
        println!("Signed in on a dedicated device. No browser session used.");
        return Ok(());
    }
    let state = AppState::new(config)?;
    #[cfg(feature = "openbot")]
    if args.iter().any(|a| a == "openbot-check") {
        // bridge.py check port: account/host status report as JSON,
        // with the facade's exit-code mapping.
        match state.openbot.check_service().await {
            Ok(report) => {
                println!(
                    "{}",
                    serde_json::to_string(&report).unwrap_or_else(|_| "{}".into())
                );
                let code = opencode_mcp::openbot::check_exit_code(&report);
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }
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
    // OpenBot watch jobs follow the server lifecycle, like the
    // facade's lifespan start/stop (web.py): start after the
    // listener is bound, stop on shutdown.
    #[cfg(feature = "openbot")]
    state.openbot.start_watch();
    let served = axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    #[cfg(feature = "openbot")]
    state.openbot.stop_watch().await;
    served?;
    Ok(())
}
