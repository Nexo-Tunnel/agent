use nexo_agent::{AllowedTargets, run};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let token = match std::env::var("TUNNEL_TOKEN") {
        Ok(value) if !value.trim().is_empty() => value,
        _ => {
            tracing::error!("TUNNEL_TOKEN is required");
            std::process::exit(2);
        }
    };

    let spec = std::env::var("NEXO_ALLOWED_TARGETS").unwrap_or_default();
    let allowed = match AllowedTargets::parse(&spec) {
        Ok(allowed) => allowed,
        Err(e) => {
            tracing::error!(error = %e, "NEXO_ALLOWED_TARGETS is required, for example web:80");
            std::process::exit(2);
        }
    };

    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();
    tokio::spawn(async move {
        wait_for_shutdown().await;
        signal_cancel.cancel();
    });

    if let Err(e) = run(&token, allowed, cancel).await {
        tracing::error!(error = %e, "agent stopped");
        std::process::exit(1);
    }
}

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
