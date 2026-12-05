use clap::Parser;
use pqtrace_server::{build_router, open_store, AppState};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "pqtrace-server",
    version,
    about = "pqtrace Control Plane Telemetry Collector & CBOM Aggregator"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    /// Database path or connection URI (`pqtrace.db`, `sqlite://...`, or `postgres://...`)
    #[arg(long, env = "PQTRACE_DB", default_value = "pqtrace.db")]
    db: String,
    /// Optional Bearer API key protecting /v1/telemetry, /v1/findings, and /v1/cbom
    #[arg(long, env = "PQTRACE_API_KEY")]
    api_key: Option<String>,
    /// Optional Slack / generic JSON webhook URL alerted on new SilentClientDowngrade pairs
    #[arg(long, env = "PQTRACE_WEBHOOK_URL")]
    webhook_url: Option<String>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse().unwrap()))
        .init();

    let args = Args::parse();
    let store = open_store(&args.db)
        .await
        .expect("failed to initialize telemetry store");
    let state = AppState::initialize_with_store(store, args.api_key, args.webhook_url)
        .await
        .expect("failed to initialize server state");

    let app = build_router(state);

    let listener = TcpListener::bind(&args.listen)
        .await
        .expect("failed to bind listener");
    tracing::info!("pqtrace-server listening on http://{}", args.listen);
    axum::serve(listener, app).await.expect("server error");
}
