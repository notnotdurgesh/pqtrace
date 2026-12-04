use std::sync::{Arc, Mutex};

use clap::Parser;
use pqtrace_server::{build_router, init_db, AppState};
use rusqlite::Connection;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "pqtrace-server",
    about = "pqtrace Control Plane Telemetry Collector & CBOM Aggregator"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    #[arg(long, default_value = "pqtrace.db")]
    db: String,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse().unwrap()))
        .init();

    let args = Args::parse();
    let conn = Connection::open(&args.db).expect("failed to open SQLite DB");
    init_db(&conn).expect("failed to initialize SQLite schema");

    let app = build_router(AppState {
        db: Arc::new(Mutex::new(conn)),
    });

    let listener = TcpListener::bind(&args.listen)
        .await
        .expect("failed to bind listener");
    tracing::info!("pqtrace-server listening on http://{}", args.listen);
    axum::serve(listener, app).await.expect("server error");
}
