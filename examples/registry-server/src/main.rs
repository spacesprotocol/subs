//! Example Registry Server for Subs
//!
//! Accepts keyname registrations, exposes a work queue to subsd, and receives
//! commit notifications. Two API keys guard the non-public surface:
//!
//! - `REGISTRY_API_KEY` → required on `POST /register`, this example's own
//!   intake path, on the assumption registrations arrive from a backend once
//!   a purchase is paid. How requests reach a registry is not part of the
//!   subs contract; a different registry might take them from a public form
//!   or an admin panel instead.
//! - `SUBSD_API_KEY` → required on `GET /health`, `GET /pending`, `POST /ack`,
//!   and `POST /committed` (called by subsd; it holds wallet keys so these
//!   endpoints must not be publicly reachable). `/health` sits inside the
//!   guarded set deliberately: subsd's "Test" button probes it, so a
//!   successful probe doubles as proof the token is wired correctly.
//!
//! `/status/:handle` remains open — it is the user's own status poll
//! endpoint.
//!
//! Both keys are checked as `Authorization: Bearer <key>`. If either is
//! missing at boot the process refuses to start (fail-secure).
//!
//! # Usage
//!
//! ```bash
//! REGISTRY_API_KEY=... SUBSD_API_KEY=... registry-server --port 8080
//! ```

use std::env;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

#[derive(Parser)]
#[command(
    name = "registry-server",
    about = "Example registry server for subs keyname registration",
    version
)]
struct Cli {
    /// Server port
    #[arg(short, long, default_value = "8080")]
    port: u16,
}

/// Shared application state
struct AppState {
    /// In-memory store of registrations (in production, use a database)
    registrations: RwLock<Vec<Registration>>,
    /// Bearer token required for /register.
    registry_api_key: String,
    /// Bearer token required for /health, /pending, /ack, /committed.
    subsd_api_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Registration {
    #[serde(rename = "handle")]
    keyname: String,
    script_pubkey: String,
    status: RegistrationStatus,
    commitment_root: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum RegistrationStatus {
    Pending,    // Waiting to be pulled by subsd
    Staged,     // Pulled by subsd, waiting for commit
    Committed,  // On-chain
    Rejected,   // subsd reported a terminal failure; see the ack outcome
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "registry_server=info,tower_http=debug".into()),
        )
        .init();

    let cli = Cli::parse();

    let registry_api_key = require_env("REGISTRY_API_KEY")?;
    let subsd_api_key = require_env("SUBSD_API_KEY")?;
    if registry_api_key == subsd_api_key {
        anyhow::bail!("REGISTRY_API_KEY and SUBSD_API_KEY must differ (blast-radius separation)");
    }

    let state = Arc::new(AppState {
        registrations: RwLock::new(Vec::new()),
        registry_api_key,
        subsd_api_key,
    });

    // Endpoints protected by REGISTRY_API_KEY (called by atbitcoin backend).
    let registry_routes = Router::new()
        .route("/register", post(register_keyname))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_registry_key,
        ));

    // Endpoints protected by SUBSD_API_KEY (called by subsd).
    let subsd_routes = Router::new()
        .route("/health", get(health))
        .route("/pending", get(get_pending_keynames))
        .route("/ack", post(ack_keynames))
        .route("/committed", post(committed))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_subsd_key,
        ));

    let app = Router::new()
        .route("/status/:handle", get(get_status))
        .merge(registry_routes)
        .merge(subsd_routes)
        .layer(TraceLayer::new_for_http())
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], cli.port));
    tracing::info!("Registry server starting on http://{}", addr);
    tracing::info!("");
    tracing::info!("Public endpoints:");
    tracing::info!("  GET  /status/:handle    - User-facing status poll");
    tracing::info!("");
    tracing::info!("Requires REGISTRY_API_KEY (Bearer):");
    tracing::info!("  POST /register          - Enqueue a keyname for registration");
    tracing::info!("");
    tracing::info!("Requires SUBSD_API_KEY (Bearer):");
    tracing::info!("  GET  /health            - Liveness + token check");
    tracing::info!("  GET  /pending           - Pull work queue");
    tracing::info!("  POST /ack               - Mark keynames as staged");
    tracing::info!("  POST /committed         - Notify committed keynames");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

fn require_env(name: &str) -> anyhow::Result<String> {
    match env::var(name) {
        Ok(v) if !v.trim().is_empty() => Ok(v),
        _ => anyhow::bail!(
            "{} must be set to a non-empty bearer token before starting the registry",
            name
        ),
    }
}

/// Extract the bearer token from `Authorization: Bearer <value>`.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
}

/// Constant-time-ish compare — good enough for short bearer tokens.
fn tokens_match(supplied: &str, expected: &str) -> bool {
    if supplied.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in supplied.bytes().zip(expected.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

async fn require_registry_key(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    match bearer(request.headers()) {
        Some(token) if tokens_match(token, &state.registry_api_key) => Ok(next.run(request).await),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

async fn require_subsd_key(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    match bearer(request.headers()) {
        Some(token) if tokens_match(token, &state.subsd_api_key) => Ok(next.run(request).await),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Health check endpoint
async fn health() -> &'static str {
    "ok"
}

#[derive(Deserialize)]
struct RegisterRequest {
    /// Keyname to register (e.g., "alice@example")
    #[serde(rename = "handle")]
    keyname: String,
    /// Script pubkey in hex (the owner's taproot address script)
    script_pubkey: String,
}

#[derive(Serialize)]
struct RegisterResponse {
    success: bool,
    message: String,
}

/// POST /register - Register a new keyname
async fn register_keyname(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterRequest>,
) -> impl IntoResponse {
    tracing::info!("Registration request for keyname: {}", req.keyname);

    if !req.keyname.contains('@') {
        return (
            StatusCode::BAD_REQUEST,
            Json(RegisterResponse {
                success: false,
                message: "Invalid keyname format. Expected: name@space".to_string(),
            }),
        );
    }

    {
        let registrations = state.registrations.read().await;
        if registrations.iter().any(|r| r.keyname == req.keyname) {
            return (
                StatusCode::CONFLICT,
                Json(RegisterResponse {
                    success: false,
                    message: "Keyname already registered".to_string(),
                }),
            );
        }
    }

    {
        let mut registrations = state.registrations.write().await;
        registrations.push(Registration {
            keyname: req.keyname.clone(),
            script_pubkey: req.script_pubkey,
            status: RegistrationStatus::Pending,
            commitment_root: None,
        });
    }

    tracing::info!("Keyname {} added to pending registrations", req.keyname);
    (
        StatusCode::OK,
        Json(RegisterResponse {
            success: true,
            message: format!("Keyname {} has been queued for registration", req.keyname),
        }),
    )
}

#[derive(Serialize)]
struct StatusResponse {
    #[serde(rename = "handle")]
    keyname: String,
    status: String,
    commitment_root: Option<String>,
}

/// GET /status/:handle - Get registration status (public)
async fn get_status(
    State(state): State<Arc<AppState>>,
    Path(keyname): Path<String>,
) -> impl IntoResponse {
    let registrations = state.registrations.read().await;

    if let Some(reg) = registrations.iter().find(|r| r.keyname == keyname) {
        let status_str = match reg.status {
            RegistrationStatus::Pending => "pending",
            RegistrationStatus::Staged => "staged",
            RegistrationStatus::Committed => "committed",
            RegistrationStatus::Rejected => "rejected",
        };
        Json(StatusResponse {
            keyname: reg.keyname.clone(),
            status: status_str.to_string(),
            commitment_root: reg.commitment_root.clone(),
        })
    } else {
        Json(StatusResponse {
            keyname,
            status: "not_found".to_string(),
            commitment_root: None,
        })
    }
}

#[derive(Serialize)]
struct PendingKeyname {
    #[serde(rename = "handle")]
    keyname: String,
    script_pubkey: String,
}

#[derive(Serialize)]
struct PendingResponse {
    #[serde(rename = "handles")]
    keynames: Vec<PendingKeyname>,
}

/// GET /pending - Get pending keynames for subsd to stage
#[derive(Deserialize)]
struct PendingQuery {
    /// The single space the caller is asking about, e.g. "@example".
    /// Absent means unscoped: return everything, which is what a registry
    /// written before scoping existed does by default.
    space: Option<String>,
}

/// The space a keyname belongs to: everything after the last '@'.
fn keyname_space(keyname: &str) -> Option<String> {
    keyname.rsplit_once('@').map(|(_, space)| format!("@{}", space))
}

async fn get_pending_keynames(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PendingQuery>,
) -> impl IntoResponse {
    let registrations = state.registrations.read().await;

    let pending: Vec<PendingKeyname> = registrations
        .iter()
        .filter(|r| r.status == RegistrationStatus::Pending)
        // Only hand over work for the space that was asked about. Without
        // this, keynames for a space subsd cannot act on come back on every
        // cycle and are never acked, because they can never stage.
        .filter(|r| match &q.space {
            None => true,
            Some(want) => keyname_space(&r.keyname).as_deref() == Some(want.as_str()),
        })
        // A real registry would paginate here; subsd stages a whole response
        // in one pass, so capping the page and letting the next cycle collect
        // the rest is the natural place to bound it.
        .map(|r| PendingKeyname {
            keyname: r.keyname.clone(),
            script_pubkey: r.script_pubkey.clone(),
        })
        .collect();

    match &q.space {
        Some(space) => tracing::info!("Returning {} pending keynames for {}", pending.len(), space),
        None => tracing::info!("Returning {} pending keynames (unscoped)", pending.len()),
    }
    Json(PendingResponse { keynames: pending })
}

#[derive(Deserialize)]
struct AckEntry {
    #[serde(rename = "handle")]
    keyname: String,
    /// Why the keyname is settled. See REGISTRY.md; every value is terminal.
    outcome: String,
}

#[derive(Deserialize)]
struct AckRequest {
    #[serde(rename = "handles")]
    keynames: Vec<AckEntry>,
}

#[derive(Serialize)]
struct AckResponse {
    acknowledged: usize,
}

/// POST /ack - Record the outcome subsd reached for each keyname.
///
/// Every outcome is terminal, so all of them leave /pending. A real registry
/// would branch here: `staged` is on its way, while the `*_different_spk` and
/// `invalid` outcomes mean the request can never be fulfilled and the user
/// should be told — and refunded, if they paid.
async fn ack_keynames(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AckRequest>,
) -> impl IntoResponse {
    let mut registrations = state.registrations.write().await;
    let mut count = 0;

    for entry in &req.keynames {
        if let Some(reg) = registrations.iter_mut().find(|r| r.keyname == entry.keyname) {
            if reg.status == RegistrationStatus::Pending {
                reg.status = match entry.outcome.as_str() {
                    "staged" | "already_staged_same_spk" => RegistrationStatus::Staged,
                    // Already registered to the requested owner: the request is
                    // fulfilled, not refused. Rejecting it would tell a paying
                    // user their own keyname was denied.
                    "already_committed_same_spk" => RegistrationStatus::Committed,
                    // Unfulfillable: taken by another script pubkey, or never
                    // a valid keyname. Parked as Rejected rather than Staged so
                    // it isn't reported as in-flight forever.
                    "already_committed_different_spk"
                    | "already_staged_different_spk"
                    | "invalid" => RegistrationStatus::Rejected,
                    // An outcome this example predates. Treated as unfulfillable
                    // so nothing is stuck pending, but listed separately from
                    // the known-terminal arm above: a new outcome is a prompt to
                    // read the table in REGISTRY.md, not to assume refusal.
                    other => {
                        tracing::warn!(
                            "Keyname {}: unrecognised outcome {:?}; treating as rejected",
                            entry.keyname,
                            other
                        );
                        RegistrationStatus::Rejected
                    }
                };
                count += 1;
                tracing::info!("Keyname {} acked: {}", entry.keyname, entry.outcome);
            }
        }
    }

    Json(AckResponse { acknowledged: count })
}

#[derive(Deserialize)]
struct CommittedPayload {
    root: String,
    #[serde(rename = "handles")]
    keynames: Vec<String>,
}

#[derive(Serialize)]
struct CommittedResponse {
    received: bool,
    updated: usize,
}

/// POST /committed - Called by subsd when keynames are committed on-chain
async fn committed(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<CommittedPayload>,
) -> impl IntoResponse {
    tracing::info!(
        "Webhook: {} keynames committed with root {}",
        payload.keynames.len(),
        payload.root
    );

    let mut registrations = state.registrations.write().await;
    let mut count = 0;

    for keyname in &payload.keynames {
        if let Some(reg) = registrations.iter_mut().find(|r| r.keyname == *keyname) {
            reg.status = RegistrationStatus::Committed;
            reg.commitment_root = Some(payload.root.clone());
            count += 1;
            tracing::info!("Keyname {} marked as committed", keyname);
        }
    }

    Json(CommittedResponse {
        received: true,
        updated: count,
    })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("Shutdown signal received");
}