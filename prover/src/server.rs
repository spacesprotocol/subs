//! HTTP server mode for the prover.
//!
//! Provides a REST API for submitting proving jobs and retrieving results.
//! Jobs are processed in the background by a worker thread.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, Path, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use tokio::sync::{mpsc, RwLock};
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::{JobProgress, ProgressSink, Prover};
use subs_types::{CompressInput, ProvingRequest};

/// Job status
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum JobStatus {
    Pending,
    Processing,
    Complete,
    Failed,
    Cancelled,
}

/// Job type
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum JobType {
    Step,
    Fold,
    Compress,
}

/// A proving job in the queue
#[derive(Clone)]
pub struct Job {
    pub id: String,
    pub job_type: JobType,
    pub status: JobStatus,
    pub request: JobRequest,
    pub receipt: Option<Vec<u8>>,
    pub error: Option<String>,
    /// Live counters, shared with the proving thread. Attached before proving
    /// starts so /jobs/:id can report progress while the job is still running.
    pub progress: Option<Arc<ProgressSink>>,
    /// Set by /jobs/:id/cancel. A queued job never starts; a running one is
    /// abandoned when it finishes — see cancel_job for why it cannot be
    /// interrupted mid-proof.
    pub cancel_requested: bool,
}

#[derive(Clone)]
pub enum JobRequest {
    Prove(ProvingRequest),
    Compress(CompressInput),
}

/// Shared server state
pub struct ServerState {
    jobs: RwLock<HashMap<String, Job>>,
    job_sender: mpsc::Sender<String>,
    /// Calibration data from startup benchmark.
    /// None if calibration hasn't run or failed.
    calibration: RwLock<Option<subs_types::CalibrationInfo>>,
}

impl ServerState {
    pub fn new(job_sender: mpsc::Sender<String>) -> Self {
        Self {
            jobs: RwLock::new(HashMap::new()),
            job_sender,
            calibration: RwLock::new(None),
        }
    }
}

/// Response for job submission
#[derive(Serialize)]
pub struct SubmitResponse {
    pub job_id: String,
    pub status: JobStatus,
}

/// Response for job status
#[derive(Serialize)]
pub struct JobStatusResponse {
    pub job_id: String,
    pub job_type: JobType,
    pub status: JobStatus,
    pub error: Option<String>,
    /// Absent until execution finishes and proving begins, and for compress
    /// jobs, which have no segments. Consumers that predate this ignore it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<JobProgress>,
}

/// Error response
#[derive(Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// Start the prover server
/// Maximum accepted request body.
///
/// Proving requests scale with the batch: the zk input alone is 64 bytes per
/// keyname, so a 50k-keyname commitment is ~3 MB before the exclusion proof, and
/// axum's 2 MB default rejects it with a 413 that reads like a prover fault.
/// Bodies are buffered in memory, so this is a memory bound as much as a
/// policy one — generous rather than tight, since the failure mode of setting
/// it too low is a rejected commitment, and PROVER_AUTH_TOKEN gates the port.
///
/// Kept in step with MAX_BODY_BYTES in the runpod proxy: whichever hop has the
/// lower ceiling is the one that 413s.
const MAX_BODY_BYTES: usize = 512 * 1024 * 1024;

pub async fn run_server(port: u16, calibrate: bool) -> anyhow::Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "subs_prover=info,tower_http=debug".into()),
        )
        .init();

    // Create job channel
    let (tx, rx) = mpsc::channel::<String>(100);

    // Create shared state
    let state = Arc::new(ServerState::new(tx));

    // Calibrate proving throughput on startup. This blocks the listener, so
    // /health stays unanswered until it completes — deliberate, since an
    // estimate is useless before it, but billable on a short-lived pod. Hence
    // opt-in: most runs want the server answering immediately.
    if !calibrate {
        tracing::info!("Calibration off (pass --calibrate to enable); /estimate will be unavailable");
    } else {
        tracing::info!("Calibrating proving throughput...");
        let calibrate_state = state.clone();
        let calibrate_handle = tokio::task::spawn_blocking(move || {
            let prover = Prover::new();
            prover.calibrate()
        });
        match calibrate_handle.await {
            Ok(Ok(info)) => {
                tracing::info!(
                    "Calibration complete: {:.2}s per segment at po2={}, {:.0} cycles/sec",
                    info.seconds_per_segment,
                    info.calibration_po2,
                    info.cycles_per_sec,
                );
                *calibrate_state.calibration.write().await = Some(info);
            }
            Ok(Err(e)) => {
                tracing::warn!("Calibration failed (estimates will be unavailable): {}", e);
            }
            Err(e) => {
                tracing::warn!("Calibration task panicked: {}", e);
            }
        }
    }

    // Spawn the worker
    let worker_state = state.clone();
    tokio::spawn(async move {
        run_worker(worker_state, rx).await;
    });

    // Optional bearer-token auth. If PROVER_AUTH_TOKEN is set, every route
    // (including /health) requires `Authorization: Bearer <token>` — that
    // way a successful /health probe also confirms auth is wired correctly.
    let auth_token = std::env::var("PROVER_AUTH_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    if auth_token.is_some() {
        tracing::info!("PROVER_AUTH_TOKEN set, requiring bearer auth on all routes");
    }

    let mut app = Router::new()
        .route("/health", get(health))
        .route("/prove", post(submit_prove))
        .route("/estimate", post(submit_estimate))
        .route("/compress", post(submit_compress))
        .route("/jobs/:job_id", get(get_job_status))
        .route("/jobs/:job_id/receipt", get(get_job_receipt))
        .route("/calibration", get(get_calibration))
        .route("/jobs/:job_id/cancel", post(cancel_job));
    if let Some(token) = auth_token {
        app = app.layer(middleware::from_fn(move |req: Request, next: Next| {
            let token = token.clone();
            async move { bearer_auth(token, req, next).await }
        }));
    }

    let app = app
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .with_state(state);

    // Start server
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    tracing::info!("Prover server starting on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

/// Health check endpoint
/// POST /jobs/:job_id/cancel - Stop a job.
///
/// A queued job is dropped before it starts, which is the case that matters:
/// it frees the worker for everything behind it.
///
/// A running job cannot be interrupted. risc0's `prove_session` proves the
/// whole session in one call, and its per-segment hook returns `()`, so there
/// is no cancellation point that does not involve unwinding through the
/// prover — not worth the risk of leaving a CUDA context in a bad state to
/// reclaim part of one proof. Such a job is marked cancelled, keeps running to
/// completion, and has its receipt discarded. The GPU time is already spent;
/// the honest way to reclaim it is to terminate the pod.
async fn cancel_job(
    State(state): State<Arc<ServerState>>,
    Path(job_id): Path<String>,
) -> impl IntoResponse {
    let mut jobs = state.jobs.write().await;
    let Some(job) = jobs.get_mut(&job_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Job not found".to_string(),
            }),
        )
            .into_response();
    };

    match job.status {
        JobStatus::Complete | JobStatus::Failed | JobStatus::Cancelled => (
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: format!("job already {:?}", job.status),
            }),
        )
            .into_response(),
        JobStatus::Pending => {
            job.cancel_requested = true;
            job.status = JobStatus::Cancelled;
            tracing::info!("Job {} cancelled before starting", job_id);
            Json(serde_json::json!({ "cancelled": true, "was_running": false })).into_response()
        }
        JobStatus::Processing => {
            job.cancel_requested = true;
            tracing::info!("Job {} cancel requested while running", job_id);
            Json(serde_json::json!({
                "cancelled": true,
                "was_running": true,
                "note": "proof runs to completion; receipt discarded"
            }))
            .into_response()
        }
    }
}

/// GET /calibration - Measured proving throughput of this machine.
///
/// The number that characterises a GPU for cost purposes: cost per proof is
/// total_proving_cycles / cycles_per_sec. Previously only reachable by reading
/// the startup log line or running `subs-prover bench` on the box.
///
/// 503 when calibration was skipped or failed.
async fn get_calibration(State(state): State<Arc<ServerState>>) -> impl IntoResponse {
    match state.calibration.read().await.clone() {
        Some(info) => Json(serde_json::json!({
            "seconds_per_segment": info.seconds_per_segment,
            "calibration_po2": info.calibration_po2,
            "cycles_per_sec": info.cycles_per_sec,
        }))
        .into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "calibration unavailable (skipped or failed)",
        )
            .into_response(),
    }
}

async fn health() -> &'static str {
    "ok"
}

/// Bearer-token middleware. Compares against the configured token in
/// constant time-ish. Used only for the protected route group.
async fn bearer_auth(expected: String, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match presented {
        Some(t) if t == expected => next.run(req).await,
        _ => (StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response(),
    }
}

/// Submit a proving request (binary borsh-encoded ProvingRequest)
async fn submit_prove(
    State(state): State<Arc<ServerState>>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    // Deserialize the proving request
    let request: ProvingRequest = match borsh::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("Invalid proving request: {}", e),
                }),
            )
                .into_response();
        }
    };

    let job_type = match &request {
        ProvingRequest::Step { .. } => JobType::Step,
        ProvingRequest::Fold { .. } => JobType::Fold,
    };

    // Create job
    let job_id = uuid::Uuid::new_v4().to_string();
    let job = Job {
        id: job_id.clone(),
        job_type: job_type.clone(),
        status: JobStatus::Pending,
        request: JobRequest::Prove(request),
        receipt: None,
        error: None,
        progress: None,
        cancel_requested: false,
    };

    // Add to queue
    {
        let mut jobs = state.jobs.write().await;
        jobs.insert(job_id.clone(), job);
    }

    // Notify worker
    if let Err(e) = state.job_sender.send(job_id.clone()).await {
        tracing::error!("Failed to queue job: {}", e);
    }

    tracing::info!("Job {} queued ({:?})", job_id, job_type);

    (
        StatusCode::ACCEPTED,
        Json(SubmitResponse {
            job_id,
            status: JobStatus::Pending,
        }),
    )
        .into_response()
}

/// Estimate cycle count and proving time for a request (binary borsh-encoded ProvingRequest)
async fn submit_estimate(
    State(state): State<Arc<ServerState>>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let request: ProvingRequest = match borsh::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("Invalid proving request: {}", e),
                }),
            )
                .into_response();
        }
    };

    let calibration = state.calibration.read().await.clone();

    // Execute in a blocking task since it runs the guest program
    let result = tokio::task::spawn_blocking(move || {
        let prover = Prover::new();
        prover.estimate(&request, calibration.as_ref())
    })
    .await;

    match result {
        Ok(Ok(estimate)) => (StatusCode::OK, Json(estimate)).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Estimate failed: {}", e),
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("Task panicked: {}", e),
            }),
        )
            .into_response(),
    }
}

/// Submit a compression request (binary borsh-encoded CompressInput)
async fn submit_compress(
    State(state): State<Arc<ServerState>>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    // Deserialize the compress input
    let input: CompressInput = match borsh::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: format!("Invalid compress input: {}", e),
                }),
            )
                .into_response();
        }
    };

    // Create job
    let job_id = uuid::Uuid::new_v4().to_string();
    let job = Job {
        id: job_id.clone(),
        job_type: JobType::Compress,
        status: JobStatus::Pending,
        request: JobRequest::Compress(input),
        receipt: None,
        error: None,
        progress: None,
        cancel_requested: false,
    };

    // Add to queue
    {
        let mut jobs = state.jobs.write().await;
        jobs.insert(job_id.clone(), job);
    }

    // Notify worker
    if let Err(e) = state.job_sender.send(job_id.clone()).await {
        tracing::error!("Failed to queue job: {}", e);
    }

    tracing::info!("Job {} queued (compress)", job_id);

    (
        StatusCode::ACCEPTED,
        Json(SubmitResponse {
            job_id,
            status: JobStatus::Pending,
        }),
    )
        .into_response()
}

/// Get job status
async fn get_job_status(
    State(state): State<Arc<ServerState>>,
    Path(job_id): Path<String>,
) -> impl IntoResponse {
    let jobs = state.jobs.read().await;

    match jobs.get(&job_id) {
        Some(job) => (
            StatusCode::OK,
            Json(JobStatusResponse {
                job_id: job.id.clone(),
                job_type: job.job_type.clone(),
                status: job.status.clone(),
                error: job.error.clone(),
                progress: job.progress.as_ref().map(|p| p.snapshot()),
            }),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Job not found".to_string(),
            }),
        )
            .into_response(),
    }
}

/// Get job receipt (only available when complete).
/// Removes the job after the receipt is returned so it is only pulled once.
async fn get_job_receipt(
    State(state): State<Arc<ServerState>>,
    Path(job_id): Path<String>,
) -> impl IntoResponse {
    // First check status with a read lock
    {
        let jobs = state.jobs.read().await;
        match jobs.get(&job_id) {
            Some(job) if job.status != JobStatus::Complete => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse {
                        error: format!("Job not complete (status: {:?})", job.status),
                    }),
                )
                    .into_response();
            }
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: "Job not found".to_string(),
                    }),
                )
                    .into_response();
            }
            _ => {}
        }
    }

    // Remove the job and return the receipt
    let mut jobs = state.jobs.write().await;
    match jobs.remove(&job_id) {
        Some(job) => match job.receipt {
            Some(receipt) => {
                tracing::info!("Job {} receipt pulled, removing job", job_id);
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
                    receipt,
                )
                    .into_response()
            }
            None => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Receipt not available".to_string(),
                }),
            )
                .into_response(),
        },
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Job not found".to_string(),
            }),
        )
            .into_response(),
    }
}

/// Background worker that processes jobs
async fn run_worker(state: Arc<ServerState>, mut rx: mpsc::Receiver<String>) {
    let prover = Prover::new();

    tracing::info!("Prover worker started");

    while let Some(job_id) = rx.recv().await {
        // Get job and mark as processing
        let job_request = {
            let mut jobs = state.jobs.write().await;
            match jobs.get_mut(&job_id) {
                // Cancelled while queued: never start it.
                Some(job) if job.cancel_requested => {
                    tracing::info!("Skipping cancelled job {}", job_id);
                    None
                }
                Some(job) => {
                    job.status = JobStatus::Processing;
                    Some(job.request.clone())
                }
                None => {
                    tracing::error!("Job {} not found", job_id);
                    None
                }
            }
        };

        let Some(request) = job_request else {
            continue;
        };

        tracing::info!("Processing job {}", job_id);

        // Execute the proof
        let result = match &request {
            JobRequest::Prove(req) => {
                let idx = req.idx();
                tracing::info!("[#{}] Starting proof...", idx);

                // Publish the sink before proving so the status endpoint can
                // read counters as segments land, rather than only once the
                // receipt exists.
                let sink = ProgressSink::new();
                {
                    let mut jobs = state.jobs.write().await;
                    if let Some(job) = jobs.get_mut(&job_id) {
                        job.progress = Some(sink.clone());
                    }
                }
                prover.prove_with_progress(req, Some(sink))
            }
            JobRequest::Compress(input) => {
                tracing::info!("Starting SNARK compression...");
                prover.compress(input)
            }
        };

        // Update job with result
        {
            let mut jobs = state.jobs.write().await;
            if let Some(job) = jobs.get_mut(&job_id) {
                // Stop the progress clock before recording the outcome, so a
                // finished job reports how long it took rather than how long
                // ago it started.
                if let Some(sink) = &job.progress {
                    sink.finish();
                }
                match result {
                    // Cancelled mid-proof: the work finished, but the caller no
                    // longer wants it, so the receipt is dropped rather than
                    // stored.
                    Ok(receipt) if job.cancel_requested => {
                        tracing::info!(
                            "Job {} finished but was cancelled; discarding {} byte receipt",
                            job_id,
                            receipt.len()
                        );
                        job.status = JobStatus::Cancelled;
                    }
                    Ok(receipt) => {
                        tracing::info!("Job {} complete ({} bytes)", job_id, receipt.len());
                        job.status = JobStatus::Complete;
                        job.receipt = Some(receipt);
                    }
                    // A cancelled job that then errored is still cancelled: the
                    // caller asked for it to stop and does not want the failure
                    // of work they abandoned reported back as a fault.
                    Err(e) if job.cancel_requested => {
                        tracing::info!("Job {} cancelled; it ended with: {}", job_id, e);
                        job.status = JobStatus::Cancelled;
                    }
                    Err(e) => {
                        tracing::error!("Job {} failed: {}", job_id, e);
                        job.status = JobStatus::Failed;
                        job.error = Some(e.to_string());
                    }
                }
            }
        }
    }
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
