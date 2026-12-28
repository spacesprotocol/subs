//! Background tasks for subsd.
//!
//! Runs a proving loop that fetches estimates for pending proving requests
//! and polls user-initiated prover jobs for completion, plus an optional
//! registry loop that pulls, stages, acknowledges and publishes.

use std::collections::HashMap;
use std::time::{Duration, Instant};
use spaces_protocol::slabel::SLabel;
use crate::state::AppState;
use crate::routes::commits::PUBLISH_BATCH_SIZE;
use crate::routes::registry::sync_once;

/// Interval between proving loop iterations when no work is found.
const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Interval between polls when waiting for a prover job to complete.
const JOB_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How long to wait before sending a re-proved space's root certificate again
/// after the relays did not take it.
const ROOT_REPUBLISH_RETRY: Duration = Duration::from_secs(120);

/// Interval between registry loop iterations.
///
/// Polling this often is cheap: it's one GET against the operator's own
/// registry, and the publish step below short-circuits on a local query when
/// there's nothing to send. Relay traffic is paced by MESSAGE_SPACING rather
/// than by this interval, so tightening it doesn't affect the relay.
const REGISTRY_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Minimum gap between two publishes.
///
/// The relay's binding limit for us is the per-IP /message bucket: 60 per
/// minute, counted per message rather than per certificate. Spacing sends
/// caps us at 40/min however many spaces are being drained — the loop
/// publishes once per space per iteration, so without this the rate would
/// scale with space count and could exceed the bucket on its own.
///
/// The per-space (100 updates/min) and per-keyname (3 per 5 min) content
/// limits do not apply to this loop as of certrelay 0.2.7: they now charge
/// only same-or-lower-epoch churn, i.e. cheap off-chain record bumps. A
/// first publish is free, and a temp-to-final republish rides a new
/// commitment, which advances the space's epoch_height and is likewise
/// free. Only republishing a keyname at an unchanged commitment is charged,
/// which publish_certs does not do.
const MESSAGE_SPACING: Duration = Duration::from_millis(1500);

/// Start the background proving loop.
///
/// Iterates all operated spaces, finds pending proving requests,
/// pushes them to the configured prover, and polls for completion.
pub fn spawn_proving_loop(state: AppState) {
    tokio::spawn(async move {
        proving_loop(state).await;
    });
}

/// Start the background registry loop.
///
/// Drives the full pull -> stage -> ack -> publish cycle. Idles unless
/// `registry_auto_sync` is enabled and an endpoint is configured, so the
/// task is always spawned and the toggle takes effect without a restart.
pub fn spawn_registry_loop(state: AppState) {
    tokio::spawn(async move {
        registry_loop(state).await;
    });
}

async fn registry_loop(state: AppState) {
    tokio::time::sleep(Duration::from_secs(2)).await;

    loop {
        let enabled = state.config.registry_auto_sync().unwrap_or(false);
        let endpoint = state.config.registry_endpoint().ok().flatten();

        let (Some(endpoint), true) = (endpoint, enabled) else {
            tokio::time::sleep(REGISTRY_POLL_INTERVAL).await;
            continue;
        };
        let auth_token = state.config.registry_auth_token().ok().flatten();

        match sync_once(&state, &endpoint, auth_token.as_deref()).await {
            Ok(outcome) => {
                if outcome.pulled > 0 {
                    tracing::info!(
                        "Registry sync: pulled {}, staged {}",
                        outcome.pulled,
                        outcome.staged
                    );
                }
                for err in &outcome.errors {
                    tracing::warn!("Registry sync: {}", err);
                }
            }
            Err(e) => {
                tracing::warn!("Registry sync failed: {}", e);
            }
        }

        // Publish one batch per space per iteration, spacing the sends so the
        // message rate stays inside the relay's per-IP bucket no matter how
        // many spaces are being drained at once.
        let mut sent_any = false;
        for space in &state.operator.list_spaces() {
            if sent_any {
                tokio::time::sleep(MESSAGE_SPACING).await;
            }

            match state
                .operator
                .publish_certs(space, PUBLISH_BATCH_SIZE, &[])
                .await
            {
                Ok((0, 0)) => {}
                // Nothing published but work remains: the batch was built and
                // measured, then declined for exceeding the relay's message
                // limit. submit_certs has already logged the size and recorded
                // it, so the next pass rebuilds a smaller one — saying
                // "Published 0" here would read as a stall rather than a resize.
                Ok((0, remaining)) => {
                    sent_any = true;
                    tracing::debug!(
                        "[{}] Batch declined as oversized, {} cert(s) still pending",
                        space,
                        remaining
                    );
                }
                Ok((published, remaining)) => {
                    sent_any = true;
                    tracing::info!(
                        "[{}] Published {} cert(s), {} remaining",
                        space,
                        published,
                        remaining
                    );
                }
                Err(e) => {
                    // A missing fabric is a permanent, expected configuration
                    // state and would otherwise warn on every iteration.
                    // Anything else is a real failure and has to be visible —
                    // logging these at debug hid a publish that was failing
                    // every cycle while the UI just showed a stuck count.
                    let msg = e.to_string();
                    if msg.contains("fabric") {
                        tracing::debug!("[{}] Publish skipped: {}", space, msg);
                    } else {
                        tracing::warn!("[{}] Publish failed: {}", space, msg);
                    }
                }
            }
        }

        tokio::time::sleep(REGISTRY_POLL_INTERVAL).await;
    }
}

async fn proving_loop(state: AppState) {
    // Small delay to let the server finish starting
    tokio::time::sleep(Duration::from_secs(2)).await;

    // When a root certificate republish last failed, per space. A relay only
    // takes the new certificate once the chain anchor has moved on, so a
    // failed attempt is retried on this slower clock, not every pass: each
    // attempt is a ~225 KB message.
    let mut root_republish_failed: HashMap<SLabel, Instant> = HashMap::new();

    loop {
        // Before the prover check: receipts can also arrive through
        // /proving/fulfill, with no prover endpoint configured at all.
        for space in &state.operator.list_spaces() {
            if root_republish_failed
                .get(space)
                .is_some_and(|at| at.elapsed() < ROOT_REPUBLISH_RETRY)
            {
                continue;
            }
            match state.operator.republish_root(space).await {
                Ok(true) => {
                    tracing::info!("[{}] Root certificate republished with the new proof", space);
                    root_republish_failed.remove(space);
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(
                        "[{}] Root certificate not republished yet, retrying in {}s: {}",
                        space,
                        ROOT_REPUBLISH_RETRY.as_secs(),
                        e
                    );
                    root_republish_failed.insert(space.clone(), Instant::now());
                }
            }
        }

        let prover_endpoint = match state.config.prover_endpoint() {
            Ok(Some(url)) => url,
            _ => {
                tokio::time::sleep(POLL_INTERVAL).await;
                continue;
            }
        };
        let prover_auth_token = state.config.prover_auth_token().ok().flatten();

        let spaces = state.operator.list_spaces();
        let mut did_work = false;

        for space in &spaces {
            let reprove_key = crate::routes::proving::reprove_key(&space.to_string());
            let request = match state.operator.get_next_proving_request(space).await {
                Ok(Some(r)) => r,
                Ok(None) => {
                    // Nothing left to prove, so a chain run is finished.
                    if state.config.get(&reprove_key).unwrap_or(None).is_some() {
                        tracing::info!("[{}] Chain re-proved", space);
                        let _ = state.config.delete(&reprove_key);
                    }
                    continue;
                }
                Err(e) => {
                    tracing::warn!("[{}] Error checking proving request: {}", space, e);
                    continue;
                }
            };

            did_work = true;

            let commitment_id = request.commitment_id();
            let is_fold = matches!(&request, subs_types::ProvingRequest::Fold { .. });
            let kind = if is_fold { "fold" } else { "step" };
            let job_key = format!("job:{}:{}:{}", space, commitment_id, kind);

            // Check if we already have a job in flight
            let existing_job = state.config.get(&job_key).unwrap_or(None);

            if let Some(job_id) = existing_job {
                // Poll existing in-flight jobs to completion
                match poll_job(&state, &prover_endpoint, prover_auth_token.as_deref(), space, &job_key, &job_id, commitment_id, is_fold).await {
                    Ok(true) => {
                        tracing::info!("[{}] Proof complete for commitment {}", space, commitment_id);
                        // The estimate described the proof that just finished.
                        // A commitment holds only one, so leaving it would show
                        // the completed step's figures beside a Prove button
                        // offering the fold — a different shape of work.
                        // Cleared here; the loop refetches for whatever is next.
                        if let Err(e) = state.operator.clear_estimate(space, commitment_id).await {
                            tracing::debug!("[{}] Could not clear estimate: {}", space, e);
                        }
                    }
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!("[{}] Poll error for job {}: {}", space, job_id, e);
                    }
                }
            } else if state.config.get(&reprove_key).unwrap_or(None).is_some() {
                // A chain run is on and the previous receipt has landed:
                // submit the next proof without waiting for the operator.
                match crate::routes::proving::submit_proving_request(
                    &state,
                    &prover_endpoint,
                    prover_auth_token.as_deref(),
                    &space.to_string(),
                    &request,
                )
                .await
                {
                    Ok(job_id) => tracing::info!(
                        "[{}] Submitted {} proof for commitment #{} (job {})",
                        space, kind, request.idx(), job_id
                    ),
                    Err(e) => {
                        // Stop rather than retry every pass against a prover
                        // that is refusing work; the operator restarts the run.
                        tracing::error!("[{}] Chain re-prove stopped: {}", space, e);
                        let _ = state.config.delete(&reprove_key);
                    }
                }
            } else {
                // Estimate fetching is disabled along with its UI. It ran on
                // every pass — unguarded — and /estimate executes the guest to
                // count cycles, so an unproven commitment re-executed it every
                // 10s indefinitely, for a figure nothing renders and that read
                // ~43% low anyway (calibration measures composite(), real jobs
                // run succinct()). Re-enable together with the display.
                let _ = &request;
            }
        }

        let interval = if did_work { JOB_POLL_INTERVAL } else { POLL_INTERVAL };
        tokio::time::sleep(interval).await;
    }
}

/// Fetch a proving estimate from the prover and store it on the commitment.
///
/// Currently unused: see the call site in the proving loop for why estimates
/// are off. Kept so re-enabling is a one-line change once calibration measures
/// the phase real jobs actually run.
#[allow(dead_code)]
async fn fetch_and_store_estimate(
    state: &AppState,
    prover_endpoint: &str,
    prover_auth_token: Option<&str>,
    space: &SLabel,
    commitment_id: i64,
    request: &subs_types::ProvingRequest,
) -> anyhow::Result<()> {
    let request_bytes = borsh::to_vec(request)?;
    let client = reqwest::Client::new();
    let url = format!("{}/estimate", prover_endpoint.trim_end_matches('/'));

    let mut req = client
        .post(&url)
        .header("Content-Type", "application/octet-stream")
        .body(request_bytes)
        .timeout(std::time::Duration::from_secs(120));
    if let Some(t) = prover_auth_token {
        req = req.bearer_auth(t);
    }
    let response = req.send().await?;

    if !response.status().is_success() {
        anyhow::bail!("prover returned {}", response.status());
    }

    let estimate_json = response.text().await?;
    state.operator.save_estimate(space, commitment_id, &estimate_json).await?;
    tracing::info!("[{}] Estimate stored for commitment {}", space, commitment_id);
    Ok(())
}

/// Poll a prover job. Returns true if complete (success or failure).
async fn poll_job(
    state: &AppState,
    prover_endpoint: &str,
    prover_auth_token: Option<&str>,
    space: &SLabel,
    job_key: &str,
    job_id: &str,
    commitment_id: i64,
    is_fold: bool,
) -> anyhow::Result<bool> {
    let client = reqwest::Client::new();
    let url = format!("{}/jobs/{}", prover_endpoint.trim_end_matches('/'), job_id);

    let mut req = client.get(&url);
    if let Some(t) = prover_auth_token {
        req = req.bearer_auth(t);
    }
    let response = req.send().await?;

    if !response.status().is_success() {
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            // Job disappeared, prover may have restarted. Clean up so we re-push.
            tracing::warn!("[{}] Job {} not found on prover, will re-submit", space, job_id);
            let _ = state.config.delete(job_key);
        }
        anyhow::bail!("prover returned {}", response.status());
    }

    #[derive(serde::Deserialize)]
    struct JobStatus {
        status: String,
        error: Option<String>,
    }

    let job: JobStatus = response.json().await?;

    match job.status.as_str() {
        "complete" => {
            let receipt_url = format!("{}/jobs/{}/receipt", prover_endpoint.trim_end_matches('/'), job_id);
            let mut req = client.get(&receipt_url);
            if let Some(t) = prover_auth_token {
                req = req.bearer_auth(t);
            }
            let receipt_response = req.send().await?;

            if !receipt_response.status().is_success() {
                anyhow::bail!("receipt download failed: {}", receipt_response.status());
            }

            let receipt_bytes = receipt_response.bytes().await?;

            state
                .operator
                .fulfill_request_by_id(space, commitment_id, is_fold, &receipt_bytes)
                .await?;

            let _ = state.config.delete(job_key);
            Ok(true)
        }
        "failed" => {
            let err = job.error.unwrap_or_else(|| "unknown".to_string());
            tracing::error!("[{}] Proving job {} failed: {}", space, job_id, err);
            let _ = state.config.delete(job_key);
            // A chain run does not resubmit a proof the prover just failed.
            let _ = state
                .config
                .delete(&crate::routes::proving::reprove_key(&space.to_string()));
            anyhow::bail!("prover job failed: {}", err);
        }
        _ => Ok(false),
    }
}
