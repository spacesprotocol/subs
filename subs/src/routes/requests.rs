//! Keyname request endpoints.

use axum::{
    extract::State,
    http::StatusCode,
    Json,
    response::Response,
};
use serde::{Deserialize, Serialize};
use subs_core::{AddResult, KeynameRequest};

use crate::state::AppState;
use super::json_error;

#[derive(Deserialize)]
pub struct AddRequestsBody {
    pub requests: Vec<KeynameRequest>,
}

/// POST /requests - Add keyname requests
pub async fn add_requests(
    State(state): State<AppState>,
    Json(body): Json<AddRequestsBody>,
) -> Result<Json<AddResult>, Response> {
    if body.requests.is_empty() {
        return Err(json_error(StatusCode::BAD_REQUEST, "no requests provided"));
    }

    state
        .operator
        .add_requests(body.requests)
        .await
        .map(Json)
        .map_err(|e| json_error(StatusCode::INTERNAL_SERVER_ERROR, e))
}

#[derive(Deserialize)]
pub struct GenerateRequestBody {
    #[serde(rename = "handle")]
    pub keyname: String,
    #[serde(default)]
    pub script_pubkey: Option<String>,
}

#[derive(Serialize)]
pub struct GenerateRequestResponse {
    pub request: KeynameRequest,
    /// Private key (WIF format) if generated, null if script_pubkey was provided
    pub private_key: Option<String>,
}

/// POST /requests/generate - Generate a new keyname request with optional keypair
pub async fn generate_request(
    Json(body): Json<GenerateRequestBody>,
) -> Result<Json<GenerateRequestResponse>, Response> {
    use bitcoin::key::Secp256k1;
    use bitcoin::secp256k1::rand;
    use bitcoin::script::Builder;
    use bitcoin::opcodes::all::OP_PUSHNUM_1;
    use bitcoin::{PrivateKey, Network};
    use spaces_protocol::sname::SName;

    let keyname: SName = body
        .keyname
        .parse()
        .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid keyname: {}", e)))?;

    let (script_pubkey, private_key) = if let Some(spk) = body.script_pubkey {
        (spk, None)
    } else {
        // Generate keypair with untweaked pubkey for signing
        let secp = Secp256k1::new();
        let (secret_key, public_key) = secp.generate_keypair(&mut rand::thread_rng());
        let (xonly, _parity) = public_key.x_only_public_key();

        let script = Builder::new()
            .push_opcode(OP_PUSHNUM_1)
            .push_slice(xonly.serialize())
            .into_script();
        let spk = hex::encode(script.as_bytes());

        let private_key = PrivateKey::new(secret_key, Network::Bitcoin);

        (spk, Some(private_key.to_wif()))
    };

    let request = KeynameRequest {
        keyname,
        script_pubkey,
        dev_private_key: private_key.clone(),
    };

    Ok(Json(GenerateRequestResponse {
        request,
        private_key,
    }))
}

#[derive(Deserialize)]
pub struct BulkGenerateBody {
    /// Space name (e.g. "@test10000")
    pub space: String,
    /// Number of keynames to generate and stage
    pub count: usize,
    /// Optional prefix for keynames (default: "h")
    #[serde(default = "default_prefix")]
    pub prefix: String,
}

fn default_prefix() -> String {
    "h".to_string()
}

#[derive(Serialize)]
pub struct BulkGenerateResponse {
    pub staged: usize,
}

/// POST /requests/bulk-generate - Generate and stage N keynames with random keys
pub async fn bulk_generate(
    State(state): State<AppState>,
    Json(body): Json<BulkGenerateBody>,
) -> Result<Json<BulkGenerateResponse>, Response> {
    use bitcoin::key::Secp256k1;
    use bitcoin::secp256k1::rand;
    use bitcoin::script::Builder;
    use bitcoin::opcodes::all::OP_PUSHNUM_1;
    use bitcoin::{PrivateKey, Network};

    if body.count == 0 {
        return Err(json_error(StatusCode::BAD_REQUEST, "count must be > 0"));
    }

    let secp = Secp256k1::new();
    let mut requests = Vec::with_capacity(body.count);

    for _ in 0..body.count {
        // Random rather than sequential from 0. Sequential names collide with
        // everything generated before them, and duplicates are skipped
        // silently, so asking for 100 against a space holding 100k keynames
        // used to stage nothing at all -- you had to ask for 100_100 to reach
        // fresh names. 64 bits of suffix makes a collision irrelevant here.
        let suffix: u64 = rand::random();
        let keyname_str = format!("{}{:016x}{}", body.prefix, suffix, body.space);
        let keyname: spaces_protocol::sname::SName = keyname_str
            .parse()
            .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid keyname {}: {}", keyname_str, e)))?;

        let (secret_key, public_key) = secp.generate_keypair(&mut rand::thread_rng());
        let (xonly, _parity) = public_key.x_only_public_key();

        let script = Builder::new()
            .push_opcode(OP_PUSHNUM_1)
            .push_slice(xonly.serialize())
            .into_script();
        let script_pubkey = hex::encode(script.as_bytes());

        let private_key = PrivateKey::new(secret_key, Network::Bitcoin);
        requests.push(KeynameRequest {
            keyname,
            script_pubkey,
            dev_private_key: Some(private_key.to_wif()),
        });
    }

    // Report what was actually added, not what was generated. These differ
    // whenever a name collides, and reporting the generated count made a
    // no-op bulk generate look like a success.
    let result = state
        .operator
        .add_requests(requests)
        .await
        .map_err(|e| json_error(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(BulkGenerateResponse {
        staged: result.total_added,
    }))
}
