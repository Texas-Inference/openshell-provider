use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::Parser;
use ed25519_dalek::{SigningKey, VerifyingKey};
use openshell_confidential_middleware::attestation::{
    sign_bundle, AttestationBundle, AttestationPolicy,
};
use openshell_confidential_middleware::crypto::X25519HpkeSuite;
use openshell_confidential_middleware::proto::middleware::v1::http_hooks_server::HttpHooksServer;
use openshell_confidential_middleware::proto::middleware::v1::supervisor_middleware_server::SupervisorMiddlewareServer;
use openshell_confidential_middleware::service::{ConfidentialMiddleware, MAX_GRPC_MESSAGE_BYTES};
use tonic::transport::Server;

#[derive(Debug, Parser)]
#[command(
    name = "openshell-confidential-middleware",
    about = "OpenShell RFC 0009 Supervisor Middleware for RFC 9180 HPKE confidential inference"
)]
struct Cli {
    /// Loopback gRPC bind address.
    #[arg(long, default_value = "127.0.0.1:50051")]
    bind: SocketAddr,

    /// Path to a signed JSON AttestationBundle file.
    #[arg(long)]
    attestation_file: Option<PathBuf>,

    /// Base64-encoded 32-byte Ed25519 verifying key for attestation appraisal.
    #[arg(long)]
    trusted_verifying_key_b64: Option<String>,

    /// Allowed hardware measurement hex strings (repeatable).
    #[arg(long)]
    allowed_measurement: Vec<String>,

    /// Start with an ephemeral self-signed development bundle (for local testing only).
    #[arg(long, default_value_t = false)]
    dev_self_signed: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    if !cli.bind.ip().is_loopback() {
        return Err(format!("refusing non-loopback bind address {}", cli.bind).into());
    }

    let (policy, bundle) = if cli.dev_self_signed {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let (_, pk) = X25519HpkeSuite::generate_keypair();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let measurement = "deadbeef000000000000000000000000".to_string();
        let bundle = sign_bundle(
            &sk,
            "dev-self-signed",
            "dev-mock",
            &measurement,
            &pk,
            now,
            now + 3600,
        );
        let mut allowed = HashSet::new();
        allowed.insert(measurement);
        (
            AttestationPolicy {
                trusted_verifying_key: sk.verifying_key(),
                allowed_measurements: allowed,
                max_clock_skew_secs: 60,
            },
            bundle,
        )
    } else {
        let path = cli
            .attestation_file
            .ok_or("--attestation-file is required unless --dev-self-signed is set")?;
        let vk_b64 = cli
            .trusted_verifying_key_b64
            .ok_or("--trusted-verifying-key-b64 is required unless --dev-self-signed is set")?;
        if cli.allowed_measurement.is_empty() {
            return Err("at least one --allowed-measurement is required".into());
        }
        let vk_bytes = B64.decode(vk_b64)?;
        let vk_arr: [u8; 32] = vk_bytes
            .try_into()
            .map_err(|_| "trusted verifying key must be 32 bytes")?;
        let verifying_key = VerifyingKey::from_bytes(&vk_arr)?;
        let bundle: AttestationBundle = serde_json::from_slice(&std::fs::read(path)?)?;
        let allowed = cli
            .allowed_measurement
            .into_iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        (
            AttestationPolicy {
                trusted_verifying_key: verifying_key,
                allowed_measurements: allowed,
                max_clock_skew_secs: 60,
            },
            bundle,
        )
    };

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    policy
        .verify(&bundle, now)
        .map_err(|e| format!("startup attestation bundle failed policy verification: {e}"))?;

    let middleware = Arc::new(ConfidentialMiddleware::new(policy, bundle));
    eprintln!(
        "openshell-confidential-middleware listening on {} (RFC 0009 HttpHooks)",
        cli.bind
    );

    Server::builder()
        .add_service(
            SupervisorMiddlewareServer::new(Arc::clone(&middleware))
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
        .add_service(
            HttpHooksServer::new(middleware)
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
        )
        .serve(cli.bind)
        .await?;

    Ok(())
}
