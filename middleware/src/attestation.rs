//! RATS/EAT-style signed attestation bundle verification (fail-closed).

use std::collections::HashSet;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical signed attestation bundle advertising a confidential inference
/// worker's measurement and HPKE recipient public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationBundle {
    pub issuer: String,
    pub hardware_class: String,
    pub measurement_hex: String,
    pub hpke_pubkey_b64: String,
    pub iat_unix: u64,
    pub exp_unix: u64,
    pub signature_b64: String,
}

/// Policy used by the middleware to appraise an `AttestationBundle`.
#[derive(Debug, Clone)]
pub struct AttestationPolicy {
    pub trusted_verifying_key: VerifyingKey,
    pub allowed_measurements: HashSet<String>,
    pub max_clock_skew_secs: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AttestationError {
    #[error("attestation bundle expired (exp={exp_unix}, now={now_unix})")]
    Expired { exp_unix: u64, now_unix: u64 },
    #[error("attestation bundle issued in the future (iat={iat_unix}, now={now_unix})")]
    NotYetValid { iat_unix: u64, now_unix: u64 },
    #[error("untrusted hardware measurement: {0}")]
    UntrustedMeasurement(String),
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("attestation signature verification failed")]
    BadSignature,
    #[error("invalid HPKE public key encoding or length")]
    InvalidPublicKey,
}

fn canonical_payload(bundle: &AttestationBundle) -> Vec<u8> {
    format!(
        "openshell-eat-v1\nissuer={}\nhardware_class={}\nmeasurement_hex={}\nhpke_pubkey_b64={}\niat_unix={}\nexp_unix={}\n",
        bundle.issuer,
        bundle.hardware_class,
        bundle.measurement_hex.to_ascii_lowercase(),
        bundle.hpke_pubkey_b64,
        bundle.iat_unix,
        bundle.exp_unix,
    )
    .into_bytes()
}

/// Sign an attestation bundle with an Ed25519 signing key.
pub fn sign_bundle(
    signing_key: &SigningKey,
    issuer: impl Into<String>,
    hardware_class: impl Into<String>,
    measurement_hex: impl Into<String>,
    hpke_pubkey: &[u8; 32],
    iat_unix: u64,
    exp_unix: u64,
) -> AttestationBundle {
    let mut bundle = AttestationBundle {
        issuer: issuer.into(),
        hardware_class: hardware_class.into(),
        measurement_hex: measurement_hex.into().to_ascii_lowercase(),
        hpke_pubkey_b64: B64.encode(hpke_pubkey),
        iat_unix,
        exp_unix,
        signature_b64: String::new(),
    };
    let payload = canonical_payload(&bundle);
    let sig = signing_key.sign(&payload);
    bundle.signature_b64 = B64.encode(sig.to_bytes());
    bundle
}

impl AttestationPolicy {
    /// Fail-closed verification of signature, time bounds, measurement
    /// allowlist, and 32-byte HPKE recipient public key.
    pub fn verify(
        &self,
        bundle: &AttestationBundle,
        now_unix: u64,
    ) -> Result<[u8; 32], AttestationError> {
        let sig_bytes = B64
            .decode(&bundle.signature_b64)
            .map_err(|_| AttestationError::InvalidSignatureEncoding)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| AttestationError::InvalidSignatureEncoding)?;
        let signature = Signature::from_bytes(&sig_arr);
        let payload = canonical_payload(bundle);
        self.trusted_verifying_key
            .verify(&payload, &signature)
            .map_err(|_| AttestationError::BadSignature)?;

        if now_unix >= bundle.exp_unix {
            return Err(AttestationError::Expired {
                exp_unix: bundle.exp_unix,
                now_unix,
            });
        }
        if bundle.iat_unix > now_unix.saturating_add(self.max_clock_skew_secs) {
            return Err(AttestationError::NotYetValid {
                iat_unix: bundle.iat_unix,
                now_unix,
            });
        }

        let norm_measurement = bundle.measurement_hex.to_ascii_lowercase();
        if !self.allowed_measurements.contains(&norm_measurement) {
            return Err(AttestationError::UntrustedMeasurement(norm_measurement));
        }

        let pk_bytes = B64
            .decode(&bundle.hpke_pubkey_b64)
            .map_err(|_| AttestationError::InvalidPublicKey)?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| AttestationError::InvalidPublicKey)?;
        Ok(pk_arr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy_and_key() -> (SigningKey, AttestationPolicy) {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut allowed = HashSet::new();
        allowed.insert("deadbeef01234567".to_string());
        let policy = AttestationPolicy {
            trusted_verifying_key: sk.verifying_key(),
            allowed_measurements: allowed,
            max_clock_skew_secs: 60,
        };
        (sk, policy)
    }

    #[test]
    fn valid_bundle_verifies() {
        let (sk, policy) = test_policy_and_key();
        let pk = [42u8; 32];
        let bundle = sign_bundle(
            &sk,
            "nvidia-nras-mock",
            "nvidia-b300-cc",
            "deadbeef01234567",
            &pk,
            1_000,
            2_000,
        );
        assert_eq!(policy.verify(&bundle, 1_500).unwrap(), pk);
    }

    #[test]
    fn expired_bundle_fails() {
        let (sk, policy) = test_policy_and_key();
        let bundle = sign_bundle(
            &sk,
            "nvidia-nras-mock",
            "nvidia-b300-cc",
            "deadbeef01234567",
            &[1u8; 32],
            1_000,
            1_500,
        );
        assert_eq!(
            policy.verify(&bundle, 1_500),
            Err(AttestationError::Expired {
                exp_unix: 1_500,
                now_unix: 1_500
            })
        );
    }

    #[test]
    fn tampered_measurement_fails_signature() {
        let (sk, policy) = test_policy_and_key();
        let mut bundle = sign_bundle(
            &sk,
            "nvidia-nras-mock",
            "nvidia-b300-cc",
            "deadbeef01234567",
            &[1u8; 32],
            1_000,
            2_000,
        );
        bundle.measurement_hex = "0000000000000000".to_string();
        assert_eq!(policy.verify(&bundle, 1_500), Err(AttestationError::BadSignature));
    }

    #[test]
    fn untrusted_measurement_fails() {
        let (sk, policy) = test_policy_and_key();
        let bundle = sign_bundle(
            &sk,
            "nvidia-nras-mock",
            "nvidia-b300-cc",
            "cafebabe99999999",
            &[1u8; 32],
            1_000,
            2_000,
        );
        assert_eq!(
            policy.verify(&bundle, 1_500),
            Err(AttestationError::UntrustedMeasurement(
                "cafebabe99999999".to_string()
            ))
        );
    }
}
