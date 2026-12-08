//! RATS/EAT-style signed attestation bundle verification (fail-closed).

use std::collections::HashSet;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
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
    #[error("attestation field '{0}' is empty or contains invalid characters")]
    InvalidField(&'static str),
    #[error("attestation bundle validity window is invalid (iat={iat_unix}, exp={exp_unix})")]
    InvalidValidityWindow { iat_unix: u64, exp_unix: u64 },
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

fn push_len_prefixed(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

fn canonical_payload(bundle: &AttestationBundle) -> Vec<u8> {
    let norm_measurement = bundle.measurement_hex.to_ascii_lowercase();
    let mut out = Vec::with_capacity(
        64 + bundle.issuer.len()
            + bundle.hardware_class.len()
            + norm_measurement.len()
            + bundle.hpke_pubkey_b64.len(),
    );
    out.extend_from_slice(b"openshell-eat-v1");
    push_len_prefixed(&mut out, bundle.issuer.as_bytes());
    push_len_prefixed(&mut out, bundle.hardware_class.as_bytes());
    push_len_prefixed(&mut out, norm_measurement.as_bytes());
    push_len_prefixed(&mut out, bundle.hpke_pubkey_b64.as_bytes());
    out.extend_from_slice(&bundle.iat_unix.to_be_bytes());
    out.extend_from_slice(&bundle.exp_unix.to_be_bytes());
    out
}

fn validate_label(field: &'static str, value: &str) -> Result<(), AttestationError> {
    if value.is_empty() || value.chars().any(|c| c.is_control()) {
        return Err(AttestationError::InvalidField(field));
    }
    Ok(())
}

fn validate_measurement_hex(value: &str) -> Result<String, AttestationError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AttestationError::InvalidField("measurement_hex"));
    }
    Ok(value.to_ascii_lowercase())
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
    /// Fail-closed verification of field syntax, strict Ed25519 signature, time bounds,
    /// measurement allowlist, and HPKE recipient public key bytes.
    pub fn verify(
        &self,
        bundle: &AttestationBundle,
        now_unix: u64,
    ) -> Result<Vec<u8>, AttestationError> {
        validate_label("issuer", &bundle.issuer)?;
        validate_label("hardware_class", &bundle.hardware_class)?;
        let norm_measurement = validate_measurement_hex(&bundle.measurement_hex)?;

        if bundle.iat_unix >= bundle.exp_unix {
            return Err(AttestationError::InvalidValidityWindow {
                iat_unix: bundle.iat_unix,
                exp_unix: bundle.exp_unix,
            });
        }

        let sig_bytes = B64
            .decode(&bundle.signature_b64)
            .map_err(|_| AttestationError::InvalidSignatureEncoding)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| AttestationError::InvalidSignatureEncoding)?;
        let signature = Signature::from_bytes(&sig_arr);
        let payload = canonical_payload(bundle);
        self.trusted_verifying_key
            .verify_strict(&payload, &signature)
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

        let allowed = self
            .allowed_measurements
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&norm_measurement));
        if !allowed {
            return Err(AttestationError::UntrustedMeasurement(norm_measurement));
        }

        let pk_bytes = B64
            .decode(&bundle.hpke_pubkey_b64)
            .map_err(|_| AttestationError::InvalidPublicKey)?;
        if pk_bytes.is_empty() {
            return Err(AttestationError::InvalidPublicKey);
        }
        Ok(pk_bytes)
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
        assert_eq!(policy.verify(&bundle, 1_500).unwrap(), pk.to_vec());
    }

    #[test]
    fn not_yet_valid_and_malformed_signature_fail() {
        let (sk, policy) = test_policy_and_key();
        let future = sign_bundle(
            &sk,
            "nvidia-nras-mock",
            "nvidia-b300-cc",
            "deadbeef01234567",
            &[1u8; 32],
            2_000,
            3_000,
        );
        assert_eq!(
            policy.verify(&future, 1_500),
            Err(AttestationError::NotYetValid {
                iat_unix: 2_000,
                now_unix: 1_500
            })
        );

        let mut bad_sig = sign_bundle(
            &sk,
            "nvidia-nras-mock",
            "nvidia-b300-cc",
            "deadbeef01234567",
            &[1u8; 32],
            1_000,
            2_000,
        );
        bad_sig.signature_b64 = "not-base64!!!".to_string();
        assert_eq!(
            policy.verify(&bad_sig, 1_500),
            Err(AttestationError::InvalidSignatureEncoding)
        );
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

    #[test]
    fn newline_injection_and_non_hex_measurement_fail() {
        let (sk, policy) = test_policy_and_key();
        let injected = sign_bundle(
            &sk,
            "nvidia\nhardware_class=fake",
            "nvidia-b300-cc",
            "deadbeef01234567",
            &[1u8; 32],
            1_000,
            2_000,
        );
        assert_eq!(
            policy.verify(&injected, 1_500),
            Err(AttestationError::InvalidField("issuer"))
        );

        let bad_hex = sign_bundle(
            &sk,
            "nvidia-nras-mock",
            "nvidia-b300-cc",
            "not-valid-hex!",
            &[1u8; 32],
            1_000,
            2_000,
        );
        assert_eq!(
            policy.verify(&bad_hex, 1_500),
            Err(AttestationError::InvalidField("measurement_hex"))
        );
    }
}
