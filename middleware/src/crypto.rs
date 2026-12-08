//! IETF RFC 9180 HPKE request sealing and framed ChaCha20Poly1305 response streaming.

use std::fmt;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hpke::aead::ChaCha20Poly1305 as HpkeAead;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

pub const HPKE_CONTENT_TYPE: &str = "application/vnd.openshell.hpke+json";
pub const HPKE_SUITE_ID: &str = "hpke-x25519-hkdf-sha256-chacha20poly1305";
const HPKE_INFO: &[u8] = b"openshell-confidential-inference-v1";
const FRAME_HEADER_LEN: usize = 4 + 1 + 8;
const MAX_FRAME_CIPHERTEXT_LEN: usize = 4 * 1024 * 1024;
const MAX_BUFFER_BYTES: usize = FRAME_HEADER_LEN + MAX_FRAME_CIPHERTEXT_LEN + 64 * 1024;
const FLAG_FINAL: u8 = 0x01;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("HPKE operation failed: {0}")]
    Hpke(String),
    #[error("AEAD encryption or authentication failed")]
    Aead,
    #[error("invalid envelope or frame encoding: {0}")]
    Encoding(String),
    #[error("stream frame sequence mismatch (expected {expected}, got {got})")]
    SequenceMismatch { expected: u64, got: u64 },
    #[error("stream sequence counter overflow")]
    SequenceOverflow,
    #[error("stream received data after final frame")]
    TrailingDataAfterFinal,
    #[error("stream ended without final authenticated frame")]
    TruncatedStream,
    #[error("frame or buffer length exceeds limit ({0} bytes)")]
    FrameTooLarge(usize),
}

/// Wire JSON envelope carried in the encrypted HTTP request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedRequestEnvelope {
    pub version: u32,
    pub suite: String,
    pub enc_b64: String,
    pub ct_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct InnerRequestPayload {
    response_key_b64: String,
    body_b64: String,
}

impl fmt::Debug for InnerRequestPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InnerRequestPayload")
            .field("response_key_b64", &"<redacted>")
            .field("body_b64_len", &self.body_b64.len())
            .finish()
    }
}

/// Clean KEM suite boundary so CFRG X-Wing (RFC-11, 1216-byte pubkeys) can drop in beside X25519.
pub trait KemSuite: Send + Sync {
    fn suite_id(&self) -> &'static str;
    fn seal_request(
        &self,
        recipient_pubkey: &[u8],
        aad: &[u8],
        plaintext_body: &[u8],
    ) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CryptoError>;
    fn open_request(
        &self,
        recipient_privkey: &[u8],
        aad: &[u8],
        envelope_bytes: &[u8],
    ) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CryptoError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct X25519HpkeSuite;

impl X25519HpkeSuite {
    pub fn generate_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
        let mut rng = OsRng;
        let (sk, pk) = X25519HkdfSha256::gen_keypair(&mut rng);
        let sk_bytes: [u8; 32] = sk.to_bytes().as_slice().try_into().expect("x25519 sk len");
        let pk_bytes: [u8; 32] = pk.to_bytes().as_slice().try_into().expect("x25519 pk len");
        (Zeroizing::new(sk_bytes), pk_bytes)
    }
}

impl KemSuite for X25519HpkeSuite {
    fn suite_id(&self) -> &'static str {
        HPKE_SUITE_ID
    }

    fn seal_request(
        &self,
        recipient_pubkey: &[u8],
        aad: &[u8],
        plaintext_body: &[u8],
    ) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CryptoError> {
        if recipient_pubkey.len() != 32 {
            return Err(CryptoError::Encoding(format!(
                "X25519 recipient public key must be 32 bytes, got {}",
                recipient_pubkey.len()
            )));
        }
        let mut rng = OsRng;
        let mut response_key = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *response_key);

        let inner = InnerRequestPayload {
            response_key_b64: B64.encode(*response_key),
            body_b64: B64.encode(plaintext_body),
        };
        let inner_bytes = Zeroizing::new(
            serde_json::to_vec(&inner).map_err(|e| CryptoError::Encoding(e.to_string()))?,
        );

        let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(recipient_pubkey)
            .map_err(|e| CryptoError::Hpke(format!("{e:?}")))?;
        let (encapped_key, ct) =
            hpke::single_shot_seal::<HpkeAead, HkdfSha256, X25519HkdfSha256, _>(
                &OpModeS::Base,
                &pk,
                HPKE_INFO,
                &inner_bytes,
                aad,
                &mut rng,
            )
            .map_err(|e| CryptoError::Hpke(format!("{e:?}")))?;

        let envelope = EncryptedRequestEnvelope {
            version: 1,
            suite: self.suite_id().to_string(),
            enc_b64: B64.encode(encapped_key.to_bytes()),
            ct_b64: B64.encode(ct),
        };
        let wire =
            serde_json::to_vec(&envelope).map_err(|e| CryptoError::Encoding(e.to_string()))?;
        Ok((response_key, wire))
    }

    fn open_request(
        &self,
        recipient_privkey: &[u8],
        aad: &[u8],
        envelope_bytes: &[u8],
    ) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CryptoError> {
        if recipient_privkey.len() != 32 {
            return Err(CryptoError::Encoding(format!(
                "X25519 recipient private key must be 32 bytes, got {}",
                recipient_privkey.len()
            )));
        }
        let envelope: EncryptedRequestEnvelope = serde_json::from_slice(envelope_bytes)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        if envelope.version != 1 || envelope.suite != self.suite_id() {
            return Err(CryptoError::Encoding(format!(
                "unsupported envelope version={} suite={}",
                envelope.version, envelope.suite
            )));
        }

        let enc_bytes = B64
            .decode(&envelope.enc_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let ct_bytes = B64
            .decode(&envelope.ct_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;

        let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(recipient_privkey)
            .map_err(|e| CryptoError::Hpke(format!("{e:?}")))?;
        let encapped_key = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&enc_bytes)
            .map_err(|e| CryptoError::Hpke(format!("{e:?}")))?;

        let inner_bytes = Zeroizing::new(
            hpke::single_shot_open::<HpkeAead, HkdfSha256, X25519HkdfSha256>(
                &OpModeR::Base,
                &sk,
                &encapped_key,
                HPKE_INFO,
                &ct_bytes,
                aad,
            )
            .map_err(|e| CryptoError::Hpke(format!("{e:?}")))?,
        );

        let inner: InnerRequestPayload = serde_json::from_slice(&inner_bytes)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        let key_vec = Zeroizing::new(
            B64.decode(&inner.response_key_b64)
                .map_err(|e| CryptoError::Encoding(e.to_string()))?,
        );
        let response_key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Encoding("response key must be 32 bytes".into()))?;
        let body = B64
            .decode(&inner.body_b64)
            .map_err(|e| CryptoError::Encoding(e.to_string()))?;
        Ok((Zeroizing::new(response_key), body))
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn build_request_aad(method: &str, path: &str, request_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + method.len() + path.len() + request_id.len());
    out.extend_from_slice(b"req-v1");
    push_len_prefixed(&mut out, method.as_bytes());
    push_len_prefixed(&mut out, path.as_bytes());
    push_len_prefixed(&mut out, request_id.as_bytes());
    out
}

fn frame_nonce(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

fn frame_aad(request_id: &str, seq: u64, is_final: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + request_id.len());
    out.extend_from_slice(b"resp-v1");
    push_len_prefixed(&mut out, request_id.as_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.push(u8::from(is_final));
    out
}

/// Encrypts one or more response chunks into authenticated, ordered binary frames.
pub struct FrameStreamEncryptor {
    cipher: ChaCha20Poly1305,
    request_id: String,
    next_seq: u64,
    finished: bool,
}

impl FrameStreamEncryptor {
    pub fn new(key: &[u8; 32], request_id: impl Into<String>) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(Key::from_slice(key)),
            request_id: request_id.into(),
            next_seq: 0,
            finished: false,
        }
    }

    pub fn encrypt_frame(
        &mut self,
        plaintext: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, CryptoError> {
        if self.finished {
            return Err(CryptoError::TrailingDataAfterFinal);
        }
        let seq = self.next_seq;
        let nonce_bytes = frame_nonce(seq);
        let aad = frame_aad(&self.request_id, seq, is_final);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Aead)?;
        if ct.len() > MAX_FRAME_CIPHERTEXT_LEN {
            return Err(CryptoError::FrameTooLarge(ct.len()));
        }

        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + ct.len());
        frame.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        frame.push(if is_final { FLAG_FINAL } else { 0 });
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&ct);

        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(CryptoError::SequenceOverflow)?;
        if is_final {
            self.finished = true;
        }
        Ok(frame)
    }
}

/// Incrementally decrypts authenticated, ordered binary frames across arbitrary chunk boundaries.
pub struct FrameStreamDecryptor {
    cipher: ChaCha20Poly1305,
    request_id: String,
    expected_seq: u64,
    saw_final: bool,
    buf: Vec<u8>,
}

impl FrameStreamDecryptor {
    pub fn new(key: &[u8; 32], request_id: impl Into<String>) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(Key::from_slice(key)),
            request_id: request_id.into(),
            expected_seq: 0,
            saw_final: false,
            buf: Vec::new(),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, CryptoError> {
        if self.saw_final && !bytes.is_empty() {
            return Err(CryptoError::TrailingDataAfterFinal);
        }
        let new_len = self
            .buf
            .len()
            .checked_add(bytes.len())
            .ok_or(CryptoError::FrameTooLarge(usize::MAX))?;
        if new_len > MAX_BUFFER_BYTES {
            return Err(CryptoError::FrameTooLarge(new_len));
        }
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();

        while self.buf.len() >= FRAME_HEADER_LEN {
            if self.saw_final {
                return Err(CryptoError::TrailingDataAfterFinal);
            }
            let ct_len = u32::from_be_bytes(self.buf[0..4].try_into().unwrap()) as usize;
            if ct_len > MAX_FRAME_CIPHERTEXT_LEN {
                return Err(CryptoError::FrameTooLarge(ct_len));
            }
            if self.buf.len() < FRAME_HEADER_LEN + ct_len {
                break;
            }

            let flags = self.buf[4];
            if flags & !FLAG_FINAL != 0 {
                return Err(CryptoError::Encoding(format!("unknown frame flags: {flags}")));
            }
            let is_final = (flags & FLAG_FINAL) != 0;
            let wire_seq = u64::from_be_bytes(self.buf[5..13].try_into().unwrap());
            if wire_seq != self.expected_seq {
                return Err(CryptoError::SequenceMismatch {
                    expected: self.expected_seq,
                    got: wire_seq,
                });
            }

            // Always bind nonce and AAD to the local expected_seq, never untrusted wire_seq.
            let expected = self.expected_seq;
            let ct = &self.buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + ct_len];
            let nonce_bytes = frame_nonce(expected);
            let aad = frame_aad(&self.request_id, expected, is_final);
            let pt = self
                .cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload { msg: ct, aad: &aad },
                )
                .map_err(|_| CryptoError::Aead)?;

            self.buf.drain(0..FRAME_HEADER_LEN + ct_len);
            self.expected_seq = self
                .expected_seq
                .checked_add(1)
                .ok_or(CryptoError::SequenceOverflow)?;
            if is_final {
                self.saw_final = true;
            }
            out.push(pt);
        }

        if self.saw_final && !self.buf.is_empty() {
            return Err(CryptoError::TrailingDataAfterFinal);
        }
        Ok(out)
    }

    pub fn finish(&self) -> Result<(), CryptoError> {
        if !self.saw_final || !self.buf.is_empty() {
            return Err(CryptoError::TruncatedStream);
        }
        Ok(())
    }
}

pub fn encrypt_response_whole(
    key: &[u8; 32],
    request_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut enc = FrameStreamEncryptor::new(key, request_id);
    enc.encrypt_frame(plaintext, true)
}

pub fn decrypt_response_whole(
    key: &[u8; 32],
    request_id: &str,
    wire: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut dec = FrameStreamDecryptor::new(key, request_id);
    let chunks = dec.push(wire)?;
    dec.finish()?;
    Ok(chunks.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpke_round_trip_and_aad_binding() {
        let (sk, pk) = X25519HpkeSuite::generate_keypair();
        let suite = X25519HpkeSuite;
        let aad = build_request_aad("POST", "/v1/chat/completions", "req-1");
        let plaintext = br#"{"messages":[{"role":"user","content":"secret prompt"}]}"#;

        let (resp_key, wire) = suite.seal_request(&pk[..], &aad, plaintext).unwrap();
        assert!(!String::from_utf8_lossy(&wire).contains("secret prompt"));

        let (opened_key, opened_body) = suite.open_request(&sk[..], &aad, &wire).unwrap();
        assert_eq!(*opened_key, *resp_key);
        assert_eq!(opened_body, plaintext);

        let wrong_aad = build_request_aad("POST", "/v1/chat/completions", "req-2");
        assert!(suite.open_request(&sk[..], &wrong_aad, &wire).is_err());
    }

    #[test]
    fn tampered_hpke_and_response_ciphertext_fail() {
        let (sk, pk) = X25519HpkeSuite::generate_keypair();
        let suite = X25519HpkeSuite;
        let aad = build_request_aad("POST", "/v1/chat/completions", "req-tamper-unit");
        let (resp_key, wire) = suite.seal_request(&pk[..], &aad, b"{\"ok\":1}").unwrap();

        let mut env: EncryptedRequestEnvelope = serde_json::from_slice(&wire).unwrap();
        let mut ct = B64.decode(&env.ct_b64).unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x80;
        env.ct_b64 = B64.encode(ct);
        let tampered_wire = serde_json::to_vec(&env).unwrap();
        assert!(suite.open_request(&sk[..], &aad, &tampered_wire).is_err());

        let mut resp_wire =
            encrypt_response_whole(&resp_key, "req-tamper-unit", b"{\"reply\":\"hi\"}").unwrap();
        let rlast = resp_wire.len() - 1;
        resp_wire[rlast] ^= 0x01;
        assert!(decrypt_response_whole(&resp_key, "req-tamper-unit", &resp_wire).is_err());
    }

    #[test]
    fn trailing_data_and_oversized_frame_fail() {
        let key = [3u8; 32];
        let mut enc = FrameStreamEncryptor::new(&key, "req-bounds");
        let mut wire = enc.encrypt_frame(b"done", true).unwrap();
        wire.extend_from_slice(b"extra");

        let mut dec = FrameStreamDecryptor::new(&key, "req-bounds");
        assert!(matches!(
            dec.push(&wire),
            Err(CryptoError::TrailingDataAfterFinal)
        ));

        let mut dec_big = FrameStreamDecryptor::new(&key, "req-bounds");
        let mut fake_hdr = Vec::new();
        fake_hdr.extend_from_slice(&((MAX_FRAME_CIPHERTEXT_LEN as u32) + 1).to_be_bytes());
        fake_hdr.push(FLAG_FINAL);
        fake_hdr.extend_from_slice(&0u64.to_be_bytes());
        assert!(matches!(
            dec_big.push(&fake_hdr),
            Err(CryptoError::FrameTooLarge(_))
        ));
    }

    #[test]
    fn streaming_frames_handle_split_chunks_and_reject_reordering() {
        let key = [9u8; 32];
        let mut enc = FrameStreamEncryptor::new(&key, "req-stream");
        let f0 = enc.encrypt_frame(b"data: hello\n\n", false).unwrap();
        let f1 = enc.encrypt_frame(b"data: [DONE]\n\n", true).unwrap();

        let mut combined = Vec::new();
        combined.extend_from_slice(&f0);
        combined.extend_from_slice(&f1);

        // Feed 3 bytes at a time to test arbitrary chunk boundary reassembly.
        let mut dec = FrameStreamDecryptor::new(&key, "req-stream");
        let mut recovered = Vec::new();
        for slice in combined.chunks(3) {
            for pt in dec.push(slice).unwrap() {
                recovered.extend_from_slice(&pt);
            }
        }
        dec.finish().unwrap();
        assert_eq!(recovered, b"data: hello\n\ndata: [DONE]\n\n");

        // Reordered frames must fail.
        let mut reordered = FrameStreamDecryptor::new(&key, "req-stream");
        assert!(reordered.push(&f1).is_err());

        // Truncated stream (missing final frame) must fail on finish().
        let mut truncated = FrameStreamDecryptor::new(&key, "req-stream");
        truncated.push(&f0).unwrap();
        assert!(truncated.finish().is_err());
    }
}
