# OpenShell RFC 0009 Confidential Inference Middleware

A Rust gRPC service implementing NVIDIA OpenShell's accepted **RFC 0009 Supervisor Middleware** (`HttpHooks.EvaluateHttpRequestHook` and `HttpHooks.EvaluateHttpResponseHook`, vendored from `ai-openshell/openshell` commit `2b9b5356`) for end-to-end encrypted inference over standard **IETF RFC 9180 HPKE**.

## How it works

1. **Fail-closed attestation appraisal (`PRE_CREDENTIALS`):** Before accepting a request body, `EvaluateHttpRequestHook` verifies a signed RATS/EAT-style attestation bundle (Ed25519 signature, validity window, measurement allowlist, and 32-byte HPKE recipient public key). Any failure returns `HttpDenial` with `reason_code: "attestation_failed"`.
2. **RFC 9180 HPKE request sealing:** The middleware generates a fresh 32-byte per-request response key, stores it in a bounded TTL session store keyed by OpenShell's `context.request_id`, and encrypts the request body with RFC 9180 HPKE (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`) binding method, path, and `request_id` as AAD. OpenShell injects `TEXAS_INFERENCE_API_KEY` after `PRE_CREDENTIALS`.
3. **Buffered and streaming response decryption (`PRE_RETURN`):** `EvaluateHttpResponseHook` consumes the per-request response key for `context.request_id` and decrypts either `WHOLE_BODY` JSON replies or `DUPLEX` streaming SSE frames (`ChaCha20Poly1305` with monotonic sequence numbers and an authenticated `is_final` flag). Tampered, reordered, or truncated frames trigger `block_delivery` (`decryption_failed`).

## Current status and standards boundary

- **Ready today:** Full RFC 0009 `SupervisorMiddleware` + `HttpHooks` gRPC implementation, RFC 9180 X25519 HPKE sealing, Ed25519-signed EAT-style attestation verification, and end-to-end gRPC integration tests.
- **API 1.0 integration (next):** The `KemSuite` trait boundary (`src/crypto.rs`) and `AttestationPolicy` (`src/attestation.rs`) are shaped to drop in CFRG X-Wing hybrid HPKE and live NVIDIA Blackwell B300 / Intel TDX quote verification when Texas Inference API 1.0 ships.
- **Limits:** Encryption protects prompt and response confidentiality in transit through gateways. It does not hide message sizes or timing.

## Build and test

```bash
# Run unit tests, end-to-end gRPC HttpHooks tests, and clippy
./checks/check-middleware

# Run locally with an ephemeral self-signed development bundle
cargo run --manifest-path middleware/Cargo.toml -- --dev-self-signed --bind 127.0.0.1:50051
```
