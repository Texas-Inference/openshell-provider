//! End-to-end gRPC integration tests for the OpenShell RFC 0009 confidential inference middleware.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use openshell_confidential_middleware::attestation::{sign_bundle, AttestationPolicy};
use openshell_confidential_middleware::crypto::{
    build_request_aad, encrypt_response_whole, FrameStreamEncryptor, KemSuite, X25519HpkeSuite,
    HPKE_CONTENT_TYPE,
};
use openshell_confidential_middleware::proto::extension::v1::{PeerMetadata, ProtocolVersion};
use openshell_confidential_middleware::proto::middleware::v1::header_mutation::Operation as HeaderOp;
use openshell_confidential_middleware::proto::middleware::v1::http_hooks_client::HttpHooksClient;
use openshell_confidential_middleware::proto::middleware::v1::http_hooks_server::HttpHooksServer;
use openshell_confidential_middleware::proto::middleware::v1::http_request_hook_event::Event as ReqEvent;
use openshell_confidential_middleware::proto::middleware::v1::http_request_hook_result::Result as ReqResult;
use openshell_confidential_middleware::proto::middleware::v1::http_response_hook_event::Event as RespEvent;
use openshell_confidential_middleware::proto::middleware::v1::http_response_hook_result::Result as RespResult;
use openshell_confidential_middleware::proto::middleware::v1::http_whole_body_result::Body as WholeBodyDecision;
use openshell_confidential_middleware::proto::middleware::v1::supervisor_middleware_client::SupervisorMiddlewareClient;
use openshell_confidential_middleware::proto::middleware::v1::supervisor_middleware_server::SupervisorMiddlewareServer;
use openshell_confidential_middleware::proto::middleware::v1::{
    HttpBegin, HttpBodyLimits, HttpBodyMode, HttpHeader, HttpInputChunk, HttpInputEnd,
    HttpRequestHookEvent, HttpRequestHookPreflight, HttpRequestPreflightHead, HttpRequestTarget,
    HttpResponseHookEvent, HttpResponseHookPreflight, HttpResponsePreflightHead, HttpWholeBody,
    MiddlewareDescribeRequest, RequestContext, SupervisorMiddlewarePhase, ValidateConfigRequest,
};
use openshell_confidential_middleware::service::{
    ConfidentialMiddleware, HTTP_HOOKS_CAPABILITY, INNER_CONTENT_TYPE_HEADER,
    MAX_GRPC_MESSAGE_BYTES,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_stream::StreamExt;
use tonic::transport::Server;

struct TestHarness {
    addr: SocketAddr,
    middleware: Arc<ConfidentialMiddleware>,
    worker_hpke_sk: [u8; 32],
    worker_hpke_pk: [u8; 32],
    attest_sk: SigningKey,
}

async fn spawn_harness() -> TestHarness {
    let attest_sk = SigningKey::from_bytes(&[11u8; 32]);
    let (worker_hpke_sk, worker_hpke_pk) = X25519HpkeSuite::generate_keypair();
    let measurement = "aabbccdd11223344".to_string();
    let bundle = sign_bundle(
        &attest_sk,
        "nvidia-nras-mock",
        "nvidia-b300-cc",
        &measurement,
        &worker_hpke_pk,
        1_000,
        2_000,
    );
    let mut allowed = HashSet::new();
    allowed.insert(measurement);
    let policy = AttestationPolicy {
        trusted_verifying_key: attest_sk.verifying_key(),
        allowed_measurements: allowed,
        max_clock_skew_secs: 60,
    };
    let middleware = Arc::new(
        ConfidentialMiddleware::new(policy, bundle).with_clock(Arc::new(|| 1_500)),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mw_for_server = Arc::clone(&middleware);
    tokio::spawn(async move {
        Server::builder()
            .add_service(
                SupervisorMiddlewareServer::new(Arc::clone(&mw_for_server))
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .add_service(
                HttpHooksServer::new(mw_for_server)
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
            )
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });

    TestHarness {
        addr,
        middleware,
        worker_hpke_sk,
        worker_hpke_pk,
        attest_sk,
    }
}

fn req_preflight(request_id: &str) -> HttpRequestHookEvent {
    HttpRequestHookEvent {
        event: Some(ReqEvent::Preflight(HttpRequestHookPreflight {
            request: Some(HttpRequestPreflightHead {
                target: Some(HttpRequestTarget {
                    scheme: "https".into(),
                    host: "api.texasinference.ai".into(),
                    port: 443,
                    method: "POST".into(),
                    path: "/v1/chat/completions".into(),
                    query: String::new(),
                }),
                headers: vec![HttpHeader {
                    name: "content-type".into(),
                    value: "application/json".into(),
                }],
            }),
            phase: SupervisorMiddlewarePhase::PreCredentials as i32,
            context: Some(RequestContext {
                request_id: request_id.into(),
                sandbox_id: "sbx-1".into(),
                ..Default::default()
            }),
            middleware_name: "confidential-inference".into(),
            config: None,
            permitted_body_modes: vec![HttpBodyMode::WholeBody as i32],
            unavailable_body_modes: Vec::new(),
            limits: Some(HttpBodyLimits {
                max_chunk_bytes: 64 * 1024,
                max_whole_body_bytes: 4 * 1024 * 1024,
                max_output_body_bytes: None,
                ..Default::default()
            }),
            declared_body_bytes: None,
        })),
    }
}

#[tokio::test]
async fn describe_advertises_http_hooks_and_rejects_legacy_gateway() {
    let h = spawn_harness().await;
    let endpoint = format!("http://{}", h.addr);
    let mut client = SupervisorMiddlewareClient::connect(endpoint).await.unwrap();

    let ok_manifest = client
        .describe(MiddlewareDescribeRequest {
            gateway: Some(PeerMetadata {
                protocol_version: Some(ProtocolVersion { major: 1, minor: 0 }),
                implementation_name: "openshell-gateway".into(),
                implementation_version: "0.1.11".into(),
                supported_capabilities: vec![HTTP_HOOKS_CAPABILITY.into()],
                required_capabilities: Vec::new(),
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ok_manifest.bindings.len(), 2);
    assert!(ok_manifest
        .extension
        .unwrap()
        .required_capabilities
        .contains(&HTTP_HOOKS_CAPABILITY.to_string()));

    let err = client
        .describe(MiddlewareDescribeRequest {
            gateway: Some(PeerMetadata {
                protocol_version: Some(ProtocolVersion { major: 1, minor: 0 }),
                implementation_name: "legacy-gateway".into(),
                implementation_version: "0.0.1".into(),
                supported_capabilities: Vec::new(),
                required_capabilities: Vec::new(),
            }),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition);

    let bad_cfg = client
        .validate_config(ValidateConfigRequest {
            middleware_name: "confidential-inference".into(),
            config: Some(prost_types::Struct {
                fields: [(
                    "unsupported_key".to_string(),
                    prost_types::Value {
                        kind: Some(prost_types::value::Kind::BoolValue(true)),
                    },
                )]
                .into_iter()
                .collect(),
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!bad_cfg.valid);
}

#[tokio::test]
async fn e2e_whole_body_request_and_response_roundtrip() {
    let h = spawn_harness().await;
    let endpoint = format!("http://{}", h.addr);
    let mut hooks = HttpHooksClient::connect(endpoint).await.unwrap();

    // 1. Drive EvaluateHttpRequestHook (PRE_CREDENTIALS).
    let (req_tx, req_rx) = mpsc::channel(4);
    let mut req_stream = hooks
        .evaluate_http_request_hook(ReceiverStream::new(req_rx))
        .await
        .unwrap()
        .into_inner();

    let plaintext_prompt = br#"{"messages":[{"role":"user","content":"top secret prompt"}]}"#;
    req_tx.send(req_preflight("req-whole-1")).await.unwrap();
    let preflight_reply = req_stream.next().await.unwrap().unwrap();
    assert!(matches!(
        preflight_reply.result,
        Some(ReqResult::PreflightResult(_))
    ));

    req_tx
        .send(HttpRequestHookEvent {
            event: Some(ReqEvent::Begin(HttpBegin::default())),
        })
        .await
        .unwrap();
    req_tx
        .send(HttpRequestHookEvent {
            event: Some(ReqEvent::WholeBody(HttpWholeBody {
                data: plaintext_prompt.to_vec(),
                trailers: Vec::new(),
            })),
        })
        .await
        .unwrap();
    drop(req_tx);

    let body_reply = req_stream.next().await.unwrap().unwrap();
    let sealed = match body_reply.result {
        Some(ReqResult::WholeBodyResult(res)) => {
            let has_hpke_ct = res.header_mutations.iter().any(|m| {
                matches!(
                    &m.operation,
                    Some(HeaderOp::Write(w))
                        if w.name == "content-type" && w.value == HPKE_CONTENT_TYPE
                )
            });
            assert!(has_hpke_ct);
            match res.body {
                Some(WholeBodyDecision::Replacement(bytes)) => bytes,
                other => panic!("expected replacement body, got {other:?}"),
            }
        }
        other => panic!("expected WholeBodyResult, got {other:?}"),
    };
    assert!(!String::from_utf8_lossy(&sealed).contains("top secret prompt"));

    // 2. Mock attested HPKE worker opens request and encrypts JSON response.
    let aad = build_request_aad("POST", "/v1/chat/completions", "req-whole-1");
    let (resp_key, opened_body) = X25519HpkeSuite
        .open_request(&h.worker_hpke_sk, &aad, &sealed)
        .unwrap();
    assert_eq!(opened_body, plaintext_prompt);

    let plaintext_reply = br#"{"choices":[{"message":{"content":"confidential reply"}}]}"#;
    let encrypted_reply = encrypt_response_whole(&resp_key, "req-whole-1", plaintext_reply).unwrap();

    // 3. Drive EvaluateHttpResponseHook (PRE_RETURN, WHOLE_BODY).
    let (resp_tx, resp_rx) = mpsc::channel(4);
    let mut resp_stream = hooks
        .evaluate_http_response_hook(ReceiverStream::new(resp_rx))
        .await
        .unwrap()
        .into_inner();

    resp_tx
        .send(HttpResponseHookEvent {
            event: Some(RespEvent::Preflight(HttpResponseHookPreflight {
                response: Some(HttpResponsePreflightHead {
                    status_code: 200,
                    headers: vec![HttpHeader {
                        name: INNER_CONTENT_TYPE_HEADER.into(),
                        value: "application/json".into(),
                    }],
                    ..Default::default()
                }),
                phase: SupervisorMiddlewarePhase::PreReturn as i32,
                context: Some(RequestContext {
                    request_id: "req-whole-1".into(),
                    sandbox_id: "sbx-1".into(),
                    ..Default::default()
                }),
                permitted_body_modes: vec![HttpBodyMode::WholeBody as i32],
                ..Default::default()
            })),
        })
        .await
        .unwrap();

    let resp_preflight = resp_stream.next().await.unwrap().unwrap();
    assert!(matches!(
        resp_preflight.result,
        Some(RespResult::PreflightResult(_))
    ));

    resp_tx
        .send(HttpResponseHookEvent {
            event: Some(RespEvent::Begin(HttpBegin::default())),
        })
        .await
        .unwrap();
    resp_tx
        .send(HttpResponseHookEvent {
            event: Some(RespEvent::WholeBody(HttpWholeBody {
                data: encrypted_reply,
                trailers: Vec::new(),
            })),
        })
        .await
        .unwrap();
    drop(resp_tx);

    let decrypted_reply = resp_stream.next().await.unwrap().unwrap();
    match decrypted_reply.result {
        Some(RespResult::WholeBodyResult(res)) => match res.body {
            Some(WholeBodyDecision::Replacement(bytes)) => assert_eq!(bytes, plaintext_reply),
            other => panic!("expected replacement, got {other:?}"),
        },
        other => panic!("expected WholeBodyResult, got {other:?}"),
    }
}

#[tokio::test]
async fn e2e_duplex_streaming_sse_decryption() {
    let h = spawn_harness().await;
    let endpoint = format!("http://{}", h.addr);
    let mut hooks = HttpHooksClient::connect(endpoint).await.unwrap();

    // Seal request to establish session key for req-sse-1.
    let (req_tx, req_rx) = mpsc::channel(4);
    let mut req_stream = hooks
        .evaluate_http_request_hook(ReceiverStream::new(req_rx))
        .await
        .unwrap()
        .into_inner();
    req_tx.send(req_preflight("req-sse-1")).await.unwrap();
    let _ = req_stream.next().await.unwrap().unwrap();
    req_tx
        .send(HttpRequestHookEvent {
            event: Some(ReqEvent::WholeBody(HttpWholeBody {
                data: br#"{"stream":true}"#.to_vec(),
                trailers: Vec::new(),
            })),
        })
        .await
        .unwrap();
    drop(req_tx);
    let sealed = match req_stream.next().await.unwrap().unwrap().result {
        Some(ReqResult::WholeBodyResult(res)) => match res.body {
            Some(WholeBodyDecision::Replacement(b)) => b,
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };

    let aad = build_request_aad("POST", "/v1/chat/completions", "req-sse-1");
    let (resp_key, _) = X25519HpkeSuite
        .open_request(&h.worker_hpke_sk, &aad, &sealed)
        .unwrap();

    let mut enc = FrameStreamEncryptor::new(&resp_key, "req-sse-1");
    let mut wire = Vec::new();
    wire.extend_from_slice(&enc.encrypt_frame(b"data: {\"delta\":\"Hello\"}\n\n", false).unwrap());
    wire.extend_from_slice(&enc.encrypt_frame(b"data: {\"delta\":\" world\"}\n\n", false).unwrap());
    wire.extend_from_slice(&enc.encrypt_frame(b"data: [DONE]\n\n", true).unwrap());

    // Drive DUPLEX response hook with small 7-byte transport chunks.
    let (resp_tx, resp_rx) = mpsc::channel(32);
    let mut resp_stream = hooks
        .evaluate_http_response_hook(ReceiverStream::new(resp_rx))
        .await
        .unwrap()
        .into_inner();

    resp_tx
        .send(HttpResponseHookEvent {
            event: Some(RespEvent::Preflight(HttpResponseHookPreflight {
                response: Some(HttpResponsePreflightHead {
                    status_code: 200,
                    headers: vec![HttpHeader {
                        name: INNER_CONTENT_TYPE_HEADER.into(),
                        value: "text/event-stream".into(),
                    }],
                    ..Default::default()
                }),
                phase: SupervisorMiddlewarePhase::PreReturn as i32,
                context: Some(RequestContext {
                    request_id: "req-sse-1".into(),
                    sandbox_id: "sbx-1".into(),
                    ..Default::default()
                }),
                permitted_body_modes: vec![HttpBodyMode::Duplex as i32],
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = resp_stream.next().await.unwrap().unwrap();

    for piece in wire.chunks(7) {
        resp_tx
            .send(HttpResponseHookEvent {
                event: Some(RespEvent::InputChunk(HttpInputChunk {
                    data: piece.to_vec(),
                })),
            })
            .await
            .unwrap();
    }
    resp_tx
        .send(HttpResponseHookEvent {
            event: Some(RespEvent::InputEnd(HttpInputEnd::default())),
        })
        .await
        .unwrap();
    drop(resp_tx);

    let mut saw_start = false;
    let mut saw_finish = false;
    let mut recovered = Vec::new();
    while let Some(item) = resp_stream.next().await {
        match item.unwrap().result {
            Some(RespResult::OutputStart(start)) => {
                saw_start = true;
                assert!(start.header_mutations.iter().any(|m| {
                    matches!(
                        &m.operation,
                        Some(HeaderOp::Write(w))
                            if w.name == "content-type" && w.value == "text/event-stream"
                    )
                }));
            }
            Some(RespResult::OutputChunk(chunk)) => recovered.extend_from_slice(&chunk.data),
            Some(RespResult::Finish(_)) => saw_finish = true,
            other => panic!("unexpected duplex event: {other:?}"),
        }
    }
    assert!(saw_start && saw_finish);
    assert_eq!(
        recovered,
        b"data: {\"delta\":\"Hello\"}\n\ndata: {\"delta\":\" world\"}\n\ndata: [DONE]\n\n"
    );
}

#[tokio::test]
async fn e2e_fail_closed_on_expired_attestation_and_tampered_response() {
    let h = spawn_harness().await;
    let endpoint = format!("http://{}", h.addr);
    let mut hooks = HttpHooksClient::connect(endpoint).await.unwrap();

    // 1. Replace attestation with an expired bundle -> request hook must deny fail-closed.
    let expired = sign_bundle(
        &h.attest_sk,
        "nvidia-nras-mock",
        "nvidia-b300-cc",
        "aabbccdd11223344",
        &h.worker_hpke_pk,
        500,
        1_000,
    );
    h.middleware.update_bundle(expired);

    let (req_tx, req_rx) = mpsc::channel(2);
    let mut req_stream = hooks
        .evaluate_http_request_hook(ReceiverStream::new(req_rx))
        .await
        .unwrap()
        .into_inner();
    req_tx.send(req_preflight("req-expired")).await.unwrap();
    drop(req_tx);

    let deny_reply = req_stream.next().await.unwrap().unwrap();
    match deny_reply.result {
        Some(ReqResult::Deny(denial)) => {
            assert_eq!(
                denial.diagnostics.unwrap().reason_code,
                "attestation_failed"
            );
        }
        other => panic!("expected Deny(attestation_failed), got {other:?}"),
    }

    // 2. Restore valid bundle, seal request, then tamper response ciphertext -> must block_delivery.
    let valid = sign_bundle(
        &h.attest_sk,
        "nvidia-nras-mock",
        "nvidia-b300-cc",
        "aabbccdd11223344",
        &h.worker_hpke_pk,
        1_000,
        2_000,
    );
    h.middleware.update_bundle(valid);

    let (req_tx, req_rx) = mpsc::channel(4);
    let mut req_stream = hooks
        .evaluate_http_request_hook(ReceiverStream::new(req_rx))
        .await
        .unwrap()
        .into_inner();
    req_tx.send(req_preflight("req-tamper")).await.unwrap();
    let _ = req_stream.next().await.unwrap().unwrap();
    req_tx
        .send(HttpRequestHookEvent {
            event: Some(ReqEvent::WholeBody(HttpWholeBody {
                data: b"{\"messages\":[]}".to_vec(),
                trailers: Vec::new(),
            })),
        })
        .await
        .unwrap();
    drop(req_tx);
    let sealed = match req_stream.next().await.unwrap().unwrap().result {
        Some(ReqResult::WholeBodyResult(res)) => match res.body {
            Some(WholeBodyDecision::Replacement(b)) => b,
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };
    let aad = build_request_aad("POST", "/v1/chat/completions", "req-tamper");
    let (resp_key, _) = X25519HpkeSuite
        .open_request(&h.worker_hpke_sk, &aad, &sealed)
        .unwrap();
    let mut encrypted = encrypt_response_whole(&resp_key, "req-tamper", b"{\"ok\":true}").unwrap();
    let last = encrypted.len() - 1;
    encrypted[last] ^= 0x01;

    let (resp_tx, resp_rx) = mpsc::channel(4);
    let mut resp_stream = hooks
        .evaluate_http_response_hook(ReceiverStream::new(resp_rx))
        .await
        .unwrap()
        .into_inner();
    resp_tx
        .send(HttpResponseHookEvent {
            event: Some(RespEvent::Preflight(HttpResponseHookPreflight {
                response: Some(HttpResponsePreflightHead {
                    status_code: 200,
                    ..Default::default()
                }),
                phase: SupervisorMiddlewarePhase::PreReturn as i32,
                context: Some(RequestContext {
                    request_id: "req-tamper".into(),
                    ..Default::default()
                }),
                permitted_body_modes: vec![HttpBodyMode::WholeBody as i32],
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let _ = resp_stream.next().await.unwrap().unwrap();
    resp_tx
        .send(HttpResponseHookEvent {
            event: Some(RespEvent::WholeBody(HttpWholeBody {
                data: encrypted,
                trailers: Vec::new(),
            })),
        })
        .await
        .unwrap();
    drop(resp_tx);

    let block_reply = resp_stream.next().await.unwrap().unwrap();
    match block_reply.result {
        Some(RespResult::BlockDelivery(denial)) => {
            assert_eq!(denial.diagnostics.unwrap().reason_code, "decryption_failed");
        }
        other => panic!("expected BlockDelivery(decryption_failed), got {other:?}"),
    }
}
