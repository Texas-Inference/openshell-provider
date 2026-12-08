//! OpenShell RFC 0009 `SupervisorMiddleware` and `HttpHooks` gRPC implementation.

use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};
use zeroize::Zeroizing;

use crate::attestation::{AttestationBundle, AttestationPolicy};
use crate::crypto::{
    build_request_aad, decrypt_response_whole, FrameStreamDecryptor, KemSuite, X25519HpkeSuite,
    HPKE_CONTENT_TYPE,
};
use crate::proto::extension::v1::{PeerMetadata, ProtocolVersion};
use crate::proto::middleware::v1::header_mutation::Operation as HeaderOp;
use crate::proto::middleware::v1::http_hooks_server::HttpHooks;
use crate::proto::middleware::v1::http_inspect::Mode as InspectMode;
use crate::proto::middleware::v1::http_preflight_result::Decision as PreflightDecision;
use crate::proto::middleware::v1::http_request_hook_event::Event as ReqEvent;
use crate::proto::middleware::v1::http_request_hook_result::Result as ReqResult;
use crate::proto::middleware::v1::http_response_hook_event::Event as RespEvent;
use crate::proto::middleware::v1::http_response_hook_result::Result as RespResult;
use crate::proto::middleware::v1::http_whole_body_result::Body as WholeBodyDecision;
use crate::proto::middleware::v1::supervisor_middleware_server::SupervisorMiddleware;
use crate::proto::middleware::v1::{
    ExistingHeaderAction, HeaderMutation, HttpBodyMode, HttpDenial, HttpDuplexMode, HttpFinish,
    HttpInspect, HttpOutputChunk, HttpOutputStart, HttpPreflightResult, HttpRequestEvaluation,
    HttpRequestHookEvent, HttpRequestHookResult, HttpRequestResult, HttpResponseHookEvent,
    HttpResponseHookResult, HttpWholeBodyMode, HttpWholeBodyResult, MiddlewareBinding,
    MiddlewareDescribeRequest, MiddlewareDiagnostics, MiddlewareManifest, RemoveHeader,
    SupervisorMiddlewareOperation, SupervisorMiddlewarePhase, ValidateConfigRequest,
    ValidateConfigResponse, WebSocketSessionEvent, WebSocketSessionEventResult, WriteHeader,
};
use crate::session::{SessionStore, DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL};

pub const MANIFEST_NAME: &str = "texas-inference/confidential-inference-middleware";
pub const CONTRACT_CAPABILITY: &str = "openshell.supervisor-middleware.contract";
pub const HTTP_HOOKS_CAPABILITY: &str = "openshell.supervisor-middleware.http-hooks";
pub const MAX_PAYLOAD_BYTES: u64 = 4 * 1024 * 1024;
/// Plaintext request cap accounting for ~1.8x base64-in-JSON HPKE envelope expansion.
pub const MAX_PLAINTEXT_REQUEST_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024 + 512 * 1024;
pub const DEFAULT_DUPLEX_CHUNK_BYTES: usize = 64 * 1024;
pub const INNER_CONTENT_TYPE_HEADER: &str = "x-ti-inner-content-type";
pub const HPKE_SUITE_HEADER: &str = "x-ti-hpke-suite";

pub type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

/// Shared state for the RFC 0009 confidential inference middleware.
pub struct ConfidentialMiddleware {
    policy: AttestationPolicy,
    bundle: RwLock<AttestationBundle>,
    sessions: SessionStore,
    suite: Arc<dyn KemSuite>,
    clock_override: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
}

impl ConfidentialMiddleware {
    pub fn new(policy: AttestationPolicy, bundle: AttestationBundle) -> Self {
        Self {
            policy,
            bundle: RwLock::new(bundle),
            sessions: SessionStore::new(DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL),
            suite: Arc::new(X25519HpkeSuite),
            clock_override: None,
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock_override = Some(clock);
        self
    }

    pub fn update_bundle(&self, bundle: AttestationBundle) {
        let mut guard = self.bundle.write().unwrap_or_else(|e| e.into_inner());
        *guard = bundle;
    }

    fn now_unix(&self) -> u64 {
        if let Some(clock) = &self.clock_override {
            return clock();
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn verify_current_attestation(&self) -> Result<Vec<u8>, String> {
        let bundle = self.bundle.read().unwrap_or_else(|e| e.into_inner()).clone();
        self.policy
            .verify(&bundle, self.now_unix())
            .map_err(|e| e.to_string())
    }
}

fn denial(reason_code: &str, reason: impl Into<String>) -> HttpDenial {
    HttpDenial {
        diagnostics: Some(MiddlewareDiagnostics {
            reason: reason.into(),
            reason_code: reason_code.to_string(),
            findings: Vec::new(),
            metadata: Default::default(),
        }),
    }
}

fn strip_integrity_and_set_content_type(
    content_type: &str,
    extra_headers: &[(&str, &str)],
) -> Vec<HeaderMutation> {
    let mut mutations = vec![
        HeaderMutation {
            operation: Some(HeaderOp::Remove(RemoveHeader {
                name: "etag".into(),
            })),
        },
        HeaderMutation {
            operation: Some(HeaderOp::Remove(RemoveHeader {
                name: "content-digest".into(),
            })),
        },
        HeaderMutation {
            operation: Some(HeaderOp::Remove(RemoveHeader {
                name: "content-md5".into(),
            })),
        },
        HeaderMutation {
            operation: Some(HeaderOp::Write(WriteHeader {
                name: "content-type".into(),
                value: content_type.into(),
                on_existing: ExistingHeaderAction::Overwrite as i32,
            })),
        },
    ];
    for (name, value) in extra_headers {
        mutations.push(HeaderMutation {
            operation: Some(HeaderOp::Write(WriteHeader {
                name: (*name).into(),
                value: (*value).into(),
                on_existing: ExistingHeaderAction::Overwrite as i32,
            })),
        });
    }
    mutations
}

fn find_header_value(
    headers: &[crate::proto::middleware::v1::HttpHeader],
    name: &str,
) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.clone())
}

fn allowlisted_response_content_type(raw: Option<&str>) -> &'static str {
    match raw.map(|s| s.split(';').next().unwrap_or("").trim()) {
        Some(ct) if ct.eq_ignore_ascii_case("text/event-stream") => "text/event-stream",
        _ => "application/json",
    }
}

enum ReqState {
    AwaitPreflight,
    AwaitBegin {
        recipient_pk: Vec<u8>,
        request_id: String,
        method: String,
        path: String,
        original_ct: Option<String>,
        negotiated_max_body: u64,
    },
    AwaitWholeBody {
        recipient_pk: Vec<u8>,
        request_id: String,
        method: String,
        path: String,
        original_ct: Option<String>,
        negotiated_max_body: u64,
    },
    Done,
}

enum RespState {
    AwaitPreflight,
    AwaitBeginWhole {
        request_id: String,
        response_key: Zeroizing<[u8; 32]>,
        inner_ct: &'static str,
    },
    AwaitWholeBody {
        request_id: String,
        response_key: Zeroizing<[u8; 32]>,
        inner_ct: &'static str,
    },
    AwaitBeginDuplex {
        decryptor: FrameStreamDecryptor,
        inner_ct: &'static str,
        max_chunk_bytes: usize,
        max_output_body_bytes: Option<u64>,
    },
    DuplexStreaming {
        decryptor: FrameStreamDecryptor,
        inner_ct: &'static str,
        max_chunk_bytes: usize,
        max_output_body_bytes: Option<u64>,
        total_emitted: u64,
        output_started: bool,
    },
    Done,
}

#[tonic::async_trait]
impl SupervisorMiddleware for Arc<ConfidentialMiddleware> {
    type EvaluateWebSocketSessionStream = BoxStream<WebSocketSessionEventResult>;

    async fn describe(
        &self,
        request: Request<MiddlewareDescribeRequest>,
    ) -> Result<Response<MiddlewareManifest>, Status> {
        let req = request.into_inner();
        let supported = [CONTRACT_CAPABILITY, HTTP_HOOKS_CAPABILITY];

        let gateway = req
            .gateway
            .ok_or_else(|| Status::failed_precondition("gateway metadata is required"))?;
        let proto_ver = gateway
            .protocol_version
            .ok_or_else(|| Status::failed_precondition("gateway protocol_version is required"))?;
        if proto_ver.major != 1 {
            return Err(Status::failed_precondition(format!(
                "unsupported gateway protocol major version {}",
                proto_ver.major
            )));
        }
        if !gateway
            .supported_capabilities
            .iter()
            .any(|cap| cap == HTTP_HOOKS_CAPABILITY)
        {
            return Err(Status::failed_precondition(format!(
                "gateway does not advertise required capability {HTTP_HOOKS_CAPABILITY}"
            )));
        }
        for req_cap in &gateway.required_capabilities {
            if !supported.iter().any(|s| s == req_cap) {
                return Err(Status::failed_precondition(format!(
                    "unsupported gateway required capability {req_cap}"
                )));
            }
        }

        let manifest = MiddlewareManifest {
            name: MANIFEST_NAME.into(),
            service_version: env!("CARGO_PKG_VERSION").into(),
            bindings: vec![
                MiddlewareBinding {
                    operation: SupervisorMiddlewareOperation::HttpRequest as i32,
                    phase: SupervisorMiddlewarePhase::PreCredentials as i32,
                    max_payload_bytes: MAX_PAYLOAD_BYTES,
                    request_timeout: None,
                },
                MiddlewareBinding {
                    operation: SupervisorMiddlewareOperation::HttpResponse as i32,
                    phase: SupervisorMiddlewarePhase::PreReturn as i32,
                    max_payload_bytes: MAX_PAYLOAD_BYTES,
                    request_timeout: None,
                },
            ],
            expected_audience: String::new(),
            extension: Some(PeerMetadata {
                protocol_version: Some(ProtocolVersion { major: 1, minor: 0 }),
                implementation_name: MANIFEST_NAME.into(),
                implementation_version: env!("CARGO_PKG_VERSION").into(),
                supported_capabilities: supported.iter().map(|s| (*s).into()).collect(),
                required_capabilities: vec![HTTP_HOOKS_CAPABILITY.into()],
            }),
        };
        Ok(Response::new(manifest))
    }

    async fn validate_config(
        &self,
        request: Request<ValidateConfigRequest>,
    ) -> Result<Response<ValidateConfigResponse>, Status> {
        let req = request.into_inner();
        if let Some(cfg) = req.config {
            for key in cfg.fields.keys() {
                if !matches!(key.as_str(), "require_attestation" | "default_content_type") {
                    return Ok(Response::new(ValidateConfigResponse {
                        valid: false,
                        reason: format!("unknown config key: {key}"),
                    }));
                }
            }
        }
        Ok(Response::new(ValidateConfigResponse {
            valid: true,
            reason: String::new(),
        }))
    }

    async fn evaluate_http_request(
        &self,
        _request: Request<HttpRequestEvaluation>,
    ) -> Result<Response<HttpRequestResult>, Status> {
        Err(Status::unimplemented(
            "confidential inference middleware requires HttpHooks",
        ))
    }

    async fn evaluate_web_socket_session(
        &self,
        _request: Request<tonic::Streaming<WebSocketSessionEvent>>,
    ) -> Result<Response<Self::EvaluateWebSocketSessionStream>, Status> {
        Err(Status::unimplemented(
            "confidential inference middleware does not handle WebSocket sessions",
        ))
    }
}

#[tonic::async_trait]
impl HttpHooks for Arc<ConfidentialMiddleware> {
    type EvaluateHttpRequestHookStream = BoxStream<HttpRequestHookResult>;
    type EvaluateHttpResponseHookStream = BoxStream<HttpResponseHookResult>;

    async fn evaluate_http_request_hook(
        &self,
        request: Request<tonic::Streaming<HttpRequestHookEvent>>,
    ) -> Result<Response<Self::EvaluateHttpRequestHookStream>, Status> {
        let mut inbound = request.into_inner();
        let state = Arc::clone(self);
        let (tx, rx) = mpsc::channel(4);

        tokio::spawn(async move {
            let mut fsm = ReqState::AwaitPreflight;

            while let Some(item) = inbound.next().await {
                let event = match item {
                    Ok(ev) => match ev.event {
                        Some(e) => e,
                        None => {
                            let _ = tx.send(Err(Status::invalid_argument("missing event"))).await;
                            return;
                        }
                    },
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        return;
                    }
                };

                match (fsm, event) {
                    (ReqState::AwaitPreflight, ReqEvent::Preflight(preflight)) => {
                        if preflight.phase != SupervisorMiddlewarePhase::PreCredentials as i32 {
                            let _ = tx
                                .send(Ok(HttpRequestHookResult {
                                    result: Some(ReqResult::Deny(denial(
                                        "protocol_error",
                                        "request hook requires PRE_CREDENTIALS phase",
                                    ))),
                                }))
                                .await;
                            return;
                        }

                        let pk = match state.verify_current_attestation() {
                            Ok(pk) => pk,
                            Err(err) => {
                                let _ = tx
                                    .send(Ok(HttpRequestHookResult {
                                        result: Some(ReqResult::Deny(denial(
                                            "attestation_failed",
                                            err,
                                        ))),
                                    }))
                                    .await;
                                return;
                            }
                        };

                        let allows_whole = preflight
                            .permitted_body_modes
                            .contains(&(HttpBodyMode::WholeBody as i32));
                        if !allows_whole {
                            let _ = tx
                                .send(Ok(HttpRequestHookResult {
                                    result: Some(ReqResult::Deny(denial(
                                        "cannot_inspect",
                                        "WHOLE_BODY mode is required for HPKE request sealing",
                                    ))),
                                }))
                                .await;
                            return;
                        }

                        let req_id = preflight
                            .context
                            .as_ref()
                            .map(|c| c.request_id.clone())
                            .unwrap_or_default();
                        if req_id.is_empty() {
                            let _ = tx
                                .send(Ok(HttpRequestHookResult {
                                    result: Some(ReqResult::Deny(denial(
                                        "missing_request_id",
                                        "context.request_id is required for response correlation",
                                    ))),
                                }))
                                .await;
                            return;
                        }

                        let Some(head) = preflight.request else {
                            let _ = tx
                                .send(Ok(HttpRequestHookResult {
                                    result: Some(ReqResult::Deny(denial(
                                        "protocol_error",
                                        "preflight.request is required",
                                    ))),
                                }))
                                .await;
                            return;
                        };
                        let Some(target) = head.target else {
                            let _ = tx
                                .send(Ok(HttpRequestHookResult {
                                    result: Some(ReqResult::Deny(denial(
                                        "protocol_error",
                                        "preflight.request.target is required",
                                    ))),
                                }))
                                .await;
                            return;
                        };
                        let original_ct = find_header_value(&head.headers, "content-type");

                        let offered_max = preflight
                            .limits
                            .map(|l| l.max_whole_body_bytes)
                            .filter(|&n| n > 0)
                            .unwrap_or(MAX_PAYLOAD_BYTES)
                            .min(MAX_PAYLOAD_BYTES);
                        let max_body = offered_max.min(MAX_PLAINTEXT_REQUEST_BYTES);

                        if tx
                            .send(Ok(HttpRequestHookResult {
                                result: Some(ReqResult::PreflightResult(HttpPreflightResult {
                                    decision: Some(PreflightDecision::Inspect(HttpInspect {
                                        mode: Some(InspectMode::WholeBody(HttpWholeBodyMode {
                                            max_body_bytes: max_body,
                                        })),
                                    })),
                                    header_mutations: Vec::new(),
                                    diagnostics: None,
                                })),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }

                        fsm = ReqState::AwaitBegin {
                            recipient_pk: pk,
                            request_id: req_id,
                            method: target.method,
                            path: target.path,
                            original_ct,
                            negotiated_max_body: offered_max,
                        };
                    }
                    (
                        ReqState::AwaitBegin {
                            recipient_pk,
                            request_id,
                            method,
                            path,
                            original_ct,
                            negotiated_max_body,
                        },
                        ReqEvent::Begin(_),
                    ) => {
                        fsm = ReqState::AwaitWholeBody {
                            recipient_pk,
                            request_id,
                            method,
                            path,
                            original_ct,
                            negotiated_max_body,
                        };
                    }
                    (
                        ReqState::AwaitWholeBody {
                            recipient_pk,
                            request_id,
                            method,
                            path,
                            original_ct,
                            negotiated_max_body,
                        },
                        ReqEvent::WholeBody(body),
                    ) => {
                        let aad = build_request_aad(&method, &path, &request_id);
                        let (response_key, sealed_wire) =
                            match state.suite.seal_request(&recipient_pk, &aad, &body.data) {
                                Ok(pair) => pair,
                                Err(err) => {
                                    let _ = tx
                                        .send(Ok(HttpRequestHookResult {
                                            result: Some(ReqResult::Deny(denial(
                                                "encryption_failed",
                                                err.to_string(),
                                            ))),
                                        }))
                                        .await;
                                    return;
                                }
                            };

                        if (sealed_wire.len() as u64) > negotiated_max_body
                            || sealed_wire.len() > MAX_GRPC_MESSAGE_BYTES
                        {
                            let _ = tx
                                .send(Ok(HttpRequestHookResult {
                                    result: Some(ReqResult::Deny(denial(
                                        "payload_too_large",
                                        "HPKE sealed request exceeds negotiated body limit",
                                    ))),
                                }))
                                .await;
                            return;
                        }

                        if let Err(err) = state.sessions.insert(
                            request_id.clone(),
                            response_key,
                            original_ct,
                        ) {
                            let _ = tx
                                .send(Ok(HttpRequestHookResult {
                                    result: Some(ReqResult::Deny(denial(
                                        "session_store_failed",
                                        err.to_string(),
                                    ))),
                                }))
                                .await;
                            return;
                        }

                        let mutations = strip_integrity_and_set_content_type(
                            HPKE_CONTENT_TYPE,
                            &[(HPKE_SUITE_HEADER, state.suite.suite_id())],
                        );

                        if tx
                            .send(Ok(HttpRequestHookResult {
                                result: Some(ReqResult::WholeBodyResult(HttpWholeBodyResult {
                                    body: Some(WholeBodyDecision::Replacement(sealed_wire)),
                                    header_mutations: mutations,
                                    trailer_mutations: Vec::new(),
                                    diagnostics: None,
                                })),
                            }))
                            .await
                            .is_err()
                        {
                            state.sessions.remove(&request_id);
                            return;
                        }
                        fsm = ReqState::Done;
                    }
                    (_, ReqEvent::SessionEnd(_)) => break,
                    _ => {
                        let _ = tx
                            .send(Ok(HttpRequestHookResult {
                                result: Some(ReqResult::Deny(denial(
                                    "protocol_error",
                                    "unexpected or out-of-order request hook event",
                                ))),
                            }))
                            .await;
                        return;
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn evaluate_http_response_hook(
        &self,
        request: Request<tonic::Streaming<HttpResponseHookEvent>>,
    ) -> Result<Response<Self::EvaluateHttpResponseHookStream>, Status> {
        let mut inbound = request.into_inner();
        let state = Arc::clone(self);
        let (tx, rx) = mpsc::channel(8);

        tokio::spawn(async move {
            let mut fsm = RespState::AwaitPreflight;

            while let Some(item) = inbound.next().await {
                let event = match item {
                    Ok(ev) => match ev.event {
                        Some(e) => e,
                        None => {
                            let _ = tx.send(Err(Status::invalid_argument("missing event"))).await;
                            return;
                        }
                    },
                    Err(status) => {
                        let _ = tx.send(Err(status)).await;
                        return;
                    }
                };

                match (fsm, event) {
                    (RespState::AwaitPreflight, RespEvent::Preflight(preflight)) => {
                        if preflight.phase != SupervisorMiddlewarePhase::PreReturn as i32 {
                            let _ = tx
                                .send(Ok(HttpResponseHookResult {
                                    result: Some(RespResult::BlockDelivery(denial(
                                        "protocol_error",
                                        "response hook requires PRE_RETURN phase",
                                    ))),
                                }))
                                .await;
                            return;
                        }

                        let req_id = preflight
                            .context
                            .as_ref()
                            .map(|c| c.request_id.clone())
                            .unwrap_or_default();
                        let Some(session) = state.sessions.take(&req_id) else {
                            let _ = tx
                                .send(Ok(HttpResponseHookResult {
                                    result: Some(RespResult::BlockDelivery(denial(
                                        "missing_session_key",
                                        "no active HPKE response key for context.request_id",
                                    ))),
                                }))
                                .await;
                            return;
                        };

                        let raw_ct = preflight
                            .response
                            .as_ref()
                            .and_then(|head| {
                                find_header_value(&head.headers, INNER_CONTENT_TYPE_HEADER)
                            })
                            .or(session.original_content_type);
                        let inner_ct = allowlisted_response_content_type(raw_ct.as_deref());

                        let allows_duplex = preflight
                            .permitted_body_modes
                            .contains(&(HttpBodyMode::Duplex as i32));
                        let allows_whole = preflight
                            .permitted_body_modes
                            .contains(&(HttpBodyMode::WholeBody as i32));

                        let (inspect_mode, next_state) = if allows_duplex {
                            let max_chunk_bytes = preflight
                                .limits
                                .as_ref()
                                .map(|l| l.max_chunk_bytes as usize)
                                .filter(|&n| n > 0)
                                .unwrap_or(DEFAULT_DUPLEX_CHUNK_BYTES);
                            let max_output_body_bytes = preflight
                                .limits
                                .as_ref()
                                .and_then(|l| l.max_output_body_bytes);
                            (
                                InspectMode::Duplex(HttpDuplexMode {}),
                                RespState::AwaitBeginDuplex {
                                    decryptor: FrameStreamDecryptor::new(
                                        &session.response_key,
                                        req_id,
                                    ),
                                    inner_ct,
                                    max_chunk_bytes,
                                    max_output_body_bytes,
                                },
                            )
                        } else if allows_whole {
                            let max_body = preflight
                                .limits
                                .map(|l| l.max_whole_body_bytes)
                                .filter(|&n| n > 0)
                                .unwrap_or(MAX_PAYLOAD_BYTES)
                                .min(MAX_PAYLOAD_BYTES);
                            (
                                InspectMode::WholeBody(HttpWholeBodyMode {
                                    max_body_bytes: max_body,
                                }),
                                RespState::AwaitBeginWhole {
                                    request_id: req_id,
                                    response_key: session.response_key,
                                    inner_ct,
                                },
                            )
                        } else {
                            let _ = tx
                                .send(Ok(HttpResponseHookResult {
                                    result: Some(RespResult::BlockDelivery(denial(
                                        "cannot_inspect",
                                        "neither DUPLEX nor WHOLE_BODY mode offered for response",
                                    ))),
                                }))
                                .await;
                            return;
                        };

                        if tx
                            .send(Ok(HttpResponseHookResult {
                                result: Some(RespResult::PreflightResult(HttpPreflightResult {
                                    decision: Some(PreflightDecision::Inspect(HttpInspect {
                                        mode: Some(inspect_mode),
                                    })),
                                    header_mutations: Vec::new(),
                                    diagnostics: None,
                                })),
                            }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        fsm = next_state;
                    }
                    (
                        RespState::AwaitBeginWhole {
                            request_id,
                            response_key,
                            inner_ct,
                        },
                        RespEvent::Begin(_),
                    ) => {
                        fsm = RespState::AwaitWholeBody {
                            request_id,
                            response_key,
                            inner_ct,
                        };
                    }
                    (
                        RespState::AwaitBeginDuplex {
                            decryptor,
                            inner_ct,
                            max_chunk_bytes,
                            max_output_body_bytes,
                        },
                        RespEvent::Begin(_),
                    ) => {
                        fsm = RespState::DuplexStreaming {
                            decryptor,
                            inner_ct,
                            max_chunk_bytes,
                            max_output_body_bytes,
                            total_emitted: 0,
                            output_started: false,
                        };
                    }
                    (
                        RespState::AwaitWholeBody {
                            request_id,
                            response_key,
                            inner_ct,
                        },
                        RespEvent::WholeBody(body),
                    ) => {
                        let plaintext =
                            match decrypt_response_whole(&response_key, &request_id, &body.data) {
                                Ok(pt) => pt,
                                Err(err) => {
                                    let _ = tx
                                        .send(Ok(HttpResponseHookResult {
                                            result: Some(RespResult::BlockDelivery(denial(
                                                "decryption_failed",
                                                err.to_string(),
                                            ))),
                                        }))
                                        .await;
                                    return;
                                }
                            };
                        let mutations = strip_integrity_and_set_content_type(inner_ct, &[]);
                        let _ = tx
                            .send(Ok(HttpResponseHookResult {
                                result: Some(RespResult::WholeBodyResult(HttpWholeBodyResult {
                                    body: Some(WholeBodyDecision::Replacement(plaintext)),
                                    header_mutations: mutations,
                                    trailer_mutations: Vec::new(),
                                    diagnostics: None,
                                })),
                            }))
                            .await;
                        fsm = RespState::Done;
                    }
                    (
                        RespState::DuplexStreaming {
                            mut decryptor,
                            inner_ct,
                            max_chunk_bytes,
                            max_output_body_bytes,
                            mut total_emitted,
                            mut output_started,
                        },
                        RespEvent::InputChunk(chunk),
                    ) => {
                        let frames = match decryptor.push(&chunk.data) {
                            Ok(f) => f,
                            Err(err) => {
                                let _ = tx
                                    .send(Ok(HttpResponseHookResult {
                                        result: Some(RespResult::BlockDelivery(denial(
                                            "decryption_failed",
                                            err.to_string(),
                                        ))),
                                    }))
                                    .await;
                                return;
                            }
                        };
                        if !output_started && !frames.is_empty() {
                            let mutations = strip_integrity_and_set_content_type(inner_ct, &[]);
                            if tx
                                .send(Ok(HttpResponseHookResult {
                                    result: Some(RespResult::OutputStart(HttpOutputStart {
                                        header_mutations: mutations,
                                        output_body_bytes: None,
                                    })),
                                }))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            output_started = true;
                        }
                        for pt in frames {
                            if let Some(limit) = max_output_body_bytes {
                                total_emitted = total_emitted.saturating_add(pt.len() as u64);
                                if total_emitted > limit {
                                    let _ = tx
                                        .send(Ok(HttpResponseHookResult {
                                            result: Some(RespResult::BlockDelivery(denial(
                                                "payload_too_large",
                                                "decrypted response exceeds max_output_body_bytes",
                                            ))),
                                        }))
                                        .await;
                                    return;
                                }
                            }
                            for piece in pt.chunks(max_chunk_bytes) {
                                if piece.is_empty() {
                                    continue;
                                }
                                if tx
                                    .send(Ok(HttpResponseHookResult {
                                        result: Some(RespResult::OutputChunk(HttpOutputChunk {
                                            data: piece.to_vec(),
                                        })),
                                    }))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                        fsm = RespState::DuplexStreaming {
                            decryptor,
                            inner_ct,
                            max_chunk_bytes,
                            max_output_body_bytes,
                            total_emitted,
                            output_started,
                        };
                    }
                    (
                        RespState::DuplexStreaming {
                            decryptor,
                            inner_ct,
                            output_started,
                            ..
                        },
                        RespEvent::InputEnd(_),
                    ) => {
                        if let Err(err) = decryptor.finish() {
                            let _ = tx
                                .send(Ok(HttpResponseHookResult {
                                    result: Some(RespResult::BlockDelivery(denial(
                                        "decryption_failed",
                                        err.to_string(),
                                    ))),
                                }))
                                .await;
                            return;
                        }
                        if !output_started {
                            let mutations = strip_integrity_and_set_content_type(inner_ct, &[]);
                            if tx
                                .send(Ok(HttpResponseHookResult {
                                    result: Some(RespResult::OutputStart(HttpOutputStart {
                                        header_mutations: mutations,
                                        output_body_bytes: Some(0),
                                    })),
                                }))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        let _ = tx
                            .send(Ok(HttpResponseHookResult {
                                result: Some(RespResult::Finish(HttpFinish {
                                    trailer_mutations: Vec::new(),
                                    diagnostics: None,
                                })),
                            }))
                            .await;
                        fsm = RespState::Done;
                    }
                    (RespState::Done, RespEvent::SessionEnd(_)) => {
                        fsm = RespState::Done;
                        break;
                    }
                    (RespState::DuplexStreaming { .. }, RespEvent::SessionEnd(_)) => {
                        let _ = tx
                            .send(Ok(HttpResponseHookResult {
                                result: Some(RespResult::BlockDelivery(denial(
                                    "decryption_failed",
                                    "DUPLEX response ended before final authenticated frame",
                                ))),
                            }))
                            .await;
                        return;
                    }
                    _ => {
                        let _ = tx
                            .send(Ok(HttpResponseHookResult {
                                result: Some(RespResult::BlockDelivery(denial(
                                    "protocol_error",
                                    "unexpected or out-of-order response hook event",
                                ))),
                            }))
                            .await;
                        return;
                    }
                }
            }

            if matches!(fsm, RespState::DuplexStreaming { .. }) {
                let _ = tx
                    .send(Ok(HttpResponseHookResult {
                        result: Some(RespResult::BlockDelivery(denial(
                            "decryption_failed",
                            "DUPLEX response stream truncated before InputEnd",
                        ))),
                    }))
                    .await;
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}
