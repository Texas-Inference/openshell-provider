# Texas Inference OpenShell Provider

Connect [NVIDIA OpenShell](https://github.com/ai-openshell/openshell) sandboxes to the Texas Inference OpenAI-compatible API (`https://api.texasinference.ai/v1`).

OpenShell isolates the agent on the client side, holds `TEXAS_INFERENCE_API_KEY` outside the sandbox, and injects the `Authorization: Bearer` header only for approved client binaries reaching `api.texasinference.ai:443` under `/v1/**`.

## Quickstart (Stage 1: pre-release API)

### 1. Copy and adapt the provider profile

`providers/texas-inference.yaml` allows only `/usr/bin/curl` and `/usr/local/bin/curl` by default. Copy it and add the exact interpreter or agent binary paths inside your sandbox image (for example `/usr/bin/python3` or `/usr/local/bin/node`). Avoid wildcard globs or shell binaries such as `/bin/sh` or `/bin/bash`.

### 2. Lint and import the profile

```bash
openshell provider profile lint   -f providers/texas-inference.yaml
openshell provider profile import -f providers/texas-inference.yaml --global
```

### 3. Register your API key

Export `TEXAS_INFERENCE_API_KEY` in your host shell, then register the provider in OpenShell's credential store:

```bash
export TEXAS_INFERENCE_API_KEY="ti_sk_..."
openshell provider create --name texas-inference --type texas-inference --from-existing
```

### 4. Run a sandbox with Texas Inference

Inside the sandbox, `TEXAS_INFERENCE_API_KEY` is an opaque placeholder. OpenShell's supervisor substitutes the real key at the egress boundary when an allowed binary calls `https://api.texasinference.ai/v1/...`:

```bash
openshell sandbox create --provider texas-inference -- \
  curl -sS https://api.texasinference.ai/v1/models \
  -H "Authorization: Bearer $TEXAS_INFERENCE_API_KEY"
```

Pass the active model ID returned by `GET /v1/models` in your `POST /v1/chat/completions` requests. No model name is hard-coded in this repository.

## Security model (Stage 1 vs Stage 2)

- **Stage 1 (this profile, pre-release API):** OpenShell keeps the raw API key outside the sandbox and blocks egress to every host and path outside `api.texasinference.ai:443/v1/**`. TLS terminates inside the attested Intel TDX gateway VM at `api.texasinference.ai`, which routes requests to Texas Inference's Blackwell B300 workers.
- **Stage 2 (API 1.0, in development):** Pairs OpenShell with `ti-sec` (X-Wing HPKE client-side encryption and NVIDIA Blackwell B300 hardware attestation) so prompts are encrypted end-to-end before leaving the operator's machine. Stage 1 does not provide client-side HPKE encryption. A working RFC 0009 Supervisor Middleware reference implementation (`HttpHooks` + IETF RFC 9180 HPKE + RATS/EAT-style attestation appraisal) lives in [middleware/README.md](middleware/README.md).

## Verification checks

Run the local checks from the repository root:

```bash
# Offline schema, policy, and banned-model checks
./checks/check-openshell-provider --offline

# Full provider check including openshell provider profile lint
./checks/check-openshell-provider

# Documentation sync and writing check
./checks/check-openshell-doc

# Phase 2 RFC 0009 confidential inference middleware tests and clippy
./checks/check-middleware

# Live sandbox smoke test (requires openshell CLI and TEXAS_INFERENCE_API_KEY)
./checks/check-openshell-smoke --model <active-model-id>
```

## License

Apache-2.0. See [LICENSE](LICENSE).
