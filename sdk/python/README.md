# PromptGuard-AI Python SDK

Official Python SDK for **PromptGuard-AI Enterprise Prompt Injection Detection**.

Zero external dependencies required (uses standard library `urllib.request`).

## Installation

```bash
pip install promptguard
```

## Quick Start

```python
from promptguard import PromptGuardClient

client = PromptGuardClient(api_key="pg_live_your_api_key_here")

# Analyze prompt
result = client.scan("User query or prompt here")

if result.is_blocked:
    print(f"Attack blocked! Threat category: {result.threat_category}, Risk: {result.risk_score}")
else:
    print("Prompt safe to forward to LLM.")
```

## Webhook Signature Verification

```python
from promptguard import verify_webhook_signature

is_valid = verify_webhook_signature(
    payload=raw_request_body_bytes,
    signature_header=request.headers.get("X-PromptGuard-Signature"),
    secret="whsec_your_webhook_signing_secret",
)
```
