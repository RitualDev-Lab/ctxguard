# ctxguard Python SDK

Official Python SDK for **[ctxguard](https://github.com/RitualDev-Lab/ctxguard)** — Enterprise Context Optimization, Pre-Ingestion Secret Redaction, KV Prompt-Cache Prefix Alignment, and HMAC-SHA256 Audit Ledger Verification.

## Installation

```bash
pip install ritualdev-ctxguard
```

## Quick Start

```python
from ctxguard import CtxGuardClient, align_prompt_payload, redact_secrets

# Pre-ingestion secret redaction
report = redact_secrets("GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234")
print(report.text, report.redactions_count)

# Deterministic KV prompt-cache prefix alignment
aligned, stats = align_prompt_payload({
    "system": "System instructions " * 30,
    "tools": [{"name": "z_tool", "input_schema": {}}, {"name": "a_tool", "input_schema": {}}],
    "messages": [{"role": "user", "content": "Hello"}],
})

# Connect to running `ctxguard proxy` HTTP gateway
client = CtxGuardClient("http://127.0.0.1:4870", user_id="ci-agent")
print(client.stats())
```
