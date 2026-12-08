# ctxguard Python SDK

> **MCP context optimization, Tree-sitter AST compaction, KV prompt-cache prefix alignment & secret redaction SDK (`py.typed`).**

[![PyPI version](https://img.shields.io/pypi/v/ritualdev-ctxguard.svg?style=flat-square&color=3775A9)](https://pypi.org/project/ritualdev-ctxguard/)
[![Typed](https://img.shields.io/badge/Typing-py.typed-blue?style=flat-square)](https://typing.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://github.com/RitualDev-Lab/ctxguard/blob/main/LICENSE)

<p align="center">
  <img src="https://raw.githubusercontent.com/RitualDev-Lab/ctxguard/main/assets/demo.gif" alt="ctxguard Live Token Reduction Demo" width="820" />
</p>

## Quick Start

```bash
pip install ritualdev-ctxguard
```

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

## Features

- **Pre-Ingestion Secret Redaction**: Strips API tokens and credentials before payloads leave host memory.
- **KV Prompt-Cache Prefix Alignment**: Sorts tool schemas and stabilizes prefix keys so upstream cache hit rates jump.
- **Typed Python Gateway Client (`py.typed`)**: Full PEP 561 type annotations for `mypy` and `pyright`.

## Configuration

Start the local proxy gateway via `npx -y @ritualdev-lab/ctxguard proxy` (`http://127.0.0.1:4870`) and point `CtxGuardClient` to it, or set `CTXGUARD_PROXY_URL`.

## Comparison with Alternatives

| Capability | `ritualdev-ctxguard` | Raw LLM SDK Calls | Manual String Truncation |
| :--- | :---: | :---: | :---: |
| **Deterministic KV prefix sorting** | ✅ Built-in | ❌ Cache-busting order | ❌ None |
| **AST skeleton + log deduplication** | ✅ 70%+ savings | ❌ Full payload billed | ⚠️ Breaks syntax |
| **Pre-ingestion secret redaction** | ✅ Built-in | ❌ Raw `.env` risk | ❌ None |

## Links

- **GitHub Repository:** [https://github.com/RitualDev-Lab/ctxguard](https://github.com/RitualDev-Lab/ctxguard)
- **Issues:** [https://github.com/RitualDev-Lab/ctxguard/issues](https://github.com/RitualDev-Lab/ctxguard/issues)
