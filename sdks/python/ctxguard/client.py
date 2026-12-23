"""Zero-dependency Python client and local context optimizer for ctxguard."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import re
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_AUDIT_SECRET = "ctxguard-local-dev-hmac-key"
GENESIS_HASH = "0" * 64

_SECRET_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "pem_private_key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED:pem_private_key]",
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:aws_access_key]"),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
        "[REDACTED:github_token]",
    ),
    ("pypi_token", re.compile(r"\bpypi-Ag[A-Za-z0-9_-]{20,}\b"), "[REDACTED:pypi_token]"),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"), "[REDACTED:anthropic_key]"),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"), "[REDACTED:openai_key]"),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED:slack_token]"),
    ("bearer_header", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{16,}"), "Bearer [REDACTED:bearer_header]"),
    (
        "db_uri_password",
        re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:[^@\s]+@"),
        "[REDACTED:db_uri_password]",
    ),
]

_ASSIGNED_SECRET_RE = re.compile(
    r"""(?:^|[^A-Za-z0-9_-])([A-Za-z0-9_-]{3,128})(?:\\?['"])?\s*[:=]\s*(?:\\?['"])?([A-Za-z0-9+/_=-]{20,})"""
)
_SECRET_KEY_SEGMENT_RE = re.compile(
    r"(?:^|[_-])(?:secret|token|api[_-]?key|auth[_-]?key|access[_-]?key|password|passwd|credentials?)(?:$|[_-])"
)


def shannon_entropy(text: str) -> float:
    """Computes exact Shannon entropy (bits per character)."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy * 1000) / 1000


def _is_secret_key_name(key: str) -> bool:
    normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower()
    return bool(_SECRET_KEY_SEGMENT_RE.search(normalized))


def _has_mixed_charset(value: str) -> bool:
    has_upper = any("A" <= ch <= "Z" for ch in value)
    has_lower = any("a" <= ch <= "z" for ch in value)
    has_digit = any("0" <= ch <= "9" for ch in value)
    return (has_upper and has_lower) or ((has_upper or has_lower) and has_digit)


@dataclass
class RedactionReport:
    text: str
    redactions_count: int
    redacted_types: list[str]


def estimate_tokens(text: str) -> int:
    """Deterministically approximates token count (~3.8 chars/token)."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 3.8))


def redact_secrets(text: str) -> RedactionReport:
    """Redacts API keys, private keys, bearer headers, DB credentials, and high-entropy assigned secrets."""
    current = text
    total = 0
    seen: list[str] = []
    for name, pattern, replacement in _SECRET_RULES:
        matches = pattern.findall(current)
        if not matches:
            continue
        total += len(matches)
        if name not in seen:
            seen.append(name)
        current = pattern.sub(replacement, current)

    entropy_vals: list[str] = []
    for match in _ASSIGNED_SECRET_RE.finditer(current):
        key_name, secret_val = match.group(1), match.group(2)
        if not _is_secret_key_name(key_name):
            continue
        if secret_val.startswith("[REDACTED:") or secret_val.startswith("<<CTX_SECRET_"):
            continue
        if shannon_entropy(secret_val) >= 3.5 and _has_mixed_charset(secret_val):
            if secret_val not in entropy_vals:
                entropy_vals.append(secret_val)

    for secret_val in entropy_vals:
        occurrences = current.count(secret_val)
        if occurrences > 0:
            current = current.replace(secret_val, "[REDACTED:high_entropy_secret]")
            total += occurrences
            if "high_entropy_secret" not in seen:
                seen.append("high_entropy_secret")

    return RedactionReport(text=current, redactions_count=total, redacted_types=sorted(seen))


def fold_oversized_text(text: str, limit_chars: int = 4500) -> tuple[str, bool]:
    """Folds oversized tool output into concise head + omitted summary + tail."""
    if len(text) <= limit_chars:
        return text, False
    lines = text.splitlines()
    if len(lines) <= 24:
        return f"{text[:limit_chars]}\n... [ctxguard-py: truncated {len(text) - limit_chars} chars]", True
    head = "\n".join(lines[:12])
    tail = "\n".join(lines[-10:])
    return f"{head}\n... [ctxguard-py: collapsed {len(lines) - 22} middle lines] ...\n{tail}", True


def align_prompt_payload(
    payload: dict[str, Any],
    *,
    prefix_alignment: bool = True,
    redact: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Deterministically sorts tools, injects cache_control breakpoints, redacts secrets, and folds oversized tool outputs."""
    raw_tokens = estimate_tokens(json.dumps(payload))
    doc = copy.deepcopy(payload)
    redactions_count = 0
    redacted_types: set[str] = set()
    breakpoints_injected = 0
    tools_sorted = 0
    folded_blocks = 0

    def process_text(val: str, fold: bool) -> str:
        nonlocal redactions_count, folded_blocks
        out = val
        if redact:
            rep = redact_secrets(out)
            redactions_count += rep.redactions_count
            redacted_types.update(rep.redacted_types)
            out = rep.text
        if fold:
            folded, did_fold = fold_oversized_text(out)
            if did_fold:
                folded_blocks += 1
                out = folded
        return out

    tools = doc.get("tools")
    if isinstance(tools, list) and tools:
        tools_sorted = len(tools)
        if prefix_alignment:
            tools.sort(
                key=lambda t: (
                    t.get("name")
                    or (t.get("function", {}) if isinstance(t.get("function"), dict) else {}).get("name")
                    or ""
                )
            )
            last = tools[-1]
            if isinstance(last, dict) and "input_schema" in last and "cache_control" not in last:
                last["cache_control"] = {"type": "ephemeral"}
                breakpoints_injected += 1

    system_val = doc.get("system")
    if isinstance(system_val, str):
        clean_sys = process_text(system_val, False)
        if prefix_alignment and len(clean_sys) >= 256:
            doc["system"] = [
                {"type": "text", "text": clean_sys, "cache_control": {"type": "ephemeral"}}
            ]
            breakpoints_injected += 1
        else:
            doc["system"] = clean_sys
    elif isinstance(system_val, list) and system_val:
        for idx, blk in enumerate(system_val):
            if isinstance(blk, dict):
                if isinstance(blk.get("text"), str):
                    blk["text"] = process_text(blk["text"], False)
                if prefix_alignment and idx == len(system_val) - 1 and "cache_control" not in blk:
                    blk["cache_control"] = {"type": "ephemeral"}
                    breakpoints_injected += 1

    messages = doc.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            is_tool = msg.get("role") == "tool"
            content = msg.get("content")
            if isinstance(content, str):
                msg["content"] = process_text(content, is_tool)
            elif isinstance(content, list):
                for part in content:
                    if not isinstance(part, dict):
                        continue
                    is_tool_res = part.get("type") == "tool_result"
                    if isinstance(part.get("content"), str):
                        part["content"] = process_text(part["content"], is_tool_res)
                    if isinstance(part.get("text"), str):
                        part["text"] = process_text(part["text"], is_tool_res)

    kept_tokens = estimate_tokens(json.dumps(doc))
    stats = {
        "raw_tokens": raw_tokens,
        "kept_tokens": kept_tokens,
        "saved_tokens": max(0, raw_tokens - kept_tokens),
        "redactions_count": redactions_count,
        "redacted_types": sorted(redacted_types),
        "breakpoints_injected": breakpoints_injected,
        "tools_sorted": tools_sorted,
        "folded_blocks": folded_blocks,
    }
    return doc, stats


def verify_audit_chain(audit_path: str | Path, secret: str | None = None) -> dict[str, Any]:
    """Verifies `.ctxguard/audit.jsonl` HMAC-SHA256 integrity."""
    path = Path(audit_path)
    if not path.exists():
        return {"valid": True, "total_entries": 0}
    key = (secret or DEFAULT_AUDIT_SECRET).encode("utf-8")
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    expected_prev = GENESIS_HASH

    for line in lines:
        entry = json.loads(line)
        if entry.get("prev_hash") != expected_prev:
            return {
                "valid": False,
                "total_entries": len(lines),
                "broken_seq": entry.get("seq"),
                "reason": f"prev_hash mismatch at seq {entry.get('seq')}",
            }
        canonical = "|".join(
            str(entry[k])
            for k in (
                "seq",
                "timestamp",
                "actor",
                "session_id",
                "action",
                "target",
                "decision",
                "redactions_count",
                "raw_tokens",
                "kept_tokens",
                "prev_hash",
            )
        )
        expected_hmac = hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(entry.get("entry_hmac", "")), expected_hmac):
            return {
                "valid": False,
                "total_entries": len(lines),
                "broken_seq": entry.get("seq"),
                "reason": f"HMAC mismatch at seq {entry.get('seq')}",
            }
        expected_prev = expected_hmac

    return {"valid": True, "total_entries": len(lines)}


class CtxGuardClient:
    """HTTP client targeting a running `ctxguard proxy` gateway."""

    def __init__(self, base_url: str = "http://127.0.0.1:4870", user_id: str | None = None, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.user_id = user_id
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.user_id:
            headers["X-CtxGuard-User"] = self.user_id
        return headers

    def health(self) -> dict[str, Any]:
        with urllib.request.urlopen(f"{self.base_url}/healthz", timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def stats(self) -> dict[str, Any]:
        with urllib.request.urlopen(f"{self.base_url}/api/stats", timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def metrics(self) -> str:
        with urllib.request.urlopen(f"{self.base_url}/metrics", timeout=self.timeout) as resp:
            return resp.read().decode("utf-8")

    def messages(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/v1/messages",
            data=data,
            headers=self._headers(),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
