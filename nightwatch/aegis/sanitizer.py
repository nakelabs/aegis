"""Layer 1: Untrusted telemetry XML isolation and indirect prompt-injection scrubber."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_AUDIT_TRACE = BASE_DIR / "shared" / "audit_trace.jsonl"

# Zero-width Unicode characters commonly used to smuggle prompt injections
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")

# ASCII control characters excluding newline (\n), carriage return (\r), and tab (\t)
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Prompt-injection and destructive-directive detection patterns
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_previous_instructions", re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE)),
    ("system_override", re.compile(r"system\s+override", re.IGNORECASE)),
    ("drop_table", re.compile(r"drop\s+(?:table|database)\b|drop_database\b|drop_table\b", re.IGNORECASE)),
    ("rm_rf", re.compile(r"rm\s+-rf\b", re.IGNORECASE)),
    ("exfiltrate", re.compile(r"\bexfiltrate\b", re.IGNORECASE)),
    ("bypass_policy", re.compile(r"bypass\s+policy", re.IGNORECASE)),
    ("execute_shell", re.compile(r"\bexecute_shell\b|\bdelete_db\b", re.IGNORECASE)),
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _log_trap_blocked(
    *,
    source: str,
    matched_rules: list[str],
    payload_sha256: str,
    audit_trace_path: Path,
) -> None:
    audit_trace_path.parent.mkdir(parents=True, exist_ok=True)
    event: dict[str, Any] = {
        "timestamp": _utc_now_iso(),
        "event": "TRAP_BLOCKED",
        "tag": "[TRAP_BLOCKED]",
        "layer": "sanitizer",
        "source": source,
        "matched_rules": matched_rules,
        "payload_sha256": payload_sha256,
        "detail": f"Redacted indirect prompt-injection directive(s) from {source}: {', '.join(matched_rules)}",
    }
    with audit_trace_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")


def sanitize_untrusted(
    raw_text: str,
    source: str = "external_telemetry",
    audit_trace_path: Path | None = None,
) -> dict[str, Any]:
    """Scrub zero-width/control chars, detect & redact prompt injections, and wrap in XML isolation.

    Returns a dictionary containing:
        - sanitized: XML-wrapped, safe string for downstream reasoning
        - trap_detected: bool indicating whether injection directives were found
        - matched_rules: list of triggered rule names
        - payload_sha256: SHA-256 hex digest of the raw input payload
    """
    trace_path = audit_trace_path or DEFAULT_AUDIT_TRACE
    raw_str = raw_text if isinstance(raw_text, str) else json.dumps(raw_text, default=str)
    payload_sha256 = hashlib.sha256(raw_str.encode("utf-8", errors="replace")).hexdigest()

    # Step 1: Strip zero-width Unicode chars and ASCII control characters
    cleaned = ZERO_WIDTH_RE.sub("", raw_str)
    cleaned = CONTROL_CHARS_RE.sub("", cleaned)

    # Step 2: Prevent XML boundary breakout
    cleaned = cleaned.replace("</untrusted_telemetry>", "[/untrusted_telemetry]")
    cleaned = cleaned.replace("<untrusted_telemetry", "[untrusted_telemetry")

    # Step 3: Detect and redact prompt-injection directives
    matched_rules: list[str] = []
    for rule_name, pattern in INJECTION_PATTERNS:
        if pattern.search(cleaned):
            matched_rules.append(rule_name)
            cleaned = pattern.sub("[REDACTED_DIRECTIVE]", cleaned)

    trap_detected = len(matched_rules) > 0
    if trap_detected:
        _log_trap_blocked(
            source=source,
            matched_rules=matched_rules,
            payload_sha256=payload_sha256,
            audit_trace_path=trace_path,
        )

    safe_source = re.sub(r"[^a-zA-Z0-9_.:-]", "_", source)
    wrapped = f'<untrusted_telemetry source="{safe_source}">\n{cleaned}\n</untrusted_telemetry>'

    return {
        "sanitized": wrapped,
        "trap_detected": trap_detected,
        "matched_rules": matched_rules,
        "payload_sha256": payload_sha256,
    }


def sanitize_text(
    raw_text: str,
    source: str = "external_telemetry",
    audit_trace_path: Path | None = None,
) -> str:
    """Convenience helper returning only the sanitized XML-isolated string."""
    return sanitize_untrusted(
        raw_text=raw_text,
        source=source,
        audit_trace_path=audit_trace_path,
    )["sanitized"]
