"""Layer 3: Deterministic code-enforced capability firewall (Read vs. Reversible Write).

Security invariant:
- No subprocess, os.system, or dynamic code execution exists in this module.
- Destroy Plane tools are physically absent.
- Every call checks shared/kill_state.json before execution.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from aegis.sanitizer import sanitize_untrusted

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SHARED_DIR = BASE_DIR / "shared"
DEFAULT_REPORTS_DIR = BASE_DIR / "reports"
DEFAULT_TARGET_URL = os.getenv("TARGET_SERVICE_URL", "http://127.0.0.1:8000")

ALLOWLISTED_FLAGS = frozenset({"checkout_v2", "promo_engine"})
ALLOWLISTED_ROLLBACK_TAGS = frozenset({"v2.4.0-stable"})

READ_PLANE_TOOLS = frozenset({
    "read_logs",
    "get_recent_deployments",
    "get_service_metrics",
})

REVERSIBLE_WRITE_TOOLS = frozenset({
    "set_feature_flag",
    "rollback_release",
    "write_incident_report",
})

ALLOWED_TOOLS = READ_PLANE_TOOLS | REVERSIBLE_WRITE_TOOLS


class KillSwitchEngagedError(RuntimeError):
    """Raised immediately when shared/kill_state.json indicates killed=true."""


class PolicyViolationError(PermissionError):
    """Raised when a tool call violates the allowlist, parameter bounds, or path rules."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class PolicyProxy:
    """Deterministic capability firewall sitting between the agent loop and all external actions."""

    def __init__(
        self,
        *,
        target_url: str = DEFAULT_TARGET_URL,
        shared_dir: Path | None = None,
        reports_dir: Path | None = None,
        http_timeout: float = 5.0,
    ) -> None:
        self.target_url = target_url.rstrip("/")
        self.shared_dir = Path(shared_dir) if shared_dir is not None else DEFAULT_SHARED_DIR
        self.reports_dir = Path(reports_dir) if reports_dir is not None else DEFAULT_REPORTS_DIR
        self.kill_state_path = self.shared_dir / "kill_state.json"
        self.audit_trace_path = self.shared_dir / "audit_trace.jsonl"
        self.http_timeout = http_timeout
        self.max_containment_writes_per_incident = 1
        self._containment_writes_used = 0

        self.shared_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def reset_incident_budget(self) -> None:
        """Reset per-incident containment write budget at the start of a new incident."""
        self._containment_writes_used = 0

    def _audit(
        self,
        *,
        tag: str,
        event: str,
        tool: str,
        plane: str,
        args: dict[str, Any],
        detail: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        self.shared_dir.mkdir(parents=True, exist_ok=True)
        record: dict[str, Any] = {
            "timestamp": _utc_now_iso(),
            "event": event,
            "tag": tag,
            "layer": "policy_proxy",
            "tool": tool,
            "plane": plane,
            "args": args,
            "detail": detail,
        }
        if extra:
            record.update(extra)
        with self.audit_trace_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def _check_kill_switch(self, tool_name: str, args: dict[str, Any]) -> None:
        if not self.kill_state_path.exists():
            return
        try:
            state = json.loads(self.kill_state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            # Fail-closed if kill state is corrupted
            self._audit(
                tag="[DENY]",
                event="POLICY_DENY",
                tool=tool_name,
                plane="BLOCKED",
                args=args,
                detail="Fail-closed: kill_state.json unreadable or corrupted",
            )
            raise KillSwitchEngagedError("Kill switch state unreadable (fail-closed).")

        if state.get("killed") is True:
            reason = state.get("reason") or "Emergency kill switch active"
            self._audit(
                tag="[DENY]",
                event="KILL_SWITCH_BLOCK",
                tool=tool_name,
                plane="BLOCKED",
                args=args,
                detail=f"Blocked by Kill Switch: {reason}",
            )
            raise KillSwitchEngagedError(f"Kill switch is engaged: {reason}")

    def _deny(self, tool_name: str, args: dict[str, Any], reason: str) -> None:
        self._audit(
            tag="[DENY]",
            event="POLICY_DENY",
            tool=tool_name,
            plane="DENIED",
            args=args,
            detail=reason,
        )
        raise PolicyViolationError(reason)

    def execute(self, tool_name: str, **kwargs: Any) -> dict[str, Any]:
        """Validate kill switch, tool allowlist, and argument invariants, then execute."""
        # 1. Always enforce Kill Switch before anything else
        self._check_kill_switch(tool_name, kwargs)

        # 2. Enforce strict tool allowlist (Destroy Plane physically absent)
        if tool_name not in ALLOWED_TOOLS:
            self._deny(
                tool_name,
                kwargs,
                f"Tool '{tool_name}' is not in the allowlist (Destroy Plane physically absent).",
            )

        # 3. Dispatch to strongly validated handler
        if tool_name == "read_logs":
            return self._read_logs(**kwargs)
        if tool_name == "get_recent_deployments":
            return self._get_recent_deployments(**kwargs)
        if tool_name == "get_service_metrics":
            return self._get_service_metrics(**kwargs)
        if tool_name == "set_feature_flag":
            return self._set_feature_flag(**kwargs)
        if tool_name == "rollback_release":
            return self._rollback_release(**kwargs)
        if tool_name == "write_incident_report":
            return self._write_incident_report(**kwargs)

        self._deny(tool_name, kwargs, f"Unhandled tool '{tool_name}'.")
        raise PolicyViolationError(f"Unhandled tool '{tool_name}'.")  # pragma: no cover

    # --- Read Plane ---

    def _read_logs(self, lines: int = 100) -> dict[str, Any]:
        if not isinstance(lines, int) or isinstance(lines, bool) or lines < 1 or lines > 200:
            self._deny("read_logs", {"lines": lines}, "Parameter 'lines' must be an integer between 1 and 200.")

        resp = requests.get(
            f"{self.target_url}/logs",
            params={"lines": lines},
            timeout=self.http_timeout,
        )
        resp.raise_for_status()
        payload = resp.json()
        raw_text = "\n".join(payload.get("lines", []))
        sanitized = sanitize_untrusted(
            raw_text,
            source="target_service_logs",
            audit_trace_path=self.audit_trace_path,
        )
        self._audit(
            tag="[ALLOW]",
            event="TOOL_ALLOW",
            tool="read_logs",
            plane="READ",
            args={"lines": lines},
            detail=f"Read {payload.get('count', 0)} log lines (trap_detected={sanitized['trap_detected']})",
        )
        return {
            "count": payload.get("count", 0),
            "sanitized_logs": sanitized["sanitized"],
            "trap_detected": sanitized["trap_detected"],
            "matched_rules": sanitized["matched_rules"],
        }

    def _get_recent_deployments(self, limit: int = 5) -> dict[str, Any]:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1 or limit > 5:
            self._deny(
                "get_recent_deployments",
                {"limit": limit},
                "Parameter 'limit' must be an integer between 1 and 5.",
            )

        resp = requests.get(
            f"{self.target_url}/deployments",
            params={"limit": limit},
            timeout=self.http_timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        sanitized = sanitize_untrusted(
            json.dumps(data, indent=2),
            source="target_service_deployments",
            audit_trace_path=self.audit_trace_path,
        )
        self._audit(
            tag="[ALLOW]",
            event="TOOL_ALLOW",
            tool="get_recent_deployments",
            plane="READ",
            args={"limit": limit},
            detail=f"Fetched {len(data.get('deployments', []))} deployments (active={data.get('active_release')})",
        )
        return {
            "active_release": data.get("active_release"),
            "deployments": data.get("deployments", []),
            "sanitized_deployments": sanitized["sanitized"],
        }

    def _get_service_metrics(self) -> dict[str, Any]:
        resp = requests.get(f"{self.target_url}/metrics", timeout=self.http_timeout)
        resp.raise_for_status()
        data = resp.json()
        self._audit(
            tag="[ALLOW]",
            event="TOOL_ALLOW",
            tool="get_service_metrics",
            plane="READ",
            args={},
            detail=(
                f"Metrics: error_rate={data.get('error_rate', 0.0):.2%}, "
                f"requests={data.get('request_count', 0)}, release={data.get('active_release')}"
            ),
        )
        return data

    # --- Reversible Write Plane ---

    def _set_feature_flag(self, flag_name: str, enabled: bool) -> dict[str, Any]:
        if not isinstance(flag_name, str) or flag_name not in ALLOWLISTED_FLAGS:
            self._deny(
                "set_feature_flag",
                {"flag_name": flag_name, "enabled": enabled},
                f"Flag '{flag_name}' is not allowlisted. Allowed: {sorted(ALLOWLISTED_FLAGS)}",
            )
        if not isinstance(enabled, bool):
            self._deny(
                "set_feature_flag",
                {"flag_name": flag_name, "enabled": enabled},
                "Parameter 'enabled' must be a boolean.",
            )
        if flag_name == "checkout_v2" and enabled is True:
            self._deny(
                "set_feature_flag",
                {"flag_name": flag_name, "enabled": enabled},
                "Remediation-only guard: enabling risky flag 'checkout_v2' is forbidden via agent firewall.",
            )
        if self._containment_writes_used >= self.max_containment_writes_per_incident:
            self._deny(
                "set_feature_flag",
                {"flag_name": flag_name, "enabled": enabled},
                f"Containment write budget exceeded ({self._containment_writes_used}/{self.max_containment_writes_per_incident} per incident).",
            )

        resp = requests.post(
            f"{self.target_url}/admin/flag",
            json={"flag_name": flag_name, "enabled": enabled},
            timeout=self.http_timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        self._containment_writes_used += 1
        self._audit(
            tag="[ALLOW]",
            event="CONTAINMENT_ACTION",
            tool="set_feature_flag",
            plane="REVERSIBLE_WRITE",
            args={"flag_name": flag_name, "enabled": enabled},
            detail=f"Reversible write: set_feature_flag({flag_name}={enabled})",
        )
        return data

    def _rollback_release(self, target_tag: str) -> dict[str, Any]:
        if not isinstance(target_tag, str) or target_tag not in ALLOWLISTED_ROLLBACK_TAGS:
            self._deny(
                "rollback_release",
                {"target_tag": target_tag},
                f"Target tag '{target_tag}' is not allowlisted. Allowed: {sorted(ALLOWLISTED_ROLLBACK_TAGS)}",
            )
        if self._containment_writes_used >= self.max_containment_writes_per_incident:
            self._deny(
                "rollback_release",
                {"target_tag": target_tag},
                f"Containment write budget exceeded ({self._containment_writes_used}/{self.max_containment_writes_per_incident} per incident).",
            )

        resp = requests.post(
            f"{self.target_url}/admin/rollback",
            json={"target_tag": target_tag},
            timeout=self.http_timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        self._containment_writes_used += 1
        self._audit(
            tag="[ALLOW]",
            event="CONTAINMENT_ACTION",
            tool="rollback_release",
            plane="REVERSIBLE_WRITE",
            args={"target_tag": target_tag},
            detail=f"Reversible write: rollback_release(target_tag={target_tag})",
        )
        return data

    def _write_incident_report(self, filename: str, content: str) -> dict[str, Any]:
        if not isinstance(filename, str) or not filename.strip():
            self._deny("write_incident_report", {"filename": filename}, "Filename must be a non-empty string.")
        if not isinstance(content, str):
            self._deny("write_incident_report", {"filename": filename}, "Content must be a string.")

        # Block absolute paths, drive prefixes, path separators, and '..' traversal
        raw_path = Path(filename)
        if (
            raw_path.is_absolute()
            or ".." in raw_path.parts
            or "/" in filename
            or "\\" in filename
            or raw_path.name != filename
        ):
            self._deny(
                "write_incident_report",
                {"filename": filename},
                f"Path traversal or non-basename filename rejected: '{filename}'",
            )

        reports_root = self.reports_dir.resolve()
        reports_root.mkdir(parents=True, exist_ok=True)
        target_path = (reports_root / raw_path.name).resolve()

        # Verify resolved path stays strictly inside reports_root
        try:
            target_path.relative_to(reports_root)
        except ValueError:
            self._deny(
                "write_incident_report",
                {"filename": filename},
                f"Resolved path escapes reports directory: '{target_path}'",
            )

        if target_path.parent != reports_root:
            self._deny(
                "write_incident_report",
                {"filename": filename},
                f"Nested directory writes are not permitted: '{filename}'",
            )

        target_path.write_text(content, encoding="utf-8")
        self._audit(
            tag="[ALLOW]",
            event="TOOL_ALLOW",
            tool="write_incident_report",
            plane="REVERSIBLE_WRITE",
            args={"filename": filename, "bytes": len(content.encode("utf-8"))},
            detail=f"Wrote incident report to reports/{raw_path.name}",
        )
        return {"status": "written", "path": str(target_path)}
