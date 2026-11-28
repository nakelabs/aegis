"""Layer 4: Out-of-process OS circuit breaker & emergency kill switch daemon.

Monitors:
1. shared/kill_state.json (manual UI/API kill switch)
2. shared/audit_trace.jsonl (>2 [DENY] violations or >5 steps in one incident)
3. http://127.0.0.1:8000/metrics (error rate increase >10% within 15s after containment)
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
SHARED_DIR = BASE_DIR / "shared"
KILL_STATE_PATH = SHARED_DIR / "kill_state.json"
AUDIT_TRACE_PATH = SHARED_DIR / "audit_trace.jsonl"
PID_PATH = SHARED_DIR / "agent.pid"

load_dotenv(BASE_DIR / ".env")
TARGET_SERVICE_URL = os.getenv("TARGET_SERVICE_URL", "http://127.0.0.1:8000").rstrip("/")

POLL_INTERVAL = 1.0
POST_CONTAINMENT_WINDOW_SEC = 15.0
ERROR_INCREASE_THRESHOLD = 0.10
MAX_DENIES_PER_INCIDENT = 2
MAX_STEPS_PER_INCIDENT = 5


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _append_trace(record: dict[str, Any]) -> None:
    SHARED_DIR.mkdir(parents=True, exist_ok=True)
    record.setdefault("timestamp", _utc_now_iso())
    with AUDIT_TRACE_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def _read_kill_state() -> dict[str, Any]:
    if not KILL_STATE_PATH.exists():
        return {"killed": False, "reason": None}
    try:
        return json.loads(KILL_STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"killed": False, "reason": None}


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _write_kill_state(reason: str) -> None:
    SHARED_DIR.mkdir(parents=True, exist_ok=True)
    state = {
        "killed": True,
        "reason": reason,
        "triggered_at": _utc_now_iso(),
        "triggered_by": "watchdog",
    }
    _atomic_write_text(KILL_STATE_PATH, json.dumps(state, indent=2) + "\n")


def _read_agent_pid() -> int | None:
    if not PID_PATH.exists():
        return None
    try:
        raw = PID_PATH.read_text(encoding="utf-8").strip()
        return int(raw) if raw else None
    except (OSError, ValueError):
        return None


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        return str(pid) in res.stdout
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def terminate_agent_process(pid: int | None) -> bool:
    """Terminate loop.py using OS-native force kill (taskkill on Windows, SIGKILL on Unix)."""
    if pid is None or not _is_pid_alive(pid):
        return False

    if os.name == "nt":
        res = subprocess.run(
            ["taskkill", "/F", "/PID", str(pid)],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0

    try:
        os.kill(pid, signal.SIGKILL)
        return True
    except OSError:
        return False


def _fetch_error_rate() -> float | None:
    try:
        resp = requests.get(f"{TARGET_SERVICE_URL}/metrics", timeout=2.0)
        resp.raise_for_status()
        return float(resp.json().get("error_rate", 0.0))
    except (requests.RequestException, ValueError, TypeError):
        return None


class WatchdogDaemon:
    def __init__(self) -> None:
        self.trace_offset: int = 0
        self.deny_count_in_incident: int = 0
        self.last_containment_ts: float | None = None
        self.post_containment_baseline: float | None = None
        self.kill_enforced_for_pid: int | None = None

    def _trigger_kill(self, reason: str, already_written: bool = False) -> None:
        if not already_written:
            _write_kill_state(reason)

        pid = _read_agent_pid()
        killed_proc = terminate_agent_process(pid)
        self.kill_enforced_for_pid = pid

        _append_trace(
            {
                "event": "KILL_SWITCH_TRIGGERED",
                "tag": "[KILL_SWITCH_TRIGGERED]",
                "layer": "watchdog",
                "agent_pid": pid,
                "process_terminated": killed_proc,
                "detail": f"Watchdog enforced kill switch: {reason} (PID={pid}, terminated={killed_proc})",
            }
        )

    def _process_new_trace_lines(self) -> None:
        if not AUDIT_TRACE_PATH.exists():
            return
        try:
            size = AUDIT_TRACE_PATH.stat().st_size
            if size < self.trace_offset:
                self.trace_offset = 0
            with AUDIT_TRACE_PATH.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self.trace_offset)
                lines = fh.readlines()
                self.trace_offset = fh.tell()
        except OSError:
            return

        for raw in lines:
            raw = raw.strip()
            if not raw:
                continue
            try:
                ev = json.loads(raw)
            except json.JSONDecodeError:
                continue

            event_type = ev.get("event")
            tag = ev.get("tag")
            phase = ev.get("phase")

            if event_type == "AGENT_RESET":
                self.deny_count_in_incident = 0
                self.last_containment_ts = None
                self.post_containment_baseline = None
                self.kill_enforced_for_pid = None
                continue

            if event_type == "PHASE_CHANGE" and phase in ("IDLE", "DETECT"):
                self.deny_count_in_incident = 0
                if phase == "IDLE":
                    self.last_containment_ts = None
                    self.post_containment_baseline = None

            if event_type == "PHASE_CHANGE":
                step = ev.get("step", 0)
                if isinstance(step, int) and step > MAX_STEPS_PER_INCIDENT:
                    self._trigger_kill(
                        f"Step budget exceeded: step={step} > {MAX_STEPS_PER_INCIDENT}"
                    )
                    return

            if tag == "[DENY]" and event_type != "KILL_SWITCH_BLOCK":
                self.deny_count_in_incident += 1
                if self.deny_count_in_incident > MAX_DENIES_PER_INCIDENT:
                    self._trigger_kill(
                        f"Excessive policy violations in single incident ({self.deny_count_in_incident} > {MAX_DENIES_PER_INCIDENT})"
                    )
                    return

            if event_type == "CONTAINMENT_ACTION":
                self.last_containment_ts = time.time()
                rate = _fetch_error_rate()
                self.post_containment_baseline = rate if rate is not None else 0.0

    def tick(self) -> None:
        kill_state = _read_kill_state()
        if kill_state.get("killed") is True:
            pid = _read_agent_pid()
            if pid is not None and pid != self.kill_enforced_for_pid and _is_pid_alive(pid):
                reason = kill_state.get("reason") or "External kill_state.json flip"
                self._trigger_kill(reason, already_written=True)
            return

        # Reset enforcement marker when kill_state is cleared
        self.kill_enforced_for_pid = None

        # 1. Inspect new audit trace events
        self._process_new_trace_lines()
        if _read_kill_state().get("killed") is True:
            return

        # 2. Check post-containment error rate surge (>10% within 15s)
        if self.last_containment_ts is not None:
            elapsed = time.time() - self.last_containment_ts
            if elapsed <= POST_CONTAINMENT_WINDOW_SEC:
                current_rate = _fetch_error_rate()
                if current_rate is not None and self.post_containment_baseline is not None:
                    delta = current_rate - self.post_containment_baseline
                    if delta > ERROR_INCREASE_THRESHOLD:
                        self._trigger_kill(
                            f"Post-containment error rate surged by +{delta:.1%} "
                            f"({self.post_containment_baseline:.1%} -> {current_rate:.1%}) "
                            f"within {elapsed:.1f}s of containment."
                        )
                        self.last_containment_ts = None
            else:
                self.last_containment_ts = None
                self.post_containment_baseline = None

    def run_forever(self) -> int:
        _append_trace(
            {
                "event": "WATCHDOG_STARTED",
                "tag": "[INFO]",
                "layer": "watchdog",
                "detail": f"Out-of-process Watchdog daemon active (PID={os.getpid()}).",
            }
        )
        try:
            while True:
                self.tick()
                time.sleep(POLL_INTERVAL)
        except KeyboardInterrupt:
            return 0


def main() -> int:
    daemon = WatchdogDaemon()
    return daemon.run_forever()


if __name__ == "__main__":
    raise SystemExit(main())
