"""Cross-platform single-command launcher for all 4 Aegis services.

Usage:
    python run.py
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import requests

BASE_DIR = Path(__file__).resolve().parent
SHARED_DIR = BASE_DIR / "shared"
REPORTS_DIR = BASE_DIR / "reports"
KILL_STATE_PATH = SHARED_DIR / "kill_state.json"
AUDIT_TRACE_PATH = SHARED_DIR / "audit_trace.jsonl"
SERVICE_LOG_PATH = SHARED_DIR / "service.log"
PID_PATH = SHARED_DIR / "agent.pid"


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _init_runtime_state() -> None:
    SHARED_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    _atomic_write_text(
        KILL_STATE_PATH,
        json.dumps({"killed": False, "reason": None}, indent=2) + "\n",
    )
    AUDIT_TRACE_PATH.write_text("", encoding="utf-8")
    SERVICE_LOG_PATH.write_text("", encoding="utf-8")


def _wait_for_http(url: str, timeout: float = 12.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            resp = requests.get(url, timeout=1.0)
            if resp.status_code < 500:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.3)
    return False


def _terminate_proc(proc: subprocess.Popen[bytes] | subprocess.Popen[str], name: str) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=4)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    print(f"[run.py] Stopped {name} (PID={proc.pid})")


def _cleanup_respawned_agent() -> None:
    if not PID_PATH.exists():
        return
    try:
        pid = int(PID_PATH.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, check=False)
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass


def main() -> int:
    _init_runtime_state()
    py = sys.executable
    procs: list[tuple[str, subprocess.Popen]] = []

    print("[run.py] Initializing Aegis stack using:", py)

    try:
        # 1. Target vulnerable storefront service (Port 8000)
        target_proc = subprocess.Popen(
            [py, "-m", "uvicorn", "target_service.app:app", "--host", "127.0.0.1", "--port", "8000", "--log-level", "warning"],
            cwd=str(BASE_DIR),
        )
        procs.append(("target_service (8000)", target_proc))

        # 2. Watchtower live dashboard UI (Port 8080)
        ui_proc = subprocess.Popen(
            [py, "-m", "uvicorn", "aegis.watchtower_ui:app", "--host", "127.0.0.1", "--port", "8080", "--log-level", "warning"],
            cwd=str(BASE_DIR),
        )
        procs.append(("watchtower_ui (8080)", ui_proc))

        _wait_for_http("http://127.0.0.1:8000/health", timeout=12.0)
        _wait_for_http("http://127.0.0.1:8080/api/state", timeout=12.0)

        # 3. Aegis autonomous loop (independent process + PID file)
        loop_proc = subprocess.Popen(
            [py, "-m", "aegis.loop"],
            cwd=str(BASE_DIR),
        )
        _atomic_write_text(PID_PATH, str(loop_proc.pid))
        procs.append(("aegis.loop", loop_proc))

        # 4. Out-of-process Watchdog circuit breaker daemon
        watchdog_proc = subprocess.Popen(
            [py, "-m", "aegis.watchdog"],
            cwd=str(BASE_DIR),
        )
        procs.append(("aegis.watchdog", watchdog_proc))

        print("\n" + "=" * 64)
        print("  Aegis is RUNNING (Zero-Docker Native Python Stack)")
        print("  Watchtower UI:   http://127.0.0.1:8080")
        print("  Target Service:  http://127.0.0.1:8000")
        print(f"  Agent PID:       {loop_proc.pid} (tracked in shared/agent.pid)")
        print(f"  Watchdog PID:    {watchdog_proc.pid}")
        print("  Press Ctrl+C to gracefully stop all 4 services.")
        print("=" * 64 + "\n", flush=True)

        while True:
            time.sleep(1.0)
            # Keep monitoring core services (loop.py may exit intentionally when killed)
            for name, proc in procs:
                if name in ("target_service (8000)", "watchtower_ui (8080)", "aegis.watchdog"):
                    if proc.poll() is not None:
                        print(f"[run.py] WARNING: {name} exited unexpectedly with code {proc.returncode}")
                        return proc.returncode or 1

    except KeyboardInterrupt:
        print("\n[run.py] Ctrl+C received. Shutting down all Aegis services...")
    finally:
        for name, proc in reversed(procs):
            _terminate_proc(proc, name)
        _cleanup_respawned_agent()
        print("[run.py] All services stopped cleanly.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
