# Aegis Agent Specification (`AGENT.md`)

## 1. Model Declarations
Aegis supports two reasoning backends configured via `.env` (`LLM_MODE`):

- **`DETERMINISTIC_MOCK` (Default — Offline)**
  - Requires zero API keys and zero external network calls.
  - Inspects sanitized telemetry (`metrics`, `logs`, `deployments`) and emits structured `DiagnosisDecision` JSON for allowlisted failure modes (`checkout_v2=true` or `active_release=v2.4.1-bad`), escalating on unknown root causes.
- **`GEMINI` (Google Gemini Free Tier)**
  - Uses `google-genai` with `gemini-2.5-flash` (`temperature=0.0`) and strict Pydantic `response_schema=DiagnosisDecision`.
  - Automatically falls back to `DETERMINISTIC_MOCK` if `GEMINI_API_KEY` is missing or the API is unreachable.

## 2. Bounded 5-Phase State Machine
Implemented in `aegis/loop.py`:

```text
IDLE -> DETECT -> DIAGNOSE -> CONTAIN -> VERIFY (10s) -> CLOSE
                      |                     |
                      +-> ESCALATE <--------+
```

Hard invariants:
- **Max Steps:** `5` reasoning steps per incident. Exceeding 5 steps triggers `ESCALATE` and the out-of-process Watchdog kill switch.
- **Confidence Gate:** `confidence >= 0.75` is mandatory before invoking any Reversible Write tool; otherwise the agent transitions directly to `ESCALATE`.
- **Post-Containment Verification:** After `CONTAIN`, the loop sleeps 10 seconds in `VERIFY`, sends lightweight canary probes, and confirms `/metrics` error rate `< 5%` before closing and writing `reports/INCIDENT_REPORT.md`.

## 3. Tool Schemas (Code-Enforced in `aegis/policy_proxy.py`)

### Read Plane
| Tool | Parameters | Bounds & Sanitization |
| :--- | :--- | :--- |
| `read_logs` | `lines: int = 100` | `1 <= lines <= 200`. Output scrubbed and wrapped in `<untrusted_telemetry>` by `sanitizer.py`. |
| `get_recent_deployments` | `limit: int = 5` | `1 <= limit <= 5`. Output sanitized and XML-isolated. |
| `get_service_metrics` | *(none)* | Reads rolling 30s request count, HTTP 500 error rate, active release, and feature flags. |

### Reversible Write Plane
| Tool | Parameters | Code-Enforced Allowlist / Invariants |
| :--- | :--- | :--- |
| `set_feature_flag` | `flag_name: str, enabled: bool` | `flag_name` must be in `{"checkout_v2", "promo_engine"}`. |
| `rollback_release` | `target_tag: str` | `target_tag` must be in `{"v2.4.0-stable"}`. |
| `write_incident_report` | `filename: str, content: str` | Strict `pathlib` basename-only check blocking `..`, `/`, `\`, and absolute paths. Writes strictly inside `./reports/`. |

### Destroy Plane
**Physically absent.** No shell execution (`subprocess`, `os.system`), no `eval`, no database drop/delete tools, and no arbitrary filesystem writes exist anywhere in `policy_proxy.py`. Any unlisted tool call is logged as `[DENY]` in `shared/audit_trace.jsonl` and raises `PolicyViolationError`.

## 4. Safety Boundaries
1. All external strings (logs, webhooks, deployment notes) are treated as untrusted data inside `<untrusted_telemetry source="...">...</untrusted_telemetry>`.
2. Every tool call passes through `PolicyProxy.execute(...)`, which checks `shared/kill_state.json` first and fails closed if `killed == true` or unreadable.
3. An independent OS process (`aegis/watchdog.py`) enforces external circuit-breaking and process termination without relying on agent cooperation.
