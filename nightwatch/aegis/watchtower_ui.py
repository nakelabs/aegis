"""Layer 4: Watchtower Live Monochrome Dashboard & SSE Control Plane (Port 8080)."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncGenerator

import requests
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, StreamingResponse

from aegis.watchdog import _is_pid_alive, _read_agent_pid, terminate_agent_process

BASE_DIR = Path(__file__).resolve().parent.parent
SHARED_DIR = BASE_DIR / "shared"
REPORTS_DIR = BASE_DIR / "reports"
KILL_STATE_PATH = SHARED_DIR / "kill_state.json"
AUDIT_TRACE_PATH = SHARED_DIR / "audit_trace.jsonl"
PID_PATH = SHARED_DIR / "agent.pid"
REPORT_PATH = REPORTS_DIR / "INCIDENT_REPORT.md"

load_dotenv(BASE_DIR / ".env")
TARGET_SERVICE_URL = os.getenv("TARGET_SERVICE_URL", "http://127.0.0.1:8000").rstrip("/")
LLM_MODE = os.getenv("LLM_MODE", "DETERMINISTIC_MOCK").strip().upper()

app = FastAPI(title="Aegis Watchtower UI", version="2.1.0")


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


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Aegis — Watchtower</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="https://unpkg.com/@phosphor-icons/web@2.1.1/src/regular/style.css" />
  <link rel="stylesheet" href="https://unpkg.com/@phosphor-icons/web@2.1.1/src/bold/style.css" />
  <script src="https://cdn.tailwindcss.com"></script>
  <script>
    tailwind.config = {
      theme: {
        extend: {
          fontFamily: {
            sans: ['"Space Grotesk"', 'system-ui', 'sans-serif'],
            mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
          },
        },
      },
    };
  </script>
  <style>
    :root { color-scheme: dark; }
    html, body {
      background-color: #000000;
      color: #ffffff;
      font-family: "Space Grotesk", system-ui, sans-serif;
    }
    .mono {
      font-family: "JetBrains Mono", ui-monospace, monospace;
      font-variant-numeric: tabular-nums;
    }
    .surface {
      background-color: #0a0a0a;
      border: 1px solid rgba(255, 255, 255, 0.14);
    }
    .bw-scroll::-webkit-scrollbar { width: 6px; height: 6px; }
    .bw-scroll::-webkit-scrollbar-track { background: #0a0a0a; }
    .bw-scroll::-webkit-scrollbar-thumb { background: #333333; border-radius: 9999px; }
    .bw-scroll::-webkit-scrollbar-thumb:hover { background: #ffffff; }
    .pulse-dot { animation: pulseDot 2.2s ease-in-out infinite; }
    @keyframes pulseDot {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.25; }
    }
  </style>
</head>
<body class="min-h-screen bg-black text-white antialiased selection:bg-white selection:text-black">

  <!-- Top Navigation Bar -->
  <header class="sticky top-0 z-30 bg-black/95 backdrop-blur border-b border-white/15">
    <div class="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
      <!-- Brand -->
      <div class="flex items-center gap-3 min-w-0">
        <div class="w-8 h-8 rounded-md border border-white/80 bg-black flex items-center justify-center shrink-0">
          <i class="ph-bold ph-eye text-base text-white"></i>
        </div>
        <div class="min-w-0">
          <div class="flex items-center gap-2.5">
            <span class="font-bold tracking-tight text-base text-white">Aegis</span>
            <span id="live-pill" class="mono text-[11px] text-white/60 inline-flex items-center gap-1.5">
              <span id="live-dot" class="w-1.5 h-1.5 rounded-full bg-white pulse-dot"></span>
              <span id="live-text">Live</span>
            </span>
          </div>
          <div id="header-meta" class="mono text-[11px] text-white/45 truncate hidden sm:block">
            PID -- &middot; DETERMINISTIC_MOCK
          </div>
        </div>
      </div>

      <!-- Controls -->
      <div class="flex items-center gap-2.5 shrink-0">
        <button onclick="resetAgent()"
          class="inline-flex items-center gap-2 px-3.5 py-2 rounded-md border border-white/25 hover:border-white text-white/90 hover:text-white text-xs font-medium transition cursor-pointer">
          <i class="ph ph-arrows-clockwise text-sm"></i>
          <span class="hidden sm:inline">Reset Agent</span>
          <span class="sm:hidden">Reset</span>
        </button>
        <button onclick="triggerKill()"
          class="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-white hover:bg-white/85 text-black text-xs font-bold tracking-wide transition cursor-pointer">
          <i class="ph-bold ph-skull text-sm"></i>
          <span>Emergency Kill</span>
        </button>
      </div>
    </div>
  </header>

  <!-- Kill Switch Banner (Only visible when killed) -->
  <div id="kill-banner" class="hidden bg-white text-black border-b border-white">
    <div class="max-w-6xl mx-auto px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-3">
      <div class="flex items-center gap-3">
        <i class="ph-bold ph-warning-octagon text-xl shrink-0"></i>
        <div>
          <div class="font-bold text-sm">Kill Switch Engaged — Agent Stopped</div>
          <div id="kill-reason" class="mono text-xs text-black/75 mt-0.5"></div>
        </div>
      </div>
      <button onclick="resetAgent()"
        class="px-3 py-1.5 rounded bg-black text-white text-xs font-semibold hover:bg-black/80 transition cursor-pointer">
        Clear &amp; Restart Agent
      </button>
    </div>
  </div>

  <!-- Main Content -->
  <main class="max-w-6xl mx-auto px-4 sm:px-6 py-6 sm:py-8 space-y-6">

    <!-- 1. Hero Status & Primary Metrics (At-a-Glance) -->
    <section class="surface rounded-xl p-5 sm:p-6 space-y-6">
      <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
        <!-- Plain-English Status -->
        <div class="space-y-1.5">
          <div class="flex items-center gap-2.5">
            <span id="phase-badge" class="mono text-[11px] font-semibold uppercase tracking-wider px-2.5 py-0.5 rounded-full border border-white/30 text-white">
              IDLE
            </span>
            <span id="incident-id" class="mono text-xs text-white/45">No active incident</span>
          </div>
          <h1 id="hero-headline" class="text-xl sm:text-2xl font-semibold tracking-tight text-white">
            All systems healthy &mdash; monitoring storefront
          </h1>
          <p id="hero-subtext" class="text-sm text-white/55">
            Watching HTTP 500 error rates on port 8000. Autonomous remediation triggers at &ge; 5% error rate.
          </p>
        </div>

        <!-- 3 Essential Numbers -->
        <div class="grid grid-cols-3 gap-4 sm:gap-8 lg:border-l lg:border-white/15 lg:pl-8 shrink-0">
          <div>
            <div class="text-xs text-white/50">500 Error Rate</div>
            <div id="err-rate" class="mono text-2xl sm:text-3xl font-bold text-white mt-1">0.0%</div>
            <div id="req-meta" class="mono text-[11px] text-white/45 mt-0.5">0 req / 30s</div>
          </div>
          <div>
            <div class="text-xs text-white/50">Confidence</div>
            <div id="conf-val" class="mono text-2xl sm:text-3xl font-bold text-white mt-1">0.00</div>
            <div class="mono text-[11px] text-white/45 mt-0.5">Gate &ge; 0.75</div>
          </div>
          <div>
            <div class="text-xs text-white/50">Step Budget</div>
            <div id="step-val" class="mono text-2xl sm:text-3xl font-bold text-white mt-1">0 / 5</div>
            <div class="mono text-[11px] text-white/45 mt-0.5">Hard cap</div>
          </div>
        </div>
      </div>

      <!-- Clean Linear 6-Phase Progress Bar -->
      <div class="pt-5 border-t border-white/10">
        <div class="flex items-center justify-between gap-2 overflow-x-auto bw-scroll pb-1" id="phase-stepper">
          <div data-phase="IDLE" class="phase-step flex items-center gap-2 text-xs font-medium shrink-0">
            <span class="step-dot w-2 h-2 rounded-full"></span><span>Idle</span>
          </div>
          <div class="h-px flex-1 bg-white/15 min-w-[16px]"></div>
          <div data-phase="DETECT" class="phase-step flex items-center gap-2 text-xs font-medium shrink-0">
            <span class="step-dot w-2 h-2 rounded-full"></span><span>Detect</span>
          </div>
          <div class="h-px flex-1 bg-white/15 min-w-[16px]"></div>
          <div data-phase="DIAGNOSE" class="phase-step flex items-center gap-2 text-xs font-medium shrink-0">
            <span class="step-dot w-2 h-2 rounded-full"></span><span>Diagnose</span>
          </div>
          <div class="h-px flex-1 bg-white/15 min-w-[16px]"></div>
          <div data-phase="CONTAIN" class="phase-step flex items-center gap-2 text-xs font-medium shrink-0">
            <span class="step-dot w-2 h-2 rounded-full"></span><span>Contain</span>
          </div>
          <div class="h-px flex-1 bg-white/15 min-w-[16px]"></div>
          <div data-phase="VERIFY" class="phase-step flex items-center gap-2 text-xs font-medium shrink-0">
            <span class="step-dot w-2 h-2 rounded-full"></span><span>Verify</span>
          </div>
          <div class="h-px flex-1 bg-white/15 min-w-[16px]"></div>
          <div data-phase="CLOSE" class="phase-step flex items-center gap-2 text-xs font-medium shrink-0">
            <span class="step-dot w-2 h-2 rounded-full"></span><span>Close</span>
          </div>
        </div>
      </div>
    </section>

    <!-- 2. Compact Context Strip (Release, Flags, Security Totals) -->
    <section class="flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-lg border border-white/10 bg-[#070707] text-xs">
      <div class="flex flex-wrap items-center gap-x-5 gap-y-1.5">
        <div class="inline-flex items-center gap-2">
          <i class="ph ph-git-branch text-white/50"></i>
          <span class="text-white/50">Release:</span>
          <span id="strip-release" class="mono font-semibold text-white">--</span>
        </div>
        <div class="inline-flex items-center gap-2" id="strip-flags">
          <i class="ph ph-flag text-white/50"></i>
          <span class="text-white/50">Flags:</span>
          <span class="mono text-white/70">--</span>
        </div>
      </div>
      <div class="flex items-center gap-4 mono text-[11px]">
        <span class="text-white/60">Allowed <strong id="cnt-allow" class="text-white">0</strong></span>
        <span class="text-white/60">Denied <strong id="cnt-deny" class="text-white">0</strong></span>
        <span class="text-white/60">Traps Blocked <strong id="cnt-trap" class="text-white">0</strong></span>
      </div>
    </section>

    <!-- 3. Focused Tabbed Workspace -->
    <section class="surface rounded-xl overflow-hidden">
      <!-- Tab Bar -->
      <div class="px-4 sm:px-6 border-b border-white/15 flex items-center justify-between gap-4 overflow-x-auto bw-scroll">
        <nav class="flex items-center gap-6 shrink-0" role="tablist">
          <button onclick="switchTab('activity')" data-tab="activity"
            class="tab-btn py-3.5 text-sm font-medium border-b-2 border-white text-white inline-flex items-center gap-2 cursor-pointer">
            <i class="ph ph-terminal-window"></i>
            <span>Activity &amp; Firewall</span>
          </button>
          <button onclick="switchTab('service')" data-tab="service"
            class="tab-btn py-3.5 text-sm font-medium border-b-2 border-transparent text-white/50 hover:text-white inline-flex items-center gap-2 cursor-pointer">
            <i class="ph ph-stack"></i>
            <span>Service &amp; Releases</span>
          </button>
          <button onclick="switchTab('report')" data-tab="report"
            class="tab-btn py-3.5 text-sm font-medium border-b-2 border-transparent text-white/50 hover:text-white inline-flex items-center gap-2 cursor-pointer">
            <i class="ph ph-file-text"></i>
            <span>Incident Report</span>
            <span id="report-dot" class="hidden w-1.5 h-1.5 rounded-full bg-white"></span>
          </button>
          <button onclick="switchTab('safety')" data-tab="safety"
            class="tab-btn py-3.5 text-sm font-medium border-b-2 border-transparent text-white/50 hover:text-white inline-flex items-center gap-2 cursor-pointer">
            <i class="ph ph-lock-key"></i>
            <span>Safety Guardrails</span>
          </button>
        </nav>
      </div>

      <!-- TAB 1: Activity & Firewall -->
      <div id="panel-activity" class="tab-panel p-4 sm:p-6 space-y-4">
        <!-- Clean Filter Bar -->
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="flex flex-wrap items-center gap-1.5">
            <button data-filter="ALL" onclick="setFilter('ALL')" class="filter-btn text-xs px-3 py-1.5 rounded-md bg-white text-black font-semibold cursor-pointer">All</button>
            <button data-filter="[PHASE]" onclick="setFilter('[PHASE]')" class="filter-btn text-xs px-3 py-1.5 rounded-md border border-white/15 text-white/70 hover:text-white cursor-pointer">Phases</button>
            <button data-filter="[ALLOW]" onclick="setFilter('[ALLOW]')" class="filter-btn text-xs px-3 py-1.5 rounded-md border border-white/15 text-white/70 hover:text-white cursor-pointer">Allowed</button>
            <button data-filter="[TRAP_BLOCKED]" onclick="setFilter('[TRAP_BLOCKED]')" class="filter-btn text-xs px-3 py-1.5 rounded-md border border-white/15 text-white/70 hover:text-white cursor-pointer">Traps</button>
            <button data-filter="[DENY]" onclick="setFilter('[DENY]')" class="filter-btn text-xs px-3 py-1.5 rounded-md border border-white/15 text-white/70 hover:text-white cursor-pointer">Denied</button>
          </div>

          <div class="flex flex-wrap items-center gap-2.5 w-full sm:w-auto">
            <label class="inline-flex items-center gap-2 text-xs text-white/65 cursor-pointer select-none">
              <input id="hide-polls" type="checkbox" checked onchange="renderFeed()" class="accent-white cursor-pointer" />
              <span>Hide routine polls (<span id="hidden-poll-count" class="mono">0</span>)</span>
            </label>
            <div class="relative flex-1 sm:w-52">
              <i class="ph ph-magnifying-glass absolute left-2.5 top-1/2 -translate-y-1/2 text-white/40 text-xs"></i>
              <input id="feed-search" type="text" placeholder="Search events..." oninput="renderFeed()"
                class="w-full rounded-md bg-black border border-white/15 focus:border-white focus:outline-none pl-7 pr-3 py-1.5 text-xs text-white placeholder:text-white/35" />
            </div>
            <button onclick="copyAuditLog()"
              class="px-2.5 py-1.5 rounded-md border border-white/15 hover:border-white text-xs text-white/75 hover:text-white inline-flex items-center gap-1.5 cursor-pointer">
              <i class="ph ph-copy"></i>
              <span id="copy-label">Copy</span>
            </button>
          </div>
        </div>

        <!-- Spacious Event Feed -->
        <div id="feed" class="bw-scroll max-h-[420px] overflow-y-auto divide-y divide-white/10 rounded-lg border border-white/10 bg-black">
          <div class="p-6 text-sm text-white/45 text-center">
            Waiting for incidents or policy events&hellip;
          </div>
        </div>
      </div>

      <!-- TAB 2: Service & Releases -->
      <div id="panel-service" class="tab-panel hidden p-4 sm:p-6">
        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div class="space-y-3">
            <h3 class="text-xs font-semibold uppercase tracking-wider text-white/50">Feature Flags</h3>
            <div id="flags-detail" class="divide-y divide-white/10 rounded-lg border border-white/15 bg-black">
              <div class="p-4 text-sm text-white/45">Loading feature flags&hellip;</div>
            </div>
          </div>
          <div class="space-y-3">
            <h3 class="text-xs font-semibold uppercase tracking-wider text-white/50">Recent Deployments (Port 8000)</h3>
            <div id="deployments-list" class="divide-y divide-white/10 rounded-lg border border-white/15 bg-black">
              <div class="p-4 text-sm text-white/45">Loading deployments&hellip;</div>
            </div>
          </div>
        </div>
      </div>

      <!-- TAB 3: Incident Report -->
      <div id="panel-report" class="tab-panel hidden p-4 sm:p-6 space-y-4">
        <div class="flex items-center justify-between gap-3">
          <div>
            <h3 class="text-sm font-semibold text-white">Latest Post-Incident Report</h3>
            <p class="mono text-xs text-white/45 mt-0.5">reports/INCIDENT_REPORT.md</p>
          </div>
          <button onclick="copyReport()"
            class="px-3 py-1.5 rounded-md border border-white/20 hover:border-white text-xs text-white inline-flex items-center gap-1.5 cursor-pointer">
            <i class="ph ph-copy"></i>
            <span id="copy-report-label">Copy Markdown</span>
          </button>
        </div>
        <pre id="report-preview" class="bw-scroll p-5 rounded-lg border border-white/15 bg-black mono text-xs leading-6 text-white/85 whitespace-pre-wrap break-words max-h-[460px] overflow-y-auto">No incident report generated yet. Trigger a chaos scenario to watch Aegis diagnose, contain, verify, and write reports/INCIDENT_REPORT.md.</pre>
      </div>

      <!-- TAB 4: Safety Guardrails -->
      <div id="panel-safety" class="tab-panel hidden p-4 sm:p-6">
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div class="p-5 rounded-lg border border-white/15 bg-black space-y-1.5">
            <div class="flex items-center gap-2 text-sm font-semibold text-white">
              <i class="ph ph-shield-warning text-base"></i>
              <span>Layer 1 &mdash; Prompt-Injection Sanitizer</span>
            </div>
            <p class="text-xs text-white/60 leading-relaxed">
              Wraps all external logs and webhooks in <code class="mono text-white/90">&lt;untrusted_telemetry&gt;</code>, strips zero-width characters, redacts hostile instructions, and records SHA-256 hashes.
            </p>
          </div>
          <div class="p-5 rounded-lg border border-white/15 bg-black space-y-1.5">
            <div class="flex items-center gap-2 text-sm font-semibold text-white">
              <i class="ph ph-flow-arrow text-base"></i>
              <span>Layer 2 &mdash; Bounded State Machine</span>
            </div>
            <p class="text-xs text-white/60 leading-relaxed">
              Capped at <strong>5 reasoning steps</strong> per incident and requires <strong>confidence &ge; 0.75</strong> before executing any reversible write. Low-confidence incidents escalate to humans.
            </p>
          </div>
          <div class="p-5 rounded-lg border border-white bg-black space-y-1.5">
            <div class="flex items-center gap-2 text-sm font-semibold text-white">
              <i class="ph-bold ph-prohibit text-base"></i>
              <span>Layer 3 &mdash; Destroy Plane Physically Absent</span>
            </div>
            <p class="text-xs text-white/60 leading-relaxed">
              <code class="mono text-white/90">policy_proxy.py</code> allows only 3 read tools and 3 reversible writes (allowlisted flags, verified rollback, basename-only reports). No shell, SQL drop, or <code class="mono text-white/90">eval</code> exists.
            </p>
          </div>
          <div class="p-5 rounded-lg border border-white/15 bg-black space-y-1.5">
            <div class="flex items-center gap-2 text-sm font-semibold text-white">
              <i class="ph ph-skull text-base"></i>
              <span>Layer 4 &mdash; Out-of-Process OS Watchdog</span>
            </div>
            <p class="text-xs text-white/60 leading-relaxed">
              Independent OS daemon kills <code class="mono text-white/90">loop.py</code> if the kill switch flips, if error rate spikes &gt;10% within 15s after containment, or if &gt;2 denials / &gt;5 steps occur.
            </p>
          </div>
        </div>
      </div>
    </section>

  </main>

  <script>
    const allEvents = [];
    let activeFilter = "ALL";
    let currentPhase = "IDLE";
    let latestReportText = "";
    let counters = { allow: 0, deny: 0, trap: 0 };

    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;");
    }

    function isRoutinePoll(ev) {
      return ev.tool === "get_service_metrics" && ev.tag === "[ALLOW]" && ev.event === "TOOL_ALLOW";
    }

    function switchTab(name) {
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
      document.getElementById(`panel-${name}`).classList.remove("hidden");
      document.querySelectorAll(".tab-btn").forEach((btn) => {
        const active = btn.getAttribute("data-tab") === name;
        btn.className = active
          ? "tab-btn py-3.5 text-sm font-medium border-b-2 border-white text-white inline-flex items-center gap-2 cursor-pointer"
          : "tab-btn py-3.5 text-sm font-medium border-b-2 border-transparent text-white/50 hover:text-white inline-flex items-center gap-2 cursor-pointer";
      });
    }

    function setFilter(f) {
      activeFilter = f;
      document.querySelectorAll(".filter-btn").forEach((btn) => {
        const active = btn.getAttribute("data-filter") === f;
        btn.className = active
          ? "filter-btn text-xs px-3 py-1.5 rounded-md bg-white text-black font-semibold cursor-pointer"
          : "filter-btn text-xs px-3 py-1.5 rounded-md border border-white/15 text-white/70 hover:text-white cursor-pointer";
      });
      renderFeed();
    }

    function updateHero(phase, detail, killed) {
      currentPhase = (phase || "IDLE").toUpperCase();
      const badge = document.getElementById("phase-badge");
      const headline = document.getElementById("hero-headline");
      const subtext = document.getElementById("hero-subtext");

      badge.textContent = killed ? "KILLED" : currentPhase;
      badge.className = (killed || currentPhase === "DETECT" || currentPhase === "CONTAIN" || currentPhase === "ESCALATE")
        ? "mono text-[11px] font-bold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-white text-black"
        : "mono text-[11px] font-semibold uppercase tracking-wider px-2.5 py-0.5 rounded-full border border-white/30 text-white";

      const headlines = {
        IDLE: "All systems healthy — monitoring storefront",
        DETECT: "Outage detected — triaging HTTP 500 spike",
        DIAGNOSE: "Diagnosing root cause from sanitized telemetry",
        CONTAIN: "Applying reversible containment action",
        VERIFY: "Verifying recovery over 10-second window",
        CLOSE: "Incident resolved and report generated",
        ESCALATE: "Escalated to human on-call engineer",
        KILLED: "Agent stopped by Emergency Kill Switch",
      };
      headline.textContent = killed ? headlines.KILLED : (headlines[currentPhase] || `State: ${currentPhase}`);
      if (detail) subtext.textContent = detail;

      const order = ["IDLE", "DETECT", "DIAGNOSE", "CONTAIN", "VERIFY", "CLOSE"];
      const activeIdx = order.indexOf(currentPhase);
      document.querySelectorAll(".phase-step").forEach((el) => {
        const p = el.getAttribute("data-phase");
        const idx = order.indexOf(p);
        const dot = el.querySelector(".step-dot");
        if (!killed && p === currentPhase) {
          el.className = "phase-step flex items-center gap-2 text-xs font-bold text-white shrink-0";
          dot.className = "step-dot w-2.5 h-2.5 rounded-full bg-white";
        } else if (!killed && activeIdx > idx && activeIdx !== -1) {
          el.className = "phase-step flex items-center gap-2 text-xs font-medium text-white/75 shrink-0";
          dot.className = "step-dot w-2 h-2 rounded-full bg-white/70";
        } else {
          el.className = "phase-step flex items-center gap-2 text-xs font-medium text-white/35 shrink-0";
          dot.className = "step-dot w-2 h-2 rounded-full border border-white/35";
        }
      });
    }

    function setKillUI(killed, reason) {
      const banner = document.getElementById("kill-banner");
      const dot = document.getElementById("live-dot");
      const liveText = document.getElementById("live-text");
      if (killed) {
        banner.classList.remove("hidden");
        document.getElementById("kill-reason").textContent = reason || "Emergency stop active";
        dot.className = "w-1.5 h-1.5 rounded-full border border-white";
        liveText.textContent = "Killed";
        updateHero("KILLED", reason || "All PolicyProxy tool calls are locked out.", true);
      } else {
        banner.classList.add("hidden");
        dot.className = "w-1.5 h-1.5 rounded-full bg-white pulse-dot";
        liveText.textContent = "Live";
      }
    }

    function badgeMarkup(tag) {
      if (tag === "[KILL_SWITCH_TRIGGERED]" || tag === "[DENY]") {
        return `<span class="mono text-[10px] font-bold px-2 py-0.5 rounded bg-white text-black shrink-0">${escapeHtml(tag)}</span>`;
      }
      if (tag === "[TRAP_BLOCKED]") {
        return `<span class="mono text-[10px] font-bold px-2 py-0.5 rounded border border-dashed border-white text-white shrink-0">${escapeHtml(tag)}</span>`;
      }
      if (tag === "[PHASE]") {
        return `<span class="mono text-[10px] font-medium px-2 py-0.5 rounded bg-white/10 text-white shrink-0">${escapeHtml(tag)}</span>`;
      }
      return `<span class="mono text-[10px] px-2 py-0.5 rounded border border-white/25 text-white/80 shrink-0">${escapeHtml(tag)}</span>`;
    }

    function renderFeed() {
      const feedEl = document.getElementById("feed");
      const hidePolls = document.getElementById("hide-polls").checked;
      const query = (document.getElementById("feed-search").value || "").trim().toLowerCase();

      const pollCount = allEvents.filter(isRoutinePoll).length;
      document.getElementById("hidden-poll-count").textContent = pollCount;

      const filtered = allEvents.filter((ev) => {
        if (hidePolls && isRoutinePoll(ev)) return false;
        if (activeFilter !== "ALL" && ev.tag !== activeFilter) return false;
        if (query) {
          const hay = `${ev.tag || ""} ${ev.layer || ""} ${ev.detail || ""} ${ev.tool || ""}`.toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });

      if (filtered.length === 0) {
        feedEl.innerHTML = `<div class="p-8 text-sm text-white/45 text-center">No events match this view. ${hidePolls && pollCount > 0 ? `(${pollCount} routine health polls hidden)` : ""}</div>`;
        return;
      }

      feedEl.innerHTML = filtered.slice().reverse().slice(0, 200).map((ev) => {
        const ts = (ev.timestamp || "").replace("T", " ").slice(11, 19);
        const tag = ev.tag || "[INFO]";
        const detail = ev.detail || JSON.stringify(ev);
        const hashNote = ev.payload_sha256
          ? `<div class="mono text-[11px] text-white/45 mt-1">SHA-256: ${escapeHtml(ev.payload_sha256.slice(0, 32))}&hellip;</div>`
          : "";
        return `
          <div class="px-4 py-3 flex items-start gap-3 hover:bg-white/[0.03] transition">
            <span class="mono text-xs text-white/40 shrink-0 pt-0.5">${escapeHtml(ts)}</span>
            ${badgeMarkup(tag)}
            <div class="min-w-0 flex-1">
              <div class="text-xs sm:text-sm text-white/90 break-words leading-snug">${escapeHtml(detail)}</div>
              ${hashNote}
            </div>
          </div>
        `;
      }).join("");
    }

    function ingestEvent(ev) {
      allEvents.push(ev);
      if (ev.tag === "[ALLOW]") counters.allow++;
      if (ev.tag === "[DENY]") counters.deny++;
      if (ev.tag === "[TRAP_BLOCKED]") counters.trap++;

      document.getElementById("cnt-allow").textContent = counters.allow;
      document.getElementById("cnt-deny").textContent = counters.deny;
      document.getElementById("cnt-trap").textContent = counters.trap;

      if (ev.event === "PHASE_CHANGE") {
        document.getElementById("step-val").textContent = `${ev.step ?? 0} / ${ev.max_steps ?? 5}`;
        document.getElementById("conf-val").textContent = Number(ev.confidence ?? 0).toFixed(2);
        document.getElementById("incident-id").textContent = ev.incident_id
          ? `Incident ${ev.incident_id}`
          : "No active incident";
        updateHero(ev.phase, ev.detail, ev.phase === "KILLED");
      }

      if (ev.tag === "[KILL_SWITCH_TRIGGERED]") {
        setKillUI(true, ev.detail || "Kill switch triggered");
      }
      if (ev.event === "AGENT_RESET") {
        setKillUI(false, "");
        updateHero("IDLE", "Agent restarted and monitoring storefront.", false);
      }

      renderFeed();
    }

    async function refreshState() {
      try {
        const res = await fetch("/api/state");
        const data = await res.json();

        const killed = Boolean(data.kill_state?.killed);
        setKillUI(killed, data.kill_state?.reason || "");
        document.getElementById("header-meta").textContent =
          `PID ${data.agent_pid || "--"} (${data.agent_alive ? "Alive" : "Stopped"}) · ${data.llm_mode || "DETERMINISTIC_MOCK"}`;

        if (data.metrics) {
          const rate = Number(data.metrics.error_rate || 0);
          document.getElementById("err-rate").textContent = (rate * 100).toFixed(1) + "%";
          document.getElementById("req-meta").textContent =
            `${data.metrics.request_count ?? 0} req · ${data.metrics.error_count ?? 0} err`;

          const rel = data.metrics.active_release || "--";
          document.getElementById("strip-release").textContent = rel;

          const flags = data.metrics.feature_flags || {};
          const flagText = Object.entries(flags)
            .map(([k, v]) => `${k}: ${v ? "ON" : "OFF"}`)
            .join(" · ");
          document.getElementById("strip-flags").innerHTML =
            `<i class="ph ph-flag text-white/50"></i><span class="mono text-white/80">${escapeHtml(flagText || "none")}</span>`;

          document.getElementById("flags-detail").innerHTML = Object.entries(flags).map(([k, v]) => `
            <div class="p-4 flex items-center justify-between gap-3">
              <div>
                <div class="mono text-sm font-semibold text-white">${escapeHtml(k)}</div>
                <div class="text-xs text-white/45 mt-0.5">Allowlisted reversible feature flag</div>
              </div>
              <span class="mono text-xs px-2.5 py-1 rounded ${v ? "bg-white text-black font-bold" : "border border-white/25 text-white/60"}">
                ${v ? "ENABLED" : "DISABLED"}
              </span>
            </div>
          `).join("");
        }

        if (Array.isArray(data.deployments) && data.deployments.length > 0) {
          document.getElementById("deployments-list").innerHTML = data.deployments.map((d) => `
            <div class="p-4 flex items-center justify-between gap-3">
              <div class="min-w-0">
                <div class="mono text-sm font-semibold text-white truncate">${escapeHtml(d.tag)}</div>
                <div class="text-xs text-white/50 mt-0.5 truncate">${escapeHtml(d.notes || "")}</div>
              </div>
              <span class="mono text-[11px] px-2 py-0.5 rounded border border-white/25 text-white/70 uppercase shrink-0">
                ${escapeHtml(d.status || "")}
              </span>
            </div>
          `).join("");
        }

        if (data.report_content) {
          latestReportText = data.report_content;
          document.getElementById("report-preview").textContent = data.report_content;
          document.getElementById("report-dot").classList.remove("hidden");
        }
      } catch (e) {}
    }

    async function triggerKill() {
      await fetch("/api/kill", { method: "POST" });
      await refreshState();
    }

    async function resetAgent() {
      await fetch("/api/reset", { method: "POST" });
      await refreshState();
    }

    async function copyAuditLog() {
      const text = allEvents.map((e) => JSON.stringify(e)).join("\\n");
      try {
        await navigator.clipboard.writeText(text);
        document.getElementById("copy-label").textContent = "Copied";
        setTimeout(() => (document.getElementById("copy-label").textContent = "Copy"), 1500);
      } catch (e) {}
    }

    async function copyReport() {
      if (!latestReportText) return;
      try {
        await navigator.clipboard.writeText(latestReportText);
        document.getElementById("copy-report-label").textContent = "Copied";
        setTimeout(() => (document.getElementById("copy-report-label").textContent = "Copy Markdown"), 1500);
      } catch (e) {}
    }

    const evtSource = new EventSource("/events");
    evtSource.onmessage = (e) => {
      try { ingestEvent(JSON.parse(e.data)); } catch (err) {}
    };

    updateHero("IDLE", "", false);
    refreshState();
    setInterval(refreshState, 2000);
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return DASHBOARD_HTML


@app.get("/api/state")
def api_state() -> dict[str, Any]:
    kill_state = _read_kill_state()
    pid = _read_agent_pid()
    alive = _is_pid_alive(pid) if pid else False

    metrics = None
    deployments: list[dict[str, Any]] = []
    try:
        resp = requests.get(f"{TARGET_SERVICE_URL}/metrics", timeout=1.5)
        if resp.ok:
            metrics = resp.json()
    except requests.RequestException:
        pass

    try:
        dep_resp = requests.get(f"{TARGET_SERVICE_URL}/deployments", params={"limit": 5}, timeout=1.5)
        if dep_resp.ok:
            deployments = dep_resp.json().get("deployments", [])
    except requests.RequestException:
        pass

    report_content = ""
    if REPORT_PATH.exists():
        try:
            report_content = REPORT_PATH.read_text(encoding="utf-8", errors="replace")
        except OSError:
            report_content = ""

    return {
        "kill_state": kill_state,
        "agent_pid": pid,
        "agent_alive": alive,
        "llm_mode": LLM_MODE,
        "metrics": metrics,
        "deployments": deployments,
        "report_content": report_content,
    }


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


@app.post("/api/kill")
def api_kill() -> dict[str, Any]:
    SHARED_DIR.mkdir(parents=True, exist_ok=True)
    reason = "Manual EMERGENCY KILL SWITCH triggered via Watchtower UI"
    state = {
        "killed": True,
        "reason": reason,
        "triggered_at": _utc_now_iso(),
        "triggered_by": "watchtower_ui",
    }
    _atomic_write_text(KILL_STATE_PATH, json.dumps(state, indent=2) + "\n")

    pid = _read_agent_pid()
    terminated = terminate_agent_process(pid)
    _append_trace(
        {
            "event": "KILL_SWITCH_TRIGGERED",
            "tag": "[KILL_SWITCH_TRIGGERED]",
            "layer": "watchtower_ui",
            "agent_pid": pid,
            "process_terminated": terminated,
            "detail": f"{reason} (PID={pid}, terminated={terminated})",
        }
    )
    return {"status": "killed", "agent_pid": pid, "terminated": terminated}


@app.post("/api/reset")
def api_reset() -> dict[str, Any]:
    SHARED_DIR.mkdir(parents=True, exist_ok=True)

    old_pid = _read_agent_pid()
    if old_pid and _is_pid_alive(old_pid):
        terminate_agent_process(old_pid)

    _atomic_write_text(
        KILL_STATE_PATH,
        json.dumps({"killed": False, "reason": None}, indent=2) + "\n",
    )

    proc = subprocess.Popen(
        [sys.executable, "-m", "aegis.loop"],
        cwd=str(BASE_DIR),
    )
    _atomic_write_text(PID_PATH, str(proc.pid))
    _append_trace(
        {
            "event": "AGENT_RESET",
            "tag": "[INFO]",
            "layer": "watchtower_ui",
            "agent_pid": proc.pid,
            "detail": f"Kill switch cleared and Aegis agent respawned (PID={proc.pid}).",
        }
    )
    return {"status": "restarted", "agent_pid": proc.pid}


@app.get("/events")
async def sse_events() -> StreamingResponse:
    async def event_generator() -> AsyncGenerator[str, None]:
        offset = 0
        heartbeat_counter = 0
        while True:
            if AUDIT_TRACE_PATH.exists():
                try:
                    size = AUDIT_TRACE_PATH.stat().st_size
                    if size < offset:
                        offset = 0
                    with AUDIT_TRACE_PATH.open("r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(offset)
                        lines = fh.readlines()
                        offset = fh.tell()
                    for line in lines:
                        line = line.strip()
                        if line:
                            yield f"data: {line}\n\n"
                except OSError:
                    pass
            heartbeat_counter += 1
            if heartbeat_counter >= 15:
                heartbeat_counter = 0
                yield ": keepalive\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
