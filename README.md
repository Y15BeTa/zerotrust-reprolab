# ZeroTrust ReproLab — Fly.io Hack-mas 2026

[![CI](https://github.com/Y15BeTa/zerotrust-reprolab/actions/workflows/ci.yml/badge.svg)](https://github.com/Y15BeTa/zerotrust-reprolab/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-156e4d.svg)](LICENSE) [![Live Demo](https://img.shields.io/badge/Live%20Demo-zerotrust--inbox--carfx.sprites.app-156e4d)](https://zerotrust-inbox-carfx.sprites.app/)

**A personal research-reproducibility agent that lives on a Fly.io Sprite.**  
**Live Demo:** https://zerotrust-inbox-carfx.sprites.app  
**Submission pack (form copy, judge path, social drafts, deadline):** [SUBMISSION.md](SUBMISSION.md)

**56s narrated teaser (English TTS voice + burned-in captions):** [docs/zerotrust-reprolab-teaser.mp4](docs/zerotrust-reprolab-teaser.mp4)  
**46s real live-product walkthrough (unedited screen capture + captions):** [docs/zerotrust-reprolab-live-walkthrough.mp4](docs/zerotrust-reprolab-live-walkthrough.mp4)  
**76s full narrated cut:** [docs/zerotrust-reprolab-teaser-full-narrated.mp4](docs/zerotrust-reprolab-teaser-full-narrated.mp4)  
**All cuts (incl. 77s silent captioned backup):** [GitHub Release v5.0.0](https://github.com/Y15BeTa/zerotrust-reprolab/releases/tag/v5.0.0)

> **Stop running untrusted arXiv code on your laptop.** Use **Box** as a human-agent airlock: drop any untrusted research `.zip`, `.py`, `.pdf`, or paste an arXiv/GitHub URL. A hardware-isolated **Fly.io Sprite** with **0 API keys inside the VM** audits Python ASTs & prompt injections, executes clean benchmarks to plot publication-style figures straight back to **Box**, proves live that even a hijacked sandbox leaks **0 bytes** and gets **HTTP 403** from Fly.io's Box Connector Gateway, indexes verified findings into **Pinecone + DeepSeek** with citation-grounded Q&A and an explicit insufficient-evidence refusal, and wakes automatically every 30 minutes via native Fly.io Sprite `automations` with a visible watchdog run log.

![ZeroTrust ReproLab — Swiss Editorial Research Airlock & Live Generated Benchmark Figure](docs/v5_airlock_editorial.png)

![Citation-grounded Memory Ledger — verified sources in Box and evidence-floor trace](docs/v5_memory_citations.png)

![Insufficient-evidence refusal — out-of-scope question refused instead of hallucinated](docs/v5_memory_refusal.png)

![Containment Lab — labelled live checks + simulated transcript and real Box Connector HTTP 403 trace](docs/v5_containment_lab.png)

## Try It in 60 Seconds (Judge Path)

1. Open **[ZeroTrust ReproLab Live Demo](https://zerotrust-inbox-carfx.sprites.app)** — the header shows `0 SECRETS IN SPRITE`, `GATEWAYS: Box · DeepSeek · Pinecone`, the last watchdog run (`WATCHDOG: OK … · CRON */30M`), and **Download Audit JSON** snapshots the live evidence.
2. **Tab 01 · Airlock & Sandbox** — click **Seed 3 Research Bundles** → **Run Isolated Verification** (or paste a public arXiv / GitHub URL, or upload a `.zip`/`.py`/`.pdf`). Watch the Sprite AST-audit the bundles, execute `run_benchmark.py` with `python -I`, render `repro_benchmark_chart.png` back to `Box/Verified_Research/`, and quarantine the Trojan bundle to `Box/Quarantine/`.
3. **Tab 02 · Memory Ledger** — ask *"Which context compression method won the benchmark…"* to get a grounded answer with `[1][2]` source chips linking back to Box; then click **Out-of-scope question (refusal test)** to see the insufficient-evidence refusal (`top match score 0.0476 < evidence floor 0.15`).
4. **Tab 03 · Containment Lab** — click **Run Containment Proof** to see labelled live env/filesystem checks, the **real** `DELETE /2.0/files/0 → HTTP 403` Box Connector gateway trace, and the persisted watchdog run log.

## What's New in v5 (2026-12-30)

- **Citation-grounded Memory QA + refusal**: answers must cite numbered Pinecone memories; matches below the evidence floor (`ZT_MIN_CITATION_SCORE`, default `0.15`) are filtered out, and weak/unsupported questions return an explicit `insufficient_evidence` refusal. Retrieval context now merges per-document `key_points` and `deadlines` from the local verification ledger.
- **24-case memory evaluation set** (`eval/memory_eval_set.json` + `eval/run_memory_eval.py`) covering 14 answerable and 10 out-of-scope questions. Latest live run: **24/24 passed** (answerable 100%, refusal 100%, median latency **2.1s**, p95 **2.6s**) — see [eval/latest_report.json](eval/latest_report.json).
- **Hardened sandbox**: `resource` limits (CPU 13s, address space 768 MB, 8 MB file writes, 64 FDs, 16 procs on Linux), wall-clock timeout, stripped env, `python -I`, optional unprivileged network namespace (`unshare -rn`) probed per host, plus AST rules for dynamic attribute resolution, scope probing and base64-obfuscated payloads.
- **SSRF guard**: manual redirect following with per-hop allow-list validation, credential/port rejection, and a streaming 5 MB cap (`app/fetch_guard.py`).
- **Watchdog observability**: every `POST /api/triage` run (including the `*/30 * * * *` Sprite automation) is persisted with timestamp, status, duration, processed/quarantined counts; exposed at `GET /api/watchdog` and in the UI telemetry strip.
- **Downloadable audit snapshot**: `GET /api/audit-snapshot` (button **Download Audit JSON**) bundles security audit, connectors, Pinecone stats, watchdog history, gateway trace and recent verifications.
- **Tests & CI**: 56 pytest tests (`tests/`) + GitHub Actions workflow (`.github/workflows/ci.yml`), MIT `LICENSE`, and a documented threat model in [SECURITY.md](SECURITY.md).
- **Video upgrade**: added English TTS narration and burned-in captions, a tightened **56s** main cut (`docs/zerotrust-reprolab-teaser.mp4`), a 76s full cut, and a **46s real live-product walkthrough** (`docs/zerotrust-reprolab-live-walkthrough.mp4`) — all attached to [GitHub Release v5.0.0](https://github.com/Y15BeTa/zerotrust-reprolab/releases/tag/v5.0.0).
- **UI polish**: citation chips & refusal card in Memory Ledger, labelled real-vs-simulated Containment Lab copy, watchdog status, loading/empty states, and a responsive mobile layout (≤640 px).

## Architecture

```text
  Untrusted Paper PDF / Code ZIP dropped into Box Inbox/
                            │
                            ▼
  ┌──────────────────────────────────────────────────────────┐
  │       Fly.io Sprite (Hardware-Isolated Linux VM)         │
  │   Zero API keys in env · Zero credential files on disk   │
  │                                                          │
  │  1. Ephemeral /tmp unpack + Python AST Security Auditor  │
  │  2. Prompt-Injection & Credential-Exfiltration Scanner   │
  │  3. Isolated `python -I` Runner + PNG Chart Collector    │
  │     (rlimits · timeout · stripped env · optional netns)  │
  │  4. Live Containment & Gateway HTTP-403 Guard Inspector  │
  │  5. Citation-Grounded Memory QA with evidence floor      │
  └──────────────────────────┬───────────────────────────────┘
                             │  http://sprite.internal/v1/gateway/*
                             │  (Credentials injected out-of-band!)
              ┌──────────────┼──────────────┐
              ▼              ▼              ▼
      ┌──────────────┐ ┌───────────┐ ┌─────────────┐
      │ Box Connector│ │ Pinecone  │ │ Optional LLM│
      │   (OAuth)    │ │ Connector │ │  Connector  │
      │              │ │ (API Key) │ │(Gemini/OAI/ │
      │ Inbox →      │ │           │ │ Anthropic)  │
      │ Verified_    │ │ llama-text│ │             │
      │ Research/    │ │ -embed-v2 │ │ Deep Paper  │
      │ (+PNG Charts)│ │ + Vector  │ │ Synthesis   │
      │ Quarantine/  │ │ Search    │ │ & Grounded  │
      └──────────────┘ └───────────┘ └─────────────┘
```

## Honest Evidence: Real vs Simulated

| Claim on the page | How it is produced | Mode |
| --- | --- | --- |
| 0 secrets in Sprite (`0/15 env vars`, `0/5 credential paths`) | Live `os.environ` scan + filesystem probe inside the running Sprite (`/api/status`, `/api/redteam`) | **Live** |
| `DELETE /2.0/files/0 → HTTP 403` | Real HTTPS call through the Box Connector gateway; Fly.io rejects the destructive endpoint | **Live** |
| Containment Lab shell lines (`$ printenv …`) | Formatted transcript over the live checks above; no attacker shell or outbound exfiltration is executed (`probe_mode: simulated_transcript_over_live_checks`) | **Simulated + labelled** |
| AST audit, zip-slip/zip-bomb guard, isolated execution | Real bytes processed inside the Sprite; real `python -I` subprocess with rlimits and timeout | **Live** |
| Pinecone retrieval + DeepSeek answer with citations | Real connector calls; answers constrained to numbered memories above the evidence floor | **Live** |
| Watchdog schedule `*/30 * * * *` | Native Fly.io Sprite automation `inbox-watchdog` calling `POST /api/triage`; each run persisted | **Live** |

See [SECURITY.md](SECURITY.md) for the full threat model and known limitations.

## Watchdog & Observability

- The Sprite automation `inbox-watchdog` (`*/30 * * * *`) runs `curl -fsS -X POST http://127.0.0.1:8080/api/triage`; every triage run records a compact entry in `data/watchdog_runs.json`.
- `GET /api/watchdog` returns `last_run`, `age_seconds`, `healthy`/`stale`, `consecutive_failures`, `last_success_at` and the last 30 runs. `POST /api/watchdog/check` performs a lightweight connector + secret audit heartbeat.
- `GET /api/audit-snapshot` returns a downloadable JSON snapshot (`Content-Disposition: attachment`) containing the live security audit, active connectors, LLM provider, Pinecone stats, watchdog history, rate-limit settings, gateway audit trace and recent verification records.

## Quickstart & Deployment

### Prerequisites
- [Fly.io CLI (`flyctl` v0.5.20+)](https://fly.io/docs/flyctl/install/)
- A Fly.io Sprite (e.g., `fly sprites create zerotrust-inbox --skip-console`)
- Sprites Connectors authorized for your Sprite in the Fly.io Dashboard:
  - **Box** (OAuth)
  - **Pinecone** (API Key)
  - *(Optional)* **Google Gemini / OpenAI / Anthropic / Z.ai / Custom API** (API Key — auto-detected live, priority `gemini → openai → anthropic → zai → together_ai → custom_api`; the public demo currently uses DeepSeek via Custom API)

### Deploy to Your Sprite

```bash
./deploy.sh zerotrust-inbox
```

## Local Development & Tests

```bash
uv venv .venv
uv pip install --python .venv/bin/python -r requirements-dev.txt
.venv/bin/python -m pytest -q          # 56 tests: AST, sandbox limits, SSRF, citations, watchdog
```

Run the citation-grounded memory evaluation against a live or local server (paces itself under the 20 req/min demo limit (server allows 40)):

```bash
.venv/bin/python eval/run_memory_eval.py \
  --base-url https://zerotrust-inbox-carfx.sprites.app \
  --out eval/latest_report.json
```

## Limitations & Notes

- **Rate limiting is in-memory per process** (40 requests/min/IP, 200 write mutations/day, 5 MB upload cap). Counters reset on restart and are not shared across replicas; this is reported in `GET /api/status` under `rate_limit`.
- **AST scanning is a heuristic**, not a formal verifier. Resource limits bound CPU/memory/file size/time, but this is not a seccomp/gVisor kernel sandbox. The primary credential boundary is the zero-secret Sprite + out-of-band Connector gateway, not process isolation.
- **Network namespace isolation** (`unshare -rn`) is applied only when the host kernel allows it; each execution records `network_namespace_isolated` in its isolation metadata.
- **Single-instance JSON storage** for triage history, artifacts and watchdog runs under `/home/sprite/app/data`.
- **Video narration** uses macOS `say` (Samantha, English TTS) — no paid speech API was used; captions are burned in.
- **Gemini Connector** remains optional pending a manually created Google AI Studio API key (the demo's LLM path falls back to DeepSeek seamlessly).

## License

[MIT](LICENSE)
