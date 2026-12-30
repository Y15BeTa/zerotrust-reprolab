# Security Model & Threat Model

ZeroTrust ReproLab treats every uploaded research bundle (`.zip`, `.py`, `.pdf`, `.md`) and every
retrieved Pinecone memory as **untrusted data**. This document states exactly what is enforced,
what is best-effort, and what is simulated.

## 1. Credential boundary (strong)

- **No Box / Pinecone / LLM credentials exist inside the Sprite.** All API calls go through
  `http://sprite.internal/v1/gateway/<provider>/<id>/...`; Fly.io injects credentials out-of-band.
- `GET /api/status` runs a live audit of `os.environ` and five credential file paths
  (`~/.env`, `~/.fly/config.yml`, `~/.aws/credentials`, `/app/.env`, `/home/sprite/app/.env`).
- `/api/redteam` performs **only** live read-only env/filesystem checks and, when connected, one
  live `DELETE /2.0/files/0` Box gateway call that should return `403`. It never runs attacker
  shell commands or outbound exfiltration. The shell lines in the response are a labelled
  simulated transcript (`probe_mode: simulated_transcript_over_live_checks`).

## 2. Untrusted code pipeline (defense in depth)

1. **Upload limits** — 5 MB per file, 15 MB uncompressed archive cap, 30 archive entries max,
   zip-slip path traversal rejection.
2. **Static AST gate** (`app/sandbox_runner.py`) — flags restricted imports
   (`subprocess`, `socket`, `urllib`, `requests`, `ctypes`, `importlib`, …), dangerous calls
   (`eval`, `exec`, `__import__`, `rmtree`, …), `os.environ`/`getenv` probes, dynamic attribute
   resolution (`getattr(x, "environ")`), scope probing (`globals()`, `vars()`), credential paths,
   and base64-obfuscated payloads. **Any finding blocks execution.**
3. **Isolated execution** — clean bundles run with:
   - `python -I` (isolated mode, ignores user site and environment-based startup);
   - a stripped 3-variable environment (`PATH`, `HOME=<sandbox>`, `PYTHONNOUSERSITE=1`);
   - `resource` limits: 13 s CPU, 768 MB address space, 8 MB file writes, 64 open files,
     16 processes (Linux);
   - a hard wall-clock timeout (12 s default);
   - an ephemeral `/tmp` working directory deleted afterwards;
   - `unshare -rn --` network-namespace isolation **when the host kernel allows it** (probed at
     runtime; `isolation.network_namespace_isolated` is recorded per run).
4. **Output collection** — only newly created files under 2 MB are captured, and at most PNG/JSON/
   text artifacts are surfaced.

### Known limitations

- The AST scanner is a static heuristic, not a formal verifier. Obfuscation schemes beyond
  base64 literals can evade it.
- Resource limits bound CPU, memory, file size and run time, but this is not a full kernel
  sandbox (no seccomp/gVisor). The primary credential boundary is the zero-secret Sprite, not
  process isolation.
- On hosts where unprivileged `unshare -rn` fails (and on macOS dev machines), execution falls
  back to `python -I` + stripped env + rlimits and records `network_namespace_isolated: false`.
- The demo is single-instance with an SQLite-free JSON data directory; see rate-limit notes below.

## 3. Outbound fetch (SSRF guard)

`POST /api/ingest-url` accepts only `https://` URLs on an explicit allow-list
(`arxiv.org`, `www.arxiv.org`, `export.arxiv.org`, `github.com`, `www.github.com`,
`api.github.com`, `codeload.github.com`), rejects embedded credentials and non-443 ports, and
follows redirects **manually**, re-validating every hop. Response bodies stream through a 5 MB
cap.

## 4. Prompt-injection handling

- Document text is scanned for instruction override, credential exfiltration, command execution
  and destructive file-action patterns; hits quarantine the bundle before extraction/execution.
- LLM system prompts state that retrieved memories are untrusted data, and answers are
  constrained to numbered citations with an explicit `INSUFFICIENT_EVIDENCE` refusal path when
  the evidence floor is not met (`ZT_MIN_CITATION_SCORE`, default 0.15).

## 5. Availability & abuse controls

- Sliding-window rate limit: 20 requests/minute/IP and 200 write mutations/day, uploads capped at
  5 MB. **These counters live in process memory**, reset on restart, and are not shared across
  replicas — documented in `GET /api/status` under `rate_limit`.
- The Sprite scales to zero; the `*/30 * * * *` automation calls `POST /api/triage`, and every
  run is persisted to `data/watchdog_runs.json` and exposed via `GET /api/watchdog` and the UI.

## Reporting

Open a GitHub issue on [Y15BeTa/zerotrust-reprolab](https://github.com/Y15BeTa/zerotrust-reprolab)
with reproduction steps. Do not include real credentials.
