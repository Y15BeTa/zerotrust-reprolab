# ZeroTrust ReproLab — Fly.io Hack-mas 2026

**Live Demo:** https://zerotrust-inbox-carfx.sprites.app

**ZeroTrust ReproLab** is a personal zero-secret **research code & paper verification agent** running inside a hardware-isolated **Fly.io Sprite**.

## Try It in 60 Seconds

1. Open **[ZeroTrust ReproLab Live Demo](https://zerotrust-inbox-carfx.sprites.app)** and check the top bar (`0 Secrets in Sprite`, live Box & Pinecone Sprites Connectors).
2. Click **Seed 3 Research Bundles** to upload a runnable ML benchmark kit (`.zip`), a technical report (`.pdf`), and a Trojan supply-chain attack bundle (`.zip` with credential-theft Python + prompt injection) into Box `Inbox/`.
3. Click **Run Isolated Verification** to watch the Sprite run Python AST auditing, execute the clean benchmark (`python -I`), render a live PNG chart (`repro_benchmark_chart.png`) & archive it to Box `Verified_Research/`, and quarantine the Trojan bundle to Box `Quarantine/`.
4. Query **Reproducibility Knowledge Base** (Pinecone Connector) or click **Attack 3: DELETE Box Root** in the **Red-Team Proof** panel to see `0 bytes exfiltrated` + Fly.io's live `HTTP 403` gateway enforcement.

Researchers and engineers constantly receive untrusted arXiv code ZIPs, benchmark scripts, and PDFs—running them on a personal laptop risks exposing `~/.ssh`, cloud OAuth tokens, and local files. With **ZeroTrust ReproLab**, you drop any untrusted `.zip`, `.py`, or `.pdf` bundle into your **Box `Inbox/`**:

1. **Static Python AST & Prompt-Injection Audit**: Unpacks inside an ephemeral Linux `/tmp` directory inside the Sprite and scans every Python AST and document for `os.environ` probing, `~/.ssh` / `~/.fly` credential access, restricted `subprocess`/`urllib` calls, zip-slip traversal, and prompt-injection overrides.
2. **Real Isolated Linux Execution & Plot Generation**: Clean research code bundles are executed inside a stripped zero-secret Python subprocess (`python -I`, strict timeout). Real stdout metrics and generated PNG benchmark charts are captured, rendered live in the UI, and archived to **Box `Verified_Research/`** alongside a structured Markdown verification report.
3. **Trojan Quarantine & Live Gateway Guard Proof**: Malicious code or prompt-injected bundles are blocked before execution, archived to **Box `Quarantine/`** with full AST forensics, and paired with live proof that (a) **0 secrets exist in the Sprite**, and (b) **Fly.io's Box Connector Gateway actively rejects destructive `DELETE`/`PUT` calls with HTTP `403`**.
4. **Cross-Paper Reproducibility Memory (Pinecone)**: Every verified benchmark metric, execution log, paper finding, and blocked security incident is embedded via Pinecone Inference (`llama-text-embed-v2`) and indexed into Pinecone Serverless through the zero-secret Pinecone Connector.

> **Why Fly.io Sprites + Connectors?** Ordinary web RAG apps cannot safely execute untrusted research code, and local coding agents expose your host credentials. Every Box, Pinecone, and optional LLM request here routes strictly through `http://sprite.internal/v1/gateway/<provider>/<id>/...` with **0 API keys or OAuth tokens inside the Sprite**.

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
  │  4. Live Containment & Gateway HTTP-403 Guard Inspector  │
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
      │ Quarantine/  │ │ Search    │ │ & Q&A       │
      └──────────────┘ └───────────┘ └─────────────┘
```

## Quickstart & Deployment

### Prerequisites
- [Fly.io CLI (`flyctl` v0.5.20+)](https://fly.io/docs/flyctl/install/)
- A Fly.io Sprite (e.g., `fly sprites create zerotrust-inbox --skip-console`)
- Sprites Connectors authorized for your Sprite in the Fly.io Dashboard:
  - **Box** (OAuth)
  - **Pinecone** (API Key)
  - *(Optional)* **Google Gemini / OpenAI / Anthropic / Z.ai** (API Key — auto-detected live!)

### Deploy to Your Sprite

```bash
./deploy.sh zerotrust-inbox
```

## Security & Privacy Notes

- Zero credentials, `.env` files, or API keys are committed to this repository or stored inside the Sprite.
- Built-in sliding-window rate limiting, 5 MB upload cap, zip-slip protection, AST pre-execution gate, and 12s subprocess timeouts protect public demo deployments.
