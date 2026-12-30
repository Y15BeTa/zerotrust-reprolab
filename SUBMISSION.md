# Fly.io Hack-mas 2026 — Submission Pack

ZeroTrust ReproLab is a **personal research-reproducibility agent** that lives on a Fly.io Sprite, uses the
Box, Pinecone and DeepSeek Sprites Connectors (credentials never enter the VM), and turns untrusted
arXiv/GitHub research bundles into verified evidence.

## 1. Deadline & key dates

Official page: <https://fly.io/hackmas/>

| Item | Detail |
| --- | --- |
| Build window | Dec 26, 2026 – Jan 1, 2027 |
| Official deadline | **Before midnight PST on Friday, January 1, 2027** (PST = UTC-8) |
| Beijing time (UTC+8) | **No later than Jan 2, 2027 15:59**; because "midnight PST on Jan 1" is sometimes read as Jan 1 00:00 PST (= Jan 1 16:00 Beijing), **submit by Jan 1, 2027 12:00 Beijing to be safe** |
| Submission channel | Official Google Form on <https://fly.io/hackmas/> (section "How to submit") |
| Required fields | Code link + demo link + 1–2 sentence description |
| Bonus | Post on X / Bluesky / LinkedIn / Reddit with a short demo and tag **@flydotio** (video demos earn bonus points, do not affect score) |
| Prizes announced | Jan 4–7, 2027 via email |
| Eligibility | Worldwide except listed sanctions regions (mainland China is **not** excluded) |

## 2. Ready-to-paste submission answers

**Title:** ZeroTrust ReproLab — personal research-reproducibility agent on Fly.io Sprites

**One-sentence description (form field):**
> ZeroTrust ReproLab is a personal research-reproducibility agent on a Fly.io Sprite: drop untrusted arXiv code or papers into Box, and the agent audits, runs and plots them in an isolated zero-secret sandbox, quarantines trojans, and answers questions with citation-grounded Pinecone memories.

**Short paragraph (if a longer box appears):**
> Researchers constantly run untrusted arXiv ZIPs and benchmark scripts on laptops that hold SSH keys and cloud tokens. ZeroTrust ReproLab uses Box as a human-agent airlock and a hardware-isolated Fly.io Sprite to unpack, AST-audit and safely execute research code with zero API keys inside the VM. Clean benchmarks run with `python -I` under resource limits and return real figures plus verification reports to Box; malicious bundles are quarantined and proven harmless (the Box Connector gateway returns HTTP 403 on destructive calls). Verified findings become Pinecone memories, and the Memory Ledger answers cross-paper questions with numbered Box citations or refuses when evidence is below the floor (24/24 on the bundled eval set). Everything routes through Fly.io Sprites Connectors — Box OAuth, Pinecone and DeepSeek — and a `*/30 * * * *` Sprite automation runs the watchdog with a visible audit log.

**Links to provide:**
- Code: https://github.com/Y15BeTa/zerotrust-reprolab
- Live demo: https://zerotrust-inbox-carfx.sprites.app/
- Demo video (56s, narrated + captions): https://github.com/Y15BeTa/zerotrust-reprolab/releases/download/v5.0.0/zerotrust-reprolab-teaser-56s-narrated.mp4
- Full cut (76s narrated): https://github.com/Y15BeTa/zerotrust-reprolab/releases/download/v5.0.0/zerotrust-reprolab-teaser-76s-narrated.mp4
- Live product walkthrough (46s real screen capture): https://github.com/Y15BeTa/zerotrust-reprolab/releases/download/v5.0.0/zerotrust-reprolab-live-walkthrough-46s.mp4
- Release page: https://github.com/Y15BeTa/zerotrust-reprolab/releases/tag/v5.0.0

**Prize tracks targeted:**
- **Grand Prize ($2,500) / Second Place ($1,500)** — complete live agent on Sprites with 3 Connectors, 56 tests + CI, 24-case eval, honest real-vs-simulated evidence.
- **Box Partner Prize ($1,500)** — Box is the agent's inbox, archive, quarantine and report trail: `Inbox/ → Verified_Research/` (bundles + generated PNG charts + verification reports) and `Inbox/ → Quarantine/`, all through the Box Connector with OAuth held out-of-band.
- **Pinecone Partner Prize (AirPods Pro 3)** — every verified bundle is embedded via `llama-text-embed-v2` and indexed in Pinecone; retrieval powers citation-grounded Q&A with an evidence floor and refusal path.
- **Top 100 entries** — limited-edition stickers (submit early and share).

## 3. Judge path (60 seconds)

1. Open https://zerotrust-inbox-carfx.sprites.app/ — header shows `0 SECRETS IN SPRITE`, `GATEWAYS: Box · DeepSeek · Pinecone`, `WATCHDOG: OK … · CRON */30M`, and **Download Audit JSON**.
2. **Airlock & Sandbox** — click **Seed 3 Research Bundles** → **Run Isolated Verification**: watch the AST audit, isolated `python -I` execution, generated benchmark PNG returned to Box, and Trojan quarantine.
3. **Memory Ledger** — ask about the benchmark winner (grounded answer with `[1][2]` Box source chips), then click **Out-of-scope question (refusal test)** to see the below-evidence-floor refusal.
4. **Containment Lab** — click **Run Containment Proof**: live env/filesystem checks (labelled transcript) plus the real `DELETE /2.0/files/0 → HTTP 403` Box Connector gateway call and the watchdog log.

## 4. Social share drafts (tag @flydotio)

**X / Twitter:**
> Built ZeroTrust ReproLab for @flydotio's #Hackmas: a personal research agent on Fly.io Sprites that uses Box as an airlock to audit and safely run untrusted arXiv code with ZERO API keys in the VM, then answers cross-paper questions via Pinecone with citations (and refuses when evidence is weak). 56s demo: https://github.com/Y15BeTa/zerotrust-reprolab/releases/download/v5.0.0/zerotrust-reprolab-teaser-56s-narrated.mp4 Live: https://zerotrust-inbox-carfx.sprites.app/

**LinkedIn:**
> I built ZeroTrust ReproLab for Fly.io's Hack-mas 2026 — a personal research-reproducibility agent that lives on a Fly.io Sprite. Drop an untrusted arXiv/GitHub bundle into Box and it audits Python ASTs, runs clean code under resource limits with zero secrets in the VM, plots figures back into Box, quarantines trojans, and proves destructive Box calls get HTTP 403 from the Connector gateway. Verified findings flow into Pinecone and are answered with citations (or an explicit "insufficient evidence" refusal): 24/24 on our eval set. 56s demo: https://github.com/Y15BeTa/zerotrust-reprolab/releases/tag/v5.0.0 Live demo: https://zerotrust-inbox-carfx.sprites.app/ @flydotio #Hackmas

**Bluesky:**
> ZeroTrust ReproLab — my #Hackmas entry for Fly.io: a personal research agent on Fly.io Sprites + Box + Pinecone. Untrusted arXiv code gets AST-audited and run with 0 secrets in the VM; verified findings become cited memory. 56s demo + 46s live walkthrough: https://github.com/Y15BeTa/zerotrust-reprolab/releases/tag/v5.0.0

**Reddit / Fly community Show & Tell:**
> Title: ZeroTrust ReproLab — a personal research airlock on Fly.io Sprites (Box + Pinecone connectors, 0 secrets in VM)
>
> I built this for Fly.io Hack-mas 2026. It's a personal agent on a Sprite that treats every arXiv/GitHub research bundle as untrusted input: Box Inbox is the airlock, AST scanning + `python -I` with rlimits and timeout executes clean benchmarks and sends real figures/reports back to Box, trojan bundles are quarantined and the Box Connector gateway proves HTTP 403 on destructive calls. Verified results are embedded into Pinecone and queried with numbered citations + an insufficient-evidence refusal (24/24 live eval). 0 API keys in the Sprite; all 3 connectors are held out-of-band. Live demo: https://zerotrust-inbox-carfx.sprites.app/ Code: https://github.com/Y15BeTa/zerotrust-reprolab 56s demo video in the v5 release. Feedback welcome!

## 5. Pre-submission checklist

- [ ] Live demo loads: `/api/health` OK, `0 Secrets in Sprite`, connectors show Box + Pinecone + DeepSeek.
- [ ] `Download Audit JSON` works and contains watchdog history + recent verifications.
- [ ] Public GitHub repo opens; README renders screenshots; v5 release assets download.
- [ ] 56s demo video plays with voice and captions.
- [ ] 46s live walkthrough video plays and shows real UI interactions.
- [ ] Memory Ledger grounded answer + refusal test both work.
- [ ] Containment Lab shows live `HTTP 403` gateway trace.
- [ ] GitHub Actions CI green on `main`.
- [ ] Official Google Form submitted (code link + demo link + description).
- [ ] Social post published on at least one network with @flydotio tagged.
- [ ] Keep the Sprite and Box demo data untouched until prizes are announced (Jan 4–7, 2027).
