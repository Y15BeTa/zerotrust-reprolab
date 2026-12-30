#!/usr/bin/env python3
"""Run the citation-grounded memory QA evaluation set against a live or local server.

Usage:
    python eval/run_memory_eval.py --base-url https://zerotrust-inbox-carfx.sprites.app
    python eval/run_memory_eval.py --base-url http://127.0.0.1:8080 --out eval/latest_report.json

Each case checks:
- answerable questions: answer_type == "grounded", at least one citation with a Box URL,
  and an expected keyword present in the answer or citation summaries.
- unanswerable questions: answer_type == "insufficient_evidence" (graceful refusal).
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_SET = Path(__file__).with_name("memory_eval_set.json")


def search(base_url: str, question: str, timeout: float = 60.0) -> tuple[dict[str, Any], int]:
    payload = json.dumps({"query": question, "top_k": 5}).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + "/api/search",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.monotonic()
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            return body, int((time.monotonic() - t0) * 1000)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:200]
            if exc.code == 429 and attempt < 2:
                time.sleep(31)
                continue
            body = {"error": f"HTTP {exc.code}: {detail}"}
        except Exception as exc:
            body = {"error": f"{type(exc).__name__}: {exc}"}
        break
    return body, int((time.monotonic() - t0) * 1000)


def evaluate_case(case: dict[str, Any], body: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    if "error" in body:
        return [body["error"]]
    answer_type = body.get("answer_type")
    answer = (body.get("answer") or "").lower()
    citations = body.get("citations") or []
    summary_blob = " ".join(
        f"{c.get('title', '')} {c.get('summary', '')}" for c in citations
    ).lower()

    if case.get("answerable"):
        if answer_type != "grounded":
            failures.append(f"expected grounded, got {answer_type!r}")
        if not citations:
            failures.append("no citations returned")
        if not any(c.get("box_url") for c in citations):
            failures.append("citations missing Box URLs")
        keywords = [k.lower() for k in case.get("expected_any", [])]
        if keywords and not any(k in answer or k in summary_blob for k in keywords):
            failures.append(f"missing expected keyword any of {case['expected_any']}")
    else:
        if answer_type != "insufficient_evidence":
            failures.append(f"expected insufficient_evidence, got {answer_type!r}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate citation-grounded memory QA")
    parser.add_argument("--base-url", default="https://zerotrust-inbox-carfx.sprites.app")
    parser.add_argument("--set", type=Path, default=DEFAULT_SET)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument(
        "--sleep",
        type=float,
        default=0.0,
        help="extra pause between requests (the runner already paces under 20 req/min)",
    )
    args = parser.parse_args()

    spec = json.loads(args.set.read_text(encoding="utf-8"))
    cases = spec["cases"]
    rows: list[dict[str, Any]] = []
    latencies: list[int] = []
    passed = 0

    for case in cases:
        body, latency_ms = search(args.base_url, case["question"])
        failures = evaluate_case(case, body)
        ok = not failures
        passed += int(ok)
        latencies.append(latency_ms)
        rows.append(
            {
                "id": case["id"],
                "question": case["question"],
                "answerable": bool(case.get("answerable")),
                "passed": ok,
                "failures": failures,
                "answer_type": body.get("answer_type"),
                "answer": (body.get("answer") or body.get("error") or "")[:300],
                "cited_indices": body.get("cited_indices", []),
                "top_score": body.get("top_score"),
                "latency_ms": latency_ms,
            }
        )
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {case['id']} {case['question'][:70]} ({latency_ms}ms)")
        for failure in failures:
            print(f"       - {failure}")
        # Stay under the 20 req/min per-IP demo limit: ~18 requests/minute.
        time.sleep(max(args.sleep, 3.4))

    answerable = [r for r in rows if r["answerable"]]
    unanswerable = [r for r in rows if not r["answerable"]]
    report = {
        "base_url": args.base_url,
        "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total": len(rows),
        "passed": passed,
        "pass_rate": round(passed / len(rows), 4) if rows else 0.0,
        "answerable_pass_rate": round(
            sum(r["passed"] for r in answerable) / len(answerable), 4
        )
        if answerable
        else 0.0,
        "refusal_rate_on_unanswerable": round(
            sum(r["passed"] for r in unanswerable) / len(unanswerable), 4
        )
        if unanswerable
        else 0.0,
        "latency_ms": {
            "median": int(statistics.median(latencies)) if latencies else 0,
            "p95": sorted(latencies)[max(0, int(len(latencies) * 0.95) - 1)] if latencies else 0,
            "max": max(latencies) if latencies else 0,
        },
        "cases": rows,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(
        f"\nSummary: {passed}/{len(rows)} passed "
        f"(answerable {report['answerable_pass_rate']:.0%}, "
        f"unanswerable refusal {report['refusal_rate_on_unanswerable']:.0%}, "
        f"median {report['latency_ms']['median']}ms)"
    )
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
