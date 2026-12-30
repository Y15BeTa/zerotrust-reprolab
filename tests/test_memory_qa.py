from __future__ import annotations

import json
from pathlib import Path

from app.memory_qa import (
    INSUFFICIENT_MARKER,
    REFUSAL_ANSWER,
    build_user_prompt,
    extract_cited_indices,
    select_citations,
    synthesize_grounded_answer,
)


def _match(
    doc_id: str,
    score: float,
    title: str = "Doc",
    key_points: list[str] | None = None,
    deadlines: list[str] | None = None,
) -> dict:
    return {
        "id": doc_id,
        "score": score,
        "metadata": {
            "title": title,
            "category": "Verified_Research",
            "verdict": "VERIFIED_REPRODUCIBLE",
            "final_name": f"{doc_id}.zip",
            "box_url": f"https://app.box.com/file/{doc_id}",
            "summary": f"Summary of {title}",
            "key_points": key_points or [],
            "deadlines": deadlines or [],
            "processed_at": "2026-12-29T00:00:00Z",
        },
    }


def test_select_citations_filters_low_scores_and_indexes() -> None:
    matches = [
        _match("a", 0.61, "Benchmark A"),
        _match("b", 0.02, "Noise"),
        _match("c", 0.31, "Paper C"),
    ]
    citations = select_citations(matches, min_score=0.15)
    assert [c["id"] for c in citations] == ["a", "c"]
    assert [c["index"] for c in citations] == [1, 2]
    assert citations[0]["box_url"] == "https://app.box.com/file/a"


def test_select_citations_caps_max_documents() -> None:
    matches = [_match(str(i), 0.9 - i * 0.01) for i in range(6)]
    citations = select_citations(matches, min_score=0.1, max_citations=4)
    assert len(citations) == 4


def test_prompt_numbers_each_memory() -> None:
    citations = select_citations([_match("a", 0.6, "Alpha"), _match("b", 0.5, "Beta")])
    prompt = build_user_prompt("Which won?", citations)
    assert "[1] Alpha" in prompt
    assert "[2] Beta" in prompt
    assert prompt.startswith("Question: Which won?")


def test_prompt_includes_key_findings_and_deadlines() -> None:
    citations = select_citations(
        [
            _match(
                "a",
                0.6,
                "Alpha",
                key_points=["Naive Truncation scored 71.5%"],
                deadlines=["2027-01-18"],
            )
        ]
    )
    prompt = build_user_prompt("What scored 71.5?", citations)
    assert "Key findings: Naive Truncation scored 71.5%" in prompt
    assert "Deadlines: 2027-01-18" in prompt
    assert citations[0]["key_points"] == ["Naive Truncation scored 71.5%"]


def test_grounded_answer_keeps_only_cited_sources() -> None:
    citations = select_citations([_match("a", 0.6, "Alpha"), _match("b", 0.5, "Beta")])
    result = synthesize_grounded_answer(citations, "Conf-Guided Compress won with ECE 0.031 [2].")
    assert result["answer_type"] == "grounded"
    assert result["cited_indices"] == [2]
    assert [c["id"] for c in result["citations"]] == ["b"]
    assert result["refusal_reason"] is None


def test_answer_without_marker_gets_default_citation() -> None:
    citations = select_citations([_match("a", 0.6, "Alpha")])
    result = synthesize_grounded_answer(citations, "Alpha won the benchmark.")
    assert result["answer_type"] == "grounded"
    assert result["answer"].endswith("[1]")
    assert result["cited_indices"] == [1]


def test_empty_llm_answer_uses_extractive_fallback() -> None:
    citations = select_citations([_match("a", 0.6, "Alpha")])
    result = synthesize_grounded_answer(citations, None)
    assert result["answer_type"] == "grounded"
    assert result["answer"].startswith("[1] Alpha")
    assert result["cited_indices"] == [1]


def test_insufficient_evidence_marker_triggers_refusal() -> None:
    citations = select_citations([_match("a", 0.2, "Alpha")])
    result = synthesize_grounded_answer(citations, INSUFFICIENT_MARKER)
    assert result["answer_type"] == "insufficient_evidence"
    assert result["answer"] == REFUSAL_ANSWER
    assert result["refusal_reason"] == "llm_judged_insufficient_evidence"
    assert result["cited_indices"] == []


def test_no_citations_triggers_refusal() -> None:
    result = synthesize_grounded_answer([], "hallucinated", top_score=0.03)
    assert result["answer_type"] == "insufficient_evidence"
    assert result["refusal_reason"] == "no_matches_above_threshold"
    assert result["top_score"] == 0.03
    assert result["answer"] == REFUSAL_ANSWER


def test_extract_cited_indices_ignores_out_of_range() -> None:
    citations = select_citations([_match("a", 0.6), _match("b", 0.5)])
    assert extract_cited_indices("See [1], [7], [2] and [2].", citations) == [1, 2]


def test_memory_eval_set_has_balanced_minimum_cases() -> None:
    path = Path(__file__).resolve().parents[1] / "eval" / "memory_eval_set.json"
    spec = json.loads(path.read_text(encoding="utf-8"))
    cases = spec["cases"]
    assert 20 <= len(cases) <= 30
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
    answerable = [c for c in cases if c.get("answerable")]
    unanswerable = [c for c in cases if not c.get("answerable")]
    assert len(answerable) >= 10
    assert len(unanswerable) >= 8
    for case in answerable:
        assert case.get("expected_any"), case["id"]
