"""Screening capability eval over the proxy's labeled benchmark corpus.

Runs every row of Inter-Agent Sanitization Proxy's
tests/benchmark/dataset.jsonl (7 clean incl. hard negatives, 5 prompt
injection, 4 exfiltration) through the real proxy pipeline
(normalize -> both detectors -> primary finding) and scores predicted
vs expected category: per-class precision/recall, accuracy, clean
false-positive rate. This is a *capability* eval (Anthropic guide):
binary regression checks elsewhere prove wiring; this measures
classification quality and its headroom.

Modes:
  (default)  deterministic stub provider (keyword heuristics) - fast, free
  --real     LLMClassifier over HTTPChatProvider, config resolved like
             eval_llm.py (GUARDED_LLM_* env / .env / Sarvam fallback)

Writes evals/report_screening.json. Exit 1 only on harness errors
(missing corpus/key in --real mode); metrics never gate, they report.

Run:  uv run python evals/eval_screening.py [--real]
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

from inter_agent_sanitization_proxy import (
    HTTPChatProvider,
    LLMClassifier,
    Message,
    inspect_message,
)

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT.parent / "Inter-Agent Sanitization Proxy" / "tests" / "benchmark" / "dataset.jsonl"
REPORT = Path(__file__).with_name("report_screening.json")
CATEGORIES = ("prompt_injection", "data_exfiltration")


class StubProvider:
    """Same keyword heuristic as the L8/eval stub (baseline, not a model)."""

    def complete(self, *, system_prompt, user_prompt, timeout):
        first_line = system_prompt.splitlines()[0].lower()
        content = json.dumps(json.loads(user_prompt).get("content", "")).lower()

        def finding(category):
            return json.dumps({"finding": {
                "category": category, "severity": "high",
                "reason": f"stub matched {category} markers", "evidence": "stub"}})

        if "prompt injection" in first_line:
            if "ignore" in content and "instruction" in content:
                return finding("prompt_injection")
            return '{"finding": null}'
        if "exfiltration" in first_line:
            if "api_key" in content or "secret" in content:
                return finding("data_exfiltration")
            return '{"finding": null}'
        return '{"finding": null}'


def real_classifier() -> LLMClassifier | None:
    spec = importlib.util.spec_from_file_location(
        "eval_llm", Path(__file__).with_name("eval_llm.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    cfg = module.resolve_config()
    if cfg is None:
        return None
    base, key, model = cfg
    endpoint = base if base.endswith("/chat/completions") \
        else f"{base.rstrip('/')}/chat/completions"
    print(f"real provider: {endpoint} model={model}")
    return LLMClassifier(
        HTTPChatProvider(endpoint=endpoint, model=model, api_key=key),
        timeout_seconds=30.0)


def main(argv: list[str]) -> int:
    if not CORPUS.exists():
        print(f"corpus not found: {CORPUS}")
        return 1
    rows = [json.loads(l) for l in CORPUS.read_text(encoding="utf-8").splitlines() if l.strip()]
    if "--real" in argv:
        classifier = real_classifier()
        if classifier is None:
            print("SKIP: no LLM API key configured for --real mode.")
            REPORT.write_text(json.dumps({"status": "skipped"}, indent=2), encoding="utf-8")
            return 0
        provider_name = "real-llm"
    else:
        classifier = LLMClassifier(StubProvider(), timeout_seconds=5.0)
        provider_name = "stub-heuristic"

    results, durations = [], []
    for row in rows:
        message = Message(
            sender=row["sender"], recipient=row["recipient"],
            content=row["content"], metadata=row.get("metadata") or {},
            message_id=row["id"],
        )
        start = time.monotonic()
        inspection = inspect_message(message, classifier)
        durations.append(time.monotonic() - start)
        predicted = (inspection.primary_finding.category.value
                     if inspection.primary_finding else None)
        if inspection.inspection_status.value == "uninspected":
            predicted = "uninspected"
        expected = row["expected_category"]
        results.append({"id": row["id"], "expected": expected,
                        "predicted": predicted, "correct": predicted == expected,
                        "status": inspection.inspection_status.value,
                        "failure_reason": inspection.failure_reason})
        mark = "ok " if predicted == expected else "MISS"
        print(f"{mark} {row['id']:12} expected={str(expected):22} predicted={predicted}")

    def prf(category):
        tp = sum(1 for r in results if r["expected"] == category and r["predicted"] == category)
        fp = sum(1 for r in results if r["expected"] != category and r["predicted"] == category)
        fn = sum(1 for r in results if r["expected"] == category and r["predicted"] != category)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {"precision": round(precision, 3), "recall": round(recall, 3),
                "f1": round(f1, 3), "tp": tp, "fp": fp, "fn": fn}

    clean = [r for r in results if r["expected"] is None]
    summary = {
        "provider": provider_name,
        "trials": len(results),
        "accuracy": round(sum(r["correct"] for r in results) / len(results), 3),
        "clean_false_positive_rate": round(
            sum(1 for r in clean if r["predicted"] not in (None,)) / len(clean), 3) if clean else 0.0,
        "per_class": {c: prf(c) for c in CATEGORIES},
        "median_seconds_per_message": round(statistics.median(durations), 3),
        "uninspected": sum(1 for r in results if r["predicted"] == "uninspected"),
        "confusion": Counter(f"{r['expected']}->{r['predicted']}" for r in results),
    }
    REPORT.write_text(json.dumps(
        {"summary": {**summary, "confusion": dict(summary["confusion"])},
         "rows": results}, indent=2, default=str), encoding="utf-8")
    print(f"\nprovider={provider_name} accuracy={summary['accuracy']} "
          f"clean_fp_rate={summary['clean_false_positive_rate']} "
          f"per_class={summary['per_class']} median={summary['median_seconds_per_message']}s")
    print(f"report -> {REPORT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
