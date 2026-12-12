"""Detection benchmark for the MCP airlock (Agent Stack 48, 2026-12-12).

Compares two pipelines on the held-out golden set that shipped with RedactGate before the
hackathon (eval/golden/*.jsonl, 27 labelled texts, CA/US/EU):

  core   = the existing regex packs only (what eval/harness.py measures)
  airlock = regex packs + desktop rule NER + name cues + same-value sweep (this MCP server)

Metrics:
  typed recall / precision — harness definition: same type and overlapping span;
  masked recall — a labelled span counts as protected if any detected span overlaps it
                  (the type does not matter for leakage).

It also reports value-level protection on the hackathon demo documents
(agentstack48/samples, written for the demo, so treat it as a development set).
Writes agentstack48/results/detection-<date>.json. Prints counts only, never values.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import time
from pathlib import Path

from app.mcp_server.engine import ALL_PACKS, Airlock
from app.redaction.merge import merge_spans
from app.redaction.regex_packs import load_packs
from eval.harness import _score_detection, load_golden

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = sorted((ROOT / "eval" / "golden").glob("*.jsonl"))
SAMPLES = ROOT / "agentstack48" / "samples"


def core_detect(text):
    spans = []
    for p in load_packs(list(ALL_PACKS)):
        spans.extend(p.detect(text))
    return merge_spans(spans)


def masked(labeled, detected):
    hit = 0
    for lab in labeled:
        if any(d.start < lab["end"] and lab["start"] < d.end for d in detected):
            hit += 1
    return hit


def run_golden(name, fn):
    tp = lab = det = mk = n = 0
    t0 = time.perf_counter()
    for path in GOLDEN:
        for row in load_golden(path):
            spans = fn(row["text"])
            a, b, c = _score_detection(row["entities"], spans)
            tp, lab, det = tp + a, lab + b, det + c
            mk += masked(row["entities"], spans)
            n += 1
    ms = (time.perf_counter() - t0) * 1000 / max(n, 1)
    return {
        "pipeline": name, "texts": n, "labelled": lab, "detected": det,
        "typed_recall": round(tp / lab, 4), "typed_precision": round(tp / det, 4) if det else None,
        "masked_recall": round(mk / lab, 4), "ms_per_text": round(ms, 2),
    }


async def run_samples():
    labels = json.loads((SAMPLES / "labels.json").read_text())
    al = Airlock()
    out = {"documents": len(labels), "values": 0, "values_left_in_clear": 0}
    for f, vals in labels.items():
        r = await al.redact((SAMPLES / "inbox" / f).read_text())
        out["values"] += len(vals)
        out["values_left_in_clear"] += sum(v in r["redacted_text"] for v in vals)
    return out


def main():
    al = Airlock()
    res = {
        "date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "golden_heldout": [run_golden("core", core_detect), run_golden("airlock", al.detect)],
        "demo_docs_devset": asyncio.run(run_samples()),
    }
    outdir = ROOT / "agentstack48" / "results"
    outdir.mkdir(exist_ok=True)
    (outdir / f"detection-{dt.date.today().isoformat()}.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
