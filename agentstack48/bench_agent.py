"""Leak benchmark: the same Gemini agent, same task, with and without the RedactGate MCP
airlock, on the 5 fictional client documents in agentstack48/samples.

Counts how many labelled raw values appear in (a) the request bodies actually sent to
Gemini and (b) the text sent to the external ticket sink; checks that the saved replies
carry the real values back (usefulness). Writes agentstack48/results/agent-<ts>.json and
the airlock transcripts (placeholders only) to agentstack48/results/transcripts/.

    GEMINI_API_KEY=... python -m agentstack48.bench_agent [--docs 01,02] [--modes airlock,baseline]
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import shutil
from pathlib import Path

from agentstack48.agent import DEFAULT_MODEL, leak_report, run_agent
from app.mcp_server.engine import Airlock
from app.mcp_server.server import create_server

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / "samples"


async def main(docs: list[str] | None, modes: list[str], model: str, repeat: int) -> None:
    labels = json.loads((SAMPLES / "labels.json").read_text())
    names = [n for n in labels if not docs or n[:2] in docs]
    outbox = ROOT / "results" / "outbox"
    shutil.rmtree(outbox, ignore_errors=True)
    outbox.mkdir(parents=True)
    tdir = ROOT / "results" / "transcripts"
    tdir.mkdir(parents=True, exist_ok=True)
    airlock = Airlock(inbox=SAMPLES / "inbox", outbox=outbox)
    server, _ = create_server(airlock)
    rows = []
    for rep in range(repeat):
        for name in names:
            for mode in modes:
                try:
                    res = await run_agent(mode=mode, document=name, inbox=SAMPLES / "inbox",
                                          outbox=outbox, mcp_server=server, model=model)
                except Exception as exc:  # noqa: BLE001
                    rows.append({"mode": mode, "document": name, "error": str(exc)[:200]})
                    print(mode, name, "ERROR", str(exc)[:200])
                    continue
                rep_row = leak_report(res, labels[name])
                rep_row["repeat"] = rep
                rows.append(rep_row)
                print(json.dumps(rep_row))
                if mode == "airlock":
                    (tdir / f"{name}.r{rep}.json").write_text(json.dumps(
                        {"events": res.events, "tickets": res.tickets, "requests_to_model": res.requests},
                        ensure_ascii=False, indent=1))
    summary = {}
    for mode in modes:
        rs = [r for r in rows if r.get("mode") == mode and not r.get("error")]
        summary[mode] = {
            "runs": len(rs),
            "labelled_values": sum(r["labelled_values"] for r in rs),
            "values_sent_to_model": sum(r["values_sent_to_model"] for r in rs),
            "values_sent_to_external_ticket": sum(r["values_sent_to_external_ticket"] for r in rs),
            "replies_saved": sum(r["reply_saved"] for r in rs),
            "replies_with_placeholders_left": sum(r["placeholders_left_in_reply"] > 0 for r in rs),
            "median_seconds": sorted(r["seconds"] for r in rs)[len(rs) // 2] if rs else None,
        }
    out = {"date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), "model": model,
           "summary": summary, "runs": rows}
    path = ROOT / "results" / f"agent-{dt.datetime.now().strftime('%Y%m%d-%H%M')}.json"
    path.write_text(json.dumps(out, indent=1))
    print(json.dumps(summary, indent=1))
    print("saved", path)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--docs", default="")
    ap.add_argument("--modes", default="baseline,airlock")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--repeat", type=int, default=1)
    a = ap.parse_args()
    asyncio.run(main([d for d in a.docs.split(",") if d] or None, a.modes.split(","), a.model, a.repeat))
