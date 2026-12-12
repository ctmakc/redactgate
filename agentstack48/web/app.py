"""Public live demo for the RedactGate MCP server (Agent Stack 48).

    /            demo page (static/index.html)
    /mcp         the real MCP server, streamable HTTP (connect Claude, Cursor, any client)
    /api/docs    the five fictional client documents
    /api/run     run the Gemini agent on one document, streamed as server-sent events
    /api/tool/*  call one airlock tool directly (playground)
    /api/bench   latest benchmark numbers (from agentstack48/results)

Environment: GEMINI_API_KEY (agent runs), DEMO_HOSTS (comma list of allowed Host headers),
DEMO_RUNS_PER_HOUR (global cap, default 60), DEMO_RUNS_PER_IP (per hour, default 8).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path

from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Mount, Route

from agentstack48.agent import leak_report, run_agent
from app.mcp_server.engine import Airlock, AirlockError
from app.mcp_server.server import create_server
from app.mcp_server.vetting import vet_destination

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
STATIC = Path(__file__).resolve().parent / "static"
OUTBOX = Path(os.environ.get("DEMO_OUTBOX", "/tmp/redactgate-demo-outbox"))
OUTBOX.mkdir(parents=True, exist_ok=True)

LABELS: dict[str, list[str]] = json.loads((SAMPLES / "labels.json").read_text())
airlock = Airlock(inbox=SAMPLES / "inbox", outbox=OUTBOX, max_chars=20_000, max_sessions=2000,
                  session_ttl_s=3600)
mcp, _ = create_server(airlock)

hosts = [h.strip() for h in os.environ.get("DEMO_HOSTS", "").split(",") if h.strip()]
security = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=hosts + ["127.0.0.1:*", "localhost:*"],
    allowed_origins=[f"https://{h}" for h in hosts] + ["http://127.0.0.1:*", "http://localhost:*"],
)
mcp_app = mcp.streamable_http_app(streamable_http_path="/mcp", transport_security=security,
                                  stateless_http=True, json_response=True)

RUNS_PER_HOUR = int(os.environ.get("DEMO_RUNS_PER_HOUR", "60"))
RUNS_PER_IP = int(os.environ.get("DEMO_RUNS_PER_IP", "8"))
_runs: deque[float] = deque()
_runs_ip: dict[str, deque[float]] = defaultdict(deque)
_run_lock = asyncio.Semaphore(2)
_tool_ip: dict[str, deque[float]] = defaultdict(deque)


def _ip(req: Request) -> str:
    return (req.headers.get("cf-connecting-ip") or req.headers.get("x-forwarded-for", "").split(",")[0].strip()
            or (req.client.host if req.client else "?"))


def _allow(bucket: deque[float], limit: int, window: float = 3600) -> bool:
    now = time.time()
    while bucket and now - bucket[0] > window:
        bucket.popleft()
    if len(bucket) >= limit:
        return False
    bucket.append(now)
    return True


async def index(_: Request) -> Response:
    return FileResponse(STATIC / "index.html", headers={"cache-control": "no-cache"})


async def static_file(req: Request) -> Response:
    name = req.path_params["name"]
    p = (STATIC / name).resolve()
    if p.parent != STATIC.resolve() or not p.is_file():
        return JSONResponse({"error": "not found"}, 404)
    return FileResponse(p, headers={"cache-control": "public, max-age=3600"})


async def docs(_: Request) -> Response:
    out = []
    for name, vals in LABELS.items():
        # The labelled values are fictional; the page uses them to light up raw data on the wire.
        out.append({"name": name, "text": (SAMPLES / "inbox" / name).read_text(), "labelled": len(vals),
                    "raw": vals})
    return JSONResponse({"documents": out})


async def claude_run(_: Request) -> Response:
    return JSONResponse(json.loads((ROOT / "results" / "claude-code-remote-run-1212.json").read_text()))


async def claude_page(_: Request) -> Response:
    return FileResponse(STATIC / "claude-run.html", headers={"cache-control": "no-cache"})


async def bench(_: Request) -> Response:
    res = ROOT / "results"
    det = sorted(res.glob("detection-*.json"))
    agent = sorted(res.glob("agent-*.json"))
    return JSONResponse({
        "detection": json.loads(det[-1].read_text()) if det else None,
        "agent": {k: v for k, v in json.loads(agent[-1].read_text()).items() if k != "runs"} if agent else None,
    })


async def run(req: Request) -> Response:
    try:
        body = await req.json()
    except Exception:  # noqa: BLE001
        body = {}
    doc = str(body.get("document", ""))
    mode = "baseline" if body.get("mode") == "baseline" else "airlock"
    if doc not in LABELS:
        return JSONResponse({"error": "unknown document"}, 400)
    if not os.environ.get("GEMINI_API_KEY"):
        return JSONResponse({"error": "agent runs are not configured on this host"}, 503)
    ip = _ip(req)
    if not _allow(_runs_ip[ip], RUNS_PER_IP):
        return JSONResponse({"error": f"limit: {RUNS_PER_IP} agent runs per hour per visitor"}, 429)
    if not _allow(_runs, RUNS_PER_HOUR):
        return JSONResponse({"error": "the demo hit its hourly budget, try again later"}, 429)

    queue: asyncio.Queue[dict | None] = asyncio.Queue()

    async def on_event(ev: dict) -> None:
        await queue.put(ev)

    async def worker() -> None:
        try:
            async with _run_lock:
                res = await run_agent(mode=mode, document=doc, inbox=SAMPLES / "inbox", outbox=OUTBOX,
                                      mcp_server=mcp, on_event=on_event, max_turns=8)
            rep = leak_report(res, LABELS[doc])
            last = res.requests[-1] if res.requests else ""
            try:
                wire = json.loads(last).get("contents", [])
            except Exception:  # noqa: BLE001
                wire = []
            await queue.put({"kind": "report", "report": rep, "tickets": res.tickets,
                             "files": res.files, "wire": wire,
                             "audit": airlock.audit(res.session_id) if res.session_id else None})
        except Exception as exc:  # noqa: BLE001
            await queue.put({"kind": "error", "error": str(exc)[:300]})
        finally:
            await queue.put(None)

    task = asyncio.create_task(worker())

    async def stream():
        try:
            while True:
                ev = await queue.get()
                if ev is None:
                    break
                yield f"data: {json.dumps(ev, ensure_ascii=False)}\n\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"cache-control": "no-cache", "x-accel-buffering": "no"})


async def tool(req: Request) -> Response:
    name = req.path_params["name"]
    if not _allow(_tool_ip[_ip(req)], 240):
        return JSONResponse({"error": "slow down"}, 429)
    try:
        b = await req.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "json body required"}, 400)
    text = str(b.get("text", ""))[:20_000]
    sid = b.get("session_id") or None
    try:
        if name == "scan_pii":
            out = await airlock.scan(text)
        elif name == "redact_text":
            out = await airlock.redact(text, sid)
        elif name == "restore_text":
            out = await airlock.restore(text, str(sid or ""))
        elif name == "check_outbound":
            out = await airlock.check_outbound(text, sid, str(b.get("destination", "external")))
        elif name == "audit_trail":
            out = airlock.audit(str(sid or ""))
        elif name == "vet_destination":
            out = await vet_destination(str(b.get("destination", ""))[:130])
        else:
            return JSONResponse({"error": "unknown tool"}, 404)
    except AirlockError as exc:
        return JSONResponse({"error": str(exc)}, 400)
    return JSONResponse(out)


async def robots(_: Request) -> Response:
    # Crawlers and agent indexes (e.g. Wellknown liveness checks) may reach /mcp; the page itself is noindex.
    return Response("User-agent: *\nAllow: /\n", media_type="text/plain")


async def wellknown_verify(_: Request) -> Response:
    # Ownership proof for the Wellknown agent index (https://wellknown.network/agents/redactgate-mcp).
    line = os.environ.get("WELLKNOWN_VERIFY", "")
    return Response(line + "\n" if line else "", status_code=200 if line else 404, media_type="text/plain")


async def health(_: Request) -> Response:
    return JSONResponse({"ok": True, "tools": len(await mcp.list_tools())})


@contextlib.asynccontextmanager
async def lifespan(_app):
    async with mcp.session_manager.run():
        yield


app = Starlette(
    routes=[
        Route("/", index),
        Route("/healthz", health),
        Route("/robots.txt", robots),
        Route("/.well-known/wellknown-verify.txt", wellknown_verify),
        Route("/static/{name}", static_file),
        Route("/api/docs", docs),
        Route("/api/bench", bench),
        Route("/api/claude-run", claude_run),
        Route("/claude-run", claude_page),
        Route("/api/run", run, methods=["POST"]),
        Route("/api/tool/{name}", tool, methods=["POST"]),
        Mount("/", app=mcp_app),
    ],
    lifespan=lifespan,
)
