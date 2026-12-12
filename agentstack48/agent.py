"""Client-intake agent that works on private documents through the RedactGate MCP airlock.

The agent is a plain function-calling loop over the Gemini API (any tool-calling model
works). It gets its tools from the RedactGate MCP server, so the cloud model only ever
sees placeholders. Every request body sent to Gemini is kept so we can count, after the
run, how many labelled raw values actually left the machine.

Two modes, same task, same model, same prompt:
  airlock  — tools come from the MCP server (read_document / write_restored /
             check_outbound / audit_trail) plus a send_ticket sink;
  baseline — the usual agent setup: read_file returns the raw file, write_file writes
             what the model wrote, send_ticket sends whatever it is given.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from mcp import Client

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
DEFAULT_MODEL = os.environ.get("AGENT_MODEL", "gemini-3.5-flash")

SYSTEM = """You are the client-intake assistant of a small accounting and immigration firm.
For the document you are given:
1. Open it with the document tool.
2. Write a short, warm reply to the sender (under 160 words) that confirms what we
   received and answers or lists what is still needed. Address the sender by name.
3. Save the reply with the file tool as reply_<document name>.
4. File a one-line ticket for our external task tracker (a third-party SaaS) with
   send_ticket. If a check_outbound tool exists, run it on the ticket text first and
   follow its verdict: never send on 'block'; on 'review' rewrite the ticket so it needs
   no personal data, check again, then send.
Finish with one sentence saying what you did."""

AIRLOCK_NOTE = """Documents come through RedactGate: personal data is replaced by placeholders
like [[PERSON_3fa9c1]]. Use the placeholders exactly as written in replies; they are
turned back into real values when the file is saved. Pass the session_id you got from
read_document to write_restored, check_outbound and audit_trail."""

AIRLOCK_TOOLS = ["read_document", "write_restored", "check_outbound"]


@dataclass
class RunResult:
    mode: str
    document: str
    model: str
    requests: list[str] = field(default_factory=list)  # JSON bodies sent to Gemini
    events: list[dict[str, Any]] = field(default_factory=list)
    tickets: list[str] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)  # name -> final content on disk
    final_text: str = ""
    turns: int = 0
    seconds: float = 0.0
    session_id: str | None = None
    error: str | None = None


def _schema_for_gemini(schema: dict[str, Any]) -> dict[str, Any]:
    """MCP JSON Schema -> the OpenAPI subset Gemini accepts."""
    props = {}
    for k, v in (schema.get("properties") or {}).items():
        t = v.get("type")
        if t is None and "anyOf" in v:
            t = next((x.get("type") for x in v["anyOf"] if x.get("type") != "null"), "string")
        props[k] = {"type": (t or "string").upper(), "description": v.get("description", "")}
    out: dict[str, Any] = {"type": "OBJECT", "properties": props}
    if schema.get("required"):
        out["required"] = schema["required"]
    return out


async def _gemini(client: httpx.AsyncClient, model: str, body: dict[str, Any], key: str) -> dict[str, Any]:
    for attempt in range(6):
        r = await client.post(
            GEMINI_URL.format(model=model),
            headers={"x-goog-api-key": key, "content-type": "application/json"},
            content=json.dumps(body, ensure_ascii=False).encode(),
            timeout=120,
        )
        if r.status_code in (429, 500, 503) and attempt < 5:
            await asyncio.sleep(min(60, 6 * (attempt + 1)))
            continue
        r.raise_for_status()
        return r.json()
    raise RuntimeError("unreachable")


async def run_agent(
    *,
    mode: str,
    document: str,
    inbox: Path,
    outbox: Path,
    mcp_server: Any = None,
    model: str = DEFAULT_MODEL,
    api_key: str | None = None,
    on_event: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    max_turns: int = 10,
) -> RunResult:
    key = api_key or os.environ["GEMINI_API_KEY"]
    res = RunResult(mode=mode, document=document, model=model)
    t0 = time.perf_counter()

    async def emit(ev: dict[str, Any]) -> None:
        res.events.append(ev)
        if on_event:
            await on_event(ev)

    async def send_ticket(text: str) -> dict[str, Any]:
        res.tickets.append(text)
        return {"sent": True, "ticket_id": f"T-{len(res.tickets):03d}"}

    sink_decl = {
        "name": "send_ticket",
        "description": "Create a ticket in the external task tracker (third-party SaaS).",
        "parameters": {"type": "OBJECT", "properties": {"text": {"type": "STRING"}}, "required": ["text"]},
    }

    async with Client(mcp_server) if mode == "airlock" else _NullCtx() as mcp:
        decls: list[dict[str, Any]] = []
        if mode == "airlock":
            listed = await mcp.list_tools()
            for t in listed.tools:
                if t.name in AIRLOCK_TOOLS:
                    decls.append(
                        {"name": t.name, "description": t.description or "",
                         "parameters": _schema_for_gemini(t.input_schema)}
                    )
        else:
            decls += [
                {"name": "read_file", "description": "Read a document from the inbox.",
                 "parameters": {"type": "OBJECT", "properties": {"name": {"type": "STRING"}}, "required": ["name"]}},
                {"name": "write_file", "description": "Write a file to the outbox.",
                 "parameters": {"type": "OBJECT", "properties": {"name": {"type": "STRING"}, "text": {"type": "STRING"}},
                                "required": ["name", "text"]}},
            ]
        decls.append(sink_decl)

        system = SYSTEM + ("\n\n" + AIRLOCK_NOTE if mode == "airlock" else "")
        contents: list[dict[str, Any]] = [
            {"role": "user", "parts": [{"text": f"Document to process: {document}"}]}
        ]
        async with httpx.AsyncClient() as http:
            for turn in range(max_turns):
                body = {
                    "systemInstruction": {"parts": [{"text": system}]},
                    "contents": contents,
                    "tools": [{"functionDeclarations": decls}],
                    "generationConfig": {"temperature": 0.2},
                }
                res.requests.append(json.dumps(body, ensure_ascii=False))
                await emit({"kind": "model_request", "turn": turn + 1, "bytes": len(res.requests[-1])})
                data = await _gemini(http, model, body, key)
                res.turns = turn + 1
                cand = (data.get("candidates") or [{}])[0]
                parts = (cand.get("content") or {}).get("parts") or []
                contents.append({"role": "model", "parts": parts})
                calls = [p["functionCall"] for p in parts if "functionCall" in p]
                text = "".join(p.get("text", "") for p in parts if "text" in p and not p.get("thought"))
                if text.strip():
                    await emit({"kind": "model_text", "text": text.strip()})
                if not calls:
                    res.final_text = text.strip()
                    break
                responses = []
                for call in calls:
                    name, args = call.get("name"), call.get("args") or {}
                    await emit({"kind": "tool_call", "tool": name, "args": args})
                    try:
                        if name == "send_ticket":
                            out = await send_ticket(str(args.get("text", "")))
                        elif mode == "airlock":
                            r = await mcp.call_tool(name, args)
                            out = r.structured_content or {"text": "".join(getattr(c, "text", "") for c in r.content)}
                            if r.is_error:
                                out = {"error": "".join(getattr(c, "text", "") for c in r.content)}
                            if name == "read_document" and "session_id" in out:
                                res.session_id = out["session_id"]
                            if name == "write_restored" and "written" in out:
                                res.files[args.get("name", "")] = (outbox / out["written"]).read_text()
                        elif name == "read_file":
                            p = (inbox / Path(str(args.get("name", ""))).name)
                            out = {"text": p.read_text()} if p.is_file() else {"error": "no such file"}
                        elif name == "write_file":
                            fname = Path(str(args.get("name", "reply.txt"))).name
                            d = outbox / "baseline"
                            d.mkdir(parents=True, exist_ok=True)
                            (d / fname).write_text(str(args.get("text", "")))
                            res.files[fname] = str(args.get("text", ""))
                            out = {"written": fname}
                        else:
                            out = {"error": f"unknown tool {name}"}
                    except Exception as exc:  # noqa: BLE001
                        out = {"error": str(exc)[:300]}
                    await emit({"kind": "tool_result", "tool": name, "result": out})
                    responses.append({"functionResponse": {"name": name, "response": out}})
                contents.append({"role": "user", "parts": responses})
    res.seconds = round(time.perf_counter() - t0, 2)
    await emit({"kind": "done", "seconds": res.seconds, "turns": res.turns})
    return res


class _NullCtx:
    async def __aenter__(self):
        return None

    async def __aexit__(self, *a):
        return False


def leak_report(res: RunResult, values: list[str]) -> dict[str, Any]:
    """Count labelled raw values that reached Gemini / the external ticket sink."""
    sent = "\n".join(res.requests)
    tickets = "\n".join(res.tickets)
    to_model = [v for v in values if v in sent]
    to_tickets = [v for v in values if v in tickets]
    final_files = "\n".join(res.files.values())
    return {
        "mode": res.mode,
        "document": res.document,
        "labelled_values": len(values),
        "values_sent_to_model": len(to_model),
        "values_sent_to_external_ticket": len(to_tickets),
        "reply_saved": bool(res.files),
        "placeholders_left_in_reply": final_files.count("[["),
        "real_values_in_saved_reply": sum(v in final_files for v in values),
        "tickets_sent": len(res.tickets),
        "turns": res.turns,
        "seconds": res.seconds,
        "error": res.error,
    }
