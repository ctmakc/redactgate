"""The HTTP face of the host service. Machines reach it at one address, without a key."""

from __future__ import annotations

import hmac
import json
import time
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import grpc
import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from airlock_host import __version__
from airlock_host.captures import Captures
from airlock_host.config import Config
from airlock_host.gate import Gate, Refused
from airlock_host.keys import SEAL_ID, Keys, new_seal_id
from airlock_host.ledger import Ledger
from airlock_host.redactor import Blocked, Redactor, Unreadable
from airlock_host.watch import print_of, watch_list
from airlock_host.worker import Caller, Worker

ZEROS = 2 * 1024 * 1024


class Answer(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def create_app(
    *,
    config: Config,
    keys: Keys,
    worker: Worker,
    captures: Captures,
    ledger: Ledger,
    variables: dict[str, str],
    operator_token: str,
    http: httpx.AsyncClient | None = None,
) -> FastAPI:
    gate = Gate(config, keys, worker)
    redactor = Redactor()
    client = http or httpx.AsyncClient(follow_redirects=False)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        await client.aclose()

    app = FastAPI(title="RedactGate Airlock", version=__version__, docs_url=None, redoc_url=None, lifespan=lifespan)

    @app.exception_handler(Answer)
    async def _answer(_: Request, answer: Answer) -> JSONResponse:
        body = {"error": {"message": answer.message, "type": "airlock_error", "code": answer.code}}
        return JSONResponse(body, status_code=answer.status)

    async def caller(request: Request) -> Caller:
        """Who calls, by the address the packets come from: the worker answers, not the machine."""
        address = request.client.host if request.client else ""
        try:
            found = await worker.who_is(address)
        except grpc.aio.AioRpcError as error:
            raise Answer(503, "worker_silent", "the worker did not say who is calling") from error
        if found is None:
            raise Answer(403, "unknown_caller", "no machine on this worker has this address")
        return found

    async def body_of(request: Request) -> bytes:
        body = bytearray()
        async for piece in request.stream():
            body += piece
            if len(body) > config.max_body:
                raise Answer(413, "too_large", f"at most {config.max_body} bytes")
        return bytes(body)

    async def json_of(request: Request) -> dict[str, Any]:
        try:
            value = json.loads(await body_of(request))
        except ValueError as error:
            raise Answer(400, "not_json", "the body must be JSON") from error
        if not isinstance(value, dict):
            raise Answer(400, "not_json", "the body must be a JSON object")
        return value

    async def admitted(machine: Caller):
        try:
            return await gate.admit(machine)
        except Refused as refused:
            ledger.write("refused", machine.id, code=refused.code)
            raise Answer(403, refused.code, str(refused)) from refused

    # ── What machines use ────────────────────────────────────────────────────────

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/airlock/id")
    async def id_only(request: Request) -> dict[str, str]:
        """For the guest service of a fork, which init does not tell the new machine's id."""
        return {"machine": (await caller(request)).id}

    @app.get("/airlock/whoami")
    async def whoami(request: Request) -> dict[str, Any]:
        machine = await caller(request)
        try:
            policy, _ = await gate.admit(machine)
            refused = None
        except Refused as error:
            policy, refused = machine.labels.get("airlock.policy", "default"), {"code": error.code, "why": str(error)}
        return {"machine": machine.id, "name": machine.name, "policy": policy, "refused": refused}

    @app.get("/airlock/ledger")
    async def own_ledger(request: Request) -> dict[str, Any]:
        machine = await caller(request)
        return {"machine": machine.id, "entries": ledger.recent(machine.id)}

    @app.get("/v1/models")
    async def models(request: Request) -> dict[str, Any]:
        _, policy = await admitted(await caller(request))
        return {"object": "list", "data": [{"id": m, "object": "model", "owned_by": "airlock"} for m in policy.models]}

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        began = time.perf_counter()
        machine = await caller(request)
        name, policy = await admitted(machine)
        payload = await json_of(request)
        if policy.models and payload.get("model") not in policy.models:
            raise Answer(403, "model_not_allowed", f"the policy {name} allows: {', '.join(policy.models)}")
        vault = redactor.of(machine.id)
        try:
            clean, counts = await vault.sanitize(payload, frozenset(policy.block))
        except Blocked as blocked:
            ledger.write("blocked", machine.id, policy=name, types=blocked.types)
            raise Answer(422, "blocked", str(blocked)) from blocked
        except Unreadable as unreadable:
            ledger.write("refused", machine.id, code="unreadable")
            raise Answer(422, "unreadable", str(unreadable)) from unreadable
        upstream = config.upstreams[policy.upstream]
        headers = {}
        if upstream.key_variable:
            headers["authorization"] = f"Bearer {variables[upstream.key_variable]}"
        sent = client.build_request(
            "POST", f"{upstream.base_url.rstrip('/')}/chat/completions", json=clean, headers=headers, timeout=upstream.timeout
        )
        inside_ms = round((time.perf_counter() - began) * 1000, 1)
        try:
            answer = await client.send(sent, stream=True)
        except httpx.HTTPError as error:
            ledger.write("upstream_failed", machine.id, policy=name, replaced=counts)
            raise Answer(502, "upstream_silent", f"the upstream did not answer: {type(error).__name__}") from error
        ledger.write("call", machine.id, policy=name, replaced=counts, status=answer.status_code, airlock_ms=inside_ms)
        if answer.status_code != 200:
            # An upstream's error may repeat the request, and with it placeholders; its text stays here.
            await answer.aclose()
            raise Answer(502, "upstream_refused", f"the upstream answered {answer.status_code}")
        extra = {"x-airlock-replaced": str(sum(counts.values())), "x-airlock-ms": str(inside_ms)}
        if clean.get("stream"):
            events = _events(vault.restore_stream(_chunks(answer)), answer)
            return StreamingResponse(events, media_type="text/event-stream", headers=extra)
        try:
            completion = json.loads(await answer.aread())
        except (ValueError, httpx.HTTPError) as error:
            raise Answer(502, "upstream_garbled", "the upstream's answer is not a completion") from error
        finally:
            await answer.aclose()
        return JSONResponse(await vault.restore(completion), headers=extra)

    # ── What the guest service uses ──────────────────────────────────────────────

    @app.get("/airlock/zeros")
    async def zeros(request: Request) -> Response:
        """Enough to go round a network card's receive ring, whose buffers keep the last packets."""
        await caller(request)
        return Response(bytes(ZEROS), media_type="application/octet-stream")

    @app.post("/airlock/seal")
    async def seal(request: Request) -> dict[str, Any]:
        """A new seal: its key, and the fingerprints of what this machine ever sent to a model."""
        machine = await caller(request)
        number = new_seal_id()
        key, salt = keys.seal(machine.id, number), keys.salt(machine.id, number)
        prints, skipped = watch_list((await redactor.of(machine.id).values()).values(), salt)
        # The key passes through the machine's memory too, and must not be left in the point.
        prints += [print_of(key.hex().encode(), salt), print_of(key, salt)]
        return {
            "machine": machine.id,
            "seal": number,
            "key": key.hex(),
            "salt": salt.hex(),
            "watch": prints,
            "too_short": skipped,
        }

    @app.post("/airlock/seal/{number}/inspect")
    async def inspect(number: str, request: Request) -> dict[str, Any]:
        """The fingerprints of the sensitive values in a file that is being sealed."""
        machine = await caller(request)
        _check_seal(number)
        text = (await body_of(request)).decode("utf-8", errors="replace")
        found = redactor.find(text)
        prints, skipped = watch_list((v for v, _ in found), keys.salt(machine.id, number))
        return {"watch": prints, "too_short": skipped, "found": dict(Counter(t for _, t in found))}

    @app.post("/airlock/seal/{number}/finish")
    async def finish(number: str, request: Request) -> dict[str, Any]:
        """The receipt of a finished seal. A fork shows it to be let through."""
        machine = await caller(request)
        _check_seal(number)
        report = await json_of(request)
        try:
            said = {k: int(report[k]) for k in ("files", "bytes", "masked", "too_short", "left", "searched_mb", "wiped_mb", "ms")}
        except (KeyError, TypeError, ValueError) as error:
            raise Answer(400, "bad_report", "the report lacks a number") from error
        if min(said.values()) < 0:
            raise Answer(400, "bad_report", "the report's numbers can not be negative")
        ledger.write("sealed", machine.id, seal=number, **said)
        return {"receipt": keys.sign({"machine": machine.id, "seal": number, "left": said["left"], "at": int(time.time())})}

    @app.post("/airlock/unseal")
    async def unseal(request: Request) -> dict[str, Any]:
        """The key of a seal, for the machine that made it and only once no capture is under way."""
        machine = await caller(request)
        asked = await json_of(request)
        number, owner = str(asked.get("seal", "")), str(asked.get("machine", ""))
        _check_seal(number)
        if owner != machine.id:
            ledger.write("unseal_refused", machine.id, seal=number, owner=owner[:40])
            raise Answer(403, "not_yours", "this seal is another machine's")
        try:
            busy = not machine.running or await captures.pending(machine.id)
        except Exception as error:  # whatever the reason, not knowing means not yet
            raise Answer(503, "api_silent", "the control API did not say whether a capture is under way") from error
        if busy:
            raise Answer(409, "capture_under_way", "the machine is being captured or put to sleep")
        ledger.write("unsealed", machine.id, seal=number)
        return {"key": keys.seal(machine.id, number).hex()}

    # ── What the operator uses ───────────────────────────────────────────────────

    def operator(request: Request) -> None:
        given = request.headers.get("authorization", "")
        if not hmac.compare_digest(given.encode(), f"Bearer {operator_token}".encode()):
            raise Answer(401, "not_the_operator", "the operator's token is needed")

    @app.get("/operator/ledger")
    async def whole_ledger(request: Request, machine: str | None = None, limit: int = 200) -> dict[str, Any]:
        operator(request)
        return {"broken_at": ledger.broken_at(), "entries": ledger.recent(machine, min(limit, 5000))}

    @app.post("/operator/release/{machine}")
    async def release(machine: str, request: Request) -> dict[str, Any]:
        """Lets a quarantined machine call, on the operator's word. Written to the ledger."""
        operator(request)
        gate.released.add(machine)
        ledger.write("released", machine)
        return {"released": machine}

    return app


def _check_seal(number: str) -> None:
    if not SEAL_ID.match(number):
        raise Answer(400, "bad_seal", "not a seal")


async def _chunks(answer: httpx.Response) -> AsyncIterator[dict[str, Any]]:
    async for line in answer.aiter_lines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if data == "[DONE]":
            return
        try:
            chunk = json.loads(data)
        except ValueError:
            continue
        if isinstance(chunk, dict) and "error" not in chunk:
            yield chunk


async def _events(chunks: AsyncIterator[dict[str, Any]], answer: httpx.Response) -> AsyncIterator[bytes]:
    try:
        async for chunk in chunks:
            yield b"data: " + json.dumps(chunk, ensure_ascii=False).encode() + b"\n\n"
        yield b"data: [DONE]\n\n"
    except httpx.HTTPError:
        error = {"error": {"message": "the upstream broke off", "type": "airlock_error", "code": "upstream_silent"}}
        yield b"data: " + json.dumps(error).encode() + b"\n\n"
    finally:
        await answer.aclose()
