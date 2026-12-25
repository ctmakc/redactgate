"""A stand for the host service: a worker, a control API and an upstream made up in memory."""

from __future__ import annotations

import json
import time
from dataclasses import replace
from pathlib import Path

import httpx

from airlock_host.app import create_app
from airlock_host.config import Config
from airlock_host.keys import Keys
from airlock_host.ledger import Ledger
from airlock_host.pb import airlock_pb2
from airlock_host.worker import GUEST_SERVICE, Caller, GuestSilent

MASTER = "ab" * 32
SIN = "130 692 544"
EMAIL = "jane.roe@example.com"


def machine(id: str = "mch_1", **more) -> Caller:
    told = {
        "id": id, "name": id, "labels": {}, "services": frozenset({GUEST_SERVICE}),
        "open_nets": (), "made": time.time() - 100, "running": True,
    }  # fmt: skip
    return Caller(**{**told, **more})


class FakeWorker:
    def __init__(self) -> None:
        self.at: dict[str, Caller] = {}
        self.says: dict[str, airlock_pb2.Attestation] = {}
        self.asked = 0

    def add(self, address: str, caller: Caller, **says) -> None:
        self.at[address] = caller
        self.says[caller.id] = airlock_pb2.Attestation(**{"machine": caller.id, "uptime": 90.0, **says})

    async def who_is(self, address: str) -> Caller | None:
        return self.at.get(address)

    async def attest(self, machine: str) -> airlock_pb2.Attestation:
        self.asked += 1
        if machine not in self.says:
            raise GuestSilent("no answer")
        return self.says[machine]


class FakeCaptures:
    def __init__(self) -> None:
        self.under_way: set[str] = set()
        self.broken = False

    async def pending(self, machine: str) -> bool:
        if self.broken:
            raise ConnectionError
        return machine in self.under_way


class FakeUpstream:
    """Answers what `reply` makes of the request, and keeps every request."""

    def __init__(self) -> None:
        self.got: list[dict] = []
        self.headers: list[httpx.Headers] = []
        self.status = 200
        self.reply = lambda body: {"role": "assistant", "content": body["messages"][-1]["content"]}
        self.chunks: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.got.append(body)
        self.headers.append(request.headers)
        if self.status != 200:
            return httpx.Response(self.status, text="no: " + request.content.decode())
        if body.get("stream"):
            lines = "".join(f"data: {json.dumps(c)}\n\n" for c in self.chunks) + "data: [DONE]\n\n"
            return httpx.Response(200, text=lines)
        choice = {"index": 0, "message": self.reply(body), "finish_reason": "stop"}
        return httpx.Response(200, json={"id": "c", "object": "chat.completion", "choices": [choice]})


class Stand:
    def __init__(self, tmp: Path, **config) -> None:
        self.worker, self.captures, self.upstream = FakeWorker(), FakeCaptures(), FakeUpstream()
        self.keys = Keys.from_text(MASTER)
        self.config = Config.model_validate(
            {"upstreams": {"default": {"base_url": "http://up/v1", "key_variable": "UP_KEY"}}, **config}
        )
        self.ledger_path = tmp / "ledger.jsonl"
        self.ledger = Ledger(self.ledger_path, self.keys.ledger())
        self.app = create_app(
            config=self.config, keys=self.keys, worker=self.worker, captures=self.captures, ledger=self.ledger,
            variables={"UP_KEY": "sk-upstream-secret"}, operator_token="operator",
            http=httpx.AsyncClient(transport=httpx.MockTransport(self.upstream)),
        )  # fmt: skip
        self.worker.add("10.64.0.1", machine())

    def client(self, address: str = "10.64.0.1") -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(self.app, client=(address, 1)), base_url="http://airlock")

    async def ask(self, text: str, address: str = "10.64.0.1", **more) -> httpx.Response:
        async with self.client(address) as client:
            body = {"model": "m", "messages": [{"role": "user", "content": text}], **more}
            return await client.post("/v1/chat/completions", json=body)

    def receipt(self, machine: str, left: int = 0) -> str:
        return self.keys.sign({"machine": machine, "seal": "0" * 32, "left": left, "at": 1})

    def fork(self, address: str, id: str, **says) -> None:
        """A machine made a second ago whose kernel is a hundred old."""
        self.worker.add(address, replace(machine(id), made=time.time() - 1), uptime=100.0, **says)
