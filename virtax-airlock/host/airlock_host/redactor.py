"""RedactGate's detector and vault, one vault per machine, over a chat completion.

What goes up is rebuilt from the fields this file knows how to read. A field it does not
know, or content that is not text, is refused: passing on what was not inspected is how a
filter leaks.
"""

from __future__ import annotations

import copy
import json
import os
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import anyio.to_thread
from app.mcp_server.engine import Airlock as Detector
from app.redaction.normalize import normalize_text
from app.redaction.placeholders import PLACEHOLDER_RE
from app.redaction.store import InMemoryTokenStore
from app.redaction.vault import StreamDetokenizer, Vault

from airlock_host.credentials import Credentials

_PIECE = 40_000

# Passed on as they are: numbers, switches and names that no text of a user's fits in.
_PLAIN = {
    "model": str, "stream": bool, "temperature": (int, float), "top_p": (int, float), "n": int,
    "max_tokens": int, "max_completion_tokens": int, "seed": int, "presence_penalty": (int, float),
    "frequency_penalty": (int, float), "parallel_tool_calls": bool, "logprobs": bool, "top_logprobs": int,
}  # fmt: skip
_CHOICES = {"reasoning_effort": {"none", "minimal", "low", "medium", "high"}}
# Dropped: they name the end user or tag the request, and the answer does not depend on them.
_DROPPED = {"user", "metadata", "store", "safety_identifier", "prompt_cache_key"}
_WALKED = {"messages", "tools", "tool_choice", "response_format", "stop", "stream_options"}
_ROLES = {"system", "developer", "user", "assistant", "tool"}


class Unreadable(ValueError):
    """The request holds something the airlock can not inspect."""


class Blocked(ValueError):
    def __init__(self, types: list[str]) -> None:
        super().__init__(f"the policy stops requests that hold: {', '.join(types)}")
        self.types = types


class Redactor:
    def __init__(self) -> None:
        self._detector = Detector(vetter=None)
        self._detector._pack_objs = [*self._detector._pack_objs, Credentials()]  # noqa: SLF001
        self._master, self._fingerprint = os.urandom(32), os.urandom(32)
        self._vaults: dict[str, MachineVault] = {}

    def of(self, machine: str) -> MachineVault:
        if machine not in self._vaults:
            vault = Vault(InMemoryTokenStore(), master_key=self._master, fingerprint_key=self._fingerprint)
            self._vaults[machine] = MachineVault(machine, vault, self._detector)
        return self._vaults[machine]

    def forget(self, machine: str) -> None:
        self._vaults.pop(machine, None)

    def find(self, text: str) -> list[tuple[str, str]]:
        """The sensitive values of a text, each with its type."""
        return [(s.text, s.entity_type) for piece in _pieces(text) for s in self._detector.detect(piece)]


def _pieces(text: str) -> list[str]:
    """The detector takes 50 000 characters: longer texts are cut, at a line's end when there is one."""
    pieces = []
    while len(text) > _PIECE:
        cut = text.rfind("\n", _PIECE // 2, _PIECE) + 1 or text.rfind(" ", _PIECE // 2, _PIECE) + 1 or _PIECE
        pieces.append(text[:cut])
        text = text[cut:]
    return [*pieces, text]


class MachineVault:
    def __init__(self, machine: str, vault: Vault, detector: Detector) -> None:
        self._machine = machine
        self._vault = vault
        self._detector = detector
        self._values: dict[str, str] = {}

    async def values(self) -> dict[str, str]:
        """Placeholder to value, for everything this machine ever sent."""
        store = self._vault._store  # noqa: SLF001 - the vault has no count of its own
        if len(store._by_ph) != len(self._values):  # noqa: SLF001
            self._values = await self._vault.resolution_map(self._machine)
        return self._values

    async def _text(self, text: str, counts: Counter[str], block: frozenset[str]) -> str:
        out = []
        for piece in _pieces(normalize_text(text)):
            known = {v: p[2:-2].rsplit("_", 1)[0] for p, v in (await self.values()).items()}
            spans = await anyio.to_thread.run_sync(self._detector.detect, piece, known)
            stopped = sorted({s.entity_type for s in spans} & block)
            if stopped:
                raise Blocked(stopped)
            counts.update(s.entity_type for s in spans)
            out.append(await self._vault.tokenize(piece, spans, session_id=self._machine))
        return "".join(out)

    async def sanitize(
        self, payload: dict[str, Any], block: frozenset[str] = frozenset()
    ) -> tuple[dict[str, Any], dict[str, int]]:
        """The request as the model may see it, and how many values of each type were replaced."""
        counts: Counter[str] = Counter()

        async def read(text: str) -> str:
            return await self._text(text, counts, block)

        clean: dict[str, Any] = {}
        known_before = len(await self.values())
        for key, value in payload.items():
            if key in _DROPPED or value is None:
                continue
            if key in _PLAIN:
                if not isinstance(value, _PLAIN[key]):
                    raise Unreadable(f"{key} is not what it should be")
                clean[key] = await read(value) if isinstance(value, str) else value
            elif key in _CHOICES:
                if value not in _CHOICES[key]:
                    raise Unreadable(f"{key} is not one of its values")
                clean[key] = value
            elif key == "messages":
                if not isinstance(value, list) or not value:
                    raise Unreadable("messages must be a list with something in it")
                clean[key] = [await _message(m, read) for m in value]
            elif key in _WALKED:
                clean[key] = await _every_string(value, read)
            else:
                raise Unreadable(f"the airlock does not know the field {key[:40]!r}")
        if "messages" not in clean:
            raise Unreadable("messages must be a list with something in it")
        if len(await self.values()) > known_before:
            # A value first seen late in the request may stand, undetected, earlier in it.
            clean["messages"] = [await _message(m, read) for m in clean["messages"]]
        return clean, dict(counts)

    async def restore(self, completion: dict[str, Any]) -> dict[str, Any]:
        values = await self.values()
        out = copy.deepcopy(completion)
        for choice in out.get("choices") or []:
            message = choice.get("message") or {}
            for key in ("content", "refusal", "reasoning_content"):
                if isinstance(message.get(key), str):
                    message[key] = _put_back(message[key], values)
            for call in message.get("tool_calls") or []:
                function = call.get("function") or {}
                if isinstance(function.get("arguments"), str):
                    function["arguments"] = _put_back(function["arguments"], _in_json(values))
        return out

    async def restore_stream(self, chunks: AsyncIterator[dict[str, Any]]) -> AsyncIterator[dict[str, Any]]:
        """The same over a stream, where a placeholder may be cut anywhere between two chunks."""
        values = await self.values()
        in_json = _in_json(values)
        held: dict[tuple[int, str, int], StreamDetokenizer] = {}

        def one(choice: int, field: str, index: int, resolved: dict[str, str]) -> StreamDetokenizer:
            key = (choice, field, index)
            if key not in held:
                held[key] = StreamDetokenizer(self._vault, self._machine, resolved=resolved)
            return held[key]

        async def rest(choice: int) -> dict[str, Any]:
            delta: dict[str, Any] = {}
            for key in [k for k in held if k[0] == choice]:
                left = await held.pop(key).flush()
                if not left:
                    continue
                if key[1] == "arguments":
                    delta.setdefault("tool_calls", []).append({"index": key[2], "function": {"arguments": left}})
                else:
                    delta[key[1]] = left
            return delta

        last: dict[str, Any] = {}
        async for chunk in chunks:
            chunk = copy.deepcopy(chunk)
            last = chunk
            for choice in chunk.get("choices") or []:
                number, delta = choice.get("index", 0), choice.get("delta") or {}
                for key in ("content", "refusal", "reasoning_content"):
                    if isinstance(delta.get(key), str):
                        delta[key] = await one(number, key, 0, values).push(delta[key])
                for call in delta.get("tool_calls") or []:
                    function = call.get("function") or {}
                    if isinstance(function.get("arguments"), str):
                        detok = one(number, "arguments", call.get("index", 0), in_json)
                        function["arguments"] = await detok.push(function["arguments"])
                if choice.get("finish_reason"):
                    left = await rest(number)
                    if left:
                        yield {**chunk, "choices": [{"index": number, "delta": left, "finish_reason": None}]}
                choice["delta"] = delta
            yield chunk
        for number in sorted({k[0] for k in held}):  # the stream broke off before its end
            left = await rest(number)
            if left:
                yield {**last, "choices": [{"index": number, "delta": left, "finish_reason": None}]}


def _in_json(values: dict[str, str]) -> dict[str, str]:
    """The values as they stand inside a JSON string, where tool arguments are written."""
    return {p: json.dumps(v, ensure_ascii=False)[1:-1] for p, v in values.items()}


def _put_back(text: str, values: dict[str, str]) -> str:
    return PLACEHOLDER_RE.sub(lambda m: values.get(m.group(0), m.group(0)), text)


Read = Callable[[str], Awaitable[str]]


async def _message(message: Any, read: Read) -> dict[str, Any]:
    if not isinstance(message, dict) or message.get("role") not in _ROLES:
        raise Unreadable("a message must have a role the airlock knows")
    known = {"role", "content", "name", "tool_calls", "tool_call_id", "refusal", "reasoning_content"}
    if extra := {k for k, v in message.items() if v is not None} - known:
        raise Unreadable(f"the airlock does not know the message field {sorted(extra)[0][:40]!r}")
    out = {"role": message["role"]}
    content = message.get("content")
    if isinstance(content, list):
        for part in content:
            if not isinstance(part, dict) or set(part) != {"type", "text"} or part["type"] != "text":
                raise Unreadable("the airlock reads text only: images, audio and files are refused")
    elif content is not None and not isinstance(content, str):
        raise Unreadable("content must be text")
    for key in sorted(known - {"role"}):
        if key in message:
            out[key] = await _every_string(message[key], read)
    return out


async def _arguments(text: str, read: Read) -> str:
    """Tool arguments are JSON inside a string: read as JSON, so that a value is seen, and kept,
    the way it is and not the way JSON escapes it."""
    try:
        value = json.loads(text)
    except ValueError:
        return await read(text)
    return json.dumps(await _every_string(value, read), ensure_ascii=False)


_NAMES = {"type", "role", "id", "tool_call_id"}


async def _every_string(value: Any, read: Read, key: str | None = None) -> Any:
    if isinstance(value, str):
        # Ids the model gave and the words of the protocol: short, and with no room for a text.
        if key in _NAMES and len(value) <= 64 and value.replace("_", "").replace("-", "").isalnum() and not value.isdigit():
            return value
        return await (_arguments(value, read) if key == "arguments" else read(value))
    if isinstance(value, int | float) and not isinstance(value, bool):
        # A card or an insurance number may well be written as a number.
        text = str(value)
        found = await read(text)
        return value if found == text else found
    if isinstance(value, list):
        return [await _every_string(v, read) for v in value]
    if isinstance(value, dict):
        return {(await read(k)): await _every_string(v, read, k) for k, v in value.items()}
    return value
