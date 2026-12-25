"""Whether a machine is being captured now, asked of the control API.

After `before-capture` nobody tells the machine that the capture is over, so nothing inside
it can know when it is safe to put the plaintext back. The cluster knows: a point is `ready`
once all of it is kept, or has `failed`.
"""

from __future__ import annotations

from typing import Protocol

from virtax import AsyncClient


class Captures(Protocol):
    async def pending(self, machine: str) -> bool: ...


class ClusterCaptures:
    def __init__(self, api: str, key: str) -> None:
        self._client = AsyncClient(api, proof=key)

    async def pending(self, machine: str) -> bool:
        points = await self._client.point.list(of=machine)
        return any(not p.ready and p.failed is None for p in points)
