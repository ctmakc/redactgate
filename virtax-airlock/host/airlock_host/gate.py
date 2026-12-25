"""Who may call: the machine as the cluster knows it, and what its memory started from.

virtax gives a host service the caller's record but not its descent: once a fork runs, its
record no longer says which point it came from. Two facts together do:

* a fork's kernel is older than its record. The guest service reports how long the kernel
  has been up, and a machine that booted for itself can not have booted before it was made;
* a fork's guest service, if it lived through the capture, holds the receipt of the seal the
  memory was captured under. The host service signed it, so it can read it back.

virtax goes on with a capture whose `before-capture` hook failed. The airlock does not stop
it either; it refuses what is started from it.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from airlock_host.config import Config, Policy
from airlock_host.keys import Keys
from airlock_host.worker import GUEST_SERVICE, Caller, GuestSilent, Worker

POLICY_LABEL = "airlock.policy"
_CLOCK_SLACK = 1.0


class Refused(Exception):
    def __init__(self, code: str, why: str) -> None:
        super().__init__(why)
        self.code = code


@dataclass(frozen=True, slots=True)
class Descent:
    """What a machine's memory started from. `clean` is None for one that booted for itself."""

    clean: bool | None
    why: str
    parent: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"fork": self.clean is not None, "clean": self.clean, "parent": self.parent, "why": self.why}


class Gate:
    def __init__(self, config: Config, keys: Keys, worker: Worker, now: Callable[[], float] = time.time) -> None:
        self._config = config
        self._keys = keys
        self._worker = worker
        self._now = now
        self._descents: dict[str, Descent] = {}
        self.released: set[str] = set()

    def policy(self, caller: Caller) -> tuple[str, Policy]:
        name = caller.labels.get(POLICY_LABEL, "default")
        policy = self._config.policies.get(name)
        if policy is None:
            raise Refused("unknown_policy", f"the label {POLICY_LABEL}={name} names no policy")
        return name, policy

    async def descent(self, caller: Caller) -> Descent:
        """Asked of a machine once: what its memory started from does not change."""
        if (known := self._descents.get(caller.id)) is not None:
            return known
        says = await self._worker.attest(caller.id)
        if says.machine != caller.id:
            # Told of the start from the point before init told it its new name.
            raise GuestSilent("the guest service has not been told which machine this is yet")
        found = self._judge(caller, says)
        self._descents[caller.id] = found
        return found

    def _judge(self, caller: Caller, says) -> Descent:
        age = max(0.0, self._now() - caller.made)
        if not says.parent and says.uptime <= age + _CLOCK_SLACK:
            return Descent(None, "booted for itself")
        if not says.parent:
            return Descent(False, "its kernel is older than the machine, and it holds no receipt")
        claims = self._keys.read(says.receipt) if says.receipt else None
        if claims is None:
            return Descent(False, "it was started from a point that was not sealed", says.parent)
        if claims["machine"] != says.parent:
            return Descent(False, "its receipt is of another machine's seal", says.parent)
        if claims["left"]:
            return Descent(
                False,
                f"the point it was started from still held {claims['left']} protected value(s) in memory",
                says.parent,
            )
        return Descent(True, f"started from a clean point, seal {claims['seal']}", says.parent)

    async def admit(self, caller: Caller) -> tuple[str, Policy]:
        name, policy = self.policy(caller)
        if policy.closed_egress and caller.open_nets:
            raise Refused(
                "open_egress",
                f"{', '.join(caller.open_nets)} can reach the outside past the airlock: "
                f"close it with `vx machine egress {caller.id} {caller.open_nets[0]} --none`",
            )
        if not policy.guest_service or caller.id in self.released:
            return name, policy
        if GUEST_SERVICE not in caller.services:
            raise Refused("no_guest_service", f"this policy needs the guest service: --service {GUEST_SERVICE}")
        try:
            descent = await self.descent(caller)
        except GuestSilent as error:
            raise Refused("guest_silent", f"the guest service did not answer: {error}") from error
        if descent.clean is None or policy.forks == "any":
            return name, policy
        if policy.forks == "none":
            raise Refused("fork", "this policy lets no fork call")
        if not descent.clean:
            raise Refused("quarantined", descent.why)
        return name, policy

    def forget(self, machine: str) -> None:
        self._descents.pop(machine, None)
        self.released.discard(machine)
