"""The virtax side: who is calling, and what the machine's guest service says of itself."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

import grpc
from virtax._proto.virtax.cluster import cluster_pb2
from virtax._proto.virtax.machine import machine_pb2

from airlock_host.pb import airlock_pb2, hosted_pb2

GUEST_SERVICE = "airlock"
_WHO_IS = "/virtax.cluster.Hosted/WhoIs"
_CALL = "/virtax.cluster.Hosted/Call"


@dataclass(frozen=True, slots=True)
class Caller:
    """What the cluster, not the machine, says of the machine that is calling."""

    id: str
    name: str = ""
    labels: dict[str, str] = field(default_factory=dict)
    made: float = 0.0
    running: bool = True
    services: tuple[str, ...] = ()
    open_nets: tuple[str, ...] = ()
    """The net devices that can reach the outside past the airlock."""


class GuestSilent(Exception):
    """The machine's guest service could not be asked."""


class Worker(Protocol):
    async def who_is(self, address: str) -> Caller | None: ...

    async def attest(self, machine: str) -> airlock_pb2.Attestation: ...


def net_is_closed(net) -> bool:
    """Whether a net device lets nothing out: it is told so, or its first rule denies all.
    Rules are tried in order and what none matches may leave, so a net with no rules is open."""
    match net.egress.WhichOneof("egress"):
        case "everything":
            return not net.egress.everything
        case "rules" if net.egress.rules.rules:
            first = net.egress.rules.rules[0]
            whole = first.to == "0.0.0.0/0" and not first.HasField("protocol") and not first.ports
            return whole and first.action == first.ACTION_DENY
        case _:
            return False


def caller_of(placed: cluster_pb2.Placed) -> Caller:
    nets = [d.net for d in placed.shape.devices if d.WhichOneof("kind") == "net"]
    running = machine_pb2.PHASE_RUNNING
    return Caller(
        id=placed.id,
        name=placed.name,
        labels=dict(placed.labels),
        made=placed.made.ToNanoseconds() / 1e9,
        running=placed.phase == running and placed.wanted == running,
        services=tuple(s.service for s in placed.inside.services),
        open_nets=tuple(n.name for n in nets if not net_is_closed(n)),
    )


class HostedWorker:
    """The worker on the socket it named with --worker=."""

    def __init__(self, socket: str) -> None:
        # gRPC would give the socket's path as the authority, which the worker's HTTP/2 refuses.
        options = [("grpc.default_authority", "localhost")]
        self._channel = grpc.aio.insecure_channel(f"unix://{socket}", options=options)
        self._who_is = self._channel.unary_unary(
            _WHO_IS,
            request_serializer=hosted_pb2.WhoIsRequest.SerializeToString,
            response_deserializer=cluster_pb2.Placed.FromString,
        )
        self._call = self._channel.stream_stream(
            _CALL,
            request_serializer=hosted_pb2.HostedCallRequest.SerializeToString,
            response_deserializer=hosted_pb2.HostedChunk.FromString,
        )

    async def who_is(self, address: str) -> Caller | None:
        try:
            placed = await self._who_is(hosted_pb2.WhoIsRequest(address=address), timeout=5)
        except grpc.aio.AioRpcError as error:
            if error.code() == grpc.StatusCode.NOT_FOUND:
                return None
            raise
        return caller_of(placed)

    async def attest(self, machine: str) -> airlock_pb2.Attestation:
        method = "/airlock.v1.Airlock/Attest"
        request = airlock_pb2.AttestRequest().SerializeToString()
        call = self._call(
            iter(
                [
                    hosted_pb2.HostedCallRequest(
                        start=hosted_pb2.HostedCallStart(machine=machine, service=GUEST_SERVICE, method=method)
                    ),
                    hosted_pb2.HostedCallRequest(chunk=hosted_pb2.HostedChunk(bytes=request)),
                ]
            ),
            timeout=5,
        )
        try:
            answer = b"".join([chunk.bytes async for chunk in call])
        except grpc.aio.AioRpcError as error:
            raise GuestSilent(error.details() or str(error.code())) from error
        return airlock_pb2.Attestation.FromString(answer)
