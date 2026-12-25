"""The worker's two calls, over a real socket."""

import grpc
import pytest
from virtax._proto.virtax.cluster import cluster_pb2

from airlock_host.pb import airlock_pb2, hosted_pb2
from airlock_host.worker import GuestSilent, HostedWorker


class Hosted(grpc.GenericRpcHandler):
    def __init__(self) -> None:
        self.started = []

    def service(self, details):
        if details.method == "/virtax.cluster.Hosted/WhoIs":
            return grpc.unary_unary_rpc_method_handler(
                self.who_is, hosted_pb2.WhoIsRequest.FromString, cluster_pb2.Placed.SerializeToString
            )
        if details.method == "/virtax.cluster.Hosted/Call":
            return grpc.stream_stream_rpc_method_handler(
                self.call, hosted_pb2.HostedCallRequest.FromString, hosted_pb2.HostedChunk.SerializeToString
            )
        return None

    async def who_is(self, request, context):
        if request.address != "10.64.0.3":
            await context.abort(grpc.StatusCode.NOT_FOUND, "no machine on this worker has this address")
        placed = cluster_pb2.Placed(id="mch_1", name="agent", labels={"airlock.policy": "p"})
        nets = [placed.shape.devices.add().net for _ in range(5)]
        for net, name in zip(nets, ("shut", "no-rules", "said-nothing", "open", "denied-first"), strict=True):
            net.name = name
        nets[0].egress.everything = False
        nets[1].egress.rules.SetInParent()
        nets[3].egress.everything = True
        rules = nets[4].egress.rules.rules
        rules.add(action="ACTION_DENY", to="0.0.0.0/0")
        rules.add(action="ACTION_ALLOW", to="1.1.1.1/32")
        return placed

    async def call(self, requests, context):
        got = [r async for r in requests]
        self.started.append((got[0].start.machine, got[0].start.service, got[0].start.method))
        if got[0].start.machine == "mch_2":
            await context.abort(grpc.StatusCode.UNAVAILABLE, "it is off")
        said = airlock_pb2.Attestation(machine="mch_1", uptime=3.5).SerializeToString()
        yield hosted_pb2.HostedChunk(bytes=said[:4])
        yield hosted_pb2.HostedChunk(bytes=said[4:])


@pytest.fixture
async def hosted(tmp_path):
    handler, server = Hosted(), grpc.aio.server()
    server.add_generic_rpc_handlers((handler,))
    server.add_insecure_port(f"unix://{tmp_path}/w.sock")
    await server.start()
    yield handler, HostedWorker(f"{tmp_path}/w.sock")
    await server.stop(None)


async def test_who_is(hosted):
    _, worker = hosted
    caller = await worker.who_is("10.64.0.3")
    assert (caller.id, caller.name, caller.labels) == ("mch_1", "agent", {"airlock.policy": "p"})
    assert caller.open_nets == ("no-rules", "said-nothing", "open")
    assert await worker.who_is("10.64.0.9") is None


async def test_attest(hosted):
    handler, worker = hosted
    says = await worker.attest("mch_1")
    assert (says.machine, says.uptime) == ("mch_1", 3.5)
    assert handler.started == [("mch_1", "airlock", "/airlock.v1.Airlock/Attest")]
    with pytest.raises(GuestSilent, match="it is off"):
        await worker.attest("mch_2")
