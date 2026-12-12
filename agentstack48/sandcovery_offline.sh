#!/bin/bash
# Runs INSIDE the Sandcovery box, under `unshare -n` (no network interfaces except a down loopback).
set -u
# loopback only (some tests talk to 127.0.0.1); there is still no route to the outside
ip link set lo up 2>/dev/null || python3.12 -c "import socket,fcntl,struct; s=socket.socket(); fcntl.ioctl(s, 0x8914, struct.pack('16sH', b'lo', 0x1|0x8))" 2>/dev/null
echo "== network inside this namespace"
ip -o addr 2>/dev/null | awk '{print $2, $4}' 
cat /proc/net/dev | tail -n +3 | awk '{print $1}'
python3.12 -c "import urllib.request as u; u.urlopen('https://pypi.org', timeout=8)" >/dev/null 2>&1 && echo NETWORK_OPEN || echo NETWORK_BLOCKED
echo "== unpack"
mkdir -p /work && cd /work && tar xzf /tmp/bundle.tgz && mkdir -p src && tar xzf redactgate-src.tar.gz -C src
echo "== offline install (pip --no-index from the uploaded wheelhouse)"
python3.12 -m venv /work/venv && . /work/venv/bin/activate
pip install -q --no-index --find-links /work/wheels -r /work/requirements.txt && pip install -q --no-index --no-deps -e /work/src && echo INSTALLED
cd /work/src
echo "== pytest"
python -m pytest -q -p no:cacheprovider 2>&1 | tail -2
echo "== detection benchmark"
python -m agentstack48.bench_detection 2>&1 | python -c "import sys,json; d=json.loads(sys.stdin.read()); [print(x['pipeline'], 'masked', x['masked_recall'], 'typed_p', x['typed_precision']) for x in d['golden_heldout']]; print('demo values left in clear', d['demo_docs_devset']['values_left_in_clear'], 'of', d['demo_docs_devset']['values'])"
echo "== MCP smoke (in-process client)"
python - <<'PY'
import asyncio
from mcp import Client
from app.mcp_server.server import create_server
async def m():
    s, _ = create_server()
    async with Client(s) as c:
        tools = await c.list_tools()
        r = await c.call_tool("redact_text", {"text": "SIN 130 692 544, Jordan Ellis <jordan.ellis@example.com>"})
        print(len(tools.tools), "tools;", r.structured_content["redacted_text"])
        v = await c.call_tool("check_outbound", {"text": "SIN 130 692 544"})
        print("check_outbound:", v.structured_content["verdict"])
asyncio.run(m())
PY
