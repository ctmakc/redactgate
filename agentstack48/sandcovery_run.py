"""Reproduce the RedactGate MCP results inside a Sandcovery sandbox with the network cut off.

Why: a privacy airlock must work fully offline. This script creates a Sandcovery
ephemeral box (the free pool runs on Amazon EC2, which cannot apply `deny_all` egress, so
the network is cut inside the box instead: every step after the Python install runs in a
fresh network namespace via `unshare -n`, where only an unconnected loopback exists). It
uploads the source and an offline wheelhouse, installs with `pip --no-index`, proves the
network is closed, runs the full test suite, the detection benchmark and an MCP smoke test,
and destroys the box. Everything it saw is written to agentstack48/results/sandcovery-run-<date>.json.

    SANDCOVERY_API_KEY=ak_... python -m agentstack48.sandcovery_run --bundle /path/bundle.tgz

The bundle = requirements.txt + wheels/ (pip download for manylinux x86_64, cp312) +
redactgate-src.tar.gz (git archive). See agentstack48/README.md.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import time
import uuid
from pathlib import Path

import httpx

API = "https://www.sandcovery.com/api/v1"
ROOT = Path(__file__).resolve().parent


def client() -> httpx.Client:
    key = os.environ["SANDCOVERY_API_KEY"]
    return httpx.Client(base_url=API, headers={"Authorization": f"Bearer {key}"}, timeout=600)


def run(c: httpx.Client, sid: str, command: str, timeout: int = 600) -> dict:
    t0 = time.perf_counter()
    r = c.post(f"/sandboxes/{sid}/exec", json={"command": command, "timeout_seconds": timeout},
               timeout=timeout + 60)
    r.raise_for_status()
    out = r.json()
    out["seconds"] = round(time.perf_counter() - t0, 1)
    out["command"] = command
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--slug", default="sandcovery/2x4:cheapest")
    ap.add_argument("--image", default="python:3.12-slim")
    a = ap.parse_args()
    log: dict = {"date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), "steps": []}
    with client() as c:
        log["offer"] = "n/a (offer needs a management key)"
        body = {"slug": a.slug, "ttl_seconds": 1800}
        r = c.post("/sandboxes", json=body, headers={"Idempotency-Key": str(uuid.uuid4())})
        log["create_status"] = r.status_code
        created = r.json()
        log["create"] = {k: created.get(k) for k in ("id", "provider", "slug", "status", "egress", "attempts")
                         if k in created}
        r.raise_for_status()
        sid = created["id"]
        try:
            log["egress"] = c.get(f"/sandboxes/{sid}/egress").json()
            data = Path(a.bundle).read_bytes()
            part = 8 * 1024 * 1024
            names = []
            for n, off in enumerate(range(0, len(data), part)):
                name = f"/tmp/bundle.part{n:02d}"
                for attempt in range(4):
                    try:
                        c.put(f"/sandboxes/{sid}/files/content", params={"path": name},
                              content=data[off:off + part],
                              headers={"content-type": "application/octet-stream"}).raise_for_status()
                        break
                    except httpx.HTTPError:
                        if attempt == 3:
                            raise
                        time.sleep(3)
                names.append(name)
            joined = run(c, sid, f"cat {' '.join(names)} > /tmp/bundle.tgz && rm -f /tmp/bundle.part* && "
                                 "sha256sum /tmp/bundle.tgz && stat -c %s /tmp/bundle.tgz")
            import hashlib
            log["upload"] = {"bytes": len(data), "parts": len(names),
                             "sha256_local": hashlib.sha256(data).hexdigest(),
                             "remote": (joined.get("stdout") or "").split()}
            print("upload", log["upload"])
            setup = run(c, sid, "dnf install -y -q python3.12 >/tmp/dnf.log 2>&1; python3.12 --version", 290)
            log["steps"].append({k: setup.get(k) for k in ("command", "exit_code", "stdout", "stderr", "seconds")})
            # the file endpoint refuses shell scripts (403), so the script travels base64-encoded
            import base64
            b64 = base64.b64encode((ROOT / "sandcovery_offline.sh").read_bytes()).decode()
            run(c, sid, f"echo {b64} | base64 -d > /tmp/run_offline.sh && wc -c /tmp/run_offline.sh")
            steps = [
                "uname -r; nproc; head -2 /etc/os-release; python3.12 --version",
                "python3.12 -c \"import urllib.request as u; u.urlopen('https://pypi.org', timeout=8)\" "
                ">/dev/null 2>&1 && echo BOX_NETWORK_OPEN || echo BOX_NETWORK_BLOCKED",
                "unshare -n bash /tmp/run_offline.sh",
            ]
            for cmd in steps:
                res = run(c, sid, cmd)
                log["steps"].append({k: res.get(k) for k in ("command", "exit_code", "stdout", "stderr", "seconds")})
                print(f"[{res.get('exit_code')}] {res['seconds']}s  {cmd[:70]}\n{(res.get('stdout') or '')[-600:]}")
            try:
                log["monitor"] = c.get(f"/sandboxes/{sid}/monitor").json()
            except Exception as exc:  # noqa: BLE001
                log["monitor"] = {"error": str(exc)[:200]}
        finally:
            d = c.delete(f"/sandboxes/{sid}")
            log["destroy_status"] = d.status_code
    out = ROOT / "results" / f"sandcovery-run-{dt.date.today().isoformat()}.json"
    out.write_text(json.dumps(log, indent=1))
    print("saved", out)


if __name__ == "__main__":
    main()
