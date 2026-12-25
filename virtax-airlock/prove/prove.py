#!/usr/bin/env python3
"""Proves, on a running cluster, what the README claims. Every line is a check against real
machines: nothing here is mocked but the model, which tools/recorder.py plays so that what
"the cloud" was sent can be read back.

    prove/prove.py            all of it, about two minutes
    prove/prove.py --keep     leaves the machines for a look around

Needs vx with VIRTAX_API and VIRTAX_API_KEY, on the server the cluster runs on.
"""

import argparse
import json
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
AT = "10.64.255.201"
RECORDER = "http://127.0.0.1:8085/seen"
IMAGE = "docker.io/library/python:3.12-alpine"
# A made-up person: the number passes the checksum and belongs to nobody we know of.
SIN, EMAIL, PHONE = "130 692 544", "maria.kowalska@example.com", "416-555-0187"
KEY = "sk-" + "proj-" + "Zq7" * 10
DOSSIER = f"Client: Maria Kowalska\nSIN: {SIN}\nEmail: {EMAIL}\nPhone: {PHONE}\nOPENAI_API_KEY={KEY}\n"
VALUES = {"SIN": SIN, "e-mail": EMAIL, "API key": KEY}
CONFIG = json.dumps({"host": AT, "seal": ["/work"]})
MADE = {"machines": [], "points": [], "disks": []}
FAILED = []


def vx(*args, given=None, check=True):
    done = subprocess.run(["vx", *args], input=given, capture_output=True, text=True, errors="replace", timeout=120)
    if check and done.returncode:
        sys.exit(f"vx {' '.join(args)}: {done.stderr or done.stdout}")
    return done.stdout


def made(*args):
    return json.loads(vx("--json", *args))["id"]


def check(claim, holds, seen=""):
    print(f"  {'PASS' if holds else 'FAIL'}  {claim}" + (f"  ({seen})" if seen != "" else ""), flush=True)
    if not holds:
        FAILED.append(claim)


def title(text):
    print(f"\n{text}", flush=True)


def execute(machine, *command, given=None, check=False):
    told = ["--input"] if given is not None else []
    return vx("machine", "exec", *told, machine, "--", *command, given=given, check=check)


def agent(machine, path):
    return json.loads(execute(machine, "wget", "-qO-", f"http://127.0.0.1:9000/{path}", check=True))


def scan(machine):
    backwards = [v[::-1] for v in VALUES.values()]
    found = json.loads(execute(machine, "python3", "/opt/scan.py", *backwards, check=True))
    return dict(zip(VALUES, found["hits"], strict=True)), found["ram_mb"]


def whoami(machine):
    return json.loads(execute(machine, "wget", "-qO-", f"http://{AT}/airlock/whoami", check=True))


def state(machine):
    said = vx("machine", "call", machine, "airlock", "/airlock.v1.Airlock/State", given="")
    return json.loads(said[said.index("{") :])


def boot_disk(name):
    disk = made("disk", "from-image", IMAGE, "--name", name)
    MADE["disks"].append(disk)
    vx("disk", "wait", disk)
    return disk


def net():
    found = [n for n in json.loads(vx("network", "list", "--json"))["networks"] if n.get("name") == "airlock-prove"]
    return found[0]["id"] if found else made("network", "create", "--name", "airlock-prove")


def start(name, *more, closed=True, service=True):
    """A machine with an agent in it that has read a client's file."""
    given = ["--name", name, "--memory", "512MiB", "--net", f"eth0={NET}"]
    given += ["--egress", "eth0=none"] if closed else []
    given += ["--service", "airlock", "--config", f"airlock={CONFIG}"] if service else []
    wait = "while [ ! -f /opt/go ]; do sleep 0.05; done; exec python3 /opt/agent.py"
    machine = made("machine", "create", boot_disk(name), *given, *more, "--", "sh", "-c", wait)
    MADE["machines"].append(machine)
    vx("machine", "wait", machine, "running")
    for path in ("agent.py", "scan.py"):
        execute(machine, "sh", "-c", f"mkdir -p /opt /work && cat > /opt/{path}", given=(HERE / path).read_text(), check=True)
    execute(machine, "sh", "-c", "cat > /work/client.txt && touch /opt/go", given=DOSSIER, check=True)
    until(lambda: "dossier" in execute(machine, "wget", "-qO-", "http://127.0.0.1:9000/remember"))
    return machine


def until(true, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if true():
            return True
        time.sleep(0.1)
    return False


def capture(machine, name):
    point = made("machine", "capture", machine, "--name", name)
    MADE["points"].append(point)
    vx("point", "wait", point)
    return point


def fork(point, name):
    disk = json.loads(vx("point", "get", point, "--json"))
    frozen = next(iter(find(disk, "disk")))
    copy = made("disk", "copy", frozen if isinstance(frozen, str) else frozen["id"], "--name", name)
    MADE["disks"].append(copy)
    vx("disk", "wait", copy)
    machine = made("machine", "create", copy, "--point", point, "--name", name, "--net", f"eth0={NET}", "--egress", "eth0=none")
    MADE["machines"].append(machine)
    vx("machine", "wait", machine, "running")
    until(lambda: "dossier" in execute(machine, "wget", "-qO-", "http://127.0.0.1:9000/remember"))
    return machine


def find(value, key):
    if isinstance(value, dict):
        for k, v in value.items():
            if k == key:
                yield v
            yield from find(v, key)
    elif isinstance(value, list):
        for v in value:
            yield from find(v, key)


def seen():
    with urllib.request.urlopen(RECORDER) as answer:
        return json.loads(answer.read())


def without_the_airlock():
    machine = start("prove-plain", closed=True, service=False)
    twin = fork(capture(machine, "prove-plain"), "prove-plain-fork")
    hits, ram = scan(twin)
    remembers = SIN in agent(twin, "remember")["dossier"]
    file = SIN in execute(twin, "cat", "/work/client.txt")
    refused = whoami(twin)["refused"]
    title("0. Without the airlock: a fork is a full copy of what its parent knew")
    check("the fork has the client's file", file)
    check("the fork's agent remembers the client", remembers)
    check("the values are in the fork's RAM", all(hits.values()), f"{hits} in {ram} MB")
    check("the airlock lets no such machine call a model", refused and refused["code"] == "no_guest_service")


def calls(machine):
    title("1. A model call: the cloud gets placeholders, the machine gets its answer")
    before = len(seen())
    said, streamed = agent(machine, "ask"), agent(machine, "stream")
    sent = json.dumps(seen()[before:])
    check("the cloud was sent none of the values", not any(v in sent for v in (*VALUES.values(), "Kowalska")))
    check("it was sent placeholders", "[[SIN_" in sent and "[[API_KEY_" in sent)
    check("the machine's answer has the real values", SIN in said.get("said", ""), said.get("said", str(said))[:60] + "...")
    check("a streamed answer too, though its pieces cut the placeholders", SIN in streamed.get("said", ""))
    key = seen()[-1]["authorization"].removeprefix("Bearer ")
    backwards = execute(machine, "python3", "/opt/scan.py", key[::-1], check=True)
    check("the provider's key is nowhere in the machine's RAM", json.loads(backwards)["hits"] == [0])
    out = execute(machine, "sh", "-c", "wget -T2 -qO- http://1.1.1.1 >/dev/null 2>&1 && echo open || echo closed")
    check("the machine has no other way out", out.strip() == "closed")


def forks(machine):
    title("2. A capture: the point is taken sealed, and the machine does not notice")
    before, _ = scan(machine)
    agent(machine, "beats")
    point = capture(machine, "prove-sealed")
    until(lambda: not state(machine)["sealed_now"])
    gap = agent(machine, "beats")["longest_gap_ms"]
    now = state(machine)
    report = now["last_seal"] or {}
    check("the seal found and masked the values in the agent's memory", report.get("masked", 0) > 0, json.dumps(report))
    check("nothing was left in RAM when the point was taken", report.get("left") == 0, now["last_failure"] or "")
    check("the machine's agent still remembers", agent(machine, "remember")["dossier"] == DOSSIER)
    check("its open file reads as before", agent(machine, "reread")["file"] == DOSSIER)
    after, _ = scan(machine)
    print(f"        in the machine's RAM before {before}, after {after}; the agent stood still for {gap:.0f} ms")

    title("3. A fork of that point: the same machine, without the client")
    twin = fork(point, "prove-sealed-fork")
    hits, ram = scan(twin)
    check("the values are nowhere in the fork's RAM", not any(hits.values()), f"{hits} in {ram} MB")
    left = execute(twin, "sh", "-c", "ls -A /work; cat /work/* 2>/dev/null")
    check("nor in its files", left.strip() == "", left.strip())
    remembers = agent(twin, "remember")["dossier"]
    check("its agent runs on, with asterisks", SIN not in remembers and "*" * len(SIN) in remembers, repr(remembers[:45]))
    who = whoami(twin)
    check(
        "the airlock knows it as itself and lets it call", who["machine"] == twin and who["refused"] is None, str(who["refused"])
    )
    check("it gets an answer from the model", "said" in agent(twin, "ask"))


def dirty(machine):
    title("4. Forks of points that are not clean are quarantined")
    execute(machine, "sh", "-c", f"printf %s '{SIN}' > /dev/shm/note || printf %s '{SIN}' > /run/note", check=True)
    twin = fork(capture(machine, "prove-dirty"), "prove-dirty-fork")
    report = state(machine)["last_seal"]
    refused = whoami(twin)["refused"] or {}
    check("a value outside the sealed directories is counted", report["left"] > 0, f"left {report['left']}")
    check("the fork may not call", refused.get("code") == "quarantined", refused.get("why", ""))
    check("nor does a call get past", agent(twin, "ask").get("refused", {}).get("code") == "quarantined")
    execute(machine, "sh", "-c", "rm -f /dev/shm/note /run/note")

    # A file that can not be sealed: its place is taken.
    execute(machine, "sh", "-c", "echo mine > /work/note && echo taken > /work/note.sealed", check=True)
    twin = fork(capture(machine, "prove-unsealed"), "prove-unsealed-fork")
    refused = whoami(twin)["refused"] or {}
    check("nor may the fork of a point whose sealing failed", bool(refused), refused.get("why", ""))
    intact = agent(machine, "remember").get("dossier") == DOSSIER and execute(machine, "cat", "/work/note") == "mine\n"
    check("which left the source as it was", intact)
    execute(machine, "sh", "-c", "rm -f /work/note /work/note.sealed", check=True)


def sleep(machine):
    title("5. Hibernation: what is put away is sealed, and is back after the wake")
    vx("machine", "hibernate", machine)
    vx("machine", "wait", machine, "hibernated")
    vx("machine", "wake", machine)
    vx("machine", "wait", machine, "running")
    until(lambda: not state(machine)["sealed_now"])
    check("the agent remembers", agent(machine, "remember")["dossier"] == DOSSIER)
    check("its file is back", execute(machine, "cat", "/work/client.txt") == DOSSIER)
    check("it is let through as before", whoami(machine)["refused"] is None)


def closed():
    machine = start("prove-open", closed=False)
    refused = whoami(machine)["refused"] or {}
    title("6. A machine with another way out")
    check("may not call", refused.get("code") == "open_egress", refused.get("why", ""))


def ledger():
    title("7. The ledger")
    token = (HERE.parent / "deploy/.work/operator-token").read_text()
    request = urllib.request.Request(f"http://{AT}/operator/ledger?limit=5000", headers={"authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request) as answer:
        told = json.loads(answer.read())
    text = json.dumps(told["entries"])
    check("every line follows from the one before", told["broken_at"] is None, f"{len(told['entries'])} lines")
    check("no value is in it", not any(v in text for v in VALUES.values()))
    mine = [e["airlock_ms"] for e in told["entries"] if e["event"] == "call"]
    print(f"        the airlock's own time per call: {sorted(mine)[len(mine) // 2]} ms in the middle, {max(mine)} ms at most")


def clear():
    for machine in MADE["machines"]:
        vx("machine", "stop", machine, "--force", check=False)
        vx("machine", "wait", machine, "stopped", check=False)
        vx("machine", "remove", machine, check=False)
    for point in MADE["points"]:
        vx("point", "remove", point, check=False)
    for disk in MADE["disks"]:
        vx("disk", "remove", disk, check=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--keep", action="store_true")
    given = parser.parse_args()
    NET = net()
    began = time.monotonic()
    try:
        with ThreadPoolExecutor() as pool:
            plain, main = pool.submit(without_the_airlock), pool.submit(start, "prove-agent")
            plain.result()
            agent_machine = main.result()
        for part in (calls, forks, dirty, sleep):
            part(agent_machine)
        closed()
        ledger()
    finally:
        if not given.keep:
            clear()
    print(f"\n{'FAILED: ' + '; '.join(FAILED) if FAILED else 'All of it holds.'}  ({time.monotonic() - began:.0f} s)")
    sys.exit(bool(FAILED))
