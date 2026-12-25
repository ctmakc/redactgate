# RedactGate Airlock for virtax

**An agent's sandbox knows your client's SIN and your API keys. Its snapshots and forks should not.**

[virtax](https://virtax.dev) can photograph a running microVM, memory and all, and start any
number of forks from the picture. That is what makes it good for agents, and what makes
one careless snapshot a full copy of everything the agent has read. The airlock is a pair of
virtax services that closes both ways out:

- **To the model.** The machine has no egress. Its only way to a model is the airlock's address,
  where people's data and credentials are replaced with placeholders on the way up and put back on
  the way down, streamed answers included. The provider's key stays on the host: the machine never has it.
- **To a snapshot.** Before virtax takes a point, the guest service encrypts the files in the sealed
  directories, masks the protected values in the memory of every process, wipes the kernel's leftovers,
  and then **searches all of the machine's RAM** for any value it missed. The machine captured gets everything
  back and does not notice; a fork wakes up with asterisks.
- **And it says so with a receipt.** The number of values left is signed into the point. A fork of a point that
  was not sealed, or not clean, is quarantined: it runs, and may call nothing.

```
                       a virtax worker
  ┌───────────────────────────────────────────────────────────┐
  │  machine (no egress)                                      │
  │  ┌──────────────┐  http://10.64.255.201/v1  ┌───────────┐ │   placeholders only,
  │  │ agent        │ ────────────────────────► │ airlock   │ │   with the real key
  │  │ /work/*.txt  │ ◄──────────────────────── │ host      │ │ ─────────────────────► model API
  │  ├──────────────┤  who is calling: WhoIs    │ service   │ │
  │  │ airlock      │ ◄───── Hosted/Call ─────► │           │ │
  │  │ guest service│   fingerprints, receipts  └─────┬─────┘ │
  │  └──────┬───────┘                                 │       │
  │         │ before-capture                          │ is a capture still under way?
  │         ▼                                         ▼       │
  │   sealed point ──► fork: asterisks, own identity  control API
  └───────────────────────────────────────────────────────────┘
```

## See it

On an empty Ubuntu 24.04 server with KVM (it becomes a virtax host; a cloud machine with nested
virtualization will do):

```bash
git clone -b virtax-holiday https://github.com/ctmakc/redactgate && cd redactgate/virtax-airlock
deploy/fresh-server
```

**Or watch it:** [a real session, under two minutes](https://cdn.jsdelivr.net/gh/ctmakc/redactgate@c472309d83ae3577f6dff241454d2f8a75d1f298/virtax-airlock/docs/demo.mp4)
([file](docs/demo.mp4)). The client in it is made up.

**Or read a run:** [`virtax-airlock-proof`](https://github.com/ctmakc/redactgate/actions/workflows/virtax-airlock-proof.yml) does exactly
this on an empty GitHub machine, which has KVM and a new enough kernel, on every change.

This installs the build tools, a one-server virtax cluster and the airlock, and then runs
[`prove/prove.py`](prove/prove.py): 30 checks against real machines on the cluster. Only the model is played,
by [`tools/recorder.py`](tools/recorder.py), so that what "the cloud" was sent can be read back word for word.
It starts by showing the problem on a plain fork:

```
0. Without the airlock: a fork is a full copy of what its parent knew
  PASS  the values are in the fork's RAM  ({'SIN': 18, 'e-mail': 20, 'API key': 18} in 511 MB)
...
3. A fork of that point: the same machine, without the client
  PASS  the values are nowhere in the fork's RAM  ({'SIN': 0, 'e-mail': 0, 'API key': 0} in 511 MB)
  PASS  its agent runs on, with asterisks  ('Client: **************\nSIN: ***********\nEmail')
```

[`prove/look`](prove/look) does the same a step at a time: start an agent, ask, capture, fork, scan.

The scanner the proof counts with is a separate program from the one that seals
([`prove/scan.py`](prove/scan.py), run inside the fork over `/proc/kcore`).

On a cluster you already have (one server; stop its machines first, as the installer asks):

```bash
export VIRTAX_API=... VIRTAX_API_KEY=...
AIRLOCK_UPSTREAM=https://api.openai.com/v1 AIRLOCK_UPSTREAM_KEY=sk-... deploy/up path/to/cluster.toml
```

## Use it

Give a machine the guest service and no egress, and tell the service what to seal:

```bash
vx machine create $DISK --name agent --net eth0=$NET --egress eth0=none \
  --service airlock --config airlock='{"host": "10.64.255.201", "seal": ["/work"]}'
```

Inside, any OpenAI client works, with any string for a key:

```bash
OPENAI_BASE_URL=http://10.64.255.201/v1  OPENAI_API_KEY=none  python agent.py
```

`curl http://10.64.255.201/airlock/whoami` in a machine tells how the airlock sees it: its id, its policy, and
if it is refused, why. Label a machine `airlock.policy=no-forks` or `airlock.policy=no-cards` to pick another
policy; policies are a few lines of `cluster.toml`. The operator reads a hash-chained ledger of counts, never values, at
`/operator/ledger`, and can let a quarantined machine out by name at `/operator/release/<machine>`.

## What it does with virtax

| virtax | here |
|---|---|
| Host service | The airlock itself, one per worker, at one address for every machine |
| `Hosted/WhoIs` | Who is calling, from the source address: no token in the machine, nothing to steal or copy to a fork |
| `Hosted/Call` | The airlock asks the guest service for its receipt through the worker, so nothing else in the machine can answer |
| Guest service, `before-capture` | Seals files and memory within the five seconds init allows |
| `after-start-from-point`, `after-wake` | A fork drops the sealed files and learns its new name; a woken machine gets its own back |
| Points in the control API | The seal's key is given back only when no capture is under way and only to the machine that made it |
| Egress rules | Read from the machine's record: a machine with another way out is refused, with the command that closes it |
| Secret store | The provider's key and the airlock's own |

The hard part is the memory. Asterisks over an agent's heap are easy; a value has also been through page cache,
socket buffers, slabs, per-CPU page lists, receive rings, freed threads' vector registers and the very buffer
`/proc/kcore` is read through. [`docs/DESIGN.md`](docs/DESIGN.md) says how each is dealt with, and **what this
does not protect from**.

## Measured

On an m7i-flex.xlarge (4 vCPU, nested virtualization), a 512 MB machine with a Python agent:

| | |
|---|---|
| Copies of three values in a plain fork's RAM | 18–30 of each |
| The same in a fork of a sealed point | 0 |
| Sealing, search of all RAM twice included | 1.6–2.7 s, 3.2 s when something is left |
| The captured machine's agent stands still | 2–3 s |
| The airlock's own time per model call | 2–6 ms in the middle, 22 ms at most |

Searching goes at about 0.8 GB/s here, so with init's five seconds this suits machines of up to about 1 GB. Past
the time, everything is put back, the point has no receipt, and its forks are quarantined.

## What is new

Made during the virtax holiday hackathon (21 December 2026 – 2 January 2027): **everything in `virtax-airlock/`.**

Existed before, and is used unchanged from [`../app`](../app): RedactGate's detector (regular-expression packs for
Canada, the US, the EU and others, with checksums) and its token vault. The rest of this repository, a self-hosted
redaction gateway, is earlier work as well.

## Development

```bash
cd host  && uv run pytest -q                                      # 50 tests
cd guest && cargo test --target x86_64-unknown-linux-musl         # 9, on real processes
```

| | |
|---|---|
| [`host/`](host) | The host service, Python |
| [`guest/`](guest) | The guest service, one static Rust program |
| [`deploy/`](deploy) | `images` builds both, `up` puts them on a cluster, `fresh-server` does it all |
| [`prove/`](prove) | The proof |

AGPL-3.0, as RedactGate. The protocol files under `guest/proto/virtax` and `host/hosted.proto` come from virtax and
are Apache-2.0. All people and numbers in tests are made up.
