# RedactGate MCP — a privacy airlock for AI agents

**Agent Stack 48 (lablab.build, Dec 11–13 2026) · Track 02: Tools & Toolkits for AI Agents · team INNOVA Agents**

- Submission (video 2:24, slides): https://lablab.build/ai-hackathons/agent-stack-48-ai-agents-hackathon/innova-agents/redactgate-mcp-privacy-airlock-for-ai-agents
- Live demo: **https://redactgate-mcp.mmix.biz** (real Gemini agent, fictional client files)
- Remote MCP endpoint: `https://redactgate-mcp.mmix.biz/mcp` (streamable HTTP, no auth, demo use only)
- Wellknown index record (owner verified, checked every 15 min): https://wellknown.network/agents/redactgate-mcp
- Code: this folder + [`app/mcp_server/`](../app/mcp_server) · tests: [`tests/test_mcp_server.py`](../tests/test_mcp_server.py)

## The problem

Agents are most useful exactly where the data is most private: an accounting or immigration
practice wants an agent to read a client's email, draft the reply, file the ticket. Today
that means the whole file — SIN, IBAN, passport, UCI, names, addresses — goes into a cloud
model's context, into its logs, and often into third-party tools the agent calls. Firms bound
by PIPEDA / GDPR / professional secrecy either say no to agents or say yes and hope.

## What it does

RedactGate MCP sits between the agent and the data. The agent never opens files itself; it
asks the airlock:

```
 client files ──► read_document ──► "Dear [[PERSON_3fa9c1]], your SIN [[SIN_bb28a1]] …" ──► cloud model
                   (detect + encrypt into a local vault)                                        │
 deliverable  ◄── write_restored ◄── draft with placeholders ◄──────────────────────────────────┘
                   (real values go back in on your side; the model only gets path + counts)
 outside tool ◄── check_outbound: allow | review (ask a human) | block  (+ vet_destination via Wellknown)
 audit_trail : HMAC hash chain of every step — counts and types only, never values
```

Same value → same placeholder inside a session, so the model can still reason ("the client and
the account holder are the same person"). The vault is AES-256-GCM with a per-session key
derived from a per-process master key that is never written to disk.

### Tools (9)

| tool | what it does |
|---|---|
| `read_document` | open a file from the inbox; returns it already redacted + `session_id` |
| `write_restored` | write a draft to the outbox with real values restored; returns only path and counts |
| `check_outbound` | data-loss guard before anything leaves: `allow` / `review` (human approval) / `block` (hard identifiers like SIN/SSN/IBAN/card, or any value the vault holds for this session) |
| `vet_destination` | asks the [Wellknown](https://wellknown.network) index about a third-party agent / MCP server: owner verified? live? tool surface changed? hidden text in tool descriptions? `check_outbound(destination="wellknown:<handle>")` uses it and escalates the verdict for unvetted destinations |
| `redact_text` / `restore_text` | reversible tokenization for text the host already holds |
| `scan_pii` | detection report with masked previews |
| `audit_trail` | tamper-evident log and chain verification |
| `list_documents` | what the agent may open |

Plus a resource `redactgate://detectors` and a prompt `privacy_airlock` with the protocol for agents.

Detection: RedactGate's jurisdiction packs with checksum validators (CA SIN/BN/GST/NEQ, US
SSN/EIN/ITIN, EU IBAN/VAT, UA EDRPOU/IPN/IBAN, IRCC UCI, generic email/phone/card/IP/DOB), the
offline rule NER from RedactGate Desktop (people, companies, addresses, Latin and Cyrillic), and
two passes new in this hackathon: **name cues** (e-mail display names, signatures, salutations,
"Role: Name" fields, `first.last@` ↔ "First Last") and a **same-value sweep** (one confident
hit masks every other occurrence, also across documents in the session).

## Measured (scripts and raw outputs in this folder)

All numbers come from runs on 2026-12-12; re-run them with the commands below.

**1. Detection on a held-out set** — the 27 labelled texts (89 values, CA/US/EU) that shipped in
`eval/golden/` long before this hackathon (`python -m agentstack48.bench_detection`,
`results/detection-2026-12-12.json`):

| pipeline | masked recall | typed recall | typed precision | ms / text |
|---|---|---|---|---|
| existing regex packs (`eval/harness.py` path) | 78.7% | 73.0% | 90.3% | 0.15 |
| MCP airlock (packs + rule NER + cues + sweep) | **96.6%** | **91.0%** | **91.0%** | 0.78 |

"Masked" = the labelled value is covered by some placeholder (what matters for leakage);
"typed" = same entity type and overlapping span (the harness definition).

**2. Same agent, same task, with and without the airlock** — a Gemini function-calling agent
(`gemini-3.5-flash-lite`) must open a client file, save a reply to the client and file a
ticket in an outside tracker; 5 fictional documents (4 English, 1 Ukrainian), 40 labelled values. We
count labelled raw values inside the exact request bodies sent to Gemini and inside the text
sent to the ticket tool (`python -m agentstack48.bench_agent`, `results/agent-20261212-1046.json`,
transcripts in `results/transcripts/`):

| | raw values sent to Gemini | raw values in the outside ticket | replies saved | placeholders left in replies |
|---|---|---|---|---|
| plain file tools | 40 / 40 | 8 / 40 | 5 / 5 | — |
| RedactGate MCP | **0 / 40** | **0 / 40** | 5 / 5 | 0 |

Median run time 2.3 s → 3.5 s. The demo documents were written for this demo, so treat the
0/40 as a development-set number; the held-out number above is the honest detection estimate.

**3. Other clients.** Claude Code (`claude -p`, Sonnet) connected to the remote endpoint over
streamable HTTP, opened the IRCC case note, saved a checklist e-mail and verified the audit
chain; 0 of 7 labelled values appear anywhere in its transcript
(`results/claude-code-remote-run-1212.json`). The Python MCP SDK client and Wellknown's own
`initialize` probe also work against the same endpoint.

**4. Offline, in a Sandcovery sandbox.** A privacy airlock must not need the network.
`agentstack48/sandcovery_run.py` creates a Sandcovery ephemeral box (free pool, Amazon EC2,
2 vCPU), uploads the source and an offline wheelhouse, and runs everything after the Python
install inside a fresh network namespace (`unshare -n`: only loopback, no route out — the
free pool cannot apply `deny_all` egress, so the cut is made inside the box). There:
`pip install --no-index` → **374 tests passed**, the held-out benchmark gave the same
**96.6% / 91.0%**, the demo set 0 of 40 values left in clear, and an in-process MCP client
listed 9 tools and got `block` for a raw SIN (`results/sandcovery-run-2026-12-12.json`).

**Tests:** `pytest` → 374 passed, 6 skipped (17 new MCP tests: round-trip, consistency,
path traversal, verdicts, Wellknown escalation, audit tamper detection, protocol end-to-end).

## Run it

```bash
git clone https://github.com/ctmakc/redactgate && cd redactgate
pip install -e ".[mcp]"
REDACTGATE_MCP_INBOX=./agentstack48/samples/inbox REDACTGATE_MCP_OUTBOX=/tmp/outbox redactgate-mcp          # stdio
redactgate-mcp --http --port 8765                                                                              # http://127.0.0.1:8765/mcp
claude mcp add --transport http redactgate https://redactgate-mcp.mmix.biz/mcp                                 # try the public demo
```

Claude Desktop / Cursor / Gemini CLI config:

```json
{"mcpServers": {"redactgate": {"command": "redactgate-mcp",
  "env": {"REDACTGATE_MCP_INBOX": "/path/to/client-files", "REDACTGATE_MCP_OUTBOX": "/path/to/outbox"}}}}
```

Demo web app: `GEMINI_API_KEY=… uvicorn agentstack48.web.app:app` (see `web/app.py`); the
container recipe is `deploy/`. The video is recorded from the live site by `video/record.py`
(every agent run in it is real); slides are `slides/slides.html` → `slides/redactgate-mcp-slides.pdf`.

## What is new in this hackathon and what existed before

Existed before Dec 11 2026 (RedactGate, AGPL, since June 2026): the OpenAI-compatible redaction
proxy, jurisdiction packs and validators, the vault, audit hash function, the Desktop offline
anonymizer and its rule NER, the golden eval set.

Built Dec 12 2026 for Agent Stack 48 (branch `agentstack48-mcp`): the Sandcovery offline run, the MCP server
(`app/mcp_server/`: engine, name cues + sweep, outbound guard, Wellknown vetting, session TTL
purge), the airlock document pattern, the Gemini agent and both benchmarks, the fictional
sample generator, the live demo app and its deployment, the Wellknown listing, the tests.

## Limits (known, not hidden)

- The vault lives in process memory: restart = mappings gone (by design for an agent-side
  airlock; the RedactGate proxy has a Postgres vault if you need persistence).
- Rule-based detection: 3.4% of held-out values stayed in clear text, mostly names in running
  prose without any cue. A local NER model is the next step.
- Placeholders hide meaning as well as data: in the Claude Code run the model used the
  applicant's phone placeholder as "call us at …". Type-only placeholders cannot tell whose
  phone it is; role-aware placeholders are on the list.
- The public endpoint is a shared demo: fictional data only, rate limited, sessions expire in an hour.

AGPL-3.0-or-later · © INNOVA Consult Ltd.
