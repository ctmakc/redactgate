"""Tests for the RedactGate MCP server (Agent Stack 48, 2026-12-12)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from mcp import Client

from app.mcp_server.cues import detect_name_cues, sweep
from app.mcp_server.engine import Airlock, AirlockError
from app.mcp_server.server import create_server

DOC = (
    "From: Priya Raman <priya.raman@example.ca>\n\nMy SIN is 130 692 544, cell 613-555-0172.\n"
    "Wire to GB82 WEST 1234 5698 7654 32.\n\nThanks,\nPriya Raman\n"
)
RAW = ["Priya Raman", "priya.raman@example.ca", "130 692 544", "613-555-0172", "GB82 WEST 1234 5698 7654 32"]


@pytest.fixture
def airlock(tmp_path: Path) -> Airlock:
    inbox = tmp_path / "in"
    inbox.mkdir()
    (inbox / "client.txt").write_text(DOC)
    (inbox / "secret.pdf").write_bytes(b"%PDF")
    return Airlock(inbox=inbox, outbox=tmp_path / "out")


async def test_redact_removes_every_raw_value(airlock):
    r = await airlock.redact(DOC)
    for v in RAW:
        assert v not in r["redacted_text"]
    assert r["counts"]["SIN"] == 1 and r["counts"]["PERSON"] == 2


async def test_same_value_same_placeholder_across_texts(airlock):
    a = await airlock.redact("Client Priya Raman called.")
    b = await airlock.redact("Bill Priya Raman today.", a["session_id"])
    pa = a["redacted_text"].split()[1]
    assert pa.startswith("[[PERSON_") and pa in b["redacted_text"]


async def test_restore_roundtrip_exact(airlock):
    r = await airlock.redact(DOC)
    back = await airlock.restore(r["redacted_text"], r["session_id"])
    assert back["text"] == DOC and back["unresolved_placeholders"] == []


async def test_restore_reports_unknown_placeholders(airlock):
    r = await airlock.redact(DOC)
    back = await airlock.restore("Hi [[PERSON_deadbe]]", r["session_id"])
    assert back["unresolved_placeholders"] == ["[[PERSON_deadbe]]"]


async def test_restore_needs_known_session(airlock):
    with pytest.raises(AirlockError):
        await airlock.restore("x", "0" * 32)


async def test_check_outbound_verdicts(airlock):
    r = await airlock.redact(DOC)
    sid = r["session_id"]
    assert (await airlock.check_outbound("Ticket: follow up next week.", sid))["verdict"] == "allow"
    assert (await airlock.check_outbound("Call Jordan Ellis at jordan@example.com", sid))["verdict"] == "review"
    blocked = await airlock.check_outbound("SIN 130 692 544", sid)
    assert blocked["verdict"] == "block" and blocked["vaulted_value_hits"] >= 1
    # a vaulted soft value in clear text is also a block: the agent only ever saw a placeholder
    assert (await airlock.check_outbound("note for Priya Raman", sid))["verdict"] == "block"
    # placeholders alone are fine to send
    ph = r["redacted_text"].split("From: ")[1].split(" ")[0]
    assert (await airlock.check_outbound(f"Follow up with {ph}", sid))["verdict"] == "allow"


async def test_internal_destination_allows_soft_pii(airlock):
    v = await airlock.check_outbound("Call Jordan Ellis at jordan@example.com", None, "internal")
    assert v["verdict"] == "allow"


async def test_audit_chain_verifies_and_detects_tamper(airlock):
    r = await airlock.redact(DOC)
    await airlock.check_outbound("hello", r["session_id"])
    a = airlock.audit(r["session_id"])
    assert a["chain_valid"] and len(a["events"]) == 2
    assert "130 692 544" not in json.dumps(a)
    airlock._sessions[r["session_id"]].events[0].counts["SIN"] = 0  # noqa: SLF001
    assert airlock.audit(r["session_id"])["chain_valid"] is False


async def test_documents_stay_inside_inbox(airlock):
    for bad in ("../x.txt", "/etc/passwd", "secret.pdf", ".hidden", "nope.txt"):
        with pytest.raises(AirlockError):
            await airlock.read_document(bad)
    assert [d["name"] for d in airlock.list_documents()["documents"]] == ["client.txt"]


async def test_write_restored_writes_real_values_only_to_disk(airlock):
    r = await airlock.read_document("client.txt")
    ph = r["redacted_text"].split("From: ")[1].split(" ")[0]
    out = await airlock.write_restored("reply.txt", f"Dear {ph},", r["session_id"])
    assert "Priya" not in json.dumps(out)
    assert (airlock.outbox / out["written"]).read_text() == "Dear Priya Raman,"
    with pytest.raises(AirlockError):
        await airlock.write_restored("../evil.txt", "x", r["session_id"])


async def test_text_length_limit(tmp_path):
    al = Airlock(max_chars=10)
    with pytest.raises(AirlockError):
        await al.redact("x" * 11)


async def test_existing_placeholders_not_retokenized(airlock):
    r = await airlock.redact("Ping [[PERSON_abcdef]] about it")
    assert "[[PERSON_abcdef]]" in r["redacted_text"]


async def test_session_ttl_purges_vault(airlock):
    r = await airlock.redact(DOC)
    airlock.session_ttl_s = -1
    airlock._purge()  # noqa: SLF001
    assert r["session_id"] not in airlock._sessions  # noqa: SLF001
    assert not airlock._store._by_fp  # noqa: SLF001


def test_cues_and_sweep():
    text = "Dear Ana Lopez,\nSigned by Ana Lopez"
    spans = detect_name_cues(text)
    assert {s.text for s in spans} == {"Ana Lopez"}
    more = sweep("x Ana Lopez y Ana Lopez", [], {"Ana Lopez": "PERSON"})
    assert len(more) == 2
    # names never cross a line break
    assert all("\n" not in s.text for s in detect_name_cues("Thanks,\nAna Lopez\nEmail: a@b.co"))


async def test_mcp_protocol_end_to_end(airlock):
    server, _ = create_server(airlock)
    async with Client(server) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        assert names == {"scan_pii", "redact_text", "restore_text", "list_documents", "read_document",
                         "write_restored", "check_outbound", "audit_trail", "vet_destination"}
        r = await c.call_tool("read_document", {"name": "client.txt"})
        d = r.structured_content
        assert not r.is_error and all(v not in json.dumps(d) for v in RAW)
        bad = await c.call_tool("read_document", {"name": "../../etc/passwd"})
        assert bad.is_error
        s = await c.call_tool("scan_pii", {"text": DOC})
        assert all(v not in json.dumps(s.structured_content) for v in RAW)


async def _fake_vetter(dest):
    h = dest.removeprefix("wellknown:")
    if h == "good-agent":
        return {"handle": h, "found": True, "trust": "ok", "reasons": []}
    return {"handle": h, "found": True, "trust": "caution", "reasons": ["owner not verified"]}


async def test_check_outbound_vets_wellknown_destinations(tmp_path):
    al = Airlock(vetter=_fake_vetter)
    clean, soft = "Status: refund approved.", "Call Jordan Ellis at jordan@example.com"
    assert (await al.check_outbound(clean, None, "wellknown:good-agent"))["verdict"] == "allow"
    v = await al.check_outbound(clean, None, "wellknown:shady-agent")
    assert v["verdict"] == "review" and v["destination_vetting"]["trust"] == "caution"
    assert (await al.check_outbound(soft, None, "wellknown:good-agent"))["verdict"] == "review"
    assert (await al.check_outbound(soft, None, "wellknown:shady-agent"))["verdict"] == "block"
    # plain external destinations never call the index
    assert "destination_vetting" not in await al.check_outbound(clean)


async def test_vet_destination_rejects_non_handles():
    from app.mcp_server.vetting import vet_destination

    r = await vet_destination("https://evil.example/../x")
    assert r["found"] is False and r["trust"] == "unknown"
