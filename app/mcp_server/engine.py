"""Airlock engine: detection + reversible vault + outbound guard + hash-chained audit.

Everything here is transport-agnostic (the MCP server in ``server.py`` and the demo web
app both call it). It reuses existing RedactGate parts:

* ``app.redaction.regex_packs`` — jurisdiction packs (CA/US/EU/UA/IRCC/GENERIC) with
  checksum validators (Luhn, mod-97 ...);
* ``app.desktop.ner_rules`` — dependency-free rule NER for people, companies, addresses;
* ``app.redaction.merge.merge_spans`` — overlap resolver;
* ``app.redaction.vault.Vault`` — AES-256-GCM reversible tokenizer with referential
  consistency (same value -> same placeholder inside a session);
* ``app.audit.compute_event_hash`` — HMAC hash chain.

SECURITY: raw values never leave this module except through ``restore`` /
``write_restored`` (which write to a local outbox). Audit events carry counts and types
only. Nothing here logs raw text.
"""

from __future__ import annotations

import asyncio
import os
import re
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.audit import compute_event_hash
from app.desktop import ner_rules
from app.mcp_server.cues import detect_name_cues, sweep
from app.mcp_server.vetting import vet_destination
from app.redaction.merge import merge_spans
from app.redaction.placeholders import PLACEHOLDER_RE
from app.redaction.regex_packs import load_packs
from app.redaction.store import InMemoryTokenStore
from app.redaction.vault import Vault
from app.schemas.entities import EntitySpan

ALL_PACKS: tuple[str, ...] = ("CA", "US", "EU", "UA", "IRCC", "GENERIC")

# Identifiers that must never leave the perimeter in clear text, whatever the destination.
HARD_BLOCK_TYPES: frozenset[str] = frozenset(
    {
        "SIN", "SSN", "ITIN", "EIN", "BUSINESS_NUMBER", "GST_HST", "NEQ", "UCI",
        "CREDIT_CARD", "IBAN", "IBAN_UA", "BANK_ACCOUNT", "PASSPORT", "EDRPOU", "IPN",
        "TAXCODE", "VAT", "DATE_OF_BIRTH", "DOB",
    }
)

GENESIS = "0" * 64
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
_TEXT_SUFFIXES = {".txt", ".md", ".csv", ".eml", ".json", ".tsv", ".log"}


def _clip_lines(spans: list[EntitySpan]) -> list[EntitySpan]:
    """Names and companies never span lines: cut such spans at the first line break."""
    out = []
    for s in spans:
        if s.entity_type in ("PERSON", "ORG") and "\n" in s.text:
            head = s.text.split("\n", 1)[0].rstrip()
            if len(head) < 3:
                continue
            s = EntitySpan(s.start, s.start + len(head), s.entity_type, head, s.score, s.source, s.jurisdiction)
        out.append(s)
    return out


class AirlockError(ValueError):
    """A caller error that is safe to show to the model (never contains raw values)."""


def _mask(value: str) -> str:
    """Short masked preview: first char + length, never the value itself."""
    v = value.strip()
    if not v:
        return "∅"
    return f"{v[0]}…({len(v)} chars)"


@dataclass(slots=True)
class AuditEvent:
    seq: int
    ts: float
    tool: str
    counts: dict[str, int]
    verdict: str | None
    prev_hash: str
    event_hash: str

    def payload(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": round(self.ts, 3),
            "tool": self.tool,
            "counts": dict(sorted(self.counts.items())),
            "verdict": self.verdict,
        }

    def as_dict(self) -> dict[str, Any]:
        return {**self.payload(), "prev_hash": self.prev_hash, "event_hash": self.event_hash}


@dataclass(slots=True)
class Session:
    session_id: str
    created: float
    last_used: float
    events: list[AuditEvent] = field(default_factory=list)


class Airlock:
    """Process-local privacy airlock. One instance per server process."""

    def __init__(
        self,
        *,
        packs: tuple[str, ...] = ALL_PACKS,
        inbox: Path | None = None,
        outbox: Path | None = None,
        max_chars: int = 50_000,
        max_sessions: int = 5_000,
        session_ttl_s: float = 6 * 3600,
        use_rule_ner: bool = True,
        use_cues: bool = True,
        vetter: Any = vet_destination,
    ) -> None:
        self.packs = tuple(packs)
        self.inbox = inbox.resolve() if inbox else None
        self.outbox = outbox.resolve() if outbox else None
        self.max_chars = max_chars
        self.max_sessions = max_sessions
        self.session_ttl_s = session_ttl_s
        self.use_rule_ner = use_rule_ner
        self.use_cues = use_cues
        self.vetter = vetter
        self._store = InMemoryTokenStore()
        # Keys are per-process and never persisted: a restart forgets every mapping,
        # which is the right default for an agent-side airlock.
        self._vault = Vault(
            self._store, master_key=os.urandom(32), fingerprint_key=os.urandom(32)
        )
        self._audit_key = os.urandom(32)
        self._sessions: dict[str, Session] = {}
        self._lock = asyncio.Lock()
        self._pack_objs = load_packs(list(self.packs))

    # ── sessions ───────────────────────────────────────────────────────────

    def _purge(self) -> None:
        now = time.time()
        dead = [s for s, v in self._sessions.items() if now - v.last_used > self.session_ttl_s]
        if len(self._sessions) - len(dead) >= self.max_sessions:
            # Oldest first, until we are under the cap.
            alive = sorted(
                (v for v in self._sessions.values() if v.session_id not in dead),
                key=lambda v: v.last_used,
            )
            dead += [v.session_id for v in alive[: len(alive) - self.max_sessions + 1]]
        if not dead:
            return
        dead_set = set(dead)
        for sid in dead_set:
            self._sessions.pop(sid, None)
        # InMemoryTokenStore has no delete API; prune its dicts directly.
        for d in (self._store._by_fp, self._store._by_ph):  # noqa: SLF001
            for key in [k for k in d if k[0] in dead_set]:
                del d[key]

    def _session(self, session_id: str | None, *, create: bool) -> Session:
        self._purge()
        if session_id:
            s = self._sessions.get(session_id)
            if s is None:
                if not create:
                    raise AirlockError(
                        "unknown or expired session_id; call redact_text/read_document first"
                    )
                if not re.fullmatch(r"[0-9a-f]{32}", session_id):
                    raise AirlockError("session_id must be 32 lowercase hex chars")
                s = Session(session_id, time.time(), time.time())
                self._sessions[session_id] = s
        else:
            if not create:
                raise AirlockError("session_id is required")
            sid = uuid.uuid4().hex
            s = Session(sid, time.time(), time.time())
            self._sessions[sid] = s
        s.last_used = time.time()
        return s

    def _record(self, s: Session, tool: str, counts: dict[str, int], verdict: str | None = None) -> AuditEvent:
        prev = s.events[-1].event_hash if s.events else GENESIS
        ev = AuditEvent(len(s.events) + 1, time.time(), tool, dict(counts), verdict, prev, "")
        ev.event_hash = compute_event_hash(prev, ev.payload(), self._audit_key)
        s.events.append(ev)
        return ev

    # ── detection ──────────────────────────────────────────────────────────

    def _check_len(self, text: str) -> None:
        if not isinstance(text, str):
            raise AirlockError("text must be a string")
        if len(text) > self.max_chars:
            raise AirlockError(f"text too long ({len(text)} > {self.max_chars} chars)")

    def detect(self, text: str, known: dict[str, str] | None = None) -> list[EntitySpan]:
        """Run all detectors; ``known`` = {raw value: type} already vaulted in the session."""
        self._check_len(text)
        if not text:
            return []
        spans: list[EntitySpan] = []
        for pack in self._pack_objs:
            spans.extend(pack.detect(text))
        if self.use_rule_ner:
            spans.extend(_clip_lines(ner_rules.detect_all(text)))
        if self.use_cues:
            spans.extend(detect_name_cues(text))
            spans.extend(sweep(text, merge_spans(spans), known))
        # Never re-tokenize an existing placeholder.
        ph = [(m.start(), m.end()) for m in PLACEHOLDER_RE.finditer(text)]
        if ph:
            spans = [s for s in spans if not any(a < s.end and s.start < b for a, b in ph)]
        return merge_spans(spans)

    async def _known_values(self, session_id: str) -> dict[str, str]:
        mapping = await self._vault.resolution_map(session_id)
        return {val: ph[2:-2].rsplit("_", 1)[0] for ph, val in mapping.items()}

    @staticmethod
    def _counts(spans: list[EntitySpan]) -> dict[str, int]:
        return dict(Counter(s.entity_type for s in spans))

    # ── tools ──────────────────────────────────────────────────────────────

    async def scan(self, text: str) -> dict[str, Any]:
        spans = await asyncio.to_thread(self.detect, text)
        return {
            "entities": [
                {
                    "type": s.entity_type,
                    "start": s.start,
                    "end": s.end,
                    "score": round(float(s.score), 2),
                    "preview": _mask(s.text),
                }
                for s in spans
            ],
            "counts": self._counts(spans),
            "total": len(spans),
            "hard_block_types_present": sorted({s.entity_type for s in spans} & HARD_BLOCK_TYPES),
        }

    async def redact(self, text: str, session_id: str | None = None) -> dict[str, Any]:
        self._check_len(text)
        async with self._lock:
            s = self._session(session_id, create=True)
            known = await self._known_values(s.session_id)
        spans = await asyncio.to_thread(self.detect, text, known)
        async with self._lock:
            redacted = await self._vault.tokenize(text, spans, session_id=s.session_id)
            counts = self._counts(spans)
            ev = self._record(s, "redact_text", counts)
        return {
            "session_id": s.session_id,
            "redacted_text": redacted,
            "counts": counts,
            "total": len(spans),
            "audit_seq": ev.seq,
        }

    async def restore(self, text: str, session_id: str) -> dict[str, Any]:
        self._check_len(text)
        async with self._lock:
            s = self._session(session_id, create=False)
            known = await self._vault.resolution_map(s.session_id)
            found = [m.group(0) for m in PLACEHOLDER_RE.finditer(text)]
            restored = await self._vault.detokenize(text, session_id=s.session_id)
            unresolved = sorted({p for p in found if p not in known})
            self._record(s, "restore_text", {"restored": len(found) - sum(p in unresolved for p in found)})
        return {
            "text": restored,
            "restored": len([p for p in found if p in known]),
            "unresolved_placeholders": unresolved,
        }

    # ── documents (the "airlock" pattern: the model never sees raw files) ──

    def _inbox_path(self, name: str) -> Path:
        if self.inbox is None:
            raise AirlockError("no inbox configured (set REDACTGATE_MCP_INBOX)")
        if not _SAFE_NAME.match(name or ""):
            raise AirlockError("bad document name")
        p = (self.inbox / name).resolve()
        if p.parent != self.inbox:
            raise AirlockError("bad document name")
        if p.suffix.lower() not in _TEXT_SUFFIXES:
            raise AirlockError(f"unsupported file type {p.suffix!r}")
        if not p.is_file():
            raise AirlockError(f"no such document: {name}")
        return p

    def list_documents(self) -> dict[str, Any]:
        if self.inbox is None:
            return {"documents": []}
        docs = [
            {"name": p.name, "bytes": p.stat().st_size}
            for p in sorted(self.inbox.iterdir())
            if p.is_file() and p.suffix.lower() in _TEXT_SUFFIXES
        ]
        return {"documents": docs}

    async def read_document(self, name: str, session_id: str | None = None) -> dict[str, Any]:
        p = self._inbox_path(name)
        text = p.read_text(encoding="utf-8", errors="replace")
        out = await self.redact(text, session_id)
        out["document"] = p.name
        return out

    async def write_restored(
        self, name: str, text: str, session_id: str
    ) -> dict[str, Any]:
        if self.outbox is None:
            raise AirlockError("no outbox configured (set REDACTGATE_MCP_OUTBOX)")
        if not _SAFE_NAME.match(name or ""):
            raise AirlockError("bad output name")
        res = await self.restore(text, session_id)
        folder = (self.outbox / session_id).resolve()
        if folder.parent != self.outbox:
            raise AirlockError("bad session_id")
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / name
        path.write_text(res["text"], encoding="utf-8")
        return {
            "written": f"{session_id}/{name}",
            "bytes": path.stat().st_size,
            "restored": res["restored"],
            "unresolved_placeholders": res["unresolved_placeholders"],
        }

    def read_outbox(self, session_id: str, name: str) -> str:
        """Host/UI-only helper (not an MCP tool): read a restored file back."""
        if self.outbox is None or not _SAFE_NAME.match(name or "") or not re.fullmatch(r"[0-9a-f]{32}", session_id or ""):
            raise AirlockError("bad outbox path")
        return (self.outbox / session_id / name).read_text(encoding="utf-8")

    # ── outbound guard ─────────────────────────────────────────────────────

    async def check_outbound(
        self,
        text: str,
        session_id: str | None = None,
        destination: str = "external",
    ) -> dict[str, Any]:
        """Decide whether ``text`` may leave the perimeter.

        verdict = ``allow``  — no sensitive entities in clear text;
                  ``review`` — soft PII (names, emails, phones...) in clear text: a human
                               should approve before it is sent;
                  ``block``  — a hard identifier (SIN/SSN/IBAN/card/passport...) in clear
                               text, or a raw value that the vault already holds for this
                               session (i.e. the agent tried to send something it was only
                               ever shown as a placeholder).
        """
        spans = await asyncio.to_thread(self.detect, text)
        counts = self._counts(spans)
        known_hits: list[str] = []
        unknown_ph: list[str] = []
        async with self._lock:
            s = self._session(session_id, create=False) if session_id else None
            if s is not None:
                mapping = await self._vault.resolution_map(s.session_id)
                for ph, val in mapping.items():
                    if len(val) >= 3 and val in text:
                        known_hits.append(ph.strip("[]").rsplit("_", 1)[0])
                unknown_ph = sorted(
                    {m.group(0) for m in PLACEHOLDER_RE.finditer(text)} - set(mapping)
                )
            hard = sorted(set(counts) & HARD_BLOCK_TYPES)
            if hard or known_hits:
                verdict = "block"
            elif spans:
                verdict = "review" if destination != "internal" else "allow"
            else:
                verdict = "allow"
        vetting = None
        reasons = []
        if destination.startswith("wellknown:") and self.vetter is not None:
            # Third-party agent / MCP server: ask the Wellknown index who it is before data goes there.
            vetting = await self.vetter(destination)
            if vetting.get("trust") != "ok":
                why = "; ".join(vetting.get("reasons") or ["not vetted"])
                if verdict == "allow":
                    verdict = "review"
                    reasons.append(f"destination not vetted ({why})")
                elif verdict == "review":
                    verdict = "block"
                    reasons.append(f"personal data to an unvetted destination ({why})")
        if s is not None:
            async with self._lock:
                self._record(s, "check_outbound", counts, verdict)
        if hard:
            reasons.append(f"hard identifiers in clear text: {', '.join(hard)}")
        if known_hits:
            reasons.append(
                f"{len(known_hits)} vaulted value(s) appear in clear text ({', '.join(sorted(set(known_hits)))})"
            )
        if verdict == "review" and spans:
            reasons.append("personal data in clear text — needs human approval before sending")
        return {
            "verdict": verdict,
            "requires_human_approval": verdict != "allow",
            "counts": counts,
            "vaulted_value_hits": len(known_hits),
            "unknown_placeholders": unknown_ph,
            "reasons": reasons,
            **({"destination_vetting": vetting} if vetting is not None else {}),
        }

    # ── audit ──────────────────────────────────────────────────────────────

    def audit(self, session_id: str) -> dict[str, Any]:
        s = self._session(session_id, create=False)
        ok = True
        prev = GENESIS
        for ev in s.events:
            if ev.prev_hash != prev or compute_event_hash(prev, ev.payload(), self._audit_key) != ev.event_hash:
                ok = False
                break
            prev = ev.event_hash
        return {
            "session_id": s.session_id,
            "events": [e.as_dict() for e in s.events],
            "chain_valid": ok,
            "head": prev,
        }

    def packs_info(self) -> dict[str, Any]:
        return {
            "packs": [
                {"code": p.code, "name": getattr(p, "name", p.code),
                 "entity_types": sorted({c.entity_type for c in p.patterns})}
                for p in self._pack_objs
            ],
            "rule_ner": ["PERSON", "ORG", "ADDRESS"] if self.use_rule_ner else [],
            "hard_block_types": sorted(HARD_BLOCK_TYPES),
        }
