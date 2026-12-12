"""RedactGate MCP server: tools that let an agent work on private documents without the
model (or any third party) ever seeing the raw personal data.

Run:
    redactgate-mcp                         # stdio (Claude Desktop / Claude Code / Cursor)
    redactgate-mcp --http --port 8765      # streamable HTTP at /mcp

Environment:
    REDACTGATE_MCP_INBOX   folder the agent may read documents from (read_document)
    REDACTGATE_MCP_OUTBOX  folder restored documents are written to (write_restored)
    REDACTGATE_MCP_PACKS   comma list of packs, default CA,US,EU,UA,IRCC,GENERIC
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import Field

from app.mcp_server import __version__
from app.mcp_server.engine import ALL_PACKS, Airlock, AirlockError
from app.mcp_server.vetting import vet_destination as _vet

INSTRUCTIONS = """\
RedactGate is a privacy airlock. Protocol for agents:
1. Never paste client documents into the conversation. Open them with read_document (or
   pass text you were given to redact_text). You get text where every personal or
   regulated identifier is replaced by a stable placeholder such as [[PERSON_3fa9c1]].
2. Work with the placeholders as if they were the real values: copy them verbatim into
   your drafts, tables and answers. The same value always maps to the same placeholder
   within a session_id, so cross-references stay correct.
3. To deliver a result to a human or a file, call write_restored: RedactGate puts the
   real values back locally and writes the file. You never see them.
4. Before sending any text outside (email, ticket, web form, another API), call
   check_outbound. verdict=block means do not send; verdict=review means ask a human.
   If the destination is another agent or MCP server, pass destination='wellknown:<handle>'
   (or call vet_destination) so it is checked against the Wellknown index first.
5. audit_trail shows a tamper-evident log (counts only, never values) of what you did.
"""


def _packs_from_env() -> tuple[str, ...]:
    raw = os.environ.get("REDACTGATE_MCP_PACKS", "")
    codes = tuple(c.strip().upper() for c in raw.split(",") if c.strip())
    return codes or ALL_PACKS


def build_airlock() -> Airlock:
    inbox = os.environ.get("REDACTGATE_MCP_INBOX")
    outbox = os.environ.get("REDACTGATE_MCP_OUTBOX")
    return Airlock(
        packs=_packs_from_env(),
        inbox=Path(inbox) if inbox else None,
        outbox=Path(outbox) if outbox else None,
        max_chars=int(os.environ.get("REDACTGATE_MCP_MAX_CHARS", "50000")),
    )


SessionId = Annotated[
    str,
    Field(description="session_id returned by redact_text/read_document (32 hex chars)"),
]


def create_server(airlock: Airlock | None = None) -> tuple[MCPServer, Airlock]:
    al = airlock or build_airlock()
    mcp = MCPServer(
        name="redactgate",
        title="RedactGate — privacy airlock for agents",
        description="Detect, reversibly tokenize and guard personal / regulated data for AI agents.",
        instructions=INSTRUCTIONS,
        website_url="https://github.com/ctmakc/redactgate",
        version=__version__,
    )

    def _guard(exc: Exception) -> ToolError:
        if isinstance(exc, AirlockError):
            return ToolError(str(exc))
        return ToolError("internal error")

    ro = ToolAnnotations(read_only_hint=True, open_world_hint=False)

    @mcp.tool(
        title="Scan text for personal / regulated data",
        annotations=ro,
        description=(
            "Detect personal and regulated identifiers (names, emails, phones, addresses, "
            "SIN/SSN/EIN/ITIN, IBAN, VAT, card numbers, UCI, Ukrainian EDRPOU/IPN...) without "
            "changing anything. Returns types, offsets and masked previews, never raw values."
        ),
    )
    async def scan_pii(
        text: Annotated[str, Field(description="Text to scan")],
    ) -> dict[str, Any]:
        try:
            return await al.scan(text)
        except Exception as exc:  # noqa: BLE001
            raise _guard(exc) from None

    @mcp.tool(
        title="Redact text with reversible placeholders",
        annotations=ToolAnnotations(read_only_hint=False, idempotent_hint=False, open_world_hint=False),
        description=(
            "Replace every detected identifier with a stable placeholder like [[EMAIL_1a2b3c]] "
            "and keep the real value in an encrypted in-memory vault (AES-256-GCM). Pass the "
            "same session_id to keep placeholders consistent across texts."
        ),
    )
    async def redact_text(
        text: Annotated[str, Field(description="Text to redact")],
        session_id: Annotated[
            str | None, Field(description="Existing session to reuse; omit to start one")
        ] = None,
    ) -> dict[str, Any]:
        try:
            return await al.redact(text, session_id)
        except Exception as exc:  # noqa: BLE001
            raise _guard(exc) from None

    @mcp.tool(
        title="Restore placeholders to real values",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
        description=(
            "Put the real values back into text that contains this session's placeholders. "
            "Meant for the host application or a human-facing step. An autonomous agent "
            "should prefer write_restored, so the raw values never enter the model context."
        ),
    )
    async def restore_text(
        text: Annotated[str, Field(description="Text containing [[TYPE_hex]] placeholders")],
        session_id: SessionId,
    ) -> dict[str, Any]:
        try:
            return await al.restore(text, session_id)
        except Exception as exc:  # noqa: BLE001
            raise _guard(exc) from None

    @mcp.tool(
        title="List documents in the inbox",
        annotations=ro,
        description="List the client documents the agent may open with read_document.",
    )
    async def list_documents() -> dict[str, Any]:
        return al.list_documents()

    @mcp.tool(
        title="Open a document through the airlock",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
        description=(
            "Read a document from the inbox and return it already redacted, plus a "
            "session_id. The raw file never reaches the model."
        ),
    )
    async def read_document(
        name: Annotated[str, Field(description="File name from list_documents")],
        session_id: Annotated[
            str | None, Field(description="Reuse a session to share placeholders across files")
        ] = None,
    ) -> dict[str, Any]:
        try:
            return await al.read_document(name, session_id)
        except Exception as exc:  # noqa: BLE001
            raise _guard(exc) from None

    @mcp.tool(
        title="Write a deliverable with real values restored",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False),
        description=(
            "Write text (with placeholders) to the local outbox after restoring the real "
            "values. Returns only the path and counts, so the model still sees no raw data."
        ),
    )
    async def write_restored(
        name: Annotated[str, Field(description="Output file name, e.g. reply_to_client.txt")],
        text: Annotated[str, Field(description="Draft that uses this session's placeholders")],
        session_id: SessionId,
    ) -> dict[str, Any]:
        try:
            return await al.write_restored(name, text, session_id)
        except Exception as exc:  # noqa: BLE001
            raise _guard(exc) from None

    @mcp.tool(
        title="Check text before it leaves the perimeter",
        annotations=ro,
        description=(
            "Outbound data-loss guard. verdict=allow: no personal data in clear text; "
            "review: personal data present, ask a human before sending; block: a hard "
            "identifier (SIN/SSN/IBAN/card/passport...) or a vaulted value is in clear text."
        ),
    )
    async def check_outbound(
        text: Annotated[str, Field(description="The exact text about to be sent")],
        session_id: Annotated[str | None, Field(description="Session whose vaulted values must not leak")] = None,
        destination: Annotated[
            str,
            Field(
                description="'external' (default), 'internal', or 'wellknown:<handle>' for a "
                "third-party agent / MCP server (vetted through the Wellknown index)"
            ),
        ] = "external",
    ) -> dict[str, Any]:
        try:
            return await al.check_outbound(text, session_id, destination)
        except Exception as exc:  # noqa: BLE001
            raise _guard(exc) from None

    @mcp.tool(
        title="Vet a third-party agent or MCP server",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=True),
        description=(
            "Look a destination agent / MCP server up in the Wellknown index before sending it "
            "anything: is the owner verified, is it live, did its tools change, do its tool "
            "descriptions hide text. Sends only the handle, never document text."
        ),
    )
    async def vet_destination(
        handle: Annotated[str, Field(description="Wellknown handle, e.g. 'redactgate-mcp'")],
    ) -> dict[str, Any]:
        return await _vet(handle)

    @mcp.tool(
        title="Tamper-evident audit trail",
        annotations=ro,
        description=(
            "Hash-chained log of every airlock operation in this session (counts and types "
            "only, never values) and whether the chain verifies."
        ),
    )
    async def audit_trail(session_id: SessionId) -> dict[str, Any]:
        try:
            return al.audit(session_id)
        except Exception as exc:  # noqa: BLE001
            raise _guard(exc) from None

    @mcp.resource(
        "redactgate://detectors",
        name="detectors",
        title="Detectors and policy",
        description="Jurisdiction packs, entity types and hard-block types in this server.",
        mime_type="application/json",
    )
    def detectors() -> dict[str, Any]:
        return al.packs_info()

    @mcp.prompt(
        name="privacy_airlock",
        title="Work on client documents through RedactGate",
        description="System guidance for agents that handle personal data.",
    )
    def privacy_airlock() -> str:
        return INSTRUCTIONS

    return mcp, al


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="redactgate-mcp", description=__doc__.splitlines()[0])
    ap.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args(argv)
    mcp, _ = create_server()
    if args.http:
        mcp.run("streamable-http", host=args.host, port=args.port)
    else:
        mcp.run()


if __name__ == "__main__":  # pragma: no cover
    main()
