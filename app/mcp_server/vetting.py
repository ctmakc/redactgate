"""Destination vetting through the Wellknown agent index (https://wellknown.network).

Before an agent hands data to a third-party agent or MCP server it can ask: is that
destination known, is its owner verified, is it actually live, did its tool surface
change recently, and do its tool descriptions carry hidden text (a prompt-injection
smell)? Wellknown answers from its own observations; we only read its public API.

Only public metadata goes out (the destination handle). Never any document text.
"""

from __future__ import annotations

import re
import time
from typing import Any

import httpx

WELLKNOWN_API = "https://wellknown.network/api/v1"
_HANDLE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,120}$")
_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_TTL = 300.0


async def vet_destination(handle: str, *, client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    h = (handle or "").strip().lower().removeprefix("wellknown:")
    if not _HANDLE.match(h):
        return {"handle": handle, "found": False, "trust": "unknown", "reasons": ["not a Wellknown handle"]}
    hit = _cache.get(h)
    if hit and time.time() - hit[0] < _TTL:
        return hit[1]
    own = client is None
    c = client or httpx.AsyncClient(timeout=8.0, headers={"user-agent": "redactgate-mcp/0.1"})
    try:
        rec = await c.get(f"{WELLKNOWN_API}/agents/{h}")
        if rec.status_code == 404:
            out = {"handle": h, "found": False, "trust": "unknown",
                   "reasons": ["not in the Wellknown index"]}
            _cache[h] = (time.time(), out)
            return out
        rec.raise_for_status()
        st = await c.get(f"{WELLKNOWN_API}/agents/{h}/status", params={"limit": 1})
        st.raise_for_status()
    except httpx.HTTPError as exc:
        return {"handle": h, "found": None, "trust": "unknown",
                "reasons": [f"Wellknown lookup failed: {type(exc).__name__}"]}
    finally:
        if own:
            await c.aclose()

    r, s = rec.json(), st.json()
    verification = r.get("verification") or {}
    verified = bool(verification.get("verified") or verification.get("status") == "verified"
                    or verification.get("claimed"))
    status = s.get("status")
    rel = (s.get("reliability") or {})
    surface = s.get("toolSurface") or {}
    hidden = ((surface.get("hiddenText") or {}).get("level")) or "unknown"
    reasons = []
    if not verified:
        reasons.append("owner not verified")
    if status != "live":
        reasons.append(f"status {status}: {s.get('statusReason')}")
    if hidden not in ("none", "unknown"):
        reasons.append(f"hidden text in tool descriptions: {hidden}")
    notes = []
    if (surface.get("distinctSurfaces") or 0) > 1:
        # Upgrades change the tool surface too, so this is shown, not scored.
        notes.append(f"tool surface changed {surface['distinctSurfaces'] - 1} time(s) since first seen")
    trust = "ok" if not reasons else ("caution" if verified or status == "live" else "low")
    out = {
        "handle": h,
        "found": True,
        "url": r.get("url"),
        "owner_verified": verified,
        "status": status,
        "status_reason": s.get("statusReason"),
        "success_rate_30d": rel.get("successRate"),
        "p50_ms": rel.get("p50Ms"),
        "hidden_text": hidden,
        "tool_count": surface.get("toolCount"),
        "trust": trust,
        "reasons": reasons,
        "notes": notes,
        "source": "wellknown.network (observed by Wellknown, not by RedactGate)",
    }
    _cache[h] = (time.time(), out)
    return out
