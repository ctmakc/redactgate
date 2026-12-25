"""Credentials in text: what an agent finds in `.env`, in a git remote or in a log.

RedactGate's packs know people's data; a sandbox holds machines' secrets as well. Keys are
found by the prefixes their issuers give them, and by the name they are assigned to.
"""

from __future__ import annotations

import re

from app.schemas.entities import EntitySpan

_ISSUED = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"sk-[A-Za-z0-9_-]{20,200}"  # OpenAI, Anthropic, OpenRouter
    r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,200}"  # Stripe
    r"|gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255}"
    r"|glpat-[A-Za-z0-9_-]{20,64}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}"
    r"|AIza[A-Za-z0-9_-]{35}"
    r"|xox[abeoprs]-[A-Za-z0-9-]{10,250}"
    r"|hf_[A-Za-z0-9]{30,64}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,250}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}"  # a JWT
    r")(?![A-Za-z0-9])"
)
_PEM = re.compile(r"-----BEGIN (?P<k>[A-Z ]*PRIVATE KEY)-----[\s\S]{16,20000}?-----END (?P=k)-----")
_IN_A_URL = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,100}:(?P<v>[^\s:/@]{4,200})@")
_NAMED = re.compile(
    r"(?i)\b[A-Z0-9_.-]{0,60}(?:password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token)"
    r"[A-Z0-9_]{0,20}[\"']?\s*[:=]\s*[\"']?(?P<v>[^\s\"',;<>(){}\[\]$]{8,200})"
)


def _looks_random(value: str) -> bool:
    """`token: required` and `password=changeme` in a manual are words; a secret mixes kinds."""
    kinds = (str.islower, str.isupper, str.isdigit)
    return len(value) >= 8 and sum(any(k(c) for c in value) for k in kinds) >= 2


class Credentials:
    """A detector of the shape RedactGate's packs have."""

    def detect(self, text: str) -> list[EntitySpan]:
        found = [("PRIVATE_KEY", *m.span()) for m in _PEM.finditer(text)]
        found += [("API_KEY", *m.span()) for m in _ISSUED.finditer(text)]
        found += [("PASSWORD", *m.span("v")) for m in _IN_A_URL.finditer(text)]
        found += [("SECRET", *m.span("v")) for m in _NAMED.finditer(text) if _looks_random(m["v"])]
        return [EntitySpan(start, end, kind, text[start:end], score=1.0) for kind, start, end in found]
