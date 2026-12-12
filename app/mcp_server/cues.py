"""Document-structure cues for person names the gazetteer does not know.

The desktop rule NER finds names it has in its gazetteer (or with Slavic morphology). In
agent traffic most names sit in predictable places: e-mail display names, signatures,
salutations, and "Role: Name" fields. These cues are generic (no name lists) and run in
addition to the existing detectors. A second pass, ``sweep``, masks every other occurrence
of any value already detected, so one confident hit covers the whole text.
"""

from __future__ import annotations

import re

from app.schemas.entities import EntitySpan

_W = r"[A-Z][a-z'’]+(?:-[A-Z][a-z'’]+)?"
_NAME = rf"{_W}(?:[ \t]+{_W}){{1,2}}"

_ROLE = (
    r"(?:Sponsor|Principal applicant|Applicant|Contractor|Client|Our client|Customer|Employee|"
    r"Director|Account holder|Beneficiary|Payee|Patient|Tenant|Landlord|Spouse|His spouse|"
    r"Her spouse|My husband|My wife|My partner|Her husband|His wife|Contact person|Signed by|"
    r"Prepared by|Attention|Attn)"
)

_PATTERNS: list[tuple[re.Pattern[str], float]] = [
    # From: Jane Doe <jane@example.com>
    (re.compile(rf"(?m)^(?:From|To|Cc|Reply-To):\s*(?P<v>{_NAME})\s*<"), 0.9),
    # Role: Jane Doe / Role Jane Doe,
    (re.compile(rf"\b{_ROLE}\s*[:,-]?\s+(?P<v>{_NAME})\b"), 0.8),
    # Dear Jane Doe,
    (re.compile(rf"\b(?:Dear|Hi|Hello)\s+(?P<v>{_NAME})\b"), 0.75),
    # Closing line followed by a 2-3 word name on its own line.
    (
        re.compile(
            rf"(?m)^(?:Thanks|Thank you|Regards|Kind regards|Best regards|Best|Sincerely|"
            rf"Cheers|Respectfully)[,!.]?\s*\n(?P<v>{_NAME})\s*$"
        ),
        0.8,
    ),
]

_EMAIL = re.compile(r"\b([A-Za-z]+)[._-]([A-Za-z]+)@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def detect_name_cues(text: str) -> list[EntitySpan]:
    out: list[EntitySpan] = []
    for rx, score in _PATTERNS:
        for m in rx.finditer(text):
            s, e = m.span("v")
            out.append(EntitySpan(s, e, "PERSON", text[s:e], score=score, source="cue"))
    # first.last@domain  ->  "First Last" anywhere in the text
    for m in _EMAIL.finditer(text):
        first, last = m.group(1), m.group(2)
        if len(first) < 2 or len(last) < 2:
            continue
        name = re.compile(rf"\b{re.escape(first)}[ \t]+{re.escape(last)}\b", re.IGNORECASE)
        for n in name.finditer(text):
            if n.group(0)[0].isupper():
                out.append(EntitySpan(n.start(), n.end(), "PERSON", n.group(0), score=0.85, source="cue"))
    return out


def sweep(text: str, spans: list[EntitySpan], extra_values: dict[str, str] | None = None) -> list[EntitySpan]:
    """Add spans for every other occurrence of an already-detected value.

    ``extra_values`` maps raw value -> entity type for values vaulted earlier in the same
    session, so a name found in document 1 is also masked in document 2.
    """
    values: dict[str, str] = {}
    for s in spans:
        v = text[s.start : s.end]
        if len(v.strip()) >= 3:
            values.setdefault(v, s.entity_type)
    for v, t in (extra_values or {}).items():
        if len(v.strip()) >= 3:
            values.setdefault(v, t)
    out: list[EntitySpan] = []
    for v, t in values.items():
        rx = re.compile(rf"(?<![\w]){re.escape(v)}(?![\w])")
        for m in rx.finditer(text):
            out.append(EntitySpan(m.start(), m.end(), t, v, score=0.7, source="sweep"))
    return out
