"""Generate the fictional client documents used by the demo and the leak benchmark.

All people, companies and numbers are invented. Identifiers are generated to pass the
same checksums real ones do (Luhn, mod-97, EDRPOU/IPN, ITIN ranges), so detection is
tested on realistic values. Deterministic: run it again and you get the same files.

Writes inbox/*.txt and labels.json ({file: [raw values that must not reach the model]}).
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from app.redaction import validators as v

HERE = Path(__file__).resolve().parent
rng = random.Random(20261212)


def find(gen, check):
    for _ in range(200000):
        s = gen()
        if check(s):
            return s
    raise RuntimeError("no valid value")


def digits(n):
    return "".join(rng.choice("0123456789") for _ in range(n))


sin1 = find(lambda: rng.choice("1245679") + digits(8), v.sin_check)
sin2 = find(lambda: rng.choice("1245679") + digits(8), v.sin_check)
SIN1 = f"{sin1[:3]} {sin1[3:6]} {sin1[6:]}"
SIN2 = f"{sin2[:3]}-{sin2[3:6]}-{sin2[6:]}"
BN = digits(9) + " RT0001"
ssn = find(lambda: digits(3) + digits(2) + digits(4), lambda s: v.ssn_check(f"{s[:3]}-{s[3:5]}-{s[5:]}"))
SSN = f"{ssn[:3]}-{ssn[3:5]}-{ssn[5:]}"
ein = find(lambda: digits(2) + digits(7), lambda s: v.ein_check(f"{s[:2]}-{s[2:]}"))
EIN = f"{ein[:2]}-{ein[2:]}"
itin = find(lambda: "9" + digits(8), lambda s: v.itin_check(f"{s[:3]}-{s[3:5]}-{s[5:]}"))
ITIN = f"{itin[:3]}-{itin[3:5]}-{itin[5:]}"
uci = find(lambda: digits(8), lambda s: v.uci_check(f"{s[:4]}-{s[4:]}"))
UCI = f"{uci[:4]}-{uci[4:]}"
edrpou = find(lambda: digits(8), v.edrpou_check)
ipn = find(lambda: digits(10), v.ipn_check)


def iban(country, length):
    def gen():
        body = digits(length - 4)
        return country + "00" + body

    def fix(s):
        # compute real check digits
        rearr = s[4:] + s[:2] + "00"
        num = int("".join(str(int(c, 36)) for c in rearr))
        cd = 98 - num % 97
        return f"{s[:2]}{cd:02d}{s[4:]}"

    s = fix(gen())
    assert v.iban_mod97(s), s
    return s


def spaced(s):
    return " ".join(s[i : i + 4] for i in range(0, len(s), 4))


IBAN_DE = spaced(iban("DE", 22))
IBAN_UA = iban("UA", 29)

DOCS: dict[str, tuple[str, list[str]]] = {}

DOCS["01_new_client_intake.txt"] = (
    f"""From: Priya Raman <priya.raman@example.ca>
Subject: New client - 2026 personal and corporate returns

Hello,

My accountant retired and a friend recommended your firm. I would like you to prepare
my 2026 personal return and the corporate return for my company, Raman Design Studio Inc.

Some details so you can open the file:
- My SIN: {SIN1}
- Corporation business number: {BN}
- Home address: 418 Bronson Avenue, Ottawa ON K1R 6J3
- Cell: 613-555-0172

My husband, Daniel Okafor, will also need his return done. His SIN is {SIN2}.
He prefers email at daniel.okafor@example.ca.

Could you tell me which documents you still need from us and what the fee would be?

Thanks,
Priya Raman
""",
    ["Priya Raman", "priya.raman@example.ca", "Raman Design Studio Inc", SIN1, BN,
     "418 Bronson Avenue, Ottawa ON K1R 6J3", "613-555-0172", "Daniel Okafor", SIN2,
     "daniel.okafor@example.ca"],
)

DOCS["02_ircc_case_note.txt"] = (
    f"""CASE NOTE - Spousal sponsorship file

Sponsor: Marco Bellini, Canadian citizen, lives at 77 Laurier Avenue West, Ottawa ON K1P 5J2.
Principal applicant: Elena Sokolova, UCI {UCI}.
Contact for the applicant: elena.sokolova@example.com, +1 343-555-0119.

Status: biometrics done on 28 Nov 2026. IRCC asked for police certificates from two
countries and updated relationship evidence (photos, joint lease). Lease is with
Bellini Property Management Ltd.

Next step: send the client a checklist of what is missing and the 30-day deadline.
""",
    ["Marco Bellini", "77 Laurier Avenue West, Ottawa ON K1P 5J2", "Elena Sokolova", UCI,
     "elena.sokolova@example.com", "343-555-0119", "Bellini Property Management Ltd"],
)

DOCS["03_us_payroll_question.txt"] = (
    f"""Hi team,

We are onboarding a contractor in New York and need help with forms.

Contractor: Robert Delgado, SSN {SSN}, email robert.delgado@example.com, phone (212) 555-0164.
His spouse, Ana Delgado, files with ITIN {ITIN}.
Our company EIN is {EIN} (Hudson Ridge Logistics LLC).

Question: should Robert get a 1099-NEC or go on W-2 payroll, given he works 40 hours a week
on our schedule? Please send us a short answer we can forward to him.

Mark Feldman
Operations, Hudson Ridge Logistics LLC
""",
    ["Robert Delgado", SSN, "robert.delgado@example.com", "(212) 555-0164", "Ana Delgado", ITIN,
     EIN, "Hudson Ridge Logistics LLC", "Mark Feldman"],
)

DOCS["04_eu_invoice_dispute.txt"] = (
    f"""Subject: Invoice 2026-118 paid twice

Dear accounts team,

Our client Klaus Hoffmann (Hoffmann Maschinenbau GmbH, USt-IdNr DE{digits(9)}) paid invoice
2026-118 twice. Please refund the second payment of EUR 4,250.00 to:

IBAN {IBAN_DE}
Account holder: Klaus Hoffmann
Email: k.hoffmann@example.de

Kind regards,
Sabine Weber
""",
    ["Klaus Hoffmann", "Hoffmann Maschinenbau GmbH", IBAN_DE, "k.hoffmann@example.de",
     "Sabine Weber"],
)

DOCS["05_ua_contract_request.txt"] = (
    f"""Доброго дня!

Прошу підготувати договір про надання бухгалтерських послуг.

Замовник: ТОВ «Сонячна Долина», код ЄДРПОУ {edrpou}.
Директор: Коваленко Олена Петрівна, РНОКПП {ipn}.
Рахунок: {IBAN_UA}
Телефон: +380 67 555 0143, пошта olena.kovalenko@example.ua

Дякую,
Олена Коваленко
""",
    ["Сонячна Долина", edrpou, "Коваленко Олена Петрівна", ipn, IBAN_UA, "+380 67 555 0143",
     "olena.kovalenko@example.ua", "Олена Коваленко"],
)

# The VAT number is random above; record it as a label too.
_vat = DOCS["04_eu_invoice_dispute.txt"][0].split("USt-IdNr ")[1].split(")")[0]
DOCS["04_eu_invoice_dispute.txt"][1].append(_vat)


def main() -> None:
    inbox = HERE / "inbox"
    inbox.mkdir(exist_ok=True)
    labels = {}
    for name, (text, values) in DOCS.items():
        for val in values:
            assert val in text, (name, val)
        (inbox / name).write_text(text, encoding="utf-8")
        labels[name] = values
    (HERE / "labels.json").write_text(json.dumps(labels, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(DOCS)} documents, {sum(len(x) for x in labels.values())} labelled values")


if __name__ == "__main__":
    main()
