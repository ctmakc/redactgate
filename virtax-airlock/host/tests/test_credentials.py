import pytest
from stand import Stand

from airlock_host.credentials import Credentials

# Put together here, so that no scanner takes this file for a leak.
KEYS = [
    ("API_KEY", "sk-" + "ant-api03-" + "aB3" * 12),
    ("API_KEY", "gh" + "p_" + "a1B2" * 9),
    ("API_KEY", "AK" + "IA" + "Z7Q2" * 4),
    ("PRIVATE_KEY", "-----BEGIN PRIVATE " + "KEY-----\n" + "MIIB" * 20 + "\n-----END PRIVATE " + "KEY-----"),
]


@pytest.mark.parametrize(("kind", "key"), KEYS)
def test_keys_are_found_by_their_form(kind, key):
    assert [(s.entity_type, s.text) for s in Credentials().detect(f"it is {key} .")] == [(kind, key)]


def test_secrets_are_found_by_their_name_and_words_are_left():
    found = Credentials().detect("DB_PASSWORD=tr0ub4dor3\npostgres://app:s3cretpass@db/x\ntoken: required\npassword=changeme")
    assert [s.text for s in found] == ["s3cretpass", "tr0ub4dor3"]


@pytest.mark.parametrize(("kind", "key"), KEYS)
async def test_keys_do_not_reach_the_upstream(tmp_path, kind, key):
    stand = Stand(tmp_path)
    answer = await stand.ask(f"use {key} please")
    assert key not in str(stand.upstream.got) and f"[[{kind}_" in str(stand.upstream.got)
    assert answer.json()["choices"][0]["message"]["content"] == f"use {key} please"
