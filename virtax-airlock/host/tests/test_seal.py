"""The seal: its key, its fingerprints and its receipt."""

import pytest
from stand import EMAIL, SIN, Stand

from airlock_host.watch import print_of, watch_list


@pytest.fixture
def stand(tmp_path):
    return Stand(tmp_path)


async def test_what_was_sent_to_a_model_is_watched_for(stand):
    await stand.ask(f"SIN {SIN}")
    async with stand.client() as client:
        begun = (await client.post("/airlock/seal")).json()
    salt = bytes.fromhex(begun["salt"])
    assert print_of(SIN.encode(), salt) in begun["watch"]
    assert print_of(begun["key"].encode(), salt) in begun["watch"], "the key itself is looked for"
    assert SIN not in str(begun)


async def test_a_file_is_inspected_under_the_same_salt(stand):
    async with stand.client() as client:
        begun = (await client.post("/airlock/seal")).json()
        found = (await client.post(f"/airlock/seal/{begun['seal']}/inspect", content=f"write to {EMAIL}")).json()
    assert print_of(EMAIL.encode(), bytes.fromhex(begun["salt"])) in found["watch"]
    assert found["found"] == {"EMAIL": 1}


async def test_the_key_is_given_to_its_machine_and_only_after_the_capture(stand):
    from stand import machine

    stand.worker.add("10.64.0.2", machine("mch_2"))
    async with stand.client() as client, stand.client("10.64.0.2") as other:
        begun = (await client.post("/airlock/seal")).json()
        ask = {"machine": "mch_1", "seal": begun["seal"]}

        stand.captures.under_way = {"mch_1"}
        assert (await client.post("/airlock/unseal", json=ask)).status_code == 409
        stand.captures.under_way = set()
        stand.captures.broken = True
        assert (await client.post("/airlock/unseal", json=ask)).status_code == 503
        stand.captures.broken = False

        no = await other.post("/airlock/unseal", json=ask)
        assert no.status_code == 403 and no.json()["error"]["code"] == "not_yours"
        lied = (await other.post("/airlock/unseal", json={**ask, "machine": "mch_2"})).json()
        assert lied["key"] != begun["key"]

        assert (await client.post("/airlock/unseal", json=ask)).json() == {"key": begun["key"]}


async def test_a_machine_that_is_going_to_sleep_gets_no_key(stand):
    from stand import machine

    stand.worker.add("10.64.0.1", machine(running=False))
    async with stand.client() as client:
        seal = (await client.post("/airlock/seal")).json()["seal"]
        assert (await client.post("/airlock/unseal", json={"machine": "mch_1", "seal": seal})).status_code == 409


async def test_the_receipt_says_what_was_reported(stand):
    async with stand.client() as client:
        seal = (await client.post("/airlock/seal")).json()["seal"]
        report = {"files": 1, "bytes": 9, "masked": 2, "too_short": 0, "left": 0, "searched_mb": 1024, "wiped_mb": 64, "ms": 900}
        receipt = (await client.post(f"/airlock/seal/{seal}/finish", json=report)).json()["receipt"]
        claims = stand.keys.read(receipt)
        assert (claims["machine"], claims["seal"], claims["left"]) == ("mch_1", seal, 0)
        assert stand.keys.read(receipt[:-1] + ("0" if receipt[-1] != "0" else "1")) is None
        assert (await client.post(f"/airlock/seal/{seal}/finish", json={"files": 1})).status_code == 400
        assert (await client.post("/airlock/seal/..%2f/finish", json=report)).status_code in (400, 404)


def test_fingerprints_are_the_ones_the_guest_service_makes():
    # guest/src/watch.rs has the same needle, salt and answer.
    assert print_of(b"046 454 286", b"0123456789abcdef") == {
        "len": 11, "prefix": "4624d7fdc9d02734", "hash": "30c1f27d6ecf3a5a1b75c8323fcc5553",
    }  # fmt: skip


def test_values_too_short_to_look_for_are_counted():
    prints, skipped = watch_list(["12345", SIN], b"0" * 16)
    assert skipped == 1 and prints
