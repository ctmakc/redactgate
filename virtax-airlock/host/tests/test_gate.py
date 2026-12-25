"""Who is let through: closed nets, guest services, forks."""

import time
from dataclasses import replace

import pytest
from stand import Stand, machine


@pytest.fixture
def stand(tmp_path):
    loose, strict = {"forks": "any", "closed_egress": False}, {"forks": "none"}
    return Stand(tmp_path, policies={"default": {}, "loose": loose, "strict": strict})


async def refused(stand, address):
    answer = await stand.ask("hi", address=address)
    return answer.json()["error"]["code"] if answer.status_code == 403 else None


async def test_an_address_of_no_machine_is_refused(stand):
    assert await refused(stand, "10.64.0.99") == "unknown_caller"


async def test_a_machine_with_another_way_out_is_refused(stand):
    stand.worker.add("10.64.0.2", machine("mch_2", open_nets=("eth0",)))
    assert await refused(stand, "10.64.0.2") == "open_egress"
    stand.worker.add("10.64.0.2", machine("mch_2", open_nets=("eth0",), labels={"airlock.policy": "loose"}))
    assert await refused(stand, "10.64.0.2") is None


async def test_a_label_that_names_no_policy_is_refused(stand):
    stand.worker.add("10.64.0.2", machine("mch_2", labels={"airlock.policy": "typo"}))
    assert await refused(stand, "10.64.0.2") == "unknown_policy"


async def test_a_machine_without_the_guest_service_or_with_a_silent_one_is_refused(stand):
    stand.worker.add("10.64.0.2", machine("mch_2", services=frozenset()))
    assert await refused(stand, "10.64.0.2") == "no_guest_service"
    stand.worker.at["10.64.0.3"] = machine("mch_3")
    assert await refused(stand, "10.64.0.3") == "guest_silent"


async def test_a_fork_of_a_clean_point_is_let_through(stand):
    stand.fork("10.64.0.2", "mch_2", parent="mch_1", receipt=stand.receipt("mch_1"))
    assert await refused(stand, "10.64.0.2") is None


async def test_forks_that_are_not_clean_are_quarantined(stand):
    receipts = {
        "none": "",
        "made up": "x.y",
        "another machine's": stand.receipt("mch_9"),
        "values left": stand.receipt("mch_1", left=2),
    }
    for number, (_, receipt) in enumerate(receipts.items(), start=2):
        stand.fork(f"10.64.0.{number}", f"mch_{number}", parent="mch_1", receipt=receipt)
        assert await refused(stand, f"10.64.0.{number}") == "quarantined"


async def test_a_fork_whose_service_does_not_say_so_is_told_by_its_kernels_age(stand):
    stand.fork("10.64.0.2", "mch_2")
    assert await refused(stand, "10.64.0.2") == "quarantined"


async def test_a_fork_that_still_says_it_is_its_parent_waits(stand):
    stand.fork("10.64.0.2", "mch_2", machine="mch_1")
    assert await refused(stand, "10.64.0.2") == "guest_silent"
    stand.fork("10.64.0.2", "mch_2", parent="mch_1", receipt=stand.receipt("mch_1"))
    assert await refused(stand, "10.64.0.2") is None


async def test_the_policy_decides_about_forks(stand):
    for number, (label, code) in enumerate({"loose": None, "strict": "fork"}.items(), start=2):
        stand.fork(f"10.64.0.{number}", f"mch_{number}", parent="mch_1")
        at = f"10.64.0.{number}"
        stand.worker.at[at] = replace(stand.worker.at[at], labels={"airlock.policy": label})
        assert await refused(stand, at) == code


async def test_the_operator_can_release_a_fork(stand):
    stand.fork("10.64.0.2", "mch_2", parent="mch_1")
    assert await refused(stand, "10.64.0.2") == "quarantined"
    async with stand.client() as client:
        assert (await client.post("/operator/release/mch_2")).status_code == 401
        await client.post("/operator/release/mch_2", headers={"authorization": "Bearer operator"})
    assert await refused(stand, "10.64.0.2") is None


async def test_the_answer_is_asked_for_once(stand):
    await stand.ask("a")
    await stand.ask("b")
    assert stand.worker.asked == 1


async def test_whoami_says_why(stand):
    stand.fork("10.64.0.2", "mch_2", parent="mch_1")
    async with stand.client("10.64.0.2") as client:
        said = (await client.get("/airlock/whoami")).json()
    assert said["machine"] == "mch_2" and said["refused"]["code"] == "quarantined"


async def test_a_machine_just_made_did_boot_for_itself(stand):
    stand.worker.add("10.64.0.2", replace(machine("mch_2"), made=time.time() + 0.2), uptime=0.6)
    assert await refused(stand, "10.64.0.2") is None
