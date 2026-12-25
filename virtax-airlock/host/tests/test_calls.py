"""What reaches the upstream, and what comes back."""

import json

import pytest
from stand import EMAIL, SIN, Stand


@pytest.fixture
def stand(tmp_path):
    return Stand(tmp_path)


async def test_the_upstream_sees_placeholders_and_the_machine_its_own_values(stand):
    answer = await stand.ask(f"My SIN is {SIN}, write to {EMAIL}.")
    assert answer.status_code == 200
    sent = json.dumps(stand.upstream.got)
    assert SIN not in sent and EMAIL not in sent and "[[SIN_" in sent
    assert answer.json()["choices"][0]["message"]["content"] == f"My SIN is {SIN}, write to {EMAIL}."
    assert answer.headers["x-airlock-replaced"] == "2"


async def test_the_key_is_put_in_by_the_host_and_the_machines_own_is_not_passed_on(stand):
    async with stand.client() as client:
        body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
        await client.post("/v1/chat/completions", json=body, headers={"authorization": "Bearer from-the-machine"})
    assert stand.upstream.headers[0]["authorization"] == "Bearer sk-upstream-secret"


async def test_tool_arguments_are_read_as_json_and_come_back_as_json(stand):
    call = {"id": "call_1", "type": "function", "function": {"name": "send", "arguments": json.dumps({"to": EMAIL})}}
    stand.upstream.reply = lambda body: {
        "role": "assistant", "content": None, "tool_calls": body["messages"][1]["tool_calls"],
    }  # fmt: skip
    async with stand.client() as client:
        answer = await client.post(
            "/v1/chat/completions",
            json={
                "model": "m",
                "messages": [
                    {"role": "user", "content": "send it"},
                    {"role": "assistant", "content": None, "tool_calls": [call]},
                    {"role": "tool", "tool_call_id": "call_1", "content": f"sent to {EMAIL}"},
                ],
            },
        )
    assert EMAIL not in json.dumps(stand.upstream.got)
    back = answer.json()["choices"][0]["message"]["tool_calls"][0]
    assert back["id"] == "call_1" and json.loads(back["function"]["arguments"]) == {"to": EMAIL}


async def test_a_number_that_is_a_sin_is_replaced_in_tool_arguments(stand):
    arguments = json.dumps({"sin": "130692544", "n": 3})
    call = {"id": "call_1", "type": "function", "function": {"name": "f", "arguments": arguments}}
    answer = await stand.ask("ok", tools=[{"type": "function", "function": {"name": "f", "description": f"SIN {SIN}"}}])
    assert answer.status_code == 200
    async with stand.client() as client:
        messages = [{"role": "user", "content": f"SIN {SIN}"}, {"role": "assistant", "content": None, "tool_calls": [call]}]
        await client.post("/v1/chat/completions", json={"model": "m", "messages": messages})
    assert SIN not in json.dumps(stand.upstream.got)
    sent = json.loads(stand.upstream.got[1]["messages"][1]["tool_calls"][0]["function"]["arguments"])
    assert sent["n"] == 3


async def test_a_value_seen_late_is_replaced_where_it_stood_early(stand):
    async with stand.client() as client:
        messages = [
            {"role": "user", "content": "Ask Maria Kowalska about it"},
            {"role": "user", "content": "Client: Maria Kowalska"},
        ]
        await client.post("/v1/chat/completions", json={"model": "m", "messages": messages})
    assert "Kowalska" not in json.dumps(stand.upstream.got)


async def test_a_stream_cut_anywhere_comes_back_whole(stand):
    await stand.ask(f"SIN {SIN}")
    holder = stand.upstream.got[0]["messages"][0]["content"].split(" ", 1)[1]
    text = f"It is {holder}."
    for size in (1, 3, 7):
        pieces = [text[i : i + size] for i in range(0, len(text), size)]
        stand.upstream.chunks = [
            {"id": "c", "choices": [{"index": 0, "delta": {"content": p}, "finish_reason": None}]} for p in pieces
        ] + [{"id": "c", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]
        answer = await stand.ask("again", stream=True)
        events = [line[6:] for line in answer.text.splitlines() if line.startswith("data: ")]
        assert events[-1] == "[DONE]"
        got = "".join(json.loads(e)["choices"][0]["delta"].get("content") or "" for e in events[:-1])
        assert got == f"It is {SIN}."


@pytest.mark.parametrize(
    "more",
    [
        {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:x"}}]}]},
        {"messages": [{"role": "user", "content": "x", "audio": {"id": "1"}}]},
        {"messages": [{"role": "wizard", "content": "x"}]},
        {"messages": []},
        {"prediction": {"type": "content", "content": SIN}},
        {"temperature": f"SIN {SIN}"},
        {"reasoning_effort": SIN},
    ],
)
async def test_what_can_not_be_read_is_not_passed_on(stand, more):
    answer = await stand.ask("x", **more)
    assert answer.status_code == 422 and answer.json()["error"]["code"] == "unreadable"
    assert stand.upstream.got == []


async def test_fields_that_name_the_user_are_dropped(stand):
    await stand.ask("x", user=EMAIL, metadata={"who": EMAIL})
    assert set(stand.upstream.got[0]) == {"model", "messages"}


async def test_blocked_types_and_models(tmp_path):
    stand = Stand(tmp_path, policies={"default": {"block": ["SIN"], "models": ["m"]}})
    answer = await stand.ask(f"SIN {SIN}")
    assert answer.status_code == 422 and answer.json()["error"]["code"] == "blocked"
    assert (await stand.ask("x", model="other")).json()["error"]["code"] == "model_not_allowed"
    assert (await stand.ask("x")).status_code == 200
    assert len(stand.upstream.got) == 1


async def test_an_upstreams_error_does_not_come_through_with_its_text(stand):
    stand.upstream.status = 400
    answer = await stand.ask(f"SIN {SIN}")
    assert answer.status_code == 502 and "SIN" not in answer.text


async def test_two_machines_do_not_share_placeholders(stand):
    from stand import machine

    stand.worker.add("10.64.0.2", machine("mch_2"))
    await stand.ask(f"SIN {SIN}")
    holder = stand.upstream.got[0]["messages"][0]["content"].split(" ", 1)[1]
    answer = await stand.ask(holder, address="10.64.0.2")
    assert SIN not in answer.text


async def test_the_ledger_has_no_values_and_a_changed_line_is_found(stand):
    await stand.ask(f"SIN {SIN}")
    await stand.ask("x")
    text = stand.ledger_path.read_text()
    assert SIN not in text and '"replaced":{"SIN":1}' in text
    async with stand.client() as client:
        assert (await client.get("/operator/ledger")).status_code == 401
        operator = {"authorization": "Bearer operator"}
        assert (await client.get("/operator/ledger", headers=operator)).json()["broken_at"] is None
        stand.ledger_path.write_text(text.replace('"SIN":1', '"SIN":0'))
        assert (await client.get("/operator/ledger", headers=operator)).json()["broken_at"] == 1


async def test_a_body_too_large_is_refused(tmp_path):
    stand = Stand(tmp_path, max_body=1000)
    assert (await stand.ask("x" * 2000)).status_code == 413
