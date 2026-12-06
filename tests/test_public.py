"""Public acceptance tests for the PPTP and MPPE exercise."""

from __future__ import annotations

import pytest

from pptpmppe import (
    STAGES,
    bind_call,
    decode_control,
    derive_keys,
    finalize_session,
    negotiate,
    profile,
    start_session,
)

COOKIE = "0" * 16
SECRET = {"nt_hash": "a" * 32, "challenge": "b" * 16, "salt": "c" * 16}
POLICY = {"allowed_bits": 7, "require_stateless": True, "min_bits": 40}


def start_payload(**over):
    payload = {
        "protocol_version": 1,
        "framing": 1,
        "bearer": 1,
        "max_channels": 5,
        "firmware": 128,
        "hostname": "ras-1",
        "vendor": "example",
    }
    payload.update(over)
    return payload


def call_payload(**over):
    payload = {
        "call_id": 10,
        "call_serial": 7,
        "min_bps": 2400,
        "max_bps": 64000,
        "bearer": 1,
        "phone": "5551234",
        "subaddress": "",
        "mppe": {"policy": 1, "key_bits": 128, "stateless": True},
    }
    payload.update(over)
    return payload


def message(kind=1, payload=None, length=64, cookie=COOKIE):
    return {
        "type": kind,
        "length": length,
        "cookie": cookie,
        "payload": start_payload() if payload is None else payload,
    }


def bound_call(**over):
    decoded = decode_control(message(kind=7, payload=call_payload(**over)))
    return bind_call(decoded, {})


def test_vocabulary_and_message_types():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["types"] == [1, 2, 7, 8, 12, 15]
    assert front["key_bits"] == [40, 56, 128]
    assert decode_control(message())["state"] == "decoded"
    assert decode_control(message(kind=12, payload={}))["state"] == "decoded"

    with pytest.raises(ValueError):
        decode_control(message(kind=3))
    with pytest.raises(ValueError):
        decode_control(message(kind=12, payload=start_payload()))


def test_length_and_cookie_bounds():
    with pytest.raises(ValueError):
        decode_control(message(length=65535))
    with pytest.raises(ValueError):
        decode_control(message(length=0))
    with pytest.raises(ValueError):
        decode_control(message(cookie="0" * 14))
    with pytest.raises(ValueError):
        decode_control(message(cookie="A" * 16))
    assert decode_control(message(length=1024))["state"] == "decoded"


def test_phone_digits_only():
    with pytest.raises(ValueError):
        decode_control(message(kind=7, payload=call_payload(phone="abc")))
    with pytest.raises(ValueError):
        decode_control(message(kind=7, payload=call_payload(phone="")))
    with pytest.raises(ValueError):
        decode_control(message(kind=7, payload=call_payload(phone="1" * 33)))
    assert decode_control(message(kind=7, payload=call_payload(phone="*#21")))["state"] == "decoded"


def test_call_number_must_be_free():
    decoded = decode_control(message(kind=7, payload=call_payload()))
    assert bind_call(decoded, {})["state"] == "bound"
    busy = bind_call(decoded, {10: {"call_id": 10}})
    assert busy["state"] == "rejected" and busy["stage"] == "call"
    assert busy["reason"] == "call_conflict" and busy["stages"] == ["control", "call"]
    assert busy["audit"] == []

    wrong = bind_call(decode_control(message()), {})
    assert wrong["reason"] == "not_call"


def test_key_length_follows_bits():
    small = derive_keys(bound_call(mppe={"policy": 1, "key_bits": 40, "stateless": True}), SECRET)
    assert small["state"] == "derived" and small["key_bits"] == 40
    assert len(small["key"]) == 10
    assert small["key"] == small["key"].lower()

    large = derive_keys(bound_call(), SECRET)
    assert len(large["key"]) == 32
    assert large["key"] != small["key"]
    assert finalize_session(negotiate(large, POLICY))["state"] == "established"