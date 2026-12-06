"""PPTP control connection and MPPE key negotiation."""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid pptp control message"
STAGES = ("control", "call", "keys", "negotiate", "session")
TYPES = (1, 2, 7, 8, 12, 15)
BEARERS = (1, 2, 3)
FRAMING = (1, 2, 3)
KEY_BITS = (40, 56, 128)
BITS = {40: 1, 56: 2, 128: 4}
START_KEYS = ("protocol_version", "framing", "bearer", "max_channels", "firmware", "hostname", "vendor")
CALL_KEYS = ("call_id", "call_serial", "min_bps", "max_bps", "bearer", "phone", "subaddress", "mppe")
MPPE_KEYS = ("policy", "key_bits", "stateless")
COOKIE = re.compile(r"^[0-9a-f]{16}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
HEX16 = re.compile(r"^[0-9a-f]{16}$")
PHONE = re.compile(r"^[0-9*#]{1,32}$")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _text(value, pattern):
    if not isinstance(value, str) or pattern.match(value) is None:
        _fail()
    return value


def _text_max(value, limit):
    if not isinstance(value, str) or len(value) > limit:
        _fail()
    return value


def profile():
    """Report control message vocabulary, MPPE bits and bearer budgets."""
    return {
        "stages": list(STAGES),
        "types": list(TYPES),
        "bearers": list(BEARERS),
        "framing": list(FRAMING),
        "key_bits": list(KEY_BITS),
        "bits": dict(BITS),
        "max_length": 1024,
    }


def _start(payload):
    _mapping(payload, START_KEYS)
    if payload["protocol_version"] != 1:
        _fail()
    framing = _int(payload["framing"], 1, 3)
    bearer = _int(payload["bearer"], 1, 3)
    channels = _int(payload["max_channels"], 1, 255)
    firmware = _int(payload["firmware"], 1, 65535)
    hostname = _text_max(payload["hostname"], 64)
    vendor = _text_max(payload["vendor"], 64)
    return {
        "protocol_version": 1,
        "framing": framing,
        "bearer": bearer,
        "max_channels": channels,
        "firmware": firmware,
        "hostname": hostname,
        "vendor": vendor,
    }


def _call(payload):
    _mapping(payload, CALL_KEYS)
    call_id = _int(payload["call_id"], 1, 65535)
    serial = _int(payload["call_serial"], 0, 2 ** 32 - 1)
    low = _int(payload["min_bps"], 2400, 2 ** 32 - 1)
    high = _int(payload["max_bps"], 2400, 2 ** 32 - 1)
    if high < low:
        _fail()
    bearer = _int(payload["bearer"], 1, 3)
    phone = _text(payload["phone"], PHONE)
    subaddress = _text_max(payload["subaddress"], 64)
    mppe = _mapping(payload["mppe"], MPPE_KEYS)
    policy = _int(mppe["policy"], 0, 3)
    key_bits = mppe["key_bits"]
    if key_bits not in KEY_BITS:
        _fail()
    stateless = mppe["stateless"]
    if not isinstance(stateless, bool):
        _fail()
    return {
        "call_id": call_id,
        "call_serial": serial,
        "min_bps": low,
        "max_bps": high,
        "bearer": bearer,
        "phone": phone,
        "subaddress": subaddress,
        "mppe": {"policy": policy, "key_bits": key_bits, "stateless": stateless},
    }


def decode_control(message):
    """Validate one control connection message and normalize its payload."""
    _mapping(message, ("type", "length", "cookie", "payload"))
    kind = message["type"]
    if kind not in TYPES:
        _fail()
    length = _int(message["length"], 1, 1024)
    cookie = _text(message["cookie"], COOKIE)
    payload = message["payload"]
    if not isinstance(payload, dict):
        _fail()
    if kind in (1, 2):
        body = {"kind": "start", "start": _start(payload)}
    elif kind in (7, 8):
        body = {"kind": "call", "call": _call(payload)}
    else:
        if payload:
            _fail()
        body = {"kind": "plain", "plain": {}}
    return {
        "state": "decoded",
        "stage": "control",
        "stages": [STAGES[0]],
        "control": {"type": kind, "length": length, "cookie": cookie, "body": body},
    }


def _rejected(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "key": None,
        "key_bits": 0,
        "audit": [],
    }


def bind_call(decoded, active):
    """Bind an outgoing call number that is not already in use."""
    if decoded.get("state") != "decoded":
        return decoded
    if not isinstance(active, dict):
        _fail()
    control = decoded["control"]
    if control["type"] != 7 or control["body"]["kind"] != "call":
        return _rejected("call", "not_call")
    call_id = control["body"]["call"]["call_id"]
    if call_id in active:
        return _rejected("call", "call_conflict")
    return {
        "state": "bound",
        "stage": "call",
        "stages": list(STAGES[:2]),
        "control": control,
        "call_id": call_id,
        "active": sorted(active),
        "key": None,
        "key_bits": 0,
        "audit": [],
    }


def derive_keys(bound, secret):
    """Derive the MPPE session key for the negotiated key length."""
    if bound.get("state") != "bound":
        return bound
    _mapping(secret, ("nt_hash", "challenge", "salt"))
    nt_hash = _text(secret["nt_hash"], HEX32)
    challenge = _text(secret["challenge"], HEX16)
    salt = _text(secret["salt"], HEX16)
    mppe = bound["control"]["body"]["call"]["mppe"]
    bits = mppe["key_bits"]
    digest = hashlib.sha256(
        "|".join([nt_hash, challenge, salt, str(bits)]).encode("utf-8")
    ).hexdigest()
    key = digest[: bits // 4]
    return {
        "state": "derived",
        "stage": "keys",
        "stages": list(STAGES[:3]),
        "control": bound["control"],
        "call_id": bound["call_id"],
        "key": key,
        "key_bits": bits,
        "stateless": mppe["stateless"],
        "audit": [],
    }


def negotiate(derived, policy):
    """Check the offered MPPE bitmask against the acceptance policy."""
    if derived.get("state") != "derived":
        return derived
    _mapping(policy, ("allowed_bits", "require_stateless", "min_bits"))
    allowed = _int(policy["allowed_bits"], 0, 31)
    require = policy["require_stateless"]
    if not isinstance(require, bool):
        _fail()
    minimum = policy["min_bits"]
    if minimum not in KEY_BITS:
        _fail()
    bits = derived["key_bits"]
    if bits < minimum:
        return _rejected("negotiate", "bits_too_weak")
    if not allowed & BITS[bits]:
        return _rejected("negotiate", "bits_not_allowed")
    if require and not derived["stateless"]:
        return _rejected("negotiate", "stateless_required")
    return {
        "state": "negotiated",
        "stage": "negotiate",
        "stages": list(STAGES[:4]),
        "control": derived["control"],
        "call_id": derived["call_id"],
        "key": derived["key"],
        "key_bits": bits,
        "stateless": derived["stateless"],
        "audit": [],
    }


def finalize_session(negotiated):
    """Emit the established session record and its audit entry."""
    if negotiated.get("state") != "negotiated":
        return negotiated
    return {
        "state": "established",
        "stage": "session",
        "stages": list(STAGES),
        "call_id": negotiated["call_id"],
        "key_bits": negotiated["key_bits"],
        "key": negotiated["key"],
        "stateless": negotiated["stateless"],
        "audit": [
            {
                "call_id": negotiated["call_id"],
                "key_bits": negotiated["key_bits"],
                "key": negotiated["key"],
                "stateless": negotiated["stateless"],
            }
        ],
    }


def start_session(message, active, secret, policy):
    """Drive control, call, keys, negotiate and session with rollback."""
    try:
        decoded = decode_control(message)
    except (ValueError, TypeError, KeyError):
        return _rejected("control", "malformed_message")
    try:
        bound = bind_call(decoded, active)
    except (ValueError, TypeError, KeyError):
        return _rejected("call", "malformed_state")
    if bound["state"] != "bound":
        return bound
    try:
        derived = derive_keys(bound, secret)
    except (ValueError, TypeError, KeyError):
        return _rejected("keys", "malformed_secret")
    if derived["state"] != "derived":
        return derived
    try:
        negotiated = negotiate(derived, policy)
    except (ValueError, TypeError, KeyError):
        return _rejected("negotiate", "malformed_policy")
    if negotiated["state"] != "negotiated":
        return negotiated
    return finalize_session(negotiated)