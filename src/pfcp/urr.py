"""PFCP usage reporting rules for the 5G session management function.

A rule is one pipe separated record carrying the rule identifier, the measured
volume set, the volume quota in bytes, the time quota in seconds, the reporting
threshold in percent, the trigger, the action and the authorisation code.  The
measured set is rendered in the fixed order volume, time, event whatever the
spelling order in the record.  The authorisation code is HMAC-SHA256 over the
canonical rule text before the code.

``evaluate`` walks parse, trigger, quota, mac, state, transition and settle.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
ORDER = ("vol", "time", "evnt")
TRIGGERS = ("periodic", "threshold", "quota")
ACTIONS = ("report", "hold")
STATES = ("idle", "active", "reported", "held", "closed")
EVENTS = ("activate", "report", "hold", "resume", "close")
TERMINAL = ("closed",)
MIN_ID = 1
MAX_ID = 999999
MAX_VOLUME = 10 ** 9
VOLUME_UNIT = 1024
MAX_TIME = 86400
TIME_UNIT = 60
MIN_THRESHOLD = 1
MAX_THRESHOLD = 99
MIN_SECRET = 16
MAX_SECRET = 64
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("idle", "activate"): "active",
    ("active", "report"): "reported",
    ("active", "hold"): "held",
    ("active", "close"): "closed",
    ("held", "resume"): "active",
    ("held", "close"): "closed",
    ("reported", "activate"): "active",
    ("reported", "close"): "closed",
}
_NEED_STATE = {
    "activate": ("idle", "reported"),
    "report": ("active",),
    "hold": ("active",),
    "resume": ("held",),
    "close": ("active", "held", "reported"),
}
_ERROR = "invalid usage reporting rule"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "id": None,
    "measures": None,
    "trigger": None,
    "remaining": None,
    "used": None,
    "auth_ok": False,
    "state": None,
}


def _number(text, maximum, minimum=0):
    if not isinstance(text, str) or not text.isdigit():
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    value = int(text)
    if not minimum <= value <= maximum:
        raise ValueError(_ERROR)
    return value


def canon_measures(value):
    """Return the measured set in the fixed volume, time, event order."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    items = [item.strip() for item in value.split(",")]
    if not items or any(not item for item in items):
        raise ValueError(_ERROR)
    for item in items:
        if item not in ORDER:
            raise ValueError(_ERROR)
    if len(set(items)) != len(items):
        raise ValueError(_ERROR)
    return tuple(item for item in ORDER if item in items)


def parse_rule(text):
    """Return one checked usage reporting rule."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    parts = [part.strip() for part in text.split("|")]
    if len(parts) != 8 or any(not part for part in parts):
        raise ValueError(_ERROR)
    ident = _number(parts[0], MAX_ID, MIN_ID)
    measures = canon_measures(parts[1])
    volume = _number(parts[2], MAX_VOLUME)
    if volume % VOLUME_UNIT:
        raise ValueError(_ERROR)
    if "vol" in measures and volume == 0:
        raise ValueError(_ERROR)
    if "vol" not in measures and volume:
        raise ValueError(_ERROR)
    time_quota = _number(parts[3], MAX_TIME)
    if time_quota % TIME_UNIT:
        raise ValueError(_ERROR)
    threshold = _number(parts[4], MAX_THRESHOLD)
    if threshold < MIN_THRESHOLD:
        raise ValueError(_ERROR)
    trigger = parts[5].lower()
    if trigger not in TRIGGERS:
        raise ValueError(_ERROR)
    if trigger == "quota" and not volume and not time_quota:
        raise ValueError(_ERROR)
    action = parts[6].lower()
    if action not in ACTIONS:
        raise ValueError(_ERROR)
    auth = parts[7].lower()
    if len(auth) != 64 or set(auth) - _HEX:
        raise ValueError(_ERROR)
    return {
        "id": ident,
        "measures": measures,
        "volume": volume,
        "time_quota": time_quota,
        "threshold": threshold,
        "trigger": trigger,
        "action": action,
        "auth": auth,
    }


def quota_remaining(rule, used):
    """Return the volume quota left for one used byte count, never negative."""
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    if isinstance(used, bool) or not isinstance(used, int):
        raise ValueError(_ERROR)
    if not 0 <= used <= MAX_VOLUME:
        raise ValueError(_ERROR)
    try:
        volume = int(rule["volume"])
    except (KeyError, TypeError, ValueError):
        raise ValueError(_ERROR) from None
    if not 0 <= volume <= MAX_VOLUME:
        raise ValueError(_ERROR)
    return max(0, volume - used)


def usage_step(used, quota, delta):
    """Return the used count after one increment, capped by the quota."""
    for value in (used, quota, delta):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
        if not 0 <= value <= MAX_VOLUME:
            raise ValueError(_ERROR)
    return min(quota, used + delta)


def rule_mac(rule, secret):
    """Return the HMAC-SHA256 hex over the canonical rule text."""
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    try:
        raw = "|".join(
            (
                str(int(rule["id"])),
                ",".join(str(item) for item in tuple(rule["measures"])),
                str(int(rule["volume"])),
                str(int(rule["time_quota"])),
                str(int(rule["threshold"])),
                str(rule["trigger"]),
                str(rule["action"]),
            )
        ).encode("utf-8")
    except (KeyError, TypeError, ValueError):
        raise ValueError(_ERROR) from None
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_mac(rule, secret):
    """Return True only when the whole authorisation code matches."""
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    given = str(rule["auth"]).strip().lower()
    if len(given) != 64 or set(given) - _HEX:
        return False
    return hmac.compare_digest(given, rule_mac(rule, secret))


def urr_step(state, event):
    """Return the successor reporting state; closed is final."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic reporting verdict."""
    result = dict(_EMPTY)
    try:
        rule = parse_rule(text)
        state = ctx["state"]
        event = ctx["event"]
        secret = ctx["secret"]
        used = ctx["used"]
        trigger = ctx["trigger"]
        auth = str(ctx["auth"]).strip().lower()
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    if isinstance(used, bool) or not isinstance(used, int):
        return result
    if not 0 <= used <= MAX_VOLUME:
        return result
    result["id"] = rule["id"]
    result["measures"] = rule["measures"]
    result["trigger"] = rule["trigger"]
    result["state"] = state
    result["used"] = used
    result["stage"] = "trigger"
    result["reason"] = "trigger_mismatch"
    if trigger != rule["trigger"]:
        return result
    result["stage"] = "quota"
    result["reason"] = "quota_exceeded"
    if "vol" in rule["measures"]:
        result["remaining"] = quota_remaining(rule, used)
        if result["remaining"] <= 0:
            return result
    result["stage"] = "mac"
    result["reason"] = "bad_mac"
    if len(auth) != 64 or set(auth) - _HEX:
        return result
    try:
        signed = verify_mac(dict(rule, auth=auth), secret)
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        return result
    result["auth_ok"] = True
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = urr_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "ORDER",
    "TRIGGERS",
    "ACTIONS",
    "STATES",
    "EVENTS",
    "MAX_VOLUME",
    "VOLUME_UNIT",
    "MAX_TIME",
    "TIME_UNIT",
    "MIN_SECRET",
    "MAX_SECRET",
    "canon_measures",
    "parse_rule",
    "quota_remaining",
    "usage_step",
    "rule_mac",
    "verify_mac",
    "urr_step",
    "evaluate",
]