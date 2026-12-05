"""Public smoke tests for PFCP usage reporting rules."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from pfcp import (
    MAX_VOLUME,
    canon_measures,
    evaluate,
    parse_rule,
    quota_remaining,
    rule_mac,
    urr_step,
    usage_step,
    verify_mac,
)

SECRET = "pfcp-shared-secret-01"
BASE = {
    "id": 7,
    "measures": ("vol", "evnt"),
    "volume": 2048000,
    "time_quota": 300,
    "threshold": 50,
    "trigger": "quota",
    "action": "report",
}


def build(**over):
    data = dict(BASE)
    data.update(over)
    raw = "|".join(
        (
            str(data["id"]),
            ",".join(data["measures"]),
            str(data["volume"]),
            str(data["time_quota"]),
            str(data["threshold"]),
            data["trigger"],
            data["action"],
        )
    )
    auth = hmac.new(SECRET.encode("utf-8"), raw.encode("utf-8"),
                    hashlib.sha256).hexdigest()
    return raw + "|" + auth, auth


def rule_text(**over):
    return build(**over)[0]


def ctx(auth, **extra):
    base = {
        "state": "idle",
        "event": "activate",
        "secret": SECRET,
        "used": 1024,
        "trigger": "quota",
        "auth": auth,
    }
    base.update(extra)
    return base


def test_rule_surface() -> None:
    text, auth = build()
    rule = parse_rule(text)
    assert rule["id"] == 7
    assert rule["measures"] == ("vol", "evnt")
    assert (rule["volume"], rule["time_quota"]) == (2048000, 300)
    assert (rule["threshold"], rule["trigger"], rule["action"]) == (50, "quota",
                                                                   "report")
    assert rule["auth"] == auth
    assert parse_rule(build(trigger="QUOTA")[0])["trigger"] == "quota"
    for bad in (
        build(id=0)[0],
        build(id="0007")[0],
        build(volume=1025)[0],
        build(volume=2049)[0],
        build(time_quota=301)[0],
        build(threshold=0)[0],
        build(threshold=100)[0],
        build(trigger="always")[0],
        build(action="drop")[0],
        build(measures="evnt")[0],
        build(measures=("vol",), volume=0)[0],
        build()[0] + "|extra",
        "",
    ):
        with pytest.raises(ValueError):
            parse_rule(bad)


def test_measured_set_canonical_order() -> None:
    assert canon_measures("evnt,vol") == ("vol", "evnt")
    assert canon_measures("evnt,time,vol") == ("vol", "time", "evnt")
    assert canon_measures("time") == ("time",)
    for bad in ("", "vol,", ",vol", "vol,vol", "bytes", "vol,time,evnt,vol"):
        with pytest.raises(ValueError):
            canon_measures(bad)


def test_quota_arithmetic() -> None:
    text, _ = build()
    rule = parse_rule(text)
    assert quota_remaining(rule, 0) == 2048000
    assert quota_remaining(rule, 1024) == 2046976
    assert quota_remaining(rule, 2048000) == 0
    assert quota_remaining(rule, 3000000) == 0
    assert usage_step(0, 2048000, 1024) == 1024
    assert usage_step(2047000, 2048000, 5000) == 2048000
    assert usage_step(3000000, 2048000, 0) == 2048000
    assert usage_step(9000, 2048000, 0) == 9000
    for bad in ((True, 2048000, 1), (-1, 2048000, 1), (0, 2048000, -1),
                (0, MAX_VOLUME + 1, 1), (0, "2048000", 1)):
        with pytest.raises(ValueError):
            usage_step(*bad)
    with pytest.raises(ValueError):
        quota_remaining(rule, MAX_VOLUME + 1)
    with pytest.raises(ValueError):
        quota_remaining({"volume": -1}, 0)


def test_mac_covers_whole_rule() -> None:
    text, auth = build()
    rule = parse_rule(text)
    assert rule_mac(rule, SECRET) == auth
    assert verify_mac(rule, SECRET) is True
    assert verify_mac(dict(rule, auth=auth.upper()), SECRET) is True
    assert verify_mac(dict(rule, trigger="periodic"), SECRET) is False
    assert verify_mac(dict(rule, action="hold"), SECRET) is False
    assert verify_mac(dict(rule, volume=2056192), SECRET) is False
    assert verify_mac(dict(rule, measures=("vol",)), SECRET) is False
    assert verify_mac(dict(rule, auth=auth[:32] + "f" * 32), SECRET) is False
    assert verify_mac(dict(rule, auth=auth[:32]), SECRET) is False
    with pytest.raises(ValueError):
        rule_mac(rule, "short")


def test_ladder_and_pipeline() -> None:
    assert urr_step("idle", "activate") == "active"
    assert urr_step("active", "report") == "reported"
    assert urr_step("active", "hold") == "held"
    assert urr_step("held", "resume") == "active"
    assert urr_step("held", "close") == "closed"
    assert urr_step("reported", "activate") == "active"
    assert urr_step("reported", "close") == "closed"
    assert urr_step("active", "close") == "closed"
    for event in ("activate", "report", "hold", "resume", "close"):
        with pytest.raises(ValueError):
            urr_step("closed", event)
    with pytest.raises(ValueError):
        urr_step("idle", "report")
    text, auth = build()
    out = evaluate(text, ctx(auth))
    assert out["verdict"] == "allow"
    assert out["stage"] == "settle"
    assert (out["state"], out["remaining"]) == ("active", 2046976)
    assert out["measures"] == ("vol", "evnt")
    assert out["auth_ok"] is True
    assert evaluate(text, ctx(auth, trigger="periodic"))["reason"] == \
        "trigger_mismatch"
    assert evaluate(text, ctx(auth, used=2048000))["reason"] == \
        "quota_exceeded"
    assert evaluate(text, ctx("0" * 64))["reason"] == "bad_mac"
    assert evaluate(text, ctx(auth, state="active", event="resume"))["reason"] \
        == "event_mismatch"