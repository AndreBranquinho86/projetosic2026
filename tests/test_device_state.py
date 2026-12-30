"""Signed policy/revocation installation and rollback protection on the device (§7.4, §20)."""

from __future__ import annotations

from datetime import timedelta
import json
import os
import stat

import pytest

from device.constants import MODE_MAINTENANCE, Reason
from device.state_manager import DeviceStateManager, StateError
from gateway.models import SignedBundle as GatewaySignedBundle
from gateway.verifier import verify_signed_bundle as gateway_verify

from _device_testkit import ThrowawayPKI, default_policy_payload, new_id, now_utc

PKI = ThrowawayPKI.create()


def _sm(tmp_path) -> DeviceStateManager:
    return DeviceStateManager(tmp_path / "state", authority_key=PKI.authority_cert.public_key())


def test_policy_install_and_persist(tmp_path) -> None:
    sm = _sm(tmp_path)
    res = sm.apply_bundle(PKI.bundle("policy", 1, default_policy_payload()))
    assert res.accepted and res.reason_code == Reason.BUNDLE_ACCEPTED
    assert sm.policy_version == 1
    mode = stat.S_IMODE(os.stat(sm.path).st_mode)
    assert mode == 0o600
    sm2 = _sm(tmp_path)
    sm2.load()
    assert sm2.policy_version == 1 and len(sm2.policy.rules) == len(default_policy_payload()["rules"])


@pytest.mark.parametrize("kind", ["policy", "revocation"])
def test_rollback_rejected_including_after_restart(tmp_path, kind) -> None:
    payload = default_policy_payload() if kind == "policy" else {"revoked_grant_ids": []}
    sm = _sm(tmp_path)
    assert sm.apply_bundle(PKI.bundle(kind, 3, payload)).accepted
    for v in (1, 2, 3):  # older AND equal versions are rejected
        res = sm.apply_bundle(PKI.bundle(kind, v, payload))
        assert not res.accepted and res.reason_code == Reason.BUNDLE_ROLLBACK_REJECTED
    sm2 = _sm(tmp_path)
    sm2.load()
    res = sm2.apply_bundle(PKI.bundle(kind, 2, payload))
    assert res.reason_code == Reason.BUNDLE_ROLLBACK_REJECTED
    assert sm2.apply_bundle(PKI.bundle(kind, 4, payload)).accepted


def test_bad_signatures_and_formats_rejected(tmp_path) -> None:
    sm = _sm(tmp_path)
    rogue = PKI.issue("rogue")[0]
    assert sm.apply_bundle(PKI.bundle("policy", 1, default_policy_payload(), key=rogue)).reason_code == Reason.BUNDLE_SIGNATURE_INVALID
    b = PKI.bundle("policy", 1, default_policy_payload())
    b["version"] = 99  # bump version without re-signing
    assert sm.apply_bundle(b).reason_code == Reason.BUNDLE_SIGNATURE_INVALID
    assert sm.apply_bundle({"bundle_type": "firmware"}).reason_code == Reason.BUNDLE_TYPE_UNSUPPORTED
    assert sm.apply_bundle("garbage").reason_code == Reason.BUNDLE_MALFORMED
    assert sm.apply_bundle(None).reason_code == Reason.BUNDLE_MALFORMED
    # A forged high version must not poison the anti-rollback counter.
    assert sm.policy_version == 0
    assert sm.apply_bundle(PKI.bundle("policy", 1, default_policy_payload())).accepted


def test_expired_and_future_bundles(tmp_path) -> None:
    sm = _sm(tmp_path)
    old = PKI.bundle("policy", 1, default_policy_payload(), issued_at=now_utc() - timedelta(days=2),
                     expires_at=now_utc() - timedelta(days=1))
    assert sm.apply_bundle(old).reason_code == Reason.BUNDLE_EXPIRED
    fut = PKI.bundle("policy", 1, default_policy_payload(), issued_at=now_utc() + timedelta(hours=1))
    assert sm.apply_bundle(fut).reason_code == Reason.BUNDLE_NOT_YET_VALID


def test_tampered_state_file_refused(tmp_path) -> None:
    sm = _sm(tmp_path)
    sm.apply_bundle(PKI.bundle("policy", 1, default_policy_payload()))
    data = json.loads(sm.path.read_text())
    data["policy_bundle"]["payload"]["rules"].append(
        {"role": "lab-operator", "device_types": ["*"], "actions": ["maintenance-mode"], "modes": ["normal"]}
    )
    sm.path.write_text(json.dumps(data))
    with pytest.raises(StateError):
        _sm(tmp_path).load()


def test_revocation_payload_parsed(tmp_path) -> None:
    sm = _sm(tmp_path)
    uid, gid = new_id(), new_id()
    res = sm.apply_bundle(PKI.bundle("revocation", 1, {
        "revoked_ids": [uid.upper()], "revoked_grant_ids": [gid],
        "revoked_cert_serials": ["00AB12"], "revoked_cert_fingerprints": ["FF" * 32],
    }))
    assert res.accepted
    r = sm.revocations
    assert uid in r.revoked_ids and gid in r.revoked_grant_ids
    assert "ab12" in r.revoked_cert_serials and "ff" * 32 in r.revoked_cert_fingerprints


def test_mode_persisted(tmp_path) -> None:
    sm = _sm(tmp_path)
    sm.set_mode(MODE_MAINTENANCE)
    sm2 = _sm(tmp_path)
    sm2.load()
    assert sm2.mode == MODE_MAINTENANCE


def test_interop_with_gateway_bundle_format(tmp_path) -> None:
    """A bundle the gateway accepts must be accepted by the device, byte-for-byte."""
    raw = PKI.bundle("policy", 1, default_policy_payload(), expires_at=now_utc() + timedelta(days=30))
    gb = GatewaySignedBundle.from_dict(raw)
    gateway_verify(gb, authority_public_key=PKI.authority_cert.public_key(), current_version=0)
    sm = _sm(tmp_path)
    assert sm.apply_bundle(gb.to_dict()).accepted


def test_example_policy_file_matches_reference_and_parses(tmp_path) -> None:
    from pathlib import Path

    example = json.loads((Path(__file__).resolve().parent.parent / "config" / "policies.example.json").read_text())
    example.pop("_comment")
    assert example == default_policy_payload()
    assert _sm(tmp_path).apply_bundle(PKI.bundle("policy", 1, example)).accepted


@pytest.mark.parametrize("patch", [{"resource_state": [1, 2]}, {"mode_changed_at": 5}])
def test_malformed_unsigned_state_fields_refused(tmp_path, patch) -> None:
    sm = _sm(tmp_path)
    sm.apply_bundle(PKI.bundle("policy", 1, default_policy_payload()))
    data = json.loads(sm.path.read_text())
    data.update(patch)
    sm.path.write_text(json.dumps(data))
    with pytest.raises(StateError):
        _sm(tmp_path).load()


def test_bundle_still_applied_if_state_cannot_be_saved(tmp_path, monkeypatch) -> None:
    sm = _sm(tmp_path)

    def fail_save() -> None:
        raise OSError("disk full")

    monkeypatch.setattr(sm, "save", fail_save)
    res = sm.apply_bundle(PKI.bundle("policy", 1, default_policy_payload()))
    assert res.accepted and sm.policy_version == 1


@pytest.mark.parametrize(
    "bad",
    [
        {"temp_min_c": "abc", "temp_max_c": 27.0, "humidity_max_pct": 60.0},
        {"temp_min_c": None, "temp_max_c": 27.0, "humidity_max_pct": 60.0},
        {"temp_min_c": True, "temp_max_c": 27.0, "humidity_max_pct": 60.0},
        {"temp_min_c": "10", "temp_max_c": 27.0, "humidity_max_pct": 60.0},
        {"temp_min_c": 15.0, "temp_max_c": float("inf"), "humidity_max_pct": 60.0},
        {"temp_min_c": 15.0, "temp_max_c": 27.0, "humidity_max_pct": 500},
    ],
)
def test_sensor_restore_ignores_corrupt_thresholds(bad) -> None:
    from device.resources import EnvironmentalSensor

    s = EnvironmentalSensor(seed=1)
    defaults = dict(s.thresholds)
    s.restore({"thresholds": bad})  # must not raise
    assert s.thresholds == defaults
    s.restore({"thresholds": {"temp_min_c": 10, "temp_max_c": 30.5, "humidity_max_pct": 70}})
    assert s.thresholds == {"temp_min_c": 10.0, "temp_max_c": 30.5, "humidity_max_pct": 70.0}
