"""Device provisioning checks: identity binding, key protection, chain validation (§7)."""

from __future__ import annotations

import json
import os

import pytest
from cryptography.hazmat.primitives import serialization

from device.main import ProvisioningError, build_device, load_config, main

from _device_testkit import ThrowawayPKI, default_policy_payload, new_id

PKI = ThrowawayPKI.create()


def _pem_cert(c) -> bytes:
    return c.public_bytes(serialization.Encoding.PEM)


def _pem_key(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def provision(tmp_path, *, key_mode=0o600, cert_cn=None, swap_key=False, pki=PKI, with_policy=True):
    did = new_id()
    key, cert = pki.issue(cert_cn or did)
    d = tmp_path / "pki"
    d.mkdir(exist_ok=True)
    (d / "ca.crt").write_bytes(_pem_cert(PKI.ca_cert))
    (d / "authority.crt").write_bytes(_pem_cert(PKI.authority_cert))
    (d / "dev.crt").write_bytes(_pem_cert(cert))
    (d / "dev.key").write_bytes(_pem_key(PKI.issue("other")[0] if swap_key else key))
    os.chmod(d / "dev.key", key_mode)
    entry = {
        "device_id": did, "name": "Cab-1", "device_type": "storage-cabinet", "zone": "lab-1",
        "cert": "pki/dev.crt", "key": "pki/dev.key", "ca_cert": "pki/ca.crt",
        "policy_authority_cert": "pki/authority.crt", "state_dir": "state/" + did,
    }
    if with_policy:
        (d / "policy.json").write_text(json.dumps(PKI.bundle("policy", 1, default_policy_payload())))
        entry["initial_policy"] = "pki/policy.json"
    cfg = tmp_path / "devices.json"
    cfg.write_text(json.dumps({"devices": [entry]}))
    return cfg, did


def test_valid_provisioning(tmp_path, capsys) -> None:
    cfg, did = provision(tmp_path)
    c, spec = load_config(cfg, "cab-1")
    dev = build_device(c, spec)
    assert dev.identity.device_id == did and dev.state.policy_version == 1
    assert dev.session_protocol is None  # nothing configured -> handshakes fail closed
    assert main(["check", "--config", str(cfg), "--device", did]) == 0
    assert "Provisioning OK" in capsys.readouterr().out


@pytest.mark.parametrize("kw,msg", [
    ({"key_mode": 0o644}, "accessible by group/others"),
    ({"swap_key": True}, "does not match"),
    ({"cert_cn": "someone-else"}, "not bound"),
    ({"pki": ThrowawayPKI.create()}, "Certificate validation failed"),
])
def test_provisioning_fails_closed(tmp_path, kw, msg) -> None:
    cfg, did = provision(tmp_path, **kw)
    c, spec = load_config(cfg, did)
    with pytest.raises(ProvisioningError, match=msg):
        build_device(c, spec)


def test_missing_certificate_is_a_clean_error(tmp_path, capsys) -> None:
    cfg, did = provision(tmp_path)
    (tmp_path / "pki" / "ca.crt").unlink()
    assert main(["check", "--config", str(cfg), "--device", did]) == 2
    assert "ERROR:" in capsys.readouterr().err


def test_bad_session_protocol_spec(tmp_path) -> None:
    cfg, did = provision(tmp_path)
    data = json.loads(cfg.read_text())
    data["session_protocol"] = "common.does_not_exist:factory"
    cfg.write_text(json.dumps(data))
    c, spec = load_config(cfg, did)
    with pytest.raises(ProvisioningError, match="Cannot load session protocol"):
        build_device(c, spec)


def test_config_validation(tmp_path) -> None:
    cfg = tmp_path / "d.json"
    cfg.write_text(json.dumps({"devices": [{"device_id": "AA:BB:CC:DD:EE:FF", "device_type": "storage-cabinet"}]}))
    with pytest.raises(ProvisioningError, match="128-bit"):
        load_config(cfg, "AA:BB:CC:DD:EE:FF")
    with pytest.raises(ProvisioningError, match="not found"):
        load_config(cfg, "nobody")


def test_unreadable_or_invalid_config_is_a_provisioning_error(tmp_path) -> None:
    with pytest.raises(ProvisioningError, match="Cannot read config"):
        load_config(tmp_path / "missing.json", "x")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ProvisioningError, match="Cannot read config"):
        load_config(bad, "x")
    bad.write_text(json.dumps({"devices": ["oops"]}))
    with pytest.raises(ProvisioningError, match="list of objects"):
        load_config(bad, "x")


@pytest.mark.parametrize("session", [{"idle_timeout_s": 0}, {"max_lifetime_s": -5}, {"idle_timeout_s": "abc"}])
def test_invalid_session_limits_rejected(tmp_path, session) -> None:
    cfg, did = provision(tmp_path)
    data = json.loads(cfg.read_text())
    data["devices"][0]["session"] = session
    cfg.write_text(json.dumps(data))
    with pytest.raises(ProvisioningError, match="session|Session"):
        load_config(cfg, did)
