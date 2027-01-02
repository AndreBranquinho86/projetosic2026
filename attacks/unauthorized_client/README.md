# Controlled attack: Unauthorized Client

**Objective:** establish a secure session using a syntactically valid `user-client` certificate
issued by an unrelated, untrusted root CA.

## Scenario and prerequisites

The attacker controls its own client and bypasses any client-side preflight validation. It
creates a throw-away P-256 root CA and a correctly profiled user certificate (`clientAuth`,
`digitalSignature`, valid identity and `lab-operator` role). The device trusts only the lab CA,
not the attacker's root.

## Injected behavior

The attacker starts the real BLE client handshake and presents the rogue leaf certificate.
No authorization grant is needed: the device must reject the certificate chain before session
installation and before any application request can be sent.

## Expected mechanism and result

`common.handshake._verify_client_chain()` validates the client certificate against the device's
configured trust anchor. The issuer mismatch must abort the handshake. The attack passes only if
`handshakes_failed` increases, `handshakes_ok` remains zero, and no active session is installed.

## Run

```bash
python attacks/unauthorized_client/run_attack.py
python attacks/unauthorized_client/run_attack.py --mtu 185 --out attacks/unauthorized_client/evidence/run_mtu185.txt
```

This MVP demonstration uses the project's real client, handshake, device and GATT framing with
an in-memory radio. It targets only a disposable lab PKI/device created for the run.

## Residual risk

This scenario proves rejection of an untrusted root. It does not by itself prove every certificate
profile, revocation, expiry, or compromised trusted-CA scenario; those are covered by protocol
and PKI tests/reviews.
