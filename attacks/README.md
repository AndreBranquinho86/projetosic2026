# Controlled Security Attacks

All demonstrations target only the group's own disposable SecureLabBLE test environment.
They use the real PKI, handshake, secure records, authorization and device implementation; the
radio is simulated in memory for deterministic, repeatable MVP evidence unless a README says
otherwise.

## Mandatory attack demonstrations

| Attack | Objective | Expected prevention | Status |
|---|---|---|---|
| Unauthorized Client | Connect with a valid user certificate issued by an unrelated CA | Server-side certificate-chain validation rejects the handshake | Implemented |
| Replay Attack | Retransmit an already accepted encrypted application record | Per-session sequence/replay window rejects the duplicate before request processing | Implemented |
| Privilege Violation | Lab Operator attempts a Technician-only operation | Device-side PDP/PEP denies the operation | Implemented by Member 2 |

## Running

```bash
python attacks/unauthorized_client/run_attack.py
python attacks/replay_attack/run_attack.py
python attacks/privilege_violation/run_attack.py
```

Each attack has its own README, reproducible script and evidence directory. Automated regression
tests are in `tests/test_attack_*.py`.

## Documentation requirements

Each attack documents the attacker objective and prerequisites, injected behavior, expected
security mechanism, observed result and residual risk.
