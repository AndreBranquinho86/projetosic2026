# Controlled attack: Replay Attack

**Objective:** retransmit an application record that was already accepted by a Protected Device.

## Scenario and prerequisites

The attacker is an authenticated Lab Operator with a valid certificate and a grant permitting
`status`. It can observe and copy its own encrypted BLE application record. The attacker does not
know the session key and does not modify or re-encrypt the record.

## Injected behavior

The script captures the exact AES-GCM record sent for one legitimate `status` request, waits for
the device to process it, then sends the same bytes again in the same secure session. The replay
therefore has the same session ID, ciphertext, authentication tag and sequence number.

## Expected mechanism and result

The device's `SecureRecordLayer` sequence window must reject the duplicate before application
request processing. The attack passes only if the replay counter increases, the number of
processed records does not increase, and the number of allowed requests remains unchanged.

## Run

```bash
python attacks/replay_attack/run_attack.py
python attacks/replay_attack/run_attack.py --mtu 185 --out attacks/replay_attack/evidence/run_mtu185.txt
```

This MVP demonstration uses the real client, handshake, AES-GCM record layer, device and GATT
framing with an in-memory radio. It targets only a disposable lab device created for the run.

## Residual risk

This demonstrates same-session record replay. The device also has a request-ID freshness cache
for defense in depth across sessions, but this script does not independently demonstrate a
cross-session request replay.
