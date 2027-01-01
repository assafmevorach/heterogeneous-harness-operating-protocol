# Revocation and cleanup order (teardown and any section 8 stop)

Two different revocations. Neither substitutes for the other. Destruction of D substitutes for neither.

| Step | What | Class | Where | Tool | Proof field (records/teardown-record.schema.json) |
|---|---|---|---|---|---|
| S4 | Stop unit, revoke all T3 pairings, sessions, Connect devices; zero remain; fallback quarantine | C1, C6 (server side) | D, as root | /opt/t3/sbin/t3-revoke | s4_t3_revocation |
| R1 | Codex sign-out for the pilot account | C2 | D | pinned codex 0.174.0 sign-out (exact command UNVERIFIED; confirm from pinned release before use) | r1_codex_signout |
| R2 | Provider-side sign out all sessions / revoke devices | C2 refresh material, C3 | C3 profile, provider security page | manual | r2_provider_revoke_all |
| R3 | One authenticated Codex call with pre-revocation state must be refused; success = pilot stop, D not destroyed | C2 | D | manual, status code only | r3_refused_call |
| CL1 | Every window end: clear cookie + storage + session stores | C3, C6 | operator host | operator/t3pilot-profile-cleanup.sh session-end | session accounting record |
| CL2 | After R1-R3: delete whole profile, verify absence | C3, C6 | operator host | operator/t3pilot-profile-cleanup.sh pilot-end | cl2_profile_deleted |
| C4 | Delete pilot-dedicated forward key; public key dies with D | C4 | operator host | manual | c4_operator_key |
| G1 | Snapshot/backup inventory BEFORE destroy; deletion attestation per item after | disk, snapshots | provider/hypervisor | manual | snapshot_inventory, deletion_attestations |
| G2 | Proxy/resolver logs retained by design; token sweep clean before teardown | logs | D | OT-13 sweep on exported evidence | logs |
| S7 | Destroy D; probe unreachable | D | provider/hypervisor | manual | destroy |

R5: if the provider has no all-sessions revoke for the account type, record the limitation before C5 and escalate; never compensate silently.
