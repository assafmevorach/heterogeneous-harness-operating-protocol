# ED-T3-0001 Done-when checks (written before any artifact, per K-0062)

Scope: the A1-A11 offline artifact bundle and the OT-01..OT-13 offline negative tests defined in
M-0247 (family-history #37 comment 7493980843) section 3, applied to Gate C packet v3.0
(M-0229 7417961658, SHA-256 7d2e3ddd...4ea0ac3), plus the GPT-6 residuals in
GPT-HHOP2-GATEC-20261207-02 (7494116670) and every K-0142 finding (7493952921).

This bundle is DONE only when every line below is true. Each line names the check that proves it.

| # | Done when | Proved by |
|---|---|---|
| DW-01 | Every artifact A1-A11 exists as a file (not a description), with image path, owner, mode and SHA-256 | ARTIFACTS.md, HASHES.sha256, OT-10 |
| DW-02 | The guard refuses: absent policy, symlink, directory, FIFO, wrong hash, cross-mode hash, unsafe policy dir, missing/altered boundary file, pending route, manifest tamper, each with its own exit code | OT-01, OT-02, OT-03, OT-07, OTX-01 |
| DW-03 | Launcher argv is exact and pinned: absolute T3 path, `serve --mode web --host 127.0.0.1 --port 3773`, port derived from T3 source at bc0f04da (DEFAULT_PORT, apps/server/src/config.ts:30) | OT-04, OTX-09 |
| DW-04 | Launcher passes no caller env/fd/tty, all 11 L4 sandbox properties set, exception register explicit (L4 exceptions: none) | OT-05, OT-06 |
| DW-05 | Production and test policies differ by content and hash; policy content denies more than it grants (Supervised cap, no remote, Connect off, preview tunnel off, telemetry off, codex only) | OT-03, OT-11 |
| DW-06 | Preview tunnel and T3 Connect are locked off in policy limits AND settings AND launcher/env, with a negative test | OTX-07 |
| DW-07 | Locked settings exact form, incl. `"enableAgentBrowserAccess": {"value": false, "locked": true}`; Codex analytics off by source-derived key | OT-09 |
| DW-08 | Default-deny boundary spec with fail-closed config assertions: IPv4+IPv6 drop, CONNECT/SNI mismatch refused, DNS bypass (53/853/DoH) blocked, analytics hosts denied, no wildcard/IP-literal allowlist, route placeholder fails closed | OT-08, OTX-06 |
| DW-09 | Revoke stops the server before revoking, verifies zero remain, and has a working quarantine fallback; aborts if stop fails | OTX-03 |
| DW-10 | ACL/world-read sweep catches world-readable files and ACL grants in /tmp, /dev/shm, credential dirs, image tree, and forbidden credentials | OTX-02 |
| DW-11 | Snapshot/log/teardown proof and start (log) proof have a validated record shape; destruction is never accepted as a credential control | OTX-04, OTX-05 |
| DW-12 | Credential matrix classifies T3 browser-side session material (C6) separately from provider cookies (C3), treats C4 operator access key as its own outside-D class, with revocation + cleanup + test per class | OTX-10, OTX-11, CREDENTIALS.json |
| DW-13 | Codex pin = named signed package, cosign-verified, no silent unsigned fallback | OTX-08, PINS.json |
| DW-14 | No credential/token/cookie/device-code value anywhere in the bundle | OT-13 |
| DW-15 | Every test is shown RED on a deliberately broken variant and GREEN on the real artifact, outputs captured | evidence/offline-run.txt |
| DW-16 | Every file in the bundle is covered by HASHES.sha256 | OTX-12 + `sha256sum -c` |
| DW-17 | Every K-0142 finding ID and every GPT-6 residual has a disposition row; anything not closable offline is an explicit OPEN row | MAPPING.md |
| DW-18 | Nothing installed, authenticated, provisioned, exposed; no release binary downloaded; no real family-history data | statement in README.md and ED-T3-0001 |
