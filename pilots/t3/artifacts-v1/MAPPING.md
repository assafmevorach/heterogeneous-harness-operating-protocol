# Mapping and disposition (ED-T3-0001)

Status vocabulary (no waiver by terminology):
- **ARTIFACT+TEST**: the artifact exists in this bundle and an offline test went RED on a broken variant and GREEN on it. Runtime behavior is still unproven until the named C-in-D / Gate E test.
- **PARTIAL**: artifact exists, but part of the condition can only be proven at build or runtime (named).
- **OPEN**: cannot be met offline or needs a decision; stays open. Never dropped.

## 1. K-0142 build conditions (as carried by K-0145 item 3 and the CoS checklist)

| # | Build condition | Artifacts | Offline tests | Status | What remains |
|---|---|---|---|---|---|
| BC-1 | Pinned stable Codex version and hash | PINS.json, A10 build-image.sh, A9, A3 binaryPath | OTX-08, OT-11, OTX-16, OTX-27 | PARTIAL | Pin: Codex 0.174.0, tag rust-v0.174.0 (tag obj 1aa9d8b4, commit 2d42293d), named signed package codex-package-x86_64-unknown-linux-musl.tar.gz, SHA-256 c354d08714521549f1b7f68de00c1eceab1672ef621f421e803ba056a7a51013, .sigstore bundle 0c594d4c...ecf64. **Reported by the GitHub release API, not independently verified** (no download, no cosign run). OPEN: non-builder cosign verify + digest at build; cosign tool provenance. |
| BC-2 | Explicit loopback host and port in launcher argv | A2, A8, operator forward, sshd drop-in | OT-04, OTX-09, OTX-05, OTX-18, OTX-19, OTX-22, OTX-24 | ARTIFACT+TEST | argv `... -- /opt/t3/0.1.13/bin/t3 serve --mode web --host 127.0.0.1 --port 3773 --base-dir /home/t3pilot/.t3 --no-browser /home/t3pilot/work`. 3773 = DEFAULT_PORT, apps/server/src/config.ts:30 @ bc0f04da (file sha256 a0d9b111...202ea6). Runtime listener check is built into A2 (exit 62), proven only at C4. |
| BC-3 | Browser profile cleanup + provider-side token revocation, separate from T3 session revocation | CREDENTIALS.json (C3 vs C6 vs C1), operator/t3pilot-profile-cleanup.sh, t3-revoke, operator/README-revocation.md, teardown schema | OTX-10, OTX-03, OTX-04, OTX-11, OTX-13, OTX-14, OTX-21 | PARTIAL | CL1/CL2 and S4 are executable and tested on synthetic stores. OPEN: R1 Codex sign-out command (read from pinned release at build), R2 provider surface, R3 refused call, R5 dedicated-account decision; exact T3 browser store (cookie vs web storage) confirmed at C4. |
| BC-4 | Teardown proof covering snapshots and logs | records/teardown-record.schema.json, example, README-revocation | OTX-04, OTX-17 | PARTIAL | Record shape enforced: inventory before destroy, attestation per disk/snapshot or explicit open item, proxy/resolver logs retained with clean token sweep, destruction never cited as credential control. OPEN: provider/hypervisor attestation mechanism depends on route. |
| BC-5 | Egress negative tests: SNI/CONNECT mismatch, DNS bypass, analytics on allowed hosts | A6 (nftables, squid, unbound, allow/deny lists), BOUNDARY-SPEC.md | OTX-06, OT-08, OT-07, OTX-15, OTX-20, OTX-26 | PARTIAL | Fail-closed asserted in config (E-04/E-05/E-07 squid rules, E-08/E-09 nft+unbound, DN-9 deny-before-allow). Live E-01..E-15 are C3-in-D. Analytics on an allowed host is a stated limitation (L-A1), controlled by A7 analytics-off + Gate E classification. Parse validity (nft -c, squid -k parse, unbound-checkconf) UNVERIFIED offline. Route values OPEN (guard refuses, exit 40). |
| BC-6 | Preview tunnel and T3 Connect locked off, with negative test | A3 limits.previewTunnel/connect/clients, A7 enablePreviewTunnel/requireConnectDeviceApproval, A2 (T3CODE_LAN=false, no --lan/--tailscale-serve), sshd drop-in | OTX-07, OT-11 | ARTIFACT+TEST | Runtime: `t3 policy show` and the "Managed policy applies." line at C4. |
| BC-7 | Guard/launcher/policy files with hashes | A1-A11, ARTIFACTS.md, HASHES.sha256 | OT-01..OT-13, OTX-01, OTX-12, OTX-23, OTX-25, OTX-28, OTX-29 | ARTIFACT+TEST | Root ownership itself is C1-in-D. |

## 2. K-0142 finding-by-finding disposition

| K-0142 ID | Finding | Disposition | Evidence |
|---|---|---|---|
| B1 open 1 | Guard not an artifact | ARTIFACT+TEST: A1 `/opt/t3/sbin/t3-guard`, root:root 0555, hash in A5 | OT-01/02/03, OTX-01 |
| B1 open 2 | Test vs prod hashes only asserted; no non-regular or unsafe-dir refusal | ARTIFACT+TEST: A4 differs by content, H_test bbe71dea... != H_prod 3b693965...; guard refuses directory, FIFO (22) and g/o-writable policy dir (24) | OT-03, OT-11, OTX-01 |
| B1 open 3 | No negative-variant matrix with selector | ARTIFACT+TEST: selector = `/opt/t3/etc/image-mode` (in manifest); per-mode pin; cross-mode refused (25) both directions | OT-03 |
| B1 (P4 race) | Check/use race | PARTIAL: A2 re-runs the guard after start and requires identical result plus the "Managed policy applies." line (ManagedPolicy.ts:203) for that start; read-only mount is C2-in-D | OT-12, OTX-05 |
| B2 | Codex trust root / upstream anchor / manifests | PARTIAL: see BC-1; A9 + guard hash-before-exec. T3 release: SHA-256 64e0f844...e5d7 reported by API; **no upstream signature found** for T3 → OPEN; base image OPEN | OTX-08, OT-10 |
| B3 | Boundary | PARTIAL: see BC-5 | OTX-06, OT-08 |
| B3 (labels) | Section 5 N1-N7 collide with K-0084 N1-N10 | This bundle uses AL-/DN- (boundary), C0-C7 (credentials), BC- (build conditions), ED-F (own findings); no N-labels introduced. Renumbering v3.0 itself is Muse's packet edit | MAPPING.md |
| B4 | Launcher env not in record; build-time exceptions unlisted | ARTIFACT+TEST: env block exact (14 literal --setenv), env -i re-exec, stdin null; A11 says L4 exceptions = none, non-L4 omissions listed with reasons | OT-05, OT-06 |
| B5 | Logs and tokens; V1 custody | PARTIAL: journal only (StandardOutput/StandardError=journal); start proof holds statuses and hashes only; C1-C7 matrix | OT-13, OTX-05, OTX-11 |
| B6 | Revoke order, fallback, destroy proof | ARTIFACT+TEST for stop-first, zero-remain, quarantine fallback (81), abort on stop failure (80); PARTIAL for destroy proof (BC-4) | OTX-03, OTX-04 |
| M1 | Sweep scope missing world-readable files and credential dirs | ARTIFACT+TEST: t3-acl-sweep covers world-readable files + ACL grants in /tmp and /dev/shm, .t3/.codex 0700, image trees, forbidden credentials | OTX-02 |
| M2 | Analytics key/version not named | ARTIFACT+TEST: Codex 0.174.0 `[analytics] enabled = false` (types.rs:265, config_toml.rs:559), feedback off, otel exporters none; T3 telemetry false in policy + env | OT-09 |
| M3, M5 | Closed (test requirement) | Carried unchanged | - |
| M4 | Closed on N3 | Carried: pinned absolute binaryPath in A3, hash-checked by guard | OT-11, OT-10 |
| M6 | enableAgentBrowserAccess form; preview tunnel | ARTIFACT+TEST: exact `{"value": false, "locked": true}`; broken `locked:false` variant goes RED; preview tunnel locked off | OT-09, OTX-07 |
| N1 | Binary path | ARTIFACT+TEST: /opt/t3/0.1.13, /opt/codex/0.174.0 root trees, manifest hash before exec | OT-10 |
| N2 | Log path | PARTIAL: journal only; proof dir /var/log/t3pilot created root 0700 by A2. OPEN: the manifest line for the log directory (K-0142) is not added; directory ownership check belongs in the build record | OT-05 |
| N3 | C5 binary | Carried: login uses pinned /opt/codex/0.174.0/bin/codex; C5 itself not run | OT-11 |
| N4 | argv and port | ARTIFACT+TEST (BC-2) | OT-04, OTX-09 |
| N5 | Manager env | ARTIFACT+TEST: A2 diff (50) / pending (51); record filled at build | OT-12 |
| N6 | Guard artifact | ARTIFACT+TEST (B1) | OT-01..03 |
| N7 | S vs D | Closed in K-0142; bundle is D-only | - |
| N8 | Alpha Codex | ARTIFACT+TEST: 0.174.0 stable (prerelease=false per API); no alpha reference | OTX-08 |
| N9 | E10 additions | Carried (S6); not an offline artifact | - |
| N10 | Offline session minting | PARTIAL: t3-revoke enumerates sessions incl. offline-minted; per-window accounting is runtime (S5) | OTX-03 |
| V1 | Browser profile vs S2 | ARTIFACT+TEST: C3 provider cookies and C6 T3 browser session are separate classes outside D; CL1/CL2 clear both; C4 key never enters D | OTX-10, OTX-11 |
| V2 | Revoke fallback / stop-before-revoke | ARTIFACT+TEST (B6) | OTX-03 |
| V3 | Label collision | See B3 (labels) | - |
| V4 | Preview tunnel not locked | ARTIFACT+TEST (BC-6) | OTX-07 |
| V5 | T3 Connect device path | ARTIFACT+TEST: connect:false + no remote client + requireConnectDeviceApproval locked true; t3-revoke requires zero connect devices | OTX-07, OTX-03 |
| V6 | Spend and provisioning | OPEN by design: owner packet (amount, data flow, expiry, teardown) after Grok's review; nothing provisioned here | - |
| PASS-1..9 | K-0142 "required to reach static PASS" list | 1 → BC-1 (PARTIAL); 2 → A1-A7 (ARTIFACT+TEST); 3 → BC-2; 4 → BC-3; 5 → BC-4; 6 → BC-5; 7 → A11; 8 → B3 labels + route OPEN; 9 → this bundle | - |

## 3. GPT-6 Dec 4 blocking pre-build gaps (7421076579)

| Gap | Status |
|---|---|
| Exact stable Codex version/hash | PARTIAL (BC-1): pinned, reported, not independently verified |
| Independent upstream trust anchor | PARTIAL: Codex = Sigstore bundle with pinned identity/issuer; T3 = OPEN (no signature asset found); image = OPEN |
| Guard/launcher/policy artifacts, exact argv/port | ARTIFACT+TEST |
| Route-specific boundary and proxy config | PARTIAL: route-neutral config complete; route values OPEN and fail closed |
| Browser cookie custody, profile cleanup, provider vs T3 revocation | PARTIAL (BC-3) |
| Destruction does not prove deletion/invalidation | ARTIFACT+TEST (record shape); attestation route OPEN |
| Fail-closed egress tests | PARTIAL (BC-5) |
| Explicit sandbox exceptions | ARTIFACT+TEST: none for L4 (A11) |
| ED offline artifact/test schema, negative tests | This bundle |

## 4. GPT-6 7494116670 residuals

| Residual | Disposition | Evidence |
|---|---|---|
| R-1 Classify T3 browser-side session material separately from provider cookies; test revocation and profile cleanup | C6 (T3 session, origin http://127.0.0.1:3773, revoked by S4 t3-revoke) vs C3 (provider IdP cookies, revoked by R2). Cleanup clears both in CL1 and CL2 | OTX-10 (cleanup, RED when only Cookies cleared), OTX-03 (revocation), OTX-11 |
| R-2 C4 operator access key is a separate outside-D credential class | C4 own row: private key on operator host 0600, only public key in D with restrict/permitopen/nologin; deletion recorded in teardown (c4_operator_key) | OTX-11 (outside-D set must be exactly C3, C4, C6), OTX-09, OTX-04 |
| R-3 A8 port from pinned T3 source, explicit loopback | A8 = 3773 from apps/server/src/config.ts:30 at bc0f04da94f6, plus the cli/config.ts reasons both flags are explicit | OT-04, OTX-09 (checked against a local snapshot of the upstream file with --upstream) |
| R-4 Named signed Codex package, no silent unsigned fallback | codex-package-x86_64-unknown-linux-musl.tar.gz + .sigstore only; `set -euo pipefail`; no `||`; unsigned archive name forbidden | OTX-08 |
| R-5 Independently verify source, signature, installed digest for Codex, T3, image | OPEN: requires download/build; assigned to a non-builder at build. GPT-6 also asserted none verified | - |

## 5. Findings raised while building this bundle (K-0062 labels)

| ID | Label | Finding | Resolution |
|---|---|---|---|
| ED-F1 | harness | First harness run: positive controls returned guard exit 40 on the REAL staged tree. Cause: a comment in nftables.conf contained the literal route marker, so production would have refused forever. | Comment reworded; positive controls now 0; marker only in *.PENDING templates (OTX-06) |
| ED-F2 | harness | Harness's own golden-argv comparison and accept-rule count were wrong on first run (test bugs, not artifact bugs) | Fixed; exact list comparison of the 7 accept rules |
| ED-F3 | graph | v3.0 P3 says test mode has "its own policy path"; T3 on Linux reads only /etc/t3code/policy.json | Separation by image + image-mode selector + content hash; recorded in ARTIFACTS.md |
| ED-F4 | graph | Codex reads a user-layer config in CODEX_HOME that the pilot can write; system-layer analytics-off could be overridden by the pilot process | CLOSED by D4 (source read, Codex rust-v0.174.0 @ 2d42293d): config loader README "Layering model" (precedence top overrides bottom: LegacyManaged MDM, LegacyManaged file, SessionFlags, Project, User profile, User, EnterpriseManaged, System); loader/local.rs L190-L207 builds System then User then Project, then append_legacy_config_layers (lowest to highest); layer_io.rs L21-L22 CODEX_MANAGED_CONFIG_SYSTEM_PATH=/etc/codex/managed_config.toml, used on unix by managed_config_default_path (layer_io.rs L220-L234; Unix branch L224-L228). So user/project config DOES override /etc/codex/config.toml. Fix: root-owned /etc/codex/managed_config.toml (analytics/feedback off, otel none) in A9, plus guard exit 43 on any user/project config touching analytics/feedback/otel or symlinked. Residual: legacy managed file is marked 'being phased out' upstream; SessionFlags ordering taken from README, not independently executed. | 
| ED-F5 | graph | RestrictNamespaces not set because Codex's bundled bubblewrap sandbox needs user namespaces | Explicit in A11 non-L4 table; UNVERIFIED until C4 |
| ED-F6 | loop | T3 `auth * list --json` output shape and state paths (userdata/secrets, *.sqlite) are not in the files read | t3-revoke treats any mismatch as failure → fallback; UNVERIFIED until C2-in-D |
| ED-F7 | graph | CONNECT/SNI mismatch where BOTH names are allowlisted is not refused | Stated limitation L-ED-1; allowlist kept to three exact names |

## 6. Rules moved from guidance to enforced check

| Rule (was prose) | Now enforced by |
|---|---|
| "Guard refuses absent/symlink/wrong hash in both modes" (P2) | A1 exit codes 20/21/25 + OT-01/02/03 |
| "Non-regular file and unsafe policy dir refuse" (K-0084) | A1 exit 22/24 + OTX-01 |
| "Exact argv with loopback and port" (L2/N4) | Golden argv file + OT-04 |
| "No inherited env/fd/tty" (L3) | env -i re-exec + OT-05 (poisoned caller env must not reach systemd-run) |
| "No implicit sandbox exceptions" (L4) | A11 + OT-06 |
| "Revoke before restart; fallback" (S4, V2) | t3-revoke exit 0/80/81/82 + OTX-03 |
| "Destruction is not deletion or invalidation" (M-0247 1.6) | Teardown validator + OTX-04 |
| "Preview tunnel/Connect off" (V4/V5) | OTX-07 |
| "No unsigned Codex fallback" (GPT-6) | OTX-08 |
| "No secrets in artifacts" (K4/K5) | OT-13 on every run |
| "Every file hashed" | HASHES.sha256 + OTX-12 |
| "Bundle file modes pinned" | MODES.tsv + OTX-28 |
| "Evidence hashed" | EVIDENCE.sha256 |

## 7. CoS D1-D12 and QA (QA-2026-12-07) dispositions

Rule: every test ran RED on the pre-fix bytes (artifacts-v1.pre-D-fixes-snapshot, HASHES aa45e49c...4471a3) and GREEN on the fixed bundle; every broken variant is applied and then the A5/A9 manifests are re-pinned the regen.sh way (repin_manifests), so no test passes on a hash break alone. OT-10 is the exception: it is the manifest-integrity test, so its variant is a raw hash break by design (labelled as such).
Evidence (section 7 runs): evidence/30-33 were superseded and removed in fix pass 2. They are kept unchanged in artifacts-v1.pre-fixpass2-snapshot/evidence/ (outside this bundle). The current proof for every section 7 test is evidence/offline-run.txt plus the red-on-previous-bytes files listed in sections 8 and 9.

| ID | Label | Fix | Test | Status |
|---|---|---|---|---|
| D1 | loop | t3-revoke: set -o pipefail; list_json checks the t3 exit code; no pipe | OTX-13 (+ broken variant "pipefail dropped, list piped") | FIXED |
| D2 | loop | t3-revoke: verify by entry COUNT for array and {waiting,trusted}; unknown shape or id-less entry fails closed (81 + fallback) | OTX-14 (+ variant "count back to .id lookup") | FIXED |
| D3 | harness | guard step 7: nft -j list table inet t3pilot_boundary, exact compare of family, chains, policies and rules, comments stripped (41 not loaded, 42 differs) | OTX-15 | FIXED; nft runtime UNVERIFIED offline (JSON fixture) |
| D4 | graph | /etc/codex/managed_config.toml + guard 43 (see ED-F4) | OTX-16 | FIXED with residual |
| D5 | harness | t3-acl-sweep: 71 if getfacl missing or fails; getfacl status checked per tree | OTX-17 | FIXED |
| D6 | harness | t3-launch: #!/bin/bash -p, env -i re-exec keyed by argv marker and empty-env check, absolute tool paths | OTX-18 | FIXED |
| D7 | harness | t3-launch: TCP and UDP listener check, run after post-guard and again before the proof | OTX-19 | FIXED |
| D8 | harness | unbound forward-addr IP@853#authname; nft lo:53 accepted only for skuid proxy, otherwise dropped | OTX-20 | FIXED; residual: transparent zones also forward subdomains of the 3 names |
| D9 | loop | t3-revoke fallback: 83 on symlinked base, userdata, secrets or any symlink under base; realpath containment | OTX-21 | FIXED |
| D10 | loop | t3-launch EXIT trap stops the unit unless the proof was written; HUP/INT/QUIT/TERM exit through it | OTX-22 | FIXED; residual: SIGKILL cannot be trapped |
| D11 | harness | behavioural tests: guard 23/24/31, launcher 60/61/62 | OTX-23, OTX-24 | FIXED (tests) |
| D12 | harness | build-image.sh exits 90 "REFUSING: build steps 4-8 are unimplemented" | OTX-27 | Refusal FIXED; build steps 4-8 remain an OPEN precondition |
| QA-1 | harness | guard 44 (dir symlink/absent/owner/g-o-writable for /etc/t3boundary, /etc/t3code, /etc/codex, /opt/t3{,/sbin,/etc}, /opt/codex{,/etc}); 45 unlisted file in /etc/t3boundary | OTX-25 | FIXED |
| QA-2 | harness | harness catches per-test exceptions as FAIL; tests check presence first | OTX-29 | FIXED |
| MODES | harness | MODES.tsv (bundle checkout modes, regenerated by tools/regen.sh), checked by OTX-28. Image install modes stay in the A5/A9 mode column, enforced by guard exit 35 (G11) | OTX-28 | FIXED; guard does not read MODES.tsv (bundle checkout file, not on the image) |

QA survivors (25), each now a named broken variant: G1 G2 G4 G6 G9 G10 G11 -> OTX-23; G8 -> OTX-15 (re-expressed against the D3 JSON check because QA's text anchor no longer exists); L7 L8 L9 -> OTX-24; E1 E2 E3 E6 E7 E8 E9 E13 E15 E18 E19 E20 E21 V6 -> OTX-26 (static semantic parse, comments stripped, pinned rule/ACL/host sets: allowlist = required-hosts = unbound zones = {api.openai.com, auth.openai.com, chatgpt.com}; deny list must contain the 10 pinned entries).

## 8. Fix pass 2: CoS FAIL list and QA retest 1 (QA-2026-12-07-ED-T3-0001-retest1) dispositions

Starting bytes: HASHES.sha256 sha256 f4e67337d67fa5a267b8a49cfaee2f11831fdf56a4a7cc4fe8d02a6e0c4c5db6 (snapshot kept outside the bundle). Every row below names a test. That test is RED on its broken variant(s) and GREEN on the real artifact (evidence/offline-run.txt). The new cases are also RED when run against the f4e67337 bytes (evidence/41-red-on-f4e67337.txt). The full test → variant → result table is in evidence/43-test-variant-table.md.

| Item | Label | Change | Test | Status |
|---|---|---|---|---|
| D4 (CoS) | harness | Guard step 6c (43). The managed config /etc/codex/managed_config.toml is REQUIRED, so U10 is killed: it must be a regular, non-symlink, root-owned, 0444 file whose tomllib parse equals the pinned table. It walks every Codex layer it can reach: ancestor `.codex/config.toml` from the work dir up to /, CODEX_HOME, and every `.codex` under the work tree. Any key path component matching analytics/feedback/otel is refused, after TOML parsing (unicode-escaped keys decoded), BOM, and casefold. A parse error refuses. A symlink or non-regular file (FIFO) is refused via lstat before open, so it never blocks. Codex precedence excerpts: evidence/codex-precedence-INDEX.md | OTX-16 (U08 symlink, U10 absent managed config, unicode key, BOM, casefold, FIFO, nested table, array of tables) | FIXED; residual: LoaderOverrides can move the managed path, and upstream marks the legacy managed config "being phased out" |
| N1 (CoS) | harness | One canonical pin in nftables.conf syntax (`oif`/`iif`). The loaded JSON is rendered to the same syntax: counters are normalized to `counter`, and `==` and `in` render the same. On-disk nftables.conf must equal the pin (new exit 46) | OTX-15 | FIXED offline; RESIDUAL: calibration against real `nft -j list ruleset` output (fixture shape follows libnftables-json(5); points not in that manpage are inference) |
| U06 (CoS) | harness | Rule content compare, plus invariants: last rule is drop, no bare accept, policy drop, chain set == pin | OTX-15 (U06 count-compare variants; loaded drop->accept 42, conf drop->accept 46, coordinated edit caught by invariant) | FIXED |
| U13 (CoS) | loop | Allowlist enforcement was already in the launcher. Added the missing test cases | OTX-18 (U13 variant) | FIXED (test) |
| U16 (CoS) | loop | A failed UDP `ss` query is fatal (already in the artifact). Added the missing test case | OTX-19 (U16 variant) | FIXED (test) |
| U26 (CoS), MODES (QA) | harness | Mode policy: the 10 scripts are 0755, everything else is 0644. No setuid/setgid/sticky, no group/other write. A manifest row mode must be 444/555 (guard 35) | OTX-28, OTX-23 | FIXED |
| H1 (CoS) | harness | Variant lists are merged, never overwritten (OTX-13/14 regain their broken copies). A test with 0 variants fails the harness. A variant that cannot be built is NOT counted red | all; OTX-29 has its red proof | FIXED |
| N3 (CoS) | loop | t3-launch installs its EXIT/signal traps before `systemd-run` | OTX-22 (traps after run) | FIXED |
| N4 (CoS) | harness | python3 >= 3.11 (tomllib) listed in build-image.sh step 9 and ARTIFACTS.md | none (documentation only; no behaviour to test) | FIXED (docs) |
| D1 (QA) | loop | t3-revoke: each `t3` call runs under `timeout -k 5 30`, stdin is /dev/null, and the call is fail-closed on rc != 0 or a timeout. The count is jq slurp over ALL JSON documents, each entry must be an object, and garbage, no document, or a non-numeric count is fatal | OTX-13 | FIXED |
| D2 (QA) | loop | connect-device unknown shape, bare string, or null → fail closed | OTX-14 | FIXED |
| D3 (QA) | harness | Extra chains, a wrong hook, set/map objects, or a multi-key comment statement → 42 | OTX-15 | FIXED |
| QA-1 (QA) | harness | 0770/0775 directories refused (44) | OTX-25 | FIXED |
| Resolver/squid (QA) | harness | squid.conf and unbound.conf directives pinned exactly. `forward-tls-upstream: no`, `do-ip6: yes`, foreign `dns_nameservers`, or a widened `pilot_src` → red | OTX-26, OTX-20 | FIXED offline; live parse is a RESIDUAL |
| Guard coverage (QA NEW-4) | harness | /etc/t3boundary must be flat (recursive scan, any subdir, symlink, or FIFO → 45). Dir checks for /etc, /etc/ssh, sshd_config.d, /opt, and the versioned dirs plus their bin dirs. c7-peek.pem must be a regular, root-owned file with no group/other bits | OTX-25 | FIXED |
| Guard env (QA NEW-7) | harness | `#!/bin/bash -p`, PATH reset, PYTHON*/LD_*/BASH_ENV/ENV/IFS unset, `python3 -I -S`, absolute cut/cat | OTX-30 | FIXED |
| BC-5/BC-7 note | - | evidence/45-BC5-BC7-coverage.md | - | written |
| Unseen mutants | - | tests/mutant_sweep.py: 47 unseen mutants (guard 25, launcher 9, revoke 9, ACL sweep 2, config 2). First sweep: 23 killed, 24 survived. 22 survivors now have behaviour cases and named SW- variants (OTX-13/15/16/19/22/23/24). 2 argued: UG05 is equivalent (entry mode must equal 444/555, so group/other write is impossible) and UG18 was claimed untestable offline. That claim is WITHDRAWN in fix pass 3 (QA retest 2 R2-8): UG18 is tested in OTX-16 by running the guard's CODEX_CHECK with an expected uid different from the file owner (section 9). Re-sweep of the survivors on the final bytes: evidence/42-unseen-mutants.txt | OTX-13/15/16/19/22/23/24 | FIXED except UG05 (equivalent); UG18 FIXED in fix pass 3 |

## 9. Fix pass 3: CoS narrow FAIL on 7350a963 and QA retest 2 (QA-2026-12-07-ED-T3-0001-retest2) dispositions
Every row has a named case (green on the fix) and a red proof: either the same case fails on the 7350a963 bytes (evidence/50-red-on-7350a963.txt) or a named broken variant fails (evidence/53-test-variant-table.md). Rows marked "test gap" were already correct in 7350a963 (QA's probes agree); their red proof is the named variant.
| Item | Label | Change | Test | Disposition |
|---|---|---|---|---|
| N5 / R2-1 | harness | OT-13 recognises hash-manifest lines by format and scans the path in them; device-code pattern excludes line ranges (L190-L207); evidence/ and EVIDENCE.sha256 are scanned; evidence order fixed (ARTIFACTS.md) | OT-13 | FIXED |
| V01 / X-N2 | harness | nft `!=` rendered with its operator | OTX-15 | FIXED |
| V06 | harness | whole-rule, whole-chain compare | OTX-15 | FIXED |
| X-N1 | harness | rule order is compared (reordered lo:53 drop → 42/46) | OTX-15 | FIXED (test gap) |
| X-N4 | harness | conf chain header must say `priority 0` (46) | OTX-15 | FIXED (test gap) |
| N7 / X-N7 | harness | `nft -j list ruleset`; exactly one table, inet t3pilot_boundary; duplicate table object → 42 | OTX-15 | FIXED |
| V12 / X-T7 | graph | managed layer compared whole (feedback, otel, extra key) | OTX-16 | FIXED (test gap) |
| X-T4 | graph | key rule written in the guard (ARTIFACTS.md): analytics/feedback anywhere in the normalized segment, otel as token prefix; no false positive on hotel/motel_rate/model | OTX-16 | FIXED (fullwidth and hotel cases red on 7350a963) |
| F-D4f / R2-3 | graph | symlinked CODEX_HOME, symlinked ancestor folder, directory symlink in the work tree → 43 | OTX-16 | FIXED |
| NEW-2 | graph | unicode-escaped key case + broken variant (raw-text matching) | OTX-16 | FIXED |
| UG18 / R2-8 | harness | CODEX_CHECK run with an expected uid ≠ file owner refuses; owner-check-removed variant passes | OTX-16 | FIXED; "untestable" claim withdrawn |
| V22/V23, X-P1 / R2-5 | harness | every python3 call `-I -S` (guard x3, regen.sh, run-suite-on-copy.sh); guard and launcher `cd /`; drop-`-I` variant per call site with hostile json.py/re.py/tomllib.py in cwd; static check for bare calls | OTX-30, OTX-18 | FIXED |
| V27 / N6 | harness | c7-peek.pem exactly root:proxy 0640; CREDENTIALS.json C7 agrees | OTX-25 | FIXED |
| V31 | loop | `timeout -k 5` on every t3 call; TERM-ignoring list is killed | OTX-13 | FIXED |
| V34 | loop | connect-device object with any extra key fails closed | OTX-14 | FIXED |
| X-R3 / R2-6 | loop | an entry left in connect-device counts whatever its list (waiting/trusted) or status (waiting, pending, approved, authorizing, expired, revoked, unknown, none) → 81 + fallback | OTX-14 | FIXED (test gap) |
| V40 | loop | "Managed policy applies." only from this start (`--since @start`) | OTX-24 | FIXED |
| H2 | loop | APPLIES_WAIT site constant (2 s in staging) | OTX-24 | FIXED |
| H3 | harness | process-group kill for every staged script and for each mutant | OTX-29 | FIXED |
| R2-2 / .pyc | harness | tests/__pycache__ removed; `-B` + dont_write_bytecode; OTX-12 fails on ANY unpinned file; OTX-28 fails on __pycache__ | OTX-12, OTX-28 | FIXED |
| Disclosure | doc | offline-run.txt.sha256 removal disclosed (ARTIFACTS.md); MAPPING evidence 30-33 citation fixed | - | FIXED |
| R2-10 stale citations | doc | MAPPING ED-F4 and managed_config.toml cite layer_io.rs L21-L22 / L220-L234 and local.rs L190-L207 (evidence/codex-precedence-INDEX.md) | - | FIXED (UNVERIFIED against upstream offline; matches the index) |
| README Codex caveat | doc | compile-time managed path, LoaderOverrides tests-only, CODEX_HOME moves only the user layer; 43 is the backup control; recheck on version bump | - | FIXED |
| R2-9 process | - | edits moved to a working copy; live restored to 7350a963 until the single frozen copy-back | - | FIXED |
| Unseen batch 3 | - | tests/mutant_sweep.py M3: 42 fresh mutants (guard 21, launcher 7, revoke 7, ACL sweep 2, config 5). First run: 21 killed, 21 survived. 17 survivors got behaviour cases + SW3- variants; re-sweep on the final bytes kills them. 4 argued equivalent (UH21, UK05, UJ05, UJ06; ARTIFACTS.md) | OTX-14/15/17/24/26 | FIXED except 4 equivalent |
