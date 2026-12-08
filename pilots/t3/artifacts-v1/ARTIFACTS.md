# Artifact index (A1-A11 per M-0247 3.1, plus supporting artifacts)

SHA-256 of each file as committed. Full coverage of every file: HASHES.sha256.

| ID | Artifact | Bundle path | Image path | Owner | Mode | SHA-256 |
|---|---|---|---|---|---|---|
| A1 | Guard | `image/opt/t3/sbin/t3-guard` | `/opt/t3/sbin/t3-guard` | root:root | 0555 | `435e06b6c72ba72696b614711302a08dac0308912ecf077c9db3bc9c17e4e4e6` |
| A2 | Launcher (exact argv) | `image/opt/t3/sbin/t3-launch` | `/opt/t3/sbin/t3-launch` | root:root | 0555 | `a5dd49f317d8d13278ff86e6fdaae90d7f5b352edfa374594aa2f3a36daf59e8` |
| A3 | Managed policy, PRODUCTION (H_prod) | `image/etc/t3code/policy.json` | `/etc/t3code/policy.json (prod image)` | root:root | 0444 | `3b693965dcfa82fe66a6668f147706fde69326bfeb962757e00664163867a6b7` |
| A4 | Managed policy, TEST (H_test) | `test-image/etc/t3code/policy.json` | `/etc/t3code/policy.json (test image only)` | root:root | 0444 | `bbe71dea9ad19f907fc29877aea02b471df6623cf5f351bfc6c01088adf49260` |
| A5 | T3 manifest | `image/opt/t3/etc/t3-manifest.tsv` | `/opt/t3/etc/t3-manifest.tsv` | root:root | 0444 | `137c418706785339c4c86044b7248bba989e7fe5577527613b6baae2156d9f42` |
| A6 | Boundary: nftables (default drop v4+v6) | `image/etc/t3boundary/nftables.conf` | `/etc/t3boundary/nftables.conf` | root:root | 0444 | `effaea99a6dfa37315fa7d662204a64fbad9f8fb96347b1b250a6b820ed0c9f7` |
| A6 | Boundary: squid (CONNECT+SNI, splice-only) | `image/etc/t3boundary/squid.conf` | `/etc/t3boundary/squid.conf` | root:root | 0444 | `2a85b8ee23e4f4483da0dea7955c5189c096008f0bc79bcfb4ef5ea4eb4eafb2` |
| A6 | Boundary: unbound (default refuse) | `image/etc/t3boundary/unbound.conf` | `/etc/t3boundary/unbound.conf` | root:root | 0444 | `f3a203af47735162aee09a847b63dfce3b0e525b501eee174614e019a6fde506` |
| A6 | Boundary: allowlist | `image/etc/t3boundary/allowlist.txt` | `/etc/t3boundary/allowlist.txt` | root:root | 0444 | `58a387d3c3561edb17552649bc1aa75fe706092f010dd500555509b9c5279306` |
| A6 | Boundary: analytics/DoH deny list | `image/etc/t3boundary/deny-analytics.txt` | `/etc/t3boundary/deny-analytics.txt` | root:root | 0444 | `09e72b2a25012aa256cd59adc8621d2eba3d8b872ccc824c18f1783d9d770029` |
| A6 | Boundary: required-host justification | `image/etc/t3boundary/required-hosts.txt` | `(build record)` | - | - | `3022f139a8e4f052212475eecce38bf31bd293756398a45c42bcffff85cb4156` |
| A6 | Route template (PENDING, guard refuses) | `image/etc/t3boundary/route.conf.PENDING` | `/etc/t3boundary/route.conf` | root:root | 0444 | `8b9f5dcc4c76f26ad9da6b82cc951c9d06b936a148b0e208f7665c36414a348a` |
| A6 | Resolver route template (PENDING) | `image/etc/t3boundary/unbound-route.conf.PENDING` | `/etc/t3boundary/unbound-route.conf` | root:root | 0444 | `d1effb53497a45d4c9eb28f4c9a51fb751d781363e612a7e2e239d64fa2c3d68` |
| A6 | sshd drop-in (forward to 127.0.0.1:3773 only) | `image/etc/ssh/sshd_config.d/t3pilot.conf` | `/etc/ssh/sshd_config.d/t3pilot.conf` | root:root | 0444 | `8d65a813af0913e5b2cf9a877d1b9206c89268fa924bec51dc1a31ede361d6cd` |
| A6 | t3fwd authorized_keys template (C4 public key only) | `image/etc/ssh/t3fwd_authorized_keys.template` | `/home/t3fwd/.ssh/authorized_keys` | root:t3fwd | 0440 | `ab5221418f04224be8b5ff58f96501b23d3ece2067b04d7ba8301d77972c1681` |
| A7 | Locked settings (T3) | `image/opt/t3/etc/locked-settings.json` | `/opt/t3/etc/locked-settings.json` | root:root | 0444 | `2e1af3510d2bb7b275bc36d748d7944f6ad261342d4454342c045ebc1a669a00` |
| A7 | Codex system config (analytics off) | `image/etc/codex/config.toml` | `/etc/codex/config.toml` | root:root | 0444 | `03701d0f075ade00d69899abff565cc77eaa1b615668bc067169dd17d1178efc` |
| A7 | Codex legacy managed config (outranks user/project layers; D4) | `image/etc/codex/managed_config.toml` | `/etc/codex/managed_config.toml` | root:root | 0444 | `c4d383012ab5a96cc232b9c4fa71a63743292f3ab810cba019a0222f6424cc11` |
| A8 | Port constant record (3773 from bc0f04da) | `image/opt/t3/etc/a8-port.json` | `/opt/t3/etc/a8-port.json` | root:root | 0444 | `0047f13190de12d551733fe5f0bb836f4aed4061d63c466ebff8c4a1c8f27bda` |
| A9 | Codex manifest | `image/opt/codex/etc/codex-manifest.tsv` | `/opt/codex/etc/codex-manifest.tsv` | root:root | 0444 | `35feede91209632fddc6100c751df77d1847f94cee589e50fa4d199cd1d831ed` |
| A10 | Build definition | `build/build-image.sh` | `(build record)` | - | - | `0ab45cfd200a1e460b10f50ccde9cc49ddee20a54c445792f46adf5cf1df0f4f` |
| A10 | Build log template | `build/build-log.template.json` | `(build record)` | - | - | `9398d91f63bf9baea1603669d20e76c657433bd7d086d9e2b7a141e2a9a2aa7d` |
| A10 | Manager env record (PENDING-BUILD) | `image/opt/t3/etc/manager-env.expected` | `/opt/t3/etc/manager-env.expected` | root:root | 0444 | `7f4fc10b450985f7cb9ef6519e5f86a7247cf8e5d2a1c3d81e1ee7a5c7b73d8b` |
| A11 | Sandbox exception register (L4: none) | `build/sandbox-exceptions.md` | `(build record)` | - | - | `f5c12d7d5652332bd60f40d14ddef96ae4fe8cfd37546063bc42f38725f98986` |
| S4 | Revoke (stop-first, fallback) | `image/opt/t3/sbin/t3-revoke` | `/opt/t3/sbin/t3-revoke` | root:root | 0555 | `a3bf8bcbadd403c33975895d04cb21007911967b78f752eb5bb46f1f4b7fb7ef` |
| M1 | ACL/world-read sweep | `image/opt/t3/sbin/t3-acl-sweep` | `/opt/t3/sbin/t3-acl-sweep` | root:root | 0555 | `d2aae989881864fd2f0d6a1d5ba077d7f5a43e8134c804606bd390e04bf5ca96` |
| - | Image mode marker | `image/opt/t3/etc/image-mode` | `/opt/t3/etc/image-mode` | root:root | 0444 | `abbcad3f278f4fcf70d169ff8f29704f69c4ec5902048b072b6ff0c8d929475b` |
| CL | Profile cleanup CL1/CL2 (C3+C6) | `operator/t3pilot-profile-cleanup.sh` | `operator host` | operator | 0500 | `6996b6b9ee1c0473b12b84b06be63beb811a0c2579a6cdbbb834d4a18120151c` |
| C4 | Operator forward (exact ssh argv) | `operator/t3pilot-forward.sh` | `operator host` | operator | 0500 | `81f05ddafce199257bd2f6269740a8ec2f31b15065b645b40886b414427b68bf` |
| R | Revocation order runbook | `operator/README-revocation.md` | `-` | - | - | `441168511b16b57773dc06fe490576d4d47afecd6c9c69b173919b14d369bdd5` |
| - | Credential matrix | `CREDENTIALS.json` | `-` | - | - | `8cc97e7a18df017c8049fdcbfcbdc167a698ec45bcb05e019142af3b7e6d7f2d` |
| - | Upstream pins | `PINS.json` | `-` | - | - | `cd44b8fba6a06166d042f76bce7607d94f4a5d32ba69e5d9fa4bcbffecf4d70a` |
| - | Boundary spec | `BOUNDARY-SPEC.md` | `-` | - | - | `3923e3e8521e5b29cab196cbe52b2118e75fc35865770ab24c106c93ca8d54cd` |
| - | Teardown record schema | `records/teardown-record.schema.json` | `-` | - | - | `03f7afab5b118a5c2260d07570fcd8c750b092fef86f0e4aa673e3fc780bded0` |
| - | Start proof schema | `records/start-proof.schema.json` | `-` | - | - | `6f721b6aefe438bfebca1a625e7598ddaf51c5a9cd28bf2495043ea1b1161fcb` |
| - | Offline harness (separate test policy lives in test-image/) | `tests/run_offline_tests.py` | `-` | - | - | `1ce182aca053cf1969847ffe02492171ce30db3c39ed7456af455ae2ae90f55b` |
| - | Offline harness: D1-D12, QA-1/QA-2 and QA-survivor tests | `tests/extra_tests.py` | `-` | - | - | `ddaba23e1350270ba5899ac79b789d0946de39ef3f13f5e42521b75a5713e723` |
| - | Unseen mutant sweep (not part of the red->green suite) | `tests/mutant_sweep.py` | `-` | - | - | `39a9b02127ea64be829dbd7d8f65ca31b93bd63dd402eb51968623078b65fe46` |
| - | Suite runner: copy-only, process-group timeouts (fix pass 3) | `tools/run-suite-on-copy.sh` | `-` | - | - | `x` |
| - | EVIDENCE.sha256 generator (fix pass 3 evidence order) | `tools/regen-evidence.sh` | `-` | - | - | `x` |
| - | Bundle checkout file modes (chmod after checkout; an API push cannot carry modes) | `MODES.tsv` | `-` | - | - | `see HASHES.sha256` |

Build-time rows (PENDING-BUILD in A5/A9; guard refuses until filled): /opt/t3/0.1.13/bin/t3, /opt/codex/0.174.0/bin/codex, route.conf, unbound-route.conf, manager-env.expected.
Test policy separation: A4 is only in the test image; it differs from A3 only by `organization` (names the test workspace), so H_test != H_prod (OT-03, OT-11). T3 on Linux reads one fixed path (/etc/t3code/policy.json), so separation is by image, not by path.

Bundle-checkout modes: MODES.tsv. Disclosure: the public-safety pass (tools/regen.sh chmod) changed 10 files from their earlier bundle modes to 0755: build/build-image.sh, image/opt/t3/sbin/{t3-guard,t3-launch,t3-revoke,t3-acl-sweep}, operator/{t3pilot-forward.sh,t3pilot-profile-cleanup.sh}, tools/regen.sh (all 0555 -> 0755) and tests/run_offline_tests.py, tools/gen_manifest.py (0644 -> 0755). These are bundle checkout modes only; image install modes are the Mode column above and the A5/A9 manifests (guard exit 35 on mismatch).
Evidence digests: EVIDENCE.sha256 (covers evidence/ except offline-run.txt; see the evidence order below). HASHES.sha256 covers every bundle file except EVIDENCE.sha256 (cycle break: each evidence file states the HASHES.sha256 digest it ran on).

Runtime requirements on the image (N4): python3 >= 3.11 (tomllib; the guard runs it as `python3 -I -S`), coreutils, findutils, grep, nftables, jq, acl. Listed in build/build-image.sh step 9.
Guard exit codes added in fix pass 2: 46 = on-disk /etc/t3boundary/nftables.conf differs from the guard's pinned ruleset; 43 now also covers a missing/non-exact managed_config.toml, TOML parse failure, symlinked or non-regular Codex config, and work-tree symlinks; 45 covers any subdirectory/symlink/non-regular entry under /etc/t3boundary and c7-peek.pem ownership/mode; 35 covers manifest rows whose mode is not 444/555.

## Residuals (open; not claimed)
- D8: unbound transparent zones also forward subdomains of the 3 pinned names.
- D10: SIGKILL of the launcher cannot be trapped (the unit is not stopped).
- D12: build steps 4-8 unimplemented; build-image.sh refuses (90).
- BC-1: cosign tool provenance and exact certificate SAN OPEN; nothing verified.
- BC-3: R1 Codex sign-out command (unverified), R2 provider-side revoke surface, R3 refused-call proof, R5 dedicated-account/no-revoke-all decision remain OPEN (MAPPING.md BC-3, operator/README-revocation.md).
- nftables, squid and unbound configs are pinned and statically parsed by the harness, never parsed by the real daemons (no live parse offline).
- N1: the loaded-ruleset JSON fixture follows libnftables-json(5) (counter object {"packets","bytes"}, `in` op for bitmask matches, meta keys oif/oifname). Calibration against real `nft -j list ruleset` output is OPEN; points not stated in that manpage are inference.
- Codex managed-config layer (as verified by the CoS on openai/codex 2d42293d; this bundle quotes the excerpts in evidence/codex-precedence-INDEX.md): on Unix the managed path is a compile-time constant, /etc/codex/managed_config.toml (layer_io.rs L21-L22, L220-L234). LoaderOverrides is set only in tests, and CODEX_HOME moves only the user layer. So for 0.174.0 the root-owned 0444 managed layer, pinned exactly by the guard, is the primary control. Guard exit 43 (refusing analytics/feedback/otel keys in every pilot-writable layer) is the backup control. Both must be rechecked on any Codex version bump: upstream calls the legacy managed file "being phased out". Nothing here was executed against a Codex binary.
- Guard environment hygiene (bash -p, PATH reset, PYTHON*/LD_*/BASH_ENV unset, python3 -I -S) covers callers other than the launcher; a root caller who controls LD_PRELOAD before bash starts is outside the threat model (the launcher re-execs under env -i).
- C1: root ownership of the image files is not testable offline (the harness substitutes the current uid). The guard's owner checks themselves ARE tested, by giving the check an expected uid that differs from the file owner (UG18, OTX-16; stat-stub cases in OTX-23).

## Fix pass 3 additions
- Guard exit 12: cannot `cd /`. Launcher exit 13: cannot `cd /`. Both now run in `/` ("$ROOT/"), never in the caller's working directory (V23).
- c7-peek.pem (N6/V27): CREDENTIALS.json C7 is the policy, root:proxy 0640. squid runs as user proxy and must read the key, and nobody else may. The guard now requires exactly owner root, group `proxy` (site constant PEM_GROUP) and mode 0640, and refuses 45 otherwise. Fix pass 2 required "no group/other bits", which contradicted C7 and would have refused the correct file. That squid reads the key as proxy is inference, not verified live.
- N7: the guard reads the WHOLE ruleset (`nft -j list ruleset`). Any table other than inet t3pilot_boundary, and any chain outside it (hooked or not), is refused (42). Exit 41 now means the ruleset could not be read.
- X-N1/X-N4/X-N7 (QA retest 2): rule order is part of the compare (a reordered lo:53 drop is refused), the nftables.conf chain header must say `priority 0` (46), and a duplicate inet t3pilot_boundary table object is refused (42).
- X-T4 Codex key rule (guard CODEX_CHECK `segment_is_bad`, applied to every segment of every parsed key path): NFKC-normalize, split camelCase, casefold, split into tokens on anything not [0-9a-z]. Refuse if the joined tokens contain `analytics` or `feedback` anywhere, or if any token starts with `otel`. So analytics_enabled, disable_feedback, [otel_exporter], otelExporter, AnalyticsEnabled and fullwidth ＡＮＡＬＹＴＩＣＳ are refused (43); hotel, motel_rate and model are not. Limit: homoglyphs outside a-z after NFKC (for example a Cyrillic "а") split tokens and are not matched; the managed layer still outranks them.
- F-D4f: a symlinked folder anywhere on the Codex walk is refused (43): CODEX_HOME (~/.codex) itself, any ancestor of the work tree (/home/t3pilot/work, /home/t3pilot, /home), and any directory symlink inside the work tree.
- X-P1: every python3 call in every shell script runs as `python3 -I -S` (guard: conf, loaded and Codex checks; tools/regen.sh; tools/run-suite-on-copy.sh). OTX-30 has a static check that fails on any bare call, and a drop-`-I` variant per guard call site with a hostile json.py/re.py/tomllib.py in the guard's working directory.
- Unpinned files (R2-2): OTX-12 now fails on ANY file in the bundle that is not pinned. HASHES.sha256 pins everything except itself, EVIDENCE.sha256 and evidence/; EVIDENCE.sha256 pins evidence/* except evidence/offline-run.txt. Nothing else is excluded (no __pycache__, no .pyc).
- Unseen batch 3 (tests/mutant_sweep.py M3, 42 fresh mutants, evidence/51): 21 killed on first run. 17 survivors now have behaviour cases and SW3- named variants (OTX-14/15/17/24/26). 4 are argued equivalent: UH21 (c7-peek.pem symlink check removed; the recursive boundary scan refuses every symlink, 45), UK05 (stop_and without systemctl stop; the EXIT trap stops the unit whenever no proof was written), UJ05 (fallback realpath containment removed; symlinks under the base dir and on base/userdata are already refused, so nothing can resolve outside), UJ06 (quarantine mv failure ignored; the post-move check refuses with 82 if any candidate is still in place).
- Launcher APPLIES_WAIT (site constant, 30 on the image) bounds the wait for the "Managed policy applies." line. That line must come from this start (`--since @<start>`, V40).

## Evidence order (N5) and a disclosure
0. All fix-pass-3 edits were made on a working copy (engineering/T3/fp3-work/artifacts-v1), never in this directory. When frozen, it was copied back here once; `sha256sum -c HASHES.sha256` was checked after the copy.
1. `tools/regen.sh` (HASHES.sha256 and MODES.tsv final).
2. Evidence files written (full suite run on a fresh copy of the frozen bytes, red-on-7350a963 run, unseen mutant batch, test-variant table).
3. `bash tools/regen-evidence.sh`: EVIDENCE.sha256 covers evidence/* except offline-run.txt. `tools/regen.sh` is re-run and must leave HASHES.sha256 unchanged.
4. LAST: `bash tools/run-suite-on-copy.sh evidence/offline-run.txt --upstream <abs>`. It runs on a fresh copy of the final bytes, and its OT-13 scans every file, evidence/ and EVIDENCE.sha256 included. Its header records the HASHES.sha256 and EVIDENCE.sha256 digests it ran on.

offline-run.txt is not listed in EVIDENCE.sha256 (it is written after it), so its sha256 is given in the delivery report.
Disclosure: fix pass 2 deleted `evidence/offline-run.txt.sha256` along with evidence 30-34. It pinned the pre-fix-pass-2 offline-run.txt, which was superseded. The file is kept unchanged in artifacts-v1.pre-fixpass2-snapshot/evidence/. It was not replaced by an equivalent file at the time; from fix pass 3 the order above takes its place.
