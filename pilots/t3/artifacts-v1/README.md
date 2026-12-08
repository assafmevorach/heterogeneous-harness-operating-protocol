# HHOP T3 pilot: offline artifact bundle v1 (ED-T3-0001)

Engineering Director deliverable under GPT-HHOP2-GATEC-20261207-02 (family-history #37, comment 7494116670): the A1-A11 offline artifacts and OT-01..OT-13 negative tests defined in M-0247 (7493980843), for Gate C v3.0 Option D. This bundle is for independent review by GPT-6, Muse and Grok. **It is not an approval, and it does not move any gate.**

## Read in this order
1. `00-DONE-WHEN.md`: checks written before the artifacts (K-0062).
2. `ARTIFACTS.md`: every artifact with image path, owner, mode and SHA-256.
3. `MAPPING.md`: K-0142 build conditions (BC-1..BC-7), every K-0142 finding ID, GPT-6 Dec 4 gaps, GPT-6 residuals, ED findings; OPEN rows explicit.
4. `BOUNDARY-SPEC.md`, `CREDENTIALS.json`, `PINS.json`, `build/sandbox-exceptions.md`.
5. `tests/run_offline_tests.py` (+ `tests/extra_tests.py`) and `evidence/offline-run.txt`. Fix pass 2 evidence: `evidence/41-red-on-f4e67337.txt` (new cases red on the previous bytes), `evidence/42-unseen-mutants.txt`, `evidence/43-test-variant-table.md`, `evidence/44-run-context.txt`, `evidence/45-BC5-BC7-coverage.md`, `evidence/codex-precedence-INDEX.md` (commit-pinned Codex excerpts). Fix pass 3 evidence: `evidence/50-red-on-7350a963.txt` (fix-pass-3 tests GREEN-only on the 7350a963 bytes), `evidence/51-unseen-mutants-batch3.txt` (+ .json; 42 fresh mutants and the survivor re-sweep), `evidence/52-full-suite-run.txt` (full suite on a fresh copy of the frozen bytes), `evidence/53-test-variant-table.md` (item → test → variants → red/green). Fix-pass-2 files 41-45 are kept as the record of that pass (they name the digests they ran on). Every evidence file names the HASHES.sha256 digest it ran on.

## Run the tests
After a fresh checkout, restore executable bits first (the API push cannot carry file modes):
```
chmod +x image/opt/t3/sbin/* operator/*.sh build/build-image.sh tools/regen.sh tools/gen_manifest.py tests/run_offline_tests.py
# or simply: bash tools/regen.sh   (it applies the same chmod)
```
Then:
```
tools/regen.sh                                                   # manifests + MODES.tsv + HASHES.sha256
bash tools/run-suite-on-copy.sh /tmp/run.txt --upstream "$PWD/../upstream"     # full suite, on a fresh temp COPY
bash tools/run-suite-on-copy.sh /tmp/sweep.txt --sweep 3 /tmp/sweep.json 4    # optional: unseen mutant batch 3 (slow)
sha256sum -c HASHES.sha256 && sha256sum -c EVIDENCE.sha256
```
Process rule (fix pass 3): the suite and the mutant sweep refuse to run unless started through `tools/run-suite-on-copy.sh`. It copies the bundle to a fresh temp dir, checks that the copy is identical (`diff -r`), runs there, and deletes the copy. Every staged script runs in its own process group with a hard timeout, and on timeout the whole group is SIGKILLed, so no hung guard outlives its test. No bytecode is written (`-B`, `dont_write_bytecode`), and OTX-28 fails if any `__pycache__` ships.

Evidence order (fix pass 3, N5):
1. Edit, then run `tools/regen.sh` (HASHES.sha256 is final).
2. Write the evidence files.
3. Run `bash tools/regen-evidence.sh`. EVIDENCE.sha256 covers evidence/ except offline-run.txt.
4. Last, run the suite on a copy into `evidence/offline-run.txt`. Its OT-13 scans every file, EVIDENCE.sha256 and evidence/ included. Its header records the HASHES.sha256 and EVIDENCE.sha256 digests it certified.

Nothing is written after step 4, so offline-run.txt is pinned by its own sha256 in the delivery report. All fix-pass-3 edits were made on a working copy and copied back once, frozen (ARTIFACTS.md, evidence order).
OTX-12 fails on any file that is not pinned (HASHES.sha256 for everything outside evidence/, EVIDENCE.sha256 for evidence/ except offline-run.txt). OTX-30 fails on any python3 call in a shell script that is not `python3 -I -S`.
The harness needs Python 3.11+ (tomllib), coreutils and jq. It stages copies of the real scripts under a temp root, with external tools (nft, systemd-run, journalctl, ss, id, systemctl, runuser, t3) replaced by stubs; it asserts the staged scripts differ from the real ones only inside the SITE CONSTANTS block. Without `--upstream`, the A8 source cross-check uses the recorded hash only. Upstream snapshot needed: `apps/server/src/config.ts` from pingdotgg/t3code at bc0f04da94f64b5e487c598761a43b4cf06b2ac9.

## VERIFIED offline (by the harness, on these files)
Guard refusals and exit codes; launcher exact argv, env hygiene and sandbox properties; policy content and test/prod separation; locked settings; Codex analytics-off keys; preview tunnel/Connect off; revoke order and fallback; ACL/world-read sweep; teardown and start-proof record shapes; boundary fail-closed assertions in config; credential matrix classes; no unsigned Codex fallback; no secrets; full hash coverage.

## UNVERIFIED or OPEN (not claimed)
- Upstream pins (T3 v0.1.13 asset digest, Codex 0.174.0 package and Sigstore bundle digests): **as reported by GitHub, not independently verified**. Nothing was downloaded.
- T3 upstream signature: none found → trust anchor OPEN. Base image: OPEN. cosign tool provenance and exact certificate SAN: OPEN.
- Config parse validity (nftables, squid, unbound, sshd): not run offline.
- Codex key rule (X-T4): homoglyphs outside a-z after NFKC (for example a Cyrillic "а" in "analytics") are not matched by guard exit 43; the root-owned managed layer still outranks them. squid reading c7-peek.pem as group proxy is inference (not run live).
- nft JSON shape (N1): the loaded-ruleset fixture follows libnftables-json(5); calibration against real `nft -j list ruleset` output is OPEN (inference).
- Codex managed-config layer (as verified by the CoS on openai/codex 2d42293d; this bundle quotes the excerpts in evidence/codex-precedence-INDEX.md): on Unix the managed path is a compile-time constant, /etc/codex/managed_config.toml (layer_io.rs L21-L22, L220-L234). LoaderOverrides is set only in tests, and CODEX_HOME moves only the user layer. So for 0.174.0 the root-owned 0444 managed layer, pinned exactly by the guard, is the primary control. Guard exit 43 (refusing analytics/feedback/otel keys in every pilot-writable layer) is the backup control. Both must be rechecked on any Codex version bump: upstream calls the legacy managed file "being phased out". Nothing here was executed against a Codex binary.
- T3 policy key acceptance (`t3 policy check`), `auth * --json` shape, state paths for the fallback, in-archive binary paths, Codex sign-out command (R1), Codex config layer precedence, required Codex hosts (CANDIDATE).
- Route values (route.conf, unbound-route.conf: PENDING-ROUTE; guard refuses until filled), destroy attestation mechanism, owner spend packet (V6).
- Root ownership and every runtime proof (C1-C5 in D, E-01..E-15, Gate E).

## Publication
Publication status: pending: to be pushed to the public HHOP repo by owner decision once write access exists. Public-safety scanned before push: no secrets, keys, fingerprints, account or project IDs, emails, personal or family-history data, live IPs or hostnames (route values are RFC 5737 placeholders), or local box paths.

## Statement
Nothing was installed, authenticated, provisioned or exposed. No release binary or image was downloaded. No account, listener, service or permission change was created. No real family-history data and no secrets are in this bundle (OT-13 checks every file on every run). This is not an approval.
