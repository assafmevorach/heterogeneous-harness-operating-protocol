<!-- Evidence for bundle HASHES.sha256 sha256 7350a96320deb22106616913f9b33fd94ec4a184bbce54a239dfb3825266a4ad -->
# BC-5 (egress) and BC-7 (files, hashes, guard): coverage after fix pass 2

Source: QA retest 1 (QA-2026-12-07-ED-T3-0001-retest1.md), section 7. QA marked both FAIL (harness). This note maps each item QA raised to the change made and the test that now holds it. The test IDs are in 43-test-variant-table.md, and the red/green proof is in offline-run.txt (variants) and 41-red-on-f4e67337.txt (old bytes).

## BC-5 Egress
| QA item | Change | Test (variant names) |
|---|---|---|
| 4 NFT_CHECK weakenings survive (F-D3b extra chains, F-D3c hook, F-D3d sets/maps, F-D3e multi-key comment) | Guard NFT check rewritten. One canonical pin is written in nftables.conf syntax. The loaded `nft -j` JSON is rendered back to that syntax and compared rule-for-rule. Chain set, hook, type, policy and priority 0 are all checked. Any set/map/flowtable/element object is refused. Only a single-key `{"comment":..}` statement is dropped, and any other unknown statement renders as `<UNKNOWN:..>` | OTX-15 (F-D3b, F-D3c, F-D3d, F-D3e, chain priority) |
| U06 (CoS) final drop -> accept | Content compare, not counts. Independent invariants: the last rule of output/input must be a drop, with no bare accept. New check 46: the on-disk nftables.conf must equal the pin | OTX-15 (U06 count compare, conf check neutered, invariant removed) |
| N1 (CoS) oif/iif and counters | Pin == nftables.conf (oif/iif). Counter packet/byte values are normalized out. The fixture follows libnftables-json(5). Live calibration is a residual | OTX-15 (N1 counter values, oifname collapsed) |
| F-E2n pilot_src ::/0, F-E13n dns_nameservers | squid.conf directives pinned exactly | OTX-26 (F-E2n, F-E13n, privacy lines) |
| F-E5n forward-tls-upstream no | unbound-route template pinned exactly | OTX-20 (F-E5n), OTX-26 |
| F-E6n do-ip6 yes | unbound.conf directives pinned exactly | OTX-26 (F-E6n) |
| Live nft/squid/unbound parse, D8 subdomain forwarding | Not testable offline | RESIDUAL (unchanged) |

## BC-7 Files, hashes, guard
| QA item | Change | Test |
|---|---|---|
| U26/F-M2 0666, F-M1 4755 regenerated into MODES | OTX-28 now enforces an explicit mode policy: the 10 named scripts are 0755 and every other file is 0644. That rules out setuid/setgid/sticky and any group/other write | OTX-28 (U26/F-M2, F-M1, non-script 0755) |
| F-M3 manifest spec grants 4555 | Guard refuses any manifest row mode other than 444/555 (35). OTX-28 checks manifest-spec and generated manifest modes | OTX-23 (F-M3), OTX-28 (F-M3) |
| F-QA1b unlisted-file scan top level only, NEW-4 sub/squid.conf, empty 0777 subdir | /etc/t3boundary must be flat. Any subdirectory, symlink or non-regular entry gives 45 | OTX-25 (F-QA1b) |
| F-QA1c 0770/0775 accepted | Test cases added (the artifact already refused them) | OTX-25 (F-QA1c) |
| NEW-4 bin dirs, sshd_config.d, versioned dirs | Directory list extended: /etc, /etc/ssh, /etc/ssh/sshd_config.d, /opt, /opt/t3/0.1.13(/bin), /opt/codex/0.174.0(/bin) | OTX-25 (binary and sshd dirs) |
| NEW-4 c7-peek.pem symlink | Symlink refused (45). If present it must be a regular, root-owned file with no group/other bits | OTX-25 (c7-peek.pem permission) |
| NEW-7 PYTHONPATH shadowing | Guard: `#!/bin/bash -p`, PATH reset, PYTHON*/LD_*/BASH_ENV/ENV unset, python3 `-I -S`, cut/cat absolute | OTX-30 (python3 without -I -S + PYTHONPATH kept, caller PATH + unqualified cut, no -p) |
| H1: OTX-13/14 had 0 broken copies; 13 tests unproven; OTX-29 no red | Broken variants are merged, never overwritten. The harness fails any test with zero variants. A variant that cannot be built counts as NOT red. Every test now has variants | All tests (see 43) |
| C1 root ownership | Not testable offline (the harness uses the current uid in place of root) | RESIDUAL |

Open after this pass: see ARTIFACTS.md "Residuals".
