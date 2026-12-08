#!/bin/bash
# Fix pass 3 (N5 ordering). EVIDENCE.sha256 pins every evidence file EXCEPT evidence/offline-run.txt.
# offline-run.txt is produced LAST by a suite run on a copy of the final bytes. That run's OT-13
# scans EVIDENCE.sha256 and all of evidence/, and its header records the HASHES.sha256 and
# EVIDENCE.sha256 digests it certified. Order: tools/regen.sh -> write evidence -> this script ->
# bash tools/run-suite-on-copy.sh evidence/offline-run.txt ... (nothing is written after that).
set -euo pipefail
cd "$(dirname "$0")/.."
LC_ALL=C find evidence -maxdepth 1 -type f ! -name offline-run.txt -print | LC_ALL=C sort | xargs -d '\n' sha256sum > EVIDENCE.sha256
