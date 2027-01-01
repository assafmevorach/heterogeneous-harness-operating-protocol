#!/bin/bash
# Regenerate A5/A9 manifests from the bundle, then HASHES.sha256 over every file except evidence/ and itself.
set -euo pipefail
cd "$(dirname "$0")/.."
# Restore executable intent (an API push cannot carry file modes). Modes here are for the
# bundle checkout only; image install modes are the ones in the A5/A9 manifests.
chmod 0755 image/opt/t3/sbin/t3-guard image/opt/t3/sbin/t3-launch image/opt/t3/sbin/t3-revoke image/opt/t3/sbin/t3-acl-sweep \
  operator/t3pilot-forward.sh operator/t3pilot-profile-cleanup.sh build/build-image.sh tools/regen.sh \
  tools/gen_manifest.py tests/run_offline_tests.py
python3 -I -S tools/gen_manifest.py image 0 image/opt/t3/etc/t3-manifest.tsv $(awk '$1=="T3"{print $2}' tools/manifest-specs.txt)
python3 -I -S tools/gen_manifest.py image 0 image/opt/codex/etc/codex-manifest.tsv $(awk '$1=="CX"{print $2}' tools/manifest-specs.txt)
# Bundle checkout modes (MODES.tsv): regenerated after the chmod above, before HASHES.
{ echo "# ED-T3-0001 bundle file modes (bundle checkout). An API push cannot carry file modes; apply these with chmod after checkout."
  echo "# Image install modes are separate: see the mode column of image/opt/t3/etc/t3-manifest.tsv and image/opt/codex/etc/codex-manifest.tsv."
  printf '# mode\tpath\n'
  find . -type f ! -path './evidence/*' ! -name HASHES.sha256 ! -name EVIDENCE.sha256 ! -name MODES.tsv ! -path '*/__pycache__/*' -printf "%m %p\n" \
    | awk '{sub(/^\.\//,"",$2); printf "%04d\t%s\n",$1,$2}' | LC_ALL=C sort -k2
} > MODES.tsv
# HASHES excludes EVIDENCE.sha256 (and evidence/): evidence states the HASHES digest it was run on, so
# HASHES must not depend on evidence (that would be a cycle). EVIDENCE.sha256 pins evidence/ separately.
find . -type f ! -path './evidence/*' ! -name HASHES.sha256 ! -name EVIDENCE.sha256 ! -path '*/__pycache__/*' | sed 's|^\./||' | LC_ALL=C sort | xargs -d '\n' sha256sum > HASHES.sha256
