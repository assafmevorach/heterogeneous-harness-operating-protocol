#!/bin/bash
# Fix pass 3 process rule: the offline suite and any mutant sweep NEVER run inside the live bundle.
# This copies the bundle (every byte, evidence/ included) to a fresh temp dir, checks that the copy is
# identical, runs there, writes the output to OUT, and deletes the copy. Every staged script inside
# the harness runs in its own process group with a hard timeout (tests/run_offline_tests.py run_pg).
# Usage: bash tools/run-suite-on-copy.sh OUT [--sweep BATCH OUT.json J] | [harness args...]
#        (pass --upstream as an ABSOLUTE path; the copy is not next to ../upstream)
set -uo pipefail
out=$(realpath -m -- "$1"); shift
src=$(cd "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d /tmp/t3suite-XXXXXX) || exit 1
trap 'rm -rf "$tmp"' EXIT
cp -a "$src" "$tmp/b" || exit 1
diff -r -q "$src" "$tmp/b" >/dev/null || { echo "copy differs from source" >&2; exit 1; }
hd=$(sha256sum < "$tmp/b/HASHES.sha256" | cut -d' ' -f1)
ed=$( [ -f "$tmp/b/EVIDENCE.sha256" ] && sha256sum < "$tmp/b/EVIDENCE.sha256" | cut -d' ' -f1 || echo absent)
cd "$tmp/b" || exit 1
export T3_SUITE_ON_COPY=1 T3_SUITE_COPY_LABEL="fresh temp copy (byte-identical to the source, diff -r)" PYTHONDONTWRITEBYTECODE=1
{
  echo "# run-suite-on-copy: copy of the bundle, diff -r identical to source; HASHES.sha256 sha256 $hd; EVIDENCE.sha256 sha256 $ed"
  if [ "${1:-}" = "--sweep" ]; then
    shift; BATCH=$1 python3 -I -S -B -u tests/mutant_sweep.py "$2" "${3:-4}"
  else
    python3 -I -S -B -u tests/run_offline_tests.py "$@"
  fi
  echo "rc=$?"
} > "$out" 2>&1
grep -q '^rc=0$' "$out"
