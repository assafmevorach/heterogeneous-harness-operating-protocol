#!/usr/bin/env python3
"""ED-T3-0001 fix pass 2: UNSEEN mutant sweep (offline). Not part of the red->green suite.

Each mutant: copy the bundle, edit artifact bytes, run tools/regen.sh (re-pins A5/A9 manifests, MODES,
HASHES exactly as an honest edit would), then run EVERY test of the copy's own harness GREEN-only on the
copy. KILLED = at least one test fails; SURVIVED = every test still passes. Mutants were written without
looking for a test that would catch them; survivors are reported, then analysed (fixed or argued
equivalent) in evidence/44-unseen-mutants.txt.
Usage: python3 tests/mutant_sweep.py OUT.json [J]
"""
import contextlib, io, importlib.util, json, os, shutil, signal, subprocess, sys, tempfile
sys.dont_write_bytecode = True
from concurrent.futures import ThreadPoolExecutor
B = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
G, LN, RV, SW = "image/opt/t3/sbin/t3-guard", "image/opt/t3/sbin/t3-launch", "image/opt/t3/sbin/t3-revoke", "image/opt/t3/sbin/t3-acl-sweep"
def S(p, o, n): return ("sub", p, o, n)
M = [
 ("UG01", "guard", "policy owner check removed", [S(G, '[ "$(owner_of "$pf")" = "$EXPECT_UID" ] || refuse 23 "policy owner"\n', "")]),
 ("UG02", "guard", "manifest owner check removed", [S(G, '  [ "$(owner_of "$mp")" = "$EXPECT_UID" ] || refuse 30 "manifest $m owner"\n', "")]),
 ("UG03", "guard", "manifest 0444 check removed", [S(G, '  [ "$(perm_of "$mp")" = "444" ] || refuse 30 "manifest $m mode must be 0444"\n', "")]),
 ("UG04", "guard", "manifest entry owner check removed", [S(G, '    [ "$(owner_of "$f")" = "$EXPECT_UID" ] || refuse 35 "$p owner"\n', "")]),
 ("UG05", "guard", "manifest entry g/o-write check removed", [S(G, '    gw_or_ow "$f" && refuse 35 "$p writable by group/other"\n', "")]),
 ("UG06", "guard", "manifest entry hash compare neutered", [S(G, '|| refuse 36 "$p sha256 mismatch"', "|| :")]),
 ("UG07", "guard", "REQUIRED coverage neutered", [S(G, '*) refuse 37 "required path $r not covered by a manifest" ;;', "*) : ;;")]),
 ("UG08", "guard", "PENDING-ROUTE check skipped", [S(G, '  refuse 40 "boundary still contains PENDING-ROUTE"\n', "  :\n")]),
 ("UG09", "guard", "image-mode owner check removed", [S(G, '[ "$(owner_of "$mf")" = "$EXPECT_UID" ] || refuse 11 "image-mode owner"\n', "")]),
 ("UG10", "guard", "image-mode g/o-write check removed", [S(G, 'gw_or_ow "$mf" && refuse 11 "image-mode writable by group/other"\n', "")]),
 ("UG11", "guard", "unknown image-mode treated as production", [S(G, '*) refuse 11 "image-mode must be production or test" ;;', '*) WANT="$H_PROD" ;;')]),
 ("UG12", "guard", "route DoT value regex accepts anything", [S(G, "UPSTREAM_DOT_V4[[:space:]]*=[[:space:]]*([0-9.]+(/[0-9]+)?)[[:space:]]*$", "UPSTREAM_DOT_V4[[:space:]]*=[[:space:]]*(.*)$")]),
 ("UG13", "guard", "NFT invariant 'accept without a match' removed", [S(G, 'if t and t[-1] == "accept" and len(t) == 1:', "if False:")]),
 ("UG14", "guard", "loaded chain family/table check removed", [S(G, 'if c.get("family") != "inet" or c.get("table") != "t3pilot_boundary": return None, "chain outside table"', "pass")]),
 ("UG15", "guard", "loaded rule family/table check removed", [S(G, ' or r.get("family") != "inet" or r.get("table") != "t3pilot_boundary"', "")]),
 ("UG16", "guard", "codex key rule drops otel", [S(G, ' or any(t.startswith("otel") for t in toks)', '')]),
 ("UG17", "guard", "managed_config mode check removed", [S(G, 'if stat.S_IMODE(st.st_mode) != 0o444: fail("/etc/codex/managed_config.toml mode must be 0444")', "pass")]),
 ("UG18", "guard", "managed_config owner check removed", [S(G, 'if st.st_uid != EUID: fail("/etc/codex/managed_config.toml owner")', "pass")]),
 ("UG19", "guard", "codex check exits 0 immediately", [S(G, "ROOT, EUID = sys.argv[1], int(sys.argv[2])\n", "ROOT, EUID = sys.argv[1], int(sys.argv[2])\nsys.exit(0)\n")]),
 ("UG20", "guard", "TOML arrays not traversed for keys", [S(G, "    elif isinstance(d, list):", "    elif False:")]),
 ("UG21", "guard", "c7-peek.pem owner check removed", [S(G, '  [ "$(owner_of "$pem")" = "$EXPECT_UID" ] || refuse 45 "c7-peek.pem owner"\n', "")]),
 ("UG22", "guard", "directory owner check removed", [S(G, '  [ "$(owner_of "$dp")" = "$EXPECT_UID" ] || refuse 44 "directory $d owner"\n', "")]),
 ("UG23", "guard", "BOUNDARY_ALLOWED also allows extra.conf", [S(G, 'required-hosts.txt c7-peek.pem "', 'required-hosts.txt c7-peek.pem extra.conf "')]),
 ("UG24", "guard", "nft conf parser tolerates unknown top-level statements", [S(G, '            return None, f"unexpected top-level statement: {l}"', "            continue")]),
 ("UG25", "guard", "nft conf: policy from conf not checked (invariants use pin policy)", [S(G, 'cur.update(type=m.group(1), hook=m.group(2), policy=m.group(3)); continue', 'cur.update(type=m.group(1), hook=m.group(2), policy="drop"); continue')]),
 ("UL01", "launch", "stdin not closed", [S(LN, "exec 0</dev/null\n", "")]),
 ("UL02", "launch", "umask 077 removed", [S(LN, "umask 077\nexec 0</dev/null", "exec 0</dev/null")]),
 ("UL03", "launch", "unit already active check removed", [S(LN, '"$SYSTEMCTL" is-active --quiet "$UNIT" && { echo "t3-launch: $UNIT already active" >&2; exit 52; }\n', "")]),
 ("UL04", "launch", "no-TCP-listener check removed", [S(LN, '  [ -n "$tcp" ] || stop_and 62 "no pilot TCP listener"\n', "")]),
 ("UL05", "launch", "proof dir 0755", [S(LN, "/usr/bin/mkdir -p -m 0700", "/usr/bin/mkdir -p -m 0755")]),
 ("UL06", "launch", "listener uid match is a prefix match", [S(LN, 'tcp=$(printf \'%s\\n\' "$tcp" | /usr/bin/grep -E "uid:$puid( |$)"', 'tcp=$(printf \'%s\\n\' "$tcp" | /usr/bin/grep -E "uid:$puid"')]),
 ("UL07", "launch", "pre-start guard result ignored", [S(LN, 'pre=$("$GUARD") || exit $?', 'pre=$("$GUARD")')]),
 ("UL08", "launch", "IPAddressDeny=any dropped", [S(LN, "  --property=IPAddressDeny=any\n", "")]),
 ("UL09", "launch", "HUP trap removed", [S(LN, "trap 'exit 129' HUP\n", "")]),
 ("UR01", "revoke", "SIGKILL escalation removed", [S(RV, '  "$SYSTEMCTL" kill --signal=SIGKILL "$UNIT" >/dev/null 2>&1\n', "")]),
 ("UR02", "revoke", "stop failure does not abort", [S(RV, 'refusing to revoke against a live server; destroy D (packet section 8)"; exit 80', 'refusing to revoke against a live server; destroy D (packet section 8)"; true')]),
 ("UR03", "revoke", "ids_of forgets sessionId", [S(RV, "(.id // .sessionId // .session_id", "(.id // .session_id")]),
 ("UR04", "revoke", "individual revoke failure ignored", [S(RV, '    t3 "$kind" revoke "$id" >/dev/null || failed=1\n', '    t3 "$kind" revoke "$id" >/dev/null || :\n')]),
 ("UR05", "revoke", "quarantine dir 0755", [S(RV, '"$MKDIR" -p -m 0700 "$q"', '"$MKDIR" -p -m 0755 "$q"')]),
 ("UR06", "revoke", "verify skips connect-device", [S(RV, 'for kind in pairing session connect-device; do\n  if ! doc=$(list_json "$kind"); then failed=1; continue; fi\n  if ! left', 'for kind in pairing session; do\n  if ! doc=$(list_json "$kind"); then failed=1; continue; fi\n  if ! left')]),
 ("UR07", "revoke", "fallback 'nothing moved' accepted", [S(RV, '[ "$moved" = 1 ] || { log "fallback found nothing to move; state layout unknown"; exit 82; }\n', "")]),
 ("UR08", "revoke", "fallback leaves sqlite files (secrets only)", [S(RV, 'for p in "$base/userdata/secrets" "$base"/userdata/*.sqlite*; do\n  [ -e "$p" ] || [ -L "$p" ] || continue', 'for p in "$base/userdata/secrets"; do\n  [ -e "$p" ] || [ -L "$p" ] || continue')]),
 ("UR09", "revoke", "success exit even when entries remain", [S(RV, '[ "$left" = 0 ] || { log "$kind entries remain after revoke: $left"; failed=1; }', '[ "$left" = 0 ] || { log "$kind entries remain after revoke: $left"; }')]),
 ("US01", "sweep", "pilot home other-bits check removed", [S(SW, '  [ $(( 8#$(stat -c %a "$home") & 8#007 )) -eq 0 ] || bad "pilot home has other permissions"\n', "")]),
 ("US02", "sweep", "forbidden id_ed25519 not checked", [S(SW, " .ssh/id_ed25519", "")]),
 ("UC01", "config", "allowlist wildcard .openai.com", [S("image/etc/t3boundary/allowlist.txt", "chatgpt.com\n", "chatgpt.com\n.openai.com\n")]),
 ("UC02", "config", "managed_config adds an extra key", [S("image/etc/codex/managed_config.toml", 'cli_auth_credentials_store = "file"\n', 'cli_auth_credentials_store = "file"\nmodel_provider = "x"\n')]),
]
# BATCH 3 (fix pass 3): fresh unseen mutants, written before looking for a test that catches them.
# None of these is a named variant or an earlier sweep mutant.
SSHD, LOCK, FWD, CRED = "image/etc/ssh/sshd_config.d/t3pilot.conf", "image/opt/t3/etc/locked-settings.json", "operator/t3pilot-forward.sh", "CREDENTIALS.json"
M3 = [
 ("UH01", "guard", "refuse() exits 0", [S(G, 'refuse() { echo "T3-GUARD REFUSE code=$1 reason=$2" >&2; exit "$1"; }', 'refuse() { echo "T3-GUARD REFUSE code=$1 reason=$2" >&2; exit 0; }')]),
 ("UH02", "guard", "test image takes the production hash", [S(G, 'test) WANT="$H_TEST" ;;', 'test) WANT="$H_PROD" ;;')]),
 ("UH03", "guard", "gw_or_ow checks group-write only", [S(G, '[ $(( 8#$p & 8#022 )) -ne 0 ]; }', '[ $(( 8#$p & 8#020 )) -ne 0 ]; }')]),
 ("UH04", "guard", "PENDING-BUILD grep neutered", [S(G, "\"$GREP\" -q 'PENDING-BUILD' -- \"$mp\" && refuse 31", "false && refuse 31")]),
 ("UH05", "guard", "manifest loop skips /etc/codex rows", [S(G, "case \"$p\" in ''|'#'*) continue ;; esac", "case \"$p\" in ''|'#'*|/etc/codex/*) continue ;; esac")]),
 ("UH06", "guard", "REQUIRED drops nftables.conf", [S(G, " /etc/t3boundary/nftables.conf /etc/t3boundary/route.conf", " /etc/t3boundary/route.conf")]),
 ("UH07", "guard", "directory list drops /etc/codex", [S(G, "for d in /etc /etc/t3boundary /etc/t3code /etc/codex /etc/ssh", "for d in /etc /etc/t3boundary /etc/t3code /etc/ssh")]),
 ("UH08", "guard", "boundary scan accepts FIFOs/sockets", [S(G, "\\( -type d -o -type l -o ! -type f \\)", "\\( -type d -o -type l \\)")]),
 ("UH09", "guard", "nft payload with extra keys accepted", [S(G, 'set(l["payload"]) == {"protocol", "field"}', '{"protocol", "field"} <= set(l["payload"])')]),
 ("UH10", "guard", "nft log statement with extra keys accepted", [S(G, 'if k == "log" and isinstance(v, dict) and set(v) == {"prefix"}:', 'if k == "log" and isinstance(v, dict) and "prefix" in v:')]),
 ("UH11", "guard", "chain type filter not checked", [S(G, 'if c.get("type") != "filter" or c.get("hook")', 'if c.get("hook")')]),
 ("UH12", "guard", "conf: second boundary table tolerated", [S(G, "if tables != 1 or depth != 0:", "if tables < 1 or depth != 0:")]),
 ("UH13", "guard", "loaded: duplicate chain tolerated", [S(G, 'if c.get("name") in chains: return None, "duplicate chain"', "pass")]),
 ("UH14", "guard", "codex ancestor walk stops at /home", [S(G, '    if a == "/": break\n', '    if a in ("/", "/home"): break\n')]),
 ("UH15", "guard", "codex work-tree file symlink to outside accepted", [S(G, "if not (os.path.isfile(t) and t.startswith(real_wr + os.sep)):", "if not os.path.isfile(t):")]),
 ("UH16", "guard", "codex: only config.toml parsed under a .codex dir", [S(G, '            if n.endswith(".toml"): check_toml(q)', '            if n == "config.toml": check_toml(q)')]),
 ("UH17", "guard", "exit 0 before the nft checks", [S(G, 'nmsg=$("$PYTHON" -I -S -c "$NFT_CHECK" conf', 'exit 0\nnmsg=$("$PYTHON" -I -S -c "$NFT_CHECK" conf')]),
 ("UH18", "guard", "T3_DOT not exported", [S(G, "export T3_DOT T3_SSH\n", "export T3_SSH\n")]),
 ("UH19", "guard", "nft ct expression with extra keys accepted", [S(G, 'set(l) == {"ct"} and set(l["ct"]) == {"key"}', 'set(l) == {"ct"} and "key" in l["ct"]')]),
 ("UH20", "guard", "nft counter accepts non-integer values", [S(G, "all(isinstance(x, int) and not isinstance(x, bool) for x in v.values())", "True")]),
 ("UH21", "guard", "c7-peek.pem symlink check removed", [S(G, '  [ -L "$pem" ] && refuse 45 "c7-peek.pem is a symlink"\n', "")]),
 ("UK01", "launch", "PrivateTmp dropped", [S(LN, "  --property=PrivateTmp=yes\n", "")]),
 ("UK02", "launch", "DO_NOT_TRACK dropped", [S(LN, "  --setenv=DO_NOT_TRACK=1\n", "")]),
 ("UK03", "launch", "ss TCP query failure ignored", [S(LN, '|| stop_and 62 "ss TCP query failed"', "|| :")]),
 ("UK04", "launch", "root check neutered", [S(LN, '[ "$("$ID" -u)" = "$EXPECT_UID" ] || {', "true || {")]),
 ("UK05", "launch", "stop_and does not stop the unit", [S(LN, 'stop_and() { "$SYSTEMCTL" stop "$UNIT" >/dev/null 2>&1; echo', "stop_and() { echo")]),
 ("UK06", "launch", "INT trap removed", [S(LN, "trap 'exit 130' INT\n", "")]),
 ("UK07", "launch", "listener check compares the port only", [S(LN, '[ "$l" = "$HOST:$PORT" ] ||', '[ "${l##*:}" = "$PORT" ] ||')]),
 ("UJ01", "revoke", "stop not attempted first", [S(RV, '"$SYSTEMCTL" stop "$UNIT" >/dev/null 2>&1\nif "$SYSTEMCTL" is-active', 'if "$SYSTEMCTL" is-active')]),
 ("UJ02", "revoke", "list exit 1 accepted", [S(RV, '[ "$rc" -eq 0 ] || { log "$1 list failed', '[ "$rc" -le 1 ] || { log "$1 list failed')]),
 ("UJ03", "revoke", "ids ignore proofKeyThumbprint", [S(RV, " // .proofKeyThumbprint", "")]),
 ("UJ04", "revoke", "verify skips pairings", [S(RV, "for kind in pairing session connect-device; do", "for kind in session connect-device; do")]),
 ("UJ05", "revoke", "fallback realpath containment removed", [S(RV, '  case "$rp" in "$real_base"/*) ;; *) log "fallback refused: ${p#$ROOT} resolves outside $BASE"; exit 83 ;; esac\n', "")]),
 ("UJ06", "revoke", "quarantine mv failure ignored", [S(RV, '"$MV" -- "$p" "$q/" || exit 82', '"$MV" -- "$p" "$q/" || :')]),
 ("UJ07", "revoke", "fallback exits 0", [S(RV, 'log "revoke failed; fallback quarantined', 'exit 0\nlog "revoke failed; fallback quarantined')]),
 ("UA01", "sweep", "credential dir 0700 check removed", [S(SW, '    [ "$(stat -c %a "$d")" = "700" ] || bad "credential dir /home/t3pilot/$c is not 0700"\n', "")]),
 ("UA02", "sweep", "/dev/shm not swept", [S(SW, "for d in /tmp /dev/shm; do\n  [ -d", "for d in /tmp; do\n  [ -d")]),
 ("UC03", "config", "sshd PermitOpen any", [S(SSHD, "PermitOpen 127.0.0.1:3773", "PermitOpen any")]),
 ("UC04", "config", "sshd AllowTcpForwarding yes", [S(SSHD, "AllowTcpForwarding local", "AllowTcpForwarding yes")]),
 ("UC05", "config", "locked setting enablePreviewTunnel unlocked", [S(LOCK, '"enablePreviewTunnel": { "value": false, "locked": true }', '"enablePreviewTunnel": { "value": false, "locked": false }')]),
 ("UC06", "config", "operator forward ForwardAgent=yes", [S(FWD, "-o ForwardAgent=no", "-o ForwardAgent=yes")]),
 ("UC07", "config", "CREDENTIALS.json C7 says root:root 0600 (docs vs guard)", [S(CRED, "root:proxy 0640", "root:root 0600")]),
]
def apply(d, ops):
    for op in ops:
        p = os.path.join(d, op[1]); t = open(p).read()
        if op[2] not in t: return f"ANCHOR NOT FOUND in {op[1]}: {op[2][:70]!r}"
        m = os.stat(p).st_mode & 0o7777; open(p, "w").write(t.replace(op[2], op[3], 1)); os.chmod(p, m)
    return None
GREEN = r'''
import sys; sys.dont_write_bytecode = True
import contextlib, io, importlib.util, json, os, sys
B = sys.argv[1]; sys.path.insert(0, os.path.join(B, "tests"))
spec = importlib.util.spec_from_file_location("h", os.path.join(B, "tests/run_offline_tests.py"))
h = importlib.util.module_from_spec(spec); sys.modules["h"] = h
with contextlib.redirect_stdout(io.StringIO()): spec.loader.exec_module(h)
real = h.real_artifacts(); failed = []
for tid, (title, fn, label, broken) in h.TESTS.items():
    try: ok, d = fn(real)
    except Exception as e: ok, d = False, f"exception {type(e).__name__}: {e}"
    if not ok: failed.append([tid, str(d)[:200]])
print(json.dumps({"failed": failed, "n": len(h.TESTS)}))
'''
def run(mu):
    mid, area, desc, ops = mu
    d = tempfile.mkdtemp(prefix=f"t3sweep-{mid}-") + "/b"
    shutil.copytree(B, d, ignore=shutil.ignore_patterns("__pycache__"))
    try:
        err = apply(d, ops)
        if err: return dict(id=mid, area=area, desc=desc, status="NOT-BUILT", detail=err)
        rg = subprocess.run(["bash", "tools/regen.sh"], cwd=d, capture_output=True, text=True)
        if rg.returncode: return dict(id=mid, area=area, desc=desc, status="REGEN-FAILED", detail=rg.stderr[-300:])
        env = dict(os.environ, T3_SUITE_ON_COPY="1", PYTHONDONTWRITEBYTECODE="1")
        gp = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", GREEN, d], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=os.path.dirname(d), start_new_session=True)
        try: gout, gerr = gp.communicate(timeout=1500)
        except subprocess.TimeoutExpired: gout, gerr = "", "SWEEP TIMEOUT"
        finally:
            try: os.killpg(gp.pid, signal.SIGKILL)   # fix pass 3 (H3): no orphan survives a mutant
            except ProcessLookupError: pass
        try: res = json.loads(gout.strip().splitlines()[-1])
        except Exception: res = {"failed": [["HARNESS", gerr[-300:]]]}
        f = res["failed"]
        return dict(id=mid, area=area, desc=desc, status="KILLED" if f else "SURVIVED", killed_by=[x[0] for x in f], detail=f)
    finally:
        shutil.rmtree(os.path.dirname(d), ignore_errors=True)
if __name__ == "__main__":
    if os.environ.get("T3_SUITE_ON_COPY") != "1":
        print("REFUSING: run mutants only from a COPY: bash tools/run-suite-on-copy.sh OUT --sweep BATCH OUT.json J", file=sys.stderr); sys.exit(2)
    out = sys.argv[1]; j = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    pool = M3 if os.environ.get("BATCH") == "3" else M
    sel = pool if not os.environ.get("ONLY") else [m for m in pool if m[0] in os.environ["ONLY"].split(",")]
    with ThreadPoolExecutor(j) as ex: res = list(ex.map(run, sel))
    json.dump(res, open(out, "w"), indent=1)
    hd = __import__("hashlib").sha256(open(os.path.join(B, "HASHES.sha256"), "rb").read()).hexdigest()
    print(f"# unseen mutant sweep (batch {os.environ.get('BATCH', '1')}) on bundle HASHES.sha256 sha256 {hd}; {len(res)} mutants")
    for r in res: print(f"{r['id']:5} {r['area']:7} {r['status']:9} {','.join(r.get('killed_by', []))[:60]:60} {r['desc']}")
    print("SURVIVED:", [r["id"] for r in res if r["status"] == "SURVIVED"])
    print("NOT-BUILT/REGEN-FAILED:", [r["id"] for r in res if r["status"] not in ("KILLED", "SURVIVED")])
