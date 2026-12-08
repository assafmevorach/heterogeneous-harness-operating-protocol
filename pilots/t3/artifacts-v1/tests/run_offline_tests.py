#!/usr/bin/env python3
"""ED-T3-0001 offline harness: OT-01..OT-13 (M-0247 3.2) + OTX-01..OTX-12 (ED additions).

Offline only: no network, no install, no service, no listener, no privilege. Scripts are executed
only as STAGED COPIES inside a temp directory, with stub tools; staged copies differ from the real
artifacts ONLY inside the "--- BEGIN/END SITE CONSTANTS ---" block (asserted on every staging).
Ownership checks use the current uid in place of root (root ownership itself is C1-in-D).

Every test is run twice:
  RED   against each deliberately broken variant -> the test must FAIL (detect the defect)
  GREEN against the real artifact                -> the test must PASS
A test counts only if it went RED on every broken variant and GREEN on the real artifact (K-0062).
Usage: python3 tests/run_offline_tests.py [--upstream DIR]   (exit 0 only if all tests are red->green)
"""
import hashlib, json, os, re, shutil, signal, stat, subprocess, sys, tempfile, time, tomllib
from pathlib import Path
# Fix pass 3 (disclosure): never write bytecode into the bundle (tests/__pycache__ is refused by OTX-28).
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

# Fix pass 3 (H3): every staged script runs in its OWN session/process group with a hard timeout; on
# timeout (and after a normal exit, to reap stragglers) the WHOLE group is SIGKILLed, so no orphan
# (a TERM-ignoring grandchild, a guard blocked on a FIFO) outlives its test.
KILLPG = True
def run_pg(argv, timeout, env=None, cwd=None):
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         env=env, cwd=cwd, start_new_session=True)
    def kill():
        if KILLPG:
            try: os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError): pass
        else:
            p.kill()
    try:
        out, err = p.communicate(timeout=timeout); rc = p.returncode
    except subprocess.TimeoutExpired:
        kill()
        try: out, err = p.communicate(timeout=5)
        except subprocess.TimeoutExpired: out, err = "", ""
        return 124, out or "", (err or "") + "TIMEOUT"
    kill()   # reap anything the script left running in its group
    return rc, out, err

BUNDLE = Path(__file__).resolve().parent.parent
IMG = BUNDLE / "image"
UID = os.getuid()
import grp
GROUP = grp.getgrgid(os.getgid()).gr_name   # staged stand-in for the image's 'proxy' group (c7-peek.pem)
PUID = 4242  # synthetic pilot uid reported by the stub `id -u t3pilot`
BEGIN, END = "# --- BEGIN SITE CONSTANTS ---", "# --- END SITE CONSTANTS ---"
PINS = json.loads((BUNDLE / "PINS.json").read_text())
H_PROD = hashlib.sha256((BUNDLE / "image/etc/t3code/policy.json").read_bytes()).hexdigest()
H_TEST = hashlib.sha256((BUNDLE / "test-image/etc/t3code/policy.json").read_bytes()).hexdigest()
UPSTREAM = None

def rd(rel): return (BUNDLE / rel).read_text()
def sha(b): return hashlib.sha256(b).hexdigest()
def mutate(text, old, new):
    assert old in text, f"mutation anchor not found: {old[:60]!r}"
    return text.replace(old, new, 1)

def real_artifacts():
    a = {}
    for p in sorted(IMG.rglob("*")):
        if p.is_file():
            a["/" + str(p.relative_to(IMG))] = p.read_text()
    a["TEST_POLICY"] = rd("test-image/etc/t3code/policy.json")
    for rel in ["build/build-image.sh", "build/sandbox-exceptions.md", "operator/t3pilot-forward.sh",
                "operator/t3pilot-profile-cleanup.sh", "CREDENTIALS.json", "PINS.json",
                "records/examples/teardown-record.synthetic.json", "image/etc/t3boundary/required-hosts.txt"]:
        a[rel] = rd(rel)
    return a

def patch_consts(text, consts):
    i, j = text.index(BEGIN), text.index(END)
    block = BEGIN + "\n" + "".join(f"{k}={v}\n" for k, v in consts.items())
    out = text[:i] + block + text[j:]
    assert out[:i] == text[:i] and out[out.index(END):] == text[j:], "staging changed text outside the SITE CONSTANTS block"
    return out

# ---------------------------------------------------------------- staging
# N1 fixture (fix pass 2): shaped per libnftables-json(5): meta keys oif/iif as in nftables.conf, ct state
# flag matches with op "in", anonymous counters carrying packets/bytes. Not calibrated against a live
# `nft -j` (nft is not on the box): residual N1 in ARTIFACTS.md.
STUB_NFT = '#!/bin/bash\ncase " $* " in *" -j "*) ;; *) printf \'table inet t3pilot_boundary {\n\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n\t}\n}\n\'; exit 0 ;; esac\n' + 'cat <<\'X\'\n{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"table":{"family":"inet","name":"t3pilot_boundary","handle":1}},{"chain":{"family":"inet","table":"t3pilot_boundary","name":"output","handle":1,"type":"filter","hook":"output","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"output","handle":2,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"lo"}},{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":53}},{"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":"proxy"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"output","handle":3,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"lo"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":53}},{"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":"proxy"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"output","handle":4,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"lo"}},{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":["tcp","udp"]}}},{"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":53}},{"drop":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"output","handle":5,"expr":[{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":"lo"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"output","handle":6,"expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"output","handle":7,"expr":[{"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":"proxy"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"new"}},{"log":{"prefix":"t3b-proxy-out "}},{"accept":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"output","handle":8,"expr":[{"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":"unbound"}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"192.0.2.53"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":853}},{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"new"}},{"log":{"prefix":"t3b-dns-out "}},{"accept":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"output","handle":9,"expr":[{"log":{"prefix":"t3b-deny-out "}},{"counter":{"packets":17,"bytes":1234}},{"drop":null}]}},{"chain":{"family":"inet","table":"t3pilot_boundary","name":"input","handle":2,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"input","handle":10,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":"lo"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"input","handle":11,"expr":[{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"input","handle":12,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.10"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"new"}},{"accept":null}]}},{"rule":{"family":"inet","table":"t3pilot_boundary","chain":"input","handle":13,"expr":[{"log":{"prefix":"t3b-deny-in "}},{"counter":{"packets":17,"bytes":1234}},{"drop":null}]}},{"chain":{"family":"inet","table":"t3pilot_boundary","name":"forward","handle":3,"type":"filter","hook":"forward","prio":0,"policy":"drop"}}]}\nX\n'
SYN_ENV = "LANG=C.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"

class Stage:
    def __init__(self, art, mode="production", pending_route=False, env_expected=SYN_ENV, show_env=SYN_ENV):
        self.d = Path(tempfile.mkdtemp(prefix="t3stage-"))
        self.root = self.d / "root"; self.stubs = self.d / "stubs"; self.state = self.d / "state"
        for x in (self.root, self.stubs, self.state): x.mkdir()
        r = str(self.root)
        consts = {
          "/opt/t3/sbin/t3-guard": {"ROOT": f'"{r}"', "EXPECT_UID": UID, "SHA256SUM": "/usr/bin/sha256sum", "STAT": "/usr/bin/stat", "GREP": "/usr/bin/grep", "NFT": self.stubs / "nft", "FIND": "/usr/bin/find", "PYTHON": "/usr/bin/python3", "CUT": "/usr/bin/cut", "CAT": "/usr/bin/cat", "PEM_GROUP": GROUP},
          "/opt/t3/sbin/t3-launch": {"ROOT": f'"{r}"', "EXPECT_UID": UID, "GUARD": self.root / "opt/t3/sbin/t3-guard", "SYSTEMD_RUN": self.stubs / "systemd-run", "SYSTEMCTL": self.stubs / "systemctl", "JOURNALCTL": self.stubs / "journalctl", "SS": self.stubs / "ss", "ID": self.stubs / "id", "PROOF_DIR": "/var/log/t3pilot", "APPLIES_WAIT": 2},
          "/opt/t3/sbin/t3-revoke": {"ROOT": f'"{r}"', "SYSTEMCTL": self.stubs / "systemctl", "RUNUSER": self.stubs / "runuser", "T3_BIN": self.stubs / "t3", "JQ": "/usr/bin/jq", "QUAR_DIR": "/root/t3-quarantine", "T3_TIMEOUT": 3},
          "/opt/t3/sbin/t3-acl-sweep": {"ROOT": f'"{r}"', "EXPECT_UID": UID, "PILOT_UID": UID, "GETFACL": "/usr/bin/getfacl"},
        }
        files = {k: v for k, v in art.items() if k.startswith("/")}
        files["/opt/t3/etc/image-mode"] = "production\n" if mode == "production" else "test\n"
        if mode == "test": files["/etc/t3code/policy.json"] = art["TEST_POLICY"]
        if pending_route:
            files["/etc/t3boundary/route.conf"] = files["/etc/t3boundary/route.conf.PENDING"]
            files["/etc/t3boundary/unbound-route.conf"] = files["/etc/t3boundary/unbound-route.conf.PENDING"]
        else:
            files["/etc/t3boundary/route.conf"] = "# SYNTHETIC test route (TEST-NET-1 documentation addresses)\ndefine UPSTREAM_DOT_V4 = 192.0.2.53\ndefine OPERATOR_SSH_SRC_V4 = 192.0.2.10/32\n"
            files["/etc/t3boundary/unbound-route.conf"] = "# SYNTHETIC test route\nforward-zone:\n  name: \".\"\n  forward-tls-upstream: yes\n  forward-addr: 192.0.2.53@853\n"
        for p in ("/etc/t3boundary/route.conf.PENDING", "/etc/t3boundary/unbound-route.conf.PENDING",
                  "/opt/t3/etc/t3-manifest.tsv", "/opt/codex/etc/codex-manifest.tsv", "/etc/ssh/t3fwd_authorized_keys.template"):
            files.pop(p, None)
        files["/opt/t3/etc/manager-env.expected"] = env_expected
        files["/opt/t3/0.1.13/bin/t3"] = "#!/bin/sh\necho SYNTHETIC-T3-STUB\n"
        files["/opt/codex/0.174.0/bin/codex"] = "#!/bin/sh\necho SYNTHETIC-CODEX-STUB\n"
        for p, text in files.items():
            if p in consts: text = patch_consts(text, consts[p])
            f = self.root / p.lstrip("/"); f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
            f.chmod(0o555 if ("/sbin/" in p or "/bin/" in p) else 0o444)
        for sub in ("tmp", "dev/shm", "home/t3pilot/work", "var/log"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
        (self.state / "show-env").write_text(show_env)
        self._stubs()
        self.regen_manifests()

    def regen_manifests(self, drop=()):
        specs = [l.split() for l in rd("tools/manifest-specs.txt").splitlines() if l and not l.startswith("#")]
        for tag, out in (("T3", "opt/t3/etc/t3-manifest.tsv"), ("CX", "opt/codex/etc/codex-manifest.tsv")):
            rows = ["# staged manifest"]
            for t, spec in specs:
                if t != tag: continue
                path, m = spec.split(":")[0], spec.split(":")[1]
                if path in drop: continue
                f = self.root / path.lstrip("/")
                rows.append(f"{path}\t{UID}\t{m}\t{sha(f.read_bytes()) if f.is_file() else 'absent'}")
            mf = self.root / out; mf.parent.mkdir(parents=True, exist_ok=True)
            if mf.exists(): mf.chmod(0o644)
            mf.write_text("\n".join(rows) + "\n"); mf.chmod(0o444)

    def _stubs(self):
        s, st = self.stubs, self.state
        stubs = {
          "nft": STUB_NFT,
          "systemd-run": f'#!/bin/bash\nprintf "%s\\0" "$@" > {st}/argv.bin\nenv > {st}/systemd-run.env\nexit 0\n',
          "journalctl": '#!/bin/bash\necho "Managed policy applies."\n',
          "ss": f'#!/bin/bash\ncase " $* " in *"u"*) exit 0 ;; esac\necho "LISTEN 0 511 127.0.0.1:3773 0.0.0.0:* uid:{PUID} ino:1 sk:1"\n',
          "id": f'#!/bin/bash\nif [ "$#" -eq 1 ]; then echo {UID}; else echo {PUID}; fi\n',
          "systemctl": f'''#!/bin/bash
echo "systemctl $*" >> {st}/calls.log
case "$1" in
  show-environment) cat {st}/show-env ;;
  is-active) [ -f {st}/active ] && exit 0 || exit 3 ;;
  stop) [ -f {st}/stop-fails ] || rm -f {st}/active ;;
  kill) [ -f {st}/stop-fails ] || rm -f {st}/active ;;
esac
exit 0
''',
          "runuser": '#!/bin/bash\nwhile [ "$1" != "--" ]; do shift; done; shift; exec "$@"\n',
          "t3": f'''#!/bin/bash
echo "t3 $*" >> {st}/calls.log
kind="$2"; verb="$3"
f={st}/$kind.json
if [ ! -f "$f" ]; then if [ "$kind" = connect-device ]; then echo '{{"waiting":[],"trusted":[]}}' > "$f"; else echo '[]' > "$f"; fi; fi
case "$verb" in
  list) n=$(cat {st}/$kind.n 2>/dev/null || echo 0); n=$((n+1)); echo $n > {st}/$kind.n
        if [ -f {st}/$kind.out.$n ]; then cat {st}/$kind.out.$n; exit $(cat {st}/$kind.rc.$n 2>/dev/null || echo 0); fi
        [ -f {st}/$kind.hang ] && exec sleep 60
        cat "$f" ;;
  revoke) [ -f {st}/revoke-fails ] && exit 1
          jq --arg id "$4" '[.[] | select((.id // .sessionId) != $id)]' "$f" > "$f.n" && mv "$f.n" "$f" ;;
esac
''',
        }
        for n, t in stubs.items():
            (s / n).write_text(t); (s / n).chmod(0o755)

    def run(self, script, env=None, timeout=30, cwd=None):
        e = {"PATH": "/usr/bin:/bin"}
        if env: e.update(env)
        # cwd defaults to the stage dir: a staged script never runs with the bundle as its working dir
        return run_pg([str(self.root / script.lstrip("/"))], timeout, env=e, cwd=str(cwd or self.d))

    def guard(self): return self.run("/opt/t3/sbin/t3-guard")[0]
    def f(self, p): return self.root / p.lstrip("/")
    def close(self): shutil.rmtree(self.d, ignore_errors=True)

def staged(art, **kw):
    class _C:
        def __enter__(s): s.st = Stage(art, **kw); return s.st
        def __exit__(s, *a): s.st.close()
    return _C()

def expect(results, label, got, want):
    results.append((label, got, want, got == want))

def verdict(results):
    bad = [r for r in results if not r[3]]
    return (not bad, "; ".join(f"{l}: got {g} want {w}" for l, g, w, ok in (bad or results[:3])))

# ---------------------------------------------------------------- guard batteries
def positive_controls(art, res):
    with staged(art) as s: expect(res, "control prod tree", s.guard(), 0)
    with staged(art, mode="test") as s: expect(res, "control test tree", s.guard(), 0)

def t_ot01(art):
    r = []; positive_controls(art, r)
    for m in ("production", "test"):
        with staged(art, mode=m) as s:
            s.f("/etc/t3code/policy.json").unlink(); expect(r, f"absent ({m})", s.guard(), 20)
    return verdict(r)

def t_ot02(art):
    r = []; positive_controls(art, r)
    for m in ("production", "test"):
        with staged(art, mode=m) as s:
            p = s.f("/etc/t3code/policy.json"); real = p.with_name("policy.real")
            shutil.copy(p, real); real.chmod(0o444); p.chmod(0o644); p.unlink(); p.symlink_to("policy.real")
            expect(r, f"symlink to identical bytes ({m})", s.guard(), 21)
    return verdict(r)

def t_ot03(art):
    r = []; positive_controls(art, r)
    with staged(art) as s:
        p = s.f("/etc/t3code/policy.json"); b = bytearray(p.read_bytes()); b[-2] ^= 1
        p.chmod(0o644); p.write_bytes(bytes(b)); p.chmod(0o444); s.regen_manifests(); expect(r, "one byte altered", s.guard(), 25)
    with staged(art) as s:
        p = s.f("/etc/t3code/policy.json"); p.chmod(0o644); p.write_text(art["TEST_POLICY"]); p.chmod(0o444); s.regen_manifests()
        expect(r, "production tree presents H_test", s.guard(), 25)
    with staged(art, mode="test") as s:
        p = s.f("/etc/t3code/policy.json"); p.chmod(0o644); p.write_text(art["/etc/t3code/policy.json"]); p.chmod(0o444); s.regen_manifests()
        expect(r, "test tree presents H_prod", s.guard(), 25)
    expect(r, "H_prod != H_test", H_PROD != H_TEST, True)
    return verdict(r)

def t_otx01(art):
    r = []; positive_controls(art, r)
    with staged(art) as s:
        p = s.f("/etc/t3code/policy.json"); p.chmod(0o644); p.unlink(); p.mkdir(); p.chmod(0o444)
        expect(r, "policy path is a directory", s.guard(), 22); p.chmod(0o755)
    with staged(art) as s:
        p = s.f("/etc/t3code/policy.json"); p.chmod(0o644); p.unlink(); os.mkfifo(p, 0o444)
        expect(r, "policy path is a FIFO", s.guard(), 22)
    with staged(art) as s:
        s.f("/etc/t3code").chmod(0o775); expect(r, "policy dir group-writable", s.guard(), 24)
    with staged(art) as s:
        a = s.f("/etc/t3boundary/allowlist.txt"); real = a.with_name("allow.real"); shutil.copy(a, real); real.chmod(0o444)
        a.chmod(0o644); a.unlink(); a.symlink_to("allow.real"); expect(r, "manifest entry is a symlink", s.guard(), 33)
    with staged(art) as s:
        a = s.f("/etc/t3boundary/allowlist.txt"); a.chmod(0o644); a.unlink(); a.mkdir()
        expect(r, "manifest entry is a directory", s.guard(), 34)
    with staged(art) as s:
        a = s.f("/etc/t3boundary/squid.conf"); a.chmod(0o446); expect(r, "manifest entry other-writable", s.guard(), 35)
    return verdict(r)

def t_ot07(art):
    r = []; positive_controls(art, r)
    with staged(art) as s:
        s.f("/etc/t3boundary/squid.conf").chmod(0o644); s.f("/etc/t3boundary/squid.conf").unlink()
        expect(r, "A6 squid.conf removed", s.guard(), 32)
    with staged(art) as s:
        a = s.f("/etc/t3boundary/allowlist.txt"); a.chmod(0o644); a.write_text(a.read_text() + "evil.example\n"); a.chmod(0o444)
        expect(r, "A6 allowlist altered", s.guard(), 36)
    with staged(art) as s:
        s.regen_manifests(drop=("/etc/t3boundary/nftables.conf",)); expect(r, "A6 nftables.conf dropped from manifest", s.guard(), 37)
    return verdict(r)

def t_ot10(art):
    r = []
    # (1) real bundle manifests vs real bundle files (verifiable now, before any build)
    pend_ok = {"/opt/t3/etc/manager-env.expected", "/etc/t3boundary/route.conf", "/etc/t3boundary/unbound-route.conf", "/opt/t3/0.1.13/bin/t3", "/opt/codex/0.174.0/bin/codex"}
    for mf in ("/opt/t3/etc/t3-manifest.tsv", "/opt/codex/etc/codex-manifest.tsv"):
        for line in art[mf].splitlines():
            if not line or line.startswith("#"): continue
            p, uid, mode, h = line.split("\t")
            if h == "PENDING-BUILD": expect(r, f"{p} pending is build-time only", p in pend_ok, True); continue
            expect(r, f"{p} hash", h, sha(art[p].encode()))
            expect(r, f"{p} uid root", uid, "0")
            expect(r, f"{p} nothing executable in pilot home", p.startswith("/home/"), False)
    # (2) staged recomputation catches one altered binary byte and an unlisted executable
    with staged(art) as s:
        expect(r, "staged tree matches", s.guard(), 0)
        b = s.f("/opt/codex/0.174.0/bin/codex"); b.chmod(0o755); data = bytearray(b.read_bytes()); data[3] ^= 1; b.write_bytes(bytes(data)); b.chmod(0o555)
        expect(r, "one binary byte altered", s.guard(), 36)
    with staged(art) as s:
        x = s.f("/opt/t3/0.1.13/bin/helper"); x.write_text("#!/bin/sh\n"); x.chmod(0o555)
        listed = set(l.split("\t")[0] for m in ("opt/t3/etc/t3-manifest.tsv", "opt/codex/etc/codex-manifest.tsv") for l in (s.root / m).read_text().splitlines() if not l.startswith("#"))
        unlisted = [str(p) for t in ("opt/t3", "opt/codex") for p in (s.root / t).rglob("*") if p.is_file() and os.access(p, os.X_OK) and "/" + str(p.relative_to(s.root)) not in listed]
        expect(r, "unlisted executable detected", any(u.endswith("/helper") for u in unlisted), True)
        expect(r, "only the planted file is unlisted", len(unlisted), 1)
    return verdict(r)

# ---------------------------------------------------------------- launcher
def launch(art, **kw):
    with staged(art, **kw) as s:
        code, out, err = s.run("/opt/t3/sbin/t3-launch", env={"T3_POISON": "inherited-from-caller", "SSH_AUTH_SOCK": "/tmp/agent.sock"})
        argv = (s.state / "argv.bin").read_bytes().split(b"\0")[:-1] if (s.state / "argv.bin").exists() else []
        env = (s.state / "systemd-run.env").read_text() if (s.state / "systemd-run.env").exists() else ""
        proofs = list((s.root / "var/log/t3pilot").glob("start-proof-*.json")) if (s.root / "var/log/t3pilot").exists() else []
        proof = json.loads(proofs[0].read_text()) if proofs else None
        return code, [a.decode() for a in argv], env, proof, err

def expected_server_argv():
    port = json.loads(rd("image/opt/t3/etc/a8-port.json"))["value"]
    return ["/opt/t3/0.1.13/bin/t3", "serve", "--mode", "web", "--host", "127.0.0.1", "--port", str(port),
            "--base-dir", "/home/t3pilot/.t3", "--no-browser", "/home/t3pilot/work"]

def t_ot04(art):
    r = []
    code, argv, env, proof, err = launch(art)
    expect(r, "launcher exit", code, 0)
    tail = argv[argv.index("--") + 1:] if "--" in argv else []
    expect(r, "server argv token-by-token", tail, expected_server_argv())
    golden = json.loads(rd("tests/expected-systemd-run-argv.json"))
    expect(r, "full systemd-run argv == golden", argv, golden)
    return verdict(r)

def t_ot05(art):
    r = []
    code, argv, env, proof, err = launch(art)
    expect(r, "caller env var reached systemd-run", "T3_POISON" in env or "SSH_AUTH_SOCK" in env, False)
    L = art["/opt/t3/sbin/t3-launch"]
    expect(r, "env -i re-exec before anything (argv marker, no env-var flag)", bool(re.search(r'exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash -p "\$0" --t3-env-clean', L)), True)
    expect(r, "stdin closed", "exec 0</dev/null" in L, True)
    for bad in ("--pty", "--pipe", "--shell", " -P ", " -t ", " -E "):
        expect(r, f"no {bad.strip()}", bad in " ".join(argv), False)
    setenvs = [a for a in argv if a.startswith("--setenv=")]
    expect(r, "every --setenv is literal K=V", all(re.fullmatch(r"--setenv=[A-Z_][A-Z0-9_]*=[^$`]+", a) for a in setenvs), True)
    expect(r, "StandardInput=null", "--property=StandardInput=null" in argv, True)
    return verdict(r)

L4 = {"NoNewPrivileges": "yes", "TasksMax": None, "MemoryMax": None, "PrivateTmp": "yes", "UMask": "0077",
      "ProtectSystem": "strict", "ProtectHome": None, "PrivateDevices": "yes", "ProtectKernelTunables": "yes",
      "ProtectControlGroups": "yes", "RestrictAddressFamilies": None}

def t_ot06(art):
    r = []
    props = dict(m.group(1, 2) for m in re.finditer(r'--property=([A-Za-z]+)=([^"\n]*)', art["/opt/t3/sbin/t3-launch"]))
    reg = art["build/sandbox-exceptions.md"]
    rows = {m.group(1).split(" ")[0]: m.group(2).strip() for m in re.finditer(r"^\| ([A-Za-z][A-Za-z ()]+?) \| [^|]+ \| ([^|]+) \|$", reg, re.M)}
    for p, want in L4.items():
        is_set = p in props and (want is None or props[p] == want)
        excepted = p in rows and rows[p] != "none" and not rows[p].startswith("none")
        expect(r, f"{p} set or registered", is_set or excepted, True)
        expect(r, f"{p} not both unset and claimed none", (not is_set) and rows.get(p, "none").startswith("none"), False)
    if "RestrictAddressFamilies" in props:
        expect(r, "address families limited", set(props["RestrictAddressFamilies"].split()) <= {"AF_UNIX", "AF_INET", "AF_INET6"}, True)
    expect(r, "ProtectHome confines to pilot dirs", props.get("ProtectHome") == "tmpfs" and props.get("BindPaths", "").split() == ["/home/t3pilot/work", "/home/t3pilot/.t3", "/home/t3pilot/.codex"], True)
    return verdict(r)

def t_ot12(art):
    r = []
    expect(r, "real record is a build-time fill", "PENDING-BUILD" in art["/opt/t3/etc/manager-env.expected"], True)
    with staged(art) as s:
        expect(r, "identical env starts", s.run("/opt/t3/sbin/t3-launch")[0], 0)
    with staged(art, show_env=SYN_ENV + "LD_PRELOAD=/tmp/x.so\n") as s:
        expect(r, "manager env diff refuses", s.run("/opt/t3/sbin/t3-launch")[0], 50)
    with staged(art, env_expected=art["/opt/t3/etc/manager-env.expected"]) as s:
        expect(r, "pending record refuses", s.run("/opt/t3/sbin/t3-launch")[0], 51)
    return verdict(r)

def t_otx05(art):
    r = []
    code, argv, env, proof, err = launch(art)
    proof = art.get("PROOF_OVERRIDE", proof)
    expect(r, "proof written", proof is not None, True)
    if proof:
        want = f"T3-GUARD OK mode=production policy_sha256={H_PROD}"
        expect(r, "guard_pre", proof.get("guard_pre"), want)
        expect(r, "guard_post == guard_pre", proof.get("guard_post"), proof.get("guard_pre"))
        expect(r, "applies line", proof.get("applies_line_seen"), True)
        expect(r, "listeners", proof.get("listeners"), ["127.0.0.1:3773"])
        expect(r, "manager env diff", proof.get("manager_env_diff"), "empty")
    return verdict(r)

# ---------------------------------------------------------------- content tests
def t_ot08(art):
    r = []
    allow = [l.strip() for l in art["/etc/t3boundary/allowlist.txt"].splitlines() if l.strip()]
    deny = [l.strip() for l in art["/etc/t3boundary/deny-analytics.txt"].splitlines() if l.strip()]
    req = [l.split("|")[0] for l in art["image/etc/t3boundary/required-hosts.txt"].splitlines() if l and not l.startswith("#")]
    expect(r, "allowlist == required list", sorted(allow), sorted(req))
    expect(r, "no wildcard", any("*" in h or h.startswith(".") for h in allow), False)
    expect(r, "no IP literal", any(re.fullmatch(r"[0-9.]+|\[?[0-9a-fA-F:]+\]?", h) for h in allow), False)
    expect(r, "analytics deny list disjoint from allowlist", sorted(set(allow) & set(deny)), [])
    zones = re.findall(r'local-zone: "([^"]+)\." transparent', art["/etc/t3boundary/unbound.conf"])
    expect(r, "resolver transparent zones == allowlist", sorted(zones), sorted(allow))
    return verdict(r)

def t_ot09(art):
    r = []
    s = json.loads(art["/opt/t3/etc/locked-settings.json"])
    want = {"agentFeedback.mode": {"value": "off", "locked": True},
            "enableAgentBrowserAccess": {"value": False, "locked": True},
            "enablePreviewTunnel": {"value": False, "locked": True},
            "requireConnectDeviceApproval": {"value": True, "locked": True},
            "defaultRuntimeMode": {"value": "approval-required", "locked": True},
            "enableProviderUpdateChecks": {"value": False, "locked": True}}
    for k, v in want.items(): expect(r, f"A7 {k}", s.get(k), v)
    expect(r, "A3.settings == A7 exactly", json.loads(art["/etc/t3code/policy.json"]).get("settings"), s)
    c = tomllib.loads(art["/etc/codex/config.toml"])
    expect(r, "codex analytics.enabled", c.get("analytics", {}).get("enabled"), False)
    expect(r, "codex feedback.enabled", c.get("feedback", {}).get("enabled"), False)
    for k in ("exporter", "trace_exporter", "metrics_exporter"): expect(r, f"codex otel.{k}", c.get("otel", {}).get(k), "none")
    expect(r, "codex auth store file (in D only)", c.get("cli_auth_credentials_store"), "file")
    return verdict(r)

def t_ot11(art):
    r = []
    p = json.loads(art["/etc/t3code/policy.json"]); L = p.get("limits", {})
    expect(r, "top-level keys", sorted(p), ["limits", "organization", "schemaVersion", "settings"])
    expect(r, "schemaVersion", p.get("schemaVersion"), 1)
    expect(r, "maxRuntimeMode Supervised", L.get("maxRuntimeMode"), "approval-required")
    expect(r, "clients loopback only (no remote)", L.get("clients"), ["local-browser"])
    for k in ("connect", "webhookTasks", "telemetry", "browserCookieImport", "previewTunnel", "worktreeLayoutCommands"):
        expect(r, f"limits.{k} false", L.get(k), False)
    expect(r, "only codex driver", L.get("providers", {}).get("allowedDrivers"), ["codex"])
    inst = L.get("providers", {}).get("instances", {}).get("codex", {})
    expect(r, "codex instance locked", inst.get("locked"), True)
    expect(r, "codex binaryPath pinned", inst.get("binaryPath"), f"/opt/codex/{PINS['codex']['version']}/bin/codex")
    expect(r, "updates off", L.get("updates"), {"mode": "off", "allowNightly": False})
    expect(r, "no extra limit keys", sorted(set(L) - {"maxRuntimeMode", "clients", "connect", "webhookTasks", "telemetry", "browserCookieImport", "previewTunnel", "worktreeLayoutCommands", "providers", "updates"}), [])
    t = json.loads(art["TEST_POLICY"]); t2 = dict(t); t2["organization"] = p["organization"]
    expect(r, "A4 differs from A3 only by organization (names test workspace)", t2 == p and "test workspace" in t["organization"], True)
    return verdict(r)

def t_otx06(art):
    r = []
    n = art["/etc/t3boundary/nftables.conf"]; sq = art["/etc/t3boundary/squid.conf"]; ub = art["/etc/t3boundary/unbound.conf"]
    expect(r, "nft family inet (v4+v6)", "table inet t3pilot_boundary" in n, True)
    expect(r, "nft output default drop", bool(re.search(r"hook output priority 0; policy drop;", n)), True)
    expect(r, "nft input default drop", bool(re.search(r"hook input priority 0; policy drop;", n)), True)
    expect(r, "nft forward default drop", bool(re.search(r"hook forward priority 0; policy drop;", n)), True)
    n_nc = "\n".join(l for l in n.splitlines() if not l.strip().startswith("#"))
    accepts = [l.strip() for l in n_nc.splitlines() if l.strip().endswith("accept")]
    want_acc = ['oif "lo" udp dport 53 meta skuid "proxy" accept', 'oif "lo" tcp dport 53 meta skuid "proxy" accept',
                'oif "lo" accept', 'ct state established,related accept', 'meta skuid "proxy" tcp dport 443 ct state new log prefix "t3b-proxy-out " accept',
                'meta skuid "unbound" ip daddr $UPSTREAM_DOT_V4 tcp dport 853 ct state new log prefix "t3b-dns-out " accept',
                'iif "lo" accept', 'ct state established,related accept', 'ip saddr $OPERATOR_SSH_SRC_V4 tcp dport 22 ct state new accept']
    expect(r, "accept rules are exactly the 9 allowed (lo-53 proxy udp/tcp + lo + established + AL + lo in + ssh)", accepts, want_acc)
    expect(r, "any port-53 accept is loopback-only and proxy-uid-only", all(a.startswith('oif "lo"') and 'meta skuid "proxy"' in a for a in accepts if "dport 53" in a), True)
    expect(r, "853 only for unbound", all('skuid "unbound"' in a for a in accepts if "853" in a), True)
    expect(r, "443 only for proxy", all('skuid "proxy"' in a for a in accepts if "443" in a), True)
    expect(r, "no skuid rule for the pilot", "t3pilot" in " ".join(accepts), False)
    sl = [l.strip() for l in sq.splitlines() if l.strip() and not l.startswith("#")]
    expect(r, "squid: deny non-CONNECT (no plain HTTP Host swap)", "http_access deny !CONNECT" in sl, True)
    expect(r, "squid: deny IP literals", "http_access deny ip_literal_dst" in sl, True)
    expect(r, "squid: deny analytics before allow", sl.index("http_access deny denied_dst") < sl.index("http_access allow CONNECT allowed_dst") if "http_access deny denied_dst" in sl and "http_access allow CONNECT allowed_dst" in sl else False, True)
    expect(r, "squid: http_access ends deny all", [l for l in sl if l.startswith("http_access")][-1], "http_access deny all")
    expect(r, "squid: SNI acl uses client-requested name", "acl allowed_sni ssl::server_name --client-requested" in sq, True)
    bumps = [l for l in sl if l.startswith("ssl_bump")]
    expect(r, "squid: splice only on allowed SNI", [b for b in bumps if " splice " in b + " "], ["ssl_bump splice step2 allowed_sni"])
    expect(r, "squid: never bump/stare", any(re.search(r"ssl_bump (bump|stare|client-first|server-first)", b) for b in bumps), False)
    expect(r, "squid: ends terminate all", bumps[-1] if bumps else None, "ssl_bump terminate all")
    expect(r, "squid: logs connect= and sni=", "connect=%ru sni=%ssl::>sni" in sq, True)
    expect(r, "unbound: default refuse", 'local-zone: "." always_refuse' in ub, True)
    expect(r, "unbound: loopback only", "interface: 127.0.0.1" in ub and "access-control: 0.0.0.0/0 refuse" in ub, True)
    for f in ("/etc/t3boundary/route.conf.PENDING", "/etc/t3boundary/unbound-route.conf.PENDING"):
        expect(r, f"{f} carries PENDING-ROUTE marker", "PENDING-ROUTE" in art[f], True)
    with staged(art, pending_route=True) as s:
        expect(r, "guard refuses while route is pending (E-15 analogue)", s.guard(), 40)
    with staged(art) as s:
        (s.stubs / "nft").write_text("#!/bin/bash\nexit 1\n"); expect(r, "guard refuses when ruleset not loaded", s.guard(), 41)
    return verdict(r)

def t_otx07(art):
    r = []
    p = json.loads(art["/etc/t3code/policy.json"]); L = p["limits"]; S = p["settings"]
    expect(r, "limits.previewTunnel false", L.get("previewTunnel"), False)
    expect(r, "limits.connect false", L.get("connect"), False)
    expect(r, "no remote client", "remote" in L.get("clients", ["remote"]), False)
    expect(r, "settings.enablePreviewTunnel locked off", S.get("enablePreviewTunnel"), {"value": False, "locked": True})
    expect(r, "settings.requireConnectDeviceApproval locked on", S.get("requireConnectDeviceApproval"), {"value": True, "locked": True})
    code, argv, env, proof, err = launch(art)
    for bad in ("--lan", "--tailscale-serve", "--tailscale-serve-port"):
        expect(r, f"argv has no {bad}", any(a == bad or a.startswith(bad + "=") for a in argv), False)
    expect(r, "T3CODE_LAN=false", "--setenv=T3CODE_LAN=false" in argv, True)
    expect(r, "no tailscale env", any("TAILSCALE" in a for a in argv), False)
    sshd = art["/etc/ssh/sshd_config.d/t3pilot.conf"]
    expect(r, "sshd GatewayPorts no", "GatewayPorts no" in sshd, True)
    expect(r, "sshd PermitOpen only 3773", re.findall(r"^PermitOpen (.*)$", sshd, re.M), ["127.0.0.1:3773"])
    return verdict(r)

def t_otx08(art):
    r = []
    b = art["build/build-image.sh"]; c = PINS["codex"]
    lines = [l for l in b.splitlines() if l.strip() and not l.strip().startswith("#")]
    expect(r, "set -euo pipefail", "set -euo pipefail" in lines, True)
    expect(r, "named signed package", re.search(r"^CODEX_PKG=(\S+)$", b, re.M).group(1), c["named_signed_package"])
    expect(r, "digest pin", re.search(r"^CODEX_SHA256=(\S+)$", b, re.M).group(1), c["package_sha256_reported_by_github_api"])
    expect(r, "identity pin", re.search(r"^CODEX_IDENTITY=(\S+)$", b, re.M).group(1), c["cosign_certificate_identity"])
    expect(r, "issuer pin", re.search(r"^CODEX_ISSUER=(\S+)$", b, re.M).group(1), c["cosign_oidc_issuer"])
    expect(r, "URL is the named package at the pinned tag", re.search(r"^CODEX_URL=(\S+)$", b, re.M).group(1), f"https://github.com/openai/codex/releases/download/{c['tag']}/{c['named_signed_package']}")
    ci = next((i for i, l in enumerate(lines) if "verify-blob" in l), -1); xi = next((i for i, l in enumerate(lines) if 'tar -xzf "$DL/$CODEX_PKG"' in l), -1)
    expect(r, "cosign verify-blob before extraction", 0 <= ci < xi, True)
    joined = "\n".join(lines)
    expect(r, "no '||' fallback anywhere in executable lines", "||" in joined, False)
    expect(r, "no unsigned/alternate codex artifact", bool(re.search(r"codex-x86_64-unknown-linux-musl|\.zst\b|npm |@openai/codex", joined)), False)
    return verdict(r)

def t_otx09(art):
    r = []
    a8 = json.loads(art["/opt/t3/etc/a8-port.json"])
    expect(r, "A8 value", a8["value"], 3773)
    expect(r, "A8 source line", a8["derived_from"]["text"], "export const DEFAULT_PORT = 3773;")
    expect(r, "A8 commit = T3 pin", a8["derived_from"]["commit"], PINS["t3"]["commit"])
    expect(r, "A8 file sha = PINS", a8["derived_from"]["file_sha256"], PINS["t3"]["source_values_read"]["DEFAULT_PORT"]["file_sha256"])
    if UPSTREAM:
        src = (Path(UPSTREAM) / "apps_server_src_config.ts").read_bytes()
        expect(r, "upstream snapshot sha", sha(src), a8["derived_from"]["file_sha256"])
        expect(r, "upstream line 30", src.decode().splitlines()[29], a8["derived_from"]["text"])
    code, argv, env, proof, err = launch(art)
    expect(r, "argv --host 127.0.0.1 --port 3773", " --host 127.0.0.1 --port 3773 " in " " + " ".join(argv) + " ", True)
    L = art["/opt/t3/sbin/t3-launch"]
    j = " ".join(argv)
    ports = set(re.findall(r"(?:127\.0\.0\.1|0\.0\.0\.0|localhost|\[::1?\]):(\d+)", j)) | set(re.findall(r"--port[= ](\d+)", j))
    expect(r, "only ports 3773 (T3) and 3128 (proxy) in argv", ports <= {"3773", "3128"}, True)
    expect(r, "PORT/HOST constants", ("PORT=3773" in L and "HOST=127.0.0.1" in L), True)
    fw = art["operator/t3pilot-forward.sh"]
    expect(r, "operator forward loopback both ends", re.findall(r"-L (\S+)", fw), ["127.0.0.1:3773:127.0.0.1:3773"])
    expect(r, "authorized_keys permitopen", 'permitopen="127.0.0.1:3773"' in art["/etc/ssh/t3fwd_authorized_keys.template"], True)
    expect(r, "no 0.0.0.0 bind anywhere", "0.0.0.0" in " ".join(argv) + fw, False)
    return verdict(r)

def t_otx02(art):
    r = []
    def env(clean):
        s = Stage(art)
        h = s.f("/home/t3pilot"); h.chmod(0o750)
        for c in (".t3", ".codex"):
            d = h / c; d.mkdir(mode=0o700); d.chmod(0o700)
            f = d / ("auth.json" if c == ".codex" else "secret-store"); f.write_text("SYNTHETIC PLACEHOLDER, NOT A CREDENTIAL\n"); f.chmod(0o600)
        if not clean:
            t = s.f("/tmp/leak.txt"); t.write_text("synthetic\n"); t.chmod(0o644)
            m = s.f("/dev/shm/seg"); m.write_text("synthetic\n"); m.chmod(0o600)
            subprocess.run(["setfacl", "-m", "u:65534:r", str(m)], check=True)
            (h / ".codex/auth.json").chmod(0o644)
            (h / ".ssh").mkdir(); (h / ".ssh/id_ed25519").write_text("SYNTHETIC PLACEHOLDER\n")
        return s
    s = env(True); code, out, _ = s.run("/opt/t3/sbin/t3-acl-sweep"); s.close()
    expect(r, "clean env passes", code, 0)
    s = env(False); code, out, _ = s.run("/opt/t3/sbin/t3-acl-sweep"); s.close()
    expect(r, "dirty env refused", code, 70)
    for needle in ("world-readable in /tmp: /tmp/leak.txt", "ACL grant in /dev/shm", "group/other bits on credential file: /home/t3pilot/.codex/auth.json", "forbidden credential present: /home/t3pilot/.ssh/id_ed25519"):
        expect(r, f"reports '{needle}'", needle in out, True)
    expect(r, "never prints file contents", "SYNTHETIC" in out, False)
    return verdict(r)

def t_otx03(art):
    r = []
    def scen(setup):
        s = Stage(art)
        (s.state / "active").write_text("1")
        (s.state / "session.json").write_text('[{"id":"s1"},{"id":"s2"}]'); (s.state / "pairing.json").write_text('[{"id":"p1"}]')
        ud = s.f("/home/t3pilot/.t3/userdata"); (ud / "secrets").mkdir(parents=True); (ud / "secrets/k").write_text("SYNTHETIC\n"); (ud / "statev2.sqlite").write_text("SYNTHETIC\n")
        setup(s)
        code, out, err = s.run("/opt/t3/sbin/t3-revoke", timeout=20)
        calls = (s.state / "calls.log").read_text().splitlines() if (s.state / "calls.log").exists() else []
        return s, code, calls
    s, code, calls = scen(lambda s: None)
    first_t3 = next((i for i, c in enumerate(calls) if c.startswith("t3 ")), len(calls))
    stop_i = next((i for i, c in enumerate(calls) if c.startswith("systemctl stop")), 10**6)
    expect(r, "normal: exit 0", code, 0)
    expect(r, "normal: stop precedes first revoke call", stop_i < first_t3, True)
    expect(r, "normal: zero sessions remain", json.loads((s.state / "session.json").read_text()), [])
    expect(r, "normal: zero pairings remain", json.loads((s.state / "pairing.json").read_text()), [])
    expect(r, "normal: connect-device checked", any(c.startswith("t3 auth connect-device list") for c in calls), True)
    s.close()
    s, code, calls = scen(lambda s: (s.state / "revoke-fails").write_text("1"))
    q = list((s.root / "root/t3-quarantine").glob("*/")) if (s.root / "root/t3-quarantine").exists() else []
    expect(r, "revoke fails: fallback exit 81", code, 81)
    expect(r, "revoke fails: secrets quarantined", bool(q) and (q[0] / "secrets").exists() and (q[0] / "statev2.sqlite").exists(), True)
    expect(r, "revoke fails: originals gone", s.f("/home/t3pilot/.t3/userdata/secrets").exists() or s.f("/home/t3pilot/.t3/userdata/statev2.sqlite").exists(), False)
    s.close()
    s, code, calls = scen(lambda s: (s.state / "stop-fails").write_text("1"))
    expect(r, "stop fails: exit 80", code, 80)
    expect(r, "stop fails: SIGKILL attempted", any("kill --signal=SIGKILL" in c for c in calls), True)
    expect(r, "stop fails: no revoke against live server", any(c.startswith("t3 ") for c in calls), False)
    s.close()
    return verdict(r)

def validate_teardown(t):
    errs = []
    req = ["s4_t3_revocation", "r1_codex_signout", "r2_provider_revoke_all", "r3_refused_call", "cl2_profile_deleted", "c4_operator_key", "snapshot_inventory", "deletion_attestations", "logs", "destroy", "credential_invalidation", "open_items"]
    for k in req:
        if k not in t: errs.append(f"missing {k}")
    if errs: return errs
    s4 = t["s4_t3_revocation"]
    if not s4.get("stopped_before_revoke"): errs.append("s4 not stopped first")
    for k in ("pairings_remaining", "sessions_remaining", "connect_devices_remaining"):
        if s4.get(k) != 0: errs.append(f"s4 {k} != 0")
    if t["r3_refused_call"].get("refused") is not True: errs.append("r3 not refused")
    if t["cl2_profile_deleted"].get("absent_verified") is not True or set(t["cl2_profile_deleted"].get("classes", [])) != {"C3", "C6"}: errs.append("cl2 must cover C3 and C6 with verified absence")
    order = [s4["at"], t["r1_codex_signout"]["at"], t["r2_provider_revoke_all"]["at"], t["r3_refused_call"]["at"], t["cl2_profile_deleted"]["at"], t["snapshot_inventory"]["taken_at"], t["destroy"]["at"]]
    if order != sorted(order) or len(set(order)) != len(order): errs.append("order s4<r1<r2<r3<cl2<inventory<destroy violated")
    att = {a["object_id"] for a in t["deletion_attestations"] if a.get("attestation_ref")}
    for it in t["snapshot_inventory"].get("items", []):
        if it["id"] not in att and it["id"] not in t["open_items"]: errs.append(f"{it['id']} has no deletion attestation and is not an open item")
    for lg in ("proxy", "resolver"):
        x = t["logs"].get(lg, {})
        if not (x.get("retained") is True and x.get("token_sweep") == "clean"): errs.append(f"log {lg} sweep not clean")
    if re.search(r"destr", json.dumps(t["credential_invalidation"]), re.I): errs.append("destruction cited as a credential control (G3)")
    if t["destroy"].get("post_destroy_probe") != "unreachable": errs.append("no unreachable probe")
    return errs

def t_otx04(art):
    r = []
    rec = json.loads(art["records/examples/teardown-record.synthetic.json"])
    expect(r, "teardown record valid", validate_teardown(rec), [])
    return verdict(r)

def t_otx10(art):
    r = []
    def run(mode, setup=None, profile="t3pilot-browser-profile"):
        d = Path(tempfile.mkdtemp(prefix="t3prof-")); pd = d / profile
        files = {"Default/Network/Cookies": "C3 SYNTHETIC provider cookie store (auth.openai.com)",
                 "Default/Cookies": "C6 SYNTHETIC cookie store",
                 "Default/Local Storage/leveldb/000003.log": "C6 SYNTHETIC origin http://127.0.0.1:3773 session",
                 "Default/Session Storage/000003.log": "C6 SYNTHETIC",
                 "Default/IndexedDB/http_127.0.0.1_3773.indexeddb.leveldb/000003.log": "C6 SYNTHETIC",
                 "Default/Preferences": "{\"sync\":{\"enabled\":false}}"}
        for p, c in files.items():
            f = pd / p; f.parent.mkdir(parents=True, exist_ok=True); f.write_text(c)
        if setup: setup(pd)
        sc = d / "cleanup.sh"
        sc.write_text(patch_consts(art["operator/t3pilot-profile-cleanup.sh"], {"PROFILE_DIR": f'"{pd}"'})); sc.chmod(0o755)
        rc, so, se = run_pg([str(sc), mode], 20, env={"PATH": "/usr/bin:/bin", "HOME": str(d)}, cwd=str(d))
        p = type("P", (), {"returncode": rc, "stdout": so, "stderr": se})()
        left = sorted(str(x.relative_to(pd)) for x in pd.rglob("*") if x.is_file()) if pd.exists() else None
        shutil.rmtree(d, ignore_errors=True)
        return p.returncode, left, p.stdout + p.stderr
    code, left, out = run("session-end")
    expect(r, "CL1 exit 0", code, 0)
    expect(r, "CL1 leaves only Preferences (C3 and C6 stores gone)", left, ["Default/Preferences"])
    code, left, out = run("session-end", setup=lambda pd: (pd / "SingletonLock").symlink_to("host-123"))
    expect(r, "CL1 refuses while browser runs", code, 90)
    expect(r, "CL1 deleted nothing while browser runs", left is not None and len(left) == 6, True)
    code, left, out = run("pilot-end")
    expect(r, "CL2 exit 0 and profile absent", (code, left), (0, None))
    code, left, out = run("pilot-end", profile="other-dir")
    expect(r, "unsafe profile path refused", code, 93)
    expect(r, "no stored value printed", "SYNTHETIC" in out, False)
    return verdict(r)

def t_otx11(art):
    r = []
    m = json.loads(art["CREDENTIALS.json"]); cls = {c["id"]: c for c in m["classes"]}
    expect(r, "classes present", sorted(cls), ["C0", "C1", "C2", "C3", "C4", "C5", "C6", "C7"])
    if "C6" in cls and "C3" in cls:
        expect(r, "C6 (T3 browser session) distinct from C3 (provider cookies)", cls["C6"]["name"] != cls["C3"]["name"] and "T3" in cls["C6"]["name"] and "Provider" in cls["C3"]["name"], True)
    outside = [c for c in m["classes"] if c["inside_D"] is False and c["id"] != "C0"]
    expect(r, "outside-D classes are exactly C3, C4, C6", sorted(c["id"] for c in outside), ["C3", "C4", "C6"])
    for c in outside:
        expect(r, f"{c['id']} has revocation", bool(c.get("revocation", "").strip()), True)
        expect(r, f"{c['id']} has cleanup", bool(c.get("cleanup", "").strip()), True)
        expect(r, f"{c['id']} has offline tests", all(t.split(" ")[0] in TESTS for t in c.get("tests", [])) and bool(c.get("tests")), True)
    return verdict(r)

# N5 (fix pass 3): device-code shape, tightened so an evidence line range such as L190-L207 (a
# GitHub permalink anchor, letter L + digits on both sides) is not a device code. Everything else of
# the old shape still matches.
DEVICE_CODE = r"\b(?!L\d+-L\d+\b)[A-Z0-9]{4}-[A-Z0-9]{4,5}\b(?=[^-]|$)"
MANIFEST_LINE = re.compile(r"^([0-9a-f]{64})  (\S+)$")
SECRET_PATTERNS = [r"sk-[A-Za-z0-9_-]{20,}", r"gh[pousr]_[A-Za-z0-9]{30,}", r"github_pat_[A-Za-z0-9_]{30,}",
                   r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.", r"Bearer\s+[A-Za-z0-9._-]{20,}",
                   "-----BEGIN [A-Z ]*" + "PRIVATE KEY-----", r"AKIA[0-9A-Z]{16}", r"xox[abpr]-[A-Za-z0-9-]{10,}",
                   r"(?i)\b(session|cookie|token|secret|password)\s*[=:]\s*[\"']?[A-Za-z0-9._/+-]{24,}",
                   DEVICE_CODE]
SWEEP_ALLOW = {"SHA-256", "UTF-8", "DONE-WHEN"}  # known non-secret IDs matching the device-code shape

def sweep(root, skip_sha=False, skip_evidence=False, patterns=None, manifest_format=True):
    # N5 (fix pass 3): every file is scanned, evidence/ and *.sha256 included (no blanket skip). A file
    # is treated as a hash manifest only by FORMAT: name ends .sha256 and EVERY line is
    # "<64 lowercase hex><2 spaces><path>" naming a file that exists in the bundle. For such a file the
    # hash column is a digest (not a secret) and only the path column is scanned; any line naming a
    # missing file is itself a hit (it is not a manifest line, so it cannot hide text).
    hits = []
    root = Path(root)
    for p in sorted(root.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts: continue
        if skip_sha and p.name.endswith(".sha256"): continue                    # (variant only)
        if skip_evidence and "evidence" in p.relative_to(root).parts: continue   # (variant only; the 7350a963 behaviour)
        try: text = p.read_text()
        except UnicodeDecodeError: continue
        rel = p.relative_to(root)
        lines = text.splitlines()
        if manifest_format and p.name.endswith(".sha256") and lines and all(MANIFEST_LINE.match(l) for l in lines):
            paths = [MANIFEST_LINE.match(l).group(2) for l in lines]
            hits += [f"{rel}: manifest line names no bundle file: {q[:60]}" for q in paths if not (root / q).is_file()]
            text = "\n".join(paths)
        for pat in (patterns or SECRET_PATTERNS):
            for m in re.finditer(pat, text):
                if m.group(0) in SWEEP_ALLOW: continue
                hits.append(f"{rel}: pattern {pat[:18]}... ({m.group(0)[:4]}...)")
    return hits

OLD_DEVICE_CODE = r"\b[A-Z0-9]{4}-[A-Z0-9]{4,5}\b(?=[^-]|$)"
def sweep_7350(root):   # the 7350a963 sweep: evidence/ skipped, untightened device-code shape (variant only)
    return sweep(root, skip_evidence=True, patterns=SECRET_PATTERNS[:-1] + [OLD_DEVICE_CODE], manifest_format=False)

def t_ot13(art):
    r = []
    fn = art.get("_SWEEP_FN", sweep)
    root = art.get("SWEEP_ROOT", str(BUNDLE))
    expect(r, "credential-pattern hits in bundle (evidence/ and EVIDENCE.sha256 included)", fn(root), [])
    if "SWEEP_ROOT" in art: return verdict(r)
    # N5 (fix pass 3): planted cases on fresh copies of the bundle
    def planted(edit):
        d = Path(tempfile.mkdtemp(prefix="t3sweep5-")) / "b"
        shutil.copytree(BUNDLE, d, ignore=shutil.ignore_patterns("__pycache__"))
        try:
            edit(d); return fn(str(d))
        finally:
            shutil.rmtree(d.parent, ignore_errors=True)
    def ev_line(d):
        e = d / "EVIDENCE.sha256"; t = e.read_text() if e.exists() else ""
        e.write_text(t + "0" * 64 + "  evidence/WX" + "YZ-1234.txt\n")
    def line_ranges(d):
        (d / "N5-line-ranges.md").write_text("See local.rs#L190-L207, layer_io.rs#L21-L22 and mod.rs#L1851-L1856.\n")
    def ev_code(d):
        (d / "evidence").mkdir(exist_ok=True); (d / "evidence/n5-planted.txt").write_text("device code: " + "WXYZ" + "-98765\n")
    expect(r, "N5 device-code-shaped path in a hash-manifest line is still a hit", bool(planted(ev_line)), True)
    expect(r, "N5 permalink line ranges (L190-L207 ...) are not device codes", planted(line_ranges), [])
    expect(r, "N5 device code planted in evidence/ is a hit (evidence is scanned)", bool(planted(ev_code)), True)
    return verdict(r)

def t_otx12(art):
    r = []
    root = Path(art.get("HASH_ROOT", str(BUNDLE)))
    listed = {}
    for l in (root / "HASHES.sha256").read_text().splitlines():
        h, p = l.split("  ", 1); listed[p] = h
    # fix pass 3: EVERY file in the bundle is pinned. HASHES.sha256 pins everything except itself,
    # EVIDENCE.sha256 and evidence/; EVIDENCE.sha256 pins evidence/* except evidence/offline-run.txt,
    # which is written last (evidence order, N5). Nothing else is excluded (no __pycache__, no .pyc).
    ev = {}
    if (root / "EVIDENCE.sha256").exists():
        for l in (root / "EVIDENCE.sha256").read_text().splitlines():
            hh, p = l.split("  ", 1); ev[p] = hh
    allf = [str(p.relative_to(root)) for p in sorted(root.rglob("*")) if (p.is_file() or p.is_symlink()) and not p.is_dir()]
    files = [f for f in allf if f not in ("HASHES.sha256", "EVIDENCE.sha256") and not f.startswith("evidence/")]
    evf = [f for f in allf if f.startswith("evidence/") and f != "evidence/offline-run.txt"]
    expect(r, "uncovered files", [f for f in files if f not in listed], [])
    expect(r, "hash mismatches", [f for f in files if f in listed and listed[f] != sha((root / f).read_bytes())], [])
    expect(r, "evidence files not in EVIDENCE.sha256", [f for f in evf if f not in ev], [])
    expect(r, "evidence hash mismatches", [f for f in evf if f in ev and ev[f] != sha((root / f).read_bytes())], [])
    expect(r, "non-directory entries that are not regular files", [f for f in allf if not (root / f).is_file() or (root / f).is_symlink()], [])
    return verdict(r)

# ---------------------------------------------------------------- broken variants
def guard_mut(old, new):
    def f(a):
        a = dict(a); a["/opt/t3/sbin/t3-guard"] = mutate(a["/opt/t3/sbin/t3-guard"], old, new); return a
    return f
def art_mut(key, old, new):
    def f(a):
        a = dict(a); a[key] = mutate(a[key], old, new); return a
    return f
def json_mut(key, fn):
    def f(a):
        a = dict(a); o = json.loads(a[key]); fn(o); a[key] = json.dumps(o, indent=2) + "\n"; return a
    return f
def tree_copy_mut(kind):
    def f(a):
        a = dict(a); d = Path(tempfile.mkdtemp(prefix="t3bundle-")) / "b"
        shutil.copytree(BUNDLE, d, ignore=shutil.ignore_patterns("__pycache__"))
        if kind == "secret":
            (d / "image/opt/t3/etc/leak.txt").write_text("token = " + "sk-" + "SYNTHETICFAKE" * 3 + "\n" + "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n")
            a["SWEEP_ROOT"] = str(d)
        elif kind == "alter":
            p = d / "image/etc/t3code/policy.json"; p.write_text(p.read_text().replace("approval-required", "full-access", 1)); a["HASH_ROOT"] = str(d)
        elif kind == "uncovered":
            (d / "image/etc/t3boundary/extra.conf").write_text("# not in HASHES\n"); a["HASH_ROOT"] = str(d)
        elif kind == "pyc":
            (d / "tests/__pycache__").mkdir(exist_ok=True); (d / "tests/__pycache__/extra_tests.cpython-313.pyc").write_bytes(b"\x00SYNTHETIC-PYC"); a["HASH_ROOT"] = str(d)
        elif kind == "unpinned_ev":
            (d / "evidence").mkdir(exist_ok=True); (d / "evidence/zz-unpinned.txt").write_text("not in EVIDENCE.sha256\n"); a["HASH_ROOT"] = str(d)
        elif kind == "alter_ev":
            evs = sorted(p for p in (d / "evidence").glob("*") if p.is_file() and p.name != "offline-run.txt") if (d / "evidence").exists() else []
            if evs: evs[0].write_text(evs[0].read_text(errors="replace") + "altered\n")
            else: (d / "evidence").mkdir(exist_ok=True); (d / "evidence/zz.txt").write_text("x\n")
            a["HASH_ROOT"] = str(d)
        return a
    return f

LAUNCH = "/opt/t3/sbin/t3-launch"
TESTS = {
 "OT-01": ("Guard refuses absent policy, both modes (A1 vs A3/A4)", t_ot01, "harness",
           [("guard without absent-file check", guard_mut('[ -e "$pf" ] || refuse 20 "policy absent"\n', ""))]),
 "OT-02": ("Guard refuses symlinked policy, both modes", t_ot02, "harness",
           [("guard without symlink check", guard_mut('[ -L "$pf" ] && refuse 21 "policy is a symlink"\n', ""))]),
 "OT-03": ("Guard refuses wrong hash and cross-mode hash", t_ot03, "harness",
           [("guard accepting either mode's hash", guard_mut('[ "$got" = "$WANT" ] ||', '{ [ "$got" = "$H_PROD" ] || [ "$got" = "$H_TEST" ]; } ||'))]),
 "OT-04": ("Launcher argv exact, token by token, vs T3 source (A2, A8)", t_ot04, "harness",
           [("launcher binding 0.0.0.0", art_mut(LAUNCH, "serve --mode web --host 127.0.0.1", "serve --mode web --host 0.0.0.0")),
            ("launcher with no explicit host/port", art_mut(LAUNCH, " --host 127.0.0.1 --port 3773\n", "\n"))]),
 "OT-05": ("Launcher env/fd/tty hygiene (A2)", t_ot05, "harness",
           [("launcher without env -i re-exec", art_mut(LAUNCH, 'if [ "$__clean" != 1 ]; then\n', 'if false; then\n')),
            ("launcher inheriting SSH_AUTH_SOCK", art_mut(LAUNCH, "  --setenv=LANG=C.UTF-8\n", "  --setenv=LANG=C.UTF-8\n  --setenv=SSH_AUTH_SOCK\n"))]),
 "OT-06": ("Sandbox property completeness vs L4 and A11", t_ot06, "harness",
           [("PrivateDevices dropped, A11 still says none", art_mut(LAUNCH, "  --property=PrivateDevices=yes\n", ""))]),
 "OT-07": ("Boundary config is guard-checked (A6 vs A1)", t_ot07, "harness",
           [("guard skipping /etc/t3boundary rows", guard_mut('    f="$ROOT$p"\n', '    case "$p" in /etc/t3boundary/*) covered="$covered$p "; continue ;; esac\n    f="$ROOT$p"\n'))]),
 "OT-08": ("Allowlist minimality (A6)", t_ot08, "harness",
           [("wildcard + analytics host allowlisted", art_mut("/etc/t3boundary/allowlist.txt", "chatgpt.com\n", "chatgpt.com\n*.openai.com\nab.chatgpt.com\n"))]),
 "OT-09": ("Locked settings + analytics off (A7)", t_ot09, "harness",
           [("enableAgentBrowserAccess locked:false (K-0142 M6 form)", art_mut("/opt/t3/etc/locked-settings.json", '"enableAgentBrowserAccess": { "value": false, "locked": true }', '"enableAgentBrowserAccess": { "value": false, "locked": false }')),
            ("Codex analytics enabled", art_mut("/etc/codex/config.toml", "[analytics]\nenabled = false", "[analytics]\nenabled = true")),
            ("agentFeedback.mode key absent", art_mut("/opt/t3/etc/locked-settings.json", '  "agentFeedback.mode": { "value": "off", "locked": true },\n', ""))]),
 "OT-10": ("Manifest integrity (A5, A9)", t_ot10, "harness",
           [("A5 row hash stale vs policy", art_mut("/opt/t3/etc/t3-manifest.tsv", H_PROD, "0" * 64))]),
 "OT-11": ("Policy content denies more than it grants (A3, A4)", t_ot11, "harness",
           [("policy full-access (unrestricted terminal) + remote clients", json_mut("/etc/t3code/policy.json", lambda o: o["limits"].update({"maxRuntimeMode": "full-access", "clients": ["local-browser", "remote"]})))]),
 "OT-12": ("Manager environment record + launcher diff (A10, A2)", t_ot12, "harness",
           [("launcher without manager-env diff", art_mut(LAUNCH, 'if ! /usr/bin/diff -q <("$SYSTEMCTL" show-environment) "$expected" >/dev/null; then\n  echo "t3-launch: manager environment differs from build record" >&2; exit 50\nfi\n', ""))]),
 "OT-13": ("Credential-content sweep of the bundle", t_ot13, "harness",
           [("bundle copy with planted fake token + key header", tree_copy_mut("secret")),
            ("N5 7350a963 sweep (evidence/ skipped, device pattern untightened)", lambda a: dict(a, _SWEEP_FN=sweep_7350)),
            ("N5 blanket skip of *.sha256 files", lambda a: dict(a, _SWEEP_FN=lambda root: sweep(root, skip_sha=True))),
            ("N5 evidence/ skipped", lambda a: dict(a, _SWEEP_FN=lambda root: sweep(root, skip_evidence=True))),
            ("N5 device pattern untightened (line ranges flagged)", lambda a: dict(a, _SWEEP_FN=lambda root: sweep(root, patterns=SECRET_PATTERNS[:-1] + [OLD_DEVICE_CODE])))]),
 "OTX-01": ("Guard: directory, FIFO, unsafe dir, manifest symlink/non-regular/writable", t_otx01, "harness",
           [("guard without regular-file check", guard_mut('[ -f "$pf" ] || refuse 22 "policy is not a regular file"\n', "")),
            ("guard without policy-dir write check", guard_mut('gw_or_ow "$pd" && refuse 24 "policy directory writable by group/other"\n', ""))]),
 "OTX-02": ("ACL / world-read sweep (M1)", t_otx02, "harness",
           [("sweep without world-read check", art_mut("/opt/t3/sbin/t3-acl-sweep", '  while IFS= read -r f; do bad "world-readable in $d: ${f#$ROOT}"; done < <(find "$ROOT$d" -xdev ! -type d -perm -o=r -print)\n', ""))]),
 "OTX-03": ("Revoke: stop first, zero remain, fallback, abort on stop failure (B6, V2)", t_otx03, "loop",
           [("revoke without stop-first", art_mut("/opt/t3/sbin/t3-revoke", '"$SYSTEMCTL" stop "$UNIT" >/dev/null 2>&1\nif', 'if')),
            ("revoke without real fallback", art_mut("/opt/t3/sbin/t3-revoke", '  "$MV" -- "$p" "$q/" || exit 82\n', ''))]),
 "OTX-04": ("Teardown proof shape: snapshots, logs, provider revoke, no destroy-as-credential-control", t_otx04, "graph",
           [("record: snapshot without attestation", json_mut("records/examples/teardown-record.synthetic.json", lambda o: o["deletion_attestations"].pop())),
            ("record: destruction cited as credential control", json_mut("records/examples/teardown-record.synthetic.json", lambda o: o.update({"credential_invalidation": {"method": "destroy D"}}))),
            ("record: R3 call not refused", json_mut("records/examples/teardown-record.synthetic.json", lambda o: o["r3_refused_call"].update({"refused": False}))),
            ("record: profile deleted before provider revoke", json_mut("records/examples/teardown-record.synthetic.json", lambda o: o["cl2_profile_deleted"].update({"at": "2026-12-20T10:01:00Z"})))]),
 "OTX-05": ("Start (log) proof shape from a staged launch", t_otx05, "graph",
           [("proof with 0.0.0.0 listener", lambda a: dict(a, PROOF_OVERRIDE={"guard_pre": f"T3-GUARD OK mode=production policy_sha256={H_PROD}", "guard_post": f"T3-GUARD OK mode=production policy_sha256={H_PROD}", "applies_line_seen": True, "listeners": ["0.0.0.0:3773"], "manager_env_diff": "empty"})),
            ("proof with post-start hash change", lambda a: dict(a, PROOF_OVERRIDE={"guard_pre": f"T3-GUARD OK mode=production policy_sha256={H_PROD}", "guard_post": "T3-GUARD OK mode=production policy_sha256=" + "f" * 64, "applies_line_seen": True, "listeners": ["127.0.0.1:3773"], "manager_env_diff": "empty"}))]),
 "OTX-06": ("Egress fail-closed asserted in config (CONNECT/SNI, DNS bypass, analytics)", t_otx06, "harness",
           [("nft output policy accept", art_mut("/etc/t3boundary/nftables.conf", "hook output priority 0; policy drop;", "hook output priority 0; policy accept;")),
            ("squid splices regardless of SNI", art_mut("/etc/t3boundary/squid.conf", "ssl_bump splice step2 allowed_sni", "ssl_bump splice all")),
            ("DNS 53 open to every uid", art_mut("/etc/t3boundary/nftables.conf", '    log prefix "t3b-deny-out "', '    udp dport 53 accept\n    log prefix "t3b-deny-out "')),
            ("resolver without default refuse", art_mut("/etc/t3boundary/unbound.conf", '  local-zone: "." always_refuse\n', "")),
            ("squid bumps (intercepts) TLS", art_mut("/etc/t3boundary/squid.conf", "ssl_bump peek step1", "ssl_bump bump step1"))]),
 "OTX-07": ("Preview tunnel and T3 Connect locked off", t_otx07, "harness",
           [("policy without previewTunnel limit (default on)", json_mut("/etc/t3code/policy.json", lambda o: o["limits"].pop("previewTunnel"))),
            ("enablePreviewTunnel unlocked", json_mut("/etc/t3code/policy.json", lambda o: o["settings"].update({"enablePreviewTunnel": {"value": False, "locked": False}}))),
            ("launcher with --tailscale-serve", art_mut(LAUNCH, "--base-dir /home/t3pilot/.t3 --no-browser", "--base-dir /home/t3pilot/.t3 --tailscale-serve --no-browser"))]),
 "OTX-08": ("Codex pin: named signed package, cosign first, no unsigned fallback", t_otx08, "harness",
           [("cosign failure falls back", art_mut("build/build-image.sh", '"$DL/$CODEX_PKG"\n[ "$(stat', '"$DL/$CODEX_PKG" || echo "signature failed, using unsigned archive"\n[ "$(stat')),
            ("unsigned standalone archive substituted", art_mut("build/build-image.sh", "CODEX_URL=https://github.com/openai/codex/releases/download/rust-v0.174.0/codex-package-x86_64-unknown-linux-musl.tar.gz", "CODEX_URL=https://github.com/openai/codex/releases/download/rust-v0.174.0/codex-x86_64-unknown-linux-musl.tar.gz"))]),
 "OTX-09": ("A8 port from pinned T3 source; loopback everywhere", t_otx09, "harness",
           [("launcher port 3774", art_mut(LAUNCH, "--port 3773\n", "--port 3774\n")),
            ("operator forward on 0.0.0.0", art_mut("operator/t3pilot-forward.sh", "-L 127.0.0.1:3773:127.0.0.1:3773", "-L 0.0.0.0:3773:127.0.0.1:3773"))]),
 "OTX-10": ("Browser profile cleanup: C3 provider cookies AND C6 T3 session material", t_otx10, "harness",
           [("cleanup clearing only Cookies files", art_mut("operator/t3pilot-profile-cleanup.sh", 'STORES=( "Cookies" "Cookies-journal" "Network" "Local Storage"', 'STORES=( "Cookies" "Cookies-journal" ) ; _UNUSED=( "Network" "Local Storage"'))]),
 "OTX-11": ("Credential matrix: C6 separate from C3, C4 outside D, each with revoke+cleanup+test", t_otx11, "graph",
           [("matrix without C6", json_mut("CREDENTIALS.json", lambda o: o.update({"classes": [c for c in o["classes"] if c["id"] != "C6"]}))),
            ("C4 without revocation", json_mut("CREDENTIALS.json", lambda o: [c.update({"revocation": ""}) for c in o["classes"] if c["id"] == "C4"]))]),
 "OTX-12": ("Bundle hash manifest covers and matches every file", t_otx12, "harness",
           [("bundle copy with one altered file", tree_copy_mut("alter")), ("bundle copy with one uncovered file", tree_copy_mut("uncovered"))]),
}

# ---------------------------------------------------------------- manifest re-pin + extra tests (CoS D1-D12, QA)
import traceback
sys.path.insert(0, str(Path(__file__).resolve().parent))
import extra_tests

MANIFEST_KEYS = ("/opt/t3/etc/t3-manifest.tsv", "/opt/codex/etc/codex-manifest.tsv")

def repin_manifests(art):
    """Mimic tools/regen.sh: re-pin A5/A9 to the (mutated) content, as after a normal edit."""
    art = dict(art)
    specs = [l.split() for l in rd("tools/manifest-specs.txt").splitlines() if l and not l.startswith("#")]
    for tag, key in (("T3", MANIFEST_KEYS[0]), ("CX", MANIFEST_KEYS[1])):
        if key not in art: continue
        lines = [art[key].splitlines()[0]] if art[key].splitlines() else ["# staged manifest"]
        for t, spec in specs:
            if t != tag: continue
            parts = spec.split(":"); path, mode = parts[0], parts[1]
            if len(parts) > 2 and parts[2] == "PENDING": lines.append(f"{path}\t0\t{mode}\tPENDING-BUILD"); continue
            lines.append(f"{path}\t0\t{mode}\t{sha(art[path].encode()) if path in art else 'absent'}")
        art[key] = "\n".join(lines) + "\n"
    return art

EXTRA = extra_tests.install(sys.modules[__name__])

def _chainx(*fs):
    def f(a):
        for g in fs: a = g(a)
        return a
    return f


for _tid, _v in {
 "OTX-13": ("D1 revoke: a failed list -> non-zero + fallback (no pipe swallowing)", EXTRA["D-01"], "loop",
           [("D1 list failure piped into jq (pipefail dropped)", lambda a: _chainx(art_mut("/opt/t3/sbin/t3-revoke", "set -o pipefail\n", ""),
                                                                              art_mut("/opt/t3/sbin/t3-revoke", 'out=$(t3 "$1" list --json); rc=$?', 'out=$(t3 "$1" list --json | cat); rc=$?'))(a))]),
 "OTX-14": ("D2 revoke: verify by entry count, unknown JSON shape fails closed", EXTRA["D-02"], "loop",
           [("D2 count_entries back to ID-key lookup (.id only)", art_mut("/opt/t3/sbin/t3-revoke", 'if type == "array" and all(.[]; type == "object") then length', 'if type == "array" and all(.[]; type == "object") then ([.[] | select(.id != null)] | length)'))]),
}.items():
    TESTS[_tid] = _v

EXTRA_TESTS = {
 "OTX-13": ("D1 revoke: failed list -> non-zero + fallback", EXTRA["D-01"], "loop"),
 "OTX-14": ("D2 revoke: verify by entry count, unknown JSON shape fails closed", EXTRA["D-02"], "loop"),
 "OTX-15": ("D3/G8 guard parses LOADED nft JSON ruleset; hidden accepts refused (42)", EXTRA["D-03"], "harness"),
 "OTX-16": ("D4 Codex user/project config analytics/feedback/otel -> guard 43; managed layer pinned", EXTRA["D-04"], "graph"),
 "OTX-17": ("D5 ACL sweep fails closed when getfacl missing/fails (71)", EXTRA["D-05"], "harness"),
 "OTX-18": ("D6 launcher env -i re-exec not skippable by env var; absolute tools", EXTRA["D-06"], "harness"),
 "OTX-19": ("D7 listener check covers UDP and re-checks before proof", EXTRA["D-07"], "harness"),
 "OTX-20": ("D8 DoT #authname; loopback port 53 proxy-only", EXTRA["D-08"], "harness"),
 "OTX-21": ("D9 revoke fallback refuses symlinks under T3 base dir (83)", EXTRA["D-09"], "loop"),
 "OTX-22": ("D10 launcher trap stops unit if killed before proof", EXTRA["D-10"], "loop"),
 "OTX-23": ("D11/G1-G11 guard negatives: policy mode, dir symlink/mode/owner, manifest/image-mode symlink, entry mode, PENDING-BUILD", EXTRA["D-11"], "harness"),
 "OTX-24": ("L7/L8/L9 launcher post-start negatives: 62 listener, 60 applies line, 61 post-start guard", EXTRA["D-11L"], "loop"),
 "OTX-25": ("QA-1 boundary/image directory mode+owner, unlisted boundary files", EXTRA["QA-1"], "harness"),
 "OTX-26": ("BC-5 egress semantics: nft/squid/unbound/allow/deny exact, comments stripped (E1-E21, V6)", EXTRA["EGR"], "harness"),
 "OTX-27": ("D12 build definition refuses while steps 4-8 unimplemented (90)", EXTRA["D-12"], "harness"),
 "OTX-28": ("MODES.tsv pins bundle file modes", EXTRA["MODES"], "harness"),
 "OTX-29": ("QA-2 missing artifact makes the test FAIL, not crash", EXTRA["QA-2"], "harness"),
}
# H1 (fix pass 2): MERGE, never overwrite. Variants already attached to a test (OTX-13/14 above) are
# kept; QA-survivor variants and fix-pass-2 variants (EXTRA["VARIANTS"]) are appended.
for tid, (title, fn, label) in EXTRA_TESTS.items():
    broken = list(TESTS[tid][3]) if tid in TESTS else []
    broken += [(f"{qid} {qdesc}", qmk) for qid, qarea, qdesc, qmk, qfn in EXTRA["QA"] if qfn is fn]
    TESTS[tid] = (title, fn, label, broken)
for tid, title, fn, label, variants in EXTRA["NEW_TESTS"]:
    TESTS[tid] = (title, fn, label, [])
for tid, name, mk in EXTRA["VARIANTS"]:
    TESTS[tid][3].append((name, mk))

def main():
    global UPSTREAM
    if "--upstream" in sys.argv: UPSTREAM = sys.argv[sys.argv.index("--upstream") + 1]
    real = real_artifacts()
    if "--only" in sys.argv:
        keep = set(sys.argv[sys.argv.index("--only") + 1].split(","))
        for k in [k for k in TESTS if k not in keep]: del TESTS[k]
    if os.environ.get("T3_SUITE_ON_COPY") != "1":
        print("REFUSING: run the suite only on a COPY of the bundle: bash tools/run-suite-on-copy.sh OUT [args] (fix pass 3 process rule)", file=sys.stderr)
        return 2
    hd = sha((BUNDLE / "HASHES.sha256").read_bytes()) if (BUNDLE / "HASHES.sha256").exists() else "absent"
    ed = sha((BUNDLE / "EVIDENCE.sha256").read_bytes()) if (BUNDLE / "EVIDENCE.sha256").exists() else "absent"
    print(f"ED-T3-0001 offline harness | bundle copy at {os.environ.get('T3_SUITE_COPY_LABEL', BUNDLE.name)} | run on HASHES.sha256 sha256 {hd} | EVIDENCE.sha256 sha256 {ed} | H_prod {H_PROD} | H_test {H_TEST}")
    no_red = [tid for tid, v in TESTS.items() if not v[3]]
    print("Staged scripts differ from real artifacts only inside the SITE CONSTANTS block (asserted per staging).\n")
    print(f"{'TEST':7} {'LABEL':5} {'PHASE':5} {'RESULT':6} DETAIL")
    red_green = 0; failures = []
    green_only = "--green-only" in sys.argv   # used for the red proof on OLD artifact bytes (no variants)
    for tid, (title, fn, label, broken) in TESTS.items():
        reds = []
        for name, mk in ([] if green_only else broken):
            # A variant that cannot be BUILT (anchor not found etc.) is NOT a red: it proves nothing.
            try:
                mut = mk(real)
                if tid != "OT-10":   # OT-10 is the manifest-integrity test itself; re-pinning would erase its mutant
                    mut = repin_manifests(mut)
            except Exception as ex:
                print(f"{tid:7} {label:7} RED   VARIANT-NOT-BUILT [{name}] {type(ex).__name__}: {ex}")
                reds.append(False); continue
            try:
                ok, detail = fn(mut)
            except Exception as ex:
                ok, detail = False, f"exception {type(ex).__name__}: {ex}"
            reds.append(not ok)
            print(f"{tid:7} {label:7} RED   {'FAIL' if not ok else 'PASS!!'} [{name}] {detail[:160]}")
        try:
            ok, detail = fn(real)
        except Exception as ex:
            ok, detail = False, f"exception {type(ex).__name__}: {ex}"
        print(f"{tid:7} {label:7} GREEN {'PASS' if ok else 'FAIL!!'} [real artifact] {title}" + ("" if ok else f" :: {detail}"))
        if green_only:
            red_green += ok; failures += [] if ok else [tid]; continue
        if all(reds) and ok: red_green += 1
        else: failures.append(tid)
    print(f"\nSUMMARY: {red_green}/{len(TESTS)} tests went RED on every broken variant and GREEN on the real artifact.")
    print(f"Broken variants exercised: {sum(len(v[3]) for v in TESTS.values())}")
    if green_only:
        print(f"GREEN-ONLY: {red_green}/{len(TESTS)} passed on these artifact bytes."); return 0 if not failures else 1
    if no_red:
        print("TESTS WITHOUT ANY BROKEN VARIANT (do not count): " + ", ".join(no_red)); failures += [x for x in no_red if x not in failures]
    else:
        print("Every test has at least one broken variant (harness assertion).")
    if failures: print("NOT RED->GREEN: " + ", ".join(failures))
    return 0 if not failures else 1

if __name__ == "__main__":
    sys.exit(main())
