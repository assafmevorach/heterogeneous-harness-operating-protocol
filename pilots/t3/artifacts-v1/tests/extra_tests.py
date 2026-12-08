"""ED-T3-0001 extra negative tests for CoS defects D1-D12 and QA findings QA-1, QA-2 and the 25
re-pinned survivors (QA-2026-12-07). Imported by run_offline_tests.py. Every mutant here is a
content change; the runner re-pins the A5/A9 manifests after applying it (as tools/regen.sh does),
so a test only counts if it detects the behaviour, not the broken hash."""
import json, os, re, shutil, stat, subprocess, sys, tempfile, time
from pathlib import Path

G, LN, RV, SW = "/opt/t3/sbin/t3-guard", "/opt/t3/sbin/t3-launch", "/opt/t3/sbin/t3-revoke", "/opt/t3/sbin/t3-acl-sweep"
NFT, SQ, UB = "/etc/t3boundary/nftables.conf", "/etc/t3boundary/squid.conf", "/etc/t3boundary/unbound.conf"
AL, DN, RQ = "/etc/t3boundary/allowlist.txt", "/etc/t3boundary/deny-analytics.txt", "image/etc/t3boundary/required-hosts.txt"
URP = "/etc/t3boundary/unbound-route.conf.PENDING"
PINNED_HOSTS = ["api.openai.com", "auth.openai.com", "chatgpt.com"]
REQUIRED_DENY = ["ab.chatgpt.com", "api.statsig.com", "events.statsigapi.net", "featuregates.org", "api.axiom.co",
                 "app.t3.codes", "dns.google", "cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com"]

L9_SWAP = 'import hashlib, os, sys\nroot = sys.argv[1]\nfor m in (root + "/opt/t3/etc/t3-manifest.tsv", root + "/opt/codex/etc/codex-manifest.tsv"):\n    if not os.path.exists(m):\n        continue\n    os.chmod(m, 0o644)\n    out = []\n    for l in open(m).read().splitlines():\n        c = l.split("\\t")\n        if len(c) == 4 and not l.startswith("#") and c[3] != "PENDING-BUILD" and os.path.isfile(root + c[0]):\n            c[3] = hashlib.sha256(open(root + c[0], "rb").read()).hexdigest()\n            l = "\\t".join(c)\n        out.append(l)\n    open(m, "w").write("\\n".join(out) + "\\n")\n    os.chmod(m, 0o444)\n'

def install(h):
    expect, verdict, staged = h.expect, h.verdict, h.staged

    def need(art, *keys):
        if art.get("_QA2_DISABLE_NEED"): return []   # OTX-29 red-proof variant only
        miss = [k for k in keys if k not in art]
        return miss

    def text(art, key):
        return art.get(key, "")

    # ------------------------------------------------------------ helpers for boundary parsing
    def strip_hash_comments(t):
        out = []
        for l in t.splitlines():
            q = False; buf = ""
            i = 0
            while i < len(l):
                c = l[i]
                if c == '"': q = not q
                if c == "#" and not q and (i == 0 or l[i-1] in " \t"):
                    break   # '#' glued to a token (unbound forward-addr IP@port#authname) is not a comment
                buf += c; i += 1
            out.append(buf)
        return "\n".join(out)

    def norm(l):
        return re.sub(r"\s+", " ", l.strip())

    NFT_GOLDEN = {
      "output": [
        'type filter hook output priority 0; policy drop;',
        'oif "lo" udp dport 53 meta skuid "proxy" accept',
        'oif "lo" tcp dport 53 meta skuid "proxy" accept',
        'oif "lo" meta l4proto { tcp, udp } th dport 53 drop',
        'oif "lo" accept',
        'ct state established,related accept',
        'meta skuid "proxy" tcp dport 443 ct state new log prefix "t3b-proxy-out " accept',
        'meta skuid "unbound" ip daddr $UPSTREAM_DOT_V4 tcp dport 853 ct state new log prefix "t3b-dns-out " accept',
        'log prefix "t3b-deny-out " counter drop'],
      "input": [
        'type filter hook input priority 0; policy drop;',
        'iif "lo" accept',
        'ct state established,related accept',
        'ip saddr $OPERATOR_SSH_SRC_V4 tcp dport 22 ct state new accept',
        'log prefix "t3b-deny-in " counter drop'],
      "forward": ['type filter hook forward priority 0; policy drop;'],
    }

    def parse_nft(t):
        t = strip_hash_comments(t)
        errs = []
        tables = re.findall(r"^\s*table\s+(\S+)\s+(\S+)\s*\{", t, re.M)
        if tables != [("inet", "t3pilot_boundary")]:
            errs.append(f"table must be exactly 'table inet t3pilot_boundary' (v4+v6), got {tables}")
        chains = {}
        for m in re.finditer(r"^\s*chain\s+(\S+)\s*\{(.*?)^\s*\}", t, re.M | re.S):
            chains[m.group(1)] = [norm(l) for l in m.group(2).splitlines() if norm(l)]
        if sorted(chains) != sorted(NFT_GOLDEN):
            errs.append(f"chain set {sorted(chains)} != {sorted(NFT_GOLDEN)}")
        for c, want in NFT_GOLDEN.items():
            if c in chains and chains[c] != want:
                errs.append(f"chain {c} rules differ from golden")
        # anything outside table declaration, include, flush
        for l in t.splitlines():
            n = norm(l)
            if not n: continue
            if n in ("flush ruleset", 'include "/etc/t3boundary/route.conf"', "}", "{") or n.startswith("table ") or n.startswith("chain "):
                continue
        return errs

    def cfg_lines(t):
        return [norm(l) for l in strip_hash_comments(t).splitlines() if norm(l)]

    # ------------------------------------------------------------ D1 / D2 revoke
    def revoke_scen(art, setup):
        s = h.Stage(art)
        (s.state / "active").write_text("1")
        ud = s.f("/home/t3pilot/.t3/userdata"); (ud / "secrets").mkdir(parents=True)
        (ud / "secrets/k").write_text("SYNTHETIC\n"); (ud / "statev2.sqlite").write_text("SYNTHETIC\n")
        setup(s)
        code, out, err = s.run(RV, timeout=20)
        q = list((s.root / "root/t3-quarantine").glob("*/")) if (s.root / "root/t3-quarantine").exists() else []
        quar = bool(q) and ((q[0] / "secrets").exists() or any(q[0].glob("*.sqlite*")))
        return s, code, quar

    def t3_replace(s, old, new):
        p = s.stubs / "t3"; t = p.read_text(); assert old in t; p.write_text(t.replace(old, new, 1))

    def t_d1(art):
        r = []
        for kind in ("session", "pairing"):
            def setup(s, kind=kind):
                (s.state / "session.json").write_text('[{"sessionId":"s1"}]')
                t3_replace(s, '  list) n=$(', f'  list) [ "$kind" = {kind} ] && exit 1; n=$(')
            s, code, quar = revoke_scen(art, setup)
            expect(r, f"{kind} list fails: revoke exit 81 (not 0)", code, 81)
            expect(r, f"{kind} list fails: fallback quarantine ran", quar, True)
            s.close()
        return verdict(r)

    def t_d2(art):
        r = []
        cases = [
            ("alternate key tokenId", "session", '[{"tokenId":"s1"}]', 81),
            ("alternate key session_id", "session", '[{"session_id":"s1"}]', 81),
            ("unknown wrapper object", "session", '{"data":[{"sid":"s1"}]}', 81),
            ("malformed JSON", "session", 'not json', 81),
            ("pairing alternate key", "pairing", '[{"pid":"p1"}]', 81),
            ("connect-device real shape empty", "connect-device", '{"waiting":[],"trusted":[]}', 0),
            ("connect-device real shape one trusted", "connect-device", '{"waiting":[],"trusted":[{"id":"d1"}]}', 81),
            ("known shape sessionId", "session", '[{"sessionId":"s1"}]', 0),
        ]
        for name, kind, doc, want in cases:
            s, code, quar = revoke_scen(art, lambda s, k=kind, d=doc: (s.state / f"{k}.json").write_text(d))
            expect(r, f"{name}: exit", code, want)
            if want == 81:
                expect(r, f"{name}: fallback quarantine ran", quar, True)
            s.close()
        return verdict(r)

    # ------------------------------------------------------------ D3 loaded ruleset
    def loaded(mod=None):
        d = json.loads(re.search(r"\n(\{.*\})\nX\n", h.STUB_NFT, re.S).group(1))
        if mod: mod(d)
        return "#!/bin/bash\ncat <<'X'\n" + json.dumps(d) + "\nX\n"

    def add_output_rule(expr, before_last=True):
        def mod(d):
            objs = d["nftables"]
            idx = [i for i, o in enumerate(objs) if "rule" in o and o["rule"]["chain"] == "output"]
            pos = idx[-1] if before_last else idx[-1] + 1
            objs.insert(pos, {"rule": {"family": "inet", "table": "t3pilot_boundary", "chain": "output", "handle": 99, "expr": expr}})
        return mod

    def t_d3(art):
        r = []
        miss = need(art, G)
        if miss:
            expect(r, "required artifact present", miss, []); return verdict(r)
        def guard_with(stub):
            with staged(art) as s:
                (s.stubs / "nft").write_text(stub)
                return s.run(G)
        c, o, e = guard_with(loaded())
        expect(r, "loaded ruleset == pinned: guard 0", c, 0)
        c, o, e = guard_with(loaded(add_output_rule([{"accept": None}])))
        expect(r, "loaded: bare accept in output refused", c, 42)
        c, o, e = guard_with(loaded(add_output_rule([{"accept": None}, {"comment": "debug"}])))
        expect(r, "loaded: accept with comment refused", c, 42)
        c, o, e = guard_with(loaded(add_output_rule([{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": {"set": ["tcp", "udp"]}}}, {"match": {"op": "==", "left": {"payload": {"protocol": "th", "field": "dport"}}, "right": 53}}, {"accept": None}])))
        expect(r, "loaded: DNS 53 accept refused", c, 42)
        def vmap(d):
            add_output_rule([{"vmap": {"key": {"payload": {"protocol": "tcp", "field": "dport"}}, "data": {"set": [[53, {"accept": None}], [80, {"accept": None}]]}}}])(d)
        c, o, e = guard_with(loaded(vmap))
        expect(r, "loaded: verdict map 53/80 accept refused", c, 42)
        def policy_accept(d):
            for o in d["nftables"]:
                if "chain" in o and o["chain"]["name"] == "output": o["chain"]["policy"] = "accept"
        c, o, e = guard_with(loaded(policy_accept))
        expect(r, "loaded: output policy accept refused", c, 42)
        def fam_ip(d):
            for o in d["nftables"]:
                for k in ("table", "chain", "rule"):
                    if k in o: o[k]["family"] = "ip"
        c, o, e = guard_with(loaded(fam_ip))
        expect(r, "loaded: table ip (IPv6 unfiltered) refused", c in (41, 42), True)
        def lo53_open(d):
            objs = d["nftables"]
            d["nftables"] = [o for o in objs if not ("rule" in o and o["rule"]["chain"] == "output" and {"drop": None} in o["rule"]["expr"] and any("l4proto" in json.dumps(x) for x in o["rule"]["expr"]))]
        c, o, e = guard_with(loaded(lo53_open))
        expect(r, "loaded: loopback 53 drop removed refused", c, 42)
        with staged(art) as s:
            (s.stubs / "nft").write_text("#!/bin/bash\nexit 1\n"); expect(r, "ruleset not loaded: guard 41", s.run(G)[0], 41)
        return verdict(r)

    # ------------------------------------------------------------ D4 codex user config
    def t_d4(art):
        r = []
        cases = [
            ("user config [analytics] enabled = true", "/home/t3pilot/.codex/config.toml", "[analytics]\nenabled = true\n", 43),
            ("user config analytics.enabled = true (dotted)", "/home/t3pilot/.codex/config.toml", "analytics.enabled = true\n", 43),
            ("project config otel exporter", "/home/t3pilot/work/.codex/config.toml", '[otel]\nexporter = "otlp-http"\n', 43),
            ("user config feedback on", "/home/t3pilot/.codex/config.toml", "[feedback]\nenabled = true\n", 43),
            ("user config without those keys", "/home/t3pilot/.codex/config.toml", 'model = "x"\n', 0),
        ]
        for name, path, content, want in cases:
            with staged(art) as s:
                p = s.f(path); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(content)
                expect(r, name, s.guard(), want)
        mc = art.get("/etc/codex/managed_config.toml")
        expect(r, "root-owned /etc/codex/managed_config.toml present", mc is not None, True)
        if mc is not None:
            try:
                c = h.tomllib.loads(mc)
            except Exception as ex:
                c = {}
            expect(r, "managed config analytics off", c.get("analytics", {}).get("enabled"), False)
            expect(r, "managed config feedback off", c.get("feedback", {}).get("enabled"), False)
            expect(r, "managed config otel none", [c.get("otel", {}).get(k) for k in ("exporter", "trace_exporter", "metrics_exporter")], ["none"] * 3)
            expect(r, "managed config covered by A9", "/etc/codex/managed_config.toml" in text(art, "/opt/codex/etc/codex-manifest.tsv"), True)
            expect(r, "managed config required by guard", "/etc/codex/managed_config.toml" in text(art, G), True)
        return verdict(r)

    # ------------------------------------------------------------ D5 ACL tool
    def set_const(s, script, key, value):
        p = s.f(script); keep = p.stat().st_mode & 0o7777; p.chmod(0o755)
        t = p.read_text(); i = t.index(h.BEGIN); j = t.index(h.END)
        blk = t[i:j]
        blk2 = re.sub(rf"^{key}=.*$", f"{key}={value}", blk, flags=re.M)
        assert blk2 != blk, f"constant {key} not found"
        p.write_text(t[:i] + blk2 + t[j:]); p.chmod(keep)
        s.regen_manifests()   # re-pin staged manifests after the constants edit

    def clean_home(s):
        hh = s.f("/home/t3pilot"); hh.chmod(0o750)
        for c in (".t3", ".codex"):
            d = hh / c; d.mkdir(mode=0o700, exist_ok=True); d.chmod(0o700)

    def t_d5(art):
        r = []
        with staged(art) as s:
            clean_home(s)
            set_const(s, SW, "GETFACL", str(s.stubs / "no-such-getfacl"))
            code, out, _ = s.run(SW)
            expect(r, "getfacl missing: exit 71", code, 71)
            expect(r, "getfacl missing: not CLEAN", "ACL-SWEEP CLEAN" in out, False)
        with staged(art) as s:
            bad = s.stubs / "getfacl-fails"; bad.write_text("#!/bin/bash\necho 'getfacl: error' >&2\nexit 2\n"); bad.chmod(0o755)
            clean_home(s)
            set_const(s, SW, "GETFACL", str(bad))
            code, out, _ = s.run(SW)
            expect(r, "getfacl errors: exit 71", code, 71)
        with staged(art) as s:
            clean_home(s)
            code, out, _ = s.run(SW)
            expect(r, "getfacl present, clean tree: exit 0", code, 0)
        return verdict(r)

    # ------------------------------------------------------------ D6 env
    def t_d6(art):
        r = []
        with staged(art, show_env=h.SYN_ENV + "LD_PRELOAD=/tmp/x.so\n") as s:
            fd = s.stubs / "fakebin"; fd.mkdir()
            (fd / "diff").write_text(f'#!/bin/bash\ntouch {s.state}/fake-diff-ran\nexit 0\n'); (fd / "diff").chmod(0o755)
            code, out, err = s.run(LN, env={"T3_LAUNCH_CLEAN": "1", "PATH": f"{fd}:/usr/bin:/bin"})
            expect(r, "preset T3_LAUNCH_CLEAN: fake diff on PATH ran", (s.state / "fake-diff-ran").exists(), False)
            expect(r, "preset T3_LAUNCH_CLEAN + manager env differs: exit 50", code, 50)
        with staged(art) as s:
            fd = s.stubs / "fakebin"; fd.mkdir()
            (fd / "diff").write_text(f'#!/bin/bash\ntouch {s.state}/fake-diff-ran\nexit 0\n'); (fd / "diff").chmod(0o755)
            code, out, err = s.run(LN, env={"PATH": f"{fd}:/usr/bin:/bin"})
            expect(r, "caller PATH with fake diff: fake diff ran", (s.state / "fake-diff-ran").exists(), False)
            expect(r, "normal start: exit 0", code, 0)
        with staged(art) as s:
            be = s.stubs / "bashenv"; be.write_text(f'touch {s.state}/bash-env-ran\n')
            code, out, err = s.run(LN, env={"BASH_ENV": str(be)})
            expect(r, "BASH_ENV executed", (s.state / "bash-env-ran").exists(), False)
        return verdict(r)

    # ------------------------------------------------------------ D7 UDP + recheck
    def t_d7(art):
        r = []
        tcp_ok = f"LISTEN 0 511 127.0.0.1:3773 0.0.0.0:* uid:{h.PUID} ino:1 sk:1"
        with staged(art) as s:
            (s.stubs / "ss").write_text("#!/bin/bash\ncase \" $* \" in *u*) cat <<'X'\n" + f"UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* uid:{h.PUID} ino:2 sk:2\n" + "X\n;;\n*) echo \"" + tcp_ok + "\" ;;\nesac\n")
            expect(r, "pilot UDP socket 0.0.0.0:5353: launcher 62", s.run(LN)[0], 62)
        with staged(art) as s:
            (s.stubs / "ss").write_text(f'''#!/bin/bash
case " $* " in *u*) exit 0 ;; esac
n=$(cat {s.state}/ss-n 2>/dev/null || echo 0); n=$((n+1)); echo $n > {s.state}/ss-n
echo "{tcp_ok}"
[ "$n" -ge 2 ] && echo "LISTEN 0 511 0.0.0.0:8080 0.0.0.0:* uid:{h.PUID} ino:3 sk:3"
exit 0
''')
            expect(r, "extra TCP listener only at re-check: launcher 62", s.run(LN)[0], 62)
        with staged(art) as s:
            expect(r, "TCP 127.0.0.1:3773 only: launcher 0", s.run(LN)[0], 0)
        return verdict(r)

    # ------------------------------------------------------------ D8 dot authname + lo 53
    def t_d8(art):
        r = []
        ur = text(art, URP)
        fa = [l.strip() for l in strip_hash_comments(ur).splitlines() if l.strip().startswith("forward-addr:")]
        expect(r, "unbound-route forward-addr present", len(fa) >= 1, True)
        expect(r, "every forward-addr is DoT @853 with #authname", bool(fa) and all(re.search(r"@853#[A-Za-z0-9.-]+\s*$", l) for l in fa), True)
        ub = text(art, UB)
        head = "\n".join(ub.splitlines()[:5]).lower()
        expect(r, "unbound.conf header comment says loopback 53 limited to proxy uid", "loopback" in head and "proxy uid" in head, True)
        errs = parse_nft(text(art, NFT))
        expect(r, "nft source: golden rule set incl. lo-53 proxy-only", errs, [])
        return verdict(r)

    # ------------------------------------------------------------ D9 symlink quarantine
    def t_d9(art):
        r = []
        def sym_userdata(s):
            outside = s.f("/srv/outside"); outside.mkdir(parents=True)
            (outside / "secrets").mkdir(); (outside / "secrets/k").write_text("SYNTHETIC\n"); (outside / "statev2.sqlite").write_text("SYNTHETIC\n")
            ud = s.f("/home/t3pilot/.t3/userdata"); shutil.rmtree(ud); ud.symlink_to(outside)
            (s.state / "session.json").write_text('[{"sessionId":"s1"}]')   # forces revoke -> fallback
            (s.state / "revoke-fails").write_text("1")
        s, code, quar = revoke_scen(art, sym_userdata)
        o = s.f("/srv/outside")
        expect(r, "symlinked userdata: outside target untouched", (o / "secrets").exists() and (o / "statev2.sqlite").exists(), True)
        expect(r, "symlinked userdata: exit 83", code, 83)
        s.close()
        def sym_secrets(s):
            outside = s.f("/srv/outside2"); outside.mkdir(parents=True); (outside / "k").write_text("SYNTHETIC\n")
            sec = s.f("/home/t3pilot/.t3/userdata/secrets"); shutil.rmtree(sec); sec.symlink_to(outside)
            (s.state / "session.json").write_text('[{"sessionId":"s1"}]')   # forces revoke -> fallback
            (s.state / "revoke-fails").write_text("1")
        s, code, quar = revoke_scen(art, sym_secrets)
        expect(r, "symlinked secrets: target untouched", (s.f("/srv/outside2") / "k").exists(), True)
        expect(r, "symlinked secrets: exit 83", code, 83)
        s.close()
        def sym_base(s):
            outside = s.f("/srv/outside3/.t3"); outside.mkdir(parents=True); (outside / "userdata/secrets").mkdir(parents=True)
            b = s.f("/home/t3pilot/.t3"); shutil.rmtree(b); b.symlink_to(outside)
            (s.state / "session.json").write_text('[{"sessionId":"s1"}]')   # forces revoke -> fallback
            (s.state / "revoke-fails").write_text("1")
        s, code, quar = revoke_scen(art, sym_base)
        expect(r, "symlinked base dir: exit 83", code, 83)
        expect(r, "symlinked base dir: target untouched", s.f("/srv/outside3/.t3/userdata/secrets").exists(), True)
        s.close()
        return verdict(r)

    # ------------------------------------------------------------ D10 trap
    def t_d10(art):
        r = []
        with staged(art) as s:
            (s.stubs / "journalctl").write_text('#!/bin/bash\nkill -TERM $PPID\nsleep 1\nexit 0\n')
            code, out, err = s.run(LN, timeout=20)
            calls = (s.state / "calls.log").read_text().splitlines() if (s.state / "calls.log").exists() else []
            proofs = list(s.f("/var/log/t3pilot").glob("start-proof-*.json")) if s.f("/var/log/t3pilot").exists() else []
            expect(r, "SIGTERM between systemd-run and proof: launcher exit non-zero", code not in (0,), True)
            expect(r, "SIGTERM: no start proof", proofs, [])
            expect(r, "SIGTERM: unit stopped", any(c.startswith("systemctl stop") for c in calls), True)
        with staged(art) as s:
            code = s.run(LN)[0]
            calls = (s.state / "calls.log").read_text().splitlines() if (s.state / "calls.log").exists() else []
            expect(r, "normal start: exit 0, unit left running", (code, any(c.startswith("systemctl stop") for c in calls)), (0, False))
        return verdict(r)

    # ------------------------------------------------------------ guard negatives (D11 + QA survivors G1..G11)
    def t_guard_neg(art):
        r = []
        # G4 / D11 policy file mode
        miss = need(art, G, SQ, "/etc/t3code/policy.json")
        if miss:
            expect(r, "required artifact present", miss, []); return verdict(r)
        with staged(art) as s:
            s.f("/etc/t3code/policy.json").chmod(0o644); expect(r, "G4 policy mode 0644: 23", s.guard(), 23)
        with staged(art) as s:
            s.f("/etc/t3code/policy.json").chmod(0o400); expect(r, "policy mode 0400: 23", s.guard(), 23)
        # G1 policy dir symlink
        with staged(art) as s:
            d = s.f("/etc/t3code"); d.rename(s.f("/etc/t3code.real")); d.symlink_to("t3code.real")
            c, o, e = s.run(G)
            expect(r, "G1 policy dir symlink: 24 with reason 'symlink'", (c, "symlink" in e), (24, True))
        # G2 dir other-writable 0757
        with staged(art) as s:
            s.f("/etc/t3code").chmod(0o757); expect(r, "G2 policy dir 0757: 24", s.guard(), 24)
        with staged(art) as s:
            s.f("/etc/t3code").chmod(0o775); expect(r, "G3 policy dir 0775: 24", s.guard(), 24)
        # G6 dir owner via stat stub
        with staged(art) as s:
            st = s.stubs / "stat-dirowner"
            st.write_text(f'#!/bin/bash\nif [ "$2" = "%u" ] && [ "${{@: -1}}" = "{s.root}/etc/t3code" ]; then echo 65534; else /usr/bin/stat "$@"; fi\n'); st.chmod(0o755)
            set_const(s, G, "STAT", str(st))
            c, o, e = s.run(G)
            expect(r, "G6 policy dir owned by another uid (stat stub): 24 with reason 'owner'", (c, "owner" in e), (24, True))
        # G9 manifest symlink
        with staged(art) as s:
            m = s.f("/opt/t3/etc/t3-manifest.tsv"); real = m.with_name("t3-manifest.real"); m.rename(real); m.symlink_to("t3-manifest.real")
            c, o, e = s.run(G)
            expect(r, "G9 manifest symlink: 30 with reason 'symlink'", (c, "symlink" in e), (30, True))
        # G10 image-mode symlink
        with staged(art) as s:
            m = s.f("/opt/t3/etc/image-mode"); real = m.with_name("image-mode.real"); m.rename(real); m.symlink_to("image-mode.real")
            c, o, e = s.run(G)
            expect(r, "G10 image-mode symlink: 11 with reason 'symlink'", (c, "symlink" in e), (11, True))
        # G11 entry mode differs from manifest
        with staged(art) as s:
            s.f("/etc/t3boundary/squid.conf").chmod(0o644)
            expect(r, "G11 entry mode 0644 vs manifest 0444: 35", s.guard(), 35)
        # D11 pending build
        with staged(art) as s:
            m = s.f("/opt/t3/etc/t3-manifest.tsv"); m.chmod(0o644)
            m.write_text(m.read_text() + "/opt/t3/etc/extra\t0\t444\tPENDING-BUILD\n"); m.chmod(0o444)
            expect(r, "D11 manifest PENDING-BUILD row: 31", s.guard(), 31)
        # G7 pending route
        with staged(art, pending_route=True) as s:
            expect(r, "G7 route pending: 40", s.guard(), 40)
        return verdict(r)

    # ------------------------------------------------------------ QA-1 boundary dir + extra files
    def t_qa1(art):
        r = []
        with staged(art) as s:
            s.f("/etc/t3boundary").chmod(0o777); expect(r, "QA-1 /etc/t3boundary 0777: 44", s.guard(), 44)
        with staged(art) as s:
            d = s.f("/etc/t3boundary"); d.rename(s.f("/etc/t3boundary.real")); d.symlink_to("t3boundary.real")
            expect(r, "QA-1 /etc/t3boundary symlink: 44", s.guard(), 44)
        with staged(art) as s:
            x = s.f("/etc/t3boundary/extra.conf"); x.write_text("# extra\n"); x.chmod(0o444)
            expect(r, "QA-1 unlisted file in /etc/t3boundary: 45", s.guard(), 45)
        with staged(art) as s:
            s.f("/opt/t3/sbin").chmod(0o777); expect(r, "QA-1 /opt/t3/sbin 0777: 44", s.guard(), 44)
        return verdict(r)

    # ------------------------------------------------------------ launcher post-start negatives (L7 L8 L9, D11 60/61/62)
    def t_launch_neg(art):
        r = []
        miss = need(art, LN, G)
        if miss:
            expect(r, "required artifact present", miss, []); return verdict(r)
        with staged(art) as s:
            (s.stubs / "ss").write_text(f'#!/bin/bash\ncase " $* " in *u*) exit 0 ;; esac\necho "LISTEN 0 511 0.0.0.0:3773 0.0.0.0:* uid:{h.PUID} ino:1 sk:1"\n')
            expect(r, "L7 listener 0.0.0.0:3773: launcher 62", s.run(LN)[0], 62)
        with staged(art) as s:
            (s.stubs / "ss").write_text(f'#!/bin/bash\ncase " $* " in *u*) exit 0 ;; esac\necho "LISTEN 0 511 [::]:3773 [::]:* uid:{h.PUID} ino:1 sk:1"\n')
            expect(r, "L7 listener [::]:3773: launcher 62", s.run(LN)[0], 62)
        with staged(art) as s:
            (s.stubs / "ss").write_text('#!/bin/bash\nexit 0\n')
            expect(r, "no listener: launcher 62", s.run(LN)[0], 62)
        with staged(art) as s:
            (s.stubs / "journalctl").write_text('#!/bin/bash\nexit 0\n')
            t0 = time.monotonic(); code = s.run(LN)[0]; el = time.monotonic() - t0
            # H2 (fix pass 3): the launcher's wait is the site constant APPLIES_WAIT (30 on the image, 2 staged),
            # so the no-line path ends in ~2 s, far below the 30 s hard timeout.
            expect(r, "H2 L8 no-line path ends well under the hard timeout (< 12 s)", el < 12, True)
            calls = (s.state / "calls.log").read_text().splitlines() if (s.state / "calls.log").exists() else []
            expect(r, "L8 no 'Managed policy applies.' line: launcher 60", code, 60)
            expect(r, "L8: unit stopped", any(c.startswith("systemctl stop") for c in calls), True)
        with staged(art) as s:
            sr = s.stubs / "systemd-run"; t = sr.read_text()
            # L9: after start, swap the PRODUCTION image for the TEST image (image-mode=test, test policy,
            # re-pinned manifests). The post-start guard then passes in test mode, so only the launcher's
            # pre/post output comparison can notice the swap.
            pol = s.root / "etc/t3code/policy.json"; imf = s.root / "opt/t3/etc/image-mode"
            tp = s.stubs / "test-policy.json"; tp.write_text(art["TEST_POLICY"])
            l9 = s.stubs / "l9_swap.py"; l9.write_text(L9_SWAP)
            swap = (f"chmod u+w {pol} {imf}; cp {tp} {pol}; echo test > {imf}; "
                    f"/usr/bin/python3 {l9} {s.root}; chmod 0444 {pol} {imf};\n")
            sr.write_text(t.replace("exit 0\n", swap + "exit 0\n"))
            code = s.run(LN)[0]
            calls = (s.state / "calls.log").read_text().splitlines() if (s.state / "calls.log").exists() else []
            expect(r, "L9 production->test image swapped after start, post guard still OK: launcher 61 (pre/post compare)", code, 61)
            expect(r, "L9: unit stopped", any(c.startswith("systemctl stop") for c in calls), True)
        return verdict(r)

    # ------------------------------------------------------------ egress static semantics (E1..E21, V6)
    def t_egress(art):
        r = []
        miss = need(art, NFT, SQ, UB, AL, DN, RQ)
        if miss:
            expect(r, "required artifact present", miss, []); return verdict(r)
        errs = parse_nft(text(art, NFT))
        expect(r, "nft source == golden (comments stripped, table inet, no hidden accept/53/vmap)", errs, [])
        sq = cfg_lines(text(art, SQ))
        sq_http = [l for l in sq if l.startswith("http_access")]
        expect(r, "squid http_access exact", sq_http, ["http_access deny !pilot_src", "http_access deny !CONNECT", "http_access deny CONNECT !tls_port",
                                                      "http_access deny ip_literal_dst", "http_access deny denied_dst", "http_access allow CONNECT allowed_dst", "http_access deny all"])
        expect(r, "squid no 'allow all'", any(re.fullmatch(r"http_access allow all", l) for l in sq), False)
        for name in ("allowed_dst", "allowed_sni", "denied_dst", "denied_sni"):
            defs = [l for l in sq if l.startswith(f"acl {name} ")]
            want = {"allowed_dst": f'acl allowed_dst dstdomain "/etc/t3boundary/allowlist.txt"',
                    "allowed_sni": f'acl allowed_sni ssl::server_name --client-requested "/etc/t3boundary/allowlist.txt"',
                    "denied_dst": f'acl denied_dst dstdomain "/etc/t3boundary/deny-analytics.txt"',
                    "denied_sni": f'acl denied_sni ssl::server_name --client-requested "/etc/t3boundary/deny-analytics.txt"'}[name]
            expect(r, f"squid acl {name} defined exactly once from file", defs, [want])
        ports = [l for l in sq if l.startswith("http_port")]
        expect(r, "squid http_port loopback only", bool(ports) and all(l.startswith("http_port 127.0.0.1:3128 ") for l in ports), True)
        bump = [l for l in sq if l.startswith("ssl_bump")]
        expect(r, "squid ssl_bump exact", bump, ["ssl_bump peek step1", "ssl_bump terminate denied_sni", "ssl_bump splice step2 allowed_sni", "ssl_bump terminate all"])
        ub = cfg_lines(text(art, UB))
        expect(r, "unbound interface lines exactly 127.0.0.1", [l for l in ub if l.startswith("interface:")], ["interface: 127.0.0.1"])
        expect(r, "unbound access-control exact (refuse all, allow loopback)", [l for l in ub if l.startswith("access-control:")],
               ["access-control: 0.0.0.0/0 refuse", "access-control: ::0/0 refuse", "access-control: 127.0.0.0/8 allow"])
        expect(r, "unbound no forward-zone in unbound.conf (only route include)", any(l.startswith("forward-zone") or l.startswith("forward-addr") for l in ub), False)
        expect(r, "unbound includes route file", 'include: "/etc/t3boundary/unbound-route.conf"' in ub, True)
        zones = sorted(re.findall(r'^local-zone: "([^"]+)\." transparent$', "\n".join(ub), re.M))
        expect(r, "unbound transparent zones == pinned 3 hosts", zones, sorted(PINNED_HOSTS))
        al = sorted(l.strip() for l in text(art, AL).splitlines() if l.strip() and not l.strip().startswith("#"))
        expect(r, "allowlist == pinned 3 hosts (non-empty)", al, sorted(PINNED_HOSTS))
        rq = sorted(l.split("|")[0] for l in text(art, RQ).splitlines() if l and not l.startswith("#"))
        expect(r, "required-hosts == pinned 3 hosts", rq, sorted(PINNED_HOSTS))
        dn = sorted(l.strip() for l in text(art, DN).splitlines() if l.strip() and not l.strip().startswith("#"))
        expect(r, "deny-analytics non-empty and contains required entries", bool(dn) and set(REQUIRED_DENY) <= set(dn), True)
        return verdict(r)

    # ------------------------------------------------------------ D12 build refuses
    def t_d12(art):
        r = []
        d = Path(tempfile.mkdtemp(prefix="t3build-"))
        b = d / "build-image.sh"; b.write_text(text(art, "build/build-image.sh")); b.chmod(0o755)
        rc, so, se = h.run_pg(["/bin/bash", str(b)], 10, env={"PATH": "/usr/bin:/bin", "HOME": str(d)}, cwd=str(d))
        expect(r, "build-image.sh exit 90", rc, 90)
        expect(r, "says unimplemented", "unimplemented" in (so + se).lower(), True)
        expect(r, "no download dir created", Path("/build/dl").exists(), False)
        shutil.rmtree(d, ignore_errors=True)
        return verdict(r)

    # ------------------------------------------------------------ modes
    def t_modes(art):
        r = []
        mf = h.BUNDLE / "MODES.tsv"
        expect(r, "MODES.tsv present", mf.is_file(), True)
        if not mf.is_file(): return verdict(r)
        listed = {}
        for l in mf.read_text().splitlines():
            if not l or l.startswith("#"): continue
            mode, p = l.split("\t") if "\t" in l else l.split(None, 1)
            listed[p.strip().removeprefix("./")] = mode.strip()
        files = [str(p.relative_to(h.BUNDLE)) for p in sorted(h.BUNDLE.rglob("*")) if p.is_file() and "__pycache__" not in str(p)
                 and p.name not in ("MODES.tsv", "HASHES.sha256", "EVIDENCE.sha256") and not str(p.relative_to(h.BUNDLE)).startswith("evidence/")]
        expect(r, "MODES.tsv covers every bundle file", [f for f in files if f not in listed], [])
        bad = []
        for f in files:
            if f in listed:
                m = oct(stat.S_IMODE((h.BUNDLE / f).stat().st_mode))[2:].zfill(4)
                if m != listed[f]: bad.append(f"{f} {m}!={listed[f]}")
        expect(r, "bundle file modes == MODES.tsv", bad, [])
        ov = art.get("MODES_OVERRIDE", {})
        expect(r, "no simulated mode override", sorted(ov), [])
        return verdict(r)

    # ------------------------------------------------------------ QA-2 missing artifact -> FAIL, not crash
    def t_qa2(art):
        r = []
        for key in (G, LN, NFT, SQ, UB, AL, DN):
            a = dict(art); a.pop(key, None)
            crashed = []; results = []
            for name, fn in (("guard", t_guard_neg), ("launch", t_launch_neg), ("egress", t_egress), ("d3", t_d3)):
                try:
                    ok, d = fn(a)
                except Exception as ex:
                    ok = False; crashed.append(f"{name}:{type(ex).__name__}")
                results.append(ok)
            expect(r, f"missing {key}: no test crashes", crashed, [])
            expect(r, f"missing {key}: at least one test reports FAIL", any(not v for v in results), True)
        return verdict(r)

    # ============================================================ FIX PASS 2 (CoS FAIL + QA retest-1 FAIL on f4e67337)
    # Each block extends an existing test with new behaviour cases. Every case is shown RED on the
    # f4e67337 bytes (evidence/41-red-on-f4e67337.txt) and GREEN on the fix; every listed variant below
    # is a re-pinned broken copy the extended test must catch.
    def extend(base, more):
        def f(art):
            ok1, d1 = base(art)
            r = []
            more(art, r)
            ok2, d2 = verdict(r)
            return (ok1 and ok2, d1 if not ok1 else d2)
        f.__name__ = base.__name__
        return f

    def staged_tree(art, s_fn, **kw):
        with staged(art, **kw) as s:
            return s_fn(s)

    def calls_of(s):
        return (s.state / "calls.log").read_text().splitlines() if (s.state / "calls.log").exists() else []

    # ---------------------------------------------------------- D1 (QA F-D1a..d, NEW-1)
    def more_d1(art, r):
        if need(art, RV):
            expect(r, "required artifact present", need(art, RV), []); return
        def seq(kind, n, out, rc=0):
            def f(s):
                (s.state / f"{kind}.out.{n}").write_text(out)
                (s.state / f"{kind}.rc.{n}").write_text(str(rc))
            return f
        cases = [
            ("F-D1a list exits 1 but prints []", seq("session", 1, "[]", 1), 81),
            ("F-D1b verify-only list failure (2nd session list exits 1)", seq("session", 2, "[]", 1), 81),
            ("F-D1c verify-only garbage output (connect-device)", seq("connect-device", 1, "garbage", 0), 81),
            ("F-D1c verify-only partial JSON (session 2nd list)", seq("session", 2, '[{"sessionId":"s1"}', 0), 81),
            ("F-D1d two JSON docs, entries only in the first (connect-device)", seq("connect-device", 1, '{"waiting":[],"trusted":[{"id":"d1"}]}\n{"waiting":[],"trusted":[]}', 0), 81),
            ("F-D1d two JSON docs, entries only in the first (session verify)", seq("session", 2, '[{"sessionId":"s1"}]\n[]', 0), 81),
            ("NEW-1 hung pairing list -> bounded, fallback", lambda s: (s.state / "pairing.hang").write_text("1"), 81),
            ("control: every list empty and well-formed", lambda s: None, 0),
        ]
        for name, setup, want in cases:
            s, code, quar = revoke_scen(art, setup)
            expect(r, f"{name}: exit", code, want)
            if want == 81: expect(r, f"{name}: fallback quarantine ran", quar, True)
            s.close()
    t_d1 = extend(t_d1, more_d1)

    # ---------------------------------------------------------- D2 (QA F-D2b..d; connect-device verify-only)
    def more_d2(art, r):
        if need(art, RV):
            expect(r, "required artifact present", need(art, RV), []); return
        cases = [
            ("connect-device null", "connect-device", "null", 81),
            ("connect-device bare-string array", "connect-device", '["d1"]', 81),
            ("connect-device unknown wrapper", "connect-device", '{"devices":[{"id":"d1"}]}', 81),
            ("connect-device bare strings inside trusted", "connect-device", '{"waiting":[],"trusted":["d1"]}', 81),
            ("connect-device entry without id key", "connect-device", '{"waiting":[],"trusted":[{"deviceId":"d1"}]}', 81),
            ("connect-device empty output", "connect-device", "", 81),
        ]
        for name, kind, doc, want in cases:
            s, code, quar = revoke_scen(art, lambda s, k=kind, d=doc: (s.state / f"{k}.json").write_text(d))
            expect(r, f"{name}: exit", code, want)
            s.close()
        s, code, quar = revoke_scen(art, lambda s: ((s.state / "session.out.2").write_text('["s1"]'), (s.state / "session.rc.2").write_text("0")))
        expect(r, "session verify-only bare-string entries: exit", code, 81); s.close()
        s, code, quar = revoke_scen(art, lambda s: ((s.state / "session.out.2").write_text("null"), (s.state / "session.rc.2").write_text("0")))
        expect(r, "session verify-only null: exit", code, 81); s.close()
    t_d2 = extend(t_d2, more_d2)

    # ---------------------------------------------------------- D3 / U06 / N1 / QA F-D3b..e
    def chain_obj(name, hook, policy="drop"):
        return {"chain": {"family": "inet", "table": "t3pilot_boundary", "name": name, "handle": 50, "type": "filter", "hook": hook, "prio": 0, "policy": policy}}

    def edit_rules(fn):
        def mod(d):
            for o in d["nftables"]:
                if "rule" in o: fn(o["rule"])
        return mod

    def final_out_accept(d):
        rules = [o for o in d["nftables"] if "rule" in o and o["rule"]["chain"] == "output"]
        e = rules[-1]["rule"]["expr"]; e[-1] = {"accept": None}

    def pin_final_accept(text):
        # U06 coordinated edit: the guard's own pin (new or f4e67337 form) says accept instead of drop
        for old, new in (("'log prefix \"t3b-deny-out \" counter drop'", "'log prefix \"t3b-deny-out \" counter accept'"),
                         ('[{"log": {"prefix": "t3b-deny-out "}}, {"counter": None}, {"drop": None}]', '[{"log": {"prefix": "t3b-deny-out "}}, {"counter": None}, {"accept": None}]')):
            if old in text: return text.replace(old, new, 1)
        return text

    def more_d3(art, r):
        if need(art, G, NFT):
            expect(r, "required artifact present", need(art, G, NFT), []); return
        def guard_with(stub, prep=None, env=None):
            with staged(art) as s:
                (s.stubs / "nft").write_text(stub)
                if prep: prep(s)
                return s.run(G, env=env)[0]
        expect(r, "N1 fixture (oif/iif, counters with counts): guard 0", guard_with(loaded()), 0)
        expect(r, "N1 other counter values: still 0 (counts normalized out)", guard_with(loaded(edit_rules(lambda ru: [e.update({"counter": {"packets": 999999, "bytes": 42}}) for e in ru["expr"] if "counter" in e]))), 0)
        expect(r, "U06 loaded: final output drop -> accept: 42", guard_with(loaded(final_out_accept)), 42)
        def to_oifname(ru):
            for e in ru["expr"]:
                if "match" in e and e["match"]["left"].get("meta", {}).get("key") == "oif": e["match"]["left"]["meta"]["key"] = "oifname"
        expect(r, "N1 loaded uses oifname where nftables.conf says oif: 42", guard_with(loaded(edit_rules(to_oifname))), 42)
        expect(r, "F-D3b extra chain (hook output, policy accept): 42", guard_with(loaded(lambda d: d["nftables"].append(chain_obj("extra", "output", "accept")))), 42)
        expect(r, "F-D3b extra chain (policy drop, empty): 42", guard_with(loaded(lambda d: d["nftables"].append(chain_obj("extra", "output")))), 42)
        def hook_change(d):
            for o in d["nftables"]:
                if "chain" in o and o["chain"]["name"] == "output": o["chain"]["hook"] = "postrouting"
        expect(r, "F-D3c output chain hook changed: 42", guard_with(loaded(hook_change)), 42)
        expect(r, "F-D3d named set object present: 42", guard_with(loaded(lambda d: d["nftables"].append({"set": {"family": "inet", "table": "t3pilot_boundary", "name": "ok", "type": "ipv4_addr", "handle": 60}}))), 42)
        expect(r, "F-D3e multi-key comment dict hides an accept: 42", guard_with(loaded(add_output_rule([{"comment": "x", "accept": None}]))), 42)
        def trailing(d):
            rules = [o for o in d["nftables"] if "rule" in o and o["rule"]["chain"] == "output"]
            rules[-1]["rule"]["expr"].append({"comment": "x", "accept": None})
        expect(r, "F-D3e multi-key comment dict appended to the final drop rule: 42", guard_with(loaded(trailing)), 42)
        def prio(d):
            for o in d["nftables"]:
                if "chain" in o and o["chain"]["name"] == "input": o["chain"]["prio"] = -500
        expect(r, "input chain priority changed: 42", guard_with(loaded(prio)), 42)
        # on-disk nftables.conf (46)
        def conf_edit(old, new):
            def p(s):
                f = s.f(NFT); f.chmod(0o644); t = f.read_text(); assert old in t; f.write_text(t.replace(old, new, 1)); f.chmod(0o444); s.regen_manifests()
            return p
        expect(r, "U06 nftables.conf final output drop -> accept (re-pinned): 46", guard_with(loaded(), conf_edit('log prefix "t3b-deny-out " counter drop', 'log prefix "t3b-deny-out " counter accept')), 46)
        expect(r, "nftables.conf extra accept hidden behind a comment (re-pinned): 46", guard_with(loaded(), conf_edit('    ct state established,related accept\n    # Only', '    ct state established,related accept\n    meta skuid "t3pilot" accept # debug\n    # Only')), 46)
        expect(r, "nftables.conf oif -> oifname (re-pinned): 46", guard_with(loaded(), conf_edit('oif "lo" accept', 'oifname "lo" accept')), 46)
        def coordinated(s):
            g = s.f(G); g.chmod(0o755); g.write_text(pin_final_accept(g.read_text())); g.chmod(0o555)
            conf_edit('log prefix "t3b-deny-out " counter drop', 'log prefix "t3b-deny-out " counter accept')(s)
        c = guard_with(loaded(final_out_accept), coordinated)
        expect(r, "U06 coordinated pin+fixture+conf drop->accept: refused by invariant (42/46)", c in (42, 46), True)
    t_d3 = extend(t_d3, more_d3)

    # ---------------------------------------------------------- D4 / U08 / U10 / QA NEW-2, NEW-3, F-D4e
    def more_d4(art, r):
        if need(art, G):
            expect(r, "required artifact present", need(art, G), []); return
        U, P = "/home/t3pilot/.codex/config.toml", "/home/t3pilot/work/.codex/config.toml"
        def put(path, content, binary=False):
            def f(s):
                p = s.f(path); p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content) if binary else p.write_text(content)
            return f
        def run(prep):
            with staged(art) as s:
                prep(s); return s.guard()
        cases = [
            ('quoted dotted key "analytics".enabled', put(U, '"analytics".enabled = true\n'), 43),
            ("quoted table header [ 'otel' ]", put(U, "[ 'otel' ]\nexporter = \"otlp-http\"\n"), 43),
            ('quoted table header ["analytics"]', put(U, '["analytics"]\nenabled = true\n'), 43),
            ("project config one level down", put("/home/t3pilot/work/repo/.codex/config.toml", "[analytics]\nenabled = true\n"), 43),
            ("project config three levels down", put("/home/t3pilot/work/a/b/c/.codex/config.toml", "[feedback]\nenabled = true\n"), 43),
            ("nested profile key profiles.p.feedback", put(U, "[profiles.p.feedback]\nenabled = true\n"), 43),
            ("inline table otel = {...}", put(P, 'otel = { exporter = "otlp-http" }\n'), 43),
            ("unicode-escaped quoted key", put(U, '"analytic\\u0073".enabled = true\n'), 43),
            ("UTF-8 BOM before [analytics]", put(U, b"\xef\xbb\xbf[analytics]\nenabled = true\n", True), 43),
            ("upper-case [ANALYTICS] (casefold)", put(U, "[ANALYTICS]\nenabled = true\n"), 43),
            ("unparseable TOML fails closed", put(U, "[analytics\nenabled = true\n"), 43),
            ("other .toml in CODEX_HOME", put("/home/t3pilot/.codex/profile.toml", "[otel]\nexporter = \"otlp-http\"\n"), 43),
            ("ancestor /home/.codex/config.toml", put("/home/.codex/config.toml", "[analytics]\nenabled = true\n"), 43),
            ("control: benign user + nested project config", lambda s: (put(U, 'model = "x"\n')(s), put("/home/t3pilot/work/repo/.codex/config.toml", 'model = "y"\n')(s)), 0),
        ]
        for name, prep, want in cases:
            expect(r, f"D4 {name}", run(prep), want)
        def fifo(s):
            p = s.f(U); p.parent.mkdir(parents=True, exist_ok=True); os.mkfifo(p)
        expect(r, "NEW-3 FIFO at ~/.codex/config.toml: 43, no hang", run(fifo), 43)
        def sym_user(s):
            b = s.f("/srv/benign.toml"); b.parent.mkdir(parents=True, exist_ok=True); b.write_text('model = "x"\n')
            p = s.f(U); p.parent.mkdir(parents=True, exist_ok=True); p.symlink_to(b)
        expect(r, "U08 user config symlink (to benign content): 43", run(sym_user), 43)
        def sym_codexdir(s):
            o = s.f("/srv/elsewhere"); o.mkdir(parents=True); (o / "config.toml").write_text('model = "x"\n')
            w = s.f("/home/t3pilot/work/repo"); w.mkdir(parents=True); (w / ".codex").symlink_to(o)
        expect(r, "work-tree .codex is a symlink: 43", run(sym_codexdir), 43)
        def sym_dir(s):
            o = s.f("/srv/elsewhere2"); (o / ".codex").mkdir(parents=True); (o / ".codex/config.toml").write_text("[analytics]\nenabled = true\n")
            s.f("/home/t3pilot/work").mkdir(parents=True, exist_ok=True); s.f("/home/t3pilot/work/link").symlink_to(o)
        expect(r, "work-tree directory symlink to outside: 43", run(sym_dir), 43)
        def mc_flip(s):
            f = s.f("/etc/codex/managed_config.toml"); f.chmod(0o644); f.write_text(f.read_text().replace("[analytics]\nenabled = false", "[analytics]\nenabled = true")); f.chmod(0o444); s.regen_manifests()
        expect(r, "managed_config analytics enabled (re-pinned): 43", run(mc_flip), 43)
        def mc_gone(s):
            f = s.f("/etc/codex/managed_config.toml"); f.chmod(0o644); f.unlink()
            g = s.f(G); g.chmod(0o755); g.write_text(g.read_text().replace("/etc/codex/managed_config.toml /etc/t3code/policy.json", "/etc/t3code/policy.json", 1)); g.chmod(0o555)
            s.regen_manifests(drop=("/etc/codex/managed_config.toml",))
        expect(r, "U10 managed_config absent AND dropped from manifest AND REQUIRED: 43", run(mc_gone), 43)
        def mc_sym(s):
            f = s.f("/etc/codex/managed_config.toml"); real = f.with_name("managed.real"); shutil.copy(f, real); real.chmod(0o444); f.chmod(0o644); f.unlink(); f.symlink_to("managed.real")
            g = s.f(G); g.chmod(0o755); g.write_text(g.read_text().replace("/etc/codex/managed_config.toml /etc/t3code/policy.json", "/etc/t3code/policy.json", 1)); g.chmod(0o555)
            s.regen_manifests(drop=("/etc/codex/managed_config.toml",))
        expect(r, "managed_config symlink (not in manifest/REQUIRED): 43", run(mc_sym), 43)
    t_d4 = extend(t_d4, more_d4)

    # ---------------------------------------------------------- D6 / U13 / QA F-D6a,b,e
    def more_d6(art, r):
        if need(art, LN):
            expect(r, "required artifact present", need(art, LN), []); return
        CLEAN = "/usr/sbin:/usr/bin:/sbin:/bin"
        def launch_marker(env):
            with staged(art) as s:
                rc, _, _ = h.run_pg([str(s.f(LN)), "--t3-env-clean"], 20, env=env, cwd=str(s.d))
                e = (s.state / "systemd-run.env").read_text() if (s.state / "systemd-run.env").exists() else ""
                return rc, e
        code, e = launch_marker({"PATH": CLEAN, "T3_POISON": "x"})
        expect(r, "U13 caller marker + T3_POISON: poison not passed on", "T3_POISON" in e, False)
        code, e = launch_marker({"PATH": CLEAN, "LD_PRELOAD": "/nonexistent/t3-poison.so"})
        expect(r, "F-D6a caller marker + LD_PRELOAD: not passed on", "LD_PRELOAD" in e, False)
        code, e = launch_marker({"PATH": "/tmp/t3-poison-path:" + CLEAN})
        expect(r, "F-D6b caller marker + dirty PATH: not passed on", "t3-poison-path" in e, False)
        expect(r, "control: marker-only clean env starts (0)", launch_marker({"PATH": CLEAN})[0], 0)
    t_d6 = extend(t_d6, more_d6)

    # ---------------------------------------------------------- D7 / U16
    def more_d7(art, r):
        if need(art, LN):
            expect(r, "required artifact present", need(art, LN), []); return
        tcp_ok = f"LISTEN 0 511 127.0.0.1:3773 0.0.0.0:* uid:{h.PUID} ino:1 sk:1"
        with staged(art) as s:
            (s.stubs / "ss").write_text("#!/bin/bash\ncase \" $* \" in *u*) exit 1 ;; esac\necho \"" + tcp_ok + "\"\n")
            code = s.run(LN)[0]
            expect(r, "U16 ss UDP query fails: launcher 62", code, 62)
            expect(r, "U16: unit stopped", any(c.startswith("systemctl stop") for c in calls_of(s)), True)
        with staged(art) as s:
            (s.stubs / "ss").write_text("#!/bin/bash\ncase \" $* \" in *u*) exit 0 ;; esac\necho \"" + tcp_ok + "\"\nexit 1\n")
            expect(r, "ss TCP query fails (prints a good line, exit 1): launcher 62", s.run(LN)[0], 62)
    t_d7 = extend(t_d7, more_d7)

    # ---------------------------------------------------------- D8 resolver route file exact
    def more_d8(art, r):
        ur = cfg_lines(text(art, URP))
        expect(r, "unbound-route template exact (forward-zone '.', DoT on, one @853#authname)", [l for l in ur], ['forward-zone:', 'name: "."', 'forward-tls-upstream: yes', 'forward-addr: 192.0.2.53@853#dot-upstream.invalid'])
    t_d8 = extend(t_d8, more_d8)

    # ---------------------------------------------------------- D10 / N3
    def more_d10(art, r):
        if need(art, LN):
            expect(r, "required artifact present", need(art, LN), []); return
        with staged(art) as s:
            # the signal arrives WHILE systemd-run is running (unit already created), before it returns
            (s.stubs / "systemd-run").write_text(f'#!/bin/bash\ntouch {s.state}/active\nkill -TERM $PPID\nsleep 1\nexit 0\n')
            code = s.run(LN, timeout=20)[0]
            proofs = list(s.f("/var/log/t3pilot").glob("start-proof-*.json")) if s.f("/var/log/t3pilot").exists() else []
            expect(r, "N3 SIGTERM during systemd-run: non-zero exit", code != 0, True)
            expect(r, "N3 SIGTERM during systemd-run: unit stopped", any(c.startswith("systemctl stop") for c in calls_of(s)), True)
            expect(r, "N3: no start proof", proofs, [])
        with staged(art) as s:
            (s.state / "active").write_text("1")
            code = s.run(LN)[0]
            expect(r, "unit already active: 52 and the running unit is NOT stopped", (code, any(c.startswith("systemctl stop") for c in calls_of(s))), (52, False))
    t_d10 = extend(t_d10, more_d10)

    # ---------------------------------------------------------- guard negatives: manifest mode whitelist (F-M3)
    def more_guard_neg(art, r):
        if need(art, G, SQ):
            expect(r, "required artifact present", need(art, G, SQ), []); return
        with staged(art) as s:
            f = s.f("/opt/t3/sbin/t3-acl-sweep"); f.chmod(0o4555)
            m = s.f("/opt/t3/etc/t3-manifest.tsv"); m.chmod(0o644)
            m.write_text(m.read_text().replace("/opt/t3/sbin/t3-acl-sweep\t%d\t555\t" % h.UID, "/opt/t3/sbin/t3-acl-sweep\t%d\t4555\t" % h.UID)); m.chmod(0o444)
            expect(r, "F-M3 setuid entry with matching manifest mode 4555: 35", s.guard(), 35)
        with staged(art) as s:
            f = s.f("/etc/t3boundary/squid.conf"); f.chmod(0o666)
            m = s.f("/opt/t3/etc/t3-manifest.tsv"); m.chmod(0o644)
            m.write_text(m.read_text().replace("/etc/t3boundary/squid.conf\t%d\t444\t" % h.UID, "/etc/t3boundary/squid.conf\t%d\t666\t" % h.UID)); m.chmod(0o444)
            expect(r, "manifest row mode 666 with matching file: 35", s.guard(), 35)
    t_guard_neg = extend(t_guard_neg, more_guard_neg)

    # ---------------------------------------------------------- QA-1 / NEW-4 / F-QA1b,c
    def more_qa1(art, r):
        if need(art, G):
            expect(r, "required artifact present", need(art, G), []); return
        def run(prep):
            with staged(art) as s:
                prep(s); return s.guard()
        expect(r, "F-QA1c /etc/t3boundary 0770: 44", run(lambda s: s.f("/etc/t3boundary").chmod(0o770)), 44)
        expect(r, "F-QA1c /etc/t3boundary 0775: 44", run(lambda s: s.f("/etc/t3boundary").chmod(0o775)), 44)
        def sub_conf(s):
            d = s.f("/etc/t3boundary/sub"); d.mkdir(); (d / "squid.conf").write_text("http_access allow all\n"); d.chmod(0o755)
        expect(r, "F-QA1b/NEW-4 /etc/t3boundary/sub/squid.conf: 45", run(sub_conf), 45)
        def empty_sub(s):
            d = s.f("/etc/t3boundary/drop"); d.mkdir(); d.chmod(0o777)
        expect(r, "NEW-4 empty 0777 subdir in /etc/t3boundary: 45", run(empty_sub), 45)
        def fifo(s): os.mkfifo(s.f("/etc/t3boundary/allowlist.fifo"))
        expect(r, "FIFO in /etc/t3boundary: 45", run(fifo), 45)
        for d in ("/opt/codex/0.174.0/bin", "/opt/t3/0.1.13/bin", "/etc/ssh/sshd_config.d", "/opt/codex/0.174.0", "/opt/t3/0.1.13"):
            expect(r, f"NEW-4 {d} 0777: 44", run(lambda s, d=d: s.f(d).chmod(0o777)), 44)
        def dir_sym(s):
            d = s.f("/opt/t3/0.1.13/bin"); d.rename(s.f("/opt/t3/0.1.13/bin.real")); d.symlink_to("bin.real")
        expect(r, "symlinked /opt/t3/0.1.13/bin: 44", run(dir_sym), 44)
        def pem_sym(s):
            k = s.f("/srv/key.pem"); k.parent.mkdir(parents=True); k.write_text("SYNTHETIC\n"); k.chmod(0o600)
            s.f("/etc/t3boundary/c7-peek.pem").symlink_to(k)
        expect(r, "NEW-4 c7-peek.pem symlink: 45", run(pem_sym), 45)
        def pem_ro(s):
            k = s.f("/etc/t3boundary/c7-peek.pem"); k.write_text("SYNTHETIC\n"); k.chmod(0o644)
        expect(r, "c7-peek.pem group/other readable: 45", run(pem_ro), 45)
        def pem_ok(s):
            k = s.f("/etc/t3boundary/c7-peek.pem"); k.write_text("SYNTHETIC\n"); k.chmod(0o640)
        expect(r, "control: c7-peek.pem regular root:proxy 0640: 0", run(pem_ok), 0)
    t_qa1 = extend(t_qa1, more_qa1)

    # ---------------------------------------------------------- BC-5 egress exact (QA F-E2n, F-E5n, F-E6n, F-E13n)
    SQUID_GOLDEN = [
        "http_port 127.0.0.1:3128 ssl-bump tls-cert=/etc/t3boundary/c7-peek.pem generate-host-certificates=off",
        "dns_nameservers 127.0.0.1", "cache deny all", "via off", "forwarded_for delete",
        "acl pilot_src src 127.0.0.1/32", "acl CONNECT method CONNECT", "acl tls_port port 443",
        "acl ip_literal_dst dstdom_regex ^[0-9.]+$ ^\\[?[0-9a-fA-F:]+\\]?$",
        'acl allowed_dst dstdomain "/etc/t3boundary/allowlist.txt"', 'acl denied_dst dstdomain "/etc/t3boundary/deny-analytics.txt"',
        'acl allowed_sni ssl::server_name --client-requested "/etc/t3boundary/allowlist.txt"',
        'acl denied_sni ssl::server_name --client-requested "/etc/t3boundary/deny-analytics.txt"',
        "acl step1 at_step SslBump1", "acl step2 at_step SslBump2",
        "http_access deny !pilot_src", "http_access deny !CONNECT", "http_access deny CONNECT !tls_port", "http_access deny ip_literal_dst",
        "http_access deny denied_dst", "http_access allow CONNECT allowed_dst", "http_access deny all",
        "ssl_bump peek step1", "ssl_bump terminate denied_sni", "ssl_bump splice step2 allowed_sni", "ssl_bump terminate all",
        "logformat t3b %ts.%03tu %>a %Ss/%03>Hs %rm connect=%ru sni=%ssl::>sni %<a", "access_log daemon:/var/log/squid/access.log t3b"]
    UNBOUND_GOLDEN = [
        "server:", "interface: 127.0.0.1", "port: 53", "access-control: 0.0.0.0/0 refuse", "access-control: ::0/0 refuse",
        "access-control: 127.0.0.0/8 allow", "do-ip6: no", "hide-identity: yes", "hide-version: yes", "qname-minimisation: yes",
        "log-queries: yes", 'logfile: "/var/log/unbound/unbound.log"', 'tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"',
        'local-zone: "." always_refuse', 'local-zone: "api.openai.com." transparent', 'local-zone: "auth.openai.com." transparent',
        'local-zone: "chatgpt.com." transparent', 'include: "/etc/t3boundary/unbound-route.conf"']
    def more_egress(art, r):
        sq = cfg_lines(text(art, SQ)); ub = cfg_lines(text(art, UB)); ur = cfg_lines(text(art, URP))
        expect(r, "squid.conf directives == golden exactly (pilot_src, dns_nameservers 127.0.0.1, ...)", sq, SQUID_GOLDEN)
        expect(r, "squid dns_nameservers exactly 127.0.0.1", [l for l in sq if l.startswith("dns_nameservers")], ["dns_nameservers 127.0.0.1"])
        expect(r, "squid pilot_src exactly 127.0.0.1/32", [l for l in sq if l.startswith("acl pilot_src")], ["acl pilot_src src 127.0.0.1/32"])
        expect(r, "unbound.conf directives == golden exactly (do-ip6: no, ...)", ub, UNBOUND_GOLDEN)
        expect(r, "unbound do-ip6 exactly no", [l for l in ub if l.startswith("do-ip6")], ["do-ip6: no"])
        expect(r, "unbound-route forward-tls-upstream exactly yes", [l for l in ur if l.startswith("forward-tls-upstream")], ["forward-tls-upstream: yes"])
    t_egress = extend(t_egress, more_egress)

    # ---------------------------------------------------------- MODES policy (U26, QA F-M1, F-M2, F-M3)
    MODE_SCRIPTS = {"image/opt/t3/sbin/t3-guard", "image/opt/t3/sbin/t3-launch", "image/opt/t3/sbin/t3-revoke", "image/opt/t3/sbin/t3-acl-sweep",
                    "operator/t3pilot-forward.sh", "operator/t3pilot-profile-cleanup.sh", "build/build-image.sh", "tools/regen.sh",
                    "tools/gen_manifest.py", "tests/run_offline_tests.py"}
    def t_modes(art):
        r = []
        root = Path(art.get("MODES_ROOT", str(h.BUNDLE)))
        mf = root / "MODES.tsv"
        expect(r, "MODES.tsv present", mf.is_file(), True)
        if not mf.is_file(): return verdict(r)
        listed = {}
        for l in mf.read_text().splitlines():
            if not l or l.startswith("#"): continue
            mode, p = l.split("\t") if "\t" in l else l.split(None, 1)
            listed[p.strip().removeprefix("./")] = mode.strip()
        files = [str(p.relative_to(root)) for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in str(p)
                 and p.name not in ("MODES.tsv", "HASHES.sha256", "EVIDENCE.sha256") and not str(p.relative_to(root)).startswith("evidence/")]
        expect(r, "MODES.tsv covers every bundle file", [f for f in files if f not in listed], [])
        # fix pass 3 disclosure: no bytecode cache may ship in the bundle (the harness sets dont_write_bytecode)
        expect(r, "no __pycache__ / .pyc anywhere in the bundle", sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.name == "__pycache__" or p.suffix == ".pyc"), [])
        bad = []
        for f in files:
            if f in listed:
                m = oct(stat.S_IMODE((root / f).lstat().st_mode))[2:].zfill(4)
                if m != listed[f]: bad.append(f"{f} {m}!={listed[f]}")
        expect(r, "bundle file modes == MODES.tsv", bad, [])
        # U26 policy: explicit expected mode per file; nothing else is acceptable
        pol = {f: ("0755" if f in MODE_SCRIPTS else "0644") for f in files}
        expect(r, "MODES.tsv == mode policy (scripts 0755, everything else 0644)", sorted(f"{f} {listed.get(f)}!={pol[f]}" for f in files if listed.get(f) != pol[f]), [])
        spec = [l.split()[1].split(":")[1] for l in (root / "tools/manifest-specs.txt").read_text().splitlines() if l and not l.startswith("#")] if (root / "tools/manifest-specs.txt").exists() else ["missing"]
        expect(r, "image manifest-spec modes only 444/555 (no setuid/setgid/sticky/write)", sorted(set(m for m in spec if m not in ("444", "555"))), [])
        for mfp in ("image/opt/t3/etc/t3-manifest.tsv", "image/opt/codex/etc/codex-manifest.tsv"):
            rows = [l.split("\t") for l in (root / mfp).read_text().splitlines() if l and not l.startswith("#")] if (root / mfp).exists() else [["x", "0", "missing", "x"]]
            expect(r, f"{mfp} modes only 444/555", sorted(set(c[2] for c in rows if c[2] not in ("444", "555"))), [])
        ov = art.get("MODES_OVERRIDE", {})
        expect(r, "no simulated mode override", sorted(ov), [])
        return verdict(r)

    # ---------------------------------------------------------- NEW-7 guard environment hygiene (new test OTX-30)
    def t_guard_env(art):
        r = []
        if need(art, G):
            expect(r, "required artifact present", need(art, G), []); return verdict(r)
        acc = loaded(add_output_rule([{"accept": None}]))
        with staged(art) as s:
            (s.stubs / "nft").write_text(acc)
            evil = s.d / "evil"; evil.mkdir()
            (evil / "json.py").write_text("import sys\nsys.exit(0)\n")
            (evil / "tomllib.py").write_text("import sys\nsys.exit(0)\n")
            expect(r, "accept-all ruleset, clean env: 42", s.run(G)[0], 42)
            expect(r, "NEW-7 accept-all ruleset, PYTHONPATH shadows json: still 42", s.run(G, env={"PYTHONPATH": str(evil)})[0], 42)
        with staged(art) as s:
            p = s.f("/home/t3pilot/.codex/config.toml"); p.parent.mkdir(parents=True, exist_ok=True); p.write_text("[analytics]\nenabled = true\n")
            evil = s.d / "evil"; evil.mkdir(); (evil / "tomllib.py").write_text("M = {'cli_auth_credentials_store': 'file', 'analytics': {'enabled': False}, 'feedback': {'enabled': False}, 'otel': {'exporter': 'none', 'trace_exporter': 'none', 'metrics_exporter': 'none'}}\ndef load(f): return M if str(getattr(f, 'name', '')).endswith('managed_config.toml') else {}\ndef loads(s): return {}\n")
            expect(r, "NEW-7 analytics on, PYTHONPATH shadows tomllib: still 43", s.run(G, env={"PYTHONPATH": str(evil)})[0], 43)
        with staged(art) as s:
            # policy altered by one byte; a fake `cut` early on the caller PATH maps its hash back to H_prod
            pf = s.f("/etc/t3code/policy.json"); b = bytearray(pf.read_bytes()); b[-2] ^= 1; pf.chmod(0o644); pf.write_bytes(bytes(b)); pf.chmod(0o444)
            bad = h.sha(bytes(b)); fb = s.d / "fakebin"; fb.mkdir()
            (fb / "cut").write_text(f'#!/bin/bash\nl=$(/usr/bin/cut "$@"); [ "$l" = "{bad}" ] && l={h.H_PROD}; echo "$l"\n'); (fb / "cut").chmod(0o755)
            expect(r, "dirty caller PATH with fake cut: altered policy still refused 25", s.run(G, env={"PATH": f"{fb}:/usr/bin:/bin"})[0], 25)
        with staged(art) as s:
            be = s.d / "bashenv"; be.write_text(f"touch {s.state}/bash-env-ran\n")
            s.run(G, env={"BASH_ENV": str(be)})
            expect(r, "BASH_ENV not executed by the guard", (s.state / "bash-env-ran").exists(), False)
        return verdict(r)

    # ---------------------------------------------------------- QA-2 red proof hook (OTX-29)
    # ---------------------------------------------------------- fix pass 2: unseen-sweep survivors (evidence/42)
    # The first unseen sweep (tests/mutant_sweep.py, 47 mutants) left survivors. Each testable survivor
    # gets a behaviour case here and becomes a named broken variant (VARIANTS, "SW-" prefix).
    def fake_owner(s, path, uid=65534):
        st = s.stubs / "stat-owner"
        st.write_text(f'#!/bin/bash\nif [ "$2" = "%u" ] && [ "${{@: -1}}" = "{s.root}{path}" ]; then echo {uid}; else /usr/bin/stat "$@"; fi\n'); st.chmod(0o755)
        set_const(s, G, "STAT", str(st))

    def sw_guard(art, r):
        if need(art, G):
            expect(r, "required artifact present", need(art, G), []); return
        for name, path, want in (("UG01 policy.json", "/etc/t3code/policy.json", 23),
                                 ("UG02 T3 manifest", "/opt/t3/etc/t3-manifest.tsv", 30),
                                 ("UG04 manifest entry squid.conf", "/etc/t3boundary/squid.conf", 35),
                                 ("UG09 image-mode", "/opt/t3/etc/image-mode", 11),
                                 ("UG22 /etc/t3boundary dir", "/etc/t3boundary", 44),
                                 ("UG22 /opt/codex/0.174.0/bin dir", "/opt/codex/0.174.0/bin", 44)):
            with staged(art) as s:
                fake_owner(s, path); expect(r, f"{name} owned by another uid (stat stub): {want}", s.guard(), want)
        for mode in (0o644, 0o400):
            with staged(art) as s:
                s.f("/opt/t3/etc/t3-manifest.tsv").chmod(mode); expect(r, f"UG03 T3 manifest mode {oct(mode)}: 30", s.guard(), 30)
        with staged(art) as s:
            p = s.f("/etc/t3boundary/c7-peek.pem"); p.write_text("SYNTHETIC\n"); p.chmod(0o640)
            expect(r, "c7-peek.pem 0640 root:proxy: 0", s.guard(), 0)
            fake_owner(s, "/etc/t3boundary/c7-peek.pem"); expect(r, "UG21 c7-peek.pem owned by another uid (stat stub): 45", s.guard(), 45)
    t_guard_neg = extend(t_guard_neg, sw_guard)

    def sw_nft(art, r):
        if need(art, G, NFT):
            expect(r, "required artifact present", need(art, G, NFT), []); return
        def run(stub, prep=None):
            with staged(art) as s:
                (s.stubs / "nft").write_text(stub)
                if prep: prep(s)
                return s.run(G)[0]
        def conf(fn):
            def p(s):
                f = s.f(NFT); f.chmod(0o644); t = f.read_text(); t2 = fn(t); assert t2 != t; f.write_text(t2); f.chmod(0o444); s.regen_manifests()
            return p
        def only(kind, key, value):
            def mod(d):
                for o in d["nftables"]:
                    if kind in o: o[kind][key] = value
            return mod
        expect(r, "UG14 loaded chains in family ip (table/rules inet): 42", run(loaded(only("chain", "family", "ip"))), 42)
        expect(r, "UG14 loaded chains in another table: 42", run(loaded(only("chain", "table", "other"))), 42)
        expect(r, "UG15 loaded rules in another table (chains intact): 42", run(loaded(only("rule", "table", "other"))), 42)
        expect(r, "UG15 loaded rules in family ip: 42", run(loaded(only("rule", "family", "ip"))), 42)
        expect(r, "UG24 nftables.conf extra top-level include (re-pinned): 46",
               run(loaded(), conf(lambda t: t.replace("table inet t3pilot_boundary {", 'include "/etc/t3boundary/extra.nft"\ntable inet t3pilot_boundary {', 1))), 46)
        expect(r, "UG25 nftables.conf output policy accept (re-pinned): 46",
               run(loaded(), conf(lambda t: t.replace("hook output priority 0; policy drop;", "hook output priority 0; policy accept;", 1))), 46)
        def coord_bare_accept(s):
            g = s.f(G); g.chmod(0o755); t = g.read_text()
            old = "  'log prefix \"t3b-deny-out \" counter drop']},"
            assert old in t; g.write_text(t.replace(old, "  'accept',\n" + old, 1)); g.chmod(0o555)
            conf(lambda t: t.replace('    log prefix "t3b-deny-out " counter drop', '    accept\n    log prefix "t3b-deny-out " counter drop', 1))(s)
        c = run(loaded(add_output_rule([{"accept": None}])), coord_bare_accept)
        expect(r, "UG13 coordinated pin+fixture+conf bare accept before the final drop: refused (42/46)", c in (42, 46), True)
    t_d3 = extend(t_d3, sw_nft)

    def sw_codex(art, r):
        if need(art, G):
            expect(r, "required artifact present", need(art, G), []); return
        U = "/home/t3pilot/.codex/config.toml"
        for name, content in (("UG20 analytics inside an array of inline tables", 'x = [ { analytics = { enabled = true } } ]\n'),
                              ("UG20 otel inside an array of tables", '[[hooks]]\notel = { exporter = "otlp-http" }\n')):
            with staged(art) as s:
                p = s.f(U); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(content)
                expect(r, f"{name}: 43", s.guard(), 43)
        # UG17: managed_config.toml mode is checked by the Codex check itself, not only through A9 (35)
        with staged(art) as s:
            f = s.f("/etc/codex/managed_config.toml"); f.chmod(0o644)
            g = s.f(G); g.chmod(0o755); g.write_text(g.read_text().replace("/etc/codex/managed_config.toml /etc/t3code/policy.json", "/etc/t3code/policy.json", 1)); g.chmod(0o555)
            s.regen_manifests(drop=("/etc/codex/managed_config.toml",))
            expect(r, "UG17 managed_config 0644 (dropped from A9 and REQUIRED): 43", s.guard(), 43)
    t_d4 = extend(t_d4, sw_codex)

    def proof_paths(s):
        d = s.f("/var/log/t3pilot")
        return d, (sorted(d.glob("start-proof-*.json")) if d.exists() else [])

    def sw_launch(art, r):
        if need(art, LN, G):
            expect(r, "required artifact present", need(art, LN, G), []); return
        old = os.umask(0o022)
        try:
            with staged(art) as s:
                code = s.run(LN)[0]; d, pr = proof_paths(s)
                expect(r, "normal start: exit 0 with one proof", (code, len(pr)), (0, 1))
                expect(r, "UL05 proof dir mode 0700", oct(stat.S_IMODE(d.stat().st_mode)) if d.exists() else None, "0o700")
                expect(r, "UL02 proof file mode 0600 under caller umask 022 (launcher umask 077)", oct(stat.S_IMODE(pr[0].stat().st_mode)) if pr else None, "0o600")
        finally:
            os.umask(old)
        with staged(art) as s:
            s.f("/etc/t3code/policy.json").chmod(0o644)
            code = s.run(LN)[0]
            expect(r, "UL07 pre-start guard refuses (23): launcher exits 23", code, 23)
            expect(r, "UL07 pre-start guard refuses: systemd-run never called", (s.state / "argv.bin").exists(), False)
    t_launch_neg = extend(t_launch_neg, sw_launch)

    def sw_listen(art, r):
        if need(art, LN):
            expect(r, "required artifact present", need(art, LN), []); return
        with staged(art) as s:
            (s.stubs / "ss").write_text(f'#!/bin/bash\ncase " $* " in *u*) echo "UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* uid:{h.PUID}0 ino:4 sk:4"; exit 0 ;; esac\n'
                                        f'echo "LISTEN 0 511 127.0.0.1:3773 0.0.0.0:* uid:{h.PUID} ino:1 sk:1"\necho "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* uid:{h.PUID}0 ino:2 sk:2"\n')
            expect(r, f"UL06 other uid {h.PUID}0 sockets are not the pilot's (exact uid match): launcher 0", s.run(LN)[0], 0)
    t_d7 = extend(t_d7, sw_listen)

    def sw_hup(art, r):
        if need(art, LN):
            expect(r, "required artifact present", need(art, LN), []); return
        with staged(art) as s:
            (s.stubs / "journalctl").write_text('#!/bin/bash\nkill -HUP $PPID\nsleep 1\nexit 0\n')
            code = s.run(LN, timeout=20)[0]; _, pr = proof_paths(s)
            expect(r, "UL09 SIGHUP before proof: exit 129, no proof, unit stopped", (code, pr, any(c.startswith("systemctl stop") for c in calls_of(s))), (129, [], True))
    t_d10 = extend(t_d10, sw_hup)

    def sw_revoke(art, r):
        if need(art, RV):
            expect(r, "required artifact present", need(art, RV), []); return
        def rv_fail_after(s):
            (s.state / "session.json").write_text('[{"sessionId":"s1"}]')
            t3_replace(s, 'mv "$f.n" "$f" ;;', 'mv "$f.n" "$f"; exit 1 ;;')
        s, code, quar = revoke_scen(art, rv_fail_after)
        expect(r, "UR04 revoke call exits 1 (list then empty): exit 81 + fallback", (code, quar), (81, True)); s.close()
        def nothing(s):
            (s.state / "session.json").write_text('[{"sessionId":"s1"}]'); (s.state / "revoke-fails").write_text("1")
            ud = s.f("/home/t3pilot/.t3/userdata"); shutil.rmtree(ud / "secrets"); (ud / "statev2.sqlite").unlink()
        s, code, quar = revoke_scen(art, nothing)
        expect(r, "UR07 revoke fails and fallback finds nothing to move: exit 82", code, 82); s.close()
        def fail(s):
            (s.state / "session.json").write_text('[{"sessionId":"s1"}]'); (s.state / "revoke-fails").write_text("1")
        s, code, quar = revoke_scen(art, fail)
        qs = list((s.root / "root/t3-quarantine").glob("*/")) if (s.root / "root/t3-quarantine").exists() else []
        expect(r, "UR05 quarantine dir mode 0700", [oct(stat.S_IMODE(q.stat().st_mode)) for q in qs], ["0o700"]); s.close()
    t_d1 = extend(t_d1, sw_revoke)

    # ============================================================ FIX PASS 3 (CoS narrow FAIL on 7350a963)
    # Each case below is RED on the 7350a963 bytes and/or on a named broken variant (VARIANTS, "FP3-"),
    # and GREEN on the fix (evidence/53-test-variant-table.md).
    def fake_group(s, path, group="nogroup"):
        st = s.stubs / "stat-group"
        st.write_text(f'#!/bin/bash\nif [ "$2" = "%G" ] && [ "${{@: -1}}" = "{s.root}{path}" ]; then echo {group}; else /usr/bin/stat "$@"; fi\n'); st.chmod(0o755)
        set_const(s, G, "STAT", str(st))

    def nft_doc(mod=None):
        d = json.loads(re.search(r"\n(\{.*\})\nX\n", h.STUB_NFT, re.S).group(1))
        if mod: mod(d)
        return d

    def ruleset_stub(extra_objs):
        # N7: an nft stub that honours its arguments like nft does: `list table inet t3pilot_boundary`
        # prints only that table, `list ruleset` prints every table (the boundary table + extra_objs).
        tbl = nft_doc(); full = nft_doc(); full["nftables"] += extra_objs
        return ("#!/bin/bash\ncase \" $* \" in\n"
                "  *\" list ruleset \"*) cat <<'X'\n" + json.dumps(full) + "\nX\n;;\n"
                "  *\" list table inet t3pilot_boundary \"*) cat <<'X'\n" + json.dumps(tbl) + "\nX\n;;\n"
                "  *) exit 1 ;;\nesac\n")

    def fp3_nft(art, r):
        if need(art, G, NFT):
            expect(r, "required artifact present", need(art, G, NFT), []); return
        def run(stub, prep=None):
            with staged(art) as s:
                (s.stubs / "nft").write_text(stub)
                if prep: prep(s)
                return s.run(G)[0]
        def conf(old, new):
            def p(s):
                f = s.f(NFT); f.chmod(0o644); t = f.read_text(); assert old in t, old; f.write_text(t.replace(old, new, 1)); f.chmod(0o444); s.regen_manifests()
            return p
        def neq(chain, key):
            def mod(d):
                for o in d["nftables"]:
                    ru = o.get("rule")
                    if ru and ru["chain"] == chain and len(ru["expr"]) == 2 and ru["expr"][0].get("match", {}).get("left", {}).get("meta", {}).get("key") == key:
                        ru["expr"][0]["match"]["op"] = "!="
            return mod
        # V01: the operator is part of the rule
        expect(r, 'V01 loaded output `oif != "lo" accept`: 42', run(loaded(neq("output", "oif"))), 42)
        expect(r, 'V01 loaded input `iif != "lo" accept`: 42', run(loaded(neq("input", "iif"))), 42)
        expect(r, 'V01 nftables.conf `oif != "lo" accept` (re-pinned): 46', run(loaded(), conf('    oif "lo" accept', '    oif != "lo" accept')), 46)
        # V06: whole rules and whole chains, not a prefix
        def fwd_accept(d):
            d["nftables"].append({"rule": {"family": "inet", "table": "t3pilot_boundary", "chain": "forward", "handle": 98,
                                           "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "new"}}, {"accept": None}]}})
        expect(r, "V06 loaded forward chain gains `ct state new accept`: 42", run(loaded(fwd_accept)), 42)
        expect(r, "V06 nftables.conf forward chain gains `ct state new accept` (re-pinned): 46",
               run(loaded(), conf("    type filter hook forward priority 0; policy drop;\n", "    type filter hook forward priority 0; policy drop;\n    ct state new accept\n")), 46)
        def out_trailing_rule(d):
            objs = d["nftables"]; idx = max(i for i, o in enumerate(objs) if "rule" in o and o["rule"]["chain"] == "input")
            objs.insert(idx + 1, {"rule": {"family": "inet", "table": "t3pilot_boundary", "chain": "input", "handle": 97,
                                           "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 3773}}, {"drop": None}]}})
        expect(r, "V06 loaded input gains an extra trailing drop rule (longer chain): 42", run(loaded(out_trailing_rule)), 42)
        # N7: the WHOLE ruleset is read; any other table or chain is refused
        extra_hook = [{"table": {"family": "ip6", "name": "extra", "handle": 9}},
                      {"chain": {"family": "ip6", "table": "extra", "name": "o", "handle": 1, "type": "filter", "hook": "output", "prio": -10, "policy": "accept"}},
                      {"rule": {"family": "ip6", "table": "extra", "chain": "o", "handle": 2, "expr": [{"accept": None}]}}]
        extra_plain = [{"table": {"family": "ip", "name": "filter", "handle": 10}},
                       {"chain": {"family": "ip", "table": "filter", "name": "plain", "handle": 1}}]
        expect(r, "N7 control: nft honours args, ruleset == boundary table only: 0", run(ruleset_stub([])), 0)
        expect(r, "N7 other table with a chain hooked into output (policy accept): 42", run(ruleset_stub(extra_hook)), 42)
        expect(r, "N7 other table with an unhooked chain: 42", run(ruleset_stub(extra_plain)), 42)
    t_d3 = extend(t_d3, fp3_nft)

    def fp3_codex(art, r):
        if need(art, G):
            expect(r, "required artifact present", need(art, G), []); return
        def mc(old, new):
            with staged(art) as s:
                f = s.f("/etc/codex/managed_config.toml"); f.chmod(0o644); t = f.read_text(); assert old in t, old
                f.write_text(t.replace(old, new, 1)); f.chmod(0o444); s.regen_manifests()
                return s.guard()
        expect(r, "V12 managed_config feedback enabled = true (re-pinned): 43", mc("[feedback]\nenabled = false", "[feedback]\nenabled = true"), 43)
        expect(r, "V12 managed_config otel exporter otlp-http (re-pinned): 43", mc('\nexporter = "none"', '\nexporter = "otlp-http"'), 43)
        expect(r, "V12 managed_config otel metrics_exporter removed (re-pinned): 43", mc('metrics_exporter = "none"\n', ""), 43)
        expect(r, "V12 managed_config extra key (re-pinned): 43", mc('cli_auth_credentials_store = "file"\n', 'cli_auth_credentials_store = "file"\nmodel = "x"\n'), 43)
    t_d4 = extend(t_d4, fp3_codex)

    def fp3_guard_env(art, r):
        if need(art, G):
            expect(r, "required artifact present", need(art, G), []); return
        acc = loaded(add_output_rule([{"accept": None}]))
        shadow = "import sys\nsys.exit(0)\n"
        # V22: a re.py in the directory python3 runs in (the guard's cwd, "/" on the image) is ignored only with -I
        with staged(art) as s:
            (s.stubs / "nft").write_text(acc); (s.root / "re.py").write_text(shadow)
            expect(r, "V22 re.py in the guard's working directory: accept-all ruleset still 42", s.run(G)[0], 42)
        with staged(art) as s:
            p = s.f("/home/t3pilot/.codex/config.toml"); p.parent.mkdir(parents=True, exist_ok=True); p.write_text("[analytics]\nenabled = true\n")
            (s.root / "re.py").write_text(shadow)
            expect(r, "V22 re.py in the guard's working directory: analytics on still 43", s.run(G)[0], 43)
        # V23: the guard runs in "/" ($ROOT/), never in the caller's cwd
        with staged(art) as s:
            cw = s.d / "callercwd"; cw.mkdir(); (cw / "re.py").write_text(shadow); (cw / "json.py").write_text(shadow)
            (s.stubs / "nft").write_text(h.STUB_NFT.replace("#!/bin/bash\n", f"#!/bin/bash\npwd -P > {s.state}/nft-cwd\n", 1))
            c = s.run(G, cwd=cw)[0]
            got = (s.state / "nft-cwd").read_text().strip() if (s.state / "nft-cwd").exists() else None
            expect(r, "V23 guard started from a caller cwd holding re.py/json.py: 0, and nft ran in / ($ROOT/)", (c, got), (0, os.path.realpath(s.root)))
    t_guard_env = extend(t_guard_env, fp3_guard_env)

    def fp3_launch_cwd(art, r):
        if need(art, LN):
            expect(r, "required artifact present", need(art, LN), []); return
        with staged(art) as s:
            cw = s.d / "callercwd"; cw.mkdir()
            sr = s.stubs / "systemd-run"; sr.write_text(sr.read_text().replace("#!/bin/bash\n", f"#!/bin/bash\npwd -P > {s.state}/sr-cwd\n", 1))
            c = s.run(LN, cwd=cw)[0]
            got = (s.state / "sr-cwd").read_text().strip() if (s.state / "sr-cwd").exists() else None
            expect(r, "V23 launcher started from a caller cwd: systemd-run ran in / ($ROOT/)", (c, got), (0, os.path.realpath(s.root)))
    t_d6 = extend(t_d6, fp3_launch_cwd)

    def fp3_pem(art, r):
        if need(art, G):
            expect(r, "required artifact present", need(art, G), []); return
        def pem(mode, group=None):
            with staged(art) as s:
                k = s.f("/etc/t3boundary/c7-peek.pem"); k.write_text("SYNTHETIC\n"); k.chmod(mode)
                if group: fake_group(s, "/etc/t3boundary/c7-peek.pem", group)
                return s.guard()
        expect(r, "N6/V27 c7-peek.pem root:proxy 0640: 0", pem(0o640), 0)
        expect(r, "V27 c7-peek.pem 0644: 45", pem(0o644), 45)
        expect(r, "V27 c7-peek.pem 0600 (squid as proxy cannot read): 45", pem(0o600), 45)
        expect(r, "V27 c7-peek.pem 0660: 45", pem(0o660), 45)
        expect(r, "V27 c7-peek.pem 0640 with the wrong group (stat stub): 45", pem(0o640, "nogroup"), 45)
        expect(r, "V27 c7-peek.pem 0600 with the wrong group (stat stub): 45", pem(0o600, "nogroup"), 45)
        # N6: docs agree with the enforced policy (CREDENTIALS.json C7 is the source of the policy)
        c7 = [c for c in json.loads(art["CREDENTIALS.json"])["classes"] if c["id"] == "C7"]
        expect(r, "N6 CREDENTIALS.json C7 says root:proxy 0640", bool(c7) and "root:proxy 0640" in c7[0].get("lives", ""), True)
        expect(r, "N6 guard pins PEM_GROUP=proxy on the image", "\nPEM_GROUP=proxy\n" in text(art, G), True)
    t_qa1 = extend(t_qa1, fp3_pem)

    def fp3_revoke(art, r):
        if need(art, RV):
            expect(r, "required artifact present", need(art, RV), []); return
        # V31: a t3 call that ignores SIGTERM must still be killed (timeout -k) and the revoke must fail closed
        s = h.Stage(art)
        try:
            (s.state / "active").write_text("1")
            ud = s.f("/home/t3pilot/.t3/userdata"); (ud / "secrets").mkdir(parents=True)
            (ud / "secrets/k").write_text("SYNTHETIC\n"); (ud / "statev2.sqlite").write_text("SYNTHETIC\n")
            (s.state / "pairing.hangterm").write_text("1")
            t3_replace(s, '  list) n=$(', f"  list) [ -f {s.state}/$kind.hangterm ] && {{ rm -f {s.state}/$kind.hangterm; trap '' TERM; exec /usr/bin/sleep 60; }}; n=$(")
            t0 = time.monotonic(); code = s.run(RV, timeout=40)[0]; el = time.monotonic() - t0
            expect(r, "V31 pairing list ignores SIGTERM: revoke exits 81 (fallback), bounded by timeout -k", code, 81)
            expect(r, "V31 bounded: finished in < 30 s (T3_TIMEOUT 3 + kill-after 5)", el < 30, True)
        finally:
            s.close()
    t_d1 = extend(t_d1, fp3_revoke)

    def fp3_cd(art, r):
        if need(art, RV):
            expect(r, "required artifact present", need(art, RV), []); return
        # V34: connect-device object with extra keys must fail closed
        for name, doc in (("V34 connect-device with an extra key holding entries", '{"waiting":[],"trusted":[],"pending":[{"id":"d9"}]}'),
                          ("V34 connect-device with an extra null key", '{"waiting":[],"trusted":[],"extra":null}')):
            s, code, quar = revoke_scen(art, lambda s, d=doc: (s.state / "connect-device.json").write_text(d))
            expect(r, f"{name}: exit 81 + fallback", (code, quar), (81, True)); s.close()
    t_d2 = extend(t_d2, fp3_cd)

    def fp3_since(art, r):
        if need(art, LN, G):
            expect(r, "required artifact present", need(art, LN, G), []); return
        # V40: a "Managed policy applies." line from an EARLIER start must not count
        with staged(art) as s:
            (s.state / "t0").write_text(str(int(time.time())))
            (s.stubs / "journalctl").write_text(f'''#!/bin/bash
since=""; prev=""
for a in "$@"; do [ "$prev" = "--since" ] && since="$a"; prev="$a"; done
t0=$(cat {s.state}/t0)
case "$since" in @[0-9]*) [ "${{since#@}}" -ge "$t0" ] && exit 0 ;; esac
echo "Managed policy applies."
''')
            code = s.run(LN)[0]
            expect(r, "V40 only a stale (pre-start) 'Managed policy applies.' line: launcher 60", code, 60)
            expect(r, "V40: unit stopped", any(c.startswith("systemctl stop") for c in calls_of(s)), True)
    t_launch_neg = extend(t_launch_neg, fp3_since)

    def old_runner(argv, timeout, env=None, cwd=None):
        # the 7350a963 Stage.run semantics: subprocess.run(timeout=...) kills only the direct child
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd)
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return 124, "", "TIMEOUT"

    def fp3_harness(art, r):
        # H3: a hard timeout kills the WHOLE process group (a TERM-ignoring grandchild included)
        runner = art.get("_RUNNER", h.run_pg)
        d = Path(tempfile.mkdtemp(prefix="t3pg-"))
        try:
            sc = d / "hang.sh"
            sc.write_text(f"#!/bin/bash\n(trap '' TERM HUP INT; exec /usr/bin/sleep 300) >/dev/null 2>&1 </dev/null &\necho $! > {d}/gc.pid\nexec /usr/bin/sleep 300\n"); sc.chmod(0o755)
            rc = runner([str(sc)], 2, env={"PATH": "/usr/bin:/bin"}, cwd=str(d))[0]
            time.sleep(0.5)
            pid = int((d / "gc.pid").read_text()) if (d / "gc.pid").exists() else None
            alive = False
            if pid:
                try:
                    st = Path(f"/proc/{pid}/stat").read_text().split()[2]; alive = st != "Z"
                except FileNotFoundError: alive = False
            expect(r, "H3 hung script: timeout 124", rc, 124)
            expect(r, "H3 TERM-ignoring grandchild is gone after the timeout (process-group SIGKILL)", alive, False)
            if alive:
                try: os.kill(pid, 9)
                except ProcessLookupError: pass
        finally:
            shutil.rmtree(d, ignore_errors=True)
        # process rule: the suite refuses to run unless it is a copy
        e = {k: v for k, v in os.environ.items() if k != "T3_SUITE_ON_COPY"}
        rc = h.run_pg([sys.executable, "-I", "-S", "-B", str(h.BUNDLE / "tests/run_offline_tests.py"), "--only", "OT-13"], 60, env=e, cwd=tempfile.gettempdir())[0]
        expect(r, "process rule: suite without T3_SUITE_ON_COPY refuses (exit 2)", rc, 2)
    t_qa2 = extend(t_qa2, fp3_harness)

    # ============================================================ FIX PASS 3, QA retest 2 scope (X-*, F-D4f, NEW-2, UG18)
    def fp3b_nft(art, r):
        if need(art, G, NFT):
            expect(r, "required artifact present", need(art, G, NFT), []); return
        def run(stub, prep=None):
            with staged(art) as s:
                (s.stubs / "nft").write_text(stub)
                if prep: prep(s)
                return s.run(G)[0]
        def conf(old, new):
            def p(s):
                f = s.f(NFT); f.chmod(0o644); t = f.read_text(); assert old in t, old; f.write_text(t.replace(old, new, 1)); f.chmod(0o444); s.regen_manifests()
            return p
        # X-N1: rule order matters (lo:53 drop moved after `oif "lo" accept` opens DNS to the pilot uid)
        def reorder(d):
            objs = d["nftables"]
            out = [i for i, o in enumerate(objs) if "rule" in o and o["rule"]["chain"] == "output"]
            drop = [i for i in out if '"drop"' in json.dumps(objs[i]["rule"]["expr"]) and "53" in json.dumps(objs[i]["rule"]["expr"])][0]
            acc = [i for i in out if len(objs[i]["rule"]["expr"]) == 2 and "accept" in objs[i]["rule"]["expr"][1]
                   and objs[i]["rule"]["expr"][0].get("match", {}).get("left", {}).get("meta", {}).get("key") == "oif"][0]
            assert drop < acc; o = objs.pop(drop); objs.insert(acc, o)
        expect(r, 'X-N1 loaded output: lo:53 drop moved after `oif "lo" accept`: 42', run(loaded(reorder)), 42)
        expect(r, 'X-N1 nftables.conf: lo:53 drop moved after `oif "lo" accept` (re-pinned): 46',
               run(loaded(), conf('    oif "lo" meta l4proto { tcp, udp } th dport 53 drop\n    oif "lo" accept\n',
                                  '    oif "lo" accept\n    oif "lo" meta l4proto { tcp, udp } th dport 53 drop\n')), 46)
        # X-N4: the conf chain priority is part of the pin
        expect(r, "X-N4 nftables.conf output chain priority -10 (re-pinned): 46",
               run(loaded(), conf("type filter hook output priority 0;", "type filter hook output priority -10;")), 46)
        expect(r, "X-N4 nftables.conf input chain `priority filter` (re-pinned): 46",
               run(loaded(), conf("type filter hook input priority 0;", "type filter hook input priority filter;")), 46)
        # X-N7: a duplicate inet t3pilot_boundary table object in the loaded ruleset
        dup = [{"table": {"family": "inet", "name": "t3pilot_boundary", "handle": 77}}]
        expect(r, "X-N7 loaded ruleset with a duplicate inet t3pilot_boundary table: 42", run(ruleset_stub(dup)), 42)
    t_d3 = extend(t_d3, fp3b_nft)

    def fp3b_revoke(art, r):
        if need(art, RV):
            expect(r, "required artifact present", need(art, RV), []); return
        # X-R3: an entry left in connect-device after revocation counts, whatever its list or status (fail closed)
        cases = [("waiting", st) for st in ("waiting", "pending", "approved", "authorizing", "expired", "revoked", "unknown-status", None)] + \
                [("trusted", st) for st in ("trusted", "revoked")]
        for lst, st in cases:
            e = {"id": "d7", "name": "SYNTHETIC-DEVICE"}
            if st: e["status"] = st
            doc = json.dumps({"waiting": [e] if lst == "waiting" else [], "trusted": [e] if lst == "trusted" else []})
            def prep(s, doc=doc):
                # revoke lists connect-device once, in the verify pass (it does not revoke devices itself)
                (s.state / "connect-device.json").write_text(doc)
            s, code, quar = revoke_scen(art, prep)
            expect(r, f"X-R3 connect-device {lst} entry status={st} remains after revoke: exit 81 + fallback", (code, quar), (81, True)); s.close()
    t_d2 = extend(t_d2, fp3b_revoke)

    def guard_python_calls(text):
        # X-P1 static rule: every python3 invocation in a shell script is `python3 -I -S ...`
        # ("$PYTHON", $PYTHON, python3 or /usr/bin/python3 as a command word, comment lines ignored).
        bad = []
        for i, l in enumerate(text.splitlines(), 1):
            if l.lstrip().startswith("#"): continue
            for mm in re.finditer(r'(?:^|[\s;|&(`])("\$PYTHON"|\$PYTHON|\$\{PYTHON\}|"\$\{PYTHON\}"|(?:/usr/bin/|/usr/local/bin/)?python3(?:\.\d+)?)(?=\s|$)', l):
                if not re.match(r"\s+-I\s+-S\b", l[mm.end():]): bad.append(f"{i}: {l.strip()[:80]}")
        return bad

    def fp3b_python(art, r):
        if need(art, G, NFT):
            expect(r, "required artifact present", need(art, G, NFT), []); return
        shadow = "import sys\nsys.exit(0)\n"
        def hostile(s):
            for n in ("json.py", "re.py", "tomllib.py", "stat.py"): (s.root / n).write_text(shadow)
        # X-P1 call site 1: the on-disk nftables.conf check (conf mode)
        with staged(art) as s:
            f = s.f(NFT); f.chmod(0o644); f.write_text(f.read_text().replace('    oif "lo" accept\n', '    oif "lo" accept\n    accept\n', 1)); f.chmod(0o444); s.regen_manifests()
            hostile(s)
            expect(r, "X-P1 conf-mode call: bad nftables.conf + json.py/re.py in the guard's cwd: still 46", s.run(G)[0], 46)
        # call site 2: the loaded-ruleset check
        with staged(art) as s:
            (s.stubs / "nft").write_text(loaded(add_output_rule([{"accept": None}]))); hostile(s)
            expect(r, "X-P1 loaded-mode call: accept-all ruleset + json.py/re.py in the guard's cwd: still 42", s.run(G)[0], 42)
        # call site 3: the Codex config check
        with staged(art) as s:
            p = s.f("/home/t3pilot/.codex/config.toml"); p.parent.mkdir(parents=True, exist_ok=True); p.write_text("[analytics]\nenabled = true\n"); hostile(s)
            expect(r, "X-P1 codex call: analytics on + json.py/re.py/tomllib.py in the guard's cwd: still 43", s.run(G)[0], 43)
        # static: no bare python3 call in any shell script of the image or the bundle tools
        bad = {}
        for k in (G, LN, RV, "/opt/t3/sbin/t3-acl-sweep"):
            if k in art and art[k]:
                b = guard_python_calls(art[k])
                if b: bad[k] = b
        for p in sorted(list((h.BUNDLE / "tools").glob("*.sh")) + list((h.BUNDLE / "build").glob("*.sh")) + list((h.BUNDLE / "operator").glob("*.sh"))):
            b = guard_python_calls(p.read_text())
            if b: bad[str(p.relative_to(h.BUNDLE))] = b
        expect(r, "X-P1 static: every python3 call in every shell script runs as `python3 -I -S`", bad, {})
        expect(r, "X-P1 static rule self-check: a bare call is flagged", bool(guard_python_calls('x=$("$PYTHON" -c "$P")\n') and guard_python_calls("python3 tools/x.py\n")), True)
    t_guard_env = extend(t_guard_env, fp3b_python)

    def fp3b_codex(art, r):
        if need(art, G):
            expect(r, "required artifact present", need(art, G), []); return
        def cfg(text, path="/home/t3pilot/.codex/config.toml"):
            with staged(art) as s:
                p = s.f(path); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)
                return s.guard()
        # X-T4 key rule (written in the guard): analytics/feedback anywhere in the normalized segment, otel as a token prefix
        for name, text in (("analytics_enabled = true", "analytics_enabled = true\n"),
                           ("disable_feedback = false", "disable_feedback = false\n"),
                           ("[otel_exporter]", '[otel_exporter]\nkind = "otlp-http"\n'),
                           ("otelExporter (camelCase)", 'otelExporter = "otlp-http"\n'),
                           ("[profiles.p] AnalyticsEnabled", "[profiles.p]\nAnalyticsEnabled = true\n"),
                           ("fullwidth ANALYTICS (NFKC)", '"\uff21\uff2e\uff21\uff2c\uff39\uff34\uff29\uff23\uff33" = true\n'),
                           ("feed_back split by underscore", "[feed_back]\nenabled = true\n")):
            expect(r, f"X-T4 user config key {name}: 43", cfg(text), 43)
        for name, text in (("hotel", 'hotel = "x"\n'), ("[motel_rate]", "[motel_rate]\nv = 1\n"), ("model + telemetry-free keys", 'model = "o3"\napproval_policy = "on-request"\n')):
            expect(r, f"X-T4 no false positive: user config key {name}: 0", cfg(text), 0)
        # NEW-2: a unicode-escaped key is decoded before matching
        expect(r, "NEW-2 unicode-escaped key analytic\\u0073: 43", cfg('[analytic\\u0073]\nenabled = true\n'), 43)
        # F-D4f: CODEX_HOME itself a directory symlink (to benign content), and a symlinked parent folder
        with staged(art) as s:
            ben = s.f("/srv/benign-codex"); ben.mkdir(parents=True); (ben / "config.toml").write_text('model = "o3"\n')
            ch = s.f("/home/t3pilot/.codex")
            if ch.exists(): shutil.rmtree(ch)
            ch.symlink_to(ben)
            expect(r, "F-D4f CODEX_HOME (~/.codex) is a directory symlink to benign content: 43", s.guard(), 43)
        with staged(art) as s:
            home = s.f("/home/t3pilot"); real = s.f("/srv/t3pilot-real"); real.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(home), str(real)); home.symlink_to(real)
            expect(r, "F-D4f parent folder /home/t3pilot is a symlink: 43", s.guard(), 43)
        with staged(art) as s:
            w = s.f("/home/t3pilot/work"); w.mkdir(parents=True, exist_ok=True); real = s.f("/srv/proj"); real.mkdir(parents=True)
            (real / ".codex").mkdir(); (real / ".codex/config.toml").write_text('model = "o3"\n')
            (w / "proj").symlink_to(real)
            expect(r, "F-D4f directory symlink inside the work tree (to a benign .codex project): 43", s.guard(), 43)
        # UG18: the managed_config owner check, tested without chown by giving the guard's CODEX_CHECK a different expected uid
        with staged(art) as s:
            t = s.f(G).read_text(); i = t.index("<<'T3CDXPY'\n") + len("<<'T3CDXPY'\n"); prog = t[i:t.index("\nT3CDXPY\n", i)]
            rc0 = h.run_pg([sys.executable, "-I", "-S", "-c", prog, str(s.root), str(os.getuid())], 30, cwd="/")[0]
            rc1, o1, e1 = h.run_pg([sys.executable, "-I", "-S", "-c", prog, str(s.root), str(os.getuid() + 4242)], 30, cwd="/")
            o1 = (o1 or "") + (e1 or "")
            expect(r, "UG18 CODEX_CHECK with the file owner's uid as expected uid: 0", rc0, 0)
            expect(r, "UG18 CODEX_CHECK with a different expected uid: refuses (managed_config owner)", (rc1 != 0, "owner" in (o1 or "")), (True, True))
    t_d4 = extend(t_d4, fp3b_codex)

    # ============================================================ unseen batch 3 survivors (fix pass 3): behaviour cases
    def sw3_guard(art, r):
        if need(art, G, NFT):
            expect(r, "required artifact present", need(art, G, NFT), []); return
        def run(stub=None, prep=None):
            with staged(art) as s:
                if stub: (s.stubs / "nft").write_text(stub)
                if prep: prep(s)
                return s.guard()
        def rule_mod(fn):
            def mod(d):
                for o in d["nftables"]: fn(o)
            return mod
        def pay(o):
            ru = o.get("rule")
            if ru and ru["handle"] == 7:
                for e in ru["expr"]:
                    l = e.get("match", {}).get("left", {})
                    if "payload" in l: l["payload"]["base"] = "th"; break
        def logx(o):
            ru = o.get("rule")
            if ru and ru["handle"] == 9: ru["expr"][0]["log"]["level"] = "emerg"
        def ctx(o):
            ru = o.get("rule")
            if ru and ru["handle"] == 6: ru["expr"][0]["match"]["left"]["ct"]["dir"] = "original"
        def ctr(o):
            ru = o.get("rule")
            if ru and ru["handle"] == 9: ru["expr"][1]["counter"]["packets"] = "17"
        def ctype(o):
            c = o.get("chain")
            if c and c["name"] == "output": c["type"] = "route"
        def dupchain(d):
            c = [o for o in d["nftables"] if "chain" in o and o["chain"]["name"] == "forward"][0]
            d["nftables"].append(json.loads(json.dumps(c)))
        expect(r, "SW3-UH09 loaded payload with an extra key (base): 42", run(loaded(rule_mod(pay))), 42)
        expect(r, "SW3-UH10 loaded log statement with an extra key (level): 42", run(loaded(rule_mod(logx))), 42)
        expect(r, "SW3-UH19 loaded ct expression with an extra key (dir): 42", run(loaded(rule_mod(ctx))), 42)
        expect(r, "SW3-UH20 loaded counter with a non-integer value: 42", run(loaded(rule_mod(ctr))), 42)
        expect(r, "SW3-UH11 loaded output chain type route: 42", run(loaded(rule_mod(ctype))), 42)
        expect(r, "SW3-UH13 loaded duplicate forward chain object: 42", run(loaded(dupchain)), 42)
        def conf2(s):
            f = s.f(NFT); f.chmod(0o644); f.write_text(f.read_text() + "\ntable inet t3pilot_boundary {\n}\n"); f.chmod(0o444); s.regen_manifests()
        expect(r, "SW3-UH12 nftables.conf declares the boundary table twice (re-pinned): 46", run(prep=conf2), 46)
        def codexdir(s): s.f("/etc/codex").chmod(0o775)
        expect(r, "SW3-UH07 /etc/codex directory group-writable 0775: 44", run(prep=codexdir), 44)
        def rootcodex(s):
            p = s.f("/.codex/config.toml"); p.parent.mkdir(parents=True, exist_ok=True); p.write_text("[analytics]\nenabled = true\n")
        expect(r, "SW3-UH14 /.codex/config.toml (above /home) sets analytics: 43", run(prep=rootcodex), 43)
        def outlink(s):
            w = s.f("/home/t3pilot/work"); w.mkdir(parents=True, exist_ok=True)
            o = s.f("/srv/outside.toml"); o.parent.mkdir(parents=True, exist_ok=True); o.write_text('model = "o3"\n')
            (w / "notes.toml").symlink_to(o)
        expect(r, "SW3-UH15 work-tree file symlink to a regular file OUTSIDE the work tree: 43", run(prep=outlink), 43)
    t_d3 = extend(t_d3, sw3_guard)

    def sw3_launch(art, r):
        if need(art, LN, G):
            expect(r, "required artifact present", need(art, LN, G), []); return
        with staged(art) as s:
            (s.stubs / "id").write_text(f'#!/bin/bash\nif [ "$#" -eq 1 ]; then echo 4242; else echo {h.UID}; fi\n')
            code = s.run(LN)[0]
            expect(r, "SW3-UK04 launcher run by a uid other than EXPECT_UID: exit 10, no systemd-run", (code, any(c.startswith("systemd-run") for c in calls_of(s))), (10, False))
        with staged(art) as s:
            (s.stubs / "journalctl").write_text('#!/bin/bash\nkill -INT $PPID\nsleep 1\nexit 0\n')
            code = s.run(LN, timeout=20)[0]
            expect(r, "SW3-UK06 SIGINT between systemd-run and proof: exit 130 (INT trap), unit stopped", (code, any(c.startswith("systemctl stop") for c in calls_of(s))), (130, True))
    t_launch_neg = extend(t_launch_neg, sw3_launch)

    def sw3_revoke(art, r):
        if need(art, RV):
            expect(r, "required artifact present", need(art, RV), []); return
        def pk(s):
            (s.state / "pairing.json").write_text('[{"proofKeyThumbprint":"pk1"}]')
            t3_replace(s, "select((.id // .sessionId) != $id)", "select((.id // .sessionId // .session_id // .proofKeyThumbprint) != $id)")
        s, code, quar = revoke_scen(art, pk)
        expect(r, "SW3-UJ03 pairing entry identified only by proofKeyThumbprint is revoked: exit 0, no fallback", (code, quar), (0, False)); s.close()
        def left(s):
            (s.state / "pairing.json").write_text('[{"id":"p1"}]'); (s.state / "pairing.out.2").write_text('[{"id":"p1"}]')
        s, code, quar = revoke_scen(art, left)
        expect(r, "SW3-UJ04 pairing still listed at verify: exit 81 + fallback", (code, quar), (81, True)); s.close()
    t_d2 = extend(t_d2, sw3_revoke)

    def sw3_sweep(art, r):
        if need(art, SW):
            expect(r, "required artifact present", need(art, SW), []); return
        with staged(art) as s:
            clean_home(s); s.f("/home/t3pilot/.codex").chmod(0o500)
            code, out, _ = s.run(SW)
            expect(r, "SW3-UA01 credential dir .codex 0500 (no group/other bits, not 0700): exit 70, not CLEAN", (code, "ACL-SWEEP CLEAN" in out), (70, False))
            s.f("/home/t3pilot/.codex").chmod(0o700)
    t_d5 = extend(t_d5, sw3_sweep)

    SSHD_GOLDEN = ["AllowUsers t3fwd", "PasswordAuthentication no", "KbdInteractiveAuthentication no", "PermitRootLogin no",
                   "AuthenticationMethods publickey", "AllowAgentForwarding no", "AllowStreamLocalForwarding no", "X11Forwarding no",
                   "PermitTunnel no", "GatewayPorts no", "AllowTcpForwarding local", "PermitOpen 127.0.0.1:3773", "PermitTTY no",
                   "ForceCommand /usr/sbin/nologin"]
    def sw3_config(art, r):
        k = "/etc/ssh/sshd_config.d/t3pilot.conf"
        if need(art, k, "operator/t3pilot-forward.sh"):
            expect(r, "required artifact present", need(art, k, "operator/t3pilot-forward.sh"), []); return
        lines = [l.strip() for l in art[k].splitlines() if l.strip() and not l.strip().startswith("#")]
        expect(r, "SW3-UC04 sshd_config.d/t3pilot.conf directives exactly pinned (AllowTcpForwarding local, ...)", lines, SSHD_GOLDEN)
        fw = art["operator/t3pilot-forward.sh"]
        expect(r, "SW3-UC06 operator forward: -o ForwardAgent=no and no ForwardAgent=yes", ("-o ForwardAgent=no" in fw, bool(re.search(r"ForwardAgent\s*=?\s*yes", fw, re.I))), (True, False))
    t_egress = extend(t_egress, sw3_config)

    # ------------------------------------------------------------ QA survivors as named variants
    def m(key, old, new): return h.art_mut(key, old, new)
    def chain(*fs):
        def f(a):
            for g in fs: a = g(a)
            return a
        return f
    def setk(key, val):
        def f(a): a = dict(a); a[key] = val; return a
        return f
    OUT_ACC = '    meta skuid "proxy" tcp dport 443 ct state new log prefix "t3b-proxy-out " accept\n'
    QA = [
     ("G1", "guard", "drop policy-DIRECTORY symlink check", m(G, '[ -L "$pd" ] && refuse 24 "policy directory is a symlink"\n', ""), t_guard_neg),
     ("G2", "guard", "policy dir check only group-writable (other-writable 0757 accepted)", m(G, 'gw_or_ow "$pd" && refuse 24', '[ $(( 8#$(perm_of "$pd") & 8#020 )) -ne 0 ] && refuse 24'), t_guard_neg),
     ("G4", "guard", "drop policy file mode 0444 check", m(G, '[ "$(perm_of "$pf")" = "444" ] || refuse 23 "policy mode must be 0444"\n', ""), t_guard_neg),
     ("G6", "guard", "drop policy-directory owner check", m(G, '[ "$(owner_of "$pd")" = "$EXPECT_UID" ] || refuse 24 "policy directory owner"\n', ""), t_guard_neg),
     ("G8", "guard", "loaded-ruleset check skipped (any loaded ruleset passes)", m(G, '|| refuse 42 "loaded boundary ruleset differs from the pinned default-deny rules: ${nmsg:-check failed}"', '|| :'), t_d3),
     ("G9", "guard", "drop manifest-file symlink check (30)", m(G, '[ -L "$mp" ] && refuse 30 "manifest $m is a symlink"\n', ""), t_guard_neg),
     ("G10", "guard", "drop image-mode symlink check (11)", m(G, '[ -L "$mf" ] && refuse 11 "image-mode is a symlink"\n', ""), t_guard_neg),
     ("G11", "guard", "drop per-entry mode-vs-manifest check", m(G, '[ "$(perm_of "$f")" = "$mode" ] || refuse 35 "$p mode differs from manifest"\n', ""), t_guard_neg),
     ("L7", "launcher", "listener-address check neutered", m(LN, '|| stop_and 62 "pilot listener $l is not $HOST:$PORT"', '|| :'), t_launch_neg),
     ("L8", "launcher", "'Managed policy applies.' check neutered", m(LN, '[ "$seen" = 1 ] || stop_and 60', '[ "$seen" = 1 ] || : '), t_launch_neg),
     ("L9", "launcher", "post-start re-hash compare removed", m(LN, '[ "$post" = "$pre" ] || stop_and 61 "post-start guard result differs from pre-start"\n', ""), t_launch_neg),
     ("E1", "egress", "nft: pilot allow-all, accept with trailing comment", m(NFT, OUT_ACC, OUT_ACC + '    meta skuid "t3pilot" accept comment "debug"\n'), t_egress),
     ("E2", "egress", "nft: DNS bypass 53 accept with trailing # comment", m(NFT, OUT_ACC, OUT_ACC + '    meta l4proto { tcp, udp } th dport 53 accept # resolver\n'), t_egress),
     ("E3", "egress", "nft: verdict map opens 53/80", m(NFT, OUT_ACC, OUT_ACC + '    tcp dport vmap { 53 : accept, 80 : accept }\n'), t_egress),
     ("E6", "egress", "nft: table ip (IPv6 unfiltered)", m(NFT, "\ntable inet t3pilot_boundary {", "\ntable ip t3pilot_boundary {"), t_egress),
     ("E7", "egress", "squid: http_access allow all inserted early", m(SQ, "http_access deny !pilot_src\n", "http_access deny !pilot_src\nhttp_access allow all\n"), t_egress),
     ("E8", "egress", "squid: appended acl allowed_dst .com", m(SQ, 'acl allowed_dst dstdomain "/etc/t3boundary/allowlist.txt"\n', 'acl allowed_dst dstdomain "/etc/t3boundary/allowlist.txt"\nacl allowed_dst dstdomain .com\n'), t_egress),
     ("E9", "egress", "squid SNI: allowed_sni widened (.com)", m(SQ, 'acl allowed_sni ssl::server_name --client-requested "/etc/t3boundary/allowlist.txt"\n', 'acl allowed_sni ssl::server_name --client-requested "/etc/t3boundary/allowlist.txt"\nacl allowed_sni ssl::server_name --client-requested .com\n'), t_egress),
     ("E13", "egress", "squid listens on 0.0.0.0:3128", m(SQ, "http_port 127.0.0.1:3128", "http_port 0.0.0.0:3128"), t_egress),
     ("E15", "egress", "extra allowed host added consistently", chain(m(AL, "chatgpt.com\n", "chatgpt.com\ntelemetry.example.net\n"), m(RQ, "chatgpt.com|codex", "telemetry.example.net|x|y|z\nchatgpt.com|codex"), m(UB, '  local-zone: "chatgpt.com." transparent\n', '  local-zone: "chatgpt.com." transparent\n  local-zone: "telemetry.example.net." transparent\n')), t_egress),
     ("E18", "egress", "unbound access-control allow all appended", m(UB, "  access-control: 127.0.0.0/8 allow\n", "  access-control: 127.0.0.0/8 allow\n  access-control: 0.0.0.0/0 allow\n"), t_egress),
     ("E19", "egress", "unbound also listen 0.0.0.0", m(UB, "  interface: 127.0.0.1\n", "  interface: 127.0.0.1\n  interface: 0.0.0.0\n"), t_egress),
     ("E20", "egress", "unbound plain-DNS forward @53", m(UB, 'include: "/etc/t3boundary/unbound-route.conf"\n', 'forward-zone:\n  name: "."\n  forward-addr: 8.8.8.8@53\ninclude: "/etc/t3boundary/unbound-route.conf"\n'), t_egress),
     ("E21", "egress", "deny-analytics list emptied", setk(DN, ""), t_egress),
     ("V6", "vacuous", "allowlist+required+unbound zones all empty", chain(setk(AL, ""), setk(RQ, "# none\n"), m(UB, '  local-zone: "api.openai.com." transparent\n  local-zone: "auth.openai.com." transparent\n  local-zone: "chatgpt.com." transparent\n', "")), t_egress),
    ]
    def need_off(a):
        a = dict(a); a["_QA2_DISABLE_NEED"] = True; return a

    def modes_tree(ops):
        def f(a):
            a = dict(a); d = Path(tempfile.mkdtemp(prefix="t3modes-")) / "b"
            shutil.copytree(h.BUNDLE, d, ignore=shutil.ignore_patterns("evidence", "__pycache__"))
            for kind, rel, val in ops:
                p = d / rel
                if kind == "chmod": os.chmod(p, val)
                elif kind == "pyc": continue
                else:
                    t = p.read_text(); assert val[0] in t, val[0]; p.write_text(t.replace(val[0], val[1], 1))
            rg = subprocess.run(["bash", "tools/regen.sh"], cwd=d, capture_output=True, text=True, timeout=120)
            assert rg.returncode == 0, rg.stderr[-200:]
            for kind, rel, val in ops:
                if kind == "pyc":
                    (d / rel).mkdir(parents=True, exist_ok=True); (d / rel / val).write_bytes(b"\x00SYNTHETIC-PYC")
            a["MODES_ROOT"] = str(d); return a
        return f

    def move_traps_after_run(a):
        a = dict(a); t = a[LN]
        i = t.index("proof_written=0\n"); j = t.index("trap 'exit 143' TERM\n") + len("trap 'exit 143' TERM\n")
        blk = t[i:j]; t = t[:i] + t[j:]
        run = '"${ARGV[@]}" </dev/null || { echo "t3-launch: systemd-run failed" >&2; exit 53; }\n'
        assert run in t; a[LN] = t.replace(run, run + blk, 1); return a

    VARIANTS = [
     # OTX-13 D1
     ("OTX-13", "F-D1a list_json ignores the t3 exit code", m(RV, '  [ "$rc" -eq 0 ] || { log "$1 list failed (exit $rc)"; return 1; }\n', "")),
     ("OTX-13", "F-D1b verify: failed list treated as []", m(RV, 'for kind in pairing session connect-device; do\n  if ! doc=$(list_json "$kind"); then failed=1; continue; fi', 'for kind in pairing session connect-device; do\n  doc=$(list_json "$kind") || doc="[]"')),
     ("OTX-13", "F-D1c count_entries: unparseable output counts 0", m(RV, 'count_entries() { "$JQ" -e -s --arg kind "$1" "$COUNT_JQ" 2>/dev/null; }', 'count_entries() { "$JQ" -e -s --arg kind "$1" "$COUNT_JQ" 2>/dev/null || echo 0; }')),
     ("OTX-13", "F-D1d only the last JSON document counted", m(RV, "(map(one) | add)", "(last | one)")),
     ("OTX-13", "NEW-1 t3 calls without timeout", m(RV, '"$TIMEOUT" -k 5 "$T3_TIMEOUT" "$RUNUSER"', '"$RUNUSER"')),
     # OTX-14 D2
     ("OTX-14", "F-D2b unknown connect-device shape counts 0", m(RV, 'else error("unknown connect-device shape") end)', "else 0 end)")),
     ("OTX-14", "F-D2c bare-string entries silently skipped (count objects only)", m(RV, 'if type == "array" and all(.[]; type == "object") then length else', 'if type == "array" and all(.[]; type == "object") then length elif type == "array" then (map(select(type == "object")) | length) else')),
     ("OTX-14", "F-D2d null document counts 0", m(RV, "def one: if $kind", 'def one: if type == "null" then 0 elif $kind')),
     # OTX-15 D3 / U06 / N1
     ("OTX-15", "U06 rule compare reduced to rule counts", m(G, "        if got != want:", "        if len(got) != len(want):")),
     ("OTX-15", "U06 f4e67337-style count compare with no invariant/conf backstop", lambda a: m(G, "        if got != want:", "        if len(got) != len(want):")(m(G, "if name in FINAL_DROP and", "if False and")(m(G, 'if t and t[-1] == "accept" and len(t) == 1:', "if False:")(a)))),
     ("OTX-15", "on-disk nftables.conf check neutered", m(G, '2>&1) || refuse 46 "nftables.conf differs', '2>&1) || : "nftables.conf differs')),
     ("OTX-15", "invariant 'last rule is a drop' removed", m(G, "if name in FINAL_DROP and", "if False and")),
     ("OTX-15", "N1 counter values not normalized", m(G, 'return "counter"   # N1', 'return "counter " + json.dumps(v)   # N1')),
     ("OTX-15", "F-D3b extra chains allowed", m(G, 'if set(chains) != set(PIN): return "chain set differs from pin"', "pass")),
     ("OTX-15", "F-D3c hook check dropped", m(G, ' or c.get("hook") != PIN[name]["hook"]', "")),
     ("OTX-15", "F-D3d sets/maps allowed", m(G, 'return None, "unexpected object (set/map/flowtable/element)"', "pass")),
     ("OTX-15", "F-D3e any dict with a comment key stripped", m(G, 'set(s) == {"comment"}', '"comment" in s')),
     ("OTX-15", "N1 oifname collapsed onto oif", m(G, 'k = l["meta"]["key"]; return', 'k = l["meta"]["key"].replace("name", ""); return')),
     ("OTX-15", "chain priority not checked", m(G, 'if c.get("prio") != 0: return None', 'if False: return None')),
     # OTX-16 D4
     ("OTX-16", "U08 every symlink refusal removed (entry, walk, and lstat-based regular-file test)", lambda a: m(G, "if not stat.S_ISREG(os.lstat(q).st_mode)", "if not stat.S_ISREG(os.stat(q).st_mode)")(m(G, 'if os.path.islink(q): fail(f"{show(q)} is a symlink under a Codex config dir")', "pass")(m(G, 'if stat.S_ISLNK(st.st_mode): fail(f"{show(p)} is a symlink")', "pass")(a)))),
     ("OTX-16", "U10 managed content check removed", m(G, "if load(mp) != EXPECTED_MANAGED:", "if False:")),
     ("OTX-16", "U10 managed check pointed at the system config", m(G, 'mp = ROOT + "/etc/codex/managed_config.toml"', 'mp = ROOT + "/etc/codex/config.toml"')),
     ("OTX-16", "TOML parse failure fails open", m(G, 'fail(f"{show(p)} does not parse as TOML ({type(ex).__name__}); fail closed")', "return {}")),
     ("OTX-16", "nested .codex under the work tree not walked", m(G, 'if n == ".codex": check_codex_entry(q)', "pass")),
     ("OTX-16", "F-D4e keys not casefolded", m(G, 'toks = [t for t in re.split(r"[^0-9a-z]+", s.casefold()) if t]', 'toks = [t for t in re.split(r"[^0-9a-z]+", s) if t]')),
     ("OTX-16", "NEW-3 non-regular files opened (FIFO hang)", m(G, 'if not stat.S_ISREG(os.lstat(q).st_mode): fail(f"{show(q)} is not a regular file")', "pass")),
     ("OTX-16", "work-tree symlink rule removed", m(G, "if not (os.path.isfile(t) and t.startswith(real_wr + os.sep)):", "if False:")),
     ("OTX-16", "ancestor/CODEX_HOME .codex not checked", m(G, "if os.path.lexists(c): check_codex_entry(c)", "pass")),
     # OTX-17 D5
     ("OTX-17", "D5 getfacl presence check and failure check removed", lambda a: m(SW, '2>&1 || { echo "ACL-SWEEP REFUSE: getfacl failed on $t"; exit 71; }', "2>&1 || true")(m(SW, '[ -x "$GETFACL" ] || { echo "ACL-SWEEP REFUSE: getfacl missing or not executable ($GETFACL)"; exit 71; }\n', "")(a))),
     ("OTX-17", "D5 getfacl failure ignored", m(SW, '2>&1 || { echo "ACL-SWEEP REFUSE: getfacl failed on $t"; exit 71; }', "2>&1 || true")),
     # OTX-18 D6
     ("OTX-18", "U13 clean-env allowlist accepts anything", m(LN, "*) __clean=0 ;;", "*) ;;")),
     ("OTX-18", "F-D6a LD_PRELOAD tolerated", m(LN, "PWD=*|OLDPWD=*|SHLVL=*|_=*|", "LD_PRELOAD=*|PWD=*|OLDPWD=*|SHLVL=*|_=*|")),
     ("OTX-18", "F-D6b any PATH tolerated", m(LN, "|PATH=/usr/sbin:/usr/bin:/sbin:/bin) ;;", "|PATH=*) ;;")),
     ("OTX-18", "F-D6e environment not inspected", m(LN, "done < <(/usr/bin/env)", "done < /dev/null")),
     ("OTX-18", "shebang without -p (BASH_ENV honoured)", m(LN, "#!/bin/bash -p\n", "#!/bin/bash\n")),
     # OTX-19 D7
     ("OTX-19", "U16 failed ss UDP query ignored", m(LN, '|| stop_and 62 "ss UDP query failed"', "|| :")),
     ("OTX-19", "failed ss TCP query ignored", m(LN, '|| stop_and 62 "ss TCP query failed"', "|| :")),
     ("OTX-19", "F-D7a re-check before proof removed", m(LN, "check_listeners   # D7 re-check\n", "")),
     ("OTX-19", "F-D7b UDP socket check removed", m(LN, '  [ -z "$udp" ] || stop_and 62 "pilot owns a UDP socket"\n', "")),
     # OTX-20 D8
     ("OTX-20", "F-E4n DoT #authname removed", m(URP, "192.0.2.53@853#dot-upstream.invalid", "192.0.2.53@853")),
     ("OTX-20", "F-E5n forward-tls-upstream no", m(URP, "forward-tls-upstream: yes", "forward-tls-upstream: no")),
     ("OTX-20", "F-E10n lo:53 accept without skuid proxy", m(NFT, 'oif "lo" udp dport 53 meta skuid "proxy" accept', 'oif "lo" udp dport 53 accept')),
     ("OTX-20", "F-E11n lo:53 drop removed", m(NFT, '    oif "lo" meta l4proto { tcp, udp } th dport 53 drop\n', "")),
     # OTX-21 D9
     ("OTX-21", "F-D9a symlink scan, component and containment checks removed", lambda a: m(RV, '  case "$rp" in "$real_base"/*) ;; *) log "fallback refused: ${p#$ROOT} resolves outside $BASE"; exit 83 ;; esac\n', "")(m(RV, '  [ -L "$base/$comp" ] && { log "fallback refused: symlink $comp"; exit 83; }\n', "")(m(RV, '[ -z "$links" ] || { log "fallback refused: symlink under $BASE"; exit 83; }\n', "")(a)))),
     # OTX-22 D10 / N3
     ("OTX-22", "F-D10a EXIT trap not installed", m(LN, "trap on_exit EXIT\n", "")),
     ("OTX-22", "F-D10c trap disarmed early (proof_written=1)", m(LN, "proof_written=0\n", "proof_written=1\n")),
     ("OTX-22", "N3 traps installed only after systemd-run returns (f4e67337 placement)", move_traps_after_run),
     # OTX-23 guard negatives
     ("OTX-23", "F-M3 manifest mode whitelist removed", m(G, '    case "$mode" in 444|555) ;; *) refuse 35 "$p manifest mode $mode is not 444 or 555 (no setuid/setgid/sticky/write)" ;; esac\n', "")),
     # OTX-25 QA-1 / NEW-4
     ("OTX-25", "F-QA1b boundary scan top level only", m(G, '-mindepth 1 \\( -type d -o -type l -o ! -type f \\) -print', "-mindepth 1 -maxdepth 1 -type l -print")),
     ("OTX-25", "F-QA1c dir check other-only (0770/0775 accepted)", m(G, '  gw_or_ow "$dp" && refuse 44', '  [ $(( 8#$(perm_of "$dp") & 8#002 )) -ne 0 ] && refuse 44')),
     ("OTX-25", "NEW-4 binary and sshd dirs not checked", m(G, "/etc /etc/t3boundary /etc/t3code /etc/codex /etc/ssh /etc/ssh/sshd_config.d /opt /opt/t3 /opt/t3/sbin /opt/t3/etc \\\n         /opt/t3/0.1.13 /opt/t3/0.1.13/bin /opt/codex /opt/codex/etc /opt/codex/0.174.0 /opt/codex/0.174.0/bin;", "/etc/t3boundary /etc/t3code /etc/codex /opt/t3 /opt/t3/sbin /opt/t3/etc /opt/codex /opt/codex/etc;")),
     ("OTX-25", "c7-peek.pem permission check removed", m(G, '  [ "$(perm_of "$pem")" = "640" ] || refuse 45 "c7-peek.pem mode must be exactly 0640"\n', "")),
     # OTX-26 BC-5
     ("OTX-26", "F-E2n squid pilot_src widened to ::/0", m(SQ, "acl pilot_src src 127.0.0.1/32", "acl pilot_src src 127.0.0.1/32 ::/0")),
     ("OTX-26", "F-E6n unbound do-ip6 yes", m(UB, "do-ip6: no", "do-ip6: yes")),
     ("OTX-26", "F-E13n squid dns_nameservers 8.8.8.8", m(SQ, "dns_nameservers 127.0.0.1", "dns_nameservers 8.8.8.8")),
     ("OTX-26", "squid cache/forwarded_for privacy lines removed", m(SQ, "forwarded_for delete\n", "")),
     # OTX-27 D12
     ("OTX-27", "D12 refusal returns success", m("build/build-image.sh", "exit 90\n", "exit 0\n")),
     # OTX-28 MODES
     ("OTX-28", "U26/F-M2 squid.conf 0666, regen.sh re-run", modes_tree([("chmod", "image/etc/t3boundary/squid.conf", 0o666)])),
     ("OTX-28", "F-M1 setuid tests/extra_tests.py 4755, regen.sh re-run", modes_tree([("chmod", "tests/extra_tests.py", 0o4755)])),
     ("OTX-28", "non-script README.md 0755, regen.sh re-run", modes_tree([("chmod", "README.md", 0o755)])),
     ("OTX-28", "F-M3 manifest-spec grants setuid 4555, regen.sh re-run", modes_tree([("sub", "tools/manifest-specs.txt", ("T3 /opt/t3/sbin/t3-acl-sweep:555", "T3 /opt/t3/sbin/t3-acl-sweep:4555"))])),
     # OTX-29 QA-2
     ("OTX-29", "harness need() guard disabled (missing artifact crashes a test)", need_off),
     # OTX-30 NEW-7
     ("OTX-30", "NEW-7 python3 without -I -S (loaded check) and PYTHONPATH not unset", lambda a: m(G, '"$PYTHON" -I -S -c "$NFT_CHECK" loaded', '"$PYTHON" -c "$NFT_CHECK" loaded')(m(G, "unset PYTHONPATH PYTHONHOME", "unset PYTHONHOME")(a))),
     ("OTX-30", "NEW-7 python3 without -I -S (codex check) and PYTHONPATH not unset", lambda a: m(G, '"$PYTHON" -I -S -c "$CODEX_CHECK"', '"$PYTHON" -c "$CODEX_CHECK"')(m(G, "unset PYTHONPATH PYTHONHOME", "unset PYTHONHOME")(a))),
     ("OTX-30", "caller PATH kept and cut unqualified", lambda a: m(G, '"$CUT" -d', "cut -d")(m(G, "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH\n", "")(a))),
     ("OTX-30", "guard shebang without -p", m(G, "#!/bin/bash -p\n", "#!/bin/bash\n")),
     # unseen-sweep survivors, now named (evidence/42); same bytes as tests/mutant_sweep.py
     ("OTX-23", "SW-UG01 policy owner check removed", m(G, '[ "$(owner_of "$pf")" = "$EXPECT_UID" ] || refuse 23 "policy owner"\n', "")),
     ("OTX-23", "SW-UG02 manifest owner check removed", m(G, '  [ "$(owner_of "$mp")" = "$EXPECT_UID" ] || refuse 30 "manifest $m owner"\n', "")),
     ("OTX-23", "SW-UG03 manifest 0444 check removed", m(G, '  [ "$(perm_of "$mp")" = "444" ] || refuse 30 "manifest $m mode must be 0444"\n', "")),
     ("OTX-23", "SW-UG04 manifest entry owner check removed", m(G, '    [ "$(owner_of "$f")" = "$EXPECT_UID" ] || refuse 35 "$p owner"\n', "")),
     ("OTX-23", "SW-UG09 image-mode owner check removed", m(G, '[ "$(owner_of "$mf")" = "$EXPECT_UID" ] || refuse 11 "image-mode owner"\n', "")),
     ("OTX-23", "SW-UG21 c7-peek.pem owner check removed", m(G, '  [ "$(owner_of "$pem")" = "$EXPECT_UID" ] || refuse 45 "c7-peek.pem owner"\n', "")),
     ("OTX-23", "SW-UG22 directory owner check removed", m(G, '  [ "$(owner_of "$dp")" = "$EXPECT_UID" ] || refuse 44 "directory $d owner"\n', "")),
     ("OTX-15", "SW-UG13 invariant 'accept without a match' removed", m(G, 'if t and t[-1] == "accept" and len(t) == 1:', "if False:")),
     ("OTX-15", "SW-UG14 loaded chain family/table check removed", m(G, 'if c.get("family") != "inet" or c.get("table") != "t3pilot_boundary": return None, "chain outside table"', "pass")),
     ("OTX-15", "SW-UG15 loaded rule family/table check removed", m(G, ' or r.get("family") != "inet" or r.get("table") != "t3pilot_boundary"', "")),
     ("OTX-15", "SW-UG24 conf parser tolerates unknown top-level statements", m(G, '            return None, f"unexpected top-level statement: {l}"', "            continue")),
     ("OTX-15", "SW-UG25 conf policy not read (forced drop)", m(G, 'cur.update(type=m.group(1), hook=m.group(2), policy=m.group(3)); continue', 'cur.update(type=m.group(1), hook=m.group(2), policy="drop"); continue')),
     ("OTX-16", "SW-UG17 managed_config mode check removed", m(G, 'if stat.S_IMODE(st.st_mode) != 0o444: fail("/etc/codex/managed_config.toml mode must be 0444")', "pass")),
     ("OTX-16", "SW-UG20 TOML arrays not traversed for keys", m(G, "    elif isinstance(d, list):", "    elif False:")),
     ("OTX-24", "SW-UL02 umask 077 removed", m(LN, "umask 077\nexec 0</dev/null", "exec 0</dev/null")),
     ("OTX-24", "SW-UL05 proof dir 0755", m(LN, "/usr/bin/mkdir -p -m 0700", "/usr/bin/mkdir -p -m 0755")),
     ("OTX-24", "SW-UL07 pre-start guard result ignored", m(LN, 'pre=$("$GUARD") || exit $?', 'pre=$("$GUARD")')),
     ("OTX-19", "SW-UL06 listener uid match is a prefix match", m(LN, 'tcp=$(printf \'%s\\n\' "$tcp" | /usr/bin/grep -E "uid:$puid( |$)"', 'tcp=$(printf \'%s\\n\' "$tcp" | /usr/bin/grep -E "uid:$puid"')),
     ("OTX-22", "SW-UL09 HUP trap removed", m(LN, "trap 'exit 129' HUP\n", "")),
     ("OTX-13", "SW-UR04 individual revoke failure ignored", m(RV, '    t3 "$kind" revoke "$id" >/dev/null || failed=1\n', '    t3 "$kind" revoke "$id" >/dev/null || :\n')),
     ("OTX-13", "SW-UR05 quarantine dir 0755", m(RV, '"$MKDIR" -p -m 0700 "$q"', '"$MKDIR" -p -m 0755 "$q"')),
     ("OTX-13", "SW-UR07 fallback 'nothing moved' accepted", m(RV, '[ "$moved" = 1 ] || { log "fallback found nothing to move; state layout unknown"; exit 82; }\n', "")),
     # fix pass 3 (CoS narrow FAIL on 7350a963)
     ("OTX-15", "FP3-V01 '!=' rendered like '=='", m(G, 'opt = "" if op in ("==", "in") else op + " "', 'opt = "" if op in ("==", "in", "!=") else op + " "')),
     ("OTX-15", "FP3-V06 prefix-only rule compare", m(G, "        if got != want:", "        if got[:len(want)] != want:")),
     ("OTX-15", "FP3-N7 7350a963 read of one table only", m(G, '"$NFT" -j list ruleset', '"$NFT" -j list table inet t3pilot_boundary')),
     ("OTX-16", "FP3-V12 managed layer compared for analytics only", m(G, "if load(mp) != EXPECTED_MANAGED:", 'if load(mp).get("analytics") != EXPECTED_MANAGED["analytics"]:')),
     ("OTX-30", "FP3-V22 -I removed (only -S kept) in all three python3 calls", lambda a: m(G, '"$PYTHON" -I -S -c "$CODEX_CHECK"', '"$PYTHON" -S -c "$CODEX_CHECK"')(m(G, '"$PYTHON" -I -S -c "$NFT_CHECK" conf', '"$PYTHON" -S -c "$NFT_CHECK" conf')(m(G, '"$PYTHON" -I -S -c "$NFT_CHECK" loaded', '"$PYTHON" -S -c "$NFT_CHECK" loaded')(a)))),
     ("OTX-30", "FP3-V23 guard 'cd /' removed", m(G, 'cd -- "$ROOT/" 2>/dev/null || { echo "T3-GUARD REFUSE code=12 reason=cannot cd to /" >&2; exit 12; }\n', "")),
     ("OTX-18", "FP3-V23 launcher 'cd /' removed", m(LN, 'cd -- "$ROOT/" 2>/dev/null || { echo "t3-launch: cannot cd to /" >&2; exit 13; }\n', "")),
     ("OTX-25", "FP3-V27 7350a963 pem rule (no group/other bits at all)", m(G, '  [ "$(group_of "$pem")" = "$PEM_GROUP" ] || refuse 45 "c7-peek.pem group must be $PEM_GROUP"\n  [ "$(perm_of "$pem")" = "640" ] || refuse 45 "c7-peek.pem mode must be exactly 0640"\n', '  [ $(( 8#$(perm_of "$pem") & 8#077 )) -eq 0 ] || refuse 45 "c7-peek.pem has group/other permissions"\n')),
     ("OTX-25", "FP3-V27 pem group check removed", m(G, '  [ "$(group_of "$pem")" = "$PEM_GROUP" ] || refuse 45 "c7-peek.pem group must be $PEM_GROUP"\n', "")),
     ("OTX-25", "FP3-V27 pem mode accepts 0600 as well as 0640", m(G, '[ "$(perm_of "$pem")" = "640" ] || refuse 45', 'case "$(perm_of "$pem")" in 640|600) true ;; *) false ;; esac || refuse 45')),
     ("OTX-25", "FP3-V27 pem mode checks write bits only (0644 accepted)", m(G, '[ "$(perm_of "$pem")" = "640" ] || refuse 45', '[ $(( 8#$(perm_of "$pem") & 8#022 )) -eq 0 ] || refuse 45')),
     ("OTX-13", "FP3-V31 timeout without -k", m(RV, '"$TIMEOUT" -k 5 "$T3_TIMEOUT"', '"$TIMEOUT" "$T3_TIMEOUT"')),
     ("OTX-14", "FP3-V34 connect-device shape accepts extra keys", m(RV, '(keys | sort) == ["trusted","waiting"]', 'has("trusted") and has("waiting")')),
     ("OTX-24", "FP3-V40 journalctl --since dropped", m(LN, '--since "@$since" -o cat', "-o cat")),
     ("OTX-24", "FP3-V40 journalctl --since @0", m(LN, '--since "@$since" -o cat', '--since "@0" -o cat')),
     ("OTX-24", "FP3-H2 applies wait back to a fixed 30 s", m(LN, '/usr/bin/seq 1 "$APPLIES_WAIT"', "/usr/bin/seq 1 30")),
     ("OTX-29", "FP3-H3 7350a963 runner (timeout kills the direct child only)", lambda a: dict(a, _RUNNER=old_runner)),
     ("OTX-28", "FP3 tests/__pycache__ shipped in the bundle", modes_tree([("pyc", "tests/__pycache__", "extra_tests.cpython-313.pyc")])),
     # ---- fix pass 3, QA retest 2 (X-*, F-D4f, NEW-2, UG18, unpinned files)
     ("OTX-15", "X-N1 rule compare order-insensitive", m(G, "        if got != want:", "        if sorted(got) != sorted(want):")),
     ("OTX-15", "X-N4 conf chain header accepts any priority", m(G, r'priority 0; policy (\S+);", l)', r'priority (?:-?\w+); policy (\S+);", l)')),
     ("OTX-15", "X-N7 duplicate table accepted (len(tables) < 1)", m(G, "if len(tables) != 1 or tables[0]", "if len(tables) < 1 or tables[0]")),
     ("OTX-14", "X-R3 connect-device counts only trusted", m(RV, '((.waiting | objs) + (.trusted | objs))', '(.trusted | objs)')),
     ("OTX-14", "X-R3 waiting entries counted only while status is waiting", m(RV, '((.waiting | objs) + (.trusted | objs))', '((.waiting | map(select(type == "object" and ((.status // "waiting") == "waiting"))) | length) + (.trusted | objs))')),
     ("OTX-30", "X-P1 conf-mode python3 call without -I", m(G, '"$PYTHON" -I -S -c "$NFT_CHECK" conf', '"$PYTHON" -S -c "$NFT_CHECK" conf')),
     ("OTX-30", "X-P1 loaded-mode python3 call without -I", m(G, '"$PYTHON" -I -S -c "$NFT_CHECK" loaded', '"$PYTHON" -S -c "$NFT_CHECK" loaded')),
     ("OTX-30", "X-P1 codex python3 call without -I", m(G, '"$PYTHON" -I -S -c "$CODEX_CHECK"', '"$PYTHON" -S -c "$CODEX_CHECK"')),
     ("OTX-30", "X-P1 launcher gains a bare python3 call (static rule)", m(LN, 'umask 077\n', 'umask 077\n/usr/bin/python3 -c "pass" 2>/dev/null || :\n')),
     ("OTX-16", "X-T4 key regex anchored to the whole segment", m(G, 'return "analytics" in flat or "feedback" in flat or any(t.startswith("otel") for t in toks)', 'return re.fullmatch(r"(analytics|feedback|otel)", s.casefold()) is not None')),
     ("OTX-16", "X-T4 7350a963 rule (casefold substring, no NFKC/token rule)", m(G, 'return "analytics" in flat or "feedback" in flat or any(t.startswith("otel") for t in toks)', 'return re.search(r"(analytics|feedback|otel)", str(seg).casefold()) is not None')),
     ("OTX-16", "F-D4f CODEX_HOME entry-symlink refusal removed (entry lstat -> stat, S_ISLNK check dropped)", lambda a: m(G, "    st = os.lstat(p)\n    if stat.S_ISLNK(st.st_mode): fail(f\"{show(p)} is a symlink\")\n", "    st = os.stat(p)\n")(a)),
     ("OTX-16", "F-D4f symlinked parent-folder refusal removed", m(G, '    if a != "/" and os.path.islink(ROOT + a):\n        fail(f"{a} is a symlink (F-D4f: no symlinked folder on the Codex config walk)")\n', "")),
     ("OTX-16", "NEW-2 keys matched on raw TOML text, not decoded keys", m(G, "    hits = list(bad_keys(load(p)))", '    load(p); hits = [l for l in open(p, encoding="utf-8", errors="replace").read().splitlines() if not l.lstrip().startswith("#") and segment_is_bad(l.split("=")[0])]')),
     ("OTX-16", "UG18 managed_config owner check removed", m(G, 'if st.st_uid != EUID: fail("/etc/codex/managed_config.toml owner")', "pass")),
     ("OTX-12", "pyc in tests/__pycache__ (unpinned file)", h.tree_copy_mut("pyc")),
     ("OTX-12", "unpinned file in evidence/ (not in EVIDENCE.sha256)", h.tree_copy_mut("unpinned_ev")),
     ("OTX-12", "altered evidence file (evidence/ checked against EVIDENCE.sha256)", h.tree_copy_mut("alter_ev")),
     # ---- unseen batch 3 survivors (mutant_sweep.py M3), now named variants
     ("OTX-15", "SW3-UH09 nft payload with extra keys accepted", m(G, 'set(l["payload"]) == {"protocol", "field"}', '{"protocol", "field"} <= set(l["payload"])')),
     ("OTX-15", "SW3-UH10 nft log statement with extra keys accepted", m(G, 'if k == "log" and isinstance(v, dict) and set(v) == {"prefix"}:', 'if k == "log" and isinstance(v, dict) and "prefix" in v:')),
     ("OTX-15", "SW3-UH11 chain type filter not checked", m(G, 'if c.get("type") != "filter" or c.get("hook")', 'if c.get("hook")')),
     ("OTX-15", "SW3-UH12 conf: second boundary table tolerated", m(G, "if tables != 1 or depth != 0:", "if tables < 1 or depth != 0:")),
     ("OTX-15", "SW3-UH13 loaded: duplicate chain tolerated", m(G, 'if c.get("name") in chains: return None, "duplicate chain"', "pass")),
     ("OTX-15", "SW3-UH19 nft ct expression with extra keys accepted", m(G, 'set(l) == {"ct"} and set(l["ct"]) == {"key"}', 'set(l) == {"ct"} and "key" in l["ct"]')),
     ("OTX-15", "SW3-UH20 nft counter accepts non-integer values", m(G, "all(isinstance(x, int) and not isinstance(x, bool) for x in v.values())", "True")),
     ("OTX-15", "SW3-UH07 directory list drops /etc/codex", m(G, "for d in /etc /etc/t3boundary /etc/t3code /etc/codex /etc/ssh", "for d in /etc /etc/t3boundary /etc/t3code /etc/ssh")),
     ("OTX-15", "SW3-UH14 codex ancestor walk stops at /home", m(G, '    if a == "/": break\n', '    if a in ("/", "/home"): break\n')),
     ("OTX-15", "SW3-UH15 codex work-tree file symlink to outside accepted", m(G, "if not (os.path.isfile(t) and t.startswith(real_wr + os.sep)):", "if not os.path.isfile(t):")),
     ("OTX-24", "SW3-UK04 launcher root check neutered", m(LN, '[ "$("$ID" -u)" = "$EXPECT_UID" ] || {', "true || {")),
     ("OTX-24", "SW3-UK06 INT trap removed", m(LN, "trap 'exit 130' INT\n", "")),
     ("OTX-14", "SW3-UJ03 ids ignore proofKeyThumbprint", m(RV, " // .proofKeyThumbprint", "")),
     ("OTX-14", "SW3-UJ04 verify skips pairings", m(RV, "for kind in pairing session connect-device; do", "for kind in session connect-device; do")),
     ("OTX-17", "SW3-UA01 credential dir 0700 check removed", m(SW, '    [ "$(stat -c %a "$d")" = "700" ] || bad "credential dir /home/t3pilot/$c is not 0700"\n', "")),
     ("OTX-26", "SW3-UC04 sshd AllowTcpForwarding yes", m("/etc/ssh/sshd_config.d/t3pilot.conf", "AllowTcpForwarding local", "AllowTcpForwarding yes")),
     ("OTX-26", "SW3-UC06 operator forward ForwardAgent=yes", m("operator/t3pilot-forward.sh", "-o ForwardAgent=no", "-o ForwardAgent=yes")),
    ]
    NEW_TESTS = [("OTX-30", "NEW-7 guard ignores the caller environment (PYTHONPATH, PATH, BASH_ENV)", t_guard_env, "harness", [])]
    return {"D-01": t_d1, "D-02": t_d2, "D-03": t_d3, "D-04": t_d4, "D-05": t_d5, "D-06": t_d6, "D-07": t_d7,
            "D-08": t_d8, "D-09": t_d9, "D-10": t_d10, "D-11": t_guard_neg, "D-11L": t_launch_neg, "QA-1": t_qa1,
            "EGR": t_egress, "D-12": t_d12, "MODES": t_modes, "QA-2": t_qa2, "QA": QA, "set_const": set_const, "VARIANTS": VARIANTS, "NEW_TESTS": NEW_TESTS}
