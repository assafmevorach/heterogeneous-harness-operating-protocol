# Default-deny boundary specification (A6; packet v3.0 N1-N7; M-0247 section 2; K-0142 B3)

Principle: everything not listed in the ALLOW table is denied. There are no implicit exceptions.

## ALLOW (complete list)

| # | Who (inside D) | To | Enforced by | Logged |
|---|---|---|---|---|
| AL-1 | any process | loopback (`lo`) | nftables `oif "lo" accept`; unit `IPAddressAllow=localhost` | no (local) |
| AL-2 | uid `proxy` (squid) | any address, TCP 443, new connections | nftables; squid then allows only CONNECT to an allowlisted name whose client SNI is also allowlisted | nftables `t3b-proxy-out`, squid access log with connect= and sni= |
| AL-3 | uid `unbound` | exactly one upstream, TCP 853 (DoT) | nftables + unbound forward-zone (route.conf / unbound-route.conf) | nftables `t3b-dns-out`, unbound query log |
| AL-4 | operator (C4 key) | D sshd :22 from one route-specific source range | nftables input + sshd drop-in; forward only to 127.0.0.1:3773 | sshd journal |

## DENY (explicit, all logged `t3b-deny-out` / `t3b-deny-in`)

| # | Denied | Test (M-0247) | Offline config assertion |
|---|---|---|---|
| DN-1 | Any direct egress by the pilot uid, IPv4 and IPv6 | E-01, E-02, E-11 | OTX-06: inet table, output policy drop, no skuid rule for the pilot |
| DN-2 | CONNECT to allowlisted host with non-allowlisted SNI | E-04 | OTX-06: `ssl_bump splice` only on `allowed_sni --client-requested`, final `terminate all` |
| DN-3 | CONNECT to non-allowlisted host (any SNI) | E-05 | OTX-06: `http_access allow CONNECT allowed_dst` then `deny all` |
| DN-4 | Plain HTTP (Host header swap surface) | E-06 | OTX-06: `http_access deny !CONNECT` |
| DN-5 | CONNECT by IP literal / no SNI | E-07 | OTX-06: `ip_literal_dst` denied; no-SNI fails `--client-requested` match |
| DN-6 | DNS to any resolver but the controlled one (UDP/TCP 53) | E-08 | OTX-06: no 53 accept rule; unbound only listens on 127.0.0.1 |
| DN-7 | DoT 853 from anyone but unbound; DoH endpoints | E-09 | OTX-06: 853 accept only for skuid unbound; DoH hosts in deny list, not in allow list |
| DN-8 | Name resolution for non-allowlisted names | E-10 | OTX-06: `local-zone: "." always_refuse`; transparent zones == allowlist |
| DN-9 | Analytics/telemetry hosts with their own names | L-A2 | OT-08/OTX-06: deny list disjoint from allow list; squid denies before allow |
| DN-10 | Boundary components down | E-13, E-14 | proxy down: nothing else may egress (DN-1); resolver down: no other path (DN-6) |
| DN-11 | Boundary config absent or route undecided | E-15 | OT-07 / OTX-06: guard refuses (32/36/37/40/41) |
| DN-12 | QUIC, NTP, ICMP, any IPv6 | n/a | final drop rule; explicit decision, not an oversight |
| DN-13 | T3 Connect, LAN, Tailscale Serve, preview tunnel | V4, V5 | OTX-07 |

## Stated limitation (not tested away)

L-A1 (M-0247 2.4): analytics sent by Codex to an allowlisted host (e.g. chatgpt.com) look like API traffic at the
boundary. Controls: Codex analytics off by source-derived key (A7), proxy-log classification (Gate E), E-12 drill.
L-ED-1: a CONNECT/SNI mismatch where BOTH names are allowlisted is not refused by this config (both names are
permitted destinations); recorded as a limitation with three exact names in the allowlist.

## Route-specific (OPEN)

Upstream DoT resolver address, operator SSH source range, outer firewall (cloud security group or hypervisor),
base image: owner route decision (packet D5). Shipped as `*.PENDING` with the marker that makes the guard refuse.
Parse validity of nftables/squid/unbound configs is UNVERIFIED offline (no tools installed); `nft -c -f`,
`squid -k parse` and `unbound-checkconf` run at build in D and their outputs go in the build log.
