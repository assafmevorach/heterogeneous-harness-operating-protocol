# A11 Sandbox exception register (packet v3.0 L4; K-0142 B4; GPT-6 "no implicit sandbox exceptions")

## L4 properties: exceptions = NONE

| L4 property | Value in A2 | Exception |
|---|---|---|
| NoNewPrivileges | yes | none |
| TasksMax | 256 | none |
| MemoryMax | 4G | none |
| PrivateTmp | yes | none |
| UMask | 0077 | none |
| ProtectSystem | strict | none |
| ProtectHome (beyond pilot work dir) | tmpfs + BindPaths/ReadWritePaths for /home/t3pilot/work, .t3, .codex only | none |
| PrivateDevices | yes | none |
| ProtectKernelTunables | yes | none |
| ProtectControlGroups | yes | none |
| RestrictAddressFamilies | AF_UNIX AF_INET AF_INET6 | none (AF_UNIX: in-D IPC between T3 and its Codex child; no operator socket exists in D, packet D2; AF_INET/6 reach only localhost via IPAddressAllow=localhost) |

Status: declared at design. If the pinned T3 build cannot run under any row, the build adds a row here
with the reason BEFORE C4; a property absent from A2 without a row here is a build failure (OT-06).
Runtime confirmation (`systemctl show t3pilot-server` property dump vs this table) is C2-in-D, not offline.

## Hardening beyond L4 that is deliberately NOT set (explicit, not implicit)

| Property | Why not set | Compensating control |
|---|---|---|
| RestrictNamespaces | Codex's Linux sandbox (bundled bubblewrap in the 0.174.0 package) needs user namespaces; setting it would break or silently weaken Codex's own sandbox (UNVERIFIED until C4) | Supervised cap (approval-required), D is disposable, IPAddressAllow=localhost |
| MemoryDenyWriteExecute | Node.js (T3) JIT requires W+X pages | NoNewPrivileges, LockPersonality |
| SystemCallFilter | No pinned allow-list for Node + Codex exists yet; a guessed filter is either broken or meaningless | Revisit after first C4 run with a recorded syscall profile |
| PrivateNetwork | Would cut T3 from the in-D proxy on 127.0.0.1:3128 | IPAddressDeny=any + IPAddressAllow=localhost + nftables default drop |
