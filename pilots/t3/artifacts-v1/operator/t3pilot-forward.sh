#!/bin/bash
# Operator access path to the T3 UI (packet v3.0 N5; credential class C4).
# Runs on the OPERATOR host. Opens a loopback-only local forward to D's loopback 127.0.0.1:3773.
# The C4 private key stays on the operator host (mode 0600); only its public key is in D
# (image/etc/ssh/t3fwd_authorized_keys.template, restrict + permitopen="127.0.0.1:3773").
set -u
# --- BEGIN SITE CONSTANTS ---
SSH=/usr/bin/ssh
KEY="$HOME/.ssh/t3pilot_forward_ed25519"
D_HOST="PENDING-ROUTE"
# --- END SITE CONSTANTS ---
[ "$D_HOST" = "PENDING-ROUTE" ] && { echo "forward: D host not set (route pending)" >&2; exit 2; }
exec "$SSH" -N -T \
  -o ExitOnForwardFailure=yes -o ForwardAgent=no -o ForwardX11=no -o PermitLocalCommand=no \
  -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes \
  -i "$KEY" -L 127.0.0.1:3773:127.0.0.1:3773 "t3fwd@$D_HOST"
