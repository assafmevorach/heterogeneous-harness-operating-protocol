#!/bin/bash
# Operator-side browser profile cleanup (M-0247 CL1/CL2; GPT-6 7494116670 residual 1).
# The dedicated profile holds TWO distinct credential classes, both outside D:
#   C3 provider IdP cookies (auth.openai.com / chatgpt.com) from the device-code approval;
#   C6 T3 browser-side session material for the forwarded origin http://127.0.0.1:3773
#      (cookie and/or web storage; exact store is UNVERIFIED until C4, so every store is cleared).
# session-end (CL1): every work window end. Clears all cookie, web-storage and session stores;
#                    keeps Preferences so sync-off state survives. Requires the browser closed.
# pilot-end   (CL2): after R1-R3 provider revocation. Deletes the whole profile, proves absence.
# Prints counts only, never contents. Exit: 0 ok | 90 browser running | 91 store remains |
# 92 profile still present | 93 unsafe profile path | 2 usage
set -u
# --- BEGIN SITE CONSTANTS ---
PROFILE_DIR="$HOME/t3pilot-browser-profile"
# --- END SITE CONSTANTS ---
case "$PROFILE_DIR" in */t3pilot-browser-profile) ;; *) echo "cleanup: unsafe profile path" >&2; exit 93 ;; esac
[ "$PROFILE_DIR" != "/t3pilot-browser-profile" ] || exit 93
mode="${1:-}"
STORES=( "Cookies" "Cookies-journal" "Network" "Local Storage" "Session Storage" "IndexedDB" \
  "Service Worker" "Login Data" "Login Data-journal" "Web Data" "Web Data-journal" "Sessions" \
  "Current Session" "Last Session" "Current Tabs" "Last Tabs" "Storage" "shared_proto_db" \
  "cookies.sqlite" "cookies.sqlite-wal" "webappsstore.sqlite" "storage" "sessionstore.jsonlz4" "sessionstore-backups" )
remaining() {
  local n=0 s
  for s in "${STORES[@]}"; do
    n=$(( n + $(find "$PROFILE_DIR" -name "$s" 2>/dev/null | wc -l) ))
  done
  echo "$n"
}
for lock in SingletonLock SingletonSocket lock .parentlock; do
  [ -e "$PROFILE_DIR/$lock" ] || [ -L "$PROFILE_DIR/$lock" ] && { echo "cleanup: browser still running on profile" >&2; exit 90; }
done
case "$mode" in
  session-end)
    [ -d "$PROFILE_DIR" ] || { echo "cleanup: no profile, nothing to clear"; exit 0; }
    for s in "${STORES[@]}"; do
      find "$PROFILE_DIR" -depth -name "$s" -exec rm -rf -- {} + 2>/dev/null
    done
    n=$(remaining)
    [ "$n" = 0 ] || { echo "cleanup: $n credential stores remain" >&2; exit 91; }
    echo "CL1 done: 0 cookie/storage/session stores remain in profile"
    ;;
  pilot-end)
    rm -rf -- "$PROFILE_DIR"
    [ -e "$PROFILE_DIR" ] && { echo "cleanup: profile still present" >&2; exit 92; }
    echo "CL2 done: profile directory absent"
    ;;
  *) echo "usage: $0 session-end|pilot-end" >&2; exit 2 ;;
esac
