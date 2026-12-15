#!/bin/sh
# Drop to uid 10001 when it can write the audit and state directories; otherwise say so and keep running as root.
set -eu
if [ "$(id -u)" = 0 ]; then
  as_nexus="setpriv --reuid=10001 --regid=10001 --clear-groups"
  # shellcheck disable=SC2016  (the quoted script runs in the child shell)
  if $as_nexus sh -c 'for d in /audit /var/lib/nexus; do [ -w "$d" ] || exit 1; done
    for f in /audit/* /audit/.[!.]*; do [ ! -e "$f" ] || [ -w "$f" ] || exit 1; done' 2>/dev/null; then
    exec $as_nexus "$@"
  fi
  echo "nexus: uid 10001 cannot write /audit or /var/lib/nexus (a host bind mount owned by root?)." >&2
  echo "nexus: staying root so the audit log keeps working; chown the directory to 10001 to drop privileges." >&2
fi
exec "$@"
