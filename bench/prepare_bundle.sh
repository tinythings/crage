#!/bin/sh
# prepare_bundle.sh — write a small, reproducible OCI bundle for the CRAGE
# performance harness (T023).
#
# The bundle is intentionally minimal and identical across runs:
#   <dest>/rootfs/busybox      static busybox (the payload)
#   <dest>/rootfs/bin/true     symlink -> /busybox (so `/bin/true` resolves)
#   <dest>/config.json         OCI config: user+mount namespaces, terminal=false
#
# It uses only a user + mount namespace so it is runnable as an unprivileged
# user (matching how CRAGE is otherwise tested here). No cgroup config is set.
#
# Usage:
#   sh prepare_bundle.sh DEST [BUSYBOX]
#
# Environment:
#   BUSYBOX   path to a static busybox (default: /bin/busybox)

set -eu

DEST="${1:?usage: prepare_bundle.sh DEST [BUSYBOX]}"
BUSYBOX="${2:-${BUSYBOX:-/bin/busybox}}"

case "$DEST" in
  /|.|..|"") echo "prepare_bundle.sh: refusing unsafe DEST '$DEST'" >&2; exit 1 ;;
esac

if [ ! -x "$BUSYBOX" ]; then
  echo "prepare_bundle.sh: no static busybox at '$BUSYBOX'" >&2
  exit 1
fi

rootfs="$DEST/rootfs"
rm -rf "$DEST"
mkdir -p "$rootfs/bin"

cp "$BUSYBOX" "$rootfs/busybox"
ln -s /busybox "$rootfs/bin/true"

cat > "$DEST/config.json" <<'JSON'
{
  "ociVersion": "1.0.0",
  "process": {
    "terminal": false,
    "user": { "uid": 0, "gid": 0 },
    "args": ["/busybox", "true"],
    "env": ["PATH=/bin:/busybox"],
    "cwd": "/",
    "noNewPrivileges": false
  },
  "root": { "path": "rootfs", "readonly": false },
  "mounts": [],
  "linux": {
    "namespaces": [ { "type": "user" }, { "type": "mount" } ]
  }
}
JSON

echo "$DEST"
