#!/bin/sh
# Called under the native hook's per-order lock; no resident service.
set -eu
case "${ACME_TARGET:-}" in
 '' ) ;;
 *[!a-z0-9_-]*|[!a-z]* ) echo 'Unsupported H3C ACME target' >&2; exit 1 ;;
 esac
if [ -n "${ACME_TARGET:-}" ]; then
 if [ "${#ACME_TARGET}" -gt 8 ]; then echo 'Unsupported H3C ACME target' >&2; exit 1; fi
  umask 077
  runtime="/tmp/h3c-acme/acme/$ACME_TARGET"
  mkdir -p "$runtime"
  chmod 700 /tmp/h3c-acme /tmp/h3c-acme/acme "$runtime"
  export LOG_FILE="$runtime/last.log" LOG_LEVEL=1
  export HTTP_HEADER="$runtime/http.header" LE_TEMP_DIR="$runtime/tmp"
  mkdir -p "$LE_TEMP_DIR"
  : > "$LOG_FILE"
fi
exec /usr/lib/acme/client/acme.sh "$@"
