#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
/etc/init.d/luci_socat enable
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.json
