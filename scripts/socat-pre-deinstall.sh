#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
[ "$(uci -q get luci_socat.global.enable)" = 1 ] && /etc/init.d/luci_socat stop
/etc/init.d/luci_socat disable
