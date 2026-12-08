#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
/usr/libexec/unit-h3c-setup.sh
