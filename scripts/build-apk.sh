#!/bin/sh
# Run on Linux/OpenWrt with Python3 and an apk mkpkg capable builder.
set -eu
REPO="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
: "${APK_BUILDER:=apk}"
: "${SIGNING_KEY:?Set SIGNING_KEY to a private EC P-256 signing key outside this repository}"
: "${BUILD_DIR:=$(mktemp -d /tmp/openwrt-software-build.XXXXXX)}"
: "${OUTPUT_DIR:=$REPO/dist}"
python3 "$REPO/scripts/prepare-build.py" "$BUILD_DIR/roots"
mkdir -p "$OUTPUT_DIR"
for name in luci-app-socat luci-i18n-socat-zh-cn luci-app-h3c-acme luci-app-haproxy-manager; do
 case "$name" in
  luci-app-socat) version=20260322-r1; depends='luci-base socat'; origin=luci-app-socat;;
  luci-i18n-socat-zh-cn) version=20260322-r1; depends='luci-app-socat=20260322-r1'; origin=luci-app-socat;;
  luci-app-h3c-acme) version=20261211-r2; depends='luci-base luci-app-acme acme-acmesh acme-acmesh-dnsapi python3-light python3-codecs python3-paramiko python3-cryptography python3-six openssl-util'; origin=luci-app-h3c-acme;;
  luci-app-haproxy-manager) version=20261211-r2; depends='luci-base haproxy python3-light python3-codecs openssl-util ca-bundle'; origin=luci-app-haproxy-manager;;
 esac
 set -- "$APK_BUILDER" mkpkg --compat 3.0.0_pre1 --sign-key "$SIGNING_KEY" \
  --info "name:$name" --info "version:$version" --info arch:noarch \
  --info "description:$name local source build" --info license:GPL-3.0-only \
  --info "origin:$origin" --info url:https://github.com/sck03/openwrt-Software \
  --info "depends:$depends" --files "$BUILD_DIR/roots/$name" --output "$OUTPUT_DIR/$name-$version.apk"
 if [ "$name" = luci-app-h3c-acme ]; then
  set -- "$@" --script "post-install:$REPO/scripts/h3c-post-install.sh" --script "post-upgrade:$REPO/scripts/h3c-post-install.sh" --script "pre-deinstall:$REPO/scripts/h3c-pre-deinstall.sh"
 elif [ "$name" = luci-app-haproxy-manager ]; then
  set -- "$@" --script "post-install:$REPO/scripts/haproxy-post-install.sh" --script "post-upgrade:$REPO/scripts/haproxy-post-install.sh" --script "pre-deinstall:$REPO/scripts/haproxy-pre-deinstall.sh"
 elif [ "$name" = luci-app-socat ]; then
  set -- "$@" --script "post-install:$REPO/scripts/socat-post-install.sh" --script "pre-deinstall:$REPO/scripts/socat-pre-deinstall.sh"
 fi
 "$@"
done
cd "$OUTPUT_DIR"
sha256sum ./*.apk > SHA256SUMS
printf '%s\n' "Artifacts are in $OUTPUT_DIR. Keep the signing private key outside Git."
