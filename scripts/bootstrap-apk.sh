#!/bin/sh
# Build a pinned apk-tools release on a Linux CI runner, not on the router.
set -eu
: "${1:?Usage: bootstrap-apk.sh NEW_BUILD_DIRECTORY}"
dest=$1
[ ! -e "$dest" ] || { echo 'Builder directory must be new' >&2; exit 1; }
mkdir -p "$dest/source"
url=https://gitlab.alpinelinux.org/alpine/apk-tools/-/archive/v3.0.11/apk-tools-v3.0.11.tar.gz
curl --fail --location --retry 3 --connect-timeout 20 --max-time 180 "$url" -o "$dest/source.tar.gz"
printf '%s  %s\n' 6098fed5888a392bf5337a728a78ce1707a28cf9ec2650f078e29f21e9bc926f "$dest/source.tar.gz" | sha256sum -c -
tar -xzf "$dest/source.tar.gz" -C "$dest/source" --strip-components=1
meson setup "$dest/build" "$dest/source" --default-library=static \
 -Ddocs=disabled -Dhelp=disabled -Dtests=disabled -Dlua=disabled -Dpython=disabled -Dzstd=enabled
meson compile -C "$dest/build" -j 2
cp "$dest/build/src/apk" "$dest/apk"
"$dest/apk" --version
