#!/bin/sh
set -eu
/usr/libexec/haproxy-manager-setup
/etc/init.d/rpcd reload
rm -f /tmp/luci-indexcache
rm -rf /tmp/luci-modulecache
