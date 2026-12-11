#!/bin/sh
/etc/init.d/haproxy-manager stop || exit 1
/etc/init.d/haproxy-manager disable
