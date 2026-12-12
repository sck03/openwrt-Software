include $(TOPDIR)/rules.mk
PKG_NAME:=luci-app-haproxy-manager
PKG_VERSION:=20261212
PKG_RELEASE:=2
PKG_LICENSE:=GPL-3.0-only
LUCI_TITLE:=HAProxy HTTP HTTPS and TCP proxy manager
LUCI_DEPENDS:=+luci-base +haproxy +python3-light +python3-codecs +openssl-util +ca-bundle
LUCI_PKGARCH:=all

define Package/luci-app-haproxy-manager/conffiles
/etc/haproxy-manager/settings.json
endef

define Package/luci-app-haproxy-manager/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT:-}" ] && exit 0
/usr/libexec/haproxy-manager-setup
endef
include $(TOPDIR)/feeds/luci/luci.mk
