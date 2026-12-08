include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-h3c-acme
PKG_VERSION:=20261208
PKG_RELEASE:=7
PKG_LICENSE:=GPL-3.0-only
LUCI_TITLE:=H3C ACME certificate deployment manager
LUCI_DEPENDS:=+luci-app-acme +acme-acmesh +acme-acmesh-dnsapi +python3-light +python3-codecs +python3-paramiko +python3-cryptography +python3-six +openssl-util
LUCI_PKGARCH:=all

define Package/luci-app-h3c-acme/conffiles
/etc/h3c-acme/routers.json
endef

define Package/luci-app-h3c-acme/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT:-}" ] && exit 0
/usr/libexec/unit-h3c-setup.sh
endef

include $(TOPDIR)/feeds/luci/luci.mk
