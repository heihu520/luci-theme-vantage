include $(TOPDIR)/rules.mk
PKG_NAME:=athenawrt-vantage-tiles
PKG_VERSION:=1.0.0
PKG_RELEASE:=3
PKG_LICENSE:=GPL-3.0-or-later
PKGARCH:=all
include $(INCLUDE_DIR)/package.mk

define Package/athenawrt-vantage-tiles
  SECTION:=luci
  CATEGORY:=LuCI
  TITLE:=AthenaWrt Vantage dashboard providers
  DEPENDS:=+luci-app-vantage +python3-light +curl +jsonfilter +rpcd-mod-ucode
endef

define Build/Compile
endef

define Package/athenawrt-vantage-tiles/install
	$(INSTALL_DIR) $(1)
	$(CP) ./root/* $(1)/
endef

$(eval $(call BuildPackage,athenawrt-vantage-tiles))
