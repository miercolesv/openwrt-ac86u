include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=ac86u-runner-nat
PKG_RELEASE:=2
PKG_LICENSE:=GPL-2.0

include $(INCLUDE_DIR)/package.mk

define KernelPackage/ac86u-runner-nat
  SUBMENU:=Network Support
  TITLE:=RT-AC86U live IPv4 hardware NAT offload (Runner)
  DEPENDS:=@TARGET_bcm4908 +kmod-nf-conntrack +kmod-nf-nat +ac86u-runner-nat-firmware
  FILES:=$(PKG_BUILD_DIR)/ac86u_runner_nat.ko
endef

define KernelPackage/ac86u-runner-nat/description
  Live IPv4 TCP/UDP hardware NAT offload for the ASUS RT-AC86U using Starfighter 2
  CFP steering and Runner EMAC 1 (switch port 5, 2 Gbit/s) while Linux keeps port 8.
  Supports both PCIe Wi-Fi radios through brcmfmac. The runner-nat service
  starts it once per boot before Wi-Fi probe according to /etc/config/runner_nat.
endef

define KernelPackage/ac86u-runner-nat/conffiles
/etc/config/runner_nat
endef

define KernelPackage/ac86u-runner-nat/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/uci-defaults
	$(INSTALL_CONF) ./files/runner_nat.config $(1)/etc/config/runner_nat
	$(INSTALL_BIN) ./files/runner-nat.init $(1)/etc/init.d/runner-nat
	$(INSTALL_DATA) ./files/90-flow-offloading $(1)/etc/uci-defaults/90-flow-offloading
endef

define Package/ac86u-runner-nat-firmware
  SECTION:=firmware
  CATEGORY:=Firmware
  TITLE:=ASUS RT-AC86U Runner microcode and start state
  DEPENDS:=@TARGET_bcm4908
endef

define Package/ac86u-runner-nat-firmware/description
  Broadcom Runner microcode blobs (fw_A..fw_D.bin) and initial SRAM state (state.bin)
  loaded by ac86u_runner_nat.ko from /lib/firmware/ac86u-runner/.
endef

define Build/Compile
	+$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

define Package/ac86u-runner-nat-firmware/install
	$(INSTALL_DIR) $(1)/lib/firmware/ac86u-runner
	$(INSTALL_DATA) ./firmware/fw_A.bin $(1)/lib/firmware/ac86u-runner/fw_A.bin
	$(INSTALL_DATA) ./firmware/fw_B.bin $(1)/lib/firmware/ac86u-runner/fw_B.bin
	$(INSTALL_DATA) ./firmware/fw_C.bin $(1)/lib/firmware/ac86u-runner/fw_C.bin
	$(INSTALL_DATA) ./firmware/fw_D.bin $(1)/lib/firmware/ac86u-runner/fw_D.bin
	$(INSTALL_DATA) ./firmware/state.bin $(1)/lib/firmware/ac86u-runner/state.bin
endef

$(eval $(call KernelPackage,ac86u-runner-nat))
$(eval $(call BuildPackage,ac86u-runner-nat-firmware))
