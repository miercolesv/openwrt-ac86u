# Runner Hardware Flow Offloading on the ASUS RT-AC86U

`ac86u_runner_nat` integrates the Broadcom BCM4906 Runner packet engine
with OpenWrt's standard `firewall4` / `nftables` hardware flowtable
offload (`TC_SETUP_FT`). It offloads eligible established IPv4 TCP and
UDP flows between wired LAN ports (`lan1`–`lan4`), both BCM4366c0 PCIe
Wi-Fi radios (2.4 GHz and 5 GHz), and the untagged WAN port (`wan`).

## Enabling Hardware Offloading

Enable **Software flow offloading** and **Hardware flow offloading** in
LuCI (**Network → Firewall → Routing/NAT Offloading**) or via UCI:

```sh
uci set firewall.@defaults[0].flow_offloading=1
uci set firewall.@defaults[0].flow_offloading_hw=1
uci commit firewall
/etc/init.d/firewall reload
```

Toggling hardware flow offloading in Firewall settings takes effect
immediately without rebooting:
- **Off** (`flow_offloading=0`): all traffic stays on Linux CPU (SQM/QoS sees every packet).
- **Software only** (`flow_offloading=1`, `flow_offloading_hw=0`): Linux software flowtable handles flows; Runner stays idle.
- **Hardware** (`flow_offloading=1`, `flow_offloading_hw=1`): `firewall4` binds `flowtable ft` (`flags offload`) to Runner via `bcm4908_enet`, offloading eligible wired and Wi-Fi IPv4 flows in hardware and reporting hardware packet/byte counters back to conntrack (`[HW_OFFLOAD]`).

## Runner Backend Configuration (`/etc/config/runner_nat`)

At `S09` (before `S10boot` probes `brcmfmac`), `/etc/init.d/runner-nat`
starts the Runner backend and registers the DHD and `TC_SETUP_FT` hooks.

| `dhd_radio_mask` | Wi-Fi radios attached to Runner DHD |
| --- | --- |
| `0` | Wired only |
| `1` | Wired and 2.4 GHz (PCIe0) |
| `2` | Wired and 5 GHz (PCIe1) |
| `3` | Wired and both radios (default) |

Changing `/etc/config/runner_nat` requires a reboot (`enabled=0` disables
Runner completely). Each radio's low-memory ring pool holds up to 17
active TX flow rings alongside the fixed common rings.

## Verification

```sh
dmesg | grep -E 'ac86u_runner_nat|brcmfmac'
nft list flowtables
p=/sys/module/ac86u_runner_nat/parameters
cat "$p/stats"
cat "$p/flows"
```

When hardware offloading is enabled in Firewall settings, expect
`running 1`, `ft_bound 1`, `ram_mode reserved`, `dhd_radio_mask 0x3`,
`dhd_attached 2`, `dhd_tx_bad_cpl 0`, `dhd_tx_disable_fail 0`, and
`dhd_tx_xmit == dhd_tx_cpl + dhd_tx_reclaimed` once traffic settles.
