# Runner IPv4 NAT on the ASUS RT-AC86U

The module offloads eligible established IPv4 TCP and UDP flows between
the LAN and the untagged WAN. The switch steers wired traffic through
port 5. On selected BCM4366c0 PCIe radios, Runner also processes Wi-Fi
RX and TX rings. Linux handles connection setup and packets that need
the host network stack. Traffic shaping on the host cannot see packets
forwarded entirely in hardware.

## Configuration

The service reads the `main` section of `/etc/config/runner_nat`.
The supplied configuration enables Runner, selects both radios, allows
64 flows, expires idle entries after 30 seconds and enables port 5 pause.

| `dhd_radio_mask` | Offloaded interfaces |
| --- | --- |
| `0` | Wired only |
| `1` | Wired and 2.4 GHz (PCIe0) |
| `2` | Wired and 5 GHz (PCIe1) |
| `3` | Wired and both radios |

The default is `3` even for a saved configuration without the option.
Use `0` to retain the wired-only setup. Set `enabled` to `0` to disable
Runner entirely. Setting `firewall.@defaults[0].flow_offloading=1` also
skips Runner. Commit configuration changes and reboot for them to take
effect. Runner supports one start per boot. Service stop leaves it running.

## Startup and checks

The device tree reserves 48 MiB of RAM and maps the Runner doorbell
window on PCIe0 and PCIe1. The kernel provides a built-in hook registry.
At S09 the service checks the configuration and firmware, loads the NAT
module and enables it. The normal S10 module loader then probes brcmfmac.
An invalid nonempty mask or an already loaded brcmfmac selects wired
NAT only. Radios without a provider use the normal host path.

After both APs have started, inspect the router over Ethernet.

```sh
dmesg | grep -E 'ac86u_runner_nat|brcmfmac'
iw dev
p=/sys/module/ac86u_runner_nat/parameters
cat "$p/stats"
cat "$p/flows"
```

With both radios selected, expect `running 1`, `ram_mode reserved`,
`dhd_radio_mask 0x3` and `dhd_attached 2`. Confirm that Runner started
before the two DHD attachments. During a transfer, match the client
socket to a row with `w0` or `w1`, a ring ID and increasing forward and
reverse counts. A wired flow uses a switch port number. The listing
is limited to one sysfs page. Check `dhd_tx_bad_cpl` and
`dhd_tx_disable_fail` for zero and watch `dhd_tx_ring_drops` during
downloads.

On the development image, one client switched from 2.4 GHz to 5 GHz
and back in a single boot. All 24 iperf3 data sockets matched live
hardware counters in both directions. The six five-second samples
showed 99.8–100% aggregate CPU idle. The test recorded 1,759 ring-full
drops and 3,820 completions for 3,822 host TX requests at shutdown.
When traffic subsides, compare `dhd_tx_xmit` with `dhd_tx_cpl` for a
persistent gap. Cold boot of the integrated package and sustained
simultaneous loads on both radios still need hardware validation.
