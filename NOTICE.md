# Third-party material

Derived from [thanhnndev/mt7925-macos](https://github.com/thanhnndev/mt7925-macos) (Copyright (c) 2026 thanhnndev and
contributors), Wi-Fi driver only. Everything here is under the [Clear BSD License](LICENSE) except the items below.

| Item | Where | Origin | License |
|---|---|---|---|
| MT7925 hardware layer (register map, WFDMA ring setup, MCU/UNI command framing, firmware download, TXD/RXD layouts, STA_REC/BSS_INFO TLVs) | `kexts/itlmt7925/itlmt7925_m1.cpp`, `_m2.cpp`, `_m3.cpp`, `mt7925_regs.h` | Re-implemented from the Linux `mt76` driver (`mt7925`, `mt76_connac_mcu.c`, `mt792x_*.c`), Copyright (C) 2020, 2023 MediaTek Inc. | BSD-3-Clause-Clear |
| MT7925 Wi-Fi firmware | `fw/`, embedded into `itlmt7925.kext` | `linux-firmware`, `mediatek/mt7925/` (versions and SHA-256 in `fw/README.md`) | MediaTek firmware license, `fw/LICENCE.mediatek`. **Not under the Clear BSD License.** |
| IO80211 / Skywalk class layouts | `kexts/itlmt7925/io80211/`, `kexts/itlmt7925Native/*_min.h` | Derived by read-only inspection of Apple's macOS kernel collections | facts about interfaces, no Apple code included |

No code from `itlwm`, `AirportItlwm`, OWL or OpenDrop (GPL) is included.
