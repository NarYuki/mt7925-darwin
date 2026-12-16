# mt7925-darwin

macOS (Hackintosh, x86_64) driver for the MediaTek MT7925 Wi-Fi 7 card, as a native IO80211 Wi-Fi interface: the
macOS Wi-Fi menu, scanning and joining work as with an Apple card.

- 2.4, 5 and 6 GHz; 20 to 160 MHz; HE (802.11ax), 2x2
- WPA2-PSK and WPA3-SAE (hash-to-element), PMF (802.11w) with IGTK
- Block Ack (256-frame window) with A-MSDU in A-MPDU
- Country code from the AP / macOS, no dummy regulatory domain

Tested on macOS 26 (25G332) with a 6 GHz 160 MHz WPA3 AP.

## Build

Needs the Xcode command line tools. MacKernelSDK is cloned into `build/` on first use.

    scripts/build.sh

Produces `build/itlmt7925.kext` (core: chip, firmware, 802.11) and `build/itlmt7925Native.kext` (IO80211 front end).

## Install (OpenCore)

Add both kexts to `config.plist` (`Kernel > Add`, `itlmt7925` first) and these boot-args:

    itlmt_native=1 itlmt_native_if=1 itlmt_native_dp=1 itlmt_fast=6

`scripts/install-efi.sh` copies a fresh build into a mounted EFI (`EFI_DISK`, default `disk0s1`).

## Runtime controls

`tools/itlctl.c` (build: `cc -o itlctl tools/itlctl.c -framework IOKit -framework CoreFoundation`), run with sudo:
`itl_amsdu=0|1`, `itl_reo=<ms>`, `itl_no160=1`, `itl_lvl=<n>`.

## Tests

Host tests for the protocol code, e.g.

    c++ -std=c++17 -I kexts/itlmt7925 test/ba_test.cpp kexts/itlmt7925/itl_ba.cpp -o ba_test && ./ba_test

## License

Clear BSD License, see [LICENSE](LICENSE). Firmware and third-party material: [NOTICE.md](NOTICE.md).
