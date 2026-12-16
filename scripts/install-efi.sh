#!/bin/bash
# Copy the freshly built itlmt7925 / itlmt7925Native into the OpenCore EFI (old copies go to Kexts-backup).
set -e
cd "$(dirname "$0")/.."
sudo diskutil mount "${EFI_DISK:-disk0s1}" >/dev/null
OC=/Volumes/EFI/EFI/OC; TS=$(date +%Y%m%d-%H%M%S)
mkdir -p "$OC/Kexts-backup"
for k in itlmt7925 itlmt7925Native; do
    [ -d "$OC/Kexts/$k.kext" ] && mv "$OC/Kexts/$k.kext" "$OC/Kexts-backup/$k.kext.$TS"
    cp -R "build/$k.kext" "$OC/Kexts/"
    cmp "build/$k.kext/Contents/MacOS/$k" "$OC/Kexts/$k.kext/Contents/MacOS/$k" && echo "installed $k"
done
