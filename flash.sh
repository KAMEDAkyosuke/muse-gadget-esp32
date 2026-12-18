#!/bin/sh
# Flashes one firmware image built by build.sh, with espflash installed in .tools:
#   cargo install espflash --locked --root .tools
#   ./flash.sh pair-esp32 [PORT]   # or pair-linux, chat; PORT defaults to /dev/cu.usbmodem1101
set -eu
cd "$(dirname "$0")"
bin=${1:?usage: flash.sh pair-linux|pair-esp32|chat [PORT]}
port=${2:-/dev/cu.usbmodem1101}
case "$bin" in pair-linux|pair-esp32|chat) ;; *) echo "unknown firmware: $bin (pair-linux, pair-esp32 or chat)" >&2; exit 2 ;; esac
[ -x .tools/bin/espflash ] || { echo "no .tools/bin/espflash: run cargo install espflash --locked --root .tools" >&2; exit 1; }
[ -f "target/$bin.bin" ] || { echo "no target/$bin.bin: run ./build.sh first" >&2; exit 1; }
# usb-reset / watchdog-reset: the ESP32-S3's USB Serial/JTAG; a plain DTR reset can leave the chip
# in ROM download mode.
exec .tools/bin/espflash write-bin --chip esp32s3 --port "$port" --before usb-reset --after watchdog-reset \
  --non-interactive 0x0 "target/$bin.bin"
