#!/bin/sh
# Builds the firmwares in the `esp-rust` container image and writes flashable merged images:
#   target/pair-linux.bin, target/pair-esp32.bin, target/chat.bin
set -eu
cd "$(dirname "$0")"
mkdir -p target/cargo-registry
container run --rm -m 6G -c 6 -e BINS="${BINS:-pair-linux pair-esp32 chat}" -v "$PWD":/project -v "$PWD/target/cargo-registry":/usr/local/cargo/registry \
  -w /project esp-rust bash -c '
    set -e; . /root/export-esp.sh
    for bin in $BINS; do
      cargo build --release --bin "$bin" --features "$bin"
      espflash save-image --chip esp32s3 --merge --flash-size 8mb \
        "target/xtensa-esp32s3-none-elf/release/$bin" "target/$bin.bin"
    done'
