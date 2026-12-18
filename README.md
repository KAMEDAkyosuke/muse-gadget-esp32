# muse-gadget-esp32

Bare-metal Rust firmware (esp-hal, esp-radio, embassy; no ESP-IDF) for an ESP32-S3 acting as a Muse gadget. One Cargo package builds two firmwares, one for each step; flash the one you need:

| Binary | What it does |
|---|---|
| `pair` | Muse Link setup on the ESP32 alone: it advertises, runs the pairing, joins the Wi-Fi the app picks and checks the device token. It keeps nothing, and hands the pairing record to the Mac over USB once. |
| `chat` | Posts a chat message to Muse from the ESP32 itself: it looks up the VM with the device token, then talks to it over Wi-Fi, TLS, WebSocket and Noise. |

Tested on an ESP32-S3 with 8 MB flash and no PSRAM, on `/dev/cu.usbmodem1101` (built-in USB Serial/JTAG).

```
Pairing:  Muse app ──BLE──▶ ESP32 (pair) ── Wi-Fi: fetch_vms ── USB: pairing record ──▶ Mac (tools/esp32_pair.sh) ──▶ FILE
Chat:     Mac (tools/esp32_chat.sh) ──USB: Wi-Fi + device token──▶ ESP32 (chat)
            ESP32 ── HTTPS GET https://api.muse.ai/fetch_vms ──▶ VM id + VM token
            ESP32 ── wss://hatch.metaaivm.com/v1/noise?vm_id=… ── Noise_XX_25519_AESGCM_SHA256
                       ├─ POST /api/gadget/control   link.register
                       └─ POST /chat/stream          {"message", "output_modality": "text", "device_id"}
```

## Why an ESP32, not the Mac's Bluetooth

A Mac can't register itself as a Muse gadget over its own Bluetooth (CoreBluetooth), so this project uses an ESP32 for the BLE side.

What happened when a Mac advertised as the gadget (tested December 2026: iPhone, Muse app, protocol v5, "Allow community devices" on):

- The app found the Mac and connected. It read `get_device_info` once, then showed "firmware update required" and disconnected before pairing started.
- Changing `version` / `firmware_version`, `pairing_policy` (`confirm_app` and `confirm_press`) and `wifi` (`optional`, `none`) in `device_info` didn't help.
- What macOS doesn't let an app control: the advertisement can't carry the manufacturer data the official firmware sends (`FF FF <flags>`). The name can't go in the scan response. The OS also exposes its own GAP name and GATT services, such as Device Information.

With the same protocol code, the ESP32 sends the advertisement the official firmware does, and the app pairs it.

This is already reported to the official SDK, and is still open:

- [muse-gadget-sdk#754](https://github.com/facebookincubator/muse-gadget-sdk/issues/754): on macOS over CoreBluetooth, the iOS app asks for `device_info`, then reports a required firmware update and disconnects. This is the same symptom as above.

Related reports about the app not discovering non-official hosts:

- [#387](https://github.com/facebookincubator/muse-gadget-sdk/issues/387): native Windows. The advertisement starts, but the app never discovers the device.
- [#99](https://github.com/facebookincubator/muse-gadget-sdk/issues/99): an iPhone's Muse app doesn't discover a community board that nRF Connect sees.

## Build

You need an Apple `container` image (`esp-rust`) with the `esp` Rust toolchain for Xtensa (`espup install --targets esp32s3`) and `espflash`. Then:

```sh
container system start
./build.sh                 # both; or BINS=pair ./build.sh
```

This writes flashable merged images to `target/pair.bin` and `target/chat.bin`. Inside such an environment, `cargo pair` and `cargo chat` (aliases in `.cargo/config.toml`) build one binary each. Each binary needs its feature. `ble` turns on esp-radio's BLE and TrouBLE. `net` turns on Wi-Fi, embassy-net and Mbed TLS. `chat` uses `net`, and `pair` uses both with esp-radio's BLE/Wi-Fi coexistence.

## Flash

The container can't reach USB, so flash from the Mac with [espflash](https://github.com/esp-rs/espflash), installed into the project with the Mac's cargo:

```sh
cargo install espflash --locked --root .tools    # once
./flash.sh pair /dev/cu.usbmodem1101              # or: ./flash.sh chat …
```

`flash.sh` writes `target/<firmware>.bin` at 0x0 with `--before usb-reset --after watchdog-reset`. A plain DTR/RTS reset can leave this board in ROM download mode (`boot:0x20`), and then the firmware never starts.

## pair

```sh
./flash.sh pair
tools/esp32_pair.sh --out ~/muse/pairing.json --sdk-token - < ~/muse/sdk_token
```

At boot the ESP32 advertises as `MuseGadgetXXXXXX`. Its node id is `gadget-xxxxxx`: both come from the chip's MAC address (made locally administered), so they stay the same across resets without anything stored. In the Muse app, turn on "Allow community devices", then add "Muse Gadget". The ESP32 then does everything itself:

1. Pairing protocol v5, community mode, `confirm_app`: P-256 ECDH, HKDF-SHA256 and AES-256-GCM records. This follows the SDK's `pairing.py` and was checked against the SDK's test vectors (`link_pairing_v5.json`, `community_app_v5`).
2. `wifi_scan` scans for real networks, and `provision_v2` joins the Wi-Fi the app sends (BLE stays connected meanwhile).
3. It checks the device token with `fetch_vms`, then answers `auth_ok`.

The ESP32 keeps nothing: no NVS, and a reset forgets it. On success it sends the pairing record over USB once (`@MG PAIRED`). `tools/esp32_pair.sh` writes it to the file given with `--out`, with mode 0600, refusing to overwrite unless `--force`. The record has the same fields as the official SDK's `pairing.json`. It holds the device tokens, so keep it private. The Wi-Fi password is not in it.

**An SDK token is required.** Issue one (`mgst_…`) at https://gadgets.muse.ai/settings/sdk-tokens. The ESP32 hands it to the app with `pairing_confirmed`, as the SDK does; without it, the app disconnects right after that. Give `--sdk-token -` to type it or pipe it from a file, so it stays out of `ps` and the shell history. It is kept in RAM only. Other options: `--timeout`, `--port` and `-v`.

Community pairing keeps the setup secrets from passive eavesdroppers, but it does not authenticate the phone's key, so it does not stop an active man-in-the-middle (as in the SDK).

### USB line protocol

| Direction | Line | Meaning |
|---|---|---|
| Mac → ESP32 | `@MG PING` | Answered with `@MG PONG 4 <ble name> <node id>` |
| | `@MG SDK_TOKEN <token b64 \| ->` | SDK token for `pairing_confirmed` (RAM only); `-` clears it → `@MG SDK_TOKEN_OK <0\|1>` |
| ESP32 → Mac | `@MG HELLO 4` / `@MG READY <ble name> <node id>` | Booted / advertising |
| | `@MG CONN` / `@MG DISC <reason>` | Phone connected / disconnected |
| | `@MG STEP <what>` | Progress: `hello`, `confirmed`, `wifi_scan`, `wifi_connecting <ssid>`, `wifi_connected <ip>`, `auth_ok`, … |
| | `@MG PAIRED <record json b64>` | Setup done: the pairing record |
| | `@MG ERR <text>` | Error |

## chat

```sh
./flash.sh chat
tools/esp32_chat.sh -v --ssid MyWiFi --password - --pairing ~/muse/pairing.json "Hello from the ESP32"
```

`tools/esp32_chat.sh` is plain bash (macOS `/bin/bash` 3.2 works) and takes everything from its arguments:

| Option | Value |
|---|---|
| `--ssid`, `--password` | Wi-Fi (2.4 GHz); `--password ""` for an open network |
| `--pairing` | A pairing record (from `tools/esp32_pair.sh`). The script takes the token, node id, API URL and Noise host from it, reading the JSON with `plutil` on macOS, else `jq`. |
| `--token`, `--node-id` | Or give the device token (`access_token`) and node id directly; they override `--pairing` |
| `--api`, `--noise-host` | Optional; the pairing's `api_url_v2` and `noise_host` (default: the firmware's) |
| `--port` | Default `/dev/cu.usbmodem1101` |
| `-v` | Show the ESP32's log lines |

Give `-` for `--token` or `--password` to type it without echo (or pipe it on stdin), so it stays out of `ps` and the shell history.

For testing, the device token is handed over USB and **kept in RAM only**: nothing is written to flash, and a reset forgets it. A standalone gadget would keep it in NVS instead. The firmware wipes the Wi-Fi password, the device token and the VM token from memory once it is done with them. They are never logged.

The API base and the Noise host must be on the SDK's allowlist (`api.muse.ai`, `hatch-api.meta.ai`; `hatch.metaaivm.com`). Anything else falls back to the default.

### USB line protocol

| Direction | Line | Meaning |
|---|---|---|
| Mac → ESP32 | `@MG PING` | Answered with `@MG PONG 3` |
| | `@MG WIFI <ssid b64> <password b64>` | Join Wi-Fi → `@MG WIFI_OK <ip>` |
| | `@MG TOKEN <device token b64> <node id> [<api url> [<noise host>]]` | The pairing's token (RAM only) → `@MG TOKEN_OK <node id>`. `-` means the default. |
| | `@MG CHAT <message b64>` | `fetch_vms`, connect, register, post → `@MG VM <vm id>`, `@MG REGISTERED <node id>`, `@MG RESULT <status> <body b64>` |
| ESP32 → Mac | `@MG HELLO 3` / `@MG ERR <text>` | Booted / error |

### TLS

Mbed TLS (mbedtls-rs, software crypto) checks the chain against `certs/ca-roots.pem` (DigiCert Global Root G2 signs both hosts today) and checks the host name. It does not check certificate dates: the board has no clock, and the prebuilt Mbed TLS has no time support.

## Code

| Path | What |
|---|---|
| `src/line.rs` | `@MG` line I/O over USB Serial/JTAG and the USB logger (shared) |
| `src/gatt.rs` | Setup GATT service and advertisement (`ble`) |
| `src/net.rs`, `src/vm.rs` | Wi-Fi join, TCP/TLS, `fetch_vms` (`net`) |
| `src/bin/pair/main.rs` | BLE + Wi-Fi setup controller (`ble_setup.py`'s commands) |
| `src/bin/pair/protocol.rs` | Pairing v5 crypto and state, BLE chunk framing |
| `tools/esp32_pair.sh` | Mac driver for `pair` |
| `src/bin/chat/main.rs` | USB commands, Wi-Fi, TLS, `link.register`, `POST /chat/stream` |
| `src/bin/chat/noise.rs` | Noise XX initiator, `NoiseTransportFrame` chunking, `ServiceRequest`/`ServiceFrame` protobuf |
| `src/bin/chat/ws.rs` | Minimal WebSocket client |
| `tools/esp32_chat.sh` | Mac driver for `chat` |

`noise.rs` was checked against the SDK's Python `NoiseXXResponder` and transport.

## License

Apache License 2.0 (see [LICENSE](LICENSE)). The Noise, envelope and VM lookup code, and the pairing protocol and BLE setup in `src/bin/pair/`, port [muse-gadget-sdk](https://github.com/facebookincubator/muse-gadget-sdk)'s `linux/src/musegadget/` (commit 093f530), © Meta Platforms, Inc. and affiliates, under the Apache License 2.0.
