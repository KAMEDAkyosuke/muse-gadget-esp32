# muse-gadget-esp32

Bare-metal Rust firmware (esp-hal, esp-radio, embassy; no ESP-IDF) for an ESP32-S3 acting as a Muse gadget. One Cargo package builds two firmwares, one for each step; flash the one you need:

| Binary | What it does |
|---|---|
| `pair` | Muse Link setup on the ESP32 alone: it advertises, runs the pairing, joins the Wi-Fi the app picks and checks the device token. It keeps nothing, and hands the pairing record to the Mac over USB once. |
| `chat` | Posts a chat message to Muse from the ESP32 itself: it looks up the VM with the device token, then talks to it over Wi-Fi, TLS, WebSocket and Noise. When the access token is refused, it refreshes the token pair as the SDK's ESP32 firmware does, and hands the new pair back to the Mac. |

Tested on an ESP32-S3 with 8 MB flash and no PSRAM, on `/dev/cu.usbmodem1101` (built-in USB Serial/JTAG).

```
Pairing:  Muse app ──BLE──▶ ESP32 (pair) ── Wi-Fi: fetch_vms ── USB: pairing record ──▶ Mac (tools/esp32_pair.sh) ──▶ FILE
Chat:     Mac (tools/esp32_chat.sh) ──USB: Wi-Fi + device tokens──▶ ESP32 (chat)
            ESP32 ── HTTPS GET https://api.muse.ai/fetch_vms ──▶ VM id + VM token
              on 401/403: POST /device_token/refresh ──▶ new pair ──USB──▶ Mac ──▶ FILE, then fetch_vms again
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
| `--pairing` | A pairing record (from `tools/esp32_pair.sh`). The script takes the tokens, node id, API URL and Noise host from it, reading the JSON with `plutil` on macOS, else `jq`. When the ESP32 refreshes the tokens, the script writes the new pair back into this file (see below). |
| `--token`, `--node-id` | Or give the access token and node id directly; they override `--pairing`. The refresh token is not sent then, so a refused access token is final. |
| `--api`, `--noise-host` | Optional; the pairing's `api_url_v2` and `noise_host` (default: the firmware's) |
| `--port` | Default `/dev/cu.usbmodem1101` |
| `-v` | Show the ESP32's log lines |

Give `-` for `--token` or `--password` to type it without echo (or pipe it on stdin), so it stays out of `ps` and the shell history.

For testing, the device tokens are handed over USB and **kept in RAM only**: nothing is written to flash, and a reset forgets them. The pairing record on the Mac is where they live. A standalone gadget would keep them in NVS instead, as the SDK's ESP32 firmware does. The firmware wipes the Wi-Fi password, the device tokens and the VM token from memory once it is done with them. They are never logged.

The API base and the Noise host must be on the SDK's allowlist (`api.muse.ai`, `hatch-api.meta.ai`; `hatch.metaaivm.com`). Anything else falls back to the default.

### Device token refresh

The request is the same in the SDK's Linux and ESP32 versions: `POST <api>/device_token/refresh` with `Authorization: Bearer hatch_refresh:<raw refresh token>` (the part after the last `:`) and the body `{"device_id":"<node id>"}`. The access token is never sent: the SDK notes that this leg mints a pair that every endpoint then rejects. Each refresh rotates **both** tokens, and the server accepts only the latest refresh token or the one before it.

The two versions differ in when they refresh, because they assume different lifetimes for the access token:

| | Linux (`linux/src/musegadget/service.py`) | ESP32 (`esp32/main/app.c`, `vm_api.c`) |
|---|---|---|
| Access token lifetime assumed | About 4 hours | 365 days, "the API service advertises" (`Kconfig.projbuild`) |
| Refresh ahead of time | 3 hours after the pair was saved (OS clock) | Every 30 days of uptime, as a safety net |
| Refresh when fetch_vms refuses | On 401 | On 401 or 403 |
| Refresh tries | One, 15 s | One. Sent again (up to 4 tries, with backoff) only when the server certainly didn't use it: not sent whole, 408, 429 or 503 (`vm_api.c`, `once`). `fetch_vms` itself gets up to 4 tries |
| After a refresh with no usable answer | Doesn't send that refresh token again for 300 s | Keeps the pair; the next refresh waits out a backoff, so that a second lost answer doesn't leave the stored refresh token two behind (`app.c`) |

Neither checks the lifetime it assumes, and the SDK's own comments disagree: one (`app.c`) says the 365 days belong to the refresh token and `expires_in` (14400 s) to the access token. In a test on 2026-12-18 a refresh returned `expires_in` 86400 (24 hours). The tokens are opaque (not JWTs), so they don't tell. How long a gadget can go unused before it has to pair again depends on the refresh token's lifetime, which is not known for sure.

This firmware follows the ESP32 version:

- It refreshes only when `fetch_vms` refuses the access token with **401 or 403**, then retries `fetch_vms` once. A second refusal is reported as an error. It works whatever the access token's real lifetime is; only how often a refresh happens changes.
- The ESP32 sends the new pair to the Mac at once (`@MG TOKENS`), before it uses it. `tools/esp32_chat.sh` writes the pair into the `--pairing` file: it writes a copy with the same mode, then renames it over the original. If the save fails, the script stops. The file then still holds the previous refresh token, which the server accepts once more.
- The pairing record also gets `access_expires_at`: the server's `Date` header plus `expires_in`, in unix seconds. The board has no clock, so the ESP32 computes this from the server's time, as the SDK does. It is only a note: nothing refreshes on it.
- If the refresh itself gets **401**, the tokens are revoked: pair again. On **403** the pair is kept and you can try again later.
- The refresh is sorted as the SDK sorts it (`request_unused`). Not sent whole, or answered 4xx or 503: the server didn't use it, and the pair stays as it is (`@MG REFRESH_KEPT`). No answer, a 2xx whose pair can't be read, another 5xx, 60 s without an answer, or a Wi-Fi drop: the server may have rotated the pair without the Mac getting it. The pairing record then holds the refresh token one behind, which the server accepts once more. A second lost answer would leave it two behind, and the gadget would have to pair again.
- So a refresh token whose rotation went unanswered is held back, as the SDK's ESP32 firmware does. The ESP32 doesn't send it again until it is reset. Before the refresh, the ESP32 sends `@MG REFRESHING`, and the script notes it in the pairing record (`refresh_unanswered_at`, `refresh_unanswered_count`). `@MG TOKENS` or `@MG REFRESH_KEPT` clears the note. While the note is there, the script keeps the refresh token on the Mac for a while: 60 s, doubled for each lost answer in a row, up to 30 minutes (the SDK's `VM_AUTH_REFRESH_RETRY_INTERVAL_US` and `VM_AUTH_REFRESH_MAX_INTERVAL_US`, without jitter). A refused access token is final until then.
- The VM lookup and the refresh are outside the chat's 120 s limit: `fetch_vms` gets 30 s and the refresh 60 s, so the chat's limit never cuts a refresh short.
- Not ported: the 30-day uptime refresh (this firmware never runs that long), sending the refresh again at once after a 408, 429 or 503, and the `sdk_token` that the refresh body carries when one is configured.

Tested on 2026-12-18: with a broken access token, `fetch_vms` answered 401, the refresh succeeded, the new pair was saved to the pairing record, and the chat went through with it.

### USB line protocol

| Direction | Line | Meaning |
|---|---|---|
| Mac → ESP32 | `@MG PING` | Answered with `@MG PONG 5` |
| | `@MG WIFI <ssid b64> <password b64>` | Join Wi-Fi → `@MG WIFI_OK <ip>` |
| | `@MG TOKEN <access token b64> <node id> [<api url> [<noise host>]]` | The pairing's access token (RAM only) → `@MG TOKEN_OK <node id>`. `-` means the default. |
| | `@MG REFRESH <refresh token b64 \| ->` | After `TOKEN`: the pairing's refresh token (RAM only); `-` clears it → `@MG REFRESH_OK <0\|1>` |
| | `@MG CHAT <message b64>` | `fetch_vms` (refreshing if refused), connect, register, post → `@MG VM <vm id>`, `@MG REGISTERED <node id>`, `@MG RESULT <status> <body b64>` |
| ESP32 → Mac | `@MG REFRESHING` | A refresh is about to be sent. Until `TOKENS` or `REFRESH_KEPT`, the server may rotate the pair without the Mac getting it. |
| | `@MG TOKENS <access b64> <refresh b64> <access_expires_at>` | The pair was rotated: save it now. `0` means the expiry is unknown. |
| | `@MG REFRESH_KEPT <status>` | The refresh was refused, or never reached the server: the saved pair is as it was. `0` means no status. |
| | `@MG HELLO 5` / `@MG ERR <text>` | Booted / error |

### link.register

The ESP32 registers as the SDK's ESP32 firmware does (`noise_control.cpp`): `"platform":"esp32"`, `"model_id":"muse-gadget"`, `"device_family":"gadget"`, `"metadata":{"model_name":"Muse Gadget"}`, the advertised name (`MuseGadgetXXXXXX`) as `display_name`, the crate version as `version`, and a random request id. The reply counts as a refusal only when its `error` is there and is neither `null` nor `false`, or when `ok` is `false`. Not sent: `commands_v2` entries, `boot` and `metadata.network_ssid`.

### TLS

Mbed TLS (mbedtls-rs, software crypto) checks the chain against `certs/ca-roots.pem` (DigiCert Global Root G2 signs both hosts today) and checks the host name. It does not check certificate dates: the board has no clock, and the prebuilt Mbed TLS has no time support.

## Code

| Path | What |
|---|---|
| `src/line.rs` | `@MG` line I/O over USB Serial/JTAG and the USB logger (shared) |
| `src/gatt.rs` | Setup GATT service and advertisement (`ble`) |
| `src/net.rs`, `src/vm.rs` | Wi-Fi join, TCP/TLS, `fetch_vms`, `device_token/refresh` (`net`) |
| `src/bin/pair/main.rs` | BLE + Wi-Fi setup controller (`ble_setup.py`'s commands) |
| `src/bin/pair/protocol.rs` | Pairing v5 crypto and state, BLE chunk framing |
| `tools/esp32_pair.sh` | Mac driver for `pair` |
| `src/bin/chat/main.rs` | USB commands, Wi-Fi, TLS, `link.register`, `POST /chat/stream` |
| `src/bin/chat/noise.rs` | Noise XX initiator, `NoiseTransportFrame` chunking, `ServiceRequest`/`ServiceFrame` protobuf |
| `src/bin/chat/ws.rs` | Minimal WebSocket client |
| `tools/esp32_chat.sh` | Mac driver for `chat` |

`noise.rs` was checked against the SDK's Python `NoiseXXResponder` and transport.

## License

Apache License 2.0 (see [LICENSE](LICENSE)). This ports code from [muse-gadget-sdk](https://github.com/facebookincubator/muse-gadget-sdk), © Meta Platforms, Inc. and affiliates, under the Apache License 2.0:

- The device-token handling (`fetch_vms` status handling, `device_token/refresh`) and `link.register` follow its ESP32 firmware, `esp32/main/` (commit 295ead1).
- The Noise, envelope and VM selection code, and the pairing protocol and BLE setup in `src/bin/pair/`, port its `linux/src/musegadget/` (commit 093f530).
