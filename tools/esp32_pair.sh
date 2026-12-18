#!/bin/bash
# Pair the ESP32 (a pair firmware of muse-gadget-esp32) with the Muse app, and save the result.
#
# Two firmwares, two kinds of setup:
#   pair-esp32  the gadget's own setup, as the SDK's ESP32 firmware takes it: confirmed with the
#               ESP32's BOOT button. The record is for the chat firmware (tools/esp32_chat.sh).
#   pair-linux  a PC's setup, as the SDK's Linux version takes it. The record is the SDK's
#               pairing.json, for the SDK's Linux client on the PC (README: "Talking from a PC").
#
# The ESP32 does the whole setup on its own (BLE, pairing crypto, Wi-Fi, token check). It keeps
# nothing: when setup succeeds it sends the pairing record over USB once, and this script writes
# it to the file you name (mode 0600). That file holds the device tokens: keep it private.
#
#   ./flash.sh pair-esp32
#   tools/esp32_pair.sh --out ~/muse/gadget.json --sdk-token - < ~/muse/sdk_token
#   ./flash.sh chat
#   tools/esp32_chat.sh --pairing ~/muse/gadget.json --ssid … --password - "Hello"
set -eu

usage() {
    cat >&2 <<'USAGE'
usage: esp32_pair.sh --out FILE --sdk-token TOKEN [options]
  --out FILE          where to save the pairing record (JSON, mode 0600)
  --force             overwrite FILE if it exists
  --sdk-token TOKEN   SDK token (mgst_…, required: the app drops gadgets without one); "-" reads it
                      from the terminal without echo, or from stdin
  --timeout SECONDS   how long to wait for the setup (default 600)
  --confirm-over-usb  pair-esp32: confirm from here when the app asks, instead of the BOOT button
                      (as the SDK's bench builds take `>pair.confirm`)
  --port PATH         serial port (default: /dev/cu.usbmodem1101)
  -v, --verbose       show the ESP32's log lines
USAGE
    exit 2
}

port=/dev/cu.usbmodem1101
out= force= sdk_token= timeout=600 verbose= usb_confirm=
while [ $# -gt 0 ]; do
    case "$1" in
        --out) out=${2?}; shift 2 ;;
        --force) force=1; shift ;;
        --sdk-token) sdk_token=${2?}; shift 2 ;;
        --timeout) timeout=${2?}; shift 2 ;;
        --confirm-over-usb) usb_confirm=1; shift ;;
        --port) port=${2?}; shift 2 ;;
        -v|--verbose) verbose=1; shift ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done
[ -n "$out" ] && [ -n "$sdk_token" ] || usage
case "$timeout" in ''|*[!0-9]*) echo "bad --timeout" >&2; exit 2 ;; esac
if [ -e "$out" ] && [ -z "$force" ]; then
    echo "$out exists (use --force to overwrite)" >&2
    exit 1
fi
[ -d "$(dirname "$out")" ] || { echo "no such directory: $(dirname "$out")" >&2; exit 1; }

if [ "$sdk_token" = - ]; then
    if [ -t 0 ]; then IFS= read -r -s -p "SDK token: " sdk_token; echo >&2; else IFS= read -r sdk_token; fi
fi

b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
b64decode() { base64 -d 2>/dev/null || base64 -D; }

# Raw mode, and no hang-up on close: on the ESP32-S3's USB Serial/JTAG, DTR/RTS changes reset the
# chip or hold it in ROM download mode.
exec 3<>"$port"
stty raw -echo -hupcl clocal 115200 <&3

send() { # $1: line, $2: what to show instead (for secrets)
    printf '@MG %s\n' "$1" >&3
    [ -z "$verbose" ] || echo "-> ${2:-$1}"
}

# expect SECONDS KIND...: waits for "@MG <KIND> ..."; sets $kind and $reply. STEP lines are shown.
expect() {
    local timeout=$1 line rest k
    shift
    local deadline=$((SECONDS + timeout))
    while [ $SECONDS -lt $deadline ]; do
        # Wait for the whole remaining time: a read that times out mid-line loses that line.
        IFS= read -r -t $((deadline - SECONDS)) -u 3 line || break
        line=${line%$'\r'}
        case "$line" in
            "@MG "*) ;;
            *) [ -z "$verbose" ] || [ -z "$line" ] || echo "  (esp32) $line"; continue ;;
        esac
        line=${line#@MG }
        kind=${line%% *}
        rest=${line#"$kind"}; rest=${rest# }
        case "$kind" in
            ERR) echo "ESP32: $rest" >&2; exit 1 ;;
            STEP)
                echo "  $rest"
                if [ "$rest" = confirm_required ]; then
                    if [ -n "$usb_confirm" ]; then
                        send CONFIRM
                    else
                        echo "  >>> Press the BOOT button on the ESP32 to confirm (within 60 s)."
                    fi
                fi ;;
            CONFIRM_RESULT) echo "  confirm over USB: $rest" ;;
            CONN) echo "  phone connected" ;;
            DISC) echo "  phone disconnected ($rest)" ;;
        esac
        for k in "$@"; do
            if [ "$kind" = "$k" ]; then reply=$rest; return 0; fi
        done
    done
    echo "timed out waiting for $* from the ESP32" >&2
    exit 1
}

send PING
expect 5 PONG
# shellcheck disable=SC2086
set -- $reply
[ "${1-}" = 5 ] || { echo "this tool needs a pair firmware v5 (muse-gadget-esp32: pair-esp32 or pair-linux); got v${1-?}" >&2; exit 1; }
flavor=${2-} name=${3-} node_id=${4-}
case "$flavor" in
    esp32) echo "ESP32 runs pair-esp32: the gadget's own setup (as the SDK's ESP32 firmware), for the chat firmware." ;;
    linux) echo "ESP32 runs pair-linux: a PC's setup (as the SDK's Linux version), for the SDK's Linux client on the PC." ;;
    *) echo "unknown pair firmware: $flavor" >&2; exit 1 ;;
esac

if [ -n "$sdk_token" ]; then
    send "SDK_TOKEN $(b64 "$sdk_token")" "SDK_TOKEN <token>"
    sdk_token=
    expect 5 SDK_TOKEN_OK
fi

cat <<EOF2
The ESP32 is advertising as "$name" (node id $node_id).
In the Muse app:
  1. Turn on "Allow community devices" in Settings.
  2. Settings > Devices > Add Device, pick "Muse Gadget" ($name), and follow the app
     (it asks for the Wi-Fi the gadget should use).
EOF2
[ "$flavor" != esp32 ] || [ -n "$usb_confirm" ] \
    || echo "  3. When the app asks you to confirm on the device, press the ESP32's BOOT button."
echo "Waiting up to $timeout s. Ctrl-C to stop."

expect "$timeout" PAIRED
umask 077
tmp="$out.tmp.$$"
printf '%s' "$reply" | b64decode > "$tmp"
reply=
chmod 600 "$tmp"
if [ "$flavor" = linux ]; then
    # The SDK's Linux client saves when the access token was saved (pair.py), and refreshes a record
    # without it on first use. The ESP32 has no clock: stamp it here, as the SDK would.
    now=$(date +%s)
    if command -v plutil >/dev/null 2>&1; then
        plutil -replace access_token_saved_at -integer "$now" "$tmp"
    elif command -v jq >/dev/null 2>&1; then
        jq --argjson t "$now" '.access_token_saved_at = $t' "$tmp" > "$tmp.2" && mv -f "$tmp.2" "$tmp"
    else
        false
    fi || { rm -f "$tmp" "$tmp.2"; echo "could not stamp access_token_saved_at (needs plutil or jq)" >&2; exit 1; }
fi
mv -f "$tmp" "$out"
echo "Paired as $node_id. Saved the pairing record to $out (mode 0600; it holds the device tokens)."
if [ "$flavor" = esp32 ]; then
    echo "Next: ./flash.sh chat, then tools/esp32_chat.sh --pairing $out --ssid … --password - \"Hello\""
else
    echo "Next: move it to a folder of its own as pairing.json, and send with tools/pc_chat.py --pairing"
    echo "(README: \"Talking from a PC\"); the chat firmware doesn't take it."
fi
