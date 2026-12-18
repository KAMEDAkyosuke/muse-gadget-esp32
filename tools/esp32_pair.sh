#!/bin/bash
# Pair the ESP32 (pair firmware of muse-gadget-esp32) with the Muse app, and save the result.
#
# The ESP32 does the whole setup on its own (BLE, pairing crypto, Wi-Fi, token check). It keeps
# nothing: when setup succeeds it sends the pairing record over USB once, and this script writes
# it to the file you name (mode 0600). That file holds the device tokens: keep it private.
#
#   tools/esp32_pair.sh --out ~/muse/pairing.json --sdk-token - < ~/muse/sdk_token
#   tools/esp32_chat.sh --pairing ~/muse/pairing.json --ssid … --password - "Hello"
set -eu

usage() {
    cat >&2 <<'USAGE'
usage: esp32_pair.sh --out FILE --sdk-token TOKEN [options]
  --out FILE          where to save the pairing record (JSON, mode 0600)
  --force             overwrite FILE if it exists
  --sdk-token TOKEN   SDK token (mgst_…, required: the app drops gadgets without one); "-" reads it
                      from the terminal without echo, or from stdin
  --timeout SECONDS   how long to wait for the setup (default 600)
  --port PATH         serial port (default: /dev/cu.usbmodem1101)
  -v, --verbose       show the ESP32's log lines
USAGE
    exit 2
}

port=/dev/cu.usbmodem1101
out= force= sdk_token= timeout=600 verbose=
while [ $# -gt 0 ]; do
    case "$1" in
        --out) out=${2?}; shift 2 ;;
        --force) force=1; shift ;;
        --sdk-token) sdk_token=${2?}; shift 2 ;;
        --timeout) timeout=${2?}; shift 2 ;;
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
            STEP) echo "  $rest" ;;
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
set -- $reply
[ "${1-}" = 4 ] || { echo "this tool needs the pair firmware v4 (muse-gadget-esp32, pair); got v${1-?}" >&2; exit 1; }
name=${2-} node_id=${3-}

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
Waiting up to $timeout s. Ctrl-C to stop.
EOF2

expect "$timeout" PAIRED
umask 077
tmp="$out.tmp.$$"
printf '%s' "$reply" | b64decode > "$tmp"
reply=
chmod 600 "$tmp"
mv -f "$tmp" "$out"
echo "Paired as $node_id. Saved the pairing record to $out (mode 0600; it holds the device tokens)."
