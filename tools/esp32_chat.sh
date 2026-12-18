#!/bin/bash
# Have the ESP32 (chat firmware of muse-gadget-esp32) post one chat message to Muse.
#
# The chat firmware is the gadget that pair-esp32 set up: --pairing takes only a record from
# pair-esp32 ("pairing_flow": "esp32"). A PC set up with pair-linux talks to Muse with the SDK's
# Linux client instead (README: "Talking from a PC").
#
# Everything the ESP32 needs comes from the arguments: Wi-Fi credentials and what the gadget's
# pairing gave it (device tokens, node id, and optionally the API URL and Noise host). The ESP32
# keeps them in RAM only, looks up the VM (fetch_vms) and posts the chat on its own.
#
# With --pairing, the refresh token goes along too. When fetch_vms refuses the access token, the
# ESP32 rotates the pair (POST /device_token/refresh, as the SDK's ESP32 firmware does) and sends
# the new one back; this script writes it into the pairing record at once, since the server has
# spent the old refresh token. With --token alone there is nowhere to save a new pair, so no
# refresh token is sent and a refused access token is final.
#
# A refresh that got no answer (the ESP32 said REFRESHING, then neither TOKENS nor REFRESH_KEPT)
# may still have rotated the pair: the saved refresh token is then one behind, which the server
# takes once more. Sent again at once on a link that just failed, a second lost answer would leave
# it two behind, and the gadget would have to pair again. So, as the SDK's ESP32 firmware does,
# the pairing record notes it (refresh_unanswered_at, refresh_unanswered_count), and the refresh
# token stays here until a backoff has passed: 60 s, doubled for each one in a row, up to 30 min.
#
#   tools/esp32_chat.sh --ssid NAME --password PASS --token TOKEN --node-id gadget-xxxxxx "Hello"
#   tools/esp32_chat.sh --ssid NAME --password - --pairing ~/muse/pairing.json "Hello"
#
# --pairing reads the tokens, node id, API URL and Noise host from a pairing record (as
# tools/esp32_pair.sh saves it); --token and the others override it. The pairing record is
# rewritten (same mode) when the ESP32 rotates the tokens; it then also gets access_expires_at.
#
# A secret given as "-" is read from the terminal without echo (or from stdin, one line), which
# keeps it out of `ps` and the shell history. Tokens and passwords are never printed.
set -eu

usage() {
    cat >&2 <<'EOF'
usage: esp32_chat.sh [options] MESSAGE
  --ssid NAME          Wi-Fi SSID (2.4 GHz)
  --password PASS      Wi-Fi password ("" for an open network, "-" to read it)
  --pairing FILE       pairing record to take the tokens, node id, API URL and Noise host from
                       (rewritten with the new pair if the ESP32 refreshes the tokens)
  --token TOKEN        device access token from pairing ("-" to read it)
  --node-id ID         node id from pairing (gadget-xxxxxx)
  --api URL            API base (default: the firmware's, https://api.muse.ai)
  --noise-host HOST    Noise host (default: the firmware's, hatch.metaaivm.com)
  --port PATH          serial port (default: /dev/cu.usbmodem1101)
  -v, --verbose        show the ESP32's log lines
EOF
    exit 2
}

port=/dev/cu.usbmodem1101
ssid= password= password_set= token= refresh= node_id= api= noise= verbose= message= pairing=
unanswered_at= unanswered_count=0
while [ $# -gt 0 ]; do
    case "$1" in
        --ssid) ssid=${2?}; shift 2 ;;
        --password) password=${2?}; password_set=1; shift 2 ;;
        --pairing) pairing=${2?}; shift 2 ;;
        --token) token=${2?}; shift 2 ;;
        --node-id) node_id=${2?}; shift 2 ;;
        --api) api=${2?}; shift 2 ;;
        --noise-host) noise=${2?}; shift 2 ;;
        --port) port=${2?}; shift 2 ;;
        -v|--verbose) verbose=1; shift ;;
        -h|--help) usage ;;
        --) shift; message=${1-}; shift || true ;;
        -*) echo "unknown option: $1" >&2; usage ;;
        *) [ -z "$message" ] || usage; message=$1; shift ;;
    esac
done
# A field of the pairing record (JSON): plutil on macOS, else jq. Empty if absent.
json_get() {
    if command -v plutil >/dev/null 2>&1; then
        plutil -extract "$2" raw -o - "$1" 2>/dev/null || true
    elif command -v jq >/dev/null 2>&1; then
        jq -r --arg k "$2" '.[$k] // empty' "$1"
    else
        echo "--pairing needs plutil or jq" >&2; exit 2
    fi
}
if [ -n "$pairing" ]; then
    [ -r "$pairing" ] || { echo "cannot read $pairing" >&2; exit 2; }
    if [ "$(json_get "$pairing" pairing_flow)" != esp32 ]; then
        echo "$pairing is not from pair-esp32. The chat firmware takes only the gadget's own setup;" >&2
        echo "a PC's (pair-linux) talks to Muse with the SDK's Linux client (README: \"Talking from a PC\")." >&2
        exit 2
    fi
    if [ -z "$token" ]; then
        token=$(json_get "$pairing" access_token)
        refresh=$(json_get "$pairing" refresh_token) # only with the pairing's own access token
    fi
    unanswered_at=$(json_get "$pairing" refresh_unanswered_at)
    unanswered_count=$(json_get "$pairing" refresh_unanswered_count)
    case "$unanswered_at" in ''|*[!0-9]*) unanswered_at= ;; esac
    case "$unanswered_count" in ''|*[!0-9]*) unanswered_count=0 ;; esac
    [ -n "$node_id" ] || node_id=$(json_get "$pairing" node_id)
    [ -n "$api" ] || api=$(json_get "$pairing" api_url_v2)
    [ -n "$noise" ] || noise=$(json_get "$pairing" noise_host)
fi
[ -n "$api" ] || api=-
[ -n "$noise" ] || noise=-
[ -n "$ssid" ] && [ -n "$password_set" ] && [ -n "$token" ] && [ -n "$node_id" ] && [ -n "$message" ] || usage
case "$node_id" in *[!a-z0-9-]*|"") echo "bad --node-id" >&2; exit 2 ;; esac

read_secret() { # $1: prompt
    local value
    if [ -t 0 ]; then
        IFS= read -r -s -p "$1: " value; echo >&2
    else
        IFS= read -r value
    fi
    printf '%s' "$value"
}
[ "$token" != - ] || token=$(read_secret "Device token")
[ "$password" != - ] || password=$(read_secret "Wi-Fi password")

clock() { date -r "$1" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || date -d "@$1" '+%Y-%m-%d %H:%M:%S'; }
if [ -n "$refresh" ] && [ -n "$unanswered_at" ]; then
    shift_by=$((unanswered_count > 1 ? unanswered_count - 1 : 0))
    [ "$shift_by" -le 5 ] || shift_by=5
    hold=$((60 << shift_by))
    [ "$hold" -le 1800 ] || hold=1800
    if [ "$(date +%s)" -lt $((unanswered_at + hold)) ]; then
        refresh=
        echo "A device token refresh at $(clock "$unanswered_at") got no answer; the refresh token stays" \
            "here until $(clock $((unanswered_at + hold))). Until then a refused access token is final." >&2
    else
        echo "A device token refresh at $(clock "$unanswered_at") got no answer: the saved refresh token" \
            "may be one behind (the server takes it once more)." >&2
    fi
fi

b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
b64decode() { base64 -d 2>/dev/null || base64 -D; }

# edit_pairing JQ_EDIT PLUTIL_EDIT: rewrites the pairing record: a copy in the same folder (same
# mode), edited, then renamed over it. JQ_EDIT writes the edited record to $1; PLUTIL_EDIT (the
# fallback, without jq) edits $1 in place.
edit_pairing() {
    local tmp
    tmp=$(mktemp "$(dirname "$pairing")/.pairing.XXXXXX") || exit 1
    cp -p "$pairing" "$tmp"
    if command -v jq >/dev/null 2>&1; then "$1" "$tmp"; else "$2" "$tmp"; fi \
        || { rm -f "$tmp"; echo "could not update $pairing" >&2; exit 1; }
    mv -f "$tmp" "$pairing"
}

UNANSWERED='del(.refresh_unanswered_at, .refresh_unanswered_count)'
plutil_clear_mark() {
    plutil -remove refresh_unanswered_at "$1" 2>/dev/null || true
    plutil -remove refresh_unanswered_count "$1" 2>/dev/null || true
}

# A refresh is under way: until its answer comes, the server may hold a pair this record lacks.
mark_jq() {
    jq --argjson t "$(date +%s)" \
        '.refresh_unanswered_at = $t | .refresh_unanswered_count = ((.refresh_unanswered_count // 0) + 1)' \
        "$pairing" > "$1"
}
mark_plutil() {
    plutil -replace refresh_unanswered_at -integer "$(date +%s)" "$1" \
        && plutil -replace refresh_unanswered_count -integer $((unanswered_count + 1)) "$1"
}
clear_mark_jq() { jq "$UNANSWERED" "$pairing" > "$1"; }

# save_tokens ACCESS_B64 REFRESH_B64 EXPIRES_AT: writes a rotated pair into the pairing record.
# jq takes the tokens on file descriptors, which keeps them out of `ps`; plutil (the fallback)
# takes them as arguments.
save_tokens_jq() {
    jq --rawfile a /dev/fd/4 --rawfile r /dev/fd/5 --argjson e "$expires" \
        ".access_token = \$a | .refresh_token = \$r | if \$e > 0 then .access_expires_at = \$e else del(.access_expires_at) end | $UNANSWERED" \
        "$pairing" 4< <(printf '%s' "$access") 5< <(printf '%s' "$refresh_token") > "$1"
}
save_tokens_plutil() {
    plutil -replace access_token -string "$access" "$1" \
        && plutil -replace refresh_token -string "$refresh_token" "$1" \
        && if [ "$expires" -gt 0 ]; then plutil -replace access_expires_at -integer "$expires" "$1"
           else plutil -remove access_expires_at "$1" 2>/dev/null || true; fi \
        && plutil_clear_mark "$1"
}
save_tokens() {
    expires=$3
    access=$(printf '%s' "$1" | b64decode) && refresh_token=$(printf '%s' "$2" | b64decode) \
        && [ -n "$access" ] && [ -n "$refresh_token" ] || { echo "ESP32 sent a bad token pair" >&2; exit 1; }
    case "$expires" in ''|*[!0-9]*) expires=0 ;; esac
    edit_pairing save_tokens_jq save_tokens_plutil
    access= refresh_token=
    echo "ESP32 refreshed the device token; saved the new pair to $pairing"
}

# Raw mode, and no hang-up on close: on the ESP32-S3's USB Serial/JTAG, DTR/RTS changes reset the
# chip or hold it in ROM download mode.
exec 3<>"$port"
stty raw -echo -hupcl clocal 115200 <&3

send() { # $1: line, $2: what to show instead (for secrets)
    printf '@MG %s\n' "$1" >&3
    [ -z "$verbose" ] || echo "-> ${2:-$1}"
}

# expect SECONDS KIND...: waits for "@MG <KIND> ..." and sets $reply to the rest of the line.
expect() {
    local timeout=$1 line kind rest k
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
        if [ "$kind" = ERR ]; then
            echo "ESP32: $rest" >&2
            [ -z "$refreshing" ] || echo "The refresh got no answer; $pairing notes it, and the next" \
                "refresh waits a while." >&2
            exit 1
        fi
        case "$kind" in
            REFRESHING)
                edit_pairing mark_jq mark_plutil
                refreshing=1
                echo "ESP32 is refreshing the device token"
                continue ;;
            TOKENS)
                # shellcheck disable=SC2086
                save_tokens $rest
                rest= refreshing=
                continue ;;
            REFRESH_KEPT)
                edit_pairing clear_mark_jq plutil_clear_mark
                refreshing=
                [ -z "$verbose" ] || echo "  <- @MG $line"
                continue ;;
        esac
        for k in "$@"; do
            if [ "$kind" = "$k" ]; then reply=$rest; return 0; fi
        done
        [ -z "$verbose" ] || echo "  <- @MG $line"
    done
    echo "timed out waiting for $* from the ESP32" >&2
    exit 1
}

refreshing=
send PING
expect 5 PONG HELLO
echo "ESP32 firmware v$reply"
[ "$reply" = 5 ] || { echo "this tool needs the chat firmware v5 (muse-gadget-esp32, chat)" >&2; exit 1; }

send "WIFI $(b64 "$ssid") $(b64 "$password")" "WIFI <ssid> <password>"
password=
echo "Joining Wi-Fi \"$ssid\" (up to 2 minutes)..."
expect 120 WIFI_OK
echo "ESP32 on Wi-Fi ($reply)"

send "TOKEN $(b64 "$token") $node_id ${api// /} ${noise// /}" "TOKEN <access token> $node_id"
token=
expect 5 TOKEN_OK
if [ -n "$refresh" ]; then
    send "REFRESH $(b64 "$refresh")" "REFRESH <refresh token>"
    refresh=
    expect 5 REFRESH_OK
fi

send "CHAT $(b64 "$message")"
expect 150 VM # fetch_vms, a refresh and fetch_vms again: 30 s, 60 s and 30 s at most
echo "ESP32 found VM $reply"
expect 60 REGISTERED
echo "ESP32 registered with Muse"
expect 120 RESULT
status=${reply%% *}
body=${reply#"$status"}; body=${body# }
echo "POST /chat/stream from the ESP32: HTTP $status"
[ -z "$body" ] || { printf '%s' "$body" | b64decode | head -c 500; echo; }
case "$status" in 2*) exit 0 ;; *) exit 1 ;; esac
