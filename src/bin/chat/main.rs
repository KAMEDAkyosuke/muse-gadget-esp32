//! Muse gadget chat test (bare-metal Rust: esp-hal, esp-radio, embassy-net, mbedtls-rs).
//!
//! Posts one chat message to Muse from the ESP32-S3 itself, as the gadget that pair-esp32 set up
//! (a PC set up with pair-linux talks to Muse with the SDK's Linux client instead). The device-token handling and
//! link.register follow the official SDK's ESP32 firmware (`esp32/main/app.c`, `vm_api.c`,
//! `noise_control.cpp`); the chat request follows `LinkSession.send_chat()`:
//!   Wi-Fi -> HTTPS GET <api>/fetch_vms (Bearer access token) -> VM id and token
//!     (on 401/403: POST <api>/device_token/refresh with the refresh token, hand the new pair to
//!      the Mac, retry fetch_vms once)
//!   -> TLS (Mbed TLS) -> WebSocket wss://<noise_host>/v1/noise?vm_id=... (Bearer vm token)
//!   -> Noise_XX_25519_AESGCM_SHA256 -> link.register on POST /api/gadget/control
//!   -> POST /chat/stream {"message","output_modality","device_id"}
//!
//! The Mac drives it over the built-in USB Serial/JTAG, one line per message; only lines starting
//! with `@MG ` count. For testing, the pairing's tokens are handed over here and kept in RAM only
//! (never in flash); the Mac's pairing record is where they live, so a rotated pair goes back to it
//! (`@MG TOKENS`). Secrets (Wi-Fi password, tokens) are never logged.
//!   Mac -> ESP32
//!     @MG PING                                         -> @MG PONG <version>
//!     @MG WIFI <ssid b64> <password b64>               -> @MG WIFI_OK <ip> | @MG ERR ...
//!     @MG TOKEN <access token b64> <node id> [<api url> [<noise host>]]  -> @MG TOKEN_OK <node id>
//!     @MG REFRESH <refresh token b64 | ->   after TOKEN; `-` clears it  -> @MG REFRESH_OK <0|1>
//!     @MG CHAT <message b64>    -> @MG VM <vm id>, @MG REGISTERED <node id>, @MG RESULT <status> <body b64>
//!   ESP32 -> Mac
//!     @MG REFRESHING             a refresh is about to be sent: until TOKENS or REFRESH_KEPT, the
//!                                server may rotate the pair without the Mac getting the new one
//!     @MG TOKENS <access b64> <refresh b64> <access_expires_at>   the pair was rotated: save it now
//!                                (the old refresh token is spent); expiry in unix seconds, 0 unknown
//!     @MG REFRESH_KEPT <status>  the refresh was answered without a rotation (or never reached the
//!                                server): the saved pair is as it was; status 0 if none
//!     @MG HELLO <version>, @MG ERR <text>, and log records as plain lines

#![no_std]
#![no_main]

extern crate alloc;

use muse_gadget_esp32::vm::{ApiError, Vm};
use muse_gadget_esp32::{line, net, vm};
use net::{join_wifi, tcp_connect, tls_config};
mod noise;
mod ws;

use alloc::boxed::Box;
use alloc::ffi::CString;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;


use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use embassy_executor::Spawner;
use embassy_futures::select::{Either, select};
use embassy_net::{Runner, Stack, StackResources};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, with_timeout};
use core::future::Future;
use esp_backtrace as _;
use esp_hal::Async;
use esp_hal::clock::CpuClock;
use esp_hal::rng::{Trng, TrngSource};
use esp_hal::timer::timg::TimerGroup;
use esp_hal::usb::usb_serial_jtag::{UsbSerialJtag, UsbSerialJtagRx};
use esp_radio::wifi::{Interface, WifiController};
use log::{info, warn};
use mbedtls_rs::{Session, Tls};

use noise::{Handshake, Header, Inbound, Service, Transport};

const VERSION: &str = "5";
const NOISE_PATH: &str = "/v1/noise";
const CONTROL_PATH: &str = "/api/gadget/control";
const CHAT_PATH: &str = "/chat/stream";
const APP_ID: &str = "musegadget";
const CONTROL_STREAM: i64 = 1;
const CHAT_STREAM: i64 = 3;
/// What link.register says this gadget is, as the SDK's ESP32 firmware (`platform`, and
/// CONFIG_MUSE_DEVICE_MODEL_ID / CONFIG_MUSE_DEVICE_MODEL_NAME's defaults).
const PLATFORM: &str = "esp32";
const MODEL_ID: &str = "muse-gadget";
const MODEL_NAME: &str = "Muse Gadget";
const MAX_WS_MESSAGE: usize = 64 * 1024;
const MAX_RESULT: usize = 4096;


esp_bootloader_esp_idf::esp_app_desc!();

/// What pairing gave the gadget (the pairing record's fields).
struct Device {
    token: String,
    /// The refresh token, if the Mac gave one: without it a refused access token is final.
    refresh_token: Option<String>,
    node_id: String,
    api_host: &'static str,
    noise_host: &'static str,
}

impl Drop for Device {
    fn drop(&mut self) {
        wipe(&mut self.token);
        if let Some(refresh) = &mut self.refresh_token {
            wipe(refresh);
        }
    }
}

fn wipe(text: &mut String) {
    unsafe { text.as_bytes_mut().fill(0) };
}

enum Command {
    Wifi { ssid: String, password: String },
    Token(Device),
    Refresh(Option<String>),
    Chat(String),
}

/// `api_url_v2` as the SDK takes it: an allowed origin, else (or when absent) the default.
fn api_host(url: Option<&str>) -> &'static str {
    let host = url.and_then(|u| u.strip_prefix("https://")).map(|h| h.trim_end_matches('/'));
    vm::API_HOSTS.iter().find(|&&allowed| Some(allowed) == host).copied().unwrap_or(vm::API_HOSTS[0])
}

fn noise_host(host: Option<&str>) -> &'static str {
    vm::NOISE_HOSTS.iter().find(|&&allowed| Some(allowed) == host).copied().unwrap_or(vm::NOISE_HOSTS[0])
}

/// `[a-z]+-[0-9a-f]{6}`, as the SDK's NODE_ID_RE.
fn valid_node_id(id: &str) -> bool {
    match id.rsplit_once('-') {
        Some((name, hex)) => {
            !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_lowercase())
                && hex.len() == 6
                && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

static COMMANDS: Channel<CriticalSectionRawMutex, Command, 4> = Channel::new();

fn decode_text(b64: &str) -> Option<String> {
    String::from_utf8(BASE64.decode(b64.trim()).ok()?).ok()
}

#[embassy_executor::task]
async fn usb_reader(rx: UsbSerialJtagRx<'static, Async>) {
    line::read_lines(rx, async |command: &str| {
        let mut parts = command.split(' ');
        let parsed = match parts.next().unwrap_or("") {
            "PING" => return line::emit(format!("PONG {VERSION}")).await,
            "WIFI" => match (parts.next().and_then(decode_text), decode_text(parts.next().unwrap_or(""))) {
                (Some(ssid), Some(password)) => Command::Wifi { ssid, password },
                _ => return line::emit("ERR bad WIFI".to_string()).await,
            },
            "TOKEN" => {
                let token = parts.next().and_then(decode_text);
                let node_id = parts.next().unwrap_or("").to_string();
                let (api, noise) = (parts.next(), parts.next());
                match token {
                    Some(token) if !token.is_empty() && !token.contains(['\r', '\n']) && valid_node_id(&node_id) => {
                        let (api_host, noise_host) = (api_host(api), noise_host(noise));
                        Command::Token(Device { token, refresh_token: None, node_id, api_host, noise_host })
                    }
                    Some(mut token) => {
                        unsafe { token.as_bytes_mut().fill(0) };
                        return line::emit("ERR bad TOKEN".to_string()).await;
                    }
                    None => return line::emit("ERR bad TOKEN".to_string()).await,
                }
            }
            "REFRESH" => match parts.next().unwrap_or("") {
                "-" => Command::Refresh(None),
                b64 => match decode_text(b64) {
                    Some(token) if !token.is_empty() && !token.contains(['\r', '\n']) => Command::Refresh(Some(token)),
                    Some(mut token) => {
                        wipe(&mut token);
                        return line::emit("ERR bad REFRESH".to_string()).await;
                    }
                    None => return line::emit("ERR bad REFRESH".to_string()).await,
                },
            },
            "CHAT" => match parts.next().and_then(decode_text) {
                Some(message) if !message.is_empty() => Command::Chat(message),
                _ => return line::emit("ERR bad CHAT".to_string()).await,
            },
            _ => return line::emit("ERR unknown command".to_string()).await,
        };
        COMMANDS.send(parsed).await;
    })
    .await
}

#[embassy_executor::task]
async fn net_task(mut runner: Runner<'static, Interface>) {
    runner.run().await
}

/// Random bytes from the TRNG (valid while Wi-Fi or the TRNG source is on).
fn random<const N: usize>(trng: &Trng) -> [u8; N] {
    let mut out = [0u8; N];
    for chunk in out.chunks_mut(4) {
        let len = chunk.len();
        chunk.copy_from_slice(&trng.random().to_le_bytes()[..len]);
    }
    out
}

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: esp_bootloader_esp_idf::RECLAIMED_MEMORY_SIZE);
    esp_alloc::heap_allocator!(size: 150 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0);

    // ESP32-S3 USB PHY: D+ is GPIO20, D- is GPIO19.
    let usb = UsbSerialJtag::new(peripherals.USB_DEVICE, peripherals.GPIO20, peripherals.GPIO19, Default::default())
        .unwrap();
    let (rx, tx) = usb.into_async().split();
    line::init_logger();
    spawner.spawn(line::writer(tx).unwrap());
    spawner.spawn(usb_reader(rx).unwrap());

    let _trng_source = Box::leak(Box::new(TrngSource::new(peripherals.RNG, peripherals.ADC1)));
    let trng = Trng::try_new().unwrap();
    let tls = Tls::new(Box::leak(Box::new(Trng::try_new().unwrap()))).unwrap();

    let mut wifi = WifiController::new(peripherals.WIFI, Default::default()).unwrap();
    let seed = u64::from_le_bytes(random(&trng));
    let resources = Box::leak(Box::new(StackResources::<4>::new()));
    let (stack, runner) =
        embassy_net::new(Interface::station(), embassy_net::Config::dhcpv4(Default::default()), resources, seed);
    spawner.spawn(net_task(runner).unwrap());

    line::emit(format!("HELLO {VERSION}")).await;

    let mut device: Option<Device> = None;
    loop {
        match COMMANDS.receive().await {
            Command::Wifi { ssid, mut password } => {
                let result = join_wifi(&mut wifi, stack, &ssid, &password).await;
                unsafe { password.as_bytes_mut().fill(0) };
                match result {
                    Ok(ip) => line::emit(format!("WIFI_OK {ip}")).await,
                    Err(e) => line::emit(format!("ERR Wi-Fi: {e}")).await,
                }
            }
            Command::Token(new) => {
                info!("device {} (API {}, Noise {})", new.node_id, new.api_host, new.noise_host);
                line::emit(format!("TOKEN_OK {}", new.node_id)).await;
                device = Some(new); // the old one wipes its tokens on drop
            }
            Command::Refresh(mut token) => {
                let Some(current) = &mut device else {
                    if let Some(token) = &mut token {
                        wipe(token);
                    }
                    line::emit("ERR no device token (send @MG TOKEN first)".to_string()).await;
                    continue;
                };
                let set = token.is_some();
                if let Some(mut old) = core::mem::replace(&mut current.refresh_token, token) {
                    wipe(&mut old);
                }
                line::emit(format!("REFRESH_OK {}", set as u8)).await;
            }
            Command::Chat(message) => {
                let Some(credentials) = &mut device else {
                    line::emit("ERR no device token (send @MG TOKEN first)".to_string()).await;
                    continue;
                };
                if stack.config_v4().is_none() {
                    line::emit("ERR Wi-Fi is not connected".to_string()).await;
                    continue;
                }
                info!("free heap before chat: {}", esp_alloc::HEAP.free());
                // The VM lookup and any refresh are outside the chat's time limit: cutting a refresh
                // short can lose a rotated pair. Each request there has a limit of its own.
                let vm = match unless_wifi_drops(&mut wifi, fetch_vm_with_refresh(stack, &tls, credentials)).await {
                    Ok(vm) => vm,
                    Err(e) => {
                        line::emit(format!("ERR {e}")).await;
                        continue;
                    }
                };
                line::emit(format!("VM {}", vm.id)).await;
                let talk = async {
                    with_timeout(Duration::from_secs(120), chat(stack, &tls, &trng, credentials, vm, &message))
                        .await
                        .unwrap_or_else(|_| Err("timed out".to_string()))
                };
                if let Err(e) = unless_wifi_drops(&mut wifi, talk).await {
                    line::emit(format!("ERR {e}")).await;
                }
            }
        }
    }
}


/// Runs `work`, unless the Wi-Fi link drops first: that is reported at once, with the access
/// point's reason, instead of as a timeout later.
async fn unless_wifi_drops<T>(
    wifi: &mut WifiController<'static>,
    work: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    match select(work, wifi.wait_for_disconnect_async()).await {
        Either::First(result) => result,
        Either::Second(Ok(info)) => Err(format!("Wi-Fi dropped: {:?} (RSSI {})", info.reason, info.rssi)),
        Either::Second(Err(e)) => Err(format!("Wi-Fi is not connected ({e:?})")),
    }
}

/// A secret that is wiped when dropped, a cancelled future's included.
struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// fetch_vms on its own connection, within 30 s.
async fn fetch_vm(stack: Stack<'static>, tls: &Tls<'static>, device: &Device) -> Result<Vm, ApiError> {
    with_timeout(Duration::from_secs(30), net::fetch_vm(stack, tls, device.api_host, &device.token))
        .await
        .unwrap_or_else(|_| Err(ApiError::Failed("fetch_vms: no answer in 30 s".to_string())))
}

/// The VM lookup, as the SDK's ESP32 firmware does it (app.c's fetch_vms_with_refresh): when
/// fetch_vms refuses the access token (401 or 403), rotate the pair with the refresh token, store
/// the new pair at once (here: hand it to the Mac), and retry fetch_vms once.
async fn fetch_vm_with_refresh(stack: Stack<'static>, tls: &Tls<'static>, device: &mut Device) -> Result<Vm, String> {
    let status = match fetch_vm(stack, tls, device).await {
        Ok(vm) => return Ok(vm),
        Err(ApiError::Refused(status)) => status,
        Err(e) => return Err(e.to_string()),
    };
    // Taken out for the attempt: put back only if the server certainly didn't rotate the pair. A
    // refresh token whose rotation went unanswered isn't sent again in this boot: a second lost
    // answer would leave the saved one two behind, and the gadget would have to pair again.
    let Some(refresh_token) = device.refresh_token.take().map(Secret) else {
        return Err(format!("fetch_vms: HTTP {status}: access token refused, and no refresh token to renew it"));
    };
    warn!("fetch_vms refused the access token (HTTP {status}); refreshing the device token");
    line::emit("REFRESHING".to_string()).await;
    let refresh = net::refresh_tokens(stack, tls, device.api_host, &refresh_token.0, &device.node_id, None);
    let result = with_timeout(Duration::from_secs(60), refresh)
        .await
        .unwrap_or_else(|_| Err(ApiError::Failed("refresh: no answer in 60 s".to_string())));
    let tokens = match result {
        Ok(tokens) => tokens,
        Err(ApiError::Failed(e)) => {
            return Err(format!(
                "{e}: the server may have rotated the pair; the saved refresh token may now be one behind \
                 (accepted once more): wait before trying again"
            ));
        }
        Err(e) => {
            let status = if let ApiError::Refused(status) = e { status } else { 0 };
            line::emit(format!("REFRESH_KEPT {status}")).await;
            device.refresh_token = Some(refresh_token.0.clone());
            return Err(match e {
                // A 401 from refresh is final: the pair is revoked (the SDK unpairs). A 403 is
                // not proof of that: the SDK keeps the pair and tries again later.
                ApiError::Refused(401) => "refresh: HTTP 401: the device token is revoked (pair again)".to_string(),
                ApiError::Refused(status) => format!("refresh: HTTP {status}: refused for now; the pair is kept (try again later)"),
                e => format!("{e}: not used by the server; the pair is kept (try again later)"),
            });
        }
    };
    drop(refresh_token);
    // Saved before anything else: the server has spent the refresh token this replaces.
    let mut access = BASE64.encode(tokens.access_token.as_bytes());
    let mut refresh = BASE64.encode(tokens.refresh_token.as_bytes());
    line::emit(format!("TOKENS {access} {refresh} {}", tokens.access_expires_at)).await;
    wipe(&mut access);
    wipe(&mut refresh);
    info!("device token refreshed (access expires at {})", tokens.access_expires_at);
    wipe(&mut device.token);
    device.token = tokens.access_token.clone();
    device.refresh_token = Some(tokens.refresh_token.clone());
    drop(tokens); // wipes its copies

    // One retry; a second refusal is reported, not treated as unpairing (as the SDK).
    fetch_vm(stack, tls, device).await.map_err(|e| match e {
        ApiError::Refused(status) => format!("fetch_vms: HTTP {status}: the refreshed access token was refused too"),
        e => e.to_string(),
    })
}

/// One chat: connect, handshake, register, post, report.
async fn chat(
    stack: Stack<'static>,
    tls: &Tls<'static>,
    trng: &Trng,
    device: &Device,
    vm: Vm,
    message: &str,
) -> Result<(), String> {

    let host = device.noise_host;
    let mut rx_buf = alloc::vec![0u8; 8192];
    let mut tx_buf = alloc::vec![0u8; 4096];
    let mut socket = tcp_connect(stack, host, &mut rx_buf, &mut tx_buf).await?;
    let name = CString::new(host).map_err(|_| "bad host")?;
    let config = tls_config(&name)?;
    let mut session = Session::new(tls.reference(), &mut socket, &config).map_err(|e| format!("TLS: {e:?}"))?;
    session.connect().await.map_err(|e| format!("TLS handshake with {host}: {e:?}"))?;
    info!("TLS connected to {host}");

    ws::upgrade(&mut session, host, NOISE_PATH, &vm.id, &vm.token)
        .await
        .map_err(|e| format!("WebSocket upgrade: {e:?}"))?;

    // Noise XX
    let (mut handshake, msg1) = Handshake::start(random(trng));
    ws::send(&mut session, 0x2, &msg1, random(trng)).await.map_err(|e| format!("msg1: {e:?}"))?;
    let msg2 = ws::receive(&mut session, MAX_WS_MESSAGE, random(trng)).await.map_err(|e| format!("msg2: {e:?}"))?;
    handshake.read_message2(&msg2).map_err(|e| format!("Noise msg2: {e:?}"))?;
    let (msg3, mut transport) = handshake.write_message3(random(trng)).map_err(|e| format!("Noise msg3: {e:?}"))?;
    ws::send(&mut session, 0x2, &msg3, random(trng)).await.map_err(|e| format!("msg3: {e:?}"))?;
    info!("Noise session established");

    register(&mut session, &mut transport, trng, &device.node_id).await?;
    line::emit(format!("REGISTERED {}", device.node_id)).await;

    let (status, body) = post_chat(&mut session, &mut transport, trng, &device.node_id, message).await?;
    line::emit(format!("RESULT {status} {}", BASE64.encode(&body))).await;

    let _ = ws::send(&mut session, 0x8, &1000u16.to_be_bytes(), random(trng)).await;
    let _ = session.close().await;
    Ok(())
}



async fn send_all<S: embedded_io_async::Read + embedded_io_async::Write>(
    stream: &mut S,
    trng: &Trng,
    messages: Vec<Vec<u8>>,
) -> Result<(), String> {
    for message in messages {
        ws::send(stream, 0x2, &message, random(trng)).await.map_err(|e| format!("send: {e:?}"))?;
    }
    Ok(())
}

async fn next_frame<S: embedded_io_async::Read + embedded_io_async::Write>(
    stream: &mut S,
    transport: &mut Transport,
    trng: &Trng,
) -> Result<Inbound, String> {
    loop {
        let message =
            ws::receive(stream, MAX_WS_MESSAGE, random(trng)).await.map_err(|e| format!("receive: {e:?}"))?;
        if let Some(frame) = transport.receive(&message).map_err(|e| format!("Noise: {e:?}"))? {
            return Ok(frame);
        }
    }
}

/// A random version-4 UUID.
fn uuid4(trng: &Trng) -> String {
    let r: [u8; 16] = random(trng);
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        u32::from_le_bytes(r[0..4].try_into().unwrap()),
        u16::from_le_bytes(r[4..6].try_into().unwrap()),
        u16::from_le_bytes(r[6..8].try_into().unwrap()) & 0x0FFF,
        (u16::from_le_bytes(r[8..10].try_into().unwrap()) & 0x3FFF) | 0x8000,
        u64::from_le_bytes([r[10], r[11], r[12], r[13], r[14], r[15], 0, 0]),
    )
}

/// The name pair-esp32 advertises for this node id (`gadget-1a2b3c` -> `MuseGadget-1A2B3C`); the
/// SDK's ESP32 firmware registers with its BLE name.
fn display_name(node_id: &str) -> String {
    let suffix = node_id.rsplit_once('-').map_or("", |(_, hex)| hex);
    format!("MuseGadget-{}", suffix.to_ascii_uppercase())
}

/// link.register on the control stream, so the chat is this device's. The request is the SDK's
/// ESP32 firmware's (noise_control.cpp), less what this test gadget doesn't have (commands_v2,
/// boot, network_ssid).
async fn register<S: embedded_io_async::Read + embedded_io_async::Write>(
    stream: &mut S,
    transport: &mut Transport,
    trng: &Trng,
    node_id: &str,
) -> Result<(), String> {
    let open = transport.request(
        Service::Gadget,
        CONTROL_STREAM,
        "POST",
        CONTROL_PATH,
        &[],
        &[],
        false,
        u64::from_le_bytes(random(trng)),
    );
    send_all(stream, trng, open).await?;
    let register_id = uuid4(trng);
    let json = serde_json::json!({
        "type": "req",
        "id": register_id,
        "method": "link.register",
        "params": {
            "node_id": node_id,
            "display_name": display_name(node_id),
            "platform": PLATFORM,
            "version": env!("CARGO_PKG_VERSION"),
            "device_family": "gadget",
            "model_id": MODEL_ID,
            "is_wakeup_supported": false,
            "metadata": { "model_name": MODEL_NAME },
            "commands_v2": {},
        },
    })
    .to_string();
    let mut message = (json.len() as u32).to_le_bytes().to_vec(); // u32 little-endian length, then JSON
    message.extend_from_slice(json.as_bytes());
    let chunk =
        transport.body_chunk(Service::Gadget, CONTROL_STREAM, &message, false, u64::from_le_bytes(random(trng)));
    send_all(stream, trng, chunk).await?;
    info!("sent link.register as {node_id}");

    let mut pending: Vec<u8> = Vec::new();
    loop {
        let data = match next_frame(stream, transport, trng).await? {
            Inbound::Response { stream_id: CONTROL_STREAM, status, body, .. } => {
                if status != 200 {
                    return Err(format!("control stream refused: HTTP {status}"));
                }
                body
            }
            Inbound::BodyChunk { stream_id: CONTROL_STREAM, data, .. } => data,
            Inbound::Reset { stream_id: CONTROL_STREAM, code } => return Err(format!("control stream reset ({code})")),
            _ => continue,
        };
        pending.extend_from_slice(&data);
        // Length-prefixed JSON messages; an empty one is a keepalive.
        while pending.len() >= 4 {
            let len = u32::from_le_bytes(pending[..4].try_into().unwrap()) as usize;
            if pending.len() < 4 + len {
                break;
            }
            let reply: Option<serde_json::Value> = serde_json::from_slice(&pending[4..4 + len]).ok();
            pending.drain(..4 + len);
            let Some(reply) = reply else { continue };
            if reply.get("id").and_then(serde_json::Value::as_str) == Some(register_id.as_str()) {
                let text = reply.to_string();
                info!("register reply: {}", &text[..text.floor_char_boundary(200)]);
                // As the ESP32 firmware: rejected only when "error" is there and neither null nor
                // false (and on "ok": false).
                let error = reply.get("error").is_some_and(|e| !e.is_null() && e.as_bool() != Some(false));
                let refused = reply.get("ok").and_then(serde_json::Value::as_bool) == Some(false);
                return if error || refused { Err("link.register rejected".to_string()) } else { Ok(()) };
            }
        }
    }
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

async fn post_chat<S: embedded_io_async::Read + embedded_io_async::Write>(
    stream: &mut S,
    transport: &mut Transport,
    trng: &Trng,
    node_id: &str,
    message: &str,
) -> Result<(i32, Vec<u8>), String> {
    let body = format!(
        "{{\"message\":\"{}\",\"output_modality\":\"text\",\"device_id\":\"{node_id}\"}}",
        json_escape(message)
    );
    let request_id = uuid4(trng);
    let headers = [
        Header { key: "Content-Type", value: "application/json" },
        Header { key: "x-request-id", value: &request_id },
        Header { key: "x-app-id", value: APP_ID },
    ];
    let frames = transport.request(
        Service::Daemon,
        CHAT_STREAM,
        "POST",
        CHAT_PATH,
        &headers,
        body.as_bytes(),
        true,
        u64::from_le_bytes(random(trng)),
    );
    send_all(stream, trng, frames).await?;
    info!("POST {CHAT_PATH} sent ({} bytes)", body.len());

    let mut status = 0;
    let mut result = Vec::new();
    loop {
        let (data, end) = match next_frame(stream, transport, trng).await? {
            Inbound::Response { stream_id: CHAT_STREAM, status: s, body, end_body } => {
                status = s;
                (body, end_body)
            }
            Inbound::BodyChunk { stream_id: CHAT_STREAM, data, end_body } => (data, end_body),
            Inbound::Reset { stream_id: CHAT_STREAM, code } => return Err(format!("chat stream reset ({code})")),
            Inbound::Reset { stream_id, code } => {
                warn!("stream {stream_id} reset ({code})");
                continue;
            }
            _ => continue,
        };
        let room = MAX_RESULT.saturating_sub(result.len());
        result.extend_from_slice(&data[..data.len().min(room)]);
        if end {
            return Ok((status, result));
        }
    }
}
