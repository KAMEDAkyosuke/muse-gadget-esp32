//! Muse Link setup on the ESP32-S3 alone (bare-metal Rust: esp-hal, esp-radio with BLE and Wi-Fi
//! coexistence, TrouBLE, embassy-net, mbedtls-rs), shared by the two pair firmwares:
//!
//! - `pair-linux` takes the setup the way the SDK's Linux version does (`linux/src/musegadget`):
//!   a PC's own setup, done through the ESP32 because a Mac can't advertise as the gadget itself.
//!   Its pairing record is for the SDK's Linux client on the PC (`musegadget run`).
//! - `pair-esp32` takes it the way the SDK's ESP32 firmware does (`esp32/main`): the setup of the
//!   gadget, whose tokens the chat firmware then uses on the ESP32.
//!
//! The ESP32 is the whole gadget during setup: it advertises, runs the pairing (ECDH, encrypted
//! records), scans and joins the Wi-Fi the Muse app picks, checks the device token with
//! `fetch_vms`, and answers `auth_ok`. It follows the SDK's `ble_setup.py` and `app.c`.
//!
//! What differs (`Flavor`):
//!
//! | | Linux | ESP32 |
//! |---|---|---|
//! | BLE name | `MuseGadgetXXXXXX` | `MuseGadget-XXXXXX` |
//! | MAC, device_id | the chip's, made locally administered | the Wi-Fi STA MAC as it is |
//! | Confirmation | `confirm_app`: the app's client-finished record | `confirm_press`: the BOOT button (or `@MG CONFIRM`) after `confirm_required`, within 60 s |
//! | device_info | `build_sha` "", `network_ready` | `build_sha` (the image's ELF SHA-256, 8 bytes), `wifi_auth` |
//! | Manufacturer data flags | 0x00 | 0x01 once set up |
//! | Gap between BLE chunks | 20 ms | 50 ms |
//!
//! The node id is `gadget-xxxxxx` either way (the MAC's last three octets).
//!
//! The pairing result is not kept on the ESP32 (no NVS): it goes out over USB once, as
//! `@MG PAIRED <record>`, for the Mac to save where it is told to (tools/esp32_pair.sh).
//!
//! USB line protocol (one message per line; only lines starting with `@MG ` count):
//!   Mac -> ESP32
//!     @MG PING                       -> @MG PONG <version> <linux|esp32> <ble name> <node id>
//!     @MG SDK_TOKEN <token b64 | ->  SDK token to hand the app with `pairing_confirmed` (RAM only;
//!                                    `-` clears it)
//!     @MG CONFIRM                    the press, from the Mac (pair-esp32; the SDK bench builds'
//!                                    `>pair.confirm`) -> @MG CONFIRM_RESULT <confirmed | not_waiting
//!                                    | not_confirmed | no_session | not_needed>
//!   ESP32 -> Mac
//!     @MG HELLO <version> <flavor>   booted
//!     @MG READY <ble name> <node id> advertising
//!     @MG CONN / @MG DISC <reason>   phone connected / disconnected
//!     @MG STEP <what>                setup progress (no secrets); `confirm_required` asks for the press
//!     @MG PAIRED <record json b64>   setup done: the pairing record (holds the device tokens)
//!     @MG ERR <text>                 error
//!   and log records as plain lines.

mod protocol;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use embassy_executor::Spawner;
use embassy_futures::join::join;
use embassy_futures::select::{Either4, select4};
use embassy_net::{Runner as NetRunner, Stack, StackResources};
use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, Instant, Timer, with_timeout};
use esp_backtrace as _;
use esp_bootloader_esp_idf::EspAppDesc;
use esp_hal::Async;
use esp_hal::gpio::{Input, InputConfig, Pull};
use esp_hal::clock::CpuClock;
use esp_hal::rng::{Trng, TrngSource};
use esp_hal::timer::timg::TimerGroup;
use esp_hal::usb::usb_serial_jtag::{UsbSerialJtag, UsbSerialJtagRx};
use esp_radio::ble::controller::BleConnector;
use esp_radio::wifi::scan::ScanConfig;
use esp_radio::wifi::{AuthenticationMethod, Interface, WifiController};
use log::{info, warn};
use mbedtls_rs::Tls;
use muse_gadget_esp32::gatt::{Server, advertisement, store_tx};
use muse_gadget_esp32::{line, net, vm};
use serde_json::{Map, Value, json};
use trouble_host::prelude::*;

use protocol::{Assembler, Identity, Policy, Session};

const VERSION: &str = "5";
/// What device_info and the transcript name in the Linux version (the SDK's Linux default).
const LINUX_FIRMWARE_VERSION: &str = "0.1.0";
/// Manufacturer data flag: setup is complete (ble_server.c's LINK_ADV_SET_UP).
const LINK_ADV_SET_UP: u8 = 0x01;
/// The Wi-Fi kinds the ESP32 version's device_info offers (`wifi_auth`) that `net::join_wifi`
/// joins: open and WPA/WPA2-Personal, not WPA3 ("sae") or OWE.
const WIFI_AUTH: &[&str] = &["open", "psk"];
const CONNECTIONS_MAX: usize = 1;
const L2CAP_CHANNELS_MAX: usize = 2; // signal + ATT
const MAX_SCAN_RESULTS: usize = 20;

const SENSITIVE_ACTIONS: &[&str] =
    &["provision", "provision_v2", "wifi_scan", "ota", "device.ota", "unpair", "set_wifi", "set_auth"];
const PLAINTEXT_STATUSES: &[&str] = &[
    "error_encryption_required",
    "error_pairing_invalid_hello",
    "error_pairing_unavailable",
    "error_pairing_decrypt",
];

/// Which of the SDK's setups the firmware takes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// The SDK's Linux version: a PC's setup, whose record the SDK's Linux client uses.
    Linux,
    /// The SDK's ESP32 firmware: the gadget's own setup, whose record the chat firmware uses.
    Esp32,
}

impl Flavor {
    fn name(self) -> &'static str {
        match self {
            Flavor::Linux => "linux",
            Flavor::Esp32 => "esp32",
        }
    }

    fn policy(self) -> Policy {
        match self {
            Flavor::Linux => Policy::App,
            Flavor::Esp32 => Policy::Press,
        }
    }

    /// The gap between the chunks of one message (ble_server.py; ble_server.c's send_chunked_locked).
    fn chunk_gap_ms(self) -> u64 {
        match self {
            Flavor::Linux => 20,
            Flavor::Esp32 => 50,
        }
    }
}

/// "<ble name> <node id>", for PONG.
static IDENTITY: BlockingMutex<CriticalSectionRawMutex, RefCell<String>> = BlockingMutex::new(RefCell::new(String::new()));

static SDK_TOKEN: BlockingMutex<CriticalSectionRawMutex, RefCell<Option<String>>> =
    BlockingMutex::new(RefCell::new(None));

/// The press policy is in use (pair-esp32).
static PRESS_POLICY: AtomicBool = AtomicBool::new(false);
/// A phone is connected: presses count only then.
static CONNECTED: AtomicBool = AtomicBool::new(false);

/// A confirm press: when it went down (ms since boot), and whether it came over USB.
struct Press {
    at: u64,
    usb: bool,
}

static PRESSES: Channel<CriticalSectionRawMutex, Press, 2> = Channel::new();

/// Work for the Wi-Fi side, which owns the Wi-Fi controller and does the slow network steps.
enum NetRequest {
    Scan,
    Provision { generation: u32, ssid: String, password: String, api_host: &'static str, token: String },
}

enum NetReply {
    Scan(Vec<(String, i8, bool)>),
    Joined { generation: u32, result: Result<String, String> },
    Checked { generation: u32, result: Result<String, String> },
}

static NET_REQUESTS: Channel<CriticalSectionRawMutex, NetRequest, 2> = Channel::new();
static NET_REPLIES: Channel<CriticalSectionRawMutex, NetReply, 4> = Channel::new();

fn now_ms() -> u64 {
    Instant::now().as_millis()
}

fn wipe(text: &mut String) {
    unsafe { text.as_bytes_mut().fill(0) };
}

#[embassy_executor::task]
async fn usb_reader(rx: UsbSerialJtagRx<'static, Async>) {
    line::read_lines(rx, async |command: &str| {
        let (verb, rest) = command.split_once(' ').unwrap_or((command, ""));
        match verb {
            "PING" => {
                let identity = IDENTITY.lock(|cell| cell.borrow().clone());
                line::emit(format!("PONG {VERSION} {identity}")).await
            }
            "SDK_TOKEN" => {
                let token = match rest.trim() {
                    "-" => None,
                    b64 => match BASE64.decode(b64).ok().and_then(|t| String::from_utf8(t).ok()) {
                        Some(t) if valid_sdk_token(&t) => Some(t),
                        _ => return line::emit("ERR bad SDK_TOKEN".to_string()).await,
                    },
                };
                let set = token.is_some();
                SDK_TOKEN.lock(|cell| {
                    if let Some(mut old) = cell.replace(token) {
                        wipe(&mut old);
                    }
                });
                line::emit(format!("SDK_TOKEN_OK {}", set as u8)).await;
            }
            "CONFIRM" => {
                let result = if !PRESS_POLICY.load(Ordering::Relaxed) {
                    "not_needed"
                } else if !CONNECTED.load(Ordering::Relaxed) {
                    "no_session"
                } else if PRESSES.try_send(Press { at: now_ms(), usb: true }).is_err() {
                    "not_confirmed"
                } else {
                    return; // the session answers
                };
                line::emit(format!("CONFIRM_RESULT {result}")).await;
            }
            _ => line::emit("ERR unknown command".to_string()).await,
        }
    })
    .await
}

/// `mgst_` + 43 base64url characters (the last one canonical), as the SDK checks.
fn valid_sdk_token(token: &str) -> bool {
    let Some(body) = token.strip_prefix("mgst_") else { return false };
    body.len() == 43
        && body.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        && b"AEIMQUYcgkosw048".contains(&body.as_bytes()[42])
}

/// The BOOT button (GPIO0, low when pressed): each press, at its down edge, while a phone is
/// connected. The session decides whether it confirms anything.
#[embassy_executor::task]
async fn confirm_button(mut button: Input<'static>) {
    loop {
        button.wait_for_falling_edge().await;
        let at = now_ms();
        if CONNECTED.load(Ordering::Relaxed) {
            let _ = PRESSES.try_send(Press { at, usb: false });
        }
        // Debounce: wait for the release, then let it settle.
        Timer::after_millis(30).await;
        button.wait_for_high().await;
        Timer::after_millis(30).await;
    }
}

#[embassy_executor::task]
async fn net_task(mut runner: NetRunner<'static, Interface>) {
    runner.run().await
}

/// The Wi-Fi side: scans, joins and checks the token, one request at a time.
#[embassy_executor::task]
async fn net_worker(mut wifi: WifiController<'static>, stack: Stack<'static>, tls: &'static Tls<'static>) {
    loop {
        match NET_REQUESTS.receive().await {
            NetRequest::Scan => {
                let found = match with_timeout(Duration::from_secs(15), wifi.scan_async(&ScanConfig::default())).await {
                    Ok(Ok(list)) => list,
                    Ok(Err(e)) => {
                        warn!("Wi-Fi scan failed: {e:?}");
                        Vec::new()
                    }
                    Err(_) => {
                        warn!("Wi-Fi scan timed out");
                        Vec::new()
                    }
                };
                // Strongest first, one entry per name, no hidden networks.
                let mut networks: Vec<(String, i8, bool)> = Vec::new();
                for ap in found {
                    let ssid = ap.ssid.as_str();
                    if ssid.is_empty() || networks.iter().any(|(s, _, _)| s == ssid) {
                        continue;
                    }
                    let secure = !matches!(ap.auth_method, None | Some(AuthenticationMethod::None));
                    networks.push((ssid.to_string(), ap.signal_strength, secure));
                }
                networks.sort_by(|a, b| b.1.cmp(&a.1));
                networks.truncate(MAX_SCAN_RESULTS);
                NET_REPLIES.send(NetReply::Scan(networks)).await;
            }
            NetRequest::Provision { generation, ssid, mut password, api_host, mut token } => {
                let joined = net::join_wifi(&mut wifi, stack, &ssid, &password).await;
                wipe(&mut password);
                let ok = joined.is_ok();
                NET_REPLIES.send(NetReply::Joined { generation, result: joined }).await;
                if ok {
                    let result = net::fetch_vm(stack, tls, api_host, &token).await.map(|vm| vm.id.clone()).map_err(|e| e.to_string());
                    NET_REPLIES.send(NetReply::Checked { generation, result }).await;
                }
                wipe(&mut token);
            }
        }
    }
}

/// The firmware: `flavor` picks the SDK setup it takes; `app_desc` is the image's descriptor
/// (its version and ELF SHA-256).
pub async fn run(spawner: Spawner, flavor: Flavor, app_desc: &'static EspAppDesc) -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: esp_bootloader_esp_idf::RECLAIMED_MEMORY_SIZE);
    esp_alloc::heap_allocator!(size: 176 * 1024);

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
    let tls: &'static Tls<'static> = Box::leak(Box::new(Tls::new(Box::leak(Box::new(Trng::try_new().unwrap()))).unwrap()));

    // The gadget's identity, from the chip's MAC. The Linux version makes it locally administered;
    // the ESP32 firmware takes the Wi-Fi STA MAC as it is (identity.c), which on the ESP32-S3 is
    // the base MAC.
    let base = esp_hal::efuse::base_mac_address();
    let mut octets = [0u8; 6];
    octets.copy_from_slice(base.as_bytes());
    if flavor == Flavor::Linux {
        octets[0] = (octets[0] & 0xFC) | 0x02;
    }
    let mac = octets.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    let suffix = format!("{:02x}{:02x}{:02x}", octets[3], octets[4], octets[5]);
    let node_id = format!("gadget-{suffix}");
    let separator = if flavor == Flavor::Esp32 { "-" } else { "" };
    let name: &'static str =
        Box::leak(format!("MuseGadget{separator}{}", suffix.to_ascii_uppercase()).into_boxed_str());
    IDENTITY.lock(|cell| *cell.borrow_mut() = format!("{} {name} {node_id}", flavor.name()));
    PRESS_POLICY.store(flavor.policy() == Policy::Press, Ordering::Relaxed);
    let identity = Identity {
        node_id: node_id.clone(),
        device_id: format!("hatch-link:{mac}"),
        mac,
        firmware_version: match flavor {
            Flavor::Linux => LINUX_FIRMWARE_VERSION.to_string(),
            Flavor::Esp32 => app_desc.version().to_string(),
        },
    };
    if flavor == Flavor::Esp32 {
        let button = Input::new(peripherals.GPIO0, InputConfig::default().with_pull(Pull::Up));
        spawner.spawn(confirm_button(button).unwrap());
    }

    // Wi-Fi (station) and its network stack.
    let wifi = WifiController::new(peripherals.WIFI, Default::default()).unwrap();
    let seed = u64::from_le_bytes(random(&trng));
    let resources = Box::leak(Box::new(StackResources::<4>::new()));
    let (stack, net_runner) =
        embassy_net::new(Interface::station(), embassy_net::Config::dhcpv4(Default::default()), resources, seed);
    spawner.spawn(net_task(net_runner).unwrap());
    spawner.spawn(net_worker(wifi, stack, tls).unwrap());

    // BLE.
    let transport = BleConnector::new(peripherals.BT, Default::default()).unwrap();
    let controller = ExternalController::<_, 1>::new(transport);
    let host_resources =
        Box::leak(Box::new(HostResources::<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX>::new()));
    let ble = trouble_host::new(controller, host_resources).build();
    let mut peripheral = ble.peripheral();
    let runner = ble.runner();
    let server = Server::new_with_config(GapConfig::Peripheral(PeripheralConfig { name, appearance: &appearance::UNKNOWN }))
        .unwrap();

    line::emit(format!("HELLO {VERSION} {}", flavor.name())).await;
    info!("free heap: {}", esp_alloc::HEAP.free());

    let mut setup = Setup {
        flavor,
        build_sha: app_desc.app_elf_sha256()[..8].iter().map(|b| format!("{b:02x}")).collect(),
        set_up: false,
        session: Session::new(identity, flavor.policy()),
        assembler: Assembler::default(),
        plaintext_blocked: false,
        provisioning: false,
        pending: None,
        trng,
        stack,
    };

    join(ble_task(runner), async {
        loop {
            // The Linux version sends 0x00; the ESP32 firmware 0x01 once it is set up (here: in this boot).
            let flags = if flavor == Flavor::Esp32 && setup.set_up { LINK_ADV_SET_UP } else { 0x00 };
            let (adv_data, adv_len, scan_data, scan_len) = advertisement(name, flags);
            let advertiser = match peripheral
                .advertise(
                    &Default::default(),
                    Advertisement::ConnectableScannableUndirected {
                        adv_data: &adv_data[..adv_len],
                        scan_data: &scan_data[..scan_len],
                    },
                )
                .await
            {
                Ok(advertiser) => advertiser,
                Err(e) => {
                    line::emit(format!("ERR advertise {e:?}")).await;
                    Timer::after_secs(1).await;
                    continue;
                }
            };
            line::emit(format!("READY {name} {node_id}")).await;
            let conn = match advertiser.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    line::emit(format!("ERR accept {e:?}")).await;
                    continue;
                }
            };
            let conn = match conn.with_attribute_server(&server) {
                Ok(conn) => conn,
                Err(e) => {
                    line::emit(format!("ERR gatt {e:?}")).await;
                    continue;
                }
            };
            line::emit("CONN".to_string()).await;
            setup.serve(&server, &conn).await;
        }
    })
    .await;
    unreachable!()
}

async fn ble_task<C: Controller, P: PacketPool>(mut runner: Runner<'_, C, P>) {
    loop {
        if let Err(e) = runner.run().await {
            line::emit(format!("ERR ble {e:?}")).await;
        }
    }
}

fn random<const N: usize>(trng: &Trng) -> [u8; N] {
    let mut out = [0u8; N];
    for chunk in out.chunks_mut(4) {
        let len = chunk.len();
        chunk.copy_from_slice(&trng.random().to_le_bytes()[..len]);
    }
    out
}

/// What provision_v2 gave, kept until the token checks out.
struct Pending {
    access_token: String,
    refresh_token: String,
    username: String,
    api_url: String,
    api_url_v2: String,
    noise_host: String,
    preferred_vm_id: String,
}

impl Drop for Pending {
    fn drop(&mut self) {
        wipe(&mut self.access_token);
        wipe(&mut self.refresh_token);
    }
}

/// Something to do on the connection after handling a message.
enum Out {
    Send(String),
    Raw(Vec<u8>),
    Disconnect(u64),
}

/// The BLE setup commands (SetupController in the official SDK's ble_setup.py).
struct Setup {
    flavor: Flavor,
    /// device_info's `build_sha` in the ESP32 version: 16 hex digits.
    build_sha: String,
    /// A setup finished in this boot (the ESP32 version's advertisement flag).
    set_up: bool,
    session: Session,
    assembler: Assembler,
    plaintext_blocked: bool,
    provisioning: bool,
    pending: Option<Pending>,
    trng: Trng,
    stack: Stack<'static>,
}

impl Setup {
    async fn serve<P: PacketPool>(&mut self, server: &Server<'_>, conn: &GattConnection<'_, '_, P>) {
        let rx_handle = server.setup.rx.handle;
        while PRESSES.try_receive().is_ok() {} // from before this connection
        CONNECTED.store(true, Ordering::Relaxed);
        let reason = loop {
            // The press wait's end, if a session waits for one.
            let deadline = self.session.confirm_deadline();
            let timeout = async {
                match deadline {
                    Some(ms) => Timer::at(Instant::from_millis(ms + 1)).await,
                    None => core::future::pending::<()>().await,
                }
            };
            let outs = match select4(conn.next(), NET_REPLIES.receive(), PRESSES.receive(), timeout).await {
                Either4::First(GattConnectionEvent::Disconnected { reason }) => break reason,
                Either4::First(GattConnectionEvent::Gatt { event }) => {
                    let mut outs = Vec::new();
                    if let GattEvent::Write(write) = &event
                        && write.handle() == rx_handle
                    {
                        let packet = write.with_data(|_, data| data.to_vec());
                        if let Some(message) = self.assembler.feed(&packet) {
                            self.handle_message(&message, false, &mut outs);
                        }
                    }
                    match event.accept() {
                        Ok(reply) => reply.send().await,
                        Err(e) => warn!("GATT reply failed: {e:?}"),
                    }
                    outs
                }
                Either4::First(_) => continue,
                Either4::Second(reply) => {
                    let mut outs = Vec::new();
                    self.handle_net_reply(reply, &mut outs).await;
                    outs
                }
                Either4::Third(press) => {
                    let mut outs = Vec::new();
                    self.handle_press(press, &mut outs).await;
                    outs
                }
                Either4::Fourth(()) => {
                    let mut outs = Vec::new();
                    if let Some(envelope) = self.session.take_confirm_timeout(now_ms()) {
                        info!("no press within the confirm timeout");
                        step("confirm_timeout");
                        outs.push(Out::Send(envelope.to_string()));
                        outs.push(Out::Disconnect(300));
                    }
                    outs
                }
            };
            for out in outs {
                match out {
                    Out::Send(text) => send(server, conn, text.as_bytes(), self.flavor.chunk_gap_ms()).await,
                    Out::Raw(data) => notify(server, conn, &data).await,
                    Out::Disconnect(ms) => {
                        Timer::after_millis(ms).await;
                        conn.raw().disconnect();
                    }
                }
            }
        };
        CONNECTED.store(false, Ordering::Relaxed);
        info!("BLE client disconnected ({reason:?}); clearing pairing session");
        line::emit(format!("DISC {reason:?}")).await;
        self.assembler.reset();
        self.plaintext_blocked = false;
        self.session.reset();
    }

    fn handle_message(&mut self, raw: &[u8], decrypted: bool, outs: &mut Vec<Out>) {
        let Ok(command) = serde_json::from_slice::<Value>(raw) else {
            info!("invalid command JSON ({} bytes)", raw.len());
            self.status("error_invalid_command", 0, outs);
            return;
        };
        let action = command.get("action").and_then(Value::as_str).unwrap_or("");
        info!("RX action: {}{}", if action.is_empty() { "?" } else { action }, if decrypted { " (encrypted)" } else { "" });
        let sensitive = SENSITIVE_ACTIONS.contains(&action);
        let now = now_ms();

        if !decrypted && action == "pairing_client_hello" {
            let secret: [u8; 32] = random(&self.trng);
            let nonce: [u8; 16] = random(&self.trng);
            match self.session.handle_hello(&command, &secret, &nonce, now) {
                Ok(ready) => {
                    self.plaintext_blocked = true;
                    outs.push(Out::Send(ready.to_string()));
                    step("hello");
                }
                Err(status) => self.status(status, 0, outs),
            }
        } else if !decrypted && action == "pairing_encrypted" {
            match self.session.decrypt(&command, now) {
                Ok(plain) => self.handle_message(plain.as_bytes(), true, outs),
                Err(status) => {
                    self.status(status, 0, outs);
                    outs.push(Out::Disconnect(300));
                }
            }
        } else if action == "get_device_info" {
            // Public, so always in plaintext; the app asks again before redoing the handshake.
            outs.push(Out::Send(self.device_info().to_string()));
        } else if !decrypted && self.plaintext_blocked {
            info!("plaintext command ignored after pairing started: {action}");
        } else if !decrypted && sensitive {
            self.status("error_encryption_required", 0, outs);
        } else if decrypted && action == "pairing_client_finished" {
            let generation = self.session.handle_client_finished(&command, now);
            if generation == 0 {
                self.status(protocol::ERROR_DECRYPT, 0, outs);
                outs.push(Out::Disconnect(300));
                return;
            }
            match self.session.policy {
                Policy::App => {
                    info!("pairing confirmed (app consent)");
                    step("confirmed");
                    self.status("pairing_confirmed", generation, outs);
                }
                Policy::Press => {
                    // The prompt goes out before the press counts (app.c's on_pairing_client_finished):
                    // only a press after it confirms.
                    self.status("confirm_required", generation, outs);
                    if self.session.arm(generation, now_ms()) {
                        info!("waiting for the confirm press (BOOT button)");
                        step("confirm_required");
                    }
                }
            }
        } else if decrypted && sensitive && !self.session.confirmed(now) {
            self.status("error_pairing_confirm_required", 0, outs);
        } else if decrypted && action == "wifi_scan" {
            if NET_REQUESTS.try_send(NetRequest::Scan).is_err() {
                self.status("error_operation_in_progress", 0, outs);
            } else {
                step("wifi_scan");
            }
        } else if decrypted && action == "provision_v2" {
            self.handle_provision(&command, outs);
        } else {
            self.status("error_unknown_action", 0, outs);
        }
    }

    /// A press (the BOOT button or `@MG CONFIRM`): confirms a session waiting for one.
    async fn handle_press(&mut self, press: Press, outs: &mut Vec<Out>) {
        let waiting = self.session.confirm_deadline().is_some();
        let generation = self.session.confirm_press(press.at, now_ms());
        let result = if generation != 0 {
            info!("pairing confirmed (press{})", if press.usb { " over USB" } else { "" });
            step("confirmed");
            self.status("pairing_confirmed", generation, outs);
            "confirmed"
        } else if waiting {
            "not_confirmed" // not armed yet, or the press began before the prompt
        } else {
            "not_waiting"
        };
        if press.usb {
            line::emit(format!("CONFIRM_RESULT {result}")).await;
        }
    }

    fn device_info(&self) -> Value {
        let mut info = Map::new();
        info.insert("type".into(), "device_info".into());
        info.insert("node_id".into(), self.session.identity.node_id.clone().into());
        info.insert("version".into(), self.session.identity.firmware_version.clone().into());
        self.session.device_info(&mut info);
        match self.flavor {
            Flavor::Linux => {
                info.insert("build_sha".into(), "".into());
                info.insert("network_ready".into(), self.stack.config_v4().is_some().into());
            }
            Flavor::Esp32 => {
                // As app.c's on_get_device_info and link_pairing_add_device_info.
                info.insert("wifi_auth".into(), WIFI_AUTH.iter().map(|&kind| Value::from(kind)).collect());
                info.insert("build_sha".into(), self.build_sha.clone().into());
            }
        }
        Value::Object(info)
    }

    fn handle_provision(&mut self, command: &Value, outs: &mut Vec<Out>) {
        let text = |key: &str| command.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        let (Some(ssid), Some(password)) =
            (command.get("ssid").and_then(Value::as_str), command.get("password").and_then(Value::as_str))
        else {
            return self.status("error_missing_credentials", 0, outs);
        };
        if text("access_token").is_empty() || text("refresh_token").is_empty() || text("token_type") != "device" {
            return self.status("error_missing_credentials", 0, outs);
        }
        // Refuse the whole setup if it names a server this gadget doesn't send credentials to.
        if !api_allowed(&text("api_url")) || !api_allowed(&text("api_url_v2")) || !noise_allowed(&text("noise_host")) {
            info!("setup named a server this gadget doesn't allow");
            return self.status("error_invalid_host", 0, outs);
        }
        if self.provisioning {
            return self.status("error_operation_in_progress", 0, outs);
        }
        let generation = self.session.mark_provisioning(now_ms());
        if generation == 0 {
            return self.status("error_pairing_confirm_required", 0, outs);
        }
        let preferred = text("preferred_vm_id");
        let pending = Pending {
            access_token: text("access_token"),
            refresh_token: text("refresh_token"),
            username: text("username"),
            api_url: text("api_url"),
            api_url_v2: text("api_url_v2"),
            noise_host: text("noise_host"),
            preferred_vm_id: if (1..=64).contains(&preferred.len()) && preferred.bytes().all(|c| (b'!'..=b'~').contains(&c)) {
                preferred
            } else {
                String::new()
            },
        };
        let api_host = api_host(&pending.api_url_v2);
        let request = NetRequest::Provision {
            generation,
            ssid: ssid.to_string(),
            password: password.to_string(),
            api_host,
            token: pending.access_token.clone(),
        };
        if NET_REQUESTS.try_send(request).is_err() {
            return self.status("error_operation_in_progress", 0, outs);
        }
        self.provisioning = true;
        self.pending = Some(pending);
        step(&format!("wifi_connecting {ssid}"));
        self.status("wifi_connecting", generation, outs);
    }

    async fn handle_net_reply(&mut self, reply: NetReply, outs: &mut Vec<Out>) {
        let now = now_ms();
        match reply {
            NetReply::Scan(networks) => {
                let list: Vec<Value> = networks
                    .into_iter()
                    .map(|(ssid, rssi, secure)| json!({ "ssid": ssid, "rssi": rssi, "secure": secure }))
                    .collect();
                info!("Wi-Fi scan: {} networks", list.len());
                let message = json!({ "type": "wifi_scan_result", "networks": list });
                match self.session.encrypt_json(&message.to_string(), 0, now) {
                    Some(envelope) => outs.push(Out::Send(envelope.to_string())),
                    None => info!("TX wifi_scan_result suppressed: no session"),
                }
            }
            NetReply::Joined { generation, result: Ok(ip) } => {
                step(&format!("wifi_connected {ip}"));
                self.status("wifi_connected", generation, outs);
            }
            NetReply::Joined { generation, result: Err(e) } => {
                warn!("Wi-Fi join failed: {e}");
                step("wifi_failed");
                // Stay in provisioning so the app can retry (as the firmware does).
                self.session.extend_provisioning(generation, now);
                self.status("wifi_failed", generation, outs);
                self.provisioning = false;
            }
            NetReply::Checked { generation, result: Err(e) } => {
                warn!("device token check failed: {e}");
                step("auth_failed");
                self.provisioning = false;
                self.pending = None;
                self.status("auth_failed", generation, outs);
                outs.push(Out::Disconnect(500));
            }
            NetReply::Checked { generation, result: Ok(vm_id) } => {
                self.provisioning = false;
                let pending = self.pending.take();
                match pending {
                    Some(pending) if self.session.is_provisioning(generation, now) => {
                        self.report(&pending).await;
                        self.set_up = true;
                        info!("setup complete (VM {vm_id})");
                        step("auth_ok");
                        self.status("auth_ok", generation, outs);
                    }
                    _ => {
                        self.status("error_storage", generation, outs);
                        outs.push(Out::Disconnect(500));
                    }
                }
            }
        }
    }

    /// Hands the pairing record to the Mac (the ESP32 keeps nothing): pairing.json's fields.
    async fn report(&mut self, p: &Pending) {
        let pairing_id: [u8; 16] = random(&self.trng);
        let https = |url: &str| if url.starts_with("https://") { url.to_string() } else { String::new() };
        let mut record = json!({
            "access_token": p.access_token,
            "refresh_token": p.refresh_token,
            "token_type": "device",
            "username": p.username,
            "api_url": https(&p.api_url),
            "api_url_v2": https(&p.api_url_v2),
            "noise_host": p.noise_host,
            "node_id": self.session.identity.node_id,
            "pairing_id": pairing_id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "sdk_token_hint": SDK_TOKEN.lock(|cell| cell.borrow().as_ref().map(|t| t[..12].to_string())).unwrap_or_else(|| "none".to_string()),
        });
        if !p.preferred_vm_id.is_empty() {
            record["preferred_vm_id"] = p.preferred_vm_id.clone().into();
        }
        // Not in the SDK's record: which setup made it, so the chat firmware takes only the
        // gadget's own (the Linux version's record stays exactly the SDK's).
        if self.flavor == Flavor::Esp32 {
            record["pairing_flow"] = "esp32".into();
        }
        let mut text = record.to_string();
        let encoded = BASE64.encode(text.as_bytes());
        wipe(&mut text);
        if let Some(Value::String(t)) = record.get_mut("access_token") {
            wipe(t);
        }
        if let Some(Value::String(t)) = record.get_mut("refresh_token") {
            wipe(t);
        }
        line::emit(format!("PAIRED {encoded}")).await;
    }

    /// Sends a status: encrypted in a session, else only the plaintext-allowed errors.
    fn status(&mut self, status: &str, generation: u32, outs: &mut Vec<Out>) {
        let envelope =
            SDK_TOKEN.lock(|cell| self.session.encrypt_status(status, cell.borrow().as_deref(), generation, now_ms()));
        if let Some(envelope) = envelope {
            info!("TX status (encrypted #{}): {status}", envelope["counter"].as_str().unwrap_or("?"));
            outs.push(Out::Send(envelope.to_string()));
        } else if generation != 0 || self.plaintext_blocked || !PLAINTEXT_STATUSES.contains(&status) {
            info!("TX status suppressed: {status}");
        } else {
            info!("TX status: {status}");
            outs.push(Out::Raw(status.as_bytes().to_vec()));
        }
    }
}

fn step(what: &str) {
    // Progress for the Mac; queued without waiting (dropped only if the USB queue is full).
    line::try_emit(format!("STEP {what}"));
}

fn api_allowed(url: &str) -> bool {
    url.is_empty() || vm::API_HOSTS.iter().any(|host| url.strip_prefix("https://") == Some(*host))
}

fn noise_allowed(host: &str) -> bool {
    host.is_empty() || vm::NOISE_HOSTS.contains(&host)
}

fn api_host(api_url_v2: &str) -> &'static str {
    let host = api_url_v2.strip_prefix("https://").map(|h| h.trim_end_matches('/'));
    vm::API_HOSTS.iter().find(|&&h| Some(h) == host).copied().unwrap_or(vm::API_HOSTS[0])
}

/// Sends one message as notifications that fit the ATT MTU, `gap_ms` apart.
async fn send<P: PacketPool>(server: &Server<'_>, conn: &GattConnection<'_, '_, P>, data: &[u8], gap_ms: u64) {
    let mtu = conn.raw().att_mtu() as usize;
    let Some(packets) = protocol::encode_chunks(data, mtu) else {
        warn!("message too large to send ({} bytes)", data.len());
        return;
    };
    for (i, packet) in packets.iter().enumerate() {
        if i > 0 {
            Timer::after_millis(gap_ms).await;
        }
        notify(server, conn, packet).await;
    }
}

async fn notify<P: PacketPool>(server: &Server<'_>, conn: &GattConnection<'_, '_, P>, data: &[u8]) {
    store_tx(server, data);
    if let Err(e) = server.setup.tx.notify_raw(conn, data, true).await {
        warn!("notify failed: {e:?}");
    }
}
