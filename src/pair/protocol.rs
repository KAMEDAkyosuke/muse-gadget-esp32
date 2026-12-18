//! The device side of Muse Gadget BLE pairing (protocol v5, community mode) and the BLE message
//! framing, after the official SDK's `linux/src/musegadget/pairing.py` and `ble_framing.py`, and
//! `esp32/main/link_pairing.c` for the button policy.
//!
//! `pairing_auth` is "none". The policy is either `confirm_app` (the Linux version: a valid
//! client-finished record confirms the session) or `confirm_press` (the ESP32 version: after the
//! client-finished record the device sends `confirm_required`, and only a press on the unit after
//! that confirms, within 60 s). Community pairing keeps the setup secrets from passive
//! eavesdroppers, but it doesn't authenticate the ECDH peer, so it doesn't stop an active
//! man-in-the-middle.
//!
//! Nothing here touches the hardware: the caller passes the time (ms) and random bytes in.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub const VERSION: u64 = 5;
pub const MODEL: &str = "hatch_link";
pub const SUITE: &str = "p256-hkdf-sha256-aes-gcm-v1";
pub const AUTH_COMMUNITY: &str = "none";

/// How a session is confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// `confirm_app`: the client-finished record confirms it (the SDK's Linux version).
    App,
    /// `confirm_press`: a press on the unit after `confirm_required` (the SDK's ESP32 version).
    Press,
}

impl Policy {
    pub fn name(self) -> &'static str {
        match self {
            Policy::App => "confirm_app",
            Policy::Press => "confirm_press",
        }
    }

    /// The transcript's `confirm_timeout_seconds` (PAIRING_CONFIRM_TIMEOUT_SECONDS for a press).
    pub fn confirm_timeout_seconds(self) -> u64 {
        match self {
            Policy::App => 0,
            Policy::Press => CONFIRM_TIMEOUT_MS / 1000,
        }
    }
}

const RECORD_LABEL: &str = "hatch-link ble setup v1";
const SESSION_ID_LABEL: &[u8] = b"hatch-link session id v1";

const CLIENT_FINISHED_TIMEOUT_MS: u64 = 60_000;
/// How long a `confirm_press` session waits for the press (PAIRING_CONFIRM_TIMEOUT_US).
const CONFIRM_TIMEOUT_MS: u64 = 60_000;
const CONFIRMED_TIMEOUT_MS: u64 = 120_000;
const PROVISIONING_TIMEOUT_MS: u64 = 120_000;

pub const ERROR_INVALID_HELLO: &str = "error_pairing_invalid_hello";
pub const ERROR_DECRYPT: &str = "error_pairing_decrypt";

const P256_POINT_BYTES: usize = 65;
const NONCE_BYTES: usize = 16;
const SESSION_ID_BYTES: usize = 16;
const TAG_BYTES: usize = 16;
const MAX_CIPHERTEXT_B64_CHARS: usize = 16384;
const TO_DEVICE: u8 = 0;
const FROM_DEVICE: u8 = 1;

// ---- base64url (no padding), with the firmware's checks -----------------------------------------

pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Rejects what the firmware rejects: length 1..=max_chars, len % 4 != 1, [A-Za-z0-9_-] only.
pub fn b64url_decode(value: Option<&Value>, max_chars: usize) -> Option<Vec<u8>> {
    let text = value?.as_str()?;
    if text.is_empty() || text.len() > max_chars || text.len() % 4 == 1 {
        return None;
    }
    if !text.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
        return None;
    }
    URL_SAFE_NO_PAD.decode(text).ok()
}

// ---- Key schedule -------------------------------------------------------------------------------

/// The canonical v5 transcript (community, epoch 0); its SHA-256 is `transcript_hash`.
#[allow(clippy::too_many_arguments)]
pub fn transcript(
    policy: Policy,
    device_id: &str,
    node_id: &str,
    mac: &str,
    firmware_version: &str,
    mobile_pub: &str,
    device_pub: &str,
    mobile_nonce: &str,
    device_nonce: &str,
) -> String {
    format!(
        "hatch-link-pairing-v{VERSION}\nversion={VERSION}\ninitiator_role=mobile\nresponder_role=link\n\
         device_id={device_id}\nnode_id={node_id}\nmac={mac}\nmodel={MODEL}\nfirmware_version={firmware_version}\n\
         selected_cipher_suite={SUITE}\npairing_auth={AUTH_COMMUNITY}\npairing_auth_epoch=0\n\
         pairing_policy={}\nconfirm_timeout_seconds={}\nmobile_pub={mobile_pub}\ndevice_pub={device_pub}\n\
         mobile_nonce={mobile_nonce}\ndevice_nonce={device_nonce}",
        policy.name(),
        policy.confirm_timeout_seconds(),
    )
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// HKDF-Expand for one 32-byte block.
fn hkdf_expand32(prk: &[u8], info: &[u8]) -> [u8; 32] {
    hmac(prk, &[info, &[1]])
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

#[derive(Debug, PartialEq, Eq)]
pub struct Keys {
    /// Phone -> device records (the device decrypts with it).
    pub mobile_tx: [u8; 32],
    /// Device -> phone records (the device encrypts with it).
    pub mobile_rx: [u8; 32],
    pub session_id: [u8; SESSION_ID_BYTES],
}

pub fn derive_keys(ecdh_secret: &[u8], mobile_nonce: &[u8], device_nonce: &[u8], transcript_hash: &[u8; 32]) -> Keys {
    let salt = sha256(&[mobile_nonce, device_nonce, transcript_hash]);
    let prk = hmac(&salt, &[ecdh_secret]); // HKDF-Extract
    let session_secret = hkdf_expand32(&prk, RECORD_LABEL.as_bytes());
    let mobile_tx = hkdf_expand32(&session_secret, b"mobile->device");
    let mobile_rx = hkdf_expand32(&session_secret, b"device->mobile");
    let id = sha256(&[SESSION_ID_LABEL, transcript_hash, ecdh_secret]);
    let mut session_id = [0u8; SESSION_ID_BYTES];
    session_id.copy_from_slice(&id[..SESSION_ID_BYTES]);
    Keys { mobile_tx, mobile_rx, session_id }
}

pub fn record_nonce(direction: u8, counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = direction;
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

pub fn record_aad(session_id_b64: &str, direction: u8, counter: u64) -> String {
    let dir = if direction == TO_DEVICE { "m2d" } else { "d2m" };
    format!("{RECORD_LABEL}|{session_id_b64}|{dir}|{counter}")
}

/// The device's ECDH: its public key (uncompressed SEC1) and the shared secret's x coordinate.
pub fn ecdh(device_secret: &[u8; 32], mobile_pub: &[u8]) -> Option<([u8; P256_POINT_BYTES], [u8; 32])> {
    let secret = p256::SecretKey::from_slice(device_secret).ok()?;
    let peer = p256::PublicKey::from_sec1_bytes(mobile_pub).ok()?;
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let point = secret.public_key().to_encoded_point(false);
    let mut public = [0u8; P256_POINT_BYTES];
    if point.as_bytes().len() != P256_POINT_BYTES {
        return None;
    }
    public.copy_from_slice(point.as_bytes());
    let mut x = [0u8; 32];
    x.copy_from_slice(shared.raw_secret_bytes().as_slice());
    Some((public, x))
}

// ---- Session ------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    WaitClientFinished,
    /// `confirm_press`: waiting for the press.
    ConfirmRequired,
    Ready,
    Provisioning,
}

pub struct Identity {
    pub node_id: String,
    pub device_id: String,
    pub mac: String,
    pub firmware_version: String,
}

/// One device's pairing state. Methods that advance the handshake return a non-zero
/// *generation*; later work (provisioning) carries it so that work from an older attempt can't
/// act on a newer one.
pub struct Session {
    pub identity: Identity,
    pub policy: Policy,
    generation: u32,
    /// When the press prompt was armed (`confirm_required` sent); only a press after it counts.
    armed_at: Option<u64>,
    state: State,
    deadline: u64,
    rx_key: Option<Aes256Gcm>,
    tx_key: Option<Aes256Gcm>,
    session_id_b64: String,
    rx_counter: u64,
    tx_counter: u64,
}

impl Session {
    pub fn new(identity: Identity, policy: Policy) -> Self {
        Self {
            identity,
            policy,
            generation: 0,
            armed_at: None,
            state: State::Idle,
            deadline: 0,
            rx_key: None,
            tx_key: None,
            session_id_b64: String::new(),
            rx_counter: 0,
            tx_counter: 0,
        }
    }

    /// The pairing fields of the `get_device_info` reply.
    pub fn device_info(&self, info: &mut Map<String, Value>) {
        let id = &self.identity;
        info.insert("device_id".into(), id.device_id.clone().into());
        info.insert("mac".into(), id.mac.clone().into());
        info.insert("model".into(), MODEL.into());
        info.insert("pairing_protocol".into(), VERSION.into());
        info.insert("pairing_auth".into(), AUTH_COMMUNITY.into());
        info.insert("pairing_auth_epoch".into(), 0.into());
        info.insert("pairing_policy".into(), self.policy.name().into());
        info.insert("firmware_version".into(), id.firmware_version.clone().into());
    }

    pub fn state(&mut self, now: u64) -> State {
        self.expire(now);
        self.state
    }

    pub fn confirmed(&mut self, now: u64) -> bool {
        matches!(self.state(now), State::Ready | State::Provisioning)
    }

    pub fn is_current(&self, generation: u32) -> bool {
        generation != 0 && generation == self.generation
    }

    pub fn reset(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.clear();
    }

    /// Starts a session from `pairing_client_hello`; returns `pairing_ready`.
    pub fn handle_hello(
        &mut self,
        message: &Value,
        device_secret: &[u8; 32],
        device_nonce: &[u8; NONCE_BYTES],
        now: u64,
    ) -> Result<Value, &'static str> {
        let version_ok = message.get("version").and_then(Value::as_f64) == Some(VERSION as f64)
            && !message.get("version").is_some_and(Value::is_boolean);
        if !version_ok
            || message.get("pairing_auth").and_then(Value::as_str) != Some(AUTH_COMMUNITY)
            || message.get("pairing_policy").and_then(Value::as_str) != Some(self.policy.name())
        {
            return Err(ERROR_INVALID_HELLO);
        }
        self.reset();
        let mobile_pub = b64url_decode(message.get("mobile_pub"), 4096).ok_or(ERROR_INVALID_HELLO)?;
        let mobile_nonce = b64url_decode(message.get("mobile_nonce"), 4096).ok_or(ERROR_INVALID_HELLO)?;
        if mobile_pub.len() != P256_POINT_BYTES || mobile_pub[0] != 0x04 || mobile_nonce.len() != NONCE_BYTES {
            return Err(ERROR_INVALID_HELLO);
        }
        let (device_pub, ecdh_secret) = ecdh(device_secret, &mobile_pub).ok_or(ERROR_INVALID_HELLO)?;
        let (mobile_pub_b64, device_pub_b64) = (b64url_encode(&mobile_pub), b64url_encode(&device_pub));
        let (mobile_nonce_b64, device_nonce_b64) = (b64url_encode(&mobile_nonce), b64url_encode(device_nonce));
        let id = &self.identity;
        let text = transcript(
            self.policy,
            &id.device_id,
            &id.node_id,
            &id.mac,
            &id.firmware_version,
            &mobile_pub_b64,
            &device_pub_b64,
            &mobile_nonce_b64,
            &device_nonce_b64,
        );
        let transcript_hash = sha256(&[text.as_bytes()]);
        let keys = derive_keys(&ecdh_secret, &mobile_nonce, device_nonce, &transcript_hash);

        self.rx_key = Some(Aes256Gcm::new(&keys.mobile_tx.into()));
        self.tx_key = Some(Aes256Gcm::new(&keys.mobile_rx.into()));
        self.session_id_b64 = b64url_encode(&keys.session_id);
        self.rx_counter = 0;
        self.tx_counter = 0;
        self.state = State::WaitClientFinished;
        self.deadline = now + CLIENT_FINISHED_TIMEOUT_MS;
        Ok(json!({
            "type": "pairing_ready",
            "version": VERSION,
            "device_id": id.device_id,
            "node_id": id.node_id,
            "mac": id.mac,
            "model": MODEL,
            "firmware_version": id.firmware_version,
            "pairing_auth": AUTH_COMMUNITY,
            "pairing_auth_epoch": 0,
            "pairing_policy": self.policy.name(),
            "device_pub": device_pub_b64,
            "device_nonce": device_nonce_b64,
            "transcript_hash": b64url_encode(&transcript_hash),
            "session_id": self.session_id_b64,
        }))
    }

    /// Opens one phone -> device `pairing_encrypted` record. Any failure (another session, a
    /// skipped or replayed counter, a bad tag, expiry) drops the session.
    pub fn decrypt(&mut self, envelope: &Value, now: u64) -> Result<String, &'static str> {
        if self.expire(now) || self.state == State::Idle {
            self.reset();
            return Err(ERROR_DECRYPT);
        }
        let result = self.open(envelope);
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn open(&mut self, envelope: &Value) -> Result<String, &'static str> {
        if envelope.get("session_id").and_then(Value::as_str) != Some(self.session_id_b64.as_str()) {
            return Err(ERROR_DECRYPT);
        }
        let counter = parse_counter(envelope.get("counter")).ok_or(ERROR_DECRYPT)?;
        if counter != self.rx_counter {
            return Err(ERROR_DECRYPT);
        }
        let ciphertext = b64url_decode(envelope.get("ciphertext"), MAX_CIPHERTEXT_B64_CHARS).ok_or(ERROR_DECRYPT)?;
        let tag = b64url_decode(envelope.get("tag"), 4096).ok_or(ERROR_DECRYPT)?;
        if tag.len() != TAG_BYTES {
            return Err(ERROR_DECRYPT);
        }
        let key = self.rx_key.as_ref().ok_or(ERROR_DECRYPT)?;
        let mut sealed = ciphertext;
        sealed.extend_from_slice(&tag);
        let aad = record_aad(&self.session_id_b64, TO_DEVICE, counter);
        let plain = key
            .decrypt(&Nonce::from(record_nonce(TO_DEVICE, counter)), Payload { msg: &sealed, aad: aad.as_bytes() })
            .map_err(|_| ERROR_DECRYPT)?;
        let text = String::from_utf8(plain).map_err(|_| ERROR_DECRYPT)?;
        self.rx_counter += 1;
        Ok(text)
    }

    /// Takes the first record, which must be exactly `{"action":"pairing_client_finished"}`. With
    /// `confirm_app` that confirms the session; with `confirm_press` it waits for the press (send
    /// `confirm_required`, then `arm`). Returns the new generation, or 0 (dropping the session).
    pub fn handle_client_finished(&mut self, command: &Value, now: u64) -> u32 {
        let ok = command.as_object().is_some_and(|o| o.len() == 1)
            && command.get("action").and_then(Value::as_str) == Some("pairing_client_finished")
            && !self.expire(now)
            && self.state == State::WaitClientFinished
            && self.rx_counter == 1;
        if !ok {
            self.reset();
            return 0;
        }
        self.generation = self.generation.wrapping_add(1);
        match self.policy {
            Policy::App => {
                self.state = State::Ready;
                self.deadline = now + CONFIRMED_TIMEOUT_MS;
            }
            Policy::Press => {
                self.state = State::ConfirmRequired;
                self.deadline = now + CONFIRM_TIMEOUT_MS;
            }
        }
        self.generation
    }

    /// `confirm_required` went out: from now on a press confirms, for 60 s
    /// (link_pairing_arm_confirmation). False if the session moved on.
    pub fn arm(&mut self, generation: u32, now: u64) -> bool {
        let ok = self.is_current(generation) && !self.expire(now) && self.state == State::ConfirmRequired;
        if ok {
            self.armed_at = Some(now);
            self.deadline = now + CONFIRM_TIMEOUT_MS;
        }
        ok
    }

    /// A press that went down at `pressed_at`: confirms an armed session if it came after the
    /// prompt (an order check, no timing). Returns the new generation, or 0.
    pub fn confirm_press(&mut self, pressed_at: u64, now: u64) -> u32 {
        let ok = !self.expire(now)
            && self.state == State::ConfirmRequired
            && self.armed_at.is_some_and(|armed| pressed_at >= armed);
        if !ok {
            return 0;
        }
        self.generation = self.generation.wrapping_add(1);
        self.state = State::Ready;
        self.armed_at = None;
        self.deadline = now + CONFIRMED_TIMEOUT_MS;
        self.generation
    }

    /// Whether the session waits for a press, and until when.
    pub fn confirm_deadline(&self) -> Option<u64> {
        (self.state == State::ConfirmRequired).then_some(self.deadline)
    }

    /// Once the press wait has run out: the sealed `pairing_confirm_timeout` status (the SDK seals
    /// it past the deadline too), and the session is dropped. None while it hasn't run out.
    pub fn take_confirm_timeout(&mut self, now: u64) -> Option<Value> {
        if self.state != State::ConfirmRequired || now <= self.deadline {
            return None;
        }
        let message = json!({ "type": "status", "status": "pairing_confirm_timeout" }).to_string();
        let envelope = self.seal(&message);
        self.reset();
        envelope
    }

    /// Moves a confirmed session into provisioning; returns its generation (0 if not confirmed).
    pub fn mark_provisioning(&mut self, now: u64) -> u32 {
        if !self.expire(now) && self.state == State::Ready {
            self.generation = self.generation.wrapping_add(1);
            self.state = State::Provisioning;
            self.deadline = now + PROVISIONING_TIMEOUT_MS;
        }
        if self.state == State::Provisioning { self.generation } else { 0 }
    }

    pub fn extend_provisioning(&mut self, generation: u32, now: u64) -> bool {
        let valid = self.is_provisioning(generation, now);
        if valid {
            self.deadline = now + PROVISIONING_TIMEOUT_MS;
        }
        valid
    }

    pub fn is_provisioning(&mut self, generation: u32, now: u64) -> bool {
        self.is_current(generation) && !self.expire(now) && self.state == State::Provisioning
    }

    /// Seals a device -> phone record; None without a session or for an older generation.
    pub fn encrypt_json(&mut self, plaintext: &str, generation: u32, now: u64) -> Option<Value> {
        if (generation != 0 && generation != self.generation) || self.expire(now) || self.state == State::Idle {
            return None;
        }
        self.seal(plaintext)
    }

    fn seal(&mut self, plaintext: &str) -> Option<Value> {
        let key = self.tx_key.as_ref()?;
        let counter = self.tx_counter;
        let aad = record_aad(&self.session_id_b64, FROM_DEVICE, counter);
        let mut sealed = key
            .encrypt(
                &Nonce::from(record_nonce(FROM_DEVICE, counter)),
                Payload { msg: plaintext.as_bytes(), aad: aad.as_bytes() },
            )
            .ok()?;
        let tag = sealed.split_off(sealed.len() - TAG_BYTES);
        self.tx_counter += 1;
        Some(json!({
            "type": "pairing_encrypted",
            "session_id": self.session_id_b64,
            "counter": counter.to_string(),
            "ciphertext": b64url_encode(&sealed),
            "tag": b64url_encode(&tag),
        }))
    }

    /// A `status` record; `pairing_confirmed` carries the SDK token, if any (apps read only type
    /// and status, so older ones ignore it).
    pub fn encrypt_status(&mut self, status: &str, sdk_token: Option<&str>, generation: u32, now: u64) -> Option<Value> {
        let mut message = json!({ "type": "status", "status": status });
        if let Some(token) = sdk_token.filter(|t| !t.is_empty() && status == "pairing_confirmed") {
            message["sdk_token"] = token.into();
        }
        self.encrypt_json(&message.to_string(), generation, now)
    }

    fn clear(&mut self) {
        self.state = State::Idle;
        self.armed_at = None;
        self.deadline = 0;
        self.rx_key = None;
        self.tx_key = None;
        self.session_id_b64.clear();
        self.rx_counter = 0;
        self.tx_counter = 0;
    }

    /// Drops the keys once expired (keeping the generation, so owners can tell).
    fn expire(&mut self, now: u64) -> bool {
        if self.state == State::Idle || now <= self.deadline {
            return false;
        }
        self.clear();
        true
    }
}

fn parse_counter(value: Option<&Value>) -> Option<u64> {
    let text = value?.as_str()?;
    if text.is_empty() || !text.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse().ok() // 2^64 and up: None
}

// ---- BLE framing --------------------------------------------------------------------------------

/// Both directions: `0xFE, chunk index, chunk count, fragment`. A write or notification that
/// doesn't start with 0xFE is a whole message.
pub const CHUNK_MAGIC: u8 = 0xFE;
const HEADER_BYTES: usize = 3;
const MAX_PACKET_BYTES: usize = 160;
const MAX_CHUNKS: usize = 255;
pub const MAX_MESSAGE_BYTES: usize = 8192;

/// Packets that each fit one notification at `mtu`; None if there would be too many.
pub fn encode_chunks(data: &[u8], mtu: usize) -> Option<Vec<Vec<u8>>> {
    let notify_max = (if mtu > 3 { mtu - 3 } else { 20 }).min(MAX_PACKET_BYTES);
    let usable = notify_max - HEADER_BYTES;
    let mut fragments: Vec<&[u8]> = data.chunks(usable).collect();
    if fragments.is_empty() {
        fragments.push(&[]);
    }
    if fragments.len() > MAX_CHUNKS {
        return None;
    }
    let total = fragments.len() as u8;
    Some(
        fragments
            .iter()
            .enumerate()
            .map(|(i, fragment)| {
                let mut packet = alloc::vec![CHUNK_MAGIC, i as u8, total];
                packet.extend_from_slice(fragment);
                packet
            })
            .collect(),
    )
}

/// Reassembles chunked writes in order. Index 0 or a new count starts a new message; out-of-order
/// or oversized messages are dropped.
#[derive(Default)]
pub struct Assembler {
    buffer: Vec<u8>,
    total: usize,
    next: usize,
}

impl Assembler {
    pub fn reset(&mut self) {
        self.buffer.fill(0);
        self.buffer.clear();
        self.total = 0;
        self.next = 0;
    }

    pub fn feed(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < HEADER_BYTES || packet[0] != CHUNK_MAGIC {
            return Some(packet.to_vec());
        }
        let (index, count) = (packet[1] as usize, packet[2] as usize);
        let fragment = &packet[HEADER_BYTES..];
        if count == 0 {
            self.reset();
            return None;
        }
        if index == 0 || count != self.total {
            self.reset();
            self.total = count;
        }
        if index != self.next || index >= self.total || self.buffer.len() + fragment.len() > MAX_MESSAGE_BYTES {
            self.reset();
            return None;
        }
        self.buffer.extend_from_slice(fragment);
        self.next = index + 1;
        if self.next < self.total {
            return None;
        }
        let message = core::mem::take(&mut self.buffer);
        self.reset();
        Some(message)
    }
}
