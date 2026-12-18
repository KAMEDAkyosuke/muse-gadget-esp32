//! Noise_XX_25519_AESGCM_SHA256 initiator and the Muse VM transport framing, ported from the
//! official Linux SDK (muse-gadget-sdk `linux/src/musegadget/noise/`: noise_xx.py, framing.py,
//! envelope.py, transport.py).
//!
//! Each WebSocket binary message after the handshake is one AES-GCM record (empty AD) of a
//! `NoiseTransportFrame` (protobuf), whose payload is a `ServiceRequest` (to the VM) or
//! `ServiceResponse` (from it) wrapping a `ServiceFrame`: an HTTP-like request, response, body
//! chunk or reset on a numbered stream.

use alloc::vec::Vec;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

const PROTOCOL_NAME: &[u8] = b"Noise_XX_25519_AESGCM_SHA256";
const DH_LEN: usize = 32;
const TAG_LEN: usize = 16;
const MAX_CHUNK_PAYLOAD: usize = 65489;
const MAX_TOTAL_CHUNKS: u32 = 256;
const MAX_ASSEMBLY_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Decrypt,
    LowOrderKey,
    TooShort,
    Proto,
    Framing,
}

// ---- Symmetric state ----------------------------------------------------------------------------

struct Cipher {
    key: Option<Aes256Gcm>,
    n: u64,
}

impl Cipher {
    const fn empty() -> Self {
        Self { key: None, n: 0 }
    }

    fn with_key(key: &[u8; 32]) -> Self {
        Self { key: Some(Aes256Gcm::new(key.into())), n: 0 }
    }

    fn nonce(&mut self) -> [u8; 12] {
        let mut iv = [0u8; 12];
        iv[4..].copy_from_slice(&self.n.to_be_bytes());
        self.n += 1;
        iv
    }

    fn encrypt(&mut self, ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        if self.key.is_none() {
            return plaintext.to_vec();
        }
        let iv = self.nonce();
        let key = self.key.as_ref().unwrap();
        key.encrypt(&Nonce::from(iv), Payload { msg: plaintext, aad: ad }).expect("AES-GCM seal")
    }

    fn decrypt(&mut self, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        if self.key.is_none() {
            return Ok(ciphertext.to_vec());
        }
        let iv = self.nonce();
        let key = self.key.as_ref().unwrap();
        key.decrypt(&Nonce::from(iv), Payload { msg: ciphertext, aad: ad }).map_err(|_| Error::Decrypt)
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Noise's HKDF with two outputs.
fn hkdf2(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac(chaining_key, &[ikm]);
    let out1 = hmac(&temp, &[&[1]]);
    let out2 = hmac(&temp, &[&out1, &[2]]);
    (out1, out2)
}

struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    cipher: Cipher,
}

impl SymmetricState {
    fn new() -> Self {
        let mut h = [0u8; 32];
        h[..PROTOCOL_NAME.len()].copy_from_slice(PROTOCOL_NAME);
        let mut state = Self { ck: h, h, cipher: Cipher::empty() };
        state.mix_hash(b""); // empty prologue
        state
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, k) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.cipher = Cipher::with_key(&k);
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let h = self.h;
        let ciphertext = self.cipher.encrypt(&h, plaintext);
        self.mix_hash(&ciphertext);
        ciphertext
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let h = self.h;
        let plaintext = self.cipher.decrypt(&h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    fn split(&self) -> (Cipher, Cipher) {
        let (k1, k2) = hkdf2(&self.ck, b"");
        (Cipher::with_key(&k1), Cipher::with_key(&k2))
    }
}

fn dh(secret: &StaticSecret, public: &[u8]) -> Result<[u8; 32], Error> {
    let public: [u8; 32] = public.try_into().map_err(|_| Error::TooShort)?;
    let shared = secret.diffie_hellman(&PublicKey::from(public));
    if !shared.was_contributory() {
        return Err(Error::LowOrderKey); // low-order point: an all-zero shared secret
    }
    Ok(*shared.as_bytes())
}

// ---- Handshake ----------------------------------------------------------------------------------

/// The XX initiator: `-> e`, `<- e, ee, s, es`, `-> s, se`.
pub struct Handshake {
    ss: SymmetricState,
    e: StaticSecret,
    re: [u8; 32],
}

impl Handshake {
    /// Starts the handshake with an ephemeral key made from `ephemeral_seed`; returns message 1.
    pub fn start(ephemeral_seed: [u8; 32]) -> (Self, Vec<u8>) {
        let mut ss = SymmetricState::new();
        let e = StaticSecret::from(ephemeral_seed);
        let e_pub = PublicKey::from(&e);
        ss.mix_hash(e_pub.as_bytes());
        let payload = ss.encrypt_and_hash(b""); // no key yet: empty
        let mut msg1 = e_pub.as_bytes().to_vec();
        msg1.extend_from_slice(&payload);
        (Self { ss, e, re: [0; 32] }, msg1)
    }

    /// Reads message 2; returns the responder's payload.
    pub fn read_message2(&mut self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        if msg.len() < DH_LEN + DH_LEN + TAG_LEN + TAG_LEN {
            return Err(Error::TooShort);
        }
        self.re.copy_from_slice(&msg[..DH_LEN]);
        self.ss.mix_hash(&msg[..DH_LEN]);
        let ee = dh(&self.e, &self.re)?;
        self.ss.mix_key(&ee);
        let rs = self.ss.decrypt_and_hash(&msg[DH_LEN..DH_LEN + DH_LEN + TAG_LEN])?;
        let es = dh(&self.e, &rs)?;
        self.ss.mix_key(&es);
        self.ss.decrypt_and_hash(&msg[DH_LEN + DH_LEN + TAG_LEN..])
    }

    /// Writes message 3 with a fresh static key from `static_seed` and an empty payload (the VM
    /// bearer at the WebSocket upgrade is what authenticates the device); returns it with the
    /// transport.
    pub fn write_message3(mut self, static_seed: [u8; 32]) -> Result<(Vec<u8>, Transport), Error> {
        let s = StaticSecret::from(static_seed);
        let mut msg3 = self.ss.encrypt_and_hash(PublicKey::from(&s).as_bytes());
        let se = dh(&s, &self.re)?;
        self.ss.mix_key(&se);
        msg3.extend_from_slice(&self.ss.encrypt_and_hash(b""));
        let (send, recv) = self.ss.split();
        Ok((msg3, Transport { send, recv, assembly: None }))
    }
}

// ---- Protobuf (the few wire forms the envelopes use) -------------------------------------------

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_DELIMITED: u8 = 2;
const WIRE_I32: u8 = 5;

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn put_key(out: &mut Vec<u8>, field: u32, wire: u8) {
    put_varint(out, ((field as u64) << 3) | wire as u64);
}

fn put_uint(out: &mut Vec<u8>, field: u32, value: u64) {
    put_key(out, field, WIRE_VARINT);
    put_varint(out, value);
}

fn put_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    put_key(out, field, WIRE_DELIMITED);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Skipped,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64, Error> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self.data.get(self.pos).ok_or(Error::Proto)?;
            self.pos += 1;
            value |= ((byte & 0x7F) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Error::Proto)
    }

    /// The next field as (number, value), or None at the end.
    fn next(&mut self) -> Result<Option<(u32, Value<'a>)>, Error> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = (key >> 3) as u32;
        let value = match (key & 7) as u8 {
            WIRE_VARINT => Value::Varint(self.varint()?),
            WIRE_DELIMITED => {
                let len = self.varint()? as usize;
                let end = self.pos.checked_add(len).filter(|&e| e <= self.data.len()).ok_or(Error::Proto)?;
                let bytes = &self.data[self.pos..end];
                self.pos = end;
                Value::Bytes(bytes)
            }
            WIRE_I64 => {
                self.pos += 8;
                Value::Skipped
            }
            WIRE_I32 => {
                self.pos += 4;
                Value::Skipped
            }
            _ => return Err(Error::Proto),
        };
        if self.pos > self.data.len() {
            return Err(Error::Proto);
        }
        Ok(Some((field, value)))
    }
}

// ---- Service frames -----------------------------------------------------------------------------

#[derive(Clone, Copy)]
#[repr(u32)]
pub enum Service {
    Daemon = 0,
    Gadget = 6,
}

pub struct Header<'a> {
    pub key: &'a str,
    pub value: &'a str,
}

/// A frame from the VM.
#[derive(Debug)]
pub enum Inbound {
    Response { stream_id: i64, status: i32, body: Vec<u8>, end_body: bool },
    BodyChunk { stream_id: i64, data: Vec<u8>, end_body: bool },
    Reset { stream_id: i64, code: i32 },
}

fn encode_request(stream_id: i64, verb: &str, path: &str, headers: &[Header], body: &[u8], end_body: bool) -> Vec<u8> {
    let mut request = Vec::new();
    put_bytes(&mut request, 1, verb.as_bytes());
    put_bytes(&mut request, 2, path.as_bytes());
    for header in headers {
        let mut h = Vec::new();
        put_bytes(&mut h, 1, header.key.as_bytes());
        put_bytes(&mut h, 2, header.value.as_bytes());
        put_bytes(&mut request, 3, &h);
    }
    if !body.is_empty() {
        put_bytes(&mut request, 4, body);
    }
    if end_body {
        put_uint(&mut request, 5, 1);
    }
    let mut frame = Vec::new();
    put_uint(&mut frame, 1, stream_id as u64);
    put_bytes(&mut frame, 2, &request);
    frame
}

fn encode_body_chunk(stream_id: i64, data: &[u8], end_body: bool) -> Vec<u8> {
    let mut chunk = Vec::new();
    if !data.is_empty() {
        put_bytes(&mut chunk, 1, data);
    }
    if end_body {
        put_uint(&mut chunk, 2, 1);
    }
    let mut frame = Vec::new();
    put_uint(&mut frame, 1, stream_id as u64);
    put_bytes(&mut frame, 4, &chunk);
    frame
}

fn decode_frame(data: &[u8]) -> Result<Option<Inbound>, Error> {
    let mut reader = Reader::new(data);
    let mut stream_id = 0i64;
    let mut kind = None;
    while let Some((field, value)) = reader.next()? {
        match (field, value) {
            (1, Value::Varint(v)) => stream_id = v as i64,
            (n @ 2..=5, Value::Bytes(b)) => kind = Some((n, b)),
            _ => {}
        }
    }
    let Some((kind, body)) = kind else { return Ok(None) };
    let mut reader = Reader::new(body);
    Ok(match kind {
        3 => {
            let (mut status, mut bytes, mut end) = (0i32, Vec::new(), false);
            while let Some((field, value)) = reader.next()? {
                match (field, value) {
                    (1, Value::Varint(v)) => status = v as i32,
                    (3, Value::Bytes(b)) => bytes = b.to_vec(),
                    (4, Value::Varint(v)) => end = v != 0,
                    _ => {}
                }
            }
            Some(Inbound::Response { stream_id, status, body: bytes, end_body: end })
        }
        4 => {
            let (mut bytes, mut end) = (Vec::new(), false);
            while let Some((field, value)) = reader.next()? {
                match (field, value) {
                    (1, Value::Bytes(b)) => bytes = b.to_vec(),
                    (2, Value::Varint(v)) => end = v != 0,
                    _ => {}
                }
            }
            Some(Inbound::BodyChunk { stream_id, data: bytes, end_body: end })
        }
        5 => {
            let mut code = 0i32;
            while let Some((field, value)) = reader.next()? {
                if let (1, Value::Varint(v)) = (field, value) {
                    code = v as i32;
                }
            }
            Some(Inbound::Reset { stream_id, code })
        }
        _ => return Err(Error::Proto), // a request from the server
    })
}

// ---- Transport ----------------------------------------------------------------------------------

struct Assembly {
    chunk_id: u64,
    total: u32,
    next: u32,
    data: Vec<u8>,
}

pub struct Transport {
    send: Cipher,
    recv: Cipher,
    assembly: Option<Assembly>,
}

impl Transport {
    /// Encrypts a request frame for `service`; returns the WebSocket messages (one per chunk).
    pub fn request(
        &mut self,
        service: Service,
        stream_id: i64,
        verb: &str,
        path: &str,
        headers: &[Header],
        body: &[u8],
        end_body: bool,
        chunk_id: u64,
    ) -> Vec<Vec<u8>> {
        let frame = encode_request(stream_id, verb, path, headers, body, end_body);
        self.seal(service, &frame, chunk_id)
    }

    pub fn body_chunk(&mut self, service: Service, stream_id: i64, data: &[u8], end_body: bool, chunk_id: u64) -> Vec<Vec<u8>> {
        let frame = encode_body_chunk(stream_id, data, end_body);
        self.seal(service, &frame, chunk_id)
    }

    fn seal(&mut self, service: Service, frame: &[u8], chunk_id: u64) -> Vec<Vec<u8>> {
        let mut envelope = Vec::new();
        if service as u32 != 0 {
            put_uint(&mut envelope, 1, service as u64);
        }
        put_bytes(&mut envelope, 2, frame);
        let chunks: Vec<&[u8]> = envelope.chunks(MAX_CHUNK_PAYLOAD).collect();
        let total = chunks.len() as u64;
        chunks
            .iter()
            .enumerate()
            .map(|(index, chunk)| {
                let mut noise_frame = Vec::new();
                if chunk_id != 0 {
                    put_uint(&mut noise_frame, 1, chunk_id);
                }
                if index != 0 {
                    put_uint(&mut noise_frame, 2, index as u64);
                }
                put_uint(&mut noise_frame, 3, total);
                put_bytes(&mut noise_frame, 4, chunk);
                self.send.encrypt(b"", &noise_frame)
            })
            .collect()
    }

    /// Decrypts one WebSocket message; returns a frame once one is complete.
    pub fn receive(&mut self, ciphertext: &[u8]) -> Result<Option<Inbound>, Error> {
        let plain = self.recv.decrypt(b"", ciphertext)?;
        let mut reader = Reader::new(&plain);
        let (mut chunk_id, mut index, mut total, mut payload): (u64, u32, u32, &[u8]) = (0, 0, 1, &[]);
        while let Some((field, value)) = reader.next()? {
            match (field, value) {
                (1, Value::Varint(v)) => chunk_id = v,
                (2, Value::Varint(v)) => index = v as u32,
                (3, Value::Varint(v)) => total = v as u32,
                (4, Value::Bytes(b)) => payload = b,
                _ => {}
            }
        }
        if total == 0 || total > MAX_TOTAL_CHUNKS || index >= total {
            return Err(Error::Framing);
        }
        let envelope = if total == 1 {
            payload.to_vec()
        } else {
            // Chunks of one message arrive in order on the WebSocket.
            let assembly = self.assembly.get_or_insert(Assembly { chunk_id, total, next: 0, data: Vec::new() });
            if assembly.chunk_id != chunk_id || assembly.total != total || assembly.next != index {
                self.assembly = None;
                return Err(Error::Framing);
            }
            assembly.data.extend_from_slice(payload);
            assembly.next += 1;
            if assembly.data.len() > MAX_ASSEMBLY_BYTES {
                self.assembly = None;
                return Err(Error::Framing);
            }
            if assembly.next < total {
                return Ok(None);
            }
            self.assembly.take().unwrap().data
        };
        // ServiceResponse { 1: payload }
        let mut reader = Reader::new(&envelope);
        let mut frame: &[u8] = &[];
        while let Some((field, value)) = reader.next()? {
            if let (1, Value::Bytes(b)) = (field, value) {
                frame = b;
            }
        }
        if frame.is_empty() {
            return Err(Error::Proto);
        }
        decode_frame(frame)
    }
}
