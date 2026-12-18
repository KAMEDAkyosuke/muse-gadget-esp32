//! A minimal WebSocket client (RFC 6455) over any async byte stream: binary messages only,
//! pings answered, no fragmentation, no extensions.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use embedded_io_async::{Read, Write};

#[derive(Debug)]
#[allow(dead_code)] // the fields are read through Debug
pub enum Error {
    Io,
    Upgrade(u16),
    Closed(u16),
    Protocol(&'static str),
}

async fn read_exact<S: Read>(stream: &mut S, mut buf: &mut [u8]) -> Result<(), Error> {
    while !buf.is_empty() {
        match stream.read(buf).await {
            Ok(0) | Err(_) => return Err(Error::Io),
            Ok(n) => buf = &mut buf[n..],
        }
    }
    Ok(())
}

async fn write_all<S: Write>(stream: &mut S, data: &[u8]) -> Result<(), Error> {
    stream.write_all(data).await.map_err(|_| Error::Io)
}

/// Escapes a query component as `encodeURIComponent` does.
fn query_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Sends the upgrade for `path?vm_id=...` with the bearer token and waits for `101`.
pub async fn upgrade<S: Read + Write>(stream: &mut S, host: &str, path: &str, vm_id: &str, token: &str) -> Result<(), Error> {
    if token.contains(['\r', '\n']) || host.contains(['\r', '\n']) {
        return Err(Error::Protocol("CR/LF in a header value"));
    }
    let mut request = format!(
        "GET {path}?vm_id={} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\n\
         User-Agent: muse-gadget-esp32/0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        query_escape(vm_id)
    );
    let sent = write_all(stream, request.as_bytes()).await;
    // The request holds the bearer: wipe it.
    unsafe { request.as_bytes_mut().fill(0) };
    sent?;
    stream.flush().await.map_err(|_| Error::Io)?;

    let mut head: Vec<u8> = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 2048 {
            return Err(Error::Protocol("upgrade response too long"));
        }
        let mut byte = [0u8];
        read_exact(stream, &mut byte).await?;
        head.push(byte[0]);
    }
    let status = core::str::from_utf8(&head)
        .ok()
        .and_then(|h| h.split(' ').nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 101 { Err(Error::Upgrade(status)) } else { Ok(()) }
}

/// Sends one masked frame.
pub async fn send<S: Write>(stream: &mut S, opcode: u8, payload: &[u8], mask: [u8; 4]) -> Result<(), Error> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode);
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | len as u8);
    } else if len < 65536 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
    write_all(stream, &frame).await?;
    stream.flush().await.map_err(|_| Error::Io)
}

/// The next binary message; answers pings with `pong_mask`.
pub async fn receive<S: Read + Write>(stream: &mut S, max_len: usize, pong_mask: [u8; 4]) -> Result<Vec<u8>, Error> {
    loop {
        let mut head = [0u8; 2];
        read_exact(stream, &mut head).await?;
        let opcode = head[0] & 0x0F;
        let masked = head[1] & 0x80 != 0;
        let mut len = (head[1] & 0x7F) as u64;
        if len == 126 {
            let mut ext = [0u8; 2];
            read_exact(stream, &mut ext).await?;
            len = u16::from_be_bytes(ext) as u64;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            read_exact(stream, &mut ext).await?;
            len = u64::from_be_bytes(ext);
        }
        let mut mask = [0u8; 4];
        if masked {
            read_exact(stream, &mut mask).await?;
        }
        if len as usize > max_len {
            return Err(Error::Protocol("frame too large"));
        }
        let mut payload = alloc::vec![0u8; len as usize];
        read_exact(stream, &mut payload).await?;
        if masked {
            payload.iter_mut().enumerate().for_each(|(i, b)| *b ^= mask[i & 3]);
        }
        if head[0] & 0x80 == 0 {
            return Err(Error::Protocol("fragmented message"));
        }
        match opcode {
            0x2 => return Ok(payload),
            0x9 => send(stream, 0xA, &payload, pong_mask).await?,
            0xA => {}
            0x8 => {
                let code = if payload.len() >= 2 { u16::from_be_bytes([payload[0], payload[1]]) } else { 0 };
                return Err(Error::Closed(code));
            }
            _ => return Err(Error::Protocol("unexpected opcode")),
        }
    }
}
