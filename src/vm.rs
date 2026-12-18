//! The VM lookup the official SDK does before every session (`muse_api.fetch_vms_with_status`):
//! `GET <api root>/fetch_vms` with the device token, then the VM to dial from `vm_list`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use embedded_io_async::{Read, Write};
use serde_json::Value;

const FETCH_PATH: &str = "/fetch_vms";
const MAX_RESPONSE: usize = 32 * 1024;

/// API bases and Noise hosts the SDK allows (`server_hosts.py`); anything else falls back to the
/// default, as there.
pub const API_HOSTS: &[&str] = &["api.muse.ai", "hatch-api.meta.ai"];
pub const NOISE_HOSTS: &[&str] = &["hatch.metaaivm.com"];

pub struct Vm {
    pub id: String,
    pub token: String,
}

impl Drop for Vm {
    fn drop(&mut self) {
        unsafe { self.token.as_bytes_mut().fill(0) };
    }
}

/// Sends the lookup on an open TLS stream to `host` and picks the VM: the one marked default,
/// else the first with an address and a token.
pub async fn fetch<S: Read + Write>(stream: &mut S, host: &str, device_token: &str) -> Result<Vm, String> {
    let mut request = format!(
        "GET {FETCH_PATH} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {device_token}\r\n\
         X-API-Version: 1.0.0\r\nUser-Agent: muse-gadget-esp32/0.1\r\nAccept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    let sent = stream.write_all(request.as_bytes()).await;
    unsafe { request.as_bytes_mut().fill(0) }; // holds the device token
    sent.map_err(|e| format!("send: {e:?}"))?;
    stream.flush().await.map_err(|e| format!("send: {e:?}"))?;

    // Read to the end (Connection: close); an abrupt close after a full body is fine.
    let mut response = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
                if response.len() > MAX_RESPONSE {
                    return Err("response too large".to_string());
                }
                if body_complete(&response) {
                    break;
                }
            }
            Err(e) => {
                if body_complete(&response) {
                    break;
                }
                return Err(format!("receive: {e:?}"));
            }
        }
    }
    let result = match parse_http(&response) {
        None => Err("malformed HTTP response".to_string()),
        Some((401, _)) => Err("HTTP 401: device token rejected (pair again)".to_string()),
        Some((200, mut body)) => {
            let vm = pick(&body);
            body.fill(0);
            vm
        }
        Some((status, _)) => Err(format!("HTTP {status}")),
    };
    response.fill(0); // holds the VM tokens
    result
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Head lines, lower-cased, and where the body starts.
fn split_head(response: &[u8]) -> Option<(String, usize)> {
    let end = find(response, b"\r\n\r\n")?;
    Some((String::from_utf8_lossy(&response[..end]).to_ascii_lowercase(), end + 4))
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == name).then(|| value.trim())
    })
}

fn body_complete(response: &[u8]) -> bool {
    let Some((head, start)) = split_head(response) else { return false };
    if let Some(len) = header(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        return response.len() >= start + len;
    }
    if header(&head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        return dechunk(&response[start..]).is_some();
    }
    false
}

/// A complete chunked body, or None if it isn't complete (or is malformed).
fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = find(data, b"\r\n")?;
        let size_text = core::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(body);
        }
        if data.len() < size + 2 {
            return None;
        }
        body.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

fn parse_http(response: &[u8]) -> Option<(u16, Vec<u8>)> {
    let (head, start) = split_head(response)?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    let raw = &response[start..];
    let body = if header(&head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        dechunk(raw)?
    } else if let Some(len) = header(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        raw.get(..len)?.to_vec()
    } else {
        raw.to_vec()
    };
    Some((status, body))
}

/// The session id for an entry: `vm_id`, else the first host label of its URL
/// (`muse_api.vm_session_id`).
fn session_id(entry: &Value) -> Option<String> {
    if let Some(id) = entry.get("vm_id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return Some(id.to_string());
    }
    let url = entry.get("vm_ws_url").or(entry.get("vm_url")).and_then(Value::as_str)?;
    let host = url.split_once("://")?.1;
    let (label, _) = host.split_once('.')?;
    (!label.is_empty() && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then(|| label.to_string())
}

fn pick(body: &[u8]) -> Result<Vm, String> {
    let mut data: Value = serde_json::from_slice(body).map_err(|_| "fetch_vms: not JSON".to_string())?;
    if data.get("error_title").is_some_and(|v| !v.is_null()) || data.get("backend_error_code").is_some_and(|v| !v.is_null()) {
        let title = data.get("error_title").and_then(Value::as_str).unwrap_or("");
        return Err(format!("fetch_vms error: {title}"));
    }
    let list = data.get_mut("vm_list").and_then(Value::as_array_mut).ok_or("fetch_vms: no vm_list")?;
    let usable = |e: &Value| {
        e.get("vm_auth_token").and_then(Value::as_str).is_some_and(|t| !t.is_empty())
            && (e.get("vm_ws_url").or(e.get("vm_url")).is_some())
            && session_id(e).is_some()
    };
    let index = list
        .iter()
        .position(|e| usable(e) && e.get("default").and_then(Value::as_bool).unwrap_or(false))
        .or_else(|| list.iter().position(usable))
        .ok_or("fetch_vms: no VM leased to this device")?;
    let id = session_id(&list[index]).unwrap();
    let token = list[index].get("vm_auth_token").and_then(Value::as_str).unwrap().to_string();
    if token.contains(['\r', '\n']) {
        return Err("fetch_vms: bad token".to_string());
    }
    // Wipe the parsed copies of every token.
    for entry in list.iter_mut() {
        if let Some(Value::String(t)) = entry.get_mut("vm_auth_token") {
            unsafe { t.as_bytes_mut().fill(0) };
        }
    }
    Ok(Vm { id, token })
}
