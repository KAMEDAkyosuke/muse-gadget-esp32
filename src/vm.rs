//! The device-token calls, as the official SDK's ESP32 firmware makes them (`esp32/main/vm_api.c`):
//! `GET <api root>/fetch_vms` with the access token, then the VM to dial from `vm_list`; and
//! `POST <api root>/device_token/refresh` with the refresh token when fetch_vms refuses the access
//! token.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use embedded_io_async::{Read, Write};
use serde_json::Value;

const FETCH_PATH: &str = "/fetch_vms";
const REFRESH_PATH: &str = "/device_token/refresh";
const MAX_RESPONSE: usize = 32 * 1024;
/// 2024-01-01T00:00:00Z: a server `Date` before this is not believed (vm_api.c).
const MIN_DATE: u64 = 1_704_067_200;
/// The longest `expires_in` taken: ten years (vm_api.c's parse_token_pair).
const MAX_EXPIRES_IN: u64 = 10 * 366 * 86_400;

/// API bases and Noise hosts the SDK allows (`muse_server_hosts.h`); anything else falls back to
/// the default, as there.
pub const API_HOSTS: &[&str] = &["api.muse.ai", "hatch-api.meta.ai"];
pub const NOISE_HOSTS: &[&str] = &["hatch.metaaivm.com"];

/// How a device-token call failed.
pub enum ApiError {
    /// The server refused the token: HTTP 401 or 403. From fetch_vms both mean "refresh first";
    /// from refresh, 401 means the pair is revoked and 403 is not proof of that (vm_api.c).
    Refused(u16),
    /// Failed before the server could use the request: no connection, the request not sent whole,
    /// or (from refresh) a 4xx or 503, which the token service sends for "not used, try again"
    /// (vm_api.c's request_unused).
    Unused(String),
    /// Anything else (no answer, other statuses, a body that can't be read). From refresh: the
    /// server may have rotated the pair, so the refresh token sent may now be one behind.
    Failed(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Refused(status) => write!(f, "HTTP {status}: token refused"),
            ApiError::Unused(text) | ApiError::Failed(text) => f.write_str(text),
        }
    }
}

impl From<String> for ApiError {
    fn from(text: String) -> Self {
        ApiError::Failed(text)
    }
}

impl From<&str> for ApiError {
    fn from(text: &str) -> Self {
        ApiError::Failed(text.to_string())
    }
}

pub struct Vm {
    pub id: String,
    pub token: String,
}

impl Drop for Vm {
    fn drop(&mut self) {
        unsafe { self.token.as_bytes_mut().fill(0) };
    }
}

/// A rotated pair from `/device_token/refresh`.
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    /// When the access token expires, in unix seconds: the server's `Date` plus `expires_in`, or 0
    /// when either is missing (the board has no clock). Metadata only: the SDK refreshes when a
    /// token is refused, not on a timer.
    pub access_expires_at: u64,
}

impl Drop for Tokens {
    fn drop(&mut self) {
        unsafe {
            self.access_token.as_bytes_mut().fill(0);
            self.refresh_token.as_bytes_mut().fill(0);
        }
    }
}

/// Sends the lookup on an open TLS stream to `host` and picks the VM: the one marked default,
/// else the first with an address and a token.
pub async fn fetch<S: Read + Write>(stream: &mut S, host: &str, access_token: &str) -> Result<Vm, ApiError> {
    let mut auth = format!("Bearer {access_token}");
    let response = exchange(stream, "GET", host, FETCH_PATH, &auth, None).await;
    unsafe { auth.as_bytes_mut().fill(0) };
    let mut response = response?;
    let result = match response.status {
        401 | 403 => Err(ApiError::Refused(response.status)),
        200 => pick(&response.body).map_err(ApiError::Failed),
        status => Err(ApiError::Failed(format!("fetch_vms: HTTP {status}"))),
    };
    response.body.fill(0); // holds the VM tokens
    result
}

/// Rotates the pair, as the ESP32 firmware does: only the refresh-token leg
/// (`Authorization: Bearer hatch_refresh:<raw>`), never the access token, which mints a pair every
/// endpoint then rejects (app.c). Body `{"device_id":<node id>}`, plus `"sdk_token"` if given.
///
/// The server has used `refresh_token` once this answers 2xx: the new pair must be kept, or only
/// the previous refresh token (accepted once more) is left.
pub async fn refresh<S: Read + Write>(
    stream: &mut S,
    host: &str,
    refresh_token: &str,
    node_id: &str,
    sdk_token: Option<&str>,
) -> Result<Tokens, ApiError> {
    // The raw token is what follows the last ':' (make_refresh_bearer).
    let raw = refresh_token.rsplit(':').next().unwrap_or("");
    if raw.is_empty() || raw.contains(['\r', '\n']) {
        return Err(ApiError::Unused("bad refresh token".into()));
    }
    let mut auth = format!("Bearer hatch_refresh:{raw}");
    let mut body = serde_json::json!({ "device_id": node_id });
    if let Some(sdk_token) = sdk_token {
        body["sdk_token"] = sdk_token.into();
    }
    let mut body = body.to_string();
    let response = exchange(stream, "POST", host, REFRESH_PATH, &auth, Some(&body)).await;
    unsafe {
        auth.as_bytes_mut().fill(0);
        body.as_bytes_mut().fill(0);
    }
    let mut response = response?;
    let result = match response.status {
        401 | 403 => Err(ApiError::Refused(response.status)),
        // A 2xx is a rotation done: one whose pair can't be read is a pair lost.
        200..=299 => parse_tokens(&response.body, response.date),
        status @ (400..=499 | 503) => Err(ApiError::Unused(format!("refresh: HTTP {status}"))),
        status => Err(ApiError::Failed(format!("refresh: HTTP {status}"))),
    };
    response.body.fill(0); // holds the new pair
    result
}

struct Response {
    status: u16,
    /// The `Date` header in unix seconds, if present and believable.
    date: Option<u64>,
    body: Vec<u8>,
}

/// One HTTP/1.1 request on an open TLS stream (`Connection: close`), read to the end.
async fn exchange<S: Read + Write>(
    stream: &mut S,
    method: &str,
    host: &str,
    path: &str,
    authorization: &str,
    body: Option<&str>,
) -> Result<Response, ApiError> {
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {authorization}\r\n\
         X-API-Version: 1.0.0\r\nUser-Agent: muse-gadget-esp32/0.1\r\nAccept: application/json\r\n\
         Connection: close\r\n"
    );
    match body {
        Some(body) => {
            request.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()));
            request.push_str(body);
        }
        None => request.push_str("\r\n"),
    }
    let sent = stream.write_all(request.as_bytes()).await;
    unsafe { request.as_bytes_mut().fill(0) }; // holds a token
    // Not flushed yet: the request is still in the TLS buffer, so the server has none of it.
    sent.map_err(|e| ApiError::Unused(format!("send: {e:?}")))?;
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
                    response.fill(0);
                    return Err("response too large".into());
                }
                if body_complete(&response) {
                    break;
                }
            }
            Err(e) => {
                if body_complete(&response) {
                    break;
                }
                response.fill(0);
                return Err(format!("receive: {e:?}").into());
            }
        }
    }
    let parsed = parse_http(&response);
    response.fill(0);
    parsed.ok_or_else(|| "malformed HTTP response".into())
}

/// `access_token` and `refresh_token` (both non-empty strings), and the expiry from `expires_in`
/// (a whole number of seconds, 1 s to ten years) counted from the server's `Date`.
fn parse_tokens(body: &[u8], date: Option<u64>) -> Result<Tokens, ApiError> {
    let mut data: Value = serde_json::from_slice(body).map_err(|_| "refresh: not JSON")?;
    let mut take = |key: &str| match data.get_mut(key) {
        Some(Value::String(text)) if !text.is_empty() && !text.contains(['\r', '\n']) => Some(core::mem::take(text)),
        _ => None,
    };
    let (Some(access_token), Some(refresh_token)) = (take("access_token"), take("refresh_token")) else {
        return Err("refresh: response missing the token pair".into());
    };
    let expires_in = data.get("expires_in").and_then(Value::as_u64).filter(|s| (1..=MAX_EXPIRES_IN).contains(s));
    let access_expires_at = match (date, expires_in) {
        (Some(date), Some(expires_in)) => date + expires_in,
        _ => 0,
    };
    Ok(Tokens { access_token, refresh_token, access_expires_at })
}

/// An IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) in unix seconds.
fn parse_date(text: &str) -> Option<u64> {
    let mut parts = text.split_ascii_whitespace();
    let _weekday = parts.next()?;
    let day: u64 = parts.next()?.parse().ok()?;
    const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let month_name = parts.next()?;
    let month = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(month_name))? as u64 + 1;
    let year: u64 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':').map(|v| v.parse::<u64>().ok());
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    if !(1..=31).contains(&day) || year < 1970 || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm), March-based years.
    let (y, m) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146_097 + doe).checked_sub(719_468)?;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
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

fn parse_http(response: &[u8]) -> Option<Response> {
    let (head, start) = split_head(response)?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    let date = header(&head, "date").and_then(parse_date).filter(|&d| d >= MIN_DATE);
    let raw = &response[start..];
    let body = if header(&head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        dechunk(raw)?
    } else if let Some(len) = header(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        raw.get(..len)?.to_vec()
    } else {
        raw.to_vec()
    };
    Some(Response { status, date, body })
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
    // An error only when error_title or backend_error_code is a string (vm_api.c).
    if data.get("error_title").is_some_and(Value::is_string) || data.get("backend_error_code").is_some_and(Value::is_string) {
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
