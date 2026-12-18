//! Wi-Fi, TCP and TLS helpers shared by the firmwares that go online.

use alloc::format;
use alloc::string::{String, ToString};

use embassy_net::Stack;
use embassy_net::tcp::TcpSocket;
use embassy_time::{Duration, Timer, with_timeout};
use esp_radio::wifi::sta::StationConfig;
use esp_radio::wifi::{AuthenticationMethodConfig, Config, WifiController};
use log::warn;
use mbedtls_rs::{Certificate, ClientSessionConfig, Session, SessionConfig, Tls, X509};
use tinyrlibc as _; // the C library Mbed TLS links against

use crate::vm;

/// Roots for the API and Noise hosts' chains (DigiCert Global Root G2 today) and a few others.
const CA_ROOTS: &str = concat!(include_str!("../certs/ca-roots.pem"), "\0");

/// Joins `ssid` (WPA/WPA2, or open for an empty password) and waits for a DHCP lease; returns the
/// address.
pub async fn join_wifi(
    wifi: &mut WifiController<'static>,
    stack: Stack<'static>,
    ssid: &str,
    password: &str,
) -> Result<String, String> {
    let auth = if password.is_empty() {
        AuthenticationMethodConfig::Open
    } else {
        AuthenticationMethodConfig::WpaWpa2Personal(password.try_into().map_err(|_| "bad password".to_string())?)
    };
    let config = Config::Station(
        StationConfig::default()
            .with_ssid(ssid.try_into().map_err(|_| "bad SSID".to_string())?)
            .with_authentication(auth),
    );
    // Leave any earlier network, and abort an attempt still pending from a timed-out join:
    // otherwise the next connect fails.
    let _ = with_timeout(Duration::from_secs(5), wifi.disconnect_async()).await;
    wifi.set_config(&config).map_err(|e| format!("{e:?}"))?;
    // esp-radio's default is 5 dBm, which some access points don't hear; use ESP-IDF's 20 dBm.
    let _ = wifi.set_max_tx_power(80);
    let mut last = String::new();
    for _ in 0..3 {
        match with_timeout(Duration::from_secs(20), wifi.connect_async()).await {
            Ok(Ok(_)) => {
                for _ in 0..40 {
                    if let Some(config) = stack.config_v4() {
                        return Ok(config.address.address().to_string());
                    }
                    Timer::after_millis(500).await;
                }
                return Err("no DHCP lease".to_string());
            }
            Ok(Err(e)) => last = format!("{e:?}"),
            Err(_) => {
                last = "timed out".to_string();
                let _ = with_timeout(Duration::from_secs(5), wifi.disconnect_async()).await;
            }
        }
        warn!("Wi-Fi join attempt failed: {last}");
        Timer::after_secs(1).await;
    }
    Err(last)
}

pub async fn tcp_connect<'a>(
    stack: Stack<'static>,
    host: &str,
    rx_buf: &'a mut [u8],
    tx_buf: &'a mut [u8],
) -> Result<TcpSocket<'a>, String> {
    let ip = *stack
        .dns_query(host, embassy_net::dns::DnsQueryType::A)
        .await
        .map_err(|e| format!("DNS {host}: {e:?}"))?
        .first()
        .ok_or_else(|| format!("DNS {host}: no address"))?;
    let mut socket = TcpSocket::new(stack, rx_buf, tx_buf);
    socket.set_timeout(Some(Duration::from_secs(30)));
    socket.connect((ip, 443)).await.map_err(|e| format!("TCP {host}: {e:?}"))?;
    Ok(socket)
}

/// A client config that checks the chain against CA_ROOTS and the name against `name`.
pub fn tls_config(name: &core::ffi::CStr) -> Result<SessionConfig<'_>, String> {
    let ca = Certificate::new(X509::PEM(core::ffi::CStr::from_bytes_with_nul(CA_ROOTS.as_bytes()).unwrap()))
        .map_err(|e| format!("CA roots: {e:?}"))?;
    Ok(SessionConfig::Client(ClientSessionConfig {
        ca_chain: Some(ca),
        server_name: Some(name),
        ..ClientSessionConfig::new()
    }))
}

/// Opens a TLS session to `$host`:443 as `$session` and runs `$body` with it. A failure to open
/// it is `ApiError::Unused`: nothing has been sent yet.
macro_rules! with_api_session {
    ($stack:expr, $tls:expr, $host:expr, |$session:ident| $body:expr) => {{
        use vm::ApiError::Unused;
        let mut rx_buf = alloc::vec![0u8; 8192];
        let mut tx_buf = alloc::vec![0u8; 2048];
        let mut socket = tcp_connect($stack, $host, &mut rx_buf, &mut tx_buf).await.map_err(Unused)?;
        let name = alloc::ffi::CString::new($host).map_err(|_| Unused("bad host".into()))?;
        let config = tls_config(&name).map_err(Unused)?;
        let mut $session =
            Session::new($tls.reference(), &mut socket, &config).map_err(|e| Unused(format!("TLS: {e:?}")))?;
        $session.connect().await.map_err(|e| Unused(format!("TLS handshake with {}: {e:?}", $host)))?;
        let result = $body;
        let _ = $session.close().await;
        result
    }};
}

/// The VM lookup (`GET <api>/fetch_vms`) on its own TLS connection.
pub async fn fetch_vm(stack: Stack<'static>, tls: &Tls<'static>, api_host: &str, token: &str) -> Result<vm::Vm, vm::ApiError> {
    with_api_session!(stack, tls, api_host, |session| vm::fetch(&mut session, api_host, token).await)
}

/// The token rotation (`POST <api>/device_token/refresh`) on its own TLS connection.
pub async fn refresh_tokens(
    stack: Stack<'static>,
    tls: &Tls<'static>,
    api_host: &str,
    refresh_token: &str,
    node_id: &str,
    sdk_token: Option<&str>,
) -> Result<vm::Tokens, vm::ApiError> {
    with_api_session!(stack, tls, api_host, |session| {
        vm::refresh(&mut session, api_host, refresh_token, node_id, sdk_token).await
    })
}
