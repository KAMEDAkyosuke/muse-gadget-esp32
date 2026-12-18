//! The USB line protocol: one message per line on the built-in USB Serial/JTAG.
//!
//! Lines this firmware writes start with `@MG `; log records go out as plain lines, so the Mac
//! tells them apart. Writes go through a queue drained by one task, so no caller ever waits on a
//! Mac that isn't reading (log lines are dropped when the queue is full; protocol lines wait).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use esp_hal::Async;
use esp_hal::usb::usb_serial_jtag::{UsbSerialJtagRx, UsbSerialJtagTx};

const QUEUE_LINES: usize = 48;
const MAX_LINE: usize = 4096;

static OUT: Channel<CriticalSectionRawMutex, String, QUEUE_LINES> = Channel::new();

/// Queues a protocol line (`@MG ` is prepended), waiting for room.
pub async fn emit(line: String) {
    OUT.send(format!("@MG {line}")).await;
}

/// Queues a protocol line without waiting; dropped if the queue is full.
pub fn try_emit(line: String) {
    let _ = OUT.try_send(format!("@MG {line}"));
}

#[embassy_executor::task]
pub async fn writer(mut tx: UsbSerialJtagTx<'static, Async>) {
    loop {
        let mut line = OUT.receive().await;
        line.push('\n');
        let mut data = line.as_bytes();
        while !data.is_empty() {
            match tx.write_async(data).await {
                Ok(n) => data = &data[n..],
                Err(_) => break,
            }
        }
        let _ = tx.flush_async().await;
    }
}

/// Reads lines and hands each `@MG ` line (without the prefix) to `handle`.
pub async fn read_lines(mut rx: UsbSerialJtagRx<'static, Async>, mut handle: impl AsyncFnMut(&str)) -> ! {
    let mut line: Vec<u8> = Vec::with_capacity(256);
    let mut overflow = false;
    let mut chunk = [0u8; 64];
    loop {
        let n = match rx.read_async(&mut chunk).await {
            Ok(n) => n,
            Err(_) => continue,
        };
        for &byte in &chunk[..n] {
            match byte {
                b'\r' => {}
                b'\n' => {
                    if !overflow
                        && let Ok(text) = core::str::from_utf8(&line)
                        && let Some(command) = text.strip_prefix("@MG ")
                    {
                        handle(command).await;
                    }
                    line.fill(0); // a line may have held a secret
                    line.clear();
                    overflow = false;
                }
                _ if line.len() < MAX_LINE => line.push(byte),
                _ => overflow = true,
            }
        }
    }
}

/// `log` records as plain lines on the same USB link.
struct UsbLogger;

impl log::Log for UsbLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            let _ = OUT.try_send(format!("{} {}: {}", record.level(), record.target(), record.args()));
        }
    }

    fn flush(&self) {}
}

pub fn init_logger() {
    static LOGGER: UsbLogger = UsbLogger;
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(log::LevelFilter::Info);
}
