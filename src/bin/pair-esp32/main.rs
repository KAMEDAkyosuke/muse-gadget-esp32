//! pair-esp32: Muse Link setup the way the SDK's ESP32 firmware takes it (`esp32/main`): the
//! gadget's own setup, confirmed with the BOOT button. The chat firmware then uses its pairing
//! record on the ESP32. See src/pair/mod.rs.

#![no_std]
#![no_main]

extern crate alloc;

#[path = "../../pair/mod.rs"]
mod pair;

use embassy_executor::Spawner;

esp_bootloader_esp_idf::esp_app_desc!();

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    pair::run(spawner, pair::Flavor::Esp32, &ESP_APP_DESC).await
}
