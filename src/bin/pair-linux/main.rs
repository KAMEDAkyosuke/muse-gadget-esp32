//! pair-linux: Muse Link setup the way the SDK's Linux version takes it (`linux/src/musegadget`):
//! the setup of a PC, done through the ESP32 because a Mac can't advertise as the gadget itself.
//! The pairing record it hands the Mac is the SDK's, for the SDK's Linux client on the PC
//! (`musegadget run`, then `musegadget send-user-msg`). See src/pair/mod.rs.

#![no_std]
#![no_main]

extern crate alloc;

#[path = "../../pair/mod.rs"]
mod pair;

use embassy_executor::Spawner;

esp_bootloader_esp_idf::esp_app_desc!();

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    pair::run(spawner, pair::Flavor::Linux, &ESP_APP_DESC).await
}
