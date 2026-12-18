#![no_std]
//! Shared by the firmwares.

extern crate alloc;

pub mod line;

#[cfg(feature = "ble")]
pub mod gatt;
#[cfg(feature = "net")]
pub mod net;
#[cfg(feature = "net")]
pub mod vm;
