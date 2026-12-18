//! The Muse Link setup GATT service and its advertisement (muse-gadget-sdk
//! `linux/src/musegadget/ble_server.py`, `protocols/README.md` "Gadget setup v2").

use trouble_host::prelude::*;

/// The largest value written to RX or notified on TX.
pub const PACKET_MAX: usize = 512;

/// 7fdd3d1c-38ea-46cf-8b46-314ecf5f240c in advertising (little-endian) order.
pub const SERVICE_UUID_LE: [u8; 16] = [
    0x0c, 0x24, 0x5f, 0xcf, 0x4e, 0x31, 0x46, 0x8b, 0xcf, 0x46, 0xea, 0x38, 0x1c, 0x3d, 0xdd, 0x7f,
];

#[gatt_server]
pub struct Server {
    pub setup: SetupService,
}

#[gatt_service(uuid = "7fdd3d1c-38ea-46cf-8b46-314ecf5f240c")]
pub struct SetupService {
    /// RX: the phone writes here.
    #[characteristic(uuid = "4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01", write, write_without_response)]
    pub rx: heapless::Vec<u8, PACKET_MAX>,
    /// TX: notified to the phone; a read returns the last value.
    #[characteristic(uuid = "d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c", read, notify)]
    pub tx: heapless::Vec<u8, PACKET_MAX>,
}

/// The advertisement (flags, setup service UUID, manufacturer data `FF FF <flags>`) and the scan
/// response (the name), with their lengths.
pub fn advertisement(name: &str, flags: u8) -> ([u8; 31], usize, [u8; 31], usize) {
    let mut adv_data = [0u8; 31];
    let mut scan_data = [0u8; 31];
    let adv_len = AdStructure::encode_slice(
        &[
            AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
            AdStructure::CompleteServiceUuids128(&[SERVICE_UUID_LE]),
            AdStructure::ManufacturerSpecificData { company_identifier: 0xFFFF, payload: &[flags] },
        ],
        &mut adv_data,
    )
    .unwrap();
    let scan_len = AdStructure::encode_slice(&[AdStructure::CompleteLocalName(name.as_bytes())], &mut scan_data).unwrap();
    (adv_data, adv_len, scan_data, scan_len)
}

/// Keeps the last TX value for reads.
pub fn store_tx(server: &Server<'_>, data: &[u8]) {
    if let Ok(value) = heapless::Vec::<u8, PACKET_MAX>::from_slice(data) {
        let _ = server.set(&server.setup.tx, &value);
    }
}
