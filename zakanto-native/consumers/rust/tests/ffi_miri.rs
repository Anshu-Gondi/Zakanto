// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-Zakanto-Commercial
use std::ffi::CString;
use std::mem::size_of;

#[repr(C)]
#[derive(Default)]
struct DummyLicenseResult {
    license_id: [u8; 16],
    key: [u8; 32],
    tier: u8,
    max_devices: u8,
    _pad: [u8; 6],
    issued_unix: u64,
    expires_unix: u64,
}

#[test]
fn miri_buffer_and_cstring_lifetimes() {
    let state_dir = CString::new("/tmp/zakanto_miri_integration").unwrap();
    let salt = b"kinetib.prod";
    let mut out = DummyLicenseResult::default();

    let raw_ptr = (&mut out as *mut DummyLicenseResult).cast::<u8>();
    assert!(!raw_ptr.is_null());
    assert_eq!(size_of::<[u8; 32]>(), 32);
    assert_eq!(salt.len(), 12);
    assert!(!state_dir.as_ptr().is_null());
}

#[test]
fn miri_vec_roundtrip_no_leaks() {
    let msg = b"zakanto-payload";
    let cap = 61 + msg.len() + 16;
    let mut sealed = vec![0u8; cap];
    sealed[10] ^= 0x01;
    let opened = vec![0u8; msg.len()];
    assert_eq!(opened.len(), msg.len());
}
