#![no_main]
//! Fuzz the REAL SRTP/SRTCP unprotect path
//! (`asterisk_sip::srtp::SrtpCrypto::{unprotect_rtp, unprotect_rtcp}` via the
//! default pure-Rust backend). A fixed test key is installed once; each input
//! is treated as an inbound SRTP/SRTCP packet. Auth will (almost always) fail,
//! but the length/header arithmetic before the auth check runs on raw wire
//! bytes and must never panic. No real key/secret is used.
use libfuzzer_sys::fuzz_target;

use std::sync::{LazyLock, Mutex};

use asterisk_sip::srtp::{create_srtp_crypto, SrtpCrypto, SrtpCryptoSuite, SrtpKeyMaterial};

// Fixed, non-secret test keys: one context per backend (AES-CM and AES-GCM).
fn ctx(suite: SrtpCryptoSuite) -> Mutex<Box<dyn SrtpCrypto>> {
    let km = SrtpKeyMaterial::new(
        suite,
        vec![0x11; suite.key_length()],
        vec![0x22; suite.salt_length()],
    );
    Mutex::new(create_srtp_crypto(km).expect("build srtp ctx"))
}

static CTXS: LazyLock<[Mutex<Box<dyn SrtpCrypto>>; 2]> = LazyLock::new(|| {
    [
        ctx(SrtpCryptoSuite::AesCm128HmacSha1_80),
        ctx(SrtpCryptoSuite::AeadAes128Gcm),
    ]
});

fuzz_target!(|data: &[u8]| {
    for ctx in CTXS.iter() {
        let mut ctx = ctx.lock().unwrap();
        let mut pkt = data.to_vec();
        let _ = ctx.unprotect_rtp(&mut pkt);
        let mut pkt2 = data.to_vec();
        let _ = ctx.unprotect_rtcp(&mut pkt2);
    }
});
