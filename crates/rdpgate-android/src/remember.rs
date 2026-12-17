//! Staying signed in on this phone.
//!
//! After a sign-in that asked to stay signed in, the server remembers the
//! phone and answers with a token. What it takes to open access again with no
//! passphrase or code (the device key and that token) is sealed here, in
//! `remembered.bin`, under a random 32-byte secret. The app keeps that secret
//! encrypted by a key in the phone's Keystore that only works after a
//! fingerprint, face or screen-lock check, and never leaves the phone's secure
//! hardware. Neither file opens anything alone, and a copy of the app's
//! folder is useless on another phone.
//!
//! Like a desktop's hardware IDs, the server ties the token to a digest of
//! this phone's ID for this app (`Settings.Secure.ANDROID_ID`, which changes on
//! a factory reset or with another signing key): when it changes, the phone is
//! forgotten and signs in with passphrase and code again.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rdpgate_client as client;
use rdpgate_core::wire;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const AAD: &[u8] = b"rdpgate-android-remembered-v1";
const NONCE: usize = 24;

/// What [`open`] gives back: enough to open access without a passphrase.
pub struct Remembered {
    pub key: SigningKey,
    pub token: String,
    pub hw: String,
}

fn path(dir: &Path) -> PathBuf {
    dir.join("remembered.bin")
}

/// A digest of this phone's ID for this app, mixed with its device key so it
/// means nothing to anyone else. The ID itself never leaves the phone.
pub fn hardware_digest(device: &VerifyingKey, android_id: &str) -> Option<String> {
    let id = android_id.trim();
    if id.is_empty() {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"rdpgate-hw\0");
    h.update(device.as_bytes());
    h.update(b"android=");
    h.update(id.as_bytes());
    Some(hex::encode(h.finalize()))
}

/// Seals `key` and the server's `token`; returns the secret that opens them,
/// hex-encoded, for the app to keep behind the Keystore.
pub fn seal(dir: &Path, key: &SigningKey, token: &str, hw: &str) -> Result<Zeroizing<String>, String> {
    let secret = Zeroizing::new(rdpgate_core::random_bytes::<32>());
    let nonce = rdpgate_core::random_bytes::<NONCE>();
    let seed = Zeroizing::new(hex::encode(key.to_bytes()));
    let plain = Zeroizing::new(json!({ "key": seed.as_str(), "token": token, "hw": hw }).to_string());
    let aead = XChaCha20Poly1305::new_from_slice(secret.as_ref()).map_err(|_| "could not seal the remembered key")?;
    let n = XNonce::try_from(nonce.as_slice()).map_err(|_| "could not seal the remembered key")?;
    let sealed = aead
        .encrypt(&n, Payload { msg: plain.as_bytes(), aad: AAD })
        .map_err(|_| "could not seal the remembered key")?;
    rdpgate_core::keystore::write_private(&path(dir), &[nonce.as_slice(), &sealed].concat())
        .map_err(|e| format!("could not save the remembered key: {e}"))?;
    Ok(Zeroizing::new(hex::encode(secret.as_ref())))
}

/// Opens what [`seal`] kept with its `secret`, while it is still this phone's
/// device key. Anything else forgets it, so the next sign-in asks for the
/// passphrase and code.
pub fn open(dir: &Path, secret: &str) -> Result<Remembered, String> {
    let opened = (|| {
        let secret = Zeroizing::new(hex::decode(secret.trim()).ok()?);
        let raw = std::fs::read(path(dir)).ok()?;
        let (nonce, sealed) = raw.split_at_checked(NONCE)?;
        let aead = XChaCha20Poly1305::new_from_slice(&secret).ok()?;
        let nonce = XNonce::try_from(nonce).ok()?;
        let plain = Zeroizing::new(aead.decrypt(&nonce, Payload { msg: sealed, aad: AAD }).ok()?);
        let v: Value = serde_json::from_slice(&plain).ok()?;
        let seed = Zeroizing::new(hex::decode(v["key"].as_str()?).ok()?);
        let key = SigningKey::from_bytes(seed.as_slice().try_into().ok()?);
        let same = client::identity(dir).is_ok_and(|id| id.public_key == wire::encode_public_key(&key.verifying_key()));
        let (token, hw) = (v["token"].as_str()?, v["hw"].as_str()?);
        same.then(|| Remembered { key, token: token.into(), hw: hw.into() })
    })();
    opened.ok_or_else(|| {
        forget(dir);
        format!("This phone isn't remembered any more. {}", client::SIGN_IN_AGAIN)
    })
}

/// True when something is remembered (it may still fail to open).
pub fn exists(dir: &Path) -> bool {
    path(dir).exists()
}

pub fn forget(dir: &Path) {
    let _ = std::fs::remove_file(path(dir));
}
