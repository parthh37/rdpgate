//! RDP Gate for Android: the same client library as the desktop apps
//! (finding the server, checking its pinned identity, signing in, checking
//! the Remote Desktop certificate), behind a small JNI interface for the
//! Kotlin app in `android/`.
//!
//! Every call takes and returns strings. The result is always a JSON object:
//! `{"ok":true, …}` or `{"ok":false,"error":"…"}`, so the Kotlin side needs no
//! JNI object handling and nothing here can throw into the JVM. The calls
//! block (Argon2id and the network take seconds): run them off the main thread.
//!
//! The decrypted device key is held only in memory, between a sign-in and
//! [`forget`], so that access can be closed again without asking for the
//! passphrase twice. It is zeroized when dropped.

use ed25519_dalek::SigningKey;
use rdpgate_client::{self as client, ClientConfig, Grant, RdpCheck};
use rdpgate_core::wire;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

mod jni_api;

/// The key unlocked at the last sign-in, and the folder it belongs to.
static KEY: Mutex<Option<(PathBuf, SigningKey)>> = Mutex::new(None);

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

fn fail(e: impl Into<String>) -> Value {
    json!({ "ok": false, "error": e.into() })
}

fn held_key(dir: &Path) -> Option<SigningKey> {
    let held = KEY.lock().unwrap_or_else(|e| e.into_inner());
    held.as_ref().filter(|(d, _)| d == dir).map(|(_, k)| k.clone())
}

fn hold_key(dir: &Path, key: SigningKey) {
    *KEY.lock().unwrap_or_else(|e| e.into_inner()) = Some((dir.to_path_buf(), key));
}

pub fn version() -> Value {
    json!({ "ok": true, "version": client::VERSION })
}

/// What the app shows: set up or not, the device key to enroll, the server card.
pub fn status(dir: &Path) -> Value {
    let set_up = client::is_set_up(dir);
    let cfg = client::load_config(dir).ok();
    let id = client::identity(dir).ok();
    let server = cfg.as_ref().and_then(|c| client::card(c).ok()).map(|c| wire::fingerprint(&c.server_key()));
    json!({
        "ok": true,
        "setUp": set_up,
        "device": cfg.as_ref().map(|c| c.device.clone()),
        "publicKey": id.as_ref().map(|i| i.public_key.clone()),
        "fingerprint": id.as_ref().map(|i| i.fingerprint.clone()),
        "enrollCommand": id.as_ref().map(client::Identity::enroll_command),
        "rdpUsername": cfg.as_ref().and_then(|c| c.rdp_username.clone()),
        "hasCard": server.is_some(),
        "serverFingerprint": server,
        "signedIn": held_key(dir).is_some(),
    })
}

/// Makes this phone's device key, encrypted with `passphrase`.
pub fn create_device(dir: &Path, device: &str, passphrase: &str, rdp_username: &str) -> Value {
    let user = Some(rdp_username.trim().to_string()).filter(|u| !u.is_empty());
    match client::create_device(dir, device.trim(), user, passphrase, false) {
        Ok(id) => json!({
            "ok": true,
            "enrollCommand": id.enroll_command(),
            "device": id.device,
            "publicKey": id.public_key,
            "fingerprint": id.fingerprint,
        }),
        Err(e) => fail(e),
    }
}

/// Saves the server card; returns the server's fingerprint to compare.
pub fn set_card(dir: &Path, card: &str) -> Value {
    match client::set_card(dir, card.trim()) {
        Ok(fp) => json!({ "ok": true, "serverFingerprint": fp }),
        Err(e) => fail(e),
    }
}

pub fn set_rdp_username(dir: &Path, user: &str) -> Value {
    match client::set_rdp_username(dir, user) {
        Ok(()) => json!({ "ok": true }),
        Err(e) => fail(e),
    }
}

/// Passphrase + 6-digit code: finds and verifies the server, opens access
/// for this phone's address, then checks the Remote Desktop certificate.
/// A certificate that isn't the server's is an error with `interception`.
pub fn sign_in(dir: &Path, passphrase: &str, code: &str) -> Value {
    let cfg = match client::load_config(dir) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    if let Err(e) = client::card(&cfg) {
        return fail(e);
    }
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return fail("Enter the 6-digit code from your authenticator app.");
    }
    // Never ask to be remembered: there is no hardware-bound key store here yet.
    let cfg = ClientConfig { keep_signed_in: false, ..cfg };
    let key = match client::unlock(dir, passphrase) {
        Ok(k) => k,
        Err(e) => return fail(e),
    };
    let rt = runtime();
    let grant = match rt.block_on(client::sign_in(dir, &cfg, &key, code)) {
        Ok(g) => g,
        Err(e) => return fail(e),
    };
    hold_key(dir, key);
    let check = match rt.block_on(client::verify_rdp(&grant)) {
        Ok(c) => c,
        Err(e) => return json!({ "ok": false, "error": e, "interception": true }),
    };
    // Reload: signing in saved where the server was found.
    let cfg = client::load_config(dir).unwrap_or(cfg);
    let file = match client::write_rdp_file(dir, &cfg, &grant).and_then(|p| std::fs::read_to_string(p).map_err(|e| e.to_string())) {
        Ok(t) => t,
        Err(e) => return fail(format!("Could not write the connection file: {e}")),
    };
    let (rdp_check, note) = match check {
        RdpCheck::Verified => ("verified", None),
        RdpCheck::Unchecked(why) => ("unchecked", Some(why)),
    };
    json!({
        "ok": true,
        "ip": grant.ip,
        "expires": grant.expires,
        "hardExpires": grant.hard_expires,
        "whileConnected": grant.while_connected(),
        "rdpTarget": grant.rdp_target().to_string(),
        "rdpCheck": rdp_check,
        "rdpCheckNote": note,
        "rdpUri": rdp_uri(&grant, cfg.rdp_username.as_deref()),
        "rdpFile": file,
    })
}

/// Closes access again, with the key unlocked at sign-in.
pub fn lock(dir: &Path) -> Value {
    let Some(key) = held_key(dir) else { return fail("Sign in first: closing access needs this phone's key.") };
    let cfg = match client::load_config(dir) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    match runtime().block_on(client::lock(dir, &cfg, &key)) {
        Ok(ip) => json!({ "ok": true, "ip": ip }),
        Err(e) => fail(e),
    }
}

/// Drops the unlocked key from memory.
pub fn forget() -> Value {
    KEY.lock().unwrap_or_else(|e| e.into_inner()).take();
    json!({ "ok": true })
}

/// Removes this phone's key, settings and server card.
pub fn reset(dir: &Path) -> Value {
    forget();
    match std::fs::remove_dir_all(dir) {
        Ok(()) => json!({ "ok": true }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({ "ok": true }),
        Err(e) => fail(format!("Could not remove this phone's key: {e}")),
    }
}

/// The legacy `rdp://` URI that Microsoft's Remote Desktop clients on
/// Android, iOS and macOS accept: `rdp://full%20address=s:host:port&…`.
/// Only what every client understands goes in; the .rdp file has the rest.
fn rdp_uri(grant: &Grant, user: Option<&str>) -> String {
    let mut parts = vec![format!("full%20address=s:{}", uri_value(&grant.rdp_target().to_string()))];
    if let Some(u) = user.filter(|u| !u.is_empty()) {
        parts.push(format!("username=s:{}", uri_value(u)));
    }
    format!("rdp://{}", parts.join("&"))
}

/// Percent-encodes what would end or confuse a value. IPv6 brackets and the
/// port colon stay as they are, as Remote Desktop expects them.
fn uri_value(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~:[]@\\".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("rdpgate-android-{}", rdpgate_core::random_token::<6>()))
    }

    fn grant(addr: &str, rdp_port: u16) -> Grant {
        Grant {
            ip: "198.51.100.4".into(),
            expires: 0,
            hard_expires: None,
            server_addr: addr.parse().unwrap(),
            rdp_port,
            rdp_cert_sha256: None,
            source: None,
            auto: None,
            remembered: false,
            through: None,
        }
    }

    #[test]
    fn rdp_uri_for_ipv4_and_ipv6() {
        assert_eq!(rdp_uri(&grant("192.0.2.10:47443", 3389), None), "rdp://full%20address=s:192.0.2.10:3389");
        assert_eq!(
            rdp_uri(&grant("[2001:db8::1]:47443", 3390), Some("PC\\alice smith")),
            "rdp://full%20address=s:[2001:db8::1]:3390&username=s:PC\\alice%20smith"
        );
        assert_eq!(uri_value("a&b=c#d%"), "a%26b%3Dc%23d%25");
    }

    #[test]
    fn set_up_card_and_reset() {
        let dir = temp_dir();
        let s = status(&dir);
        assert_eq!((s["ok"].as_bool(), s["setUp"].as_bool(), s["hasCard"].as_bool()), (Some(true), Some(false), Some(false)));

        assert_eq!(create_device(&dir, "phone", "short", "")["ok"], false);
        let made = create_device(&dir, "phone", "long enough passphrase", " alice ");
        assert_eq!(made["ok"], true, "{made}");
        assert!(made["publicKey"].as_str().unwrap().starts_with("rdpgate-ed25519:"));
        let s = status(&dir);
        assert_eq!((s["setUp"].as_bool(), s["rdpUsername"].as_str()), (Some(true), Some("alice")));
        assert_eq!(s["publicKey"], made["publicKey"]);
        let line = format!("rdpgate-server device-add phone {}", made["publicKey"].as_str().unwrap());
        assert_eq!((s["enrollCommand"].as_str(), made["enrollCommand"].as_str()), (Some(line.as_str()), Some(line.as_str())));
        assert_eq!(s["signedIn"], false);

        assert_eq!(set_card(&dir, "rdpgate-card:nonsense")["ok"], false);
        let server = SigningKey::from_bytes(&rdpgate_core::random_bytes::<32>());
        let card = rdpgate_core::beacon::Card {
            v: 1,
            key: wire::encode_server_key(&server.verifying_key()),
            beacon_key: rdpgate_core::random_bytes::<32>().to_vec(),
            gist: None,
            host: Some("rdp.example.org".into()),
            port: 47443,
        };
        let set = set_card(&dir, &format!("  {}\n", card.encode()));
        assert_eq!(set["serverFingerprint"].as_str(), Some(wire::fingerprint(&server.verifying_key()).as_str()));
        assert_eq!(status(&dir)["hasCard"], true);

        assert_eq!(sign_in(&dir, "long enough passphrase", "12345")["ok"], false, "code checked first");
        assert_eq!(lock(&dir)["ok"], false, "nothing to close with before signing in");
        assert_eq!(set_rdp_username(&dir, "")["ok"], true);
        assert_eq!(status(&dir)["rdpUsername"], Value::Null);

        assert_eq!(reset(&dir)["ok"], true);
        assert_eq!(status(&dir)["setUp"], false);
        assert_eq!(reset(&dir)["ok"], true, "nothing left to remove is fine");
    }

    #[test]
    fn wrong_passphrase_holds_no_key() {
        let dir = temp_dir();
        create_device(&dir, "phone", "long enough passphrase", "");
        let server = SigningKey::from_bytes(&rdpgate_core::random_bytes::<32>());
        let card = rdpgate_core::beacon::Card {
            v: 1,
            key: wire::encode_server_key(&server.verifying_key()),
            beacon_key: vec![0; 32],
            gist: None,
            host: None,
            port: 47443,
        };
        set_card(&dir, &card.encode());
        let r = sign_in(&dir, "the wrong passphrase", "123456");
        assert_eq!(r["ok"], false);
        assert_eq!(status(&dir)["signedIn"], false);
        reset(&dir);
    }
}
