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
//! The decrypted device key is held in memory, between a sign-in and
//! [`forget`], so that access can be closed again without asking for the
//! passphrase twice. It is zeroized when dropped. A phone that stays signed
//! in also keeps it sealed on disk ([`remember`]).

use ed25519_dalek::SigningKey;
use rdpgate_client::{self as client, ClientConfig, Grant, RdpCheck};
use rdpgate_core::wire;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

mod jni_api;
pub mod remember;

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
        "remembered": remember::exists(dir),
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

fn ready_config(dir: &Path) -> Result<ClientConfig, String> {
    let cfg = client::load_config(dir)?;
    client::card(&cfg)?;
    Ok(cfg)
}

/// Passphrase + 6-digit code: finds and verifies the server, opens access
/// for this phone's address, then checks the Remote Desktop certificate.
/// A certificate that isn't the server's is an error with `interception`.
///
/// With `keep` (and this phone's `android_id`), also asks the server to
/// remember the phone. When it does, the answer's `unlockSecret` opens
/// [`open_remembered`] next time: the app keeps it behind the Keystore.
/// Without `keep`, whatever the phone was remembered with is forgotten, here
/// and on the server.
pub fn sign_in(dir: &Path, passphrase: &str, code: &str, keep: bool, android_id: &str) -> Value {
    let cfg = match ready_config(dir) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return fail("Enter the 6-digit code from your authenticator app.");
    }
    let key = match client::unlock(dir, passphrase) {
        Ok(k) => k,
        Err(e) => return fail(e),
    };
    // Saying which phone this is lets the server remember it; this phone then
    // seals what that takes itself (see `remember`), not the desktop keychain.
    let hw = remember::hardware_digest(&key.verifying_key(), android_id).filter(|_| keep);
    let cfg = ClientConfig { keep_signed_in: hw.is_some(), hw_override: hw.clone(), ..cfg };
    let grant = match runtime().block_on(client::sign_in(dir, &cfg, &key, code)) {
        Ok(g) => g,
        Err(e) => return fail(e),
    };
    hold_key(dir, key.clone());
    let mut answer = opened(dir, cfg, &grant);
    if answer["ok"] != true {
        remember::forget(dir);
        return answer;
    }
    let kept = match (&grant.auto, &hw) {
        (Some(token), Some(hw)) => remember::seal(dir, &key, token, hw),
        // The server forgot it too, or never remembered it.
        _ => {
            remember::forget(dir);
            Err(if !keep {
                String::new()
            } else if hw.is_none() {
                "This phone's ID couldn't be read, so it can't stay signed in.".into()
            } else {
                "The server doesn't let devices stay signed in (RDP Gate Server > Computers).".into()
            })
        }
    };
    if let Value::Object(m) = &mut answer {
        match kept {
            Ok(secret) => {
                m.insert("remembered".into(), true.into());
                m.insert("unlockSecret".into(), secret.as_str().into());
            }
            Err(why) => {
                m.insert("remembered".into(), false.into());
                if !why.is_empty() {
                    m.insert("notKept".into(), why.into());
                }
            }
        }
    }
    answer
}

/// A failure after which this phone is no longer remembered: the app drops
/// its Keystore secret too and asks for the passphrase and code.
fn forgotten(e: impl Into<String>) -> Value {
    json!({ "ok": false, "error": e.into(), "forgotten": true })
}

/// Opens access again with no passphrase or code, for a phone that stayed
/// signed in: `secret` is the `unlockSecret` of that sign-in, which the app
/// released from the Keystore after a fingerprint or screen-lock check.
pub fn open_remembered(dir: &Path, secret: &str, android_id: &str) -> Value {
    let cfg = match ready_config(dir) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let r = match remember::open(dir, secret) {
        Ok(r) => r,
        Err(e) => return forgotten(e),
    };
    if remember::hardware_digest(&r.key.verifying_key(), android_id).as_deref() != Some(r.hw.as_str()) {
        remember::forget(dir);
        return forgotten(format!("This phone's ID changed. {}", client::SIGN_IN_AGAIN));
    }
    let cfg = ClientConfig { keep_signed_in: true, hw_override: Some(r.hw.clone()), ..cfg };
    let grant = match runtime().block_on(client::open(dir, &cfg, &r.key, &r.token)) {
        Ok(g) => g,
        // The server no longer remembers this phone.
        Err(e) if e.ends_with(client::SIGN_IN_AGAIN) => {
            remember::forget(dir);
            return forgotten(e);
        }
        Err(e) => return fail(e),
    };
    hold_key(dir, r.key);
    opened(dir, cfg, &grant)
}

/// Holds the remembered key again without opening access, so that
/// [`lock`] can close access after the app was restarted.
pub fn unlock_remembered(dir: &Path, secret: &str) -> Value {
    match remember::open(dir, secret) {
        Ok(r) => {
            hold_key(dir, r.key);
            json!({ "ok": true })
        }
        Err(e) => forgotten(e),
    }
}

/// Stops staying signed in on this phone. The server forgets it at the next
/// sign-in that doesn't ask to stay signed in, or when it is removed there.
pub fn forget_remembered(dir: &Path) -> Value {
    remember::forget(dir);
    json!({ "ok": true })
}

/// Checks the Remote Desktop certificate of what `grant` opened and writes
/// the connection file: the answer to a sign-in.
fn opened(dir: &Path, cfg: ClientConfig, grant: &Grant) -> Value {
    let check = match runtime().block_on(client::verify_rdp(grant)) {
        Ok(c) => c,
        Err(e) => return json!({ "ok": false, "error": e, "interception": true }),
    };
    // Reload: signing in saved where the server was found.
    let cfg = client::load_config(dir).unwrap_or(cfg);
    let file = match client::write_rdp_file(dir, &cfg, grant).and_then(|p| std::fs::read_to_string(p).map_err(|e| e.to_string())) {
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
        "rdpUri": rdp_uri(grant, cfg.rdp_username.as_deref()),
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

    /// The unlocked key is one per process: tests that hold or drop it take turns.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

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
        let _serial = serial();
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

        assert_eq!(sign_in(&dir, "long enough passphrase", "12345", true, "id")["ok"], false, "code checked first");
        assert_eq!(lock(&dir)["ok"], false, "nothing to close with before signing in");
        assert_eq!(set_rdp_username(&dir, "")["ok"], true);
        assert_eq!(status(&dir)["rdpUsername"], Value::Null);

        assert_eq!(reset(&dir)["ok"], true);
        assert_eq!(status(&dir)["setUp"], false);
        assert_eq!(reset(&dir)["ok"], true, "nothing left to remove is fine");
    }

    #[test]
    fn wrong_passphrase_holds_no_key() {
        let _serial = serial();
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
        let r = sign_in(&dir, "the wrong passphrase", "123456", true, "id");
        assert_eq!(r["ok"], false);
        assert_eq!((status(&dir)["signedIn"].as_bool(), status(&dir)["remembered"].as_bool()), (Some(false), Some(false)));
        reset(&dir);
    }

    #[test]
    fn remembered_key_opens_only_with_its_secret_on_this_phone() {
        let _serial = serial();
        let dir = temp_dir();
        create_device(&dir, "phone", "long enough passphrase", "");
        let key = client::unlock(&dir, "long enough passphrase").unwrap();
        let hw = remember::hardware_digest(&key.verifying_key(), " a1b2c3 ").unwrap();
        assert_eq!(remember::hardware_digest(&key.verifying_key(), "a1b2c3").as_deref(), Some(hw.as_str()), "stable");
        assert_ne!(remember::hardware_digest(&key.verifying_key(), "another phone").as_deref(), Some(hw.as_str()));
        assert_eq!(remember::hardware_digest(&key.verifying_key(), " "), None);

        let secret = remember::seal(&dir, &key, "tok", &hw).unwrap();
        assert_eq!(status(&dir)["remembered"], true);
        let raw = std::fs::read(dir.join("remembered.bin")).unwrap();
        assert!(!raw.windows(3).any(|w| w == b"tok"), "sealed, not plain");
        let r = remember::open(&dir, &secret).unwrap();
        assert_eq!((r.token.as_str(), r.hw.as_str(), r.key.to_bytes()), ("tok", hw.as_str(), key.to_bytes()));

        // Closing access after a restart: the key is held again, nothing opened.
        assert_eq!(unlock_remembered(&dir, &secret)["ok"], true);
        assert_eq!(status(&dir)["signedIn"], true);
        forget();

        // Another phone's ID: forgotten before anything is sent (no card is needed to get that far).
        let card = rdpgate_core::beacon::Card {
            v: 1,
            key: wire::encode_server_key(&SigningKey::from_bytes(&[7; 32]).verifying_key()),
            beacon_key: vec![0; 32],
            gist: None,
            host: Some("rdp.example.org".into()),
            port: 47443,
        };
        set_card(&dir, &card.encode());
        let r = open_remembered(&dir, &secret, "another phone");
        assert_eq!((r["ok"].as_bool(), r["forgotten"].as_bool()), (Some(false), Some(true)), "{r}");
        assert_eq!(status(&dir)["remembered"], false);

        // A wrong secret forgets it too.
        let secret = remember::seal(&dir, &key, "tok", &hw).unwrap();
        let wrong = hex::encode([1u8; 32]);
        assert_ne!(*secret, wrong);
        assert_eq!(unlock_remembered(&dir, &wrong)["forgotten"], true);
        assert_eq!(status(&dir)["remembered"], false);

        // Sealed for another device key (the phone was set up again): forgotten.
        let other = SigningKey::from_bytes(&[9; 32]);
        let secret = remember::seal(&dir, &other, "tok", &hw).unwrap();
        assert!(remember::open(&dir, &secret).is_err());
        assert!(!remember::exists(&dir));

        assert_eq!(forget_remembered(&dir)["ok"], true, "nothing left to forget is fine");
        reset(&dir);
    }
}
