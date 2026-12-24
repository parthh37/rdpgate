//! `<data dir>/state.json`: users with their computers, passkeys, codes and
//! accounts, the sign-in services, and the computers behind this one.
//!
//! The admin CLI and the running service share this file through [`Store`],
//! which takes an exclusive OS file lock around every read-modify-write. That
//! is what makes `rdpgate-server device-remove` effective on the live service
//! immediately, without any IPC.

use crate::hours::Hours;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use webauthn_rs::prelude::{Passkey, Uuid};

/// The current Unix time, corrected from internet time if this PC's clock
/// is wrong (see [`crate::clock`]).
pub fn now() -> i64 {
    crate::clock::now()
}

/// The PC RDP Gate runs on, in a user's list of computers.
pub const THIS_PC: &str = "this-pc";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "StateFile")]
pub struct State {
    /// Who may sign in. The first is the owner: what belongs to nobody else
    /// (from before there were users) is theirs. Never empty.
    pub users: Vec<User>,
    pub devices: Vec<Device>,
    pub passkeys: Vec<PasskeyEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub enroll_tokens: Vec<EnrollToken>,
    /// Unused invites, each good for one new computer.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub invites: Vec<Invite>,
    /// Google, Microsoft and other sign-in services. Here rather than in
    /// config.json so changes take effect at once.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<crate::oidc::Provider>,
    /// Other computers people can reach through this one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub computers: Vec<Computer>,
    /// Computers that connect over WireGuard.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub wireguard_peers: Vec<crate::wireguard::Peer>,
    /// Setup left Remote Desktop reachable as it was, so installing over RDP
    /// doesn't cut the installer off. The service locks it down once someone
    /// has signed in and connected through RDP Gate (see `protect`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub protection_pending: bool,
    /// Computers may stay signed in when the person signing in asks to
    /// ("Keep me signed in"), as if auto mode were on for them. Kept here
    /// rather than in config.json so turning it off takes effect at once.
    pub keep_signed_in: bool,
}

/// state.json as it may be found: also from versions with a single owner,
/// whose name, passkey handle and codes were at the top.
#[derive(Deserialize)]
struct StateFile {
    #[serde(default)]
    users: Vec<User>,
    user_id: Option<Uuid>,
    user_name: Option<String>,
    totp: Option<TotpState>,
    #[serde(default)]
    devices: Vec<Device>,
    #[serde(default)]
    passkeys: Vec<PasskeyEntry>,
    #[serde(default)]
    enroll_tokens: Vec<EnrollToken>,
    #[serde(default)]
    invites: Vec<Invite>,
    #[serde(default)]
    providers: Vec<crate::oidc::Provider>,
    #[serde(default)]
    computers: Vec<Computer>,
    #[serde(default)]
    wireguard_peers: Vec<crate::wireguard::Peer>,
    #[serde(default)]
    protection_pending: bool,
    #[serde(default = "yes")]
    keep_signed_in: bool,
}

impl From<StateFile> for State {
    fn from(f: StateFile) -> State {
        let mut users = f.users;
        if users.is_empty() {
            let mut owner = User::new(f.user_name.as_deref().unwrap_or("owner"), 0);
            owner.id = f.user_id.unwrap_or(owner.id);
            owner.totp = f.totp;
            users.push(owner);
        }
        let owner = users[0].name.clone();
        let mut st = State {
            users,
            devices: f.devices,
            passkeys: f.passkeys,
            enroll_tokens: f.enroll_tokens,
            invites: f.invites,
            providers: f.providers,
            computers: f.computers,
            wireguard_peers: f.wireguard_peers,
            protection_pending: f.protection_pending,
            keep_signed_in: f.keep_signed_in,
        };
        let names = st.devices.iter_mut().map(|d| &mut d.user).chain(st.passkeys.iter_mut().map(|p| &mut p.user));
        for user in names.chain(st.enroll_tokens.iter_mut().map(|t| &mut t.user)).filter(|u| u.is_empty()) {
            *user = owner.clone();
        }
        st
    }
}

fn yes() -> bool {
    true
}

/// A person who may sign in, with their own computers, codes and accounts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    /// WebAuthn user handle.
    pub id: Uuid,
    #[serde(default)]
    pub added: i64,
    /// Turned off: nothing of theirs signs in, and open access closes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<TotpState>,
    /// Google, Microsoft… accounts they may sign in with instead of a code.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logins: Vec<Login>,
    /// Windows account their app fills in for Remote Desktop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_account: Option<String>,
    /// Unix time after which they can't sign in (a contractor's last day).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    /// When in the week they may sign in; any time without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hours: Option<Hours>,
    /// Longest session in hours, when shorter than everyone's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hours: Option<f64>,
    /// The computers they may use: [`THIS_PC`] and names from
    /// [`State::computers`].
    #[serde(default = "this_pc")]
    pub computers: Vec<String>,
}

fn this_pc() -> Vec<String> {
    vec![THIS_PC.into()]
}

impl User {
    pub fn new(name: &str, added: i64) -> User {
        User {
            name: name.into(),
            id: Uuid::new_v4(),
            added,
            disabled: false,
            totp: None,
            logins: vec![],
            windows_account: None,
            until: None,
            hours: None,
            max_hours: None,
            computers: this_pc(),
        }
    }

    /// Whether this user may have access at `t`: until when, or why not.
    pub fn may_use(&self, t: i64) -> Result<Option<i64>, String> {
        if self.disabled {
            return Err("this user is turned off on the server".into());
        }
        if self.until.is_some_and(|u| t >= u) {
            return Err("this user's access has ended".into());
        }
        let hours = match &self.hours {
            Some(h) => Some(h.open_until(t).ok_or(format!("this user can sign in only {h} (the server's time)"))?),
            None => None,
        };
        Ok(self.until.into_iter().chain(hours).min())
    }

    /// Turned off or past their last day, whatever the hour.
    pub fn gone(&self, t: i64) -> bool {
        self.disabled || self.until.is_some_and(|u| t >= u)
    }

    pub fn may_reach(&self, computer: &str) -> bool {
        self.computers.iter().any(|c| c == computer)
    }
}

/// An account at a sign-in service that a user may sign in with.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Login {
    /// [`crate::oidc::Provider::id`]
    pub provider: String,
    /// Lower case. What the administrator typed; only used to recognise the
    /// account the first time.
    pub email: String,
    /// The account's permanent id at that service, from its first sign-in.
    /// From then on only this counts: an address can pass to someone else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// Another computer reached through this one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Computer {
    pub name: String,
    /// Name or address on this PC's network.
    pub host: String,
    pub port: u16,
}

/// Lets one new computer join as `user`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invite {
    /// SHA-256 of the token, hex. The token itself is never stored.
    pub hash: String,
    pub expires: i64,
    pub user: String,
}

/// Whose access something is and how long it may last, from
/// [`State::access`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Access {
    pub user: String,
    /// Longest session in seconds, when shorter than everyone's.
    pub cap: Option<u64>,
    /// Unix time it ends no matter what: their last day, or their hours.
    pub until: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    /// Whose computer it is.
    #[serde(default)]
    pub user: String,
    /// `rdpgate-ed25519:<base64>`
    pub public_key: String,
    pub added: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_auth: Option<i64>,
    /// Wrong 6-digit codes in a row. At MAX_FAILED_CODES the device is locked
    /// until `rdpgate-server device-unlock`, whatever the source address.
    #[serde(default)]
    pub failed_codes: u32,
    /// Auto mode: after one sign-in with a code, this computer is remembered
    /// (see [`Trust`]) and its access follows its address when that changes.
    /// Without it, a computer is remembered only when it asks to stay signed
    /// in and [`State::keep_signed_in`] allows that.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto: bool,
    /// Set by a sign-in with a code while auto mode is on, or that asked to
    /// stay signed in: this computer
    /// can open access with its device key and this token alone, while its
    /// hardware stays the same. Cleared when auto mode is turned off or the
    /// hardware changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<Trust>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Trust {
    /// SHA-256 of the token, hex. The token itself is never stored.
    pub token_hash: String,
    /// The hardware digest the computer sent when it signed in.
    pub hw: String,
    pub since: i64,
}

impl Trust {
    /// Whether `token` and `hw` are the ones this computer was remembered with.
    pub fn token_ok(&self, token: &str) -> bool {
        !token.is_empty() && bool::from(self.token_hash.as_bytes().ct_eq(token_hash(token).as_bytes()))
    }

    pub fn hw_ok(&self, hw: &str) -> bool {
        !hw.is_empty() && bool::from(self.hw.as_bytes().ct_eq(hw.as_bytes()))
    }
}

pub const MAX_FAILED_CODES: u32 = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyEntry {
    pub name: String,
    #[serde(default)]
    pub user: String,
    pub added: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<i64>,
    pub passkey: Passkey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpState {
    #[serde(with = "rdpgate_core::b64")]
    pub secret: Vec<u8>,
    pub last_step: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollToken {
    /// SHA-256 of the token, hex. The token itself is never stored.
    pub hash: String,
    pub expires: i64,
    /// Whose passkey it adds.
    #[serde(default)]
    pub user: String,
}

pub fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

impl Device {
    pub fn new(name: &str, user: &str, public_key: String, added: i64) -> Device {
        Device {
            name: name.into(),
            user: user.into(),
            public_key,
            added,
            last_auth: None,
            failed_codes: 0,
            auto: false,
            trust: None,
        }
    }
}

impl State {
    pub fn new(owner: &str) -> State {
        State {
            users: vec![User::new(owner, now())],
            devices: vec![],
            passkeys: vec![],
            enroll_tokens: vec![],
            invites: vec![],
            providers: vec![],
            computers: vec![],
            wireguard_peers: vec![],
            protection_pending: false,
            keep_signed_in: true,
        }
    }

    /// Whether 1.6 and earlier, which know one owner and nothing else, would
    /// lose nothing by rewriting state.json.
    fn fits_single_owner(&self) -> bool {
        let [u] = self.users.as_slice() else { return false };
        let plain = !u.disabled
            && u.logins.is_empty()
            && u.windows_account.is_none()
            && u.until.is_none()
            && u.hours.is_none()
            && u.max_hours.is_none()
            && u.computers == [THIS_PC];
        plain && self.invites.is_empty() && self.providers.is_empty() && self.computers.is_empty() && self.wireguard_peers.is_empty()
    }

    /// What goes into state.json. While there is only the owner, also the
    /// fields 1.6 and earlier read: a window left open during the update, or
    /// going back to that version, keeps working. Once anything newer is
    /// used they are left out, so an old program refuses the file instead of
    /// dropping the other users when it saves.
    fn to_file(&self) -> Result<serde_json::Value, String> {
        let mut v = serde_json::to_value(self).map_err(|e| e.to_string())?;
        if self.fits_single_owner() {
            let u = self.owner();
            v["user_id"] = u.id.to_string().into();
            v["user_name"] = u.name.clone().into();
            if let Some(t) = &u.totp {
                v["totp"] = serde_json::to_value(t).map_err(|e| e.to_string())?;
            }
        }
        Ok(v)
    }

    pub fn owner(&self) -> &User {
        &self.users[0]
    }

    pub fn user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name == name)
    }

    pub fn user_mut(&mut self, name: &str) -> Option<&mut User> {
        self.users.iter_mut().find(|u| u.name == name)
    }

    /// Whether `user` may have access at `t`, and with which limits.
    pub fn access(&self, user: &str, t: i64) -> Result<Access, String> {
        let u = self.user(user).ok_or("this user was removed from the server")?;
        Ok(Access { user: u.name.clone(), cap: u.max_hours.map(|h| (h * 3600.0) as u64), until: u.may_use(t)? })
    }

    /// The same for access that is already open, from what opened it
    /// ("device mac", "passkey phone", "web bob", "wireguard laptop", with
    /// " with <address>" after it when two addresses were opened together).
    /// Fails once that computer or passkey is gone.
    pub fn access_of(&self, who: &str, t: i64) -> Result<Access, String> {
        let who = who.split(" with ").next().unwrap_or(who);
        let (kind, name) = who.split_once(' ').unwrap_or((who, ""));
        let user = match kind {
            "device" => self.device(name).map(|d| d.user.as_str()).ok_or("this computer was removed from the server")?,
            "passkey" => {
                self.passkeys.iter().find(|p| p.name == name).map(|p| p.user.as_str()).ok_or("this passkey was removed from the server")?
            }
            "wireguard" => {
                self.wireguard_peers.iter().find(|p| p.name == name).map(|p| p.user.as_str()).ok_or("this WireGuard computer was removed")?
            }
            _ => name,
        };
        self.access(user, t)
    }

    /// The computers `user` may reach, this PC first.
    pub fn computers_for(&self, user: &User) -> Vec<String> {
        let known = |c: &&str| self.computers.iter().any(|k| k.name == **c);
        let others = user.computers.iter().map(String::as_str).filter(known);
        user.may_reach(THIS_PC).then_some(THIS_PC).into_iter().chain(others).map(str::to_string).collect()
    }

    pub fn device(&self, name: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.name == name)
    }

    /// Whether `d` may be (or stay) remembered.
    pub fn may_remember(&self, d: &Device) -> bool {
        d.auto || self.keep_signed_in
    }

    pub fn passkey_list(&self) -> Vec<Passkey> {
        self.passkeys.iter().map(|p| p.passkey.clone()).collect()
    }

    pub fn valid_enroll_token(&self, token: &str, now: i64) -> bool {
        if token.is_empty() {
            return false;
        }
        let h = token_hash(token);
        self.enroll_tokens.iter().any(|t| now < t.expires && bool::from(t.hash.as_bytes().ct_eq(h.as_bytes())))
    }

    /// Whose passkey `token` adds, while it is valid.
    pub fn enroll_user(&self, token: &str, now: i64) -> Option<&User> {
        if !self.valid_enroll_token(token, now) {
            return None;
        }
        let h = token_hash(token);
        self.enroll_tokens.iter().find(|t| t.hash == h).and_then(|t| self.user(&t.user))
    }

    /// Removes `token` and anything expired.
    pub fn consume_enroll_token(&mut self, token: &str, now: i64) {
        let h = token_hash(token);
        self.enroll_tokens.retain(|t| now < t.expires && !bool::from(t.hash.as_bytes().ct_eq(h.as_bytes())));
    }

    /// Uses an invite up: whose it is. Expired ones are removed too.
    pub fn take_invite(&mut self, token: &str, now: i64) -> Option<String> {
        let h = token_hash(token);
        self.invites.retain(|i| now < i.expires);
        let i = self.invites.iter().position(|i| !token.is_empty() && bool::from(i.hash.as_bytes().ct_eq(h.as_bytes())))?;
        Some(self.invites.remove(i).user)
    }
}

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn new(data_dir: &Path) -> Self {
        Store { path: data_dir.join("state.json") }
    }

    /// Exclusive lock, released when the File is dropped. Gives up after a
    /// few seconds rather than hanging forever if something holds it.
    fn lock(&self) -> std::io::Result<File> {
        let f = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(self.path.with_extension("json.lock"))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(20))
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "state.json is locked by another process"));
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(e),
            }
        }
    }

    /// Creates a fresh state file; refuses to overwrite one.
    pub fn init(&self, user_name: &str) -> Result<bool, String> {
        let _l = self.lock().map_err(|e| e.to_string())?;
        if self.path.exists() {
            return Ok(false);
        }
        let s = State::new(user_name);
        self.write(&s)?;
        Ok(true)
    }

    pub fn load(&self) -> Result<State, String> {
        let _l = self.lock().map_err(|e| format!("lock state: {e}"))?;
        self.read()
    }

    /// Applies `f` atomically; if it returns an error nothing is written.
    pub fn update<T>(&self, f: impl FnOnce(&mut State) -> Result<T, String>) -> Result<T, String> {
        let _l = self.lock().map_err(|e| format!("lock state: {e}"))?;
        let mut s = self.read()?;
        let out = f(&mut s)?;
        self.write(&s)?;
        Ok(out)
    }

    fn read(&self) -> Result<State, String> {
        let raw = std::fs::read(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        serde_json::from_slice(&raw).map_err(|e| format!("state.json: {e}"))
    }

    /// Temp file + rename, so a crash never leaves a half-written state file.
    fn write(&self, s: &State) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(&s.to_file()?).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension(format!("tmp-{}", rdpgate_core::random_token::<6>()));
        rdpgate_core::keystore::write_private(&tmp, &json).map_err(|e| e.to_string())?;
        // Windows may briefly refuse the rename while antivirus scans the file.
        let mut tries = 0;
        loop {
            match std::fs::rename(&tmp, &self.path) {
                Ok(()) => return Ok(()),
                Err(e) if tries >= 20 => {
                    std::fs::remove_file(&tmp).ok();
                    return Err(format!("save state: {e}"));
                }
                Err(_) => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_owner_file_becomes_a_user() {
        let old = serde_json::json!({
            "user_id": "67e55044-10b1-426f-9247-bb680e5fe0c8",
            "user_name": "owner",
            "devices": [{ "name": "mac", "public_key": "rdpgate-ed25519:x", "added": 5, "failed_codes": 2, "auto": true }],
            "totp": { "secret": "AAAA", "last_step": 7 },
            "enroll_tokens": [{ "hash": "ab", "expires": 9 }],
        });
        let st: State = serde_json::from_value(old).unwrap();
        assert_eq!(st.users.len(), 1);
        let owner = st.owner();
        assert_eq!((owner.name.as_str(), owner.id.to_string().as_str()), ("owner", "67e55044-10b1-426f-9247-bb680e5fe0c8"));
        assert_eq!(owner.totp.as_ref().unwrap().last_step, 7, "codes keep working");
        assert_eq!(owner.computers, [THIS_PC]);
        assert_eq!((st.devices[0].user.as_str(), st.enroll_tokens[0].user.as_str()), ("owner", "owner"));
        assert!(st.keep_signed_in && st.devices[0].auto);
        // And the new form reads back the same.
        let again: State = serde_json::from_value(serde_json::to_value(&st).unwrap()).unwrap();
        assert_eq!(serde_json::to_value(&again).unwrap(), serde_json::to_value(&st).unwrap());
    }

    #[test]
    fn the_file_stays_readable_for_1_6_while_there_is_only_the_owner() {
        let mut st = State::new("owner");
        st.users[0].totp = Some(TotpState { secret: vec![1, 2, 3], last_step: 7 });
        st.devices.push(Device::new("mac", "owner", "rdpgate-ed25519:x".into(), 5));
        let v = st.to_file().unwrap();
        assert_eq!((&v["user_id"], &v["user_name"]), (&v["users"][0]["id"], &v["users"][0]["name"]));
        assert_eq!(v["totp"], v["users"][0]["totp"]);

        // 1.6 saves it without what it doesn't know: nothing is lost.
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("users");
        old["devices"][0].as_object_mut().unwrap().remove("user");
        old["totp"]["last_step"] = 8.into();
        let back: State = serde_json::from_value(old).unwrap();
        assert_eq!((back.owner().id, back.devices[0].user.as_str()), (st.owner().id, "owner"));
        assert_eq!(back.owner().totp.as_ref().unwrap().last_step, 8, "a used code stays used");

        // With anything 1.6 would drop, it can't read the file at all.
        let refuses = |st: &State| st.to_file().unwrap().get("user_id").is_none();
        let mut two = st.clone();
        two.users.push(User::new("bob", 0));
        assert!(refuses(&two));
        st.users[0].until = Some(9);
        assert!(refuses(&st));
    }

    #[test]
    fn access_follows_the_user_and_the_computer() {
        let mut st = State::new("owner");
        st.users.push(User::new("bob", 0));
        st.devices.push(Device::new("laptop", "bob", String::new(), 0));
        assert_eq!(st.access_of("device laptop with 81.2.69.160", 100).unwrap().user, "bob");
        assert!(st.access_of("device gone", 100).is_err());
        let bob = st.user_mut("bob").unwrap();
        (bob.until, bob.max_hours) = (Some(200), Some(2.0));
        assert_eq!(st.access_of("web bob", 100).unwrap(), Access { user: "bob".into(), cap: Some(7200), until: Some(200) });
        assert!(st.access_of("device laptop", 200).unwrap_err().contains("ended"));
        st.user_mut("bob").unwrap().disabled = true;
        assert!(st.access_of("device laptop", 100).unwrap_err().contains("turned off"));
        assert!(st.access("owner", 100).is_ok(), "nobody else is affected");
    }

    #[test]
    fn invites_work_once_and_expire() {
        let mut st = State::new("owner");
        let add = |st: &mut State, t: &str| st.invites.push(Invite { hash: token_hash(t), expires: 100, user: "owner".into() });
        add(&mut st, "a");
        assert_eq!(st.take_invite("b", 1), None);
        assert_eq!(st.take_invite("", 1), None);
        assert_eq!(st.take_invite("a", 1).as_deref(), Some("owner"));
        assert_eq!(st.take_invite("a", 1), None);
        add(&mut st, "c");
        assert_eq!(st.take_invite("c", 100), None);
    }
}
