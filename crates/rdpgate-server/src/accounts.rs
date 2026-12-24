//! Managing users, sign-in services, computers behind this one and
//! WireGuard. Like [`crate::admin`], shared by the command line and the RDP
//! Gate Server window. Unless a function says otherwise, the running service
//! follows at once.

use crate::config::{Config, valid_name};
use crate::hours::Hours;
use crate::identity::Identity;
use crate::oidc::{Kind, Provider};
use crate::state::{Computer, Invite, Login, State, Store, THIS_PC, User, now, token_hash};
use crate::wireguard::{self, WireGuardConfig};
use chrono::{Local, NaiveDate, TimeZone};
use rdpgate_core::wire;
use std::net::Ipv4Addr;
use std::path::Path;

pub const INVITE_HOURS: u32 = 24;
const MAX_INVITE_HOURS: u32 = 7 * 24;
const NAME_RULE: &str = "1-32 letters, digits, dots, dashes or underscores";

fn user<'a>(st: &'a mut State, name: &str) -> Result<&'a mut User, String> {
    st.user_mut(name).ok_or_else(|| format!("no user named {name:?}"))
}

// ---- users -------------------------------------------------------------------

/// A user with what is theirs, for lists.
#[derive(Debug, Clone)]
pub struct UserInfo {
    pub user: User,
    pub owner: bool,
    pub devices: Vec<String>,
    pub passkeys: usize,
    pub wireguard: usize,
    /// Computers they may use that exist, this PC first.
    pub computers: Vec<String>,
    /// Unused invites.
    pub invites: usize,
    /// Why they can't sign in right now, if they can't.
    pub closed: Option<String>,
}

impl UserInfo {
    /// How they sign in, in words: "6-digit code, Google".
    pub fn methods(&self, providers: &[Provider]) -> String {
        let services = providers.iter().filter(|p| self.user.logins.iter().any(|l| l.provider == p.id)).map(|p| p.name.as_str());
        let all: Vec<&str> = self.user.totp.is_some().then_some("6-digit code").into_iter().chain(services).collect();
        if all.is_empty() { "no way to sign in yet".into() } else { all.join(", ") }
    }

    /// Their limits, in words; empty without any.
    pub fn limits(&self) -> String {
        let u = &self.user;
        let hours = u.hours.as_ref().map(|h| format!("only {h}"));
        let max = u.max_hours.map(|h| format!("at most {h} h at a time"));
        let until = u.until.map(|t| format!("until {}", day(t)));
        hours.into_iter().chain(max).chain(until).collect::<Vec<_>>().join(", ")
    }
}

pub fn users(data: &Path) -> Result<Vec<UserInfo>, String> {
    let st = Store::new(data).load()?;
    let t = now();
    let info = |(i, u): (usize, &User)| UserInfo {
        owner: i == 0,
        devices: st.devices.iter().filter(|d| d.user == u.name).map(|d| d.name.clone()).collect(),
        passkeys: st.passkeys.iter().filter(|p| p.user == u.name).count(),
        wireguard: st.wireguard_peers.iter().filter(|p| p.user == u.name).count(),
        computers: st.computers_for(u),
        invites: st.invites.iter().filter(|i| i.user == u.name && t < i.expires).count(),
        closed: u.may_use(t).err(),
        user: u.clone(),
    };
    Ok(st.users.iter().enumerate().map(info).collect())
}

pub fn add_user(data: &Path, name: &str) -> Result<(), String> {
    let name = name.trim();
    if !valid_name(name) {
        return Err(format!("User name: {NAME_RULE}."));
    }
    Store::new(data).update(|st| {
        if st.users.iter().any(|u| u.name.eq_ignore_ascii_case(name)) {
            return Err(format!("a user named {name:?} already exists"));
        }
        st.users.push(User::new(name, now()));
        Ok(())
    })
}

/// Removes a user and everything of theirs. Their open access closes within
/// seconds.
pub fn remove_user(data: &Path, name: &str) -> Result<(), String> {
    Store::new(data).update(|st| {
        user(st, name)?;
        if st.owner().name == name {
            return Err(format!("{name:?} is this server's owner and can't be removed; it can be turned off"));
        }
        st.users.retain(|u| u.name != name);
        st.devices.retain(|d| d.user != name);
        st.passkeys.retain(|p| p.user != name);
        st.enroll_tokens.retain(|t| t.user != name);
        st.invites.retain(|i| i.user != name);
        st.wireguard_peers.retain(|p| p.user != name);
        Ok(())
    })
}

/// Turns a user off, or on again. Off, nothing of theirs signs in and open
/// access closes within seconds; nothing is lost.
pub fn set_user_enabled(data: &Path, name: &str, on: bool) -> Result<(), String> {
    Store::new(data).update(|st| {
        user(st, name)?.disabled = !on;
        Ok(())
    })
}

/// What limits a user, as typed. `None` leaves a limit as it is, an empty
/// text removes it.
#[derive(Debug, Clone, Default)]
pub struct Limits {
    /// Last day: "2027-01-31".
    pub until: Option<String>,
    /// "mon-fri 08:00-18:00"
    pub hours: Option<String>,
    /// Longest session in hours.
    pub max_hours: Option<String>,
    /// Windows account their app fills in for Remote Desktop.
    pub windows_account: Option<String>,
}

pub fn set_user_limits(data: &Path, name: &str, l: &Limits) -> Result<(), String> {
    fn read<T>(typed: &Option<String>, parse: impl Fn(&str) -> Result<T, String>) -> Result<Option<Option<T>>, String> {
        typed.as_deref().map(str::trim).map(|s| if s.is_empty() { Ok(None) } else { parse(s).map(Some) }).transpose()
    }
    let until = read(&l.until, end_of_day)?;
    let hours = read(&l.hours, |s| s.parse::<Hours>())?;
    let max_hours = read(&l.max_hours, |s| {
        let h = s.parse::<f64>().ok().filter(|h| (0.25..=168.0).contains(h));
        h.ok_or_else(|| "the longest session is a number of hours from 0.25 to 168".to_string())
    })?;
    let account = read(&l.windows_account, |s| {
        if s.len() > 256 || s.chars().any(char::is_control) { Err("that isn't a Windows account name".into()) } else { Ok(s.to_string()) }
    })?;
    Store::new(data).update(|st| {
        let u = user(st, name)?;
        u.until = until.unwrap_or(u.until);
        if let Some(h) = hours {
            u.hours = h;
        }
        u.max_hours = max_hours.unwrap_or(u.max_hours);
        if let Some(a) = account {
            u.windows_account = a;
        }
        Ok(())
    })
}

/// The moment a day ends here: access until the 31st includes the 31st.
fn end_of_day(s: &str) -> Result<i64, String> {
    let day = NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|_| format!("{s:?} isn't a day like 2027-01-31"))?;
    let next = day.succ_opt().and_then(|d| d.and_hms_opt(0, 0, 0)).ok_or("that day is too far away")?;
    // Midnight can be missing or doubled where clocks change then.
    Local.from_local_datetime(&next).earliest().map(|t| t.timestamp()).ok_or_else(|| "pick another day".into())
}

/// The last day of access that ends at `t`: "2027-01-31".
pub fn day(t: i64) -> String {
    Local.timestamp_opt(t - 1, 0).earliest().map(|t| t.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

/// Which computers a user may use: [`THIS_PC`] and names of others.
pub fn set_user_computers(data: &Path, name: &str, computers: &[String]) -> Result<(), String> {
    Store::new(data).update(|st| {
        if let Some(c) = computers.iter().find(|c| *c != THIS_PC && !st.computers.iter().any(|k| k.name == **c)) {
            return Err(format!("no computer named {c:?} (add it first; this PC is {THIS_PC:?})"));
        }
        let mut list = computers.to_vec();
        list.sort();
        list.dedup();
        user(st, name)?.computers = list;
        Ok(())
    })
}

/// Lets a user sign in with an account at a service. The account is linked
/// for good the first time they use it.
pub fn add_login(data: &Path, name: &str, provider: &str, email: &str) -> Result<(), String> {
    let email = email.trim().to_lowercase();
    if email.len() > 254 || !email.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.')) || email.contains(char::is_whitespace) {
        return Err("enter the account's e-mail address, e.g. someone@example.com".into());
    }
    Store::new(data).update(|st| {
        if st.provider(provider).is_none() {
            return Err(format!("no sign-in service {provider:?}; set it up first"));
        }
        if let Some(u) = st.users.iter().find(|u| u.logins.iter().any(|l| l.provider == provider && l.email == email)) {
            return Err(format!("{email} already signs in as {:?}", u.name));
        }
        user(st, name)?.logins.push(Login { provider: provider.into(), email, subject: None });
        Ok(())
    })
}

pub fn remove_login(data: &Path, name: &str, provider: &str, email: &str) -> Result<(), String> {
    let email = email.trim().to_lowercase();
    Store::new(data).update(|st| {
        let u = user(st, name)?;
        let before = u.logins.len();
        u.logins.retain(|l| !(l.provider == provider && l.email == email));
        if u.logins.len() == before { Err(format!("{name:?} has no such account")) } else { Ok(()) }
    })
}

/// An invite for one new computer of `name`: one line with everything it
/// needs. `new_codes` also makes them set up 6-digit codes anew (a lost
/// phone). Returns the line and when it expires.
pub fn invite(data: &Path, name: &str, hours: u32, new_codes: bool) -> Result<(String, i64), String> {
    if !(1..=MAX_INVITE_HOURS).contains(&hours) {
        return Err(format!("an invite can last 1 to {MAX_INVITE_HOURS} hours"));
    }
    let cfg = Config::load(data)?;
    if cfg.beacon.is_none() && cfg.public_host.is_none() {
        return Err("computers can't find this server yet: set up finding it from anywhere (beacon-setup) first".into());
    }
    let card = Identity::load_or_create(data)?.card(&cfg).encode();
    let token = rdpgate_core::random_token::<24>();
    let expires = now() + hours as i64 * 3600;
    Store::new(data).update(|st| {
        let t = now();
        let u = user(st, name)?;
        // Outside their hours is fine: the invite waits.
        if u.gone(t) {
            return Err(format!("{name:?} is turned off or past their last day"));
        }
        if new_codes {
            u.totp = None;
        }
        st.invites.retain(|i| t < i.expires);
        st.invites.push(Invite { hash: token_hash(&token), expires, user: name.into() });
        Ok(())
    })?;
    Ok((wire::Invite { card, token, user: name.into() }.encode(), expires))
}

/// Cancels a user's unused invites. Returns how many there were.
pub fn cancel_invites(data: &Path, name: &str) -> Result<usize, String> {
    Store::new(data).update(|st| {
        user(st, name)?;
        let before = st.invites.len();
        st.invites.retain(|i| i.user != name);
        Ok(before - st.invites.len())
    })
}

// ---- sign-in services --------------------------------------------------------

pub fn providers(data: &Path) -> Result<Vec<Provider>, String> {
    Ok(Store::new(data).load()?.providers)
}

/// The redirect addresses to register with a service: the app's, and the
/// browser sign-in page's when that is on.
pub fn redirect_urls(data: &Path) -> Result<Vec<String>, String> {
    let cfg = Config::load(data)?;
    let web = cfg.portal_url("oauth/callback").filter(|_| cfg.web_login);
    Ok([wire::OAUTH_REDIRECT.to_string()].into_iter().chain(web).collect())
}

/// Saves a sign-in service, or changes the one with the same id. An empty
/// client secret keeps the one it has. Blocking: it asks the service for its
/// settings first, so mistakes show here.
pub fn set_provider(data: &Path, mut p: Provider) -> Result<(), String> {
    p.id = if p.id.trim().is_empty() { p.kind.id().into() } else { p.id.trim().to_ascii_lowercase() };
    p.name = if p.name.trim().is_empty() { p.kind.label().into() } else { p.name.trim().chars().take(40).collect() };
    (p.client_id, p.client_secret) = (p.client_id.trim().into(), p.client_secret.trim().into());
    p.issuer = p.issuer.map(|i| i.trim().trim_end_matches('/').to_string()).filter(|i| !i.is_empty() && p.kind == Kind::Oidc);
    p.tenant = p.tenant.map(|t| t.trim().to_string()).filter(|t| !t.is_empty() && p.kind == Kind::Microsoft);
    let store = Store::new(data);
    if p.client_secret.is_empty()
        && let Some(old) = store.load()?.provider(&p.id)
    {
        p.client_secret = old.client_secret.clone();
    }
    p.validate()?;
    crate::oidc::Client::default().check(&p)?;
    store.update(|st| {
        match st.providers.iter_mut().find(|o| o.id == p.id) {
            Some(old) => {
                // Accounts linked at another service mean nothing at this one.
                if (old.kind, &old.issuer, &old.tenant) != (p.kind, &p.issuer, &p.tenant) {
                    let logins = st.users.iter_mut().flat_map(|u| &mut u.logins);
                    logins.filter(|l| l.provider == p.id).for_each(|l| l.subject = None);
                }
                *old = p;
            }
            None => st.providers.push(p),
        }
        Ok(())
    })
}

/// Removes a service, and everyone's accounts at it.
pub fn remove_provider(data: &Path, id: &str) -> Result<(), String> {
    Store::new(data).update(|st| {
        st.provider(id).ok_or(format!("no sign-in service {id:?}"))?;
        st.providers.retain(|p| p.id != id);
        st.users.iter_mut().for_each(|u| u.logins.retain(|l| l.provider != id));
        Ok(())
    })
}

// ---- computers behind this one -----------------------------------------------

pub fn computers(data: &Path) -> Result<Vec<Computer>, String> {
    Ok(Store::new(data).load()?.computers)
}

/// Lists another computer on this network. `address` is a name or address,
/// with an optional port. Nobody may use it until they are given it.
pub fn add_computer(data: &Path, name: &str, address: &str) -> Result<(), String> {
    let (name, address) = (name.trim(), address.trim());
    if !valid_name(name) || name.eq_ignore_ascii_case(THIS_PC) {
        return Err(format!("Computer name: {NAME_RULE} (and not {THIS_PC:?})."));
    }
    let (host, port) = split_port(address, crate::config::Config::new(None).rdp_port)?;
    Store::new(data).update(|st| {
        if st.computers.iter().any(|c| c.name.eq_ignore_ascii_case(name)) {
            return Err(format!("a computer named {name:?} is already listed"));
        }
        st.computers.push(Computer { name: name.into(), host, port });
        Ok(())
    })
}

/// "192.168.1.20", "office-pc:3390" or "[fd00::5]:3389" as host and port.
fn split_port(s: &str, default: u16) -> Result<(String, u16), String> {
    let bad = || format!("{s:?} isn't a computer's name or address, like office-pc or 192.168.1.20");
    let (host, port) = match s.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((h, rest)) => (h, rest.strip_prefix(':')),
        None => match s.split_once(':') {
            Some((h, p)) if !p.contains(':') => (h, Some(p)),
            _ => (s, None),
        },
    };
    let port = port.map_or(Ok(default), |p| p.parse().ok().filter(|p| *p != 0).ok_or_else(bad))?;
    let name = |h: &str| !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
    if host.parse::<std::net::IpAddr>().is_err() && !name(host) {
        return Err(bad());
    }
    Ok((host.to_string(), port))
}

pub fn remove_computer(data: &Path, name: &str) -> Result<(), String> {
    Store::new(data).update(|st| {
        let before = st.computers.len();
        st.computers.retain(|c| c.name != name);
        if st.computers.len() == before {
            return Err(format!("no computer named {name:?}"));
        }
        st.users.iter_mut().for_each(|u| u.computers.retain(|c| c != name));
        Ok(())
    })
}

/// Gateway only: Remote Desktop always goes through this server's sign-in
/// port and the firewall never opens. Takes effect when the service restarts.
pub fn set_tunnel_only(data: &Path, on: bool) -> Result<(), String> {
    let mut cfg = Config::load(data)?;
    cfg.tunnel_only = on;
    cfg.save(data)
}

// ---- WireGuard ---------------------------------------------------------------

/// Turns WireGuard on, or changes its port or public name. The key stays, so
/// computers keep working. Takes effect when the service restarts.
pub fn wireguard_on(data: &Path, port: u16, network: Ipv4Addr, endpoint: Option<&str>) -> Result<(), String> {
    let mut cfg = Config::load(data)?;
    let mut w = cfg.wireguard.take().or(cfg.wireguard_off.take()).unwrap_or_else(|| WireGuardConfig::new(port, network));
    if w.network != network && !Store::new(data).load()?.wireguard_peers.is_empty() {
        return Err("the WireGuard network can't change while computers use it; remove them first".into());
    }
    (w.port, w.network) = (port, network);
    w.endpoint = match endpoint.map(str::trim).filter(|e| !e.is_empty()) {
        Some(e) if e.parse::<std::net::IpAddr>().is_ok() || crate::config::valid_host(e) => Some(e.to_string()),
        Some(e) => return Err(format!("{e:?} isn't a name or address computers can reach this PC at")),
        None => None,
    };
    w.validate()?;
    cfg.wireguard = Some(w);
    cfg.save(data)
}

/// Turns WireGuard off. Its key and computers are kept for if it's turned on
/// again. The tunnel goes when the service restarts.
pub fn wireguard_off(data: &Path) -> Result<(), String> {
    let mut cfg = Config::load(data)?;
    if let Some(w) = cfg.wireguard.take() {
        cfg.wireguard_off = Some(w);
        cfg.save(data)?;
    }
    Ok(())
}

/// What a new WireGuard computer needs, shown once.
#[derive(Debug, Clone)]
pub struct PeerSetup {
    /// Contents of the file to import, and of the QR code for a phone.
    pub conf: String,
    /// Whether `conf` is complete: false when the computer made its own key.
    pub complete: bool,
}

/// Adds a computer for `user`. Blocking: without a name for this PC it asks
/// the internet for this network's address.
pub fn add_peer(data: &Path, name: &str, user: &str, trusted: bool, public_key: Option<&str>) -> Result<PeerSetup, String> {
    let cfg = Config::load(data)?;
    let w = cfg.wireguard.as_ref().ok_or("WireGuard is off; turn it on first")?;
    let endpoint = match w.endpoint.clone().or(cfg.public_host.clone()) {
        Some(e) => e,
        None => crate::beacon::discover_public_ips(cfg.ipv6)?.primary().ok_or("this network's public address wasn't found")?.to_string(),
    };
    Store::new(data).update(|st| {
        let (peer, private) = wireguard::new_peer(w, st, name.trim(), user, trusted, public_key.filter(|k| !k.trim().is_empty()))?;
        let conf = wireguard::client_conf(w, &peer, private.as_deref(), &endpoint)?;
        st.wireguard_peers.push(peer);
        Ok(PeerSetup { conf, complete: private.is_some() })
    })
}

pub fn remove_peer(data: &Path, name: &str) -> Result<(), String> {
    Store::new(data).update(|st| {
        let before = st.wireguard_peers.len();
        st.wireguard_peers.retain(|p| p.name != name);
        if st.wireguard_peers.len() == before { Err(format!("no WireGuard computer named {name:?}")) } else { Ok(()) }
    })
}

/// Whether Remote Desktop opens for a computer as soon as its tunnel is up.
pub fn set_peer_trusted(data: &Path, name: &str, on: bool) -> Result<(), String> {
    Store::new(data).update(|st| {
        let p = st.wireguard_peers.iter_mut().find(|p| p.name == name).ok_or(format!("no WireGuard computer named {name:?}"))?;
        p.trusted = on;
        Ok(())
    })
}

/// WireGuard as the window and the command line show it.
#[derive(Debug, Clone)]
pub struct WireGuardInfo {
    pub on: bool,
    pub installed: bool,
    pub port: u16,
    pub network: Ipv4Addr,
    /// This PC in the tunnel, once it has been set up.
    pub address: Option<Ipv4Addr>,
    pub endpoint: Option<String>,
    pub peers: Vec<wireguard::Peer>,
    pub status: wireguard::Status,
}

impl Default for WireGuardInfo {
    fn default() -> Self {
        WireGuardInfo {
            on: false,
            installed: false,
            port: wireguard::DEFAULT_PORT,
            network: wireguard::DEFAULT_NETWORK,
            address: None,
            endpoint: None,
            peers: vec![],
            status: Default::default(),
        }
    }
}

pub fn wireguard_info(data: &Path) -> Result<WireGuardInfo, String> {
    let cfg = Config::load(data)?;
    let on = cfg.wireguard.is_some();
    // Turned off, what it will come back with.
    let w = cfg.wireguard.or(cfg.wireguard_off);
    Ok(WireGuardInfo {
        on,
        installed: wireguard::installed(),
        port: w.as_ref().map_or(wireguard::DEFAULT_PORT, |w| w.port),
        network: w.as_ref().map_or(wireguard::DEFAULT_NETWORK, |w| w.network),
        address: w.as_ref().map(WireGuardConfig::server_ip),
        endpoint: w.and_then(|w| w.endpoint),
        peers: Store::new(data).load()?.wireguard_peers,
        status: wireguard::Status::load(data),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn setup() -> Dir {
        let d = Dir(std::env::temp_dir().join(format!("rdpgate-acc-{}", rdpgate_core::random_token::<6>())));
        std::fs::create_dir_all(&d.0).unwrap();
        let mut cfg = Config::new(Some("rdp.example.com"));
        cfg.firewall = "dry-run".into();
        cfg.save(&d.0).unwrap();
        Store::new(&d.0).init("owner").unwrap();
        d
    }

    #[test]
    fn users_come_and_go_with_what_is_theirs() {
        let d = setup();
        add_user(&d.0, " bob ").unwrap();
        assert!(add_user(&d.0, "Bob").is_err() && add_user(&d.0, "b ob").is_err());
        let key = wire::encode_public_key(&ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key());
        crate::admin::add_device(&d.0, "bobs-mac", &key, Some("bob")).unwrap();
        assert!(crate::admin::add_device(&d.0, "x", &key, Some("nobody")).is_err());
        let (line, _) = invite(&d.0, "bob", 24, false).unwrap();
        assert_eq!(wire::Invite::decode(&line).unwrap().user, "bob");
        let bob = users(&d.0).unwrap().remove(1);
        assert_eq!((bob.devices.as_slice(), bob.invites, bob.owner), (&["bobs-mac".to_string()][..], 1, false));
        assert_eq!(bob.methods(&[]), "no way to sign in yet");

        set_user_enabled(&d.0, "bob", false).unwrap();
        assert!(invite(&d.0, "bob", 24, false).is_err());
        assert!(remove_user(&d.0, "owner").is_err());
        remove_user(&d.0, "bob").unwrap();
        let st = Store::new(&d.0).load().unwrap();
        assert!(st.devices.is_empty() && st.invites.is_empty() && st.users.len() == 1);
    }

    #[test]
    fn limits_are_set_and_cleared_one_by_one() {
        let d = setup();
        let set = |l: Limits| set_user_limits(&d.0, "owner", &l);
        let s = |s: &str| Some(s.to_string());
        set(Limits { until: s("2090-01-31"), hours: s("mon-fri 08:00-18:00"), max_hours: s("2.5"), windows_account: s(r"HOME\me") }).unwrap();
        let info = users(&d.0).unwrap().remove(0);
        assert_eq!(info.limits(), "only mon-fri 08:00-18:00, at most 2.5 h at a time, until 2090-01-31");
        set(Limits { hours: s(""), ..Default::default() }).unwrap();
        let u = users(&d.0).unwrap().remove(0).user;
        assert!(u.hours.is_none() && u.until.is_some() && u.windows_account.is_some());
        for bad in [Limits { until: s("soon"), ..Default::default() }, Limits { max_hours: s("0"), ..Default::default() }] {
            assert!(set(bad).is_err());
        }
    }

    #[test]
    fn computers_are_given_to_people() {
        let d = setup();
        add_computer(&d.0, "office", "192.168.1.20").unwrap();
        add_computer(&d.0, "lab", "lab-pc.local:3390").unwrap();
        for bad in ["", "a b", "x:0", "http://x"] {
            assert!(add_computer(&d.0, "bad", bad).is_err(), "{bad:?}");
        }
        assert!(add_computer(&d.0, "this-pc", "10.0.0.1").is_err());
        assert_eq!(split_port("[fd00::5]:3390", 3389).unwrap(), ("fd00::5".into(), 3390));
        assert_eq!(split_port("fd00::5", 3389).unwrap(), ("fd00::5".into(), 3389));
        set_user_computers(&d.0, "owner", &["office".into(), "this-pc".into(), "lab".into()]).unwrap();
        assert!(set_user_computers(&d.0, "owner", &["nope".into()]).is_err());
        assert_eq!(users(&d.0).unwrap()[0].computers, ["this-pc", "lab", "office"]);
        remove_computer(&d.0, "office").unwrap();
        assert_eq!(users(&d.0).unwrap()[0].computers, ["this-pc", "lab"]);
    }

    #[test]
    fn wireguard_computers_get_a_config_to_import() {
        let d = setup();
        assert!(add_peer(&d.0, "phone", "owner", false, None).is_err(), "it's off");
        wireguard_on(&d.0, 51820, wireguard::DEFAULT_NETWORK, None).unwrap();
        let p = add_peer(&d.0, "phone", "owner", false, None).unwrap();
        assert!(p.complete && p.conf.contains("Endpoint = rdp.example.com:51820"));
        assert!(wireguard_on(&d.0, 51820, "10.78.0.0".parse().unwrap(), None).is_err());
        wireguard_on(&d.0, 443, wireguard::DEFAULT_NETWORK, None).unwrap_err();
        set_peer_trusted(&d.0, "phone", true).unwrap();
        assert!(wireguard_info(&d.0).unwrap().peers[0].trusted);
        remove_peer(&d.0, "phone").unwrap();
        let key = |c: Config| c.wireguard.or(c.wireguard_off).unwrap().private_key;
        let before = key(Config::load(&d.0).unwrap());
        wireguard_on(&d.0, 51821, "10.78.0.0".parse().unwrap(), Some("vpn.example.com")).unwrap();
        wireguard_off(&d.0).unwrap();
        // Off, it still says what it comes back with.
        let w = wireguard_info(&d.0).unwrap();
        assert_eq!((w.on, w.port, w.network.to_string(), w.endpoint.as_deref()), (false, 51821, "10.78.0.0".into(), Some("vpn.example.com")));
        wireguard_on(&d.0, w.port, w.network, w.endpoint.as_deref()).unwrap();
        assert_eq!(key(Config::load(&d.0).unwrap()), before, "computers set up before keep working");
    }
}
