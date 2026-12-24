//! Sign-in and Remote Desktop over WireGuard, for people who prefer a VPN.
//!
//! This PC becomes a WireGuard server with one address of its own
//! (`10.77.0.1`), run by the official WireGuard for Windows; RDP Gate writes
//! its configuration and adds and removes computers. A computer connected
//! this way reaches this PC only, not the rest of the network.
//!
//! WireGuard never answers anyone without a known key, so nothing shows on
//! its port. Being connected isn't being signed in: by default people still
//! sign in with the app, now through the tunnel. A computer marked as
//! trusted gets Remote Desktop opened as soon as its tunnel is up.

use crate::app::App;
use crate::config::{Config, valid_name};
use crate::state::{State, now};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DEFAULT_PORT: u16 = 51820;
pub const DEFAULT_NETWORK: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 0);
/// The tunnel's name in WireGuard: the name of its configuration file.
const TUNNEL: &str = "rdpgate";
/// A tunnel in use agrees on new keys every two minutes. Without that for
/// this long, the computer is gone.
const FRESH: i64 = 180;
/// How often the tunnel is checked when nothing has changed.
const RECHECK: Duration = Duration::from_secs(300);
/// What `status` and RDP Gate Server read.
pub const STATUS_FILE: &str = "wireguard.json";

/// `wireguard` in config.json.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub port: u16,
    /// The tunnel's network, always a /24. This PC is its first address.
    pub network: Ipv4Addr,
    pub private_key: String,
    /// Name or address computers connect to, when it isn't this network's
    /// public address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

impl WireGuardConfig {
    pub fn new(port: u16, network: Ipv4Addr) -> Self {
        WireGuardConfig { port, network, private_key: keypair().0, endpoint: None }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.network.is_private() || self.network.octets()[3] != 0 {
            return Err(format!("the WireGuard network must be a private one ending in .0, like {DEFAULT_NETWORK}, not {}", self.network));
        }
        if self.port == 0 || crate::config::reserved_port(self.port) {
            return Err(format!("pick another WireGuard port, e.g. {DEFAULT_PORT}"));
        }
        decode_key(&self.private_key).map(|_| ())
    }

    fn address(&self, last: u8) -> Ipv4Addr {
        let [a, b, c, _] = self.network.octets();
        Ipv4Addr::new(a, b, c, last)
    }

    /// This PC's address in the tunnel.
    pub fn server_ip(&self) -> Ipv4Addr {
        self.address(1)
    }
}

/// A computer (or phone) that connects over WireGuard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Peer {
    pub name: String,
    pub user: String,
    pub public_key: String,
    /// An extra secret shared with this computer only.
    pub preshared_key: String,
    pub ip: Ipv4Addr,
    pub added: i64,
    /// Opens Remote Desktop for it whenever its tunnel is up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trusted: bool,
}

/// A new private key and its public key, as `wg genkey` and `wg pubkey` make.
pub fn keypair() -> (String, String) {
    let mut k = rdpgate_core::random_bytes::<32>();
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    (STANDARD.encode(k), public_of(k))
}

fn public_of(private: [u8; 32]) -> String {
    STANDARD.encode(curve25519_dalek::MontgomeryPoint::mul_base_clamped(private).to_bytes())
}

fn decode_key(k: &str) -> Result<[u8; 32], String> {
    STANDARD.decode(k.trim()).ok().and_then(|k| k.try_into().ok()).ok_or_else(|| "that isn't a WireGuard key (44 characters ending in =)".into())
}

/// A new computer for `user`. Returns it with its private key, which isn't
/// kept here; with `public_key` (it made its own), there is none to return.
pub fn new_peer(
    cfg: &WireGuardConfig,
    st: &State,
    name: &str,
    user: &str,
    trusted: bool,
    public_key: Option<&str>,
) -> Result<(Peer, Option<String>), String> {
    if !valid_name(name) {
        return Err("Name: 1-32 letters, digits, dots, dashes or underscores.".into());
    }
    st.user(user).ok_or(format!("no user named {user:?}"))?;
    if st.wireguard_peers.iter().any(|p| p.name == name) {
        return Err(format!("a WireGuard computer named {name:?} already exists"));
    }
    let (private, public) = match public_key {
        Some(k) => (None, STANDARD.encode(decode_key(k)?)),
        None => {
            let (private, public) = keypair();
            (Some(private), public)
        }
    };
    if st.wireguard_peers.iter().any(|p| p.public_key == public) {
        return Err("that key is already in use by another computer".into());
    }
    let ip = (2..=254).map(|n| cfg.address(n)).find(|ip| st.wireguard_peers.iter().all(|p| p.ip != *ip)).ok_or("the WireGuard network is full")?;
    let psk = STANDARD.encode(rdpgate_core::random_bytes::<32>());
    Ok((Peer { name: name.into(), user: user.into(), public_key: public, preshared_key: psk, ip, added: now(), trusted }, private))
}

/// The configuration for the computer itself: a file to import, or a QR
/// code for a phone. `endpoint` is this PC's address on the internet.
pub fn client_conf(cfg: &WireGuardConfig, peer: &Peer, private: Option<&str>, endpoint: &str) -> Result<String, String> {
    let server = public_of(decode_key(&cfg.private_key)?);
    let host = if endpoint.contains(':') { format!("[{endpoint}]") } else { endpoint.to_string() };
    Ok(format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}/32\n\n[Peer]\nPublicKey = {server}\nPresharedKey = {}\n\
         AllowedIPs = {}/32\nEndpoint = {host}:{}\nPersistentKeepalive = 25\n",
        private.unwrap_or("<this computer's private key>"),
        peer.ip,
        peer.preshared_key,
        cfg.server_ip(),
        cfg.port
    ))
}

/// The computers that may connect: not those of someone turned off or past
/// their last day.
fn active(st: &State) -> Vec<&Peer> {
    let t = now();
    st.wireguard_peers.iter().filter(|p| st.user(&p.user).is_some_and(|u| !u.gone(t))).collect()
}

fn interface_conf(cfg: &WireGuardConfig) -> String {
    format!("[Interface]\nPrivateKey = {}\nListenPort = {}\n", cfg.private_key, cfg.port)
}

fn peers_conf(st: &State) -> String {
    active(st)
        .iter()
        .map(|p| format!("\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nAllowedIPs = {}/32\n", p.public_key, p.preshared_key, p.ip))
        .collect()
}

/// Latest handshake (Unix time) of each computer, by public key, from
/// `wg show … dump`: one line for the interface, then a line per peer of
/// key, preshared key, endpoint, allowed IPs, latest handshake, traffic…
fn parse_dump(out: &str) -> HashMap<String, i64> {
    let peer = |l: &str| {
        let f: Vec<&str> = l.trim_end().split('\t').collect();
        (f.len() >= 8).then(|| Some((f[0].to_string(), f[4].parse().ok()?))).flatten()
    };
    out.lines().skip(1).filter_map(peer).collect()
}

/// Where the official WireGuard for Windows installs its programs.
pub fn program(exe: &str) -> PathBuf {
    let base = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    PathBuf::from(base).join("WireGuard").join(exe)
}

pub fn installed() -> bool {
    program("wireguard.exe").is_file() && program("wg.exe").is_file()
}

pub const INSTALL_HINT: &str = "Install WireGuard for Windows on this PC first: https://www.wireguard.com/install/";

/// Runs one of WireGuard's own programs.
fn run(exe: &str, args: &[&std::ffi::OsStr]) -> Result<String, String> {
    let mut c = std::process::Command::new(program(exe));
    c.args(args).stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // no console window
    }
    let out = c.output().map_err(|e| format!("{exe}: {e}"))?;
    if !out.status.success() {
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        return Err(format!("{exe}: {}", text.trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn dir(data: &Path) -> PathBuf {
    data.join("wireguard")
}

fn up() -> Result<HashMap<String, i64>, String> {
    run("wg.exe", &["show".as_ref(), TUNNEL.as_ref(), "dump".as_ref()]).map(|o| parse_dump(&o))
}

/// Brings the tunnel in line with the settings (blocking). Computers are
/// added and removed without disturbing the others' connections.
fn apply(cfg: &WireGuardConfig, peers: &str, data: &Path) -> Result<(), String> {
    if !installed() {
        return Err(format!("WireGuard isn't installed. {INSTALL_HINT}"));
    }
    // In the data folder, which only SYSTEM and Administrators can read. The
    // tunnel's service reads this file again whenever it starts.
    let dir = dir(data);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let file = dir.join(format!("{TUNNEL}.conf"));
    let head = format!("{}Address = {}/24\n", interface_conf(cfg), cfg.server_ip());
    let same_interface = std::fs::read_to_string(&file).is_ok_and(|old| old.starts_with(&head));
    rdpgate_core::keystore::write_private(&file, format!("{head}{peers}").as_bytes()).map_err(|e| e.to_string())?;
    if same_interface && up().is_ok() {
        // `wg` itself doesn't know Address, so it gets a file without it.
        let bare = dir.join("sync.conf");
        rdpgate_core::keystore::write_private(&bare, format!("{}{peers}", interface_conf(cfg)).as_bytes()).map_err(|e| e.to_string())?;
        let r = run("wg.exe", &["syncconf".as_ref(), TUNNEL.as_ref(), bare.as_os_str()]);
        let _ = std::fs::remove_file(&bare);
        return r.map(|_| ());
    }
    remove_service();
    run("wireguard.exe", &["/installtunnelservice".as_ref(), file.as_os_str()])?;
    // It returns before the tunnel is there.
    for _ in 0..40 {
        if up().is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err("the WireGuard tunnel did not start; see WireGuard's own log".into())
}

/// Stops the tunnel's service, if there is one, and waits until it's gone.
fn remove_service() {
    if run("wireguard.exe", &["/uninstalltunnelservice".as_ref(), TUNNEL.as_ref()]).is_err() {
        return; // there was none
    }
    for _ in 0..40 {
        if up().is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Removes the tunnel and its files, if there are any (blocking).
pub fn remove(data: &Path) {
    if !dir(data).exists() {
        return;
    }
    if installed() {
        remove_service();
    }
    let _ = std::fs::remove_dir_all(dir(data));
    let _ = std::fs::remove_file(data.join(STATUS_FILE));
}

/// How the tunnel is doing, in [`STATUS_FILE`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub up: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Unix time each computer was last connected, by name.
    #[serde(default)]
    pub seen: BTreeMap<String, i64>,
}

impl Status {
    pub fn load(data: &Path) -> Status {
        std::fs::read(data.join(STATUS_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn connected(&self, name: &str) -> bool {
        self.seen.get(name).is_some_and(|s| now() - s < FRESH)
    }
}

/// What a trusted computer's tunnel led to so far.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Trusted {
    Opened,
    /// Its access ended (the longest session, or locked by hand) while the
    /// tunnel stayed up. It has to disconnect before it opens again.
    Spent,
}

/// Keeps the tunnel as the settings say. Called on every tick.
#[derive(Default)]
pub struct Keeper {
    applied: Option<(String, Instant)>,
    status: Status,
    trusted: HashMap<String, Trusted>,
}

impl Keeper {
    pub async fn tick(&mut self, app: &Arc<App>, st: &State) {
        let Some(cfg) = app.cfg.wireguard.clone() else { return };
        app.grants.set_vpn(vpn_addresses(&app.cfg, st));
        // Only the real service touches WireGuard; tests and trial runs don't.
        if app.cfg.firewall != "windows" {
            return;
        }
        let peers = peers_conf(st);
        let due = self.applied.as_ref().is_none_or(|(p, at)| *p != peers || at.elapsed() > RECHECK);
        let data = app.cfg.data_dir.clone();
        let wanted = peers.clone();
        let result = tokio::task::spawn_blocking(move || {
            if due {
                apply(&cfg, &wanted, &data)?;
            }
            up()
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        let mut status = Status::default();
        match result {
            Ok(shakes) => {
                if due {
                    self.applied = Some((peers, Instant::now()));
                }
                status.up = true;
                let seen = |p: &&Peer| Some((p.name.clone(), *shakes.get(&p.public_key).filter(|t| **t > 0)?));
                status.seen = active(st).iter().filter_map(seen).collect();
            }
            Err(e) => {
                // Tried again in a while, or as soon as the settings change.
                self.applied = Some((peers, Instant::now()));
                if self.status.error.as_ref() != Some(&e) {
                    crate::logln!("WIREGUARD {e}");
                }
                status.error = Some(e);
            }
        }
        if status.up && !self.status.up {
            crate::logln!("WIREGUARD tunnel is up, UDP port {}", app.cfg.wireguard.as_ref().map_or(0, |w| w.port));
        }
        if status != self.status {
            if let Ok(json) = serde_json::to_vec_pretty(&status) {
                let _ = rdpgate_core::keystore::write_private(&app.cfg.data_dir.join(STATUS_FILE), &json);
            }
            self.status = status;
        }
        let connected: Vec<Peer> = active(st).into_iter().filter(|p| p.trusted && self.status.connected(&p.name)).cloned().collect();
        self.open_trusted(app, st, &connected).await;
    }

    /// Opens Remote Desktop for the trusted computers in `connected`, keeps
    /// it open while they are, and closes it when they go.
    async fn open_trusted(&mut self, app: &Arc<App>, st: &State, connected: &[Peer]) {
        for p in connected {
            let (ip, who) = (IpAddr::V4(p.ip), format!("wireguard {}", p.name));
            match self.trusted.get(&p.name) {
                Some(Trusted::Opened) if app.grants.keep_open(ip).await => {}
                Some(Trusted::Opened) => {
                    self.trusted.insert(p.name.clone(), Trusted::Spent);
                }
                Some(Trusted::Spent) => {}
                None => {
                    // Outside their hours: tried again on the next tick.
                    let Ok(access) = st.access(&p.user, now()) else { continue };
                    if !st.user(&p.user).is_some_and(|u| u.may_reach(crate::state::THIS_PC)) || app.cfg.tunnel_only {
                        continue;
                    }
                    match app.grants.allow(ip, who, access).await {
                        Ok(_) => {
                            self.trusted.insert(p.name.clone(), Trusted::Opened);
                        }
                        Err(e) => crate::logln!("ERROR grant {ip}: {e}"),
                    }
                }
            }
        }
        let gone: Vec<String> = self.trusted.keys().filter(|n| !connected.iter().any(|p| p.name == **n)).cloned().collect();
        for name in gone {
            self.trusted.remove(&name);
            if let Some(p) = st.wireguard_peers.iter().find(|p| p.name == name) {
                app.grants.revoke(IpAddr::V4(p.ip), &format!("the WireGuard tunnel of {name} is down")).await;
            }
        }
    }
}

/// The addresses of every computer that may connect over WireGuard.
pub fn vpn_addresses(cfg: &Config, st: &State) -> std::collections::HashSet<IpAddr> {
    if cfg.wireguard.is_none() {
        return Default::default();
    }
    active(st).iter().map(|p| IpAddr::V4(p.ip)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::DryRun;
    use crate::state::User;

    #[test]
    fn keys_match_another_implementation() {
        // Computed with OpenSSL's X25519.
        assert_eq!(public_of([0x01; 32]), "pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk=");
        assert_eq!(public_of([0xa5; 32]), "X+8T/HYCOp7m3tmHtqqTlYzcIJfvn8hF1TGcnKEA014=");
        let (private, public) = keypair();
        assert_eq!((private.len(), public.len()), (44, 44));
        assert_eq!(public_of(decode_key(&private).unwrap()), public);
        assert!(decode_key("short").is_err());
    }

    fn setup() -> (WireGuardConfig, State) {
        let cfg = WireGuardConfig::new(DEFAULT_PORT, DEFAULT_NETWORK);
        cfg.validate().unwrap();
        (cfg, State::new("owner"))
    }

    #[test]
    fn computers_get_their_own_address_and_a_config() {
        let (cfg, mut st) = setup();
        let (a, key) = new_peer(&cfg, &st, "laptop", "owner", false, None).unwrap();
        st.wireguard_peers.push(a.clone());
        let (b, none) = new_peer(&cfg, &st, "phone", "owner", true, Some(&keypair().1)).unwrap();
        assert!(none.is_none(), "its key never leaves the computer");
        st.wireguard_peers.push(b.clone());
        assert_eq!((a.ip.to_string(), b.ip.to_string()), ("10.77.0.2".into(), "10.77.0.3".into()));
        assert!(new_peer(&cfg, &st, "laptop", "owner", false, None).is_err());
        assert!(new_peer(&cfg, &st, "x", "nobody", false, None).is_err());
        assert!(new_peer(&cfg, &st, "x", "owner", false, Some(&b.public_key)).is_err());

        let conf = client_conf(&cfg, &a, key.as_deref(), "rdp.example.com").unwrap();
        for line in ["Address = 10.77.0.2/32", "AllowedIPs = 10.77.0.1/32", "Endpoint = rdp.example.com:51820"] {
            assert!(conf.lines().any(|l| l == line), "{line} in\n{conf}");
        }
        assert!(client_conf(&cfg, &a, None, "2001:db8::1").unwrap().contains("Endpoint = [2001:db8::1]:51820"));
        // Someone turned off is no longer let in.
        assert_eq!(peers_conf(&st).matches("[Peer]").count(), 2);
        st.users[0].disabled = true;
        assert_eq!(peers_conf(&st), "");
    }

    #[test]
    fn reads_wg_dump() {
        let dump = "priv\tpub\t51820\toff\nAAA=\tpsk\t81.2.69.160:5000\t10.77.0.2/32\t1700000000\t10\t20\t25\nBBB=\t(none)\t(none)\t10.77.0.3/32\t0\t0\t0\toff\n";
        let d = parse_dump(dump);
        assert_eq!((d["AAA="], d["BBB="]), (1_700_000_000, 0));
        assert!(parse_dump("").is_empty());
    }

    #[test]
    fn only_a_private_network_will_do() {
        let (mut cfg, _) = setup();
        for bad in ["8.8.8.0", "10.77.0.1"] {
            cfg.network = bad.parse().unwrap();
            assert!(cfg.validate().is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_trusted_tunnel_opens_access_once_per_connection() {
        let data = std::env::temp_dir().join(format!("rdpgate-wg-{}", rdpgate_core::random_token::<6>()));
        std::fs::create_dir_all(&data).unwrap();
        let mut c = Config::new(None);
        (c.firewall, c.data_dir) = ("dry-run".into(), data.clone());
        c.wireguard = Some(WireGuardConfig::new(DEFAULT_PORT, DEFAULT_NETWORK));
        let wg = c.wireguard.clone().unwrap();
        let mut st = State::new("owner");
        st.users.push(User::new("bob", 0));
        let (p, _) = new_peer(&wg, &st, "laptop", "bob", true, None).unwrap();
        st.wireguard_peers.push(p.clone());
        let fw = Arc::new(DryRun::default());
        let app = App::new(c, fw.clone()).unwrap();
        app.grants.set_vpn(vpn_addresses(&app.cfg, &st));
        let open = || fw.allowed.lock().unwrap().contains(&IpAddr::V4(p.ip));

        let mut k = Keeper::default();
        k.open_trusted(&app, &st, std::slice::from_ref(&p)).await;
        assert!(open());
        k.open_trusted(&app, &st, std::slice::from_ref(&p)).await;
        assert!(open(), "stays open while the tunnel is up");
        // Closed for another reason (locked, longest session): it stays
        // closed until the computer has disconnected once.
        app.grants.revoke(IpAddr::V4(p.ip), "test").await;
        for _ in 0..3 {
            k.open_trusted(&app, &st, std::slice::from_ref(&p)).await;
            assert!(!open());
        }
        k.open_trusted(&app, &st, &[]).await;
        k.open_trusted(&app, &st, std::slice::from_ref(&p)).await;
        assert!(open());
        k.open_trusted(&app, &st, &[]).await;
        assert!(!open(), "the tunnel went down");
        st.user_mut("bob").unwrap().disabled = true;
        k.open_trusted(&app, &st, std::slice::from_ref(&p)).await;
        assert!(!open());
        let _ = std::fs::remove_dir_all(&data);
    }
}
