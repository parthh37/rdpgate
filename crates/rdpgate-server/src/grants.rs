//! Time-limited firewall openings, one per signed-in source address.
//!
//! A grant opens the RDP port for `grant_minutes` so you can start a session.
//! While an RDP connection from that address is established the grant is kept
//! alive (plus a short grace period, so a quick reconnect works), but never
//! beyond `max_hours`. Grants live in memory: stopping the service closes
//! everything (fail closed), and rules that exist without a grant are found
//! and removed every few minutes. Only a planned restart (an update, a
//! changed setting) hands open grants to the next run, see
//! [`crate::handoff`]. While any grant is open the PC is kept awake, so it
//! can't fall asleep under a session.
//!
//! A computer in auto mode also gets an auto session when it opens access.
//! It lets that computer move its grant to a new address (its IP changed);
//! the gate checks that it is still remembered first. A move never extends
//! `max_hours`. The session ends with the grant it follows (it closed, the
//! computer locked, the service restarted) and is in memory only.
//!
//! Every grant belongs to a user. On each tick the grants are checked
//! against the users again ([`Grants::enforce`]), so removing a computer,
//! turning a user off or the end of their hours closes access within
//! seconds. Access through the server itself instead of a firewall opening
//! (see [`crate::tunnel`]) is kept here too, and follows the same rules.

use crate::firewall::Firewall;
use crate::handoff::{KeptAuto, KeptGrant};
use crate::power::Power;
use crate::state::{Access, now};
use crate::tunnel::Tunnel;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

/// More simultaneous grants than this almost certainly means something is wrong.
const MAX_GRANTS: usize = 128;
/// How long a grant survives after its last RDP connection drops.
pub const GRACE: Duration = Duration::from_secs(120);
/// Ticks (10 s each) between full reconciliations against the firewall.
const RECONCILE_EVERY: u32 = 30;
/// How long after signing in the same computer can open its address in the
/// other IP family (a dual-stack computer has one of each).
const LINK_WINDOW: i64 = 60;

pub(crate) struct Inner {
    grants: HashMap<IpAddr, Grant>,
    /// Access through this server, by the hash of its session token.
    pub(crate) tunnels: HashMap<String, Tunnel>,
    /// Revokes that failed; retried on every tick until they succeed.
    closing: HashSet<IpAddr>,
    /// Auto sessions, at most one per computer.
    autos: Vec<Auto>,
}

/// Lets the computer that opened access follow its own address changes.
struct Auto {
    who: String,
    /// When access was opened, and when it ends no matter what. Moved
    /// grants keep both.
    created: i64,
    hard_expires: i64,
    /// The revoke token its grants share, so locking ends the session too.
    group: String,
    access: Access,
}

/// What [`Grants::follow`] did.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Renewed {
    /// The computer's address hasn't changed: nothing to do.
    Same,
    /// Opened its new address and closed the old ones.
    Moved,
}

/// How [`Grants::open`] makes a grant. The default is a new sign-in: its
/// own revoke token, a link token, and the full longest session from now.
#[derive(Default)]
struct Opening {
    /// The revoke token to share with grants opened earlier.
    group: Option<String>,
    /// Hand out a link token even though `group` is shared.
    link: bool,
    /// When the sign-in this continues happened (for `max_hours`).
    created: Option<i64>,
}

pub struct Grants {
    fw: Arc<dyn Firewall>,
    pub(crate) inner: Mutex<Inner>,
    /// Seconds to start Remote Desktop after signing in, and the most one
    /// grant can last. Can change while running, see [`Grants::set_limits`].
    grant: AtomicU64,
    max: AtomicU64,
    allow_private: bool,
    /// WireGuard addresses of known computers: private, but each is one
    /// computer that proved its key, so they may have grants.
    vpn: std::sync::RwLock<HashSet<IpAddr>>,
    status_file: Option<PathBuf>,
    power: Option<Arc<dyn Power>>,
    /// Whether the power request is currently held.
    awake: AtomicBool,
    pub(crate) shutting_down: AtomicBool,
    ticks: AtomicU32,
}

#[derive(Clone, Debug, Serialize)]
pub struct Grant {
    pub ip: IpAddr,
    /// "device <name>", "passkey <name>", "web <user>" or "wireguard <name>"
    pub who: String,
    /// Whose access this is.
    pub user: String,
    /// Through this server ([`crate::tunnel`]) rather than the firewall.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tunnel: bool,
    pub created: i64,
    /// Unix seconds; the grant lapses here unless RDP is connected.
    pub expires: i64,
    /// Unix seconds; the grant ends here no matter what.
    pub hard_expires: i64,
    pub last_connected: Option<i64>,
    /// Closes the grant from the web page. Grants opened together (IPv6 and
    /// IPv4 of one computer) share it, and close together.
    #[serde(skip)]
    pub revoke_token: String,
    /// One-time token (and its expiry) that opens the signed-in computer's
    /// address in the other IP family, see [`Grants::link`].
    #[serde(skip)]
    pub link: Option<(String, i64)>,
    #[serde(skip)]
    pub access: Access,
}

impl Grant {
    /// Whether nothing keeps it open any more at `t`, and why.
    pub(crate) fn over(&self, t: i64) -> Option<&'static str> {
        let keep_until = self.expires.max(self.last_connected.map_or(0, |c| c + GRACE.as_secs() as i64));
        if t >= self.hard_expires {
            Some(if self.access.until.is_some_and(|u| t >= u) { "this user's time ended" } else { "max_hours reached" })
        } else {
            (t >= keep_until).then_some("expired")
        }
    }
}

/// True for addresses that identify one internet host. Private, loopback,
/// link-local, carrier-NAT and similar ranges can stand for many machines
/// (or, behind a source-rewriting port forward, for the whole internet).
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_multicast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 carrier NAT
                || o[0] == 0
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation
        }
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(f).await.map_err(|e| format!("firewall task: {e}"))?
}

impl Grants {
    pub fn new(fw: Arc<dyn Firewall>, grant: Duration, max: Duration, allow_private: bool, status_file: Option<PathBuf>) -> Self {
        Grants {
            fw,
            inner: Mutex::new(Inner { grants: HashMap::new(), tunnels: HashMap::new(), closing: HashSet::new(), autos: Vec::new() }),
            vpn: Default::default(),
            grant: AtomicU64::new(grant.as_secs()),
            max: AtomicU64::new(max.as_secs()),
            allow_private,
            status_file,
            power: None,
            awake: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            ticks: AtomicU32::new(0),
        }
    }

    /// Keeps the PC awake through `power` while any grant is open.
    pub fn with_power(mut self, power: Option<Arc<dyn Power>>) -> Self {
        self.power = power;
        self
    }

    /// New time limits from the settings. Open grants keep their time to
    /// connect, but the longest-session cap moves with the setting, so a
    /// session already running can be given longer (or less).
    pub async fn set_limits(&self, grant: Duration, max: Duration) {
        let (grant, max) = (grant.as_secs(), max.as_secs());
        if self.grant.swap(grant, Ordering::SeqCst) == grant && self.max.swap(max, Ordering::SeqCst) == max {
            return;
        }
        self.max.store(max, Ordering::SeqCst);
        let mut inner = self.inner.lock().await;
        self.apply_limits(&mut inner);
        self.changed(&inner);
        crate::logln!("LIMITS time to connect {} min, longest session {:.1} h", grant / 60, max as f64 / 3600.0);
    }

    fn apply_limits(&self, inner: &mut Inner) {
        for g in inner.grants.values_mut().chain(inner.tunnels.values_mut().map(|t| &mut t.grant)) {
            g.hard_expires = self.hard_limit(g.created, &g.access);
        }
        for a in &mut inner.autos {
            a.hard_expires = self.hard_limit(a.created, &a.access);
        }
    }

    /// When access opened at `created` ends no matter what: the longest
    /// session (everyone's, or this user's if shorter) or the end of the
    /// user's hours, whichever comes first.
    pub(crate) fn hard_limit(&self, created: i64, a: &Access) -> i64 {
        let max = self.max.load(Ordering::SeqCst);
        let end = created + a.cap.map_or(max, |c| c.min(max)) as i64;
        a.until.map_or(end, |u| u.min(end))
    }

    /// Seconds someone has to connect after signing in.
    pub(crate) fn grant_secs(&self) -> i64 {
        self.grant.load(Ordering::SeqCst) as i64
    }

    /// Checks everything that's open against the users as they are now.
    /// `check` gets [`Grant::who`]; what it refuses is closed, and changed
    /// limits apply to the rest.
    pub async fn enforce(&self, check: impl Fn(&str) -> Result<Access, String>) {
        let mut inner = self.inner.lock().await;
        let mut refused = Vec::new();
        for g in inner.grants.values_mut() {
            match check(&g.who) {
                Ok(a) => (g.user, g.access) = (a.user.clone(), a),
                Err(e) => refused.push((g.ip, e)),
            }
        }
        inner.autos.retain_mut(|a| match check(&a.who) {
            Ok(access) => {
                a.access = access;
                true
            }
            Err(_) => false,
        });
        for (ip, why) in refused {
            self.close(&mut inner, ip, &why).await;
        }
        let before = inner.tunnels.len();
        inner.tunnels.retain(|_, t| match check(&t.grant.who) {
            Ok(a) => {
                (t.grant.user, t.grant.access) = (a.user.clone(), a);
                true
            }
            Err(e) => {
                crate::logln!("TUNNEL closed who={:?} reason={e}", t.grant.who);
                false
            }
        });
        self.apply_limits(&mut inner);
        if inner.tunnels.len() != before {
            self.changed(&inner);
        }
    }

    /// Gives a trusted WireGuard computer's grant more time to connect, up
    /// to its longest session. False when `ip` has no grant (any more).
    pub async fn keep_open(&self, ip: IpAddr) -> bool {
        let mut inner = self.inner.lock().await;
        let Some(g) = inner.grants.get_mut(&ip) else { return false };
        // Someone who signed in there has the usual time.
        if g.who.starts_with("wireguard ") {
            g.expires = now() + self.grant_secs();
        }
        true
    }

    /// The WireGuard addresses of the computers set up for it.
    pub fn set_vpn(&self, ips: HashSet<IpAddr>) {
        *self.vpn.write().unwrap() = ips;
    }

    pub fn firewall(&self) -> Arc<dyn Firewall> {
        self.fw.clone()
    }

    /// Opens (or refreshes) the firewall for `ip`. Runs to completion even if
    /// the caller goes away, so a rule is never added without being tracked.
    pub async fn allow(self: &Arc<Self>, ip: IpAddr, who: String, access: Access) -> Result<Grant, String> {
        let me = self.clone();
        tokio::spawn(async move {
            let mut inner = me.inner.lock().await;
            me.open(&mut inner, ip, who, access, Opening::default()).await
        })
        .await
        .map_err(|e| format!("grant task: {e}"))?
    }

    /// Lets the computer that just opened `g` follow its address changes,
    /// replacing any earlier auto session of the same computer. Its grants
    /// from before are closed: one computer is in one place.
    pub async fn start_auto(&self, g: &Grant) {
        let mut inner = self.inner.lock().await;
        let earlier: Vec<String> = inner.autos.iter().filter(|a| a.who == g.who && a.group != g.revoke_token).map(|a| a.group.clone()).collect();
        let stale: Vec<IpAddr> = inner.grants.values().filter(|o| earlier.contains(&o.revoke_token)).map(|o| o.ip).collect();
        for ip in stale {
            self.close(&mut inner, ip, &format!("{} opened access again at {}", g.who, g.ip)).await;
        }
        inner.autos.retain(|a| a.who != g.who);
        inner.autos.push(Auto {
            who: g.who.clone(),
            created: g.created,
            hard_expires: g.hard_expires,
            group: g.revoke_token.clone(),
            access: g.access.clone(),
        });
    }

    /// Auto mode: `who` (already checked as remembered) asks from `ip`. If
    /// `ip` already has its grant, nothing changes. If it has an open grant
    /// elsewhere, its address changed: `ip` is opened and the old addresses
    /// closed, with the same longest-session limit. With nothing open, the
    /// answer is [`wire::CLOSED`]: following never opens access by itself.
    ///
    /// [`wire::CLOSED`]: rdpgate_core::wire::CLOSED
    pub async fn follow(self: &Arc<Self>, ip: IpAddr, who: &str) -> Result<(Grant, Renewed), String> {
        let (me, who) = (self.clone(), who.to_string());
        tokio::spawn(async move { me.follow_inner(rdpgate_core::grant_scope(ip), &who).await }).await.map_err(|e| format!("grant task: {e}"))?
    }

    async fn follow_inner(&self, ip: IpAddr, who: &str) -> Result<(Grant, Renewed), String> {
        let closed = || rdpgate_core::wire::CLOSED.to_string();
        let mut inner = self.inner.lock().await;
        let a = inner.autos.iter().find(|a| a.who == who).ok_or_else(closed)?;
        if now() >= a.hard_expires {
            return Err(closed());
        }
        let (group, created, access) = (a.group.clone(), a.created, a.access.clone());
        if let Some(g) = inner.grants.get(&ip).filter(|g| g.revoke_token == group) {
            return Ok((g.clone(), Renewed::Same));
        }
        let old: Vec<IpAddr> = inner.grants.values().filter(|g| g.revoke_token == group).map(|g| g.ip).collect();
        if old.is_empty() {
            return Err(closed());
        }
        let opening = Opening { group: Some(group), link: true, created: Some(created) };
        let g = self.open(&mut inner, ip, who.to_string(), access, opening).await?;
        for &o in &old {
            self.close(&mut inner, o, &format!("{who} moved to {ip}")).await;
        }
        let old: Vec<String> = old.iter().map(|o| o.to_string()).collect();
        crate::logln!("AUTO moved who={who:?} from={} to={ip}", old.join(","));
        Ok((g, Renewed::Moved))
    }

    /// Opens `ip` too, for the computer that just signed in over the other IP
    /// family and was handed `token` (once, within a minute). `who` must
    /// match that sign-in. The two grants then close together.
    pub async fn link(self: &Arc<Self>, token: &str, ip: IpAddr, who: &str) -> Result<Grant, String> {
        let (ip, t) = (rdpgate_core::grant_scope(ip), now());
        let (group, created, first, access) = {
            let mut inner = self.inner.lock().await;
            let g = inner
                .grants
                .values_mut()
                .find(|g| g.link.as_ref().is_some_and(|(l, _)| !token.is_empty() && bool::from(l.as_bytes().ct_eq(token.as_bytes()))))
                .ok_or("unknown or used link token")?;
            let (_, until) = g.link.take().unwrap_or_default();
            if t > until {
                return Err("link token expired".into());
            }
            if g.who != who {
                return Err(format!("link token belongs to {}", g.who));
            }
            if g.ip.is_ipv4() == ip.is_ipv4() {
                return Err(format!("{ip} is the same IP family as {}", g.ip));
            }
            (g.revoke_token.clone(), g.created, g.ip, g.access.clone())
        };
        let me = self.clone();
        let who = format!("{who} with {}", rdpgate_core::describe_scope(first));
        let opening = Opening { group: Some(group), link: false, created: Some(created) };
        tokio::spawn(async move {
            let mut inner = me.inner.lock().await;
            me.open(&mut inner, ip, who, access, opening).await
        })
        .await
        .map_err(|e| format!("grant task: {e}"))?
    }

    /// Whether `ip` may have a grant at all, with the current settings.
    fn admissible(&self, ip: IpAddr) -> Result<(), String> {
        let ip = ip.to_canonical();
        if self.vpn.read().unwrap().contains(&ip) {
            return Ok(());
        }
        if !self.allow_private && !is_public(ip) {
            return Err(format!(
                "{ip} is not a public address. If your router rewrites source addresses, a grant for it would open \
                 Remote Desktop to everyone. For sign-in from your own network run: rdpgate-server lan on"
            ));
        }
        // Routers that rewrite source addresses make *every* connection,
        // including ones from the internet, look like the router itself.
        if !is_public(ip) && Some(ip) == crate::router::default_gateway() {
            return Err(format!(
                "{ip} is your router's own address, and a grant for it could open Remote Desktop to the internet. \
                 At home, the RDP Gate app connects to this PC directly; update it if it went through the router"
            ));
        }
        Ok(())
    }

    async fn open(&self, inner: &mut Inner, ip: IpAddr, who: String, access: Access, how: Opening) -> Result<Grant, String> {
        let ip = ip.to_canonical();
        self.admissible(ip)?;
        if self.shutting_down.load(Ordering::SeqCst) {
            return Err("the service is stopping".into());
        }
        // An IPv6 computer's grant covers its /64 (see `grant_scope`).
        let ip = rdpgate_core::grant_scope(ip);
        if !inner.grants.contains_key(&ip) {
            if inner.grants.len() >= MAX_GRANTS {
                return Err("too many active grants".into());
            }
            let fw = self.fw.clone();
            blocking(move || fw.allow(ip)).await?;
            inner.closing.remove(&ip);
        }
        let t = now();
        let created = how.created.unwrap_or(t);
        let g = Grant {
            ip,
            who,
            user: access.user.clone(),
            tunnel: false,
            created,
            expires: t + self.grant_secs(),
            hard_expires: self.hard_limit(created, &access),
            last_connected: inner.grants.get(&ip).and_then(|g| g.last_connected),
            link: (how.link || how.group.is_none()).then(|| (rdpgate_core::random_token::<24>(), t + LINK_WINDOW)),
            revoke_token: how.group.unwrap_or_else(rdpgate_core::random_token::<24>),
            access,
        };
        inner.grants.insert(ip, g.clone());
        self.changed(inner);
        crate::logln!(
            "GRANT open ip={} who={:?} user={:?} until={}",
            rdpgate_core::describe_scope(ip),
            g.who,
            g.user,
            crate::log::local(g.expires)
        );
        Ok(g)
    }

    async fn close(&self, inner: &mut Inner, ip: IpAddr, why: &str) -> bool {
        let existed = inner.grants.remove(&ip).is_some();
        let fw = self.fw.clone();
        match blocking(move || fw.revoke(ip)).await {
            Ok(()) => {
                inner.closing.remove(&ip);
            }
            Err(e) => {
                crate::logln!("ERROR firewall revoke {ip} (will retry): {e}");
                inner.closing.insert(ip);
            }
        }
        if existed {
            crate::logln!("GRANT closed ip={} reason={why}", rdpgate_core::describe_scope(ip));
            self.changed(inner);
        }
        existed
    }

    /// Closes `ip` and any grant opened together with it.
    pub async fn revoke(&self, ip: IpAddr, why: &str) -> bool {
        let ip = rdpgate_core::grant_scope(ip);
        let mut inner = self.inner.lock().await;
        let group = inner.grants.get(&ip).map(|g| g.revoke_token.clone());
        let mut ips = vec![ip];
        if let Some(group) = group {
            ips.extend(inner.grants.values().filter(|g| g.ip != ip && g.revoke_token == group).map(|g| g.ip));
            inner.autos.retain(|a| a.group != group);
        }
        let mut closed = false;
        for ip in ips {
            closed |= self.close(&mut inner, ip, why).await;
        }
        closed
    }

    pub async fn revoke_by_token(&self, token: &str) -> Option<IpAddr> {
        if token.is_empty() {
            return None;
        }
        let ip = {
            let inner = self.inner.lock().await;
            inner.grants.values().find(|g| bool::from(g.revoke_token.as_bytes().ct_eq(token.as_bytes()))).map(|g| g.ip)?
        };
        self.revoke(ip, "closed from the web page").await;
        Some(ip)
    }

    /// Closes everything and refuses new grants. Uses one quick delete per
    /// known address first (shutdown may give us only a few seconds), then a
    /// full sweep for anything else.
    pub async fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let mut inner = self.inner.lock().await;
        let ips: Vec<IpAddr> = inner.grants.keys().chain(inner.closing.iter()).copied().collect();
        for ip in ips {
            self.close(&mut inner, ip, "service stopping").await;
        }
        let fw = self.fw.clone();
        if let Err(e) = blocking(move || fw.revoke_all()).await {
            crate::logln!("ERROR firewall sweep: {e}");
        }
        inner.grants.clear();
        inner.autos.clear();
        inner.tunnels.clear();
        self.changed(&inner);
    }

    /// For a planned restart: refuses new grants and hands the open ones,
    /// with their firewall rules left in place, to the next run (see
    /// [`crate::handoff`]). Only revokes that were failing are retried.
    ///
    /// Connections through this server end with the process, but their
    /// sessions are handed over (last), so Remote Desktop's own reconnecting
    /// gets back in.
    pub async fn hand_off(&self) -> (Vec<KeptGrant>, Vec<KeptAuto>, Vec<KeptGrant>) {
        let kept = |g: Grant| KeptGrant {
            ip: g.ip,
            who: g.who,
            created: g.created,
            expires: g.expires,
            hard_expires: g.hard_expires,
            last_connected: g.last_connected,
            revoke_token: g.revoke_token,
        };
        self.shutting_down.store(true, Ordering::SeqCst);
        let mut inner = self.inner.lock().await;
        for ip in inner.closing.clone() {
            self.close(&mut inner, ip, "service restarting").await;
        }
        let grants = inner.grants.drain().map(|(_, g)| kept(g)).collect();
        let tunnels = inner.tunnels.drain().map(|(_, t)| kept(t.grant)).collect();
        let autos = inner
            .autos
            .drain(..)
            .map(|a| KeptAuto { who: a.who, created: a.created, hard_expires: a.hard_expires, group: a.group })
            .collect();
        // grants.json keeps showing them until the next run takes over.
        self.sync_power(false);
        (grants, autos, tunnels)
    }

    /// The grants of a hand-over that may stay open with the current
    /// settings. Their addresses are the rules the start-up sweep keeps.
    pub fn admissible_grants(&self, kept: Vec<KeptGrant>) -> Vec<KeptGrant> {
        let t = now();
        let max = self.max.load(Ordering::SeqCst) as i64;
        kept.into_iter()
            .filter(|g| match self.admissible(g.ip) {
                Ok(()) if t < g.created + max => true,
                Ok(()) => {
                    crate::logln!("GRANT closed ip={} reason=max_hours reached during the restart", rdpgate_core::describe_scope(g.ip));
                    false
                }
                Err(e) => {
                    crate::logln!("GRANT closed ip={} reason=not allowed with the new settings ({e})", rdpgate_core::describe_scope(g.ip));
                    false
                }
            })
            .collect()
    }

    /// Takes over grants (from [`Grants::admissible_grants`]) that the
    /// previous run handed over, and the auto sessions that go with them.
    /// Only grants whose firewall rule still exists: adopting never opens
    /// anything. Returns how many were kept.
    pub async fn adopt(&self, kept: Vec<KeptGrant>, autos: Vec<KeptAuto>) -> usize {
        if kept.is_empty() {
            return 0;
        }
        let fw = self.fw.clone();
        let rules = match blocking(move || fw.list_allowed()).await {
            Ok(r) => r,
            Err(e) => {
                crate::logln!("ERROR listing firewall rules, so access from before the restart closes: {e}");
                let fw = self.fw.clone();
                let ips: Vec<IpAddr> = kept.iter().map(|g| g.ip).collect();
                let _ = blocking(move || ips.into_iter().try_for_each(|ip| fw.revoke(ip))).await;
                return 0;
            }
        };
        let mut inner = self.inner.lock().await;
        for k in kept {
            if !rules.contains(&k.ip) {
                crate::logln!("GRANT closed ip={} reason=its firewall rule was gone after the restart", rdpgate_core::describe_scope(k.ip));
                continue;
            }
            if inner.grants.len() >= MAX_GRANTS {
                break;
            }
            crate::logln!("GRANT kept ip={} who={:?} (open since before the restart)", rdpgate_core::describe_scope(k.ip), k.who);
            // The first `enforce`, right after this, fills in the user's limits.
            inner.grants.insert(k.ip, self.adopted(k, false));
        }
        let groups: HashSet<String> = inner.grants.values().map(|g| g.revoke_token.clone()).collect();
        for a in autos.into_iter().filter(|a| groups.contains(&a.group)) {
            inner.autos.retain(|o| o.who != a.who);
            let access = Access::default();
            inner.autos.push(Auto { hard_expires: self.hard_limit(a.created, &access), who: a.who, created: a.created, group: a.group, access });
        }
        let n = inner.grants.len();
        self.changed(&inner);
        n
    }

    pub(crate) fn adopted(&self, k: KeptGrant, tunnel: bool) -> Grant {
        let access = Access::default();
        Grant {
            ip: k.ip,
            who: k.who,
            user: String::new(),
            tunnel,
            created: k.created,
            expires: k.expires,
            hard_expires: self.hard_limit(k.created, &access),
            last_connected: k.last_connected,
            revoke_token: k.revoke_token,
            link: None,
            access,
        }
    }

    /// Refreshes grants with live RDP connections, closes expired ones,
    /// retries failed revokes and removes rules nobody is tracking.
    pub async fn tick(&self) {
        let n = self.ticks.fetch_add(1, Ordering::Relaxed);
        let mut inner = self.inner.lock().await;

        for ip in inner.closing.clone() {
            let fw = self.fw.clone();
            if blocking(move || fw.revoke(ip)).await.is_ok() {
                inner.closing.remove(&ip);
                crate::logln!("GRANT closed ip={ip} reason=retry succeeded");
            }
        }

        if n.is_multiple_of(RECONCILE_EVERY) {
            let fw = self.fw.clone();
            match blocking(move || fw.list_allowed()).await {
                Ok(rules) => {
                    let stray: Vec<IpAddr> = rules.into_iter().filter(|ip| !inner.grants.contains_key(ip)).collect();
                    for ip in stray {
                        crate::logln!("WARNING removing firewall rule with no grant: {ip}");
                        self.close(&mut inner, ip, "untracked rule").await;
                    }
                }
                Err(e) => crate::logln!("ERROR listing firewall rules: {e}"),
            }
        }

        let t = now();
        inner.autos.retain(|a| t < a.hard_expires);
        self.tick_tunnels(&mut inner, t);
        if inner.grants.is_empty() {
            return;
        }
        let fw = self.fw.clone();
        let peers: HashSet<IpAddr> = match blocking(move || fw.connected_peers()).await {
            // Grants are kept by network for IPv6: match connections the same way.
            Ok(p) => p.into_iter().map(rdpgate_core::grant_scope).collect(),
            Err(e) => {
                // Fail closed: if connections cannot be seen, treat them as absent.
                crate::logln!("ERROR reading connection table: {e}");
                Default::default()
            }
        };
        let t = now();
        let mut expired = Vec::new();
        for g in inner.grants.values_mut() {
            if peers.contains(&g.ip) {
                if g.last_connected.is_none() {
                    crate::logln!("RDP connected ip={}", g.ip);
                }
                g.last_connected = Some(t);
            }
            if let Some(why) = g.over(t) {
                expired.push((g.ip, why));
            }
        }
        for (ip, why) in expired {
            self.close(&mut inner, ip, why).await;
        }
        self.changed(&inner);
    }

    /// Everything open, through the firewall and through this server.
    pub async fn list(&self) -> Vec<Grant> {
        let inner = self.inner.lock().await;
        inner.grants.values().chain(inner.tunnels.values().map(|t| &t.grant)).cloned().collect()
    }

    /// Runs after every change to what's open, with `inner` locked.
    pub(crate) fn changed(&self, inner: &Inner) {
        let all: Vec<&Grant> = inner.grants.values().chain(inner.tunnels.values().map(|t| &t.grant)).collect();
        self.write_status(&all);
        crate::status::set_grants(all.iter().copied());
        self.sync_power(!all.is_empty());
    }

    /// Holds the power request from sign-in until the last grant closes, so
    /// the PC can't sleep between signing in and connecting, or mid-session.
    /// A failure is retried on the next change (every tick while grants exist).
    fn sync_power(&self, want: bool) {
        let Some(power) = &self.power else { return };
        if self.awake.load(Ordering::SeqCst) == want {
            return;
        }
        match power.keep_awake(want) {
            Ok(()) => {
                self.awake.store(want, Ordering::SeqCst);
                crate::logln!("{}", if want { "POWER keeping this PC awake while signed in" } else { "POWER sleep allowed again" });
            }
            Err(e) => crate::logln!("ERROR {e}"),
        }
    }

    /// grants.json lets `rdpgate-server status` show live grants without IPC.
    fn write_status(&self, list: &[&Grant]) {
        if let Some(path) = &self.status_file
            && let Ok(json) = serde_json::to_vec_pretty(list)
        {
            let _ = rdpgate_core::keystore::write_private(path, &json);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::DryRun;

    fn grants(fw: Arc<DryRun>, private: bool) -> Arc<Grants> {
        Arc::new(Grants::new(fw, Duration::ZERO, Duration::from_secs(3600), private, None))
    }

    #[tokio::test]
    async fn grant_lifecycle() {
        let fw = Arc::new(DryRun::default());
        let grants = grants(fw.clone(), false);
        let ip: IpAddr = "81.2.69.160".parse().unwrap();

        let g = grants.allow(ip, "device mac".into(), Access::default()).await.unwrap();
        assert!(fw.allowed.lock().unwrap().contains(&ip));

        // Connected: kept open even though grant_minutes (0 here) has passed.
        fw.peers.lock().unwrap().insert(ip);
        grants.tick().await;
        assert!(fw.allowed.lock().unwrap().contains(&ip));

        // Revoking by the web page's token closes it.
        assert_eq!(grants.revoke_by_token(&g.revoke_token).await, Some(ip));
        assert!(!fw.allowed.lock().unwrap().contains(&ip));
        assert_eq!(grants.revoke_by_token("nope").await, None);

        // Not connected and expired: closed on the next tick.
        grants.allow(ip, "device mac".into(), Access::default()).await.unwrap();
        fw.peers.lock().unwrap().clear();
        grants.tick().await;
        assert!(fw.allowed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_ipv6_grant_covers_the_computers_other_addresses() {
        let fw = Arc::new(DryRun::default());
        let grants = grants(fw.clone(), false); // grant_minutes 0: only a connection keeps it
        // A Mac signs in from one privacy address; Remote Desktop connects from another.
        let (signed_in, rdp): (IpAddr, IpAddr) =
            ("2405:201:2022:ca6f:8963:b2a5:373c:317d".parse().unwrap(), "2405:201:2022:ca6f:34c8:931b:a619:fcdd".parse().unwrap());
        let net: IpAddr = "2405:201:2022:ca6f::".parse().unwrap();
        let g = grants.allow(signed_in, "device mac".into(), Access::default()).await.unwrap();
        assert_eq!(g.ip, net);
        assert_eq!(fw.allowed.lock().unwrap().iter().copied().collect::<Vec<_>>(), vec![net]);

        fw.peers.lock().unwrap().insert(rdp);
        grants.tick().await;
        assert!(grants.list().await[0].last_connected.is_some(), "the connection from the other address counts");

        // Auto mode: a new privacy address on the same network is no move.
        grants.start_auto(&g).await;
        let (_, how) = grants.follow(rdp, "device mac").await.unwrap();
        assert_eq!(how, Renewed::Same);
        // Another network is.
        let (moved, how) = grants.follow("2a00:1450:4001:81a::1".parse().unwrap(), "device mac").await.unwrap();
        assert_eq!((moved.ip, how), ("2a00:1450:4001:81a::".parse().unwrap(), Renewed::Moved));

        // Locking from any address of the network closes it.
        assert!(grants.revoke("2a00:1450:4001:81a::99".parse().unwrap(), "test").await);
        assert!(fw.allowed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_sign_in_opens_the_other_ip_family_once_and_both_close_together() {
        let fw = Arc::new(DryRun::default());
        let grants = grants(fw.clone(), false);
        let (v6, v4): (IpAddr, IpAddr) = ("2a00:1450::1".parse().unwrap(), "81.2.69.160".parse().unwrap());
        let g = grants.allow(v6, "device mac".into(), Access::default()).await.unwrap();
        let token = g.link.clone().unwrap().0;

        let err = grants.link(&token, "2a00:1450::2".parse().unwrap(), "device mac").await.unwrap_err();
        assert!(err.contains("same IP family"), "{err}");
        assert!(grants.link(&token, v4, "device mac").await.is_err(), "a token works once, even after a refusal");

        let token = grants.allow(v6, "device mac".into(), Access::default()).await.unwrap().link.unwrap().0;
        assert!(grants.link(&token, v4, "device other").await.unwrap_err().contains("belongs to"));
        let token = grants.allow(v6, "device mac".into(), Access::default()).await.unwrap().link.unwrap().0;
        let linked = grants.link(&token, v4, "device mac").await.unwrap();
        assert_eq!(linked.who, "device mac with 2a00:1450::/64");
        assert!(linked.link.is_none(), "a linked grant can't link further");
        assert_eq!(fw.allowed.lock().unwrap().len(), 2);

        // Locking from either address closes both.
        assert!(grants.revoke(v4, "test").await);
        assert!(fw.allowed.lock().unwrap().is_empty());
        assert!(grants.list().await.is_empty());
    }

    #[tokio::test]
    async fn auto_mode_moves_access_to_the_new_address_and_keeps_the_session_limit() {
        let fw = Arc::new(DryRun::default());
        let grants = Arc::new(Grants::new(fw.clone(), Duration::from_secs(600), Duration::from_secs(3600), false, None));
        let (home, cafe): (IpAddr, IpAddr) = ("81.2.69.160".parse().unwrap(), "81.2.69.200".parse().unwrap());
        let g = grants.allow(home, "device mac".into(), Access::default()).await.unwrap();
        grants.start_auto(&g).await;
        let closed = rdpgate_core::wire::CLOSED;

        // Same address: nothing changes.
        let (same, how) = grants.follow(home, "device mac").await.unwrap();
        assert_eq!((same.ip, how), (home, Renewed::Same));
        // Another computer has nothing to follow.
        assert_eq!(grants.follow(cafe, "device other").await.unwrap_err(), closed);

        // New address: opened there, closed at the old one, same session limit.
        let (moved, how) = grants.follow(cafe, "device mac").await.unwrap();
        assert_eq!(how, Renewed::Moved);
        assert_eq!(fw.allowed.lock().unwrap().iter().copied().collect::<Vec<_>>(), vec![cafe]);
        assert_eq!((moved.created, moved.hard_expires), (g.created, g.hard_expires), "moving doesn't extend the session");
        assert!(moved.link.is_some(), "the new address can open its other IP family too");

        // Opening access again closes what the same computer had open before.
        let again = grants.allow(home, "device mac".into(), Access::default()).await.unwrap();
        grants.start_auto(&again).await;
        assert_eq!(fw.allowed.lock().unwrap().iter().copied().collect::<Vec<_>>(), vec![home]);

        // Locking ends following.
        grants.revoke(home, "test").await;
        assert_eq!(grants.follow(cafe, "device mac").await.unwrap_err(), closed);
        assert!(fw.allowed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn following_never_opens_closed_access() {
        let fw = Arc::new(DryRun::default());
        let grants = grants(fw.clone(), false); // grant_minutes 0: closes on the next tick
        let ip: IpAddr = "81.2.69.160".parse().unwrap();
        grants.start_auto(&grants.allow(ip, "device mac".into(), Access::default()).await.unwrap()).await;
        grants.tick().await;
        assert!(fw.allowed.lock().unwrap().is_empty(), "expired without Remote Desktop connecting");
        let closed = rdpgate_core::wire::CLOSED;
        assert_eq!(grants.follow("81.2.69.200".parse().unwrap(), "device mac").await.unwrap_err(), closed);
        assert_eq!(grants.follow(ip, "device mac").await.unwrap_err(), closed);
        assert!(fw.allowed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn changed_limits_apply_to_open_sessions_without_closing_them() {
        let fw = Arc::new(DryRun::default());
        let grants = grants(fw.clone(), false);
        let ip: IpAddr = "81.2.69.160".parse().unwrap();
        let g = grants.allow(ip, "device mac".into(), Access::default()).await.unwrap();
        assert_eq!(g.hard_expires - g.created, 3600);

        grants.set_limits(Duration::from_secs(600), Duration::from_secs(24 * 3600)).await;
        let open = grants.list().await;
        assert_eq!(open[0].hard_expires - open[0].created, 24 * 3600, "a running session gets the new cap");
        assert!(fw.allowed.lock().unwrap().contains(&ip), "and stays open");
        let g2 = grants.allow("81.2.69.161".parse().unwrap(), "x".into(), Access::default()).await.unwrap();
        assert_eq!((g2.expires - g2.created, g2.hard_expires - g2.created), (600, 24 * 3600));

        // Shortening below what has already passed closes it on the next tick.
        grants.set_limits(Duration::from_secs(600), Duration::ZERO).await;
        fw.peers.lock().unwrap().insert(ip);
        grants.tick().await;
        assert!(grants.list().await.is_empty());
    }

    #[tokio::test]
    async fn private_sources_are_refused_unless_enabled() {
        let fw = Arc::new(DryRun::default());
        for ip in ["10.0.0.1", "192.168.1.9", "100.64.0.7", "127.0.0.1", "::1", "fd00::5", "::ffff:10.1.1.1"] {
            let err = grants(fw.clone(), false).allow(ip.parse().unwrap(), "x".into(), Access::default()).await.unwrap_err();
            assert!(err.contains("not a public address"), "{ip}: {err}");
        }
        assert!(fw.allowed.lock().unwrap().is_empty());
        grants(fw.clone(), true).allow("10.123.45.67".parse().unwrap(), "x".into(), Access::default()).await.unwrap();
        // Even then, never this PC's own router (where there is one).
        if let Some(gw) = crate::router::default_gateway().filter(|g| !is_public(*g)) {
            let err = grants(fw.clone(), true).allow(gw, "x".into(), Access::default()).await.unwrap_err();
            assert!(err.contains("router's own address"), "{gw}: {err}");
        }
    }

    #[tokio::test]
    async fn pc_stays_awake_while_any_grant_is_open() {
        let fw = Arc::new(DryRun::default());
        let power = Arc::new(crate::power::DryRun::default());
        let g = Arc::new(
            Grants::new(fw.clone(), Duration::ZERO, Duration::from_secs(3600), false, None).with_power(Some(power.clone())),
        );
        let awake = || power.awake.load(Ordering::SeqCst);
        let (a, b): (IpAddr, IpAddr) = ("81.2.69.160".parse().unwrap(), "81.2.69.161".parse().unwrap());
        assert!(!awake());

        g.allow(a, "device mac".into(), Access::default()).await.unwrap();
        g.allow(b, "passkey phone".into(), Access::default()).await.unwrap();
        assert!(awake());
        g.revoke(a, "test").await;
        assert!(awake(), "another grant is still open");

        // A live RDP connection keeps the grant, and the PC, past grant_minutes (0 here).
        fw.peers.lock().unwrap().insert(b);
        g.tick().await;
        assert!(awake());
        fw.peers.lock().unwrap().clear();
        g.revoke(b, "test").await;
        assert!(!awake(), "sleep is allowed once the last grant closes");

        g.allow(a, "device mac".into(), Access::default()).await.unwrap();
        g.shutdown().await;
        assert!(!awake(), "stopping the service releases it");
    }

    #[tokio::test]
    async fn a_planned_restart_hands_open_access_to_the_next_run() {
        let fw = Arc::new(DryRun::default());
        let old = Arc::new(Grants::new(fw.clone(), Duration::from_secs(600), Duration::from_secs(3600), false, None));
        let (home, other): (IpAddr, IpAddr) = ("81.2.69.160".parse().unwrap(), "81.2.69.161".parse().unwrap());
        let g = old.allow(home, "device mac".into(), Access::default()).await.unwrap();
        old.start_auto(&g).await;
        old.allow(other, "passkey phone".into(), Access::default()).await.unwrap();

        let (kept, autos, _) = old.hand_off().await;
        assert_eq!(kept.len(), 2);
        assert_eq!(fw.allowed.lock().unwrap().len(), 2, "the rules stay while the service restarts");
        assert!(old.allow(home, "x".into(), Access::default()).await.is_err(), "no new grants while handing over");

        // The other address's rule went missing meanwhile: it isn't recreated.
        fw.allowed.lock().unwrap().remove(&other);
        let new = Arc::new(Grants::new(fw.clone(), Duration::from_secs(600), Duration::from_secs(3600), false, None));
        let kept = new.admissible_grants(kept);
        assert_eq!(new.adopt(kept, autos).await, 1);
        let list = new.list().await;
        assert_eq!((list[0].ip, list[0].revoke_token.as_str()), (home, g.revoke_token.as_str()));
        assert_eq!(fw.allowed.lock().unwrap().iter().copied().collect::<Vec<_>>(), vec![home]);

        // Auto mode carries on: the computer's access still follows it.
        let (moved, how) = new.follow(other, "device mac").await.unwrap();
        assert_eq!((moved.ip, how), (other, Renewed::Moved));
        // And the web page's revoke token still closes it.
        assert_eq!(new.revoke_by_token(&g.revoke_token).await, Some(other));
        assert!(fw.allowed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_handover_the_new_settings_dont_allow_is_closed() {
        let fw = Arc::new(DryRun::default());
        let old = grants(fw.clone(), true); // sign-in from this network on
        old.allow("10.0.0.5".parse().unwrap(), "device laptop".into(), Access::default()).await.unwrap();
        let (kept, ..) = old.hand_off().await;
        let new = grants(fw.clone(), false); // and now off
        assert!(new.admissible_grants(kept).is_empty());
    }

    #[tokio::test]
    async fn access_closes_when_its_user_may_no_longer_have_it() {
        let fw = Arc::new(DryRun::default());
        let g = grants(fw.clone(), false);
        let (a, b): (IpAddr, IpAddr) = ("81.2.69.160".parse().unwrap(), "81.2.69.161".parse().unwrap());
        g.start_auto(&g.allow(a, "device mac".into(), Access::default()).await.unwrap()).await;
        g.allow(b, "device bobs".into(), Access { user: "bob".into(), cap: Some(60), until: None }).await.unwrap();
        // Bob's own limit is shorter than everyone's.
        let bob = g.list().await.into_iter().find(|g| g.ip == b).unwrap();
        assert_eq!((bob.hard_expires - bob.created, bob.user.as_str()), (60, "bob"));

        g.enforce(|who| if who == "device mac" { Err("removed".into()) } else { Ok(Access { user: "bob".into(), cap: None, until: None }) }).await;
        assert_eq!(fw.allowed.lock().unwrap().iter().copied().collect::<Vec<_>>(), vec![b]);
        assert_eq!(g.list().await[0].hard_expires - bob.created, 3600, "a changed limit applies to open access");
        assert!(g.follow("81.2.69.162".parse().unwrap(), "device mac").await.is_err(), "nor can it follow back in");
    }

    #[tokio::test]
    async fn known_wireguard_addresses_may_have_access() {
        let fw = Arc::new(DryRun::default());
        let g = grants(fw.clone(), false);
        let ip: IpAddr = "10.77.0.2".parse().unwrap();
        assert!(g.allow(ip, "device mac".into(), Access::default()).await.is_err());
        g.set_vpn([ip].into());
        g.allow(ip, "device mac".into(), Access::default()).await.unwrap();
        assert!(g.allow("10.77.0.3".parse().unwrap(), "device mac".into(), Access::default()).await.is_err());
    }

    #[tokio::test]
    async fn stray_rules_are_reconciled_and_shutdown_closes_everything() {
        let fw = Arc::new(DryRun::default());
        let g = grants(fw.clone(), true);
        // A rule that exists without a grant (e.g. left over from a crash).
        fw.allowed.lock().unwrap().insert("81.2.69.161".parse().unwrap());
        g.tick().await; // first tick reconciles
        assert!(fw.allowed.lock().unwrap().is_empty());

        g.allow("81.2.69.160".parse().unwrap(), "x".into(), Access::default()).await.unwrap();
        g.shutdown().await;
        assert!(fw.allowed.lock().unwrap().is_empty());
        assert!(g.allow("81.2.69.160".parse().unwrap(), "x".into(), Access::default()).await.is_err(), "no grants after shutdown");
    }
}
