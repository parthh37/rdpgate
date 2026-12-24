//! Remote Desktop through this server: the gateway mode.
//!
//! Instead of opening the firewall for an address, a sign-in can ask for a
//! session. The app then carries Remote Desktop inside connections to the
//! sign-in port: each is TLS 1.3, proves the server's key, and is signed by
//! the device, so nothing but the sign-in port has to be reachable from
//! outside and nobody who shares the network's address gets near Remote
//! Desktop. It also reaches other computers on this network, the ones the
//! administrator listed and gave that user.
//!
//! Sessions obey the same rules as firewall grants (time to connect, longest
//! session, the user's hours) and end the same ways.

use crate::grants::{Grant, Grants};
use crate::handoff::KeptGrant;
use crate::state::{Access, Computer, THIS_PC, now, token_hash};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::server::TlsStream;

const MAX_SESSIONS: usize = 128;
/// Remote Desktop uses one connection, or a few for a moment (its checks
/// before connecting, reconnecting).
const MAX_PER_SESSION: u32 = 8;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// A computer that vanished without closing (sleep, no signal) is noticed
/// after this long, so its session can end.
const KEEPALIVE: Duration = Duration::from_secs(45);

/// A session, and the connections it has open.
pub struct Tunnel {
    /// `revoke_token` is the session token's hash.
    pub(crate) grant: Grant,
    live: Arc<AtomicU32>,
    /// Dropped with the session, which ends its connections.
    stop: watch::Sender<()>,
}

impl Tunnel {
    fn new(grant: Grant) -> Self {
        Tunnel { grant, live: Arc::default(), stop: watch::channel(()).0 }
    }
}

/// One connection's hold on its session.
pub struct Hold {
    live: Arc<AtomicU32>,
    ended: watch::Receiver<()>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Grants {
    /// Starts a session for a sign-in from `ip`. Returns its token, which
    /// only the computer that signed in gets. That computer's earlier
    /// sessions end, except one that is in use.
    pub async fn open_session(&self, ip: IpAddr, who: String, access: Access) -> Result<(String, Grant), String> {
        let mut inner = self.inner.lock().await;
        if self.shutting_down.load(Ordering::SeqCst) {
            return Err("the service is stopping".into());
        }
        inner.tunnels.retain(|_, t| t.grant.who != who || t.live.load(Ordering::SeqCst) > 0);
        if inner.tunnels.len() >= MAX_SESSIONS {
            return Err("too many people are connected".into());
        }
        let (t, token) = (now(), rdpgate_core::random_token::<32>());
        let grant = Grant {
            ip: ip.to_canonical(),
            who,
            user: access.user.clone(),
            tunnel: true,
            created: t,
            expires: t + self.grant_secs(),
            hard_expires: self.hard_limit(t, &access),
            last_connected: None,
            revoke_token: token_hash(&token),
            link: None,
            access,
        };
        inner.tunnels.insert(grant.revoke_token.clone(), Tunnel::new(grant.clone()));
        self.changed(&inner);
        crate::logln!("TUNNEL open who={:?} user={:?} from={ip} until={}", grant.who, grant.user, crate::log::local(grant.expires));
        Ok((token, grant))
    }

    /// A new connection in `who`'s session.
    pub async fn hold_session(&self, token: &str, who: &str) -> Result<Hold, String> {
        let mut inner = self.inner.lock().await;
        let t = now();
        // Looked up by hash, so timing says nothing about the token.
        let s = inner
            .tunnels
            .get_mut(&token_hash(token))
            .filter(|s| s.grant.who == who && s.grant.over(t).is_none())
            .ok_or(rdpgate_core::wire::CLOSED)?;
        if s.live.load(Ordering::SeqCst) >= MAX_PER_SESSION {
            return Err("too many connections at once in this session".into());
        }
        s.live.fetch_add(1, Ordering::SeqCst);
        let hold = Hold { live: s.live.clone(), ended: s.stop.subscribe() };
        if s.grant.last_connected.is_none() {
            crate::logln!("RDP connected through this server who={who:?}");
        }
        s.grant.last_connected = Some(t);
        self.changed(&inner);
        Ok(hold)
    }

    /// Ends `who`'s session, and its connections with it.
    pub async fn end_session(&self, token: &str, who: &str, why: &str) -> bool {
        let mut inner = self.inner.lock().await;
        let hash = token_hash(token);
        if inner.tunnels.get(&hash).is_none_or(|t| t.grant.who != who) {
            return false;
        }
        inner.tunnels.remove(&hash);
        crate::logln!("TUNNEL closed who={who:?} reason={why}");
        self.changed(&inner);
        true
    }

    /// Part of [`Grants::tick`].
    pub(crate) fn tick_tunnels(&self, inner: &mut crate::grants::Inner, t: i64) {
        if inner.tunnels.is_empty() {
            return;
        }
        inner.tunnels.retain(|_, s| {
            if s.live.load(Ordering::SeqCst) > 0 {
                s.grant.last_connected = Some(t);
            }
            match s.grant.over(t) {
                Some(why) => {
                    crate::logln!("TUNNEL closed who={:?} reason={why}", s.grant.who);
                    false
                }
                None => true,
            }
        });
        self.changed(inner);
    }

    /// Sessions the previous run handed over. Their connections ended with
    /// it; Remote Desktop reconnects by itself.
    pub async fn adopt_sessions(&self, kept: Vec<KeptGrant>) {
        if kept.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().await;
        for k in kept.into_iter().take(MAX_SESSIONS) {
            crate::logln!("TUNNEL kept who={:?} (open since before the restart)", k.who);
            inner.tunnels.insert(k.revoke_token.clone(), Tunnel::new(self.adopted(k, true)));
        }
        self.changed(&inner);
    }
}

/// A connection ready to carry Remote Desktop.
pub struct Splice {
    pub client: TlsStream<TcpStream>,
    pub target: TcpStream,
    pub hold: Hold,
}

impl Splice {
    /// Passes bytes both ways until either side or the session ends.
    pub async fn run(mut self) {
        let alive = socket2::TcpKeepalive::new().with_time(KEEPALIVE);
        let _ = socket2::SockRef::from(self.client.get_ref().0).set_tcp_keepalive(&alive);
        let _ = self.target.set_nodelay(true);
        const BUF: usize = 64 * 1024;
        tokio::select! {
            _ = tokio::io::copy_bidirectional_with_sizes(&mut self.client, &mut self.target, BUF, BUF) => {}
            _ = self.hold.ended.changed() => {}
        }
    }
}

/// Connects to one of the listed computers. `rdp_port` is this PC's.
pub async fn connect(name: &str, computers: &[Computer], rdp_port: u16) -> Result<TcpStream, String> {
    let (host, port) = if name == THIS_PC {
        ("127.0.0.1", rdp_port)
    } else {
        let c = computers.iter().find(|c| c.name == name).ok_or(format!("there is no computer named {name:?}"))?;
        (c.host.as_str(), c.port)
    };
    match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => {
            crate::logln!("ERROR {name} ({host}:{port}): {e}");
            Err(format!("{name} doesn't answer Remote Desktop: is it on, with Remote Desktop allowed?"))
        }
        Err(_) => {
            crate::logln!("ERROR {name} ({host}:{port}): timed out");
            Err(format!("{name} doesn't answer: is it on?"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::DryRun;

    fn grants(connect: u64) -> Arc<Grants> {
        Arc::new(Grants::new(Arc::new(DryRun::default()), Duration::from_secs(connect), Duration::from_secs(3600), false, None))
    }

    #[tokio::test]
    async fn a_session_belongs_to_one_computer_and_ends_when_told() {
        let g = grants(600);
        let ip = "81.2.69.160".parse().unwrap();
        let (token, _) = g.open_session(ip, "device mac".into(), Access::default()).await.unwrap();
        assert!(g.hold_session(&token, "device other").await.is_err(), "a stolen token is no use to another computer");
        assert!(g.hold_session("nope", "device mac").await.is_err());
        let mut hold = g.hold_session(&token, "device mac").await.unwrap();
        assert!(!g.end_session(&token, "device other", "x").await);
        assert!(g.end_session(&token, "device mac", "x").await);
        assert!(hold.ended.changed().await.is_err(), "its connections are told to end");
        assert!(g.hold_session(&token, "device mac").await.is_err());
        assert!(g.firewall().list_allowed().unwrap().is_empty(), "the firewall never opened");
    }

    #[tokio::test]
    async fn sessions_last_while_in_use_and_end_with_the_users_time() {
        let g = grants(0); // no time to connect: only a live connection keeps it
        let ip = "81.2.69.160".parse().unwrap();
        let (unused, _) = g.open_session(ip, "device mac".into(), Access::default()).await.unwrap();
        g.tick().await;
        assert!(g.hold_session(&unused, "device mac").await.is_err(), "never used, so it expired");

        let g = grants(600);
        let (token, s) = g.open_session(ip, "device mac".into(), Access::default()).await.unwrap();
        let mut hold = g.hold_session(&token, "device mac").await.unwrap();
        g.tick().await;
        assert!(g.list().await[0].last_connected.is_some() && s.tunnel);
        // The user's hours end: the live connection goes too.
        g.enforce(|_| Ok(Access { until: Some(now() - 1), ..Default::default() })).await;
        g.tick().await;
        assert!(hold.ended.changed().await.is_err());
        assert!(g.list().await.is_empty());
    }

    #[tokio::test]
    async fn sessions_survive_a_planned_restart() {
        let old = grants(600);
        let (token, _) = old.open_session("81.2.69.160".parse().unwrap(), "device mac".into(), Access::default()).await.unwrap();
        let (.., kept) = old.hand_off().await;
        let new = grants(600);
        new.adopt_sessions(kept).await;
        assert!(new.hold_session(&token, "device mac").await.is_ok());
    }
}
