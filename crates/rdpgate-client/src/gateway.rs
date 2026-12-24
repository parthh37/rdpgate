//! Remote Desktop through the server (its gateway mode).
//!
//! The Remote Desktop app connects to this computer, on a port only programs
//! here can reach. Each of its connections is carried to the server's
//! sign-in port inside TLS 1.3, where the server proves its key and this
//! computer signs for the session, so it keeps working when this computer's
//! address changes, and reaches computers behind the server too.

use crate::{ClientConfig, Result, connect_stream, unix_now};
use ed25519_dalek::SigningKey;
use rdpgate_core::wire::{self, Payload};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// The computer the server runs on, in a user's list of computers.
pub const THIS_PC: &str = "this-pc";
/// How long the server keeps a session with no Remote Desktop connection
/// once the time to connect is over.
const GRACE: i64 = 120;
const BUF: usize = 64 * 1024;

/// What a session's connections need.
pub(crate) struct Session {
    pub dir: PathBuf,
    pub cfg: ClientConfig,
    pub key: SigningKey,
    pub token: String,
    pub expires: i64,
    pub hard_expires: i64,
}

/// An open way to one computer. It closes when the last [`crate::Grant`]
/// holding it is dropped.
pub struct Gateway {
    /// Where the Remote Desktop app connects.
    pub addr: SocketAddr,
    /// Which computer it leads to.
    pub computer: String,
    session: Arc<Session>,
    state: Arc<State>,
    _stop: watch::Sender<()>,
}

#[derive(Default)]
struct State {
    /// The server said the session is over.
    closed: AtomicBool,
    live: AtomicU32,
    last: AtomicI64,
}

impl std::fmt::Debug for Gateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Gateway({} at {})", self.computer, self.addr)
    }
}

impl Gateway {
    /// Starts listening for the Remote Desktop app, for a session the server
    /// at `server` just opened.
    pub(crate) fn open(server: SocketAddr, mut session: Session) -> Result<Arc<Gateway>> {
        // Straight to where it proved itself; elsewhere only if that fails.
        session.cfg.connect_override = Some(server);
        let computer = session.cfg.target().to_string();
        Self::start(Arc::new(session), &computer)
    }

    /// Another computer in the same session, without signing in again.
    pub(crate) fn to(&self, computer: &str) -> Result<Arc<Gateway>> {
        Self::start(self.session.clone(), computer)
    }

    fn start(session: Arc<Session>, computer: &str) -> Result<Arc<Gateway>> {
        // Its own thread, so it runs whatever the caller does meanwhile.
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|e| e.to_string())?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("could not listen on this computer: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let (stop, stopped) = watch::channel(());
        let state = Arc::new(State::default());
        let (s, st, c) = (session.clone(), state.clone(), computer.to_string());
        std::thread::Builder::new()
            .name("rdpgate-gateway".into())
            .spawn(move || rt.block_on(serve(listener, s, st, c, stopped)))
            .map_err(|e| e.to_string())?;
        Ok(Arc::new(Gateway { addr, computer: computer.into(), session, state, _stop: stop }))
    }

    pub(crate) fn token(&self) -> &str {
        &self.session.token
    }

    /// Remote Desktop is connected through it now.
    pub fn in_use(&self) -> bool {
        self.state.live.load(Ordering::SeqCst) > 0
    }

    /// Whether the session is over, by the same rules the server uses.
    pub fn ended(&self) -> bool {
        let (t, last) = (unix_now(), self.state.last.load(Ordering::SeqCst));
        let idle = !self.in_use() && t >= self.session.expires.max(last + GRACE);
        self.state.closed.load(Ordering::SeqCst) || t >= self.session.hard_expires || idle
    }
}

async fn serve(listener: std::net::TcpListener, session: Arc<Session>, state: Arc<State>, computer: String, mut stopped: watch::Receiver<()>) {
    let Ok(listener) = TcpListener::from_std(listener) else { return };
    loop {
        let tcp = tokio::select! {
            r = listener.accept() => match r {
                Ok((tcp, _)) => tcp,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            },
            _ = stopped.changed() => return, // dropped: ends the connections too
        };
        let (session, state, computer, mut stopped) = (session.clone(), state.clone(), computer.clone(), stopped.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = carry(tcp, &session, &state, &computer) => {}
                _ = stopped.changed() => {}
            }
        });
    }
}

/// Carries one connection of the Remote Desktop app.
async fn carry(mut tcp: TcpStream, session: &Session, state: &State, computer: &str) {
    let _ = tcp.set_nodelay(true);
    let p = Payload { op: wire::OP_TUNNEL.into(), session: session.token.clone(), computer: computer.into(), ..Default::default() };
    let Ok(mut c) = connect_stream(&session.dir, &session.cfg, &session.key, p).await else { return };
    if !c.resp.ok {
        if c.resp.error.as_deref() == Some(wire::CLOSED) {
            state.closed.store(true, Ordering::SeqCst);
        }
        return;
    }
    struct Live<'a>(&'a State);
    impl Drop for Live<'_> {
        fn drop(&mut self) {
            self.0.last.store(unix_now(), Ordering::SeqCst);
            self.0.live.fetch_sub(1, Ordering::SeqCst);
        }
    }
    state.live.fetch_add(1, Ordering::SeqCst);
    let _live = Live(state);
    let _ = c.tls.get_ref().0.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional_with_sizes(&mut tcp, &mut c.tls, BUF, BUF).await;
}
