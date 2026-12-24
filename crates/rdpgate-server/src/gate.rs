//! Desktop sign-in over `rdpgate/1`: the server proves its identity first,
//! then the device signs a request with a 6-digit code or an account at a
//! sign-in service, and the result is a firewall opening for the
//! connection's source address, or a session through this server.

use crate::app::App;
use crate::config::valid_name;
use crate::grants::{Grant, Renewed};
use crate::oidc::Account;
use crate::state::{Access, Device, MAX_FAILED_CODES, State, THIS_PC, TotpState, Trust, User, now, token_hash};
use crate::tunnel::{Hold, Splice};
use ed25519_dalek::VerifyingKey;
use rdpgate_core::wire::{
    self, Method, OP_FOLLOW, OP_INFO, OP_JOIN, OP_LINK, OP_OIDC, OP_OIDC_BEGIN, OP_OPEN, OP_REVOKE, OP_TOTP, OP_TUNNEL, Payload, Request, Response,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

const PREAUTH_TIMEOUT: Duration = Duration::from_secs(15);
/// For a computer that has proven its key. Signing in with Google and others
/// waits for their answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_CLOCK_SKEW: u64 = 120;

/// Answers one request. A Remote Desktop connection through this server is
/// returned, to be carried once the sign-in connection's limits are released.
pub async fn handle(app: Arc<App>, mut tls: TlsStream<TcpStream>, peer: SocketAddr) -> Option<Splice> {
    let ip = peer.ip().to_canonical();
    let src = crate::limiter::source_key(ip);
    let (resp, through) = match tokio::time::timeout(PREAUTH_TIMEOUT, authenticate(&app, &mut tls, &src)).await {
        Ok(Ok(asked)) => {
            let name = asked.p.device.clone();
            match tokio::time::timeout(ANSWER_TIMEOUT, answer(&app, ip, &src, asked)).await {
                Ok(a) => a,
                Err(_) => (reject(&src, &name, "the server took too long; try again"), None),
            }
        }
        Ok(Err(refusal)) => (refusal, None),
        Err(_) => (deny(&app, &src, "", "timed out"), None),
    };
    let sent = tokio::time::timeout(Duration::from_secs(5), wire::write_frame(&mut tls, &resp)).await;
    if let (Some((target, hold)), Ok(Ok(()))) = (through, sent) {
        return Some(Splice { client: tls, target, hold });
    }
    let _ = tls.shutdown().await;
    None
}

/// A Remote Desktop connection to carry: to where, and its hold on the session.
type Through = Option<(TcpStream, Hold)>;

/// Counts a failure against the source and returns a generic refusal.
fn deny(app: &App, src: &str, device: &str, reason: &str) -> Response {
    let ban = app.limiter.fail(src);
    let device: String = device.chars().take(40).collect();
    crate::logln!("DENY src={src} device={device:?} reason={reason:?} ban={}s", ban.as_secs());
    Response::error("denied")
}

/// Refuses a proven device without counting a failure, with a useful message.
fn reject(src: &str, device: &str, reason: &str) -> Response {
    crate::logln!("REJECT src={src} device={device:?} reason={reason:?}");
    Response::error(reason)
}

/// A request that provably came from the holder of a key.
struct Asked {
    st: State,
    p: Payload,
    /// For [`OP_JOIN`] only: the new computer's key, known to nobody yet.
    joining: Option<VerifyingKey>,
}

/// Proves who we are, reads one request and checks who sent it. An `Err` is
/// the refusal to send.
#[allow(clippy::result_large_err)] // one per connection
async fn authenticate(app: &App, tls: &mut TlsStream<TcpStream>, src: &str) -> Result<Asked, Response> {
    let conn = tls.get_ref().1;
    if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(deny(app, src, "", "TLS 1.3 required"));
    }
    let binding =
        conn.export_keying_material([0u8; wire::EKM_LEN], wire::EKM_LABEL, None).map_err(|e| deny(app, src, "", &format!("keying material: {e}")))?;
    // Prove who we are before the client says anything. The signature covers
    // this connection's keying material, so it can't be replayed or relayed.
    if wire::write_frame(tls, &wire::server_hello(&app.identity.server, &binding)).await.is_err() {
        return Err(Response::error("denied"));
    }
    let req: Request = wire::read_frame(tls).await.map_err(|_| deny(app, src, "", "bad frame"))?;
    let st = app.state().await.map_err(|e| {
        crate::logln!("ERROR state: {e}");
        Response::error("denied")
    })?;
    // A computer that wants to join brings its key; every other one is known.
    let joining = match &req.key {
        Some(k) => Some(wire::parse_public_key(k).map_err(|e| deny(app, src, &req.device, &e))?),
        None => None,
    };
    let key = match (&joining, st.device(&req.device)) {
        (Some(k), _) => *k,
        (None, Some(d)) => wire::parse_public_key(&d.public_key).map_err(|_| deny(app, src, &d.name, "stored public key is invalid"))?,
        (None, None) => return Err(deny(app, src, &req.device, "unknown device")),
    };
    let p = wire::verify(&key, &binding, &req).map_err(|e| deny(app, src, &req.device, &e.to_string()))?;
    // A key someone brought along is good for joining and nothing else.
    if joining.is_some() != (p.op == OP_JOIN) {
        return Err(deny(app, src, &req.device, "unknown device"));
    }
    if (now() as u64).abs_diff(p.ts as u64) > MAX_CLOCK_SKEW {
        // The signature is good: this is the enrolled computer with a wrong
        // clock, not an attack (the channel binding already stops replays).
        // Say so, and don't count it towards a ban that would lock it out
        // for longer after the clock is fixed.
        let off = p.ts - now();
        let how = if off > 0 { "ahead of" } else { "behind" };
        return Err(reject(
            src,
            &p.device,
            &format!(
                "this computer's clock is {} {how} the server's: set the time automatically on this computer and try again",
                crate::clock::span(off.abs())
            ),
        ));
    }
    Ok(Asked { st, p, joining })
}

/// The request provably comes from an enrolled device from here on (or,
/// joining, from the key it brought).
async fn answer(app: &App, ip: IpAddr, src: &str, asked: Asked) -> (Response, Through) {
    let Asked { st, p, joining } = asked;
    if let Some(key) = joining {
        return (join(app, src, key, p).await, None);
    }
    let Some(dev) = st.device(&p.device) else { return (deny(app, src, &p.device, "unknown device"), None) };
    let name = dev.name.clone();
    if p.op == OP_TUNNEL {
        return match through(app, &st, dev, &p).await {
            Ok(t) => (Response { ok: true, ..Default::default() }, Some(t)),
            Err(e) if e == wire::CLOSED => (Response::error(e), None),
            Err(e) => (reject(src, &name, &e), None),
        };
    }
    let signs_in = matches!(p.op.as_str(), OP_TOTP | OP_OIDC_BEGIN | OP_OIDC | OP_OPEN);
    if signs_in && st.user(&dev.user).is_some_and(|u| st.computers_for(u).is_empty()) {
        return (reject(src, &name, "this user hasn't been given any computer to use"), None);
    }
    if let Some(why) = needs_gateway(app, &st, dev, &p) {
        return (Response::error(format!("{}{why}", wire::TUNNEL_ONLY)), None);
    }
    let resp = match p.op.as_str() {
        OP_TOTP => {
            let proof = Proof::Code(p.totp.clone());
            sign_in(app, ip, src, p, proof).await
        }
        OP_OIDC_BEGIN => oidc_begin(app, src, &st, dev, &p).await,
        OP_OIDC => oidc_finish(app, ip, src, &st, p).await,
        OP_INFO => match st.access(&dev.user, now()) {
            Ok(_) => Response { ok: true, ..about(&st, &dev.user) },
            Err(e) => reject(src, &name, &e),
        },
        OP_REVOKE if !p.session.is_empty() => {
            app.grants.end_session(&p.session, &format!("device {name}"), "closed by the computer").await;
            Response { ok: true, ..Default::default() }
        }
        OP_REVOKE => {
            app.grants.revoke(ip, &format!("locked by device {name}")).await;
            Response { ok: true, ip: Some(ip.to_string()), ..Default::default() }
        }
        OP_LINK => link(app, ip, src, name, p.link).await,
        OP_FOLLOW | OP_OPEN => remembered(app, ip, src, &st, dev, &p).await,
        _ => deny(app, src, &name, "unknown op"),
    };
    (resp, None)
}

/// Why a sign-in has to go through this server, if it does and didn't ask
/// to. Said before a code is used, so the app can ask again right away.
fn needs_gateway(app: &App, st: &State, dev: &Device, p: &Payload) -> Option<&'static str> {
    if p.tunnel || !matches!(p.op.as_str(), OP_TOTP | OP_OIDC | OP_OPEN) {
        return None;
    }
    if app.cfg.tunnel_only {
        return Some("this server doesn't open its firewall");
    }
    (!st.user(&dev.user)?.may_reach(THIS_PC)).then_some("your computers are behind this server")
}

/// What the app shows about whose computer it is and what they may do.
fn about(st: &State, user: &str) -> Response {
    let Some(u) = st.user(user) else { return Response::default() };
    let totp = u.totp.is_some().then(|| Method { id: "totp".into(), name: "6-digit code".into() });
    let theirs = |p: &&crate::oidc::Provider| u.logins.iter().any(|l| l.provider == p.id);
    let services = st.providers.iter().filter(theirs).map(|p| Method { id: p.id.clone(), name: p.name.clone() });
    Response {
        user: Some(u.name.clone()),
        windows_account: u.windows_account.clone(),
        methods: totp.into_iter().chain(services).collect(),
        computers: st.computers_for(u),
        ..Default::default()
    }
}

/// A new computer enrolls itself with an invite.
async fn join(app: &App, src: &str, key: VerifyingKey, p: Payload) -> Response {
    if !app.cfg.desktop_login {
        return reject(src, &p.device, "desktop sign-in is disabled on this server");
    }
    const BAD_INVITE: &str = "bad invite";
    let server = app.identity.fingerprint();
    let (name, encoded) = (p.device.clone(), wire::encode_public_key(&key));
    // An error writes nothing, so the invite isn't used up by it.
    let joined = app
        .update_state(move |st| {
            let t = now();
            let user = st.take_invite(&p.invite, t).ok_or(BAD_INVITE)?;
            st.access(&user, t)?;
            if !valid_name(&p.device) {
                return Err("name this computer with 1-32 letters, digits, dots, dashes or underscores".into());
            }
            if st.device(&p.device).is_some() {
                return Err(format!("a computer named {:?} is already enrolled; give this one another name", p.device));
            }
            if let Some(d) = st.devices.iter().find(|d| d.public_key == encoded) {
                return Err(format!("this computer is already enrolled, as {:?}", d.name));
            }
            st.devices.push(Device::new(&p.device, &user, encoded, t));
            let u = st.user_mut(&user).ok_or("no such user")?;
            // Someone with no way to sign in yet gets codes now.
            let otpauth = (u.totp.is_none() && u.logins.is_empty()).then(|| {
                let secret = rdpgate_core::totp::new_secret();
                let uri = rdpgate_core::totp::uri("RDP Gate", &crate::admin::totp_account(&u.name, &server), &secret);
                u.totp = Some(TotpState { secret, last_step: 0 });
                uri
            });
            Ok(Response { ok: true, otpauth, ..about(st, &user) })
        })
        .await;
    match joined {
        Ok(r) => {
            app.limiter.reset(src);
            crate::logln!("JOIN device={name:?} user={:?} src={src}", r.user.as_deref().unwrap_or("?"));
            r
        }
        Err(e) if e == BAD_INVITE => {
            let r = deny(app, src, &name, "unknown, used or expired invite");
            Response { error: Some("this invite was already used or has expired; ask for a new one".into()), ..r }
        }
        Err(e) => reject(src, &name, &e),
    }
}

/// Starts signing in with Google, Microsoft or another service.
async fn oidc_begin(app: &App, src: &str, st: &State, dev: &Device, p: &Payload) -> Response {
    let name = dev.name.as_str();
    if !app.cfg.desktop_login {
        return reject(src, name, "desktop sign-in is disabled on this server");
    }
    if let Err(e) = st.access(&dev.user, now()) {
        return reject(src, name, &e);
    }
    let Some(provider) = st.provider(&p.provider).cloned() else {
        return reject(src, name, "that way to sign in was removed from the server");
    };
    let mut logins = st.user(&dev.user).into_iter().flat_map(|u| &u.logins).filter(|l| l.provider == provider.id);
    let (first, more) = (logins.next().map(|l| l.email.clone()), logins.next().is_some());
    if first.is_none() {
        return reject(src, name, &format!("no {} account is set up for this user on the server", provider.name));
    }
    let hint = first.filter(|_| !more);
    let (oidc, by, label) = (app.oidc.clone(), format!("device {name}"), provider.name.clone());
    let begun = tokio::task::spawn_blocking(move || oidc.begin(&provider, &by, wire::OAUTH_REDIRECT, hint.as_deref()));
    match begun.await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok((url, ticket)) => {
            let id = rdpgate_core::random_token::<24>();
            app.oidc_logins.put(id.clone(), ticket, crate::oidc::LOGIN_SECS, src);
            Response { ok: true, auth_url: Some(url), login: Some(id), ..Default::default() }
        }
        Err(e) => {
            crate::logln!("ERROR sign-in with {label}: {e}");
            reject(src, name, &format!("the server couldn't start signing in with {label}: {e}"))
        }
    }
}

/// Finishes it: the service says whose account it is, and it has to be this
/// computer's user.
async fn oidc_finish(app: &App, ip: IpAddr, src: &str, st: &State, p: Payload) -> Response {
    let by = format!("device {}", p.device);
    let ticket = app.oidc_logins.take(&p.login).filter(|t| t.matches(&by, &p.state));
    let Some(ticket) = ticket else {
        return reject(src, &p.device, "this sign-in expired or was already used; start again");
    };
    let Some(provider) = st.provider(&ticket.provider).cloned() else {
        return reject(src, &p.device, "that way to sign in was removed from the server");
    };
    let (oidc, code, label) = (app.oidc.clone(), p.code.clone(), provider.name.clone());
    match tokio::task::spawn_blocking(move || oidc.finish(&provider, &ticket, &code).map(|a| (provider.id, a))).await {
        Ok(Ok((id, account))) => {
            let proof = Proof::Account(id, account);
            sign_in(app, ip, src, p, proof).await
        }
        Ok(Err(e)) => {
            crate::logln!("ERROR sign-in with {label}: {e}");
            reject(src, &p.device, &format!("signing in with {label} failed: {e}"))
        }
        Err(_) => Response::error("server error"),
    }
}

/// A Remote Desktop connection for a session that is open.
async fn through(app: &App, st: &State, dev: &Device, p: &Payload) -> Result<(TcpStream, Hold), String> {
    // Asked afresh for every connection, not only at sign-in.
    st.access(&dev.user, now())?;
    let computer = if p.computer.is_empty() { THIS_PC } else { p.computer.as_str() };
    if !st.user(&dev.user).is_some_and(|u| u.may_reach(computer)) {
        return Err(format!("this user may not use {computer:?}"));
    }
    let hold = app.grants.hold_session(&p.session, &format!("device {}", dev.name)).await?;
    Ok((crate::tunnel::connect(computer, &st.computers, app.cfg.rdp_port).await?, hold))
}

/// What someone signs in with, besides their computer's key.
enum Proof {
    Code(String),
    /// The provider's id, and the account it vouched for.
    Account(String, Account),
}

enum Check {
    /// `remembered`: auto mode is on and this computer is remembered now.
    Ok { remembered: bool, access: Access, about: Box<Response> },
    BadCode,
    Locked,
    Gone,
    NoTotp,
    Refused(String),
}

async fn sign_in(app: &App, ip: IpAddr, src: &str, p: Payload, proof: Proof) -> Response {
    let Payload { device, hw, keep, tunnel, .. } = p;
    if !app.cfg.desktop_login {
        return reject(src, &device, "desktop sign-in is disabled on this server");
    }
    let t = now();
    let dev = device.clone();
    // A computer that says what hardware it is gets remembered in auto mode,
    // or when it asked to stay signed in and this server allows that.
    let token = (!hw.is_empty() && hw.len() <= 128).then(rdpgate_core::random_token::<32>);
    let remember = token.clone();
    // One locked read-modify-write: the device must still exist, must not be
    // locked, and the code must be new. Wrong codes are counted per device.
    let checked = app
        .update_state(move |st| {
            let keep = keep && st.keep_signed_in;
            let Some(d) = st.device(&dev) else { return Ok(Check::Gone) };
            let user = d.user.clone();
            if d.failed_codes >= MAX_FAILED_CODES {
                return Ok(Check::Locked);
            }
            // Before the code is used: outside their hours, it stays good.
            let access = match st.access(&user, t) {
                Ok(a) => a,
                Err(e) => return Ok(Check::Refused(e)),
            };
            let ok = match &proof {
                Proof::Code(code) => {
                    let Some(totp) = st.user_mut(&user).and_then(|u: &mut User| u.totp.as_mut()) else { return Ok(Check::NoTotp) };
                    let step = rdpgate_core::totp::validate(&totp.secret, code, t as u64, totp.last_step);
                    totp.last_step = step.unwrap_or(totp.last_step);
                    step.is_some()
                }
                Proof::Account(provider, account) => match st.claim_login(provider, account, Some(&user)) {
                    Ok(_) => true,
                    Err(e) => return Ok(Check::Refused(e)),
                },
            };
            let about = Box::new(about(st, &user));
            let Some(d) = st.devices.iter_mut().find(|d| d.name == dev) else { return Ok(Check::Gone) };
            if !ok {
                d.failed_codes += 1;
                return Ok(if d.failed_codes >= MAX_FAILED_CODES { Check::Locked } else { Check::BadCode });
            }
            d.failed_codes = 0;
            d.last_auth = Some(t);
            // Signing in without asking to stay signed in forgets whatever
            // this computer was remembered with before.
            d.trust = remember.filter(|_| d.auto || keep).map(|token| Trust { token_hash: token_hash(&token), hw, since: t });
            Ok(Check::Ok { remembered: d.trust.is_some(), access, about })
        })
        .await;
    let (remembered, access, about) = match checked {
        Ok(Check::Ok { remembered, access, about }) => (remembered, access, *about),
        Ok(Check::Refused(why)) => return reject(src, &device, &why),
        Ok(Check::BadCode) => {
            let r = deny(app, src, &device, "wrong or already-used code");
            return Response { error: Some("wrong or already-used code".into()), ..r };
        }
        Ok(Check::Locked) => {
            crate::logln!("LOCKED device={device:?} after {MAX_FAILED_CODES} wrong codes");
            return reject(
                src,
                &device,
                &format!("this computer is locked after too many wrong codes; on the server run: rdpgate-server device-unlock {device}"),
            );
        }
        Ok(Check::Gone) => return deny(app, src, &device, "device was removed"),
        Ok(Check::NoTotp) => {
            return reject(src, &device, "6-digit codes are not set up for this user on the server yet (run: rdpgate-server totp-setup)");
        }
        Err(e) => {
            crate::logln!("ERROR state: {e}");
            return Response::error("server error");
        }
    };
    match open(app, ip, src, &device, access, tunnel, remembered, about).await {
        Ok(r) if remembered => {
            crate::logln!("REMEMBER device={device:?}: it opens access without a passphrase or code until its hardware changes");
            Response { auto: token, ..r }
        }
        Ok(r) | Err(r) => r,
    }
}

/// Opens access for a computer that signed in: its address in the firewall,
/// or a session through this server. `about` is what else to answer.
#[allow(clippy::too_many_arguments, clippy::result_large_err)]
async fn open(
    app: &App,
    ip: IpAddr,
    src: &str,
    device: &str,
    access: Access,
    tunnel: bool,
    follow: bool,
    about: Response,
) -> Result<Response, Response> {
    let who = format!("device {device}");
    if tunnel {
        let (session, g) = app.grants.open_session(ip, who, access).await.map_err(|e| reject(src, device, &e))?;
        app.limiter.reset(src);
        return Ok(Response {
            ok: true,
            ip: Some(ip.to_string()),
            expires: Some(g.expires),
            hard_expires: Some(g.hard_expires),
            session: Some(session),
            rdp_cert_sha256: app.rdp_cert().await.map(|c| c.sha256.clone()),
            ..about
        });
    }
    match app.grants.allow(ip, who, access).await {
        Ok(g) => {
            app.limiter.reset(src);
            if follow {
                app.grants.start_auto(&g).await;
            }
            Ok(opened(app, ip, g, about).await)
        }
        Err(e) => {
            crate::logln!("ERROR grant {ip}: {e}");
            Err(reject(src, device, &format!("could not open the firewall: {e}")))
        }
    }
}

/// The answer to a sign-in that opened `g` for `ip`.
async fn opened(app: &App, ip: IpAddr, g: Grant, about: Response) -> Response {
    Response {
        ok: true,
        ip: Some(ip.to_string()),
        expires: Some(g.expires),
        hard_expires: Some(g.hard_expires),
        rdp_port: Some(app.cfg.rdp_port_for(ip)),
        rdp_cert_sha256: app.rdp_cert().await.map(|c| c.sha256),
        link: g.link.map(|(token, _)| token),
        ..about
    }
}

/// A remembered computer (auto mode, or kept signed in) opens access
/// ([`OP_OPEN`]) or moves it to its new address ([`OP_FOLLOW`]) with no
/// passphrase or code. The device signature proves which computer it is, the
/// token its sign-in with a code, and the hardware digest that it is still
/// the same machine.
async fn remembered(app: &App, ip: IpAddr, src: &str, st: &State, dev: &Device, p: &Payload) -> Response {
    let name = dev.name.as_str();
    let forgotten = |why: &str| reject(src, name, &format!("{}{why}", wire::NOT_REMEMBERED));
    if !app.cfg.desktop_login {
        return reject(src, name, "desktop sign-in is disabled on this server");
    }
    if !st.may_remember(dev) {
        return forgotten("auto mode and staying signed in are off for this computer on the server");
    }
    if dev.failed_codes >= MAX_FAILED_CODES {
        return forgotten("this computer is locked after too many wrong codes");
    }
    let Some(trust) = &dev.trust else { return forgotten("this computer isn't remembered yet") };
    if !trust.token_ok(&p.auto) {
        return forgotten("this computer signed in with a code again since");
    }
    if !trust.hw_ok(&p.hw) {
        let n = name.to_string();
        let _ = app
            .update_state(move |st| {
                if let Some(d) = st.devices.iter_mut().find(|d| d.name == n) {
                    d.trust = None;
                }
                Ok(())
            })
            .await;
        crate::logln!("FORGET device={name:?}: its hardware changed; it signs in with passphrase and code again");
        return forgotten("this computer's hardware changed");
    }
    // It stays remembered: this may be only until their hours start.
    let access = match st.access(&dev.user, now()) {
        Ok(a) => a,
        Err(e) => return reject(src, name, &e),
    };
    if p.op == OP_FOLLOW {
        return match app.grants.follow(ip, &format!("device {name}")).await {
            // Asked every few seconds: keep it cheap and quiet.
            Ok((g, Renewed::Same)) => Response {
                ok: true,
                ip: Some(ip.to_string()),
                expires: Some(g.expires),
                hard_expires: Some(g.hard_expires),
                rdp_port: Some(app.cfg.rdp_port_for(ip)),
                ..Default::default()
            },
            Ok((g, Renewed::Moved)) => opened(app, ip, g, Response::default()).await,
            Err(e) if e == wire::CLOSED => Response::error(e),
            Err(e) => reject(src, name, &e),
        };
    }
    match open(app, ip, src, name, access, p.tunnel, true, about(st, &dev.user)).await {
        Ok(r) => {
            let (n, t) = (name.to_string(), now());
            let _ = app
                .update_state(move |st| {
                    if let Some(d) = st.devices.iter_mut().find(|d| d.name == n) {
                        d.last_auth = Some(t);
                    }
                    Ok(())
                })
                .await;
            crate::logln!("REMEMBERED device={name:?} opened access without a code");
            r
        }
        Err(r) => r,
    }
}

/// A device that just signed in over IPv6 opens its IPv4 address too (or the
/// other way round). The device signature proves who it is; the one-time
/// token from that sign-in stands in for the code it already gave.
async fn link(app: &App, ip: IpAddr, src: &str, device: String, token: String) -> Response {
    if !app.cfg.desktop_login {
        return reject(src, &device, "desktop sign-in is disabled on this server");
    }
    match app.grants.link(&token, ip, &format!("device {device}")).await {
        Ok(g) => Response {
            ok: true,
            ip: Some(ip.to_string()),
            expires: Some(g.expires),
            rdp_port: Some(app.cfg.rdp_port_for(ip)),
            ..Default::default()
        },
        Err(e) => {
            crate::logln!("REJECT src={src} device={device:?} reason={:?}", format!("link: {e}"));
            Response::error("could not open this address too")
        }
    }
}
