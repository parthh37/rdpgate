//! End-to-end: real servers on 127.0.0.1 with dry-run firewalls, fake RDP
//! listeners, and the real client library signing in over TLS 1.3.

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rdpgate_client::{self as client, ClientConfig, RdpCheck};
use rdpgate_core::totp;
use rdpgate_server::app::{self, App};
use rdpgate_server::config::Config;
use rdpgate_server::firewall::DryRun;
use rdpgate_server::identity::Identity;
use rdpgate_server::state::{Device, Store, TotpState, now};
use rdpgate_server::{accounts, admin};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HOST: &str = "gate.test";

struct Harness {
    dir: PathBuf,
    addr: SocketAddr,
    fw: Arc<DryRun>,
    secret: Vec<u8>,
    ca: PathBuf,
    card: String,
    rdp_sha256: String,
    app: Arc<App>,
    _stop: tokio::sync::watch::Sender<bool>,
}

fn write_web_certs(dir: &std::path::Path) -> (PathBuf, PathBuf, PathBuf) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "rdpgate test CA");
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![HOST.to_string()]).unwrap().signed_by(&leaf_key, &ca).unwrap();
    let (ca_p, cert_p, key_p) = (dir.join("ca.pem"), dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&ca_p, ca.pem()).unwrap();
    std::fs::write(&cert_p, leaf.pem()).unwrap();
    std::fs::write(&key_p, leaf_key.serialize_pem()).unwrap();
    (ca_p, cert_p, key_p)
}

/// A minimal stand-in for Windows' RDP listener: answers the X.224 request
/// selecting TLS, then completes a TLS handshake with its own certificate.
/// Like Windows', it also answers on 127.0.0.1, where the server reads it.
async fn fake_rdp(ip: &str) -> (SocketAddr, String) {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["rdp.test".to_string()]).unwrap().self_signed(&key).unwrap();
    let sha = hex::encode(Sha256::digest(cert.der()));
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let ln = tokio::net::TcpListener::bind(format!("{ip}:0")).await.unwrap();
    let addr = ln.local_addr().unwrap();
    let mut listeners = vec![ln];
    if addr.is_ipv6() {
        listeners.push(tokio::net::TcpListener::bind(("127.0.0.1", addr.port())).await.unwrap());
    }
    for ln in listeners {
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = ln.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut req = [0u8; 19];
                    if tcp.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let confirm = [
                        0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, //
                        0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00,
                    ];
                    let _ = tcp.write_all(&confirm).await;
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });
    }
    (addr, sha)
}

async fn start() -> Harness {
    start_at("127.0.0.1").await.expect("127.0.0.1 is always there")
}

/// A server listening on `ip` only, or None when this machine can't (no IPv6).
async fn start_at(ip: &str) -> Option<Harness> {
    let ln = tokio::net::TcpListener::bind(format!("{ip}:0")).await.ok()?;
    start_with(ip, vec![ln]).await
}

/// A server on both [::1] and 127.0.0.1 (same port), like a dual-stack PC.
async fn start_dual_stack() -> Option<Harness> {
    let v6 = tokio::net::TcpListener::bind("[::1]:0").await.ok()?;
    let v4 = tokio::net::TcpListener::bind(("127.0.0.1", v6.local_addr().unwrap().port())).await.ok()?;
    start_with("[::1]", vec![v6, v4]).await
}

async fn start_with(ip: &str, listeners: Vec<tokio::net::TcpListener>) -> Option<Harness> {
    start_configured(ip, listeners, |_| {}).await
}

/// A server whose settings `change` has been over.
async fn start_changed(change: impl FnOnce(&mut Config)) -> Harness {
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    start_configured("127.0.0.1", vec![ln], change).await.unwrap()
}

async fn start_configured(ip: &str, listeners: Vec<tokio::net::TcpListener>, change: impl FnOnce(&mut Config)) -> Option<Harness> {
    let ln = &listeners[0];
    rdpgate_server::install_crypto();
    let dir = std::env::temp_dir().join(format!("rdpgate-e2e-{}", rdpgate_core::random_token::<6>()));
    std::fs::create_dir_all(&dir).unwrap();
    let (ca, cert, key) = write_web_certs(&dir);
    let (rdp_addr, rdp_sha256) = fake_rdp(ip).await;

    let mut cfg = Config::new(Some(HOST));
    cfg.web_login = true;
    cfg.tls.cert_file = Some(cert);
    cfg.tls.key_file = Some(key);
    cfg.firewall = "dry-run".into();
    cfg.rdp_port = rdp_addr.port();
    cfg.rdp_public_port = rdp_addr.port();
    cfg.allow_private_sources = true; // everything here comes from 127.0.0.1
    cfg.data_dir = dir.clone();
    change(&mut cfg);
    cfg.save(&dir).unwrap();

    let store = Store::new(&dir);
    store.init("owner").unwrap();
    let secret = totp::new_secret();
    let s2 = secret.clone();
    store
        .update(|st| {
            st.users[0].totp = Some(TotpState { secret: s2, last_step: 0 });
            Ok(())
        })
        .unwrap();

    let fw = Arc::new(DryRun::default());
    let card = Identity::load_or_create(&dir).unwrap().card(&cfg).encode();
    let app = App::new(cfg, fw.clone()).unwrap();
    let addr = ln.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    let served = app.clone();
    tokio::spawn(async move { app::serve(served, listeners, &mut rx).await });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    Some(Harness { dir, addr, fw, secret, ca, card, rdp_sha256, app, _stop: tx })
}

struct TestDevice {
    dir: PathBuf,
    cfg: ClientConfig,
    key: ed25519_dalek::SigningKey,
}

fn enroll(server_dir: &std::path::Path, name: &str, public_key: String) {
    Store::new(server_dir)
        .update(|st| {
            st.devices.retain(|d| d.name != name);
            st.devices.push(Device::new(name, "owner", public_key, now()));
            Ok(())
        })
        .unwrap();
}

impl Harness {
    /// A client folder with its own device key and this server's card.
    /// Enrolls the device on the server if asked.
    fn device(&self, name: &str, enrolled: bool) -> TestDevice {
        let cdir = self.dir.join(format!("client-{name}-{}", rdpgate_core::random_token::<4>()));
        let id = client::create_device(&cdir, name, None, "test passphrase 123", false).unwrap();
        client::set_card(&cdir, &self.card).unwrap();
        if enrolled {
            enroll(&self.dir, name, id.public_key);
        }
        let mut cfg = client::load_config(&cdir).unwrap();
        cfg.connect_override = Some(self.addr);
        TestDevice { key: client::unlock(&cdir, "test passphrase 123").unwrap(), dir: cdir, cfg }
    }

    fn code(&self) -> String {
        totp::code(&self.secret, totp::step(now() as u64), 6)
    }

    fn allowed(&self) -> Vec<IpAddr> {
        self.fw.allowed.lock().unwrap().iter().copied().collect()
    }

    /// One raw HTTP/1.1 request to the portal; returns (status, body).
    async fn http(&self, method: &str, path: &str, host: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
        let (status, _, body) = self.http_full(method, path, host, headers, body).await;
        (status, body)
    }

    /// The same with the response's headers.
    async fn http_full(&self, method: &str, path: &str, host: &str, headers: &[(&str, &str)], body: &str) -> (u16, String, String) {
        let mut roots = rustls::RootCertStore::empty();
        use rustls_pki_types::pem::PemObject;
        for c in rustls_pki_types::CertificateDer::pem_file_iter(&self.ca).unwrap() {
            roots.add(c.unwrap()).unwrap();
        }
        let mut cc = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        cc.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cc))
            .connect(rustls_pki_types::ServerName::try_from(HOST).unwrap(), tcp)
            .await
            .unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out).await;
        let text = String::from_utf8_lossy(&out).to_string();
        let status = text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        (status, head.to_string(), body.to_string())
    }
}

fn header(head: &str, name: &str) -> String {
    let line = head.lines().find(|l| l.to_ascii_lowercase().starts_with(&format!("{name}:")));
    line.and_then(|l| l.split_once(':')).map(|(_, v)| v.trim().to_string()).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn desktop_sign_in_verifies_rdp_and_lock_closes_the_firewall() {
    let h = start().await;
    let d = h.device("mac", true);

    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    assert_eq!(grant.ip, "127.0.0.1");
    assert_eq!(h.allowed(), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(grant.rdp_cert_sha256.as_deref(), Some(h.rdp_sha256.as_str()), "server vouches for its RDP cert");
    assert_eq!(client::verify_rdp(&grant).await.unwrap(), RdpCheck::Verified);
    assert_eq!(client::load_config(&d.dir).unwrap().last_known, Some(h.addr), "remembers where the server proved itself");

    let rdp = client::write_rdp_file(&d.dir, &d.cfg, &grant).unwrap();
    assert!(std::fs::read_to_string(rdp).unwrap().contains(&format!("full address:s:{}", grant.rdp_target())));

    // The same code cannot be used twice.
    let err = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.unwrap_err();
    assert!(err.contains("already-used"), "{err}");

    client::lock(&d.dir, &d.cfg, &d.key).await.expect("lock succeeds");
    assert!(h.allowed().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn impostor_server_is_refused_before_anything_is_sent() {
    let real = start().await;
    let impostor = start().await; // a different server identity
    let d = real.device("mac", true);
    // Worst case: the same device key is enrolled on the impostor too.
    enroll(&impostor.dir, "mac", client::identity(&d.dir).unwrap().public_key);

    let mut cfg = d.cfg.clone();
    cfg.connect_override = Some(impostor.addr); // e.g. a DNS hijack or a stale IP
    cfg.last_known = None;
    let err = client::sign_in(&d.dir, &cfg, &d.key, &impostor.code()).await.unwrap_err();
    assert!(err.contains("NOT your server"), "{err}");
    assert!(impostor.allowed().is_empty());
    let st = Store::new(&impostor.dir).load().unwrap();
    assert_eq!(st.owner().totp.as_ref().unwrap().last_step, 0, "the impostor never received a code");
}

#[tokio::test(flavor = "multi_thread")]
async fn intercepted_rdp_endpoint_is_refused() {
    let h = start().await;
    let d = h.device("mac", true);
    let mut grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.unwrap();
    // Someone else's RDP listener answers on the RDP port.
    let (mitm, _) = fake_rdp("127.0.0.1").await;
    grant.rdp_port = mitm.port();
    let err = client::verify_rdp(&grant).await.unwrap_err();
    assert!(err.contains("STOP"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_and_impostor_devices_are_denied() {
    let h = start().await;

    let stranger = h.device("stranger", false);
    let err = client::sign_in(&stranger.dir, &stranger.cfg, &stranger.key, &h.code()).await.unwrap_err();
    assert!(err.contains("refused"), "{err}");

    // Enroll "mac", then try to sign in as "mac" with a different key.
    let mac = h.device("mac", true);
    let other = h.device("other", false);
    let err = client::sign_in(&mac.dir, &mac.cfg, &other.key, &h.code()).await.unwrap_err();
    assert!(err.contains("refused"), "{err}");

    let err = client::sign_in(&mac.dir, &mac.cfg, &mac.key, "000000").await.unwrap_err();
    assert!(err.to_lowercase().contains("wrong"), "{err}");

    assert!(h.allowed().is_empty(), "nothing may be opened by failed attempts");
}

#[tokio::test(flavor = "multi_thread")]
async fn too_many_wrong_codes_lock_the_device() {
    let h = start().await;
    let mac = h.device("mac", true);
    let mut locked = false;
    for _ in 0..12 {
        // Pretend each guess comes from a different address, as a botnet's
        // would: the per-IP limiter can't help, the per-device lock must.
        h.app.limiter.reset("127.0.0.1");
        let err = client::sign_in(&mac.dir, &mac.cfg, &mac.key, "000000").await.unwrap_err();
        if err.contains("locked") {
            locked = true;
            break;
        }
    }
    assert!(locked, "device never locked");
    // Even the right code is refused until an administrator unlocks it.
    h.app.limiter.reset("127.0.0.1");
    let err = client::sign_in(&mac.dir, &mac.cfg, &mac.key, &h.code()).await.unwrap_err();
    assert!(err.contains("locked"), "{err}");
    assert!(h.allowed().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn repeated_failures_silence_the_source() {
    let h = start().await;
    let stranger = h.device("stranger", false);
    let mut silenced = false;
    for _ in 0..30 {
        match client::sign_in(&stranger.dir, &stranger.cfg, &stranger.key, &h.code()).await {
            Err(e) if e.contains("refused") => continue,
            Err(_) => {
                silenced = true; // dropped before TLS: no reply at all
                break;
            }
            Ok(_) => panic!("stranger signed in"),
        }
    }
    assert!(silenced, "the limiter never kicked in");
}

#[tokio::test(flavor = "multi_thread")]
async fn web_portal_guards() {
    let h = start().await;
    let portal = Config::load(&h.dir).unwrap().portal_path;
    let origin = format!("https://{HOST}:{}", rdpgate_server::config::DEFAULT_PORT);
    let json = [("Content-Type", "application/json"), ("Origin", origin.as_str())];

    let (s, body) = h.http("GET", &portal, HOST, &[], "").await;
    assert_eq!(s, 200);
    assert!(body.contains("Sign in with passkey"));

    // Anything outside the secret portal path, or for another Host, is a 404.
    assert_eq!(h.http("GET", "/", HOST, &[], "").await.0, 404);
    assert_eq!(h.http("GET", &portal, "evil.example", &[], "").await.0, 404);

    // POSTs need our Origin and a JSON content type (CSRF protection).
    assert_eq!(h.http("POST", &format!("{portal}api/login/begin"), HOST, &[], "{}").await.0, 403);

    // No passkeys yet: sign-in explains how to add one.
    let (s, body) = h.http("POST", &format!("{portal}api/login/begin"), HOST, &json, "{}").await;
    assert_eq!(s, 400, "{body}");
    assert!(body.contains("passkey-enroll"));

    // Enrollment needs a valid one-time token.
    let mut with_token = json.to_vec();
    with_token.push(("X-Enroll-Token", "not-a-real-token"));
    let (s, _) = h.http("POST", &format!("{portal}api/enroll/begin"), HOST, &with_token, r#"{"name":"mac"}"#).await;
    assert_eq!(s, 403);
    assert!(h.allowed().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn passkey_enroll_then_browser_sign_in_and_close() {
    use webauthn_authenticator_rs::WebauthnAuthenticator;
    use webauthn_authenticator_rs::softpasskey::SoftPasskey;
    use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse};

    let h = start().await;
    let portal = Config::load(&h.dir).unwrap().portal_path;
    let origin = format!("https://{HOST}:{}", rdpgate_server::config::DEFAULT_PORT);
    let origin_url = url::Url::parse(&origin).unwrap();
    let json = [("Content-Type", "application/json"), ("Origin", origin.as_str())];
    let mut authenticator = SoftPasskey::new(true);

    // 1. One-time enrollment link, as printed by `rdpgate-server passkey-enroll`.
    let token = rdpgate_core::random_token::<24>();
    Store::new(&h.dir)
        .update(|st| {
            st.enroll_tokens.push(rdpgate_server::state::EnrollToken {
                hash: rdpgate_server::state::token_hash(&token),
                expires: now() + 600,
                user: "owner".into(),
            });
            Ok(())
        })
        .unwrap();
    let mut hdr = json.to_vec();
    hdr.push(("X-Enroll-Token", token.as_str()));
    let (s, body) = h.http("POST", &format!("{portal}api/enroll/begin"), HOST, &hdr, r#"{"name":"touchid"}"#).await;
    assert_eq!(s, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["publicKey"]["rp"]["id"], HOST);
    let ccr: CreationChallengeResponse = serde_json::from_value(v).unwrap();
    let reg = authenticator.do_registration(origin_url.clone(), ccr).expect("authenticator registers");
    let (s, body) = h.http("POST", &format!("{portal}api/enroll/finish"), HOST, &hdr, &serde_json::to_string(&reg).unwrap()).await;
    assert_eq!(s, 200, "{body}");
    let st = Store::new(&h.dir).load().unwrap();
    assert_eq!(st.passkeys.len(), 1);
    assert!(st.enroll_tokens.is_empty(), "the link must be single use");
    let (s, _) = h.http("POST", &format!("{portal}api/enroll/begin"), HOST, &hdr, r#"{"name":"again"}"#).await;
    assert_eq!(s, 403, "a used enrollment link must not work twice");

    // 2. Browser sign-in opens the firewall for the browser's address.
    let (s, body) = h.http("POST", &format!("{portal}api/login/begin"), HOST, &json, "{}").await;
    assert_eq!(s, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let login_id = v["login_id"].as_str().unwrap().to_string();
    let rcr: RequestChallengeResponse = serde_json::from_value(v["options"].clone()).unwrap();
    let assertion = authenticator.do_authentication(origin_url, rcr).expect("authenticator signs");
    let assertion = serde_json::to_string(&assertion).unwrap();
    let mut hdr = json.to_vec();
    hdr.push(("X-Login-ID", login_id.as_str()));
    let (s, body) = h.http("POST", &format!("{portal}api/login/finish"), HOST, &hdr, &assertion).await;
    assert_eq!(s, 200, "{body}");
    let g: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(g["ip"], "127.0.0.1");
    assert_eq!(g["rdp_sha256"], rdpgate_core::rdp::pretty(&h.rdp_sha256), "page shows the RDP certificate to compare");
    assert_eq!(h.allowed(), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);

    // 3. The same signed challenge cannot be replayed.
    let (s, _) = h.http("POST", &format!("{portal}api/login/finish"), HOST, &hdr, &assertion).await;
    assert_eq!(s, 403);

    // 4. "Close access now" on the page revokes the grant.
    let revoke = g["revoke_token"].as_str().unwrap();
    let mut hdr = json.to_vec();
    hdr.push(("X-Revoke-Token", revoke));
    let (s, body) = h.http("POST", &format!("{portal}api/revoke"), HOST, &hdr, "{}").await;
    assert_eq!(s, 200, "{body}");
    assert!(h.allowed().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn desktop_sign_in_over_ipv6() {
    let Some(h) = start_at("[::1]").await else {
        eprintln!("skipped: no IPv6 on this machine");
        return;
    };
    let d = h.device("mac6", true);

    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in over IPv6 succeeds");
    assert_eq!(grant.ip, "::1");
    assert_eq!(h.allowed(), vec!["::1".parse::<IpAddr>().unwrap()], "the grant is for the IPv6 address");
    assert_eq!(client::verify_rdp(&grant).await.unwrap(), RdpCheck::Verified, "Remote Desktop checked over IPv6 too");
    let rdp = client::write_rdp_file(&d.dir, &d.cfg, &grant).unwrap();
    let text = std::fs::read_to_string(rdp).unwrap();
    assert!(text.contains(&format!("full address:s:[::1]:{}", grant.rdp_port)), "{text}");

    client::lock(&d.dir, &d.cfg, &d.key).await.expect("lock succeeds");
    assert!(h.allowed().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_in_over_ipv6_opens_ipv4_too_and_lock_closes_both() {
    let Some(h) = start_dual_stack().await else {
        eprintln!("skipped: no IPv6 on this machine");
        return;
    };
    let d = h.device("dual", true);
    // Found by name, like a dual-stack PC with A and AAAA records.
    let mut card = rdpgate_core::beacon::Card::decode(&h.card).unwrap();
    (card.host, card.port) = (Some("localhost".into()), h.addr.port());
    client::set_card(&d.dir, &card.encode()).unwrap();
    let mut cfg = client::load_config(&d.dir).unwrap();
    cfg.connect_override = None;
    if !tokio::net::lookup_host(("localhost", 1)).await.unwrap().any(|a| a.is_ipv4()) {
        eprintln!("skipped: localhost has no IPv4 address here");
        return;
    }

    let grant = client::sign_in(&d.dir, &cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    assert_eq!(grant.ip, "::1 and 127.0.0.1", "IPv6 first, then IPv4 with the link token");
    let mut allowed = h.allowed();
    allowed.sort();
    assert_eq!(allowed, vec!["127.0.0.1".parse::<IpAddr>().unwrap(), "::1".parse().unwrap()]);
    let who: Vec<String> = h.app.grants.list().await.into_iter().map(|g| g.who).collect();
    assert!(who.contains(&"device dual with ::1".to_string()), "{who:?}");
    assert!(grant.hard_expires.is_some_and(|t| t > grant.expires), "the app learns the longest session");

    let cfg = client::load_config(&d.dir).unwrap();
    client::lock(&d.dir, &cfg, &d.key).await.expect("lock succeeds");
    assert!(h.allowed().is_empty(), "locking closes both addresses");
}


/// Turns auto mode on for `name` and gives the client a fixed hardware digest.
fn auto_mode(h: &Harness, d: &mut TestDevice, name: &str, hw: &str) {
    rdpgate_server::admin::set_device_auto(&h.dir, name, true).unwrap();
    keep_signed_in(d, hw);
}

/// Ticks "Keep me signed in" and gives the client a fixed hardware digest.
fn keep_signed_in(d: &mut TestDevice, hw: &str) {
    d.cfg.keep_signed_in = true;
    d.cfg.hw_override = Some(hw.into());
}

/// Lets the current code be used once more, for a second sign-in in one test.
fn reuse_code(h: &Harness) {
    Store::new(&h.dir)
        .update(|st| {
            st.users[0].totp.as_mut().unwrap().last_step = 0;
            Ok(())
        })
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn without_asking_nothing_is_remembered() {
    let h = start().await;
    let mut d = h.device("mac", true);
    d.cfg.hw_override = Some("hw-1".into());
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    assert!(grant.auto.is_none(), "not remembered unless asked to keep signed in");
    assert!(rdpgate_server::admin::devices(&h.dir).unwrap()[0].remembered.is_none());
    assert!(matches!(client::follow(&d.dir, &d.cfg, &d.key, &grant).await, Ok(client::Followed::Ended(_))));
    // A made-up token is refused: the server decides, not the app.
    let err = client::open(&d.dir, &d.cfg, &d.key, "made-up").await.unwrap_err();
    assert!(err.contains("isn't remembered"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn keep_me_signed_in_remembers_the_computer_until_it_signs_in_without() {
    let h = start().await;
    let mut d = h.device("mac", true);
    keep_signed_in(&mut d, "hw-1");
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    let token = grant.auto.clone().expect("kept signed in without auto mode");
    let dev = &rdpgate_server::admin::devices(&h.dir).unwrap()[0];
    assert!(!dev.auto && dev.remembered.is_some());

    // Opens again with no code, and follows its address like auto mode.
    client::lock(&d.dir, &d.cfg, &d.key).await.expect("lock succeeds");
    let again = client::open(&d.dir, &d.cfg, &d.key, &token).await.expect("opens without a code");
    assert!(matches!(client::follow(&d.dir, &d.cfg, &d.key, &again).await, Ok(client::Followed::Same)));

    // Signing in with a code but without ticking it forgets the computer.
    reuse_code(&h);
    d.cfg.keep_signed_in = false;
    let plain = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    assert!(plain.auto.is_none());
    assert!(rdpgate_server::admin::devices(&h.dir).unwrap()[0].remembered.is_none());
    assert!(client::open(&d.dir, &d.cfg, &d.key, &token).await.unwrap_err().contains("isn't remembered"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_can_turn_staying_signed_in_off() {
    let h = start().await;
    let mut d = h.device("mac", true);
    keep_signed_in(&mut d, "hw-1");
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    let token = grant.auto.clone().expect("kept signed in");

    // Turning it off forgets it at once, on the running service.
    rdpgate_server::admin::set_keep_signed_in(&h.dir, false).unwrap();
    assert!(rdpgate_server::admin::devices(&h.dir).unwrap()[0].remembered.is_none());
    let err = client::open(&d.dir, &d.cfg, &d.key, &token).await.unwrap_err();
    assert!(err.contains("staying signed in are off"), "{err}");

    // Asking to stay signed in now gets nothing…
    reuse_code(&h);
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    assert!(grant.auto.is_none(), "the server doesn't allow it");
    // …unless auto mode is on for that computer.
    rdpgate_server::admin::set_device_auto(&h.dir, "mac", true).unwrap();
    reuse_code(&h);
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    assert!(grant.auto.is_some(), "auto mode still remembers");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remembered_computer_connects_without_a_code_until_its_hardware_changes() {
    let h = start().await;
    let mut d = h.device("mac", true);
    auto_mode(&h, &mut d, "mac", "hw-1");
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    let token = grant.auto.clone().expect("the server remembers this computer");
    assert!(rdpgate_server::admin::devices(&h.dir).unwrap()[0].remembered.is_some());

    // Same address: nothing to follow.
    assert!(matches!(client::follow(&d.dir, &d.cfg, &d.key, &grant).await, Ok(client::Followed::Same)));

    // Closing access doesn't forget the computer: it connects again, no code.
    client::lock(&d.dir, &d.cfg, &d.key).await.expect("lock succeeds");
    assert!(h.allowed().is_empty());
    assert!(matches!(client::follow(&d.dir, &d.cfg, &d.key, &grant).await, Ok(client::Followed::Closed)), "following never opens");
    let again = client::open(&d.dir, &d.cfg, &d.key, &token).await.expect("opens without a code");
    assert_eq!(h.allowed(), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(again.rdp_cert_sha256.as_deref(), Some(h.rdp_sha256.as_str()));
    assert_eq!(client::verify_rdp(&again).await.unwrap(), RdpCheck::Verified);

    // Also after the service restarts (grants are in memory, being remembered isn't).
    h.app.grants.shutdown().await;
    let restarted = App::new(Config::load(&h.dir).unwrap(), h.fw.clone()).unwrap();
    assert!(restarted.state().await.unwrap().device("mac").unwrap().trust.is_some());

    // The wrong token, or another computer with the right key, gets nothing.
    let err = client::open(&d.dir, &d.cfg, &d.key, "made-up").await.unwrap_err();
    assert!(err.contains("signed in with a code again"), "{err}");
    let mut moved_disk = d.cfg.clone();
    moved_disk.hw_override = Some("hw-2".into());
    let err = client::open(&d.dir, &moved_disk, &d.key, &token).await.unwrap_err();
    assert!(err.contains("hardware changed") && err.contains("passphrase and code"), "{err}");
    // That forgets it on the server: even the original hardware needs a code now.
    assert!(client::open(&d.dir, &d.cfg, &d.key, &token).await.unwrap_err().contains("isn't remembered"));
}

#[tokio::test(flavor = "multi_thread")]
async fn turning_auto_mode_off_forgets_the_computer() {
    let h = start().await;
    let mut d = h.device("mac", true);
    auto_mode(&h, &mut d, "mac", "hw-1");
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    rdpgate_server::admin::set_device_auto(&h.dir, "mac", false).unwrap();
    let Ok(client::Followed::Ended(e)) = client::follow(&d.dir, &d.cfg, &d.key, &grant).await else { panic!() };
    assert!(e.contains("isn't remembered"), "{e}");
    rdpgate_server::admin::set_device_auto(&h.dir, "mac", true).unwrap();
    let err = client::open(&d.dir, &d.cfg, &d.key, grant.auto.as_deref().unwrap()).await.unwrap_err();
    assert!(err.contains("isn't remembered"), "turned back on, it still needs a code once: {err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_mode_moves_access_when_this_computers_address_changes() {
    let Some(h) = start_dual_stack().await else {
        eprintln!("skipped: no IPv6 on this machine");
        return;
    };
    let mut d = h.device("mac", true);
    auto_mode(&h, &mut d, "mac", "hw-1");
    // Sign in from 127.0.0.1…
    d.cfg.connect_override = Some(SocketAddr::new("127.0.0.1".parse().unwrap(), h.addr.port()));
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    assert_eq!(h.allowed(), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);

    // …then this computer turns up at ::1 instead (as the server sees it).
    let at_v6 = client::Grant { server_addr: h.addr, ..grant.clone() };
    let Ok(client::Followed::Moved(moved)) = client::follow(&d.dir, &d.cfg, &d.key, &at_v6).await else { panic!("should move") };
    assert_eq!(moved.source, Some("::1".parse().unwrap()));
    assert_eq!(h.allowed(), vec!["::1".parse::<IpAddr>().unwrap()], "the old address is closed");
    assert_eq!(moved.hard_expires, grant.hard_expires, "moving doesn't extend the session");
    assert_eq!(moved.auto, grant.auto);
    assert_eq!(client::verify_rdp(&moved).await.unwrap(), RdpCheck::Verified);

    // And from there on it's the same place again.
    assert!(matches!(client::follow(&d.dir, &d.cfg, &d.key, &moved).await, Ok(client::Followed::Same)));
}

// ---- several users -----------------------------------------------------------

/// A client folder that joins with an invite, as the app does.
async fn join(h: &Harness, name: &str, invite: &str) -> Result<(TestDevice, client::Joined), String> {
    let dir = h.dir.join(format!("client-{name}-{}", rdpgate_core::random_token::<4>()));
    client::create_device(&dir, name, None, "test passphrase 123", false).unwrap();
    let key = client::unlock(&dir, "test passphrase 123").unwrap();
    // Tests can't look the server up: the last address it was seen at.
    client::set_card(&dir, &h.card).unwrap();
    let mut cfg = client::load_config(&dir).unwrap();
    cfg.last_known = Some(h.addr);
    client::save_config(&dir, &cfg).unwrap();
    let joined = client::join(&dir, &key, invite).await?;
    let mut cfg = client::load_config(&dir).unwrap();
    cfg.connect_override = Some(h.addr);
    Ok((TestDevice { dir, cfg, key }, joined))
}

/// The code an authenticator app shows for what joining handed out.
fn code_from(otpauth: &str) -> String {
    let url = url::Url::parse(otpauth).unwrap();
    let secret = url.query_pairs().find(|(k, _)| k == "secret").unwrap().1.into_owned();
    let bits: String = secret.bytes().map(|b| format!("{:05b}", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".iter().position(|c| *c == b).unwrap())).collect();
    let bytes: Vec<u8> = bits.as_bytes().as_chunks::<8>().0.iter().map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 2).unwrap()).collect();
    totp::code(&bytes, totp::step(now() as u64), 6)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invited_user_joins_signs_in_and_is_cut_off_when_turned_off() {
    let h = start().await;
    accounts::add_user(&h.dir, "bob").unwrap();
    accounts::set_user_limits(&h.dir, "bob", &accounts::Limits { windows_account: Some(r"PC\bob".into()), max_hours: Some("1".into()), ..Default::default() }).unwrap();
    let (invite, _) = accounts::invite(&h.dir, "bob", 24, false).unwrap();
    let (bob, joined) = join(&h, "bobs-mac", &invite).await.expect("joins");
    assert_eq!((joined.profile.user.as_str(), joined.profile.has_codes()), ("bob", true));
    assert_eq!(client::load_config(&bob.dir).unwrap().rdp_username.as_deref(), Some(r"PC\bob"));

    // An invite works once, and a made-up one never.
    assert!(join(&h, "thief", &invite).await.err().unwrap().contains("already used"));
    assert!(Store::new(&h.dir).load().unwrap().device("thief").is_none());

    // The owner's codes are not Bob's, and Bob's are not the owner's.
    let err = client::sign_in(&bob.dir, &bob.cfg, &bob.key, &h.code()).await.unwrap_err();
    assert!(err.to_lowercase().contains("wrong"), "{err}");
    let code = code_from(joined.otpauth.as_deref().unwrap());
    let grant = client::sign_in(&bob.dir, &bob.cfg, &bob.key, &code).await.expect("Bob signs in with his own code");
    assert_eq!(client::verify_rdp(&grant).await.unwrap(), RdpCheck::Verified);
    assert!(grant.hard_expires.unwrap() <= now() + 3600, "his own longest session");
    assert_eq!(h.app.grants.list().await[0].user, "bob");

    // Turned off: his open access goes, the owner's stays possible.
    accounts::set_user_enabled(&h.dir, "bob", false).unwrap();
    let st = h.app.state().await.unwrap();
    h.app.grants.enforce(|who| st.access_of(who, now())).await;
    assert!(h.allowed().is_empty());
    let err = client::sign_in(&bob.dir, &bob.cfg, &bob.key, "123456").await.unwrap_err();
    assert!(err.contains("turned off"), "{err}");
    let mac = h.device("mac", true);
    client::sign_in(&mac.dir, &mac.cfg, &mac.key, &h.code()).await.expect("the owner isn't affected");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_taken_name_does_not_use_the_invite_up() {
    let h = start().await;
    h.device("mac", true);
    let (invite, _) = accounts::invite(&h.dir, "owner", 24, false).unwrap();
    let err = join(&h, "mac", &invite).await.err().unwrap();
    assert!(err.contains("another name"), "{err}");
    let (_, joined) = join(&h, "mac2", &invite).await.expect("the same invite, another name");
    assert!(joined.otpauth.is_none(), "the owner has codes already, and they aren't shown again");
}

// ---- through the server --------------------------------------------------------

/// What the Remote Desktop certificate behind `target` is.
async fn cert_at(target: SocketAddr) -> Result<String, String> {
    rdpgate_core::rdp::probe(target, std::time::Duration::from_secs(5)).await.map(|c| c.sha256)
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_desktop_goes_through_the_server_with_the_firewall_closed() {
    let h = start_changed(|c| c.tunnel_only = true).await;
    let (office, office_cert) = fake_rdp("127.0.0.1").await;
    accounts::add_computer(&h.dir, "office", &office.to_string()).unwrap();
    accounts::add_computer(&h.dir, "secret", &office.to_string()).unwrap();
    accounts::set_user_computers(&h.dir, "owner", &["this-pc".into(), "office".into()]).unwrap();

    // The app asks for the firewall, is told no, and goes through instead,
    // with the same code.
    let d = h.device("mac", true);
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    assert!(h.allowed().is_empty(), "the firewall never opens");
    assert!(grant.through.is_some() && grant.rdp_target().ip().is_loopback());
    assert_eq!(client::verify_rdp(&grant).await.unwrap(), RdpCheck::Verified, "the server's own Remote Desktop, through it");
    assert!(grant.through.as_ref().is_some_and(|g| !g.ended()));

    // Another computer in the same session, but only one they were given.
    let other = grant.to_computer("office").unwrap();
    assert_eq!(cert_at(other.rdp_target()).await.unwrap(), office_cert);
    assert!(matches!(client::verify_rdp(&other).await, Ok(RdpCheck::Unchecked(_))));
    assert!(cert_at(grant.to_computer("secret").unwrap().rdp_target()).await.is_err());

    // Closing it ends both.
    client::lock_grant(&d.dir, &d.cfg, &d.key, &grant).await.expect("lock succeeds");
    assert!(cert_at(grant.rdp_target()).await.is_err());
    assert!(cert_at(other.rdp_target()).await.is_err());
    assert!(grant.through.as_ref().unwrap().ended());
    assert!(h.app.grants.list().await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_live_connection_through_the_server_ends_with_the_users_access() {
    let h = start().await;
    let mut d = h.device("mac", true);
    d.cfg.through_server = true;
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.expect("sign-in succeeds");
    assert!(h.allowed().is_empty() && grant.through.is_some());

    // The fake Remote Desktop waits for a TLS handshake that never comes, so
    // the connection stays open until someone ends it.
    let mut tcp = tokio::net::TcpStream::connect(grant.rdp_target()).await.unwrap();
    tcp.write_all(&[0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0]).await.unwrap();
    let mut reply = [0u8; 19];
    tcp.read_exact(&mut reply).await.expect("bytes pass both ways");
    assert!(grant.through.as_ref().unwrap().in_use());

    admin::remove_device(&h.dir, "mac").unwrap();
    let st = h.app.state().await.unwrap();
    h.app.grants.enforce(|who| st.access_of(who, now())).await;
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read(&mut reply)).await.expect("ends promptly");
    assert!(matches!(ended, Ok(0) | Err(_)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_no_use_to_another_computer() {
    let h = start().await;
    let mut d = h.device("mac", true);
    d.cfg.through_server = true;
    let grant = client::sign_in(&d.dir, &d.cfg, &d.key, &h.code()).await.unwrap();
    let other = h.device("other", true);
    // Locking with someone else's session closes nothing.
    client::lock_grant(&other.dir, &other.cfg, &other.key, &grant).await.unwrap();
    assert_eq!(cert_at(grant.rdp_target()).await.unwrap(), h.rdp_sha256);
}

// ---- signing in with a service -------------------------------------------------

/// A stand-in OpenID Connect service on this computer: it signs whoever
/// `account` says in, and checks what a real one would.
struct FakeService {
    url: String,
    account: Arc<std::sync::Mutex<serde_json::Value>>,
}

async fn fake_service() -> FakeService {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use std::collections::HashMap;

    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let point = key.public_key().as_ref().to_vec();
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", ln.local_addr().unwrap());
    let account = Arc::new(std::sync::Mutex::new(serde_json::json!({})));
    let (base, acc) = (url.clone(), account.clone());
    tokio::spawn(async move {
        // What each code was given for: nonce, PKCE challenge, redirect.
        let mut codes: HashMap<String, HashMap<String, String>> = HashMap::new();
        while let Ok((mut tcp, _)) = ln.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            // Headers, then as much body as they say.
            let (head, body) = loop {
                let n = tcp.read(&mut buf).await.unwrap_or(0);
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).into_owned();
                if let Some((h, b)) = text.split_once("\r\n\r\n") {
                    let len: usize = header(h, "content-length").parse().unwrap_or(0);
                    if b.len() >= len || n == 0 {
                        break (h.to_string(), b.to_string());
                    }
                } else if n == 0 {
                    break (text, String::new());
                }
            };
            let target = head.split(' ').nth(1).unwrap_or("/").to_string();
            let u = url::Url::parse(&base).unwrap().join(&target).unwrap();
            let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
            let (status, extra, reply) = match u.path() {
                "/.well-known/openid-configuration" => {
                    let v = serde_json::json!({
                        "issuer": base, "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"), "jwks_uri": format!("{base}/keys"),
                        "token_endpoint_auth_methods_supported": ["client_secret_post"],
                        "id_token_signing_alg_values_supported": ["ES256"],
                    });
                    ("200 OK", String::new(), v)
                }
                "/keys" => {
                    let v = serde_json::json!({ "keys": [{
                        "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
                        "x": B64.encode(&point[1..33]), "y": B64.encode(&point[33..65]),
                    }]});
                    ("200 OK", String::new(), v)
                }
                "/authorize" => {
                    let code = rdpgate_core::random_token::<9>();
                    let mut back = url::Url::parse(&q["redirect_uri"]).unwrap();
                    back.query_pairs_mut().append_pair("code", &code).append_pair("state", &q["state"]);
                    assert_eq!(q["code_challenge_method"], "S256");
                    codes.insert(code, q);
                    ("302 Found", format!("Location: {back}\r\n"), serde_json::json!({}))
                }
                _ => {
                    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
                    let asked = codes.remove(&form["code"]).expect("a code works once");
                    assert_eq!(form["client_secret"], "hush");
                    assert_eq!(form["redirect_uri"], asked["redirect_uri"]);
                    assert_eq!(B64.encode(Sha256::digest(form["code_verifier"].as_bytes())), asked["code_challenge"]);
                    let mut claims = acc.lock().unwrap().clone();
                    for (k, v) in [("iss", base.clone().into()), ("aud", "app".into()), ("nonce", asked["nonce"].clone().into())] {
                        claims[k] = v;
                    }
                    claims["iat"] = now().into();
                    claims["exp"] = (now() + 300).into();
                    let part = |v: serde_json::Value| B64.encode(v.to_string());
                    let signed = format!("{}.{}", part(serde_json::json!({ "alg": "ES256", "kid": "k1" })), part(claims));
                    let sig = B64.encode(key.sign(&rng, signed.as_bytes()).unwrap());
                    let v = serde_json::json!({ "id_token": format!("{signed}.{sig}"), "access_token": "x", "token_type": "Bearer" });
                    ("200 OK", String::new(), v)
                }
            };
            let reply = reply.to_string();
            let _ = tcp
                .write_all(
                    format!("HTTP/1.1 {status}\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len())
                        .as_bytes(),
                )
                .await;
            let _ = tcp.shutdown().await;
        }
    });
    FakeService { url, account }
}

impl FakeService {
    fn signs_in(&self, sub: &str, email: &str, verified: bool) {
        *self.account.lock().unwrap() = serde_json::json!({ "sub": sub, "email": email, "email_verified": verified });
    }

    async fn set_up_on(&self, h: &Harness) {
        let p = rdpgate_server::oidc::Provider {
            id: "work".into(),
            kind: rdpgate_server::oidc::Kind::Oidc,
            name: "Work".into(),
            client_id: "app".into(),
            client_secret: "hush".into(),
            issuer: Some(self.url.clone()),
            tenant: None,
        };
        let dir = h.dir.clone();
        tokio::task::spawn_blocking(move || accounts::set_provider(&dir, p)).await.unwrap().expect("the service checks out");
    }
}

/// GETs a plain-HTTP address on this computer: the response's head.
async fn visit(url: &str) -> String {
    let u = url::Url::parse(url).unwrap();
    // As browsers do with "localhost".
    let host = u.host_str().unwrap().replace("localhost", "127.0.0.1");
    let mut tcp = tokio::net::TcpStream::connect((host.as_str(), u.port().unwrap())).await.unwrap();
    let path = &u[url::Position::BeforePath..];
    tcp.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).split("\r\n\r\n").next().unwrap_or_default().to_string()
}

/// Signs in with "work" in the app, with a browser that follows redirects.
async fn with_service(d: &TestDevice) -> Result<client::Grant, String> {
    let show = |url: &str| {
        let url = url.to_string();
        tokio::spawn(async move {
            let back = header(&visit(&url).await, "location");
            assert!(visit(&back).await.starts_with("HTTP/1.1 200"));
        });
        Ok(())
    };
    client::sign_in_with(&d.dir, &d.cfg, &d.key, "work", show, &std::sync::atomic::AtomicBool::new(false)).await
}

// One test, because the app listens on one fixed port for the browser.
#[tokio::test(flavor = "multi_thread")]
async fn the_app_signs_in_with_a_service() {
    let h = start().await;
    let service = fake_service().await;
    service.set_up_on(&h).await;
    let d = h.device("mac", true);

    // Nobody's account until the administrator says so.
    service.signs_in("sub-1", "Me@Example.com", true);
    let err = with_service(&d).await.unwrap_err();
    assert!(err.contains("No Work account"), "{err}");
    accounts::add_login(&h.dir, "owner", "work", "me@example.com").unwrap();
    let p = client::info(&d.dir, &d.cfg, &d.key).await.unwrap();
    assert_eq!(p.services().map(|m| m.name.as_str()).collect::<Vec<_>>(), ["Work"]);

    // An address the service doesn't vouch for isn't enough.
    service.signs_in("sub-0", "me@example.com", false);
    assert!(with_service(&d).await.is_err());
    assert!(h.allowed().is_empty());

    service.signs_in("sub-1", "Me@Example.com", true);
    let grant = with_service(&d).await.expect("signs in without a code");
    assert_eq!(client::verify_rdp(&grant).await.unwrap(), RdpCheck::Verified);
    assert_eq!(h.allowed(), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    client::lock(&d.dir, &d.cfg, &d.key).await.unwrap();

    // From now on it's that account, not that address: someone who gets the
    // address later doesn't get in, and a changed address doesn't matter.
    service.signs_in("sub-2", "me@example.com", true);
    let err = with_service(&d).await.unwrap_err();
    assert!(err.contains("isn't an account"), "{err}");
    service.signs_in("sub-1", "new@example.com", true);
    with_service(&d).await.expect("the same account under another address");

    // Another user's account doesn't sign this user's computer in.
    accounts::add_user(&h.dir, "bob").unwrap();
    accounts::add_login(&h.dir, "bob", "work", "bob@example.com").unwrap();
    service.signs_in("sub-3", "bob@example.com", true);
    assert!(with_service(&d).await.is_err());

    // A gateway-only session works the same way.
    client::lock(&d.dir, &d.cfg, &d.key).await.unwrap();
    service.signs_in("sub-1", "me@example.com", true);
    let through = TestDevice { cfg: ClientConfig { through_server: true, ..d.cfg.clone() }, dir: d.dir.clone(), key: d.key.clone() };
    let grant = with_service(&through).await.expect("signs in through the server");
    assert!(grant.through.is_some() && h.allowed().is_empty());

    // Cancelled in the app while the browser is open.
    let cancel = std::sync::atomic::AtomicBool::new(true);
    let err = client::sign_in_with(&d.dir, &d.cfg, &d.key, "work", |_| Ok(()), &cancel).await.unwrap_err();
    assert_eq!(err, "Cancelled.");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_browser_signs_in_with_a_service() {
    let h = start().await;
    let service = fake_service().await;
    service.set_up_on(&h).await;
    accounts::add_login(&h.dir, "owner", "work", "me@example.com").unwrap();
    let portal = Config::load(&h.dir).unwrap().portal_path;
    let origin = format!("https://{HOST}:{}", rdpgate_server::config::DEFAULT_PORT);
    let json = [("Content-Type", "application/json"), ("Origin", origin.as_str())];
    let path = |url: &str| url.strip_prefix(&origin).unwrap_or(url).to_string();

    let (s, body) = h.http("POST", &format!("{portal}api/methods"), HOST, &json, "{}").await;
    assert!(s == 200 && body.contains("Work") && !body.contains("hush"), "{body}");

    /// Up to where the service sends the browser back: address and cookie.
    async fn start_login(h: &Harness, portal: &str) -> (String, String) {
        let (s, head, _) = h.http_full("GET", &format!("{portal}oauth/start?with=work"), HOST, &[], "").await;
        assert_eq!(s, 303, "{head}");
        let set = header(&head, "set-cookie");
        assert!(set.contains("HttpOnly") && set.contains("Secure") && set.contains("SameSite=Lax"), "{set}");
        let back = header(&visit(&header(&head, "location")).await, "location");
        (back, set.split(';').next().unwrap().to_string())
    }

    // Another browser that is handed the finished sign-in gets nothing.
    service.signs_in("sub-1", "me@example.com", true);
    let (back, _) = start_login(&h, &portal).await;
    let (_, head, _) = h.http_full("GET", &path(&back), HOST, &[], "").await;
    assert!(header(&head, "location").ends_with("#failed=expired"), "{head}");

    // An account nobody added.
    service.signs_in("sub-9", "stranger@example.com", true);
    let (back, cookie) = start_login(&h, &portal).await;
    let (_, head, _) = h.http_full("GET", &path(&back), HOST, &[("Cookie", &cookie)], "").await;
    assert!(header(&head, "location").ends_with("#failed=account"), "{head}");

    service.signs_in("sub-1", "me@example.com", true);
    let (back, cookie) = start_login(&h, &portal).await;
    let (s, head, _) = h.http_full("GET", &path(&back), HOST, &[("Cookie", &cookie)], "").await;
    assert_eq!(s, 303);
    let token = header(&head, "location").split_once("#signed-in=").expect("signed in").1.to_string();
    assert!(h.allowed().is_empty(), "following links alone opens nothing");
    let mut hdr = json.to_vec();
    hdr.push(("X-Login-ID", token.as_str()));
    let (s, body) = h.http("POST", &format!("{portal}api/oauth/finish"), HOST, &hdr, "{}").await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(h.allowed(), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(h.app.grants.list().await[0].who, "web owner");
    let (s, _) = h.http("POST", &format!("{portal}api/oauth/finish"), HOST, &hdr, "{}").await;
    assert_eq!(s, 403, "once only");
}

/// An update from 1.6 or earlier: its state.json, with one owner and no
/// users, and the access it handed over.
#[tokio::test(flavor = "multi_thread")]
async fn access_open_in_1_6_survives_the_update() {
    let h = start().await;
    let d = h.device("mac", true);
    // The same folder as 1.6 would have left it.
    let path = h.dir.join("state.json");
    let mut st: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    st.as_object_mut().unwrap().remove("users").unwrap();
    st["devices"][0].as_object_mut().unwrap().remove("user").unwrap();
    std::fs::write(&path, st.to_string()).unwrap();
    let (mac, linked, gone): (IpAddr, IpAddr, IpAddr) =
        ("81.2.69.160".parse().unwrap(), "2a00:1450::".parse().unwrap(), "81.2.69.161".parse().unwrap());
    let grant = |ip: IpAddr, who: &str| {
        serde_json::json!({ "ip": ip, "who": who, "created": now() - 60, "expires": now() + 600, "hard_expires": now() + 3600, "last_connected": now(), "revoke_token": "t" })
    };
    let cfg = Config::load(&h.dir).unwrap();
    let handoff = serde_json::json!({
        "v": 1, "written": now(), "from": "1.6.0", "firewall": cfg.firewall, "rdp_port": cfg.rdp_port, "allow_udp": cfg.allow_udp,
        "grants": [grant(mac, "device mac"), grant(linked, "device mac with 81.2.69.160"), grant(gone, "device removed")],
        "autos": [{ "who": "device mac", "created": now() - 60, "hard_expires": now() + 3600, "group": "t" }],
    });
    std::fs::write(h.dir.join("handoff.json"), handoff.to_string()).unwrap();

    let fw = Arc::new(DryRun::default());
    fw.allowed.lock().unwrap().extend([mac, linked, gone]);
    let new = App::new(cfg, fw.clone()).unwrap();
    new.carry_over(rdpgate_server::handoff::take(&h.dir).unwrap().unwrap());
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let (_stop, mut rx) = tokio::sync::watch::channel(false);
    let served = new.clone();
    tokio::spawn(async move { app::serve(served, vec![ln], &mut rx).await });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    // The first check against the users has run: only what belongs to a
    // computer that's no longer enrolled closed.
    let open: std::collections::HashSet<IpAddr> = fw.allowed.lock().unwrap().iter().copied().collect();
    assert_eq!(open, [mac, linked].into());
    assert!(new.grants.list().await.iter().all(|g| g.user == "owner"));
    // And the owner signs in with the same computer and codes.
    let mut client = d.cfg.clone();
    client.connect_override = Some(addr);
    client::sign_in(&d.dir, &client, &d.key, &h.code()).await.unwrap();
}
