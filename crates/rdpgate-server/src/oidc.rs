//! Signing in with Google, Microsoft, GitHub or any OpenID Connect service.
//!
//! This server is the OAuth client: it holds the client secret, makes the
//! `state`, `nonce` and PKCE verifier, trades the code for an ID token itself
//! and checks the token's signature. The computer signing in only opens the
//! page and passes back what the browser returned with, so it never sees the
//! secret or a token.
//!
//! An account is recognised by the e-mail address the administrator typed
//! only once, at its first sign-in, and only when the service vouches for
//! that address. From then on it's the account's permanent id that counts:
//! addresses change hands, and some services let people claim any address.

use crate::state::{State, now};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rdpgate_core::totp::url_escape;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

/// How long someone has to finish signing in on the service's pages.
pub const LOGIN_SECS: i64 = 600;
/// The most one sign-in may keep this server waiting for a service.
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REPLY: u64 = 512 * 1024;
/// How long a service's addresses and keys are reused.
const META_TTL: Duration = Duration::from_secs(3600);
/// Least time between fetching keys because a token names an unknown one.
const KEYS_RETRY: Duration = Duration::from_secs(60);
/// Clock difference allowed when checking when a token expires.
const SKEW: i64 = 120;
/// The tenant every personal Microsoft account is in.
const MS_PERSONAL: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Google,
    Microsoft,
    Github,
    /// Any other OpenID Connect service, by its issuer address.
    Oidc,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Google, Kind::Microsoft, Kind::Github, Kind::Oidc];

    pub fn id(self) -> &'static str {
        match self {
            Kind::Google => "google",
            Kind::Microsoft => "microsoft",
            Kind::Github => "github",
            Kind::Oidc => "oidc",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Google => "Google",
            Kind::Microsoft => "Microsoft",
            Kind::Github => "GitHub",
            Kind::Oidc => "OpenID Connect",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.id() == s)
    }

    /// What to create there.
    pub fn app_type(self) -> &'static str {
        match self {
            Kind::Google => "an OAuth client of type \"Web application\"",
            Kind::Microsoft => "an app registration with the platform \"Web\"",
            Kind::Github => "a GitHub App",
            Kind::Oidc => "a confidential (web) client",
        }
    }

    /// What isn't obvious when doing so.
    pub fn note(self) -> Option<&'static str> {
        match self {
            Kind::Google => Some("While the app is in \"Testing\", add everyone who signs in as a test user."),
            Kind::Microsoft => {
                Some("If the page refuses the http://localhost address, add it in the registration's Manifest, under redirect URIs, with type Web.")
            }
            Kind::Github => Some("Give it the account permission \"Email addresses: Read-only\" and turn its webhook off."),
            Kind::Oidc => None,
        }
    }

    /// Where to register this server and get a client ID and secret.
    pub fn console(self) -> Option<&'static str> {
        match self {
            Kind::Google => Some("https://console.cloud.google.com/auth/clients"),
            Kind::Microsoft => Some("https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade"),
            Kind::Github => Some("https://github.com/settings/apps/new"),
            Kind::Oidc => None,
        }
    }
}

/// A sign-in service as the administrator set it up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Provider {
    /// Names it in commands and in [`crate::state::Login::provider`].
    pub id: String,
    pub kind: Kind,
    /// On the sign-in button.
    pub name: String,
    pub client_id: String,
    pub client_secret: String,
    /// For [`Kind::Oidc`]: `https://login.example.com`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// For [`Kind::Microsoft`]: one organisation's tenant (id or domain), or
    /// "common" (the default), "organizations" or "consumers".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

impl Provider {
    fn tenant(&self) -> &str {
        self.tenant.as_deref().unwrap_or("common")
    }

    /// The address its OpenID Connect settings are under. GitHub has none.
    fn issuer_url(&self) -> Option<String> {
        match self.kind {
            Kind::Google => Some("https://accounts.google.com".into()),
            Kind::Microsoft => Some(format!("https://login.microsoftonline.com/{}/v2.0", self.tenant())),
            Kind::Github => None,
            Kind::Oidc => self.issuer.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !crate::config::valid_name(&self.id) || self.id == "totp" {
            return Err("the service's id must be 1-32 letters, digits, dots, dashes or underscores (and not \"totp\")".into());
        }
        if self.client_id.trim().is_empty() || self.client_secret.trim().is_empty() {
            return Err("a client ID and a client secret are both needed; the service gives you them when you register this server".into());
        }
        if self.kind == Kind::Oidc && !self.issuer.as_deref().is_some_and(safe_url) {
            return Err("the issuer must be an https:// address, e.g. https://login.example.com".into());
        }
        if self.kind == Kind::Microsoft && !self.tenant().bytes().all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)) {
            return Err("the tenant is an id like 1234abcd-…, a domain, or common, organizations or consumers".into());
        }
        Ok(())
    }
}

/// HTTPS, or plain HTTP to this very PC (a service running here, tests).
fn safe_url(u: &str) -> bool {
    let Ok(url) = url::Url::parse(u) else { return false };
    let local = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => return false,
    };
    url.username().is_empty() && url.password().is_none() && (url.scheme() == "https" || (url.scheme() == "http" && local))
}

/// One sign-in that is under way, until the browser comes back.
#[derive(Debug, Clone)]
pub struct Ticket {
    pub provider: String,
    /// Who started it ("device mac", or a browser's cookie): only they may
    /// finish it.
    pub by: String,
    state: String,
    nonce: String,
    verifier: String,
    redirect: String,
}

impl Ticket {
    /// Whether what the browser returned with belongs to this sign-in.
    pub fn matches(&self, by: &str, state: &str) -> bool {
        bool::from(self.by.as_bytes().ct_eq(by.as_bytes())) && bool::from(self.state.as_bytes().ct_eq(state.as_bytes()))
    }

    pub fn state(&self) -> &str {
        &self.state
    }
}

/// The account someone proved to have.
#[derive(Debug, Clone, PartialEq)]
pub struct Account {
    /// Permanent id, unique across issuers.
    pub subject: String,
    /// Addresses the service vouches for, lower case.
    pub emails: Vec<String>,
    /// For messages and the log.
    pub shown: String,
}

impl State {
    pub fn provider(&self, id: &str) -> Option<&Provider> {
        self.providers.iter().find(|p| p.id == id)
    }

    /// The user `account` belongs to; with `only`, it must be that one. Ties
    /// the account to them for good the first time it signs in.
    pub fn claim_login(&mut self, provider: &str, account: &Account, only: Option<&str>) -> Result<String, String> {
        let mine = |u: &crate::state::User| only.is_none_or(|o| u.name == o);
        let known = |l: &crate::state::Login| l.provider == provider && l.subject.as_deref() == Some(&account.subject);
        if let Some(u) = self.users.iter().find(|u| u.logins.iter().any(known)) {
            return if mine(u) { Ok(u.name.clone()) } else { Err(format!("{} belongs to another user", account.shown)) };
        }
        for u in self.users.iter_mut().filter(|u| mine(u)) {
            let new = |l: &&mut crate::state::Login| l.provider == provider && l.subject.is_none() && account.emails.contains(&l.email);
            if let Some(l) = u.logins.iter_mut().find(new) {
                l.subject = Some(account.subject.clone());
                return Ok(u.name.clone());
            }
        }
        Err(match account.emails.is_empty() {
            true => format!(
                "{} signed in, but that service doesn't confirm the address is theirs, so it can't be matched to a user. \
                 With Microsoft work accounts, set the organisation's tenant on the server",
                account.shown
            ),
            false => format!("{} isn't an account that may sign in here; ask whoever runs the server to add it", account.shown),
        })
    }
}

struct Meta {
    issuer: String,
    authorize: String,
    token: String,
    jwks_uri: String,
    /// Send the client secret in a Basic header instead of the form.
    basic_auth: bool,
    keys: Vec<Value>,
    fetched: Instant,
}

/// Talks to the services. Blocking: call it off the async threads.
#[derive(Default)]
pub struct Client {
    cache: Mutex<HashMap<String, Arc<Meta>>>,
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(HTTP_TIMEOUT))
        .user_agent("rdpgate")
        // Services answer directly; a redirect could lead anywhere.
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into()
}

fn read_json(url: &str, resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Value, String> {
    let host = url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    let mut resp = resp.map_err(|e| format!("could not reach {host}: {e}"))?;
    let status = resp.status();
    let text = resp.body_mut().with_config().limit(MAX_REPLY).read_to_string().map_err(|e| format!("{host}: {e}"))?;
    let v: Value = serde_json::from_str(&text).map_err(|_| format!("{host} gave an unexpected answer ({status})"))?;
    // GitHub reports errors with status 200.
    if let Some(e) = v["error"].as_str() {
        let more = v["error_description"].as_str().unwrap_or("").lines().next().unwrap_or("");
        return Err(format!("{host} refused: {e} {more}").trim_end().to_string());
    }
    if !status.is_success() {
        return Err(format!("{host} answered {status}"));
    }
    Ok(v)
}

fn get_json(url: &str, bearer: Option<&str>) -> Result<Value, String> {
    let mut r = agent().get(url).header("Accept", "application/json");
    if let Some(t) = bearer {
        r = r.header("Authorization", &format!("Bearer {t}"));
    }
    read_json(url, r.call())
}

fn post_form(url: &str, form: &[(&str, &str)], basic: Option<(&str, &str)>) -> Result<Value, String> {
    let body = form.iter().map(|(k, v)| format!("{k}={}", url_escape(v))).collect::<Vec<_>>().join("&");
    let mut r = agent().post(url).header("Accept", "application/json").header("Content-Type", "application/x-www-form-urlencoded");
    if let Some((id, secret)) = basic {
        r = r.header("Authorization", &format!("Basic {}", STANDARD.encode(format!("{}:{}", url_escape(id), url_escape(secret)))));
    }
    read_json(url, r.send(body.as_str()))
}

const GITHUB_AUTHORIZE: &str = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN: &str = "https://github.com/login/oauth/access_token";

impl Client {
    /// The service's addresses and signing keys. `unknown_key`: a token was
    /// signed with a key that isn't in them, so they may have changed.
    fn meta(&self, p: &Provider, unknown_key: bool) -> Result<Arc<Meta>, String> {
        let base = p.issuer_url().ok_or("this service has no OpenID Connect settings")?;
        let max_age = if unknown_key { KEYS_RETRY } else { META_TTL };
        if let Some(m) = self.cache.lock().unwrap().get(&base).filter(|m| m.fetched.elapsed() < max_age) {
            return Ok(m.clone());
        }
        let base_trimmed = base.trim_end_matches('/');
        let doc = get_json(&format!("{base_trimmed}/.well-known/openid-configuration"), None)?;
        let field = |name: &str| -> Result<String, String> {
            let u = doc[name].as_str().filter(|u| safe_url(&u.replace("{tenantid}", "common")));
            u.map(str::to_string).ok_or(format!("{base_trimmed} has no usable {name}: is it an OpenID Connect issuer?"))
        };
        let issuer = field("issuer")?;
        // An issuer may only speak for itself. Microsoft's shared tenants say
        // "{tenantid}", which each token fills in (see `check_issuer`).
        if p.kind == Kind::Oidc && issuer.trim_end_matches('/') != base_trimmed {
            return Err(format!("{base_trimmed} says it is {issuer}: use that as the issuer"));
        }
        let auth_methods: Vec<&str> = doc["token_endpoint_auth_methods_supported"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let jwks_uri = field("jwks_uri")?;
        let keys = get_json(&jwks_uri, None)?["keys"].as_array().cloned().unwrap_or_default();
        let m = Arc::new(Meta {
            issuer,
            authorize: field("authorization_endpoint")?,
            token: field("token_endpoint")?,
            jwks_uri,
            // The standard's default when nothing is said is Basic.
            basic_auth: !auth_methods.contains(&"client_secret_post"),
            keys,
            fetched: Instant::now(),
        });
        self.cache.lock().unwrap().insert(base, m.clone());
        Ok(m)
    }

    /// Checks that a service answers as set up. Returns nothing secret.
    pub fn check(&self, p: &Provider) -> Result<(), String> {
        p.validate()?;
        if p.kind == Kind::Github {
            return Ok(());
        }
        self.meta(p, false).map(|_| ())
    }

    /// Starts a sign-in: the page to open, and the ticket to finish it with.
    pub fn begin(&self, p: &Provider, by: &str, redirect: &str, hint: Option<&str>) -> Result<(String, Ticket), String> {
        let t = Ticket {
            provider: p.id.clone(),
            by: by.into(),
            state: rdpgate_core::random_token::<24>(),
            nonce: rdpgate_core::random_token::<24>(),
            verifier: rdpgate_core::random_token::<48>(),
            redirect: redirect.into(),
        };
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(t.verifier.as_bytes()));
        let (page, scope) = match p.kind {
            Kind::Github => (GITHUB_AUTHORIZE.to_string(), "read:user user:email"),
            _ => (self.meta(p, false)?.authorize.clone(), "openid email profile"),
        };
        let mut q = vec![
            ("response_type", "code"),
            ("client_id", p.client_id.trim()),
            ("redirect_uri", redirect),
            ("scope", scope),
            ("state", &t.state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ];
        if p.kind != Kind::Github {
            q.push(("nonce", &t.nonce));
        }
        if let Some(h) = hint {
            q.push((if p.kind == Kind::Github { "login" } else { "login_hint" }, h));
        }
        let q = q.iter().map(|(k, v)| format!("{k}={}", url_escape(v))).collect::<Vec<_>>().join("&");
        let sep = if page.contains('?') { '&' } else { '?' };
        Ok((format!("{page}{sep}{q}"), t))
    }

    /// Finishes a sign-in with the `code` the browser came back with.
    pub fn finish(&self, p: &Provider, t: &Ticket, code: &str) -> Result<Account, String> {
        if code.is_empty() || code.len() > 4096 {
            return Err("the browser came back without a sign-in".into());
        }
        if p.kind == Kind::Github {
            return self.finish_github(p, t, code);
        }
        let meta = self.meta(p, false)?;
        let (id, secret) = (p.client_id.trim(), p.client_secret.trim());
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &t.redirect),
            ("code_verifier", &t.verifier),
        ];
        if !meta.basic_auth {
            form.extend([("client_id", id), ("client_secret", secret)]);
        }
        let reply = post_form(&meta.token, &form, meta.basic_auth.then_some((id, secret)))?;
        let token = reply["id_token"].as_str().ok_or("the service sent no ID token")?;
        let claims = match verify_signature(token, &meta.keys) {
            Err(Bad::UnknownKey) => verify_signature(token, &self.meta(p, true)?.keys),
            r => r,
        }
        .map_err(|e| format!("the service's answer can't be trusted: {e}"))?;
        check_claims(&claims, &meta.issuer, id, &t.nonce, now()).map_err(|e| format!("the service's answer can't be trusted: {e}"))?;
        account(p, &claims)
    }

    fn finish_github(&self, p: &Provider, t: &Ticket, code: &str) -> Result<Account, String> {
        let form = [
            ("client_id", p.client_id.trim()),
            ("client_secret", p.client_secret.trim()),
            ("code", code),
            ("redirect_uri", t.redirect.as_str()),
            ("code_verifier", t.verifier.as_str()),
        ];
        let reply = post_form(GITHUB_TOKEN, &form, None)?;
        let token = reply["access_token"].as_str().ok_or("GitHub sent no token")?;
        let user = get_json("https://api.github.com/user", Some(token))?;
        let id = user["id"].as_u64().ok_or("GitHub sent no account id")?;
        let emails = get_json("https://api.github.com/user/emails", Some(token))?;
        let verified = |e: &&Value| e["verified"] == Value::Bool(true);
        let emails = emails.as_array().into_iter().flatten().filter(verified).filter_map(|e| e["email"].as_str()).map(str::to_lowercase).collect();
        Ok(Account { subject: format!("https://github.com|{id}"), emails, shown: shown(user["login"].as_str().unwrap_or("this GitHub account")) })
    }
}

impl std::fmt::Debug for Meta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Meta({}, keys from {})", self.issuer, self.jwks_uri)
    }
}

#[derive(Debug, PartialEq, thiserror::Error)]
enum Bad {
    #[error("malformed token")]
    Malformed,
    #[error("signed with an unknown key")]
    UnknownKey,
    #[error("wrong signature")]
    Signature,
}

/// Checks a token's signature with the service's published keys and returns
/// its claims. Only RS256 and ES256, the two every service uses.
fn verify_signature(token: &str, keys: &[Value]) -> Result<Value, Bad> {
    use ring::signature as sig;
    let mut parts = token.split('.');
    let (Some(h), Some(b), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return Err(Bad::Malformed) };
    let raw = |p: &str| URL_SAFE_NO_PAD.decode(p).map_err(|_| Bad::Malformed);
    let header: Value = serde_json::from_slice(&raw(h)?).map_err(|_| Bad::Malformed)?;
    let kty = match header["alg"].as_str() {
        Some("RS256") => "RSA",
        Some("ES256") => "EC",
        _ => return Err(Bad::Malformed),
    };
    let fits = |k: &&Value| {
        k["kty"] == kty && k["use"].as_str().is_none_or(|u| u == "sig") && (header["kid"].is_null() || k["kid"] == header["kid"])
    };
    let key = keys.iter().find(fits).ok_or(Bad::UnknownKey)?;
    let part = |name: &str| key[name].as_str().and_then(|v| URL_SAFE_NO_PAD.decode(v).ok()).ok_or(Bad::UnknownKey);
    let signed = &token.as_bytes()[..h.len() + 1 + b.len()];
    let signature = raw(s)?;
    let ok = if kty == "RSA" {
        let (n, e) = (part("n")?, part("e")?);
        sig::RsaPublicKeyComponents { n, e }.verify(&sig::RSA_PKCS1_2048_8192_SHA256, signed, &signature)
    } else {
        if key["crv"] != "P-256" {
            return Err(Bad::UnknownKey);
        }
        let point = [vec![4u8], part("x")?, part("y")?].concat();
        sig::UnparsedPublicKey::new(&sig::ECDSA_P256_SHA256_FIXED, point).verify(signed, &signature)
    };
    ok.map_err(|_| Bad::Signature)?;
    serde_json::from_slice(&raw(b)?).map_err(|_| Bad::Malformed)
}

/// That a (validly signed) token is from this issuer, for this server, for
/// this very sign-in, and not expired.
fn check_claims(c: &Value, issuer: &str, client_id: &str, nonce: &str, t: i64) -> Result<(), &'static str> {
    let iss = c["iss"].as_str().unwrap_or("");
    let ours = if issuer.contains("{tenantid}") {
        // Microsoft's shared address: the tenant is the one in the token.
        let tid = c["tid"].as_str().filter(|t| t.len() == 36 && t.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'));
        tid.is_some_and(|tid| iss == issuer.replace("{tenantid}", tid))
    } else {
        iss == issuer || (issuer == "https://accounts.google.com" && iss == "accounts.google.com")
    };
    if !ours {
        return Err("it is from another issuer");
    }
    let for_us = match &c["aud"] {
        Value::String(a) => a == client_id,
        Value::Array(a) => a.iter().any(|a| a == client_id) && (a.len() == 1 || c["azp"] == client_id),
        _ => false,
    };
    if !for_us {
        return Err("it was made for another app");
    }
    if !c["nonce"].as_str().is_some_and(|n| bool::from(n.as_bytes().ct_eq(nonce.as_bytes()))) {
        return Err("it belongs to another sign-in");
    }
    if !c["exp"].as_f64().is_some_and(|e| (t - SKEW) < e as i64) {
        return Err("it has expired (is this PC's clock right?)");
    }
    Ok(())
}

/// Names from outside, made safe to log and show.
fn shown(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(100).collect()
}

/// Who the claims are about, and the address the service vouches for, if any.
fn account(p: &Provider, c: &Value) -> Result<Account, String> {
    let truthy = |v: &Value| matches!(v, Value::Bool(true)) || v.as_str().is_some_and(|s| s == "true" || s == "1") || v.as_i64() == Some(1);
    let sub = c["sub"].as_str().filter(|s| !s.is_empty()).ok_or("the service didn't say which account signed in")?;
    let iss = c["iss"].as_str().unwrap_or("").trim_start_matches("https://");
    let email = c["email"].as_str().filter(|e| e.contains('@'));
    let vouched = match p.kind {
        Kind::Google => email.filter(|_| truthy(&c["email_verified"])),
        // Any organisation can write any address into its own accounts, so
        // one from an unknown organisation proves nothing. Trust it from the
        // organisation the administrator named, from personal accounts, or
        // when Microsoft confirms the organisation owns the domain.
        Kind::Microsoft => {
            let named = !matches!(p.tenant(), "common" | "organizations" | "consumers");
            let name = c["preferred_username"].as_str().filter(|e| named && e.contains('@'));
            email.or(name).filter(|_| named || c["tid"] == MS_PERSONAL || truthy(&c["xms_edov"]))
        }
        Kind::Oidc => email.filter(|_| c["email_verified"].is_null() || truthy(&c["email_verified"])),
        Kind::Github => None,
    };
    let name = email.or(c["preferred_username"].as_str()).or(c["name"].as_str()).unwrap_or("this account");
    Ok(Account { subject: format!("https://{iss}|{sub}"), emails: vouched.map(str::to_lowercase).into_iter().collect(), shown: shown(name) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Login, User};
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::json;

    fn provider(kind: Kind, tenant: Option<&str>) -> Provider {
        Provider {
            id: kind.id().into(),
            kind,
            name: kind.label().into(),
            client_id: "app".into(),
            client_secret: "s".into(),
            issuer: None,
            tenant: tenant.map(str::to_string),
        }
    }

    fn key() -> (EcdsaKeyPair, Value) {
        let rng = ring::rand::SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let k = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
        let p = k.public_key().as_ref();
        let jwk = json!({ "kty": "EC", "crv": "P-256", "kid": "k1", "x": URL_SAFE_NO_PAD.encode(&p[1..33]), "y": URL_SAFE_NO_PAD.encode(&p[33..65]) });
        (k, jwk)
    }

    fn sign(k: &EcdsaKeyPair, header: Value, claims: &Value) -> String {
        let m = format!("{}.{}", URL_SAFE_NO_PAD.encode(header.to_string()), URL_SAFE_NO_PAD.encode(claims.to_string()));
        let s = k.sign(&ring::rand::SystemRandom::new(), m.as_bytes()).unwrap();
        format!("{m}.{}", URL_SAFE_NO_PAD.encode(s.as_ref()))
    }

    #[test]
    fn only_tokens_signed_by_the_service_count() {
        let ((k, jwk), (other, _)) = (key(), key());
        let claims = json!({ "sub": "1" });
        let header = json!({ "alg": "ES256", "kid": "k1" });
        let good = sign(&k, header.clone(), &claims);
        assert_eq!(verify_signature(&good, std::slice::from_ref(&jwk)).unwrap(), claims);
        assert_eq!(verify_signature(&sign(&other, header.clone(), &claims), std::slice::from_ref(&jwk)), Err(Bad::Signature));
        assert_eq!(verify_signature(&good, &[]), Err(Bad::UnknownKey));
        assert_eq!(verify_signature(&sign(&k, json!({ "alg": "ES256", "kid": "k2" }), &claims), std::slice::from_ref(&jwk)), Err(Bad::UnknownKey));
        // "none", and an HMAC made with the public key, are never accepted.
        for alg in ["none", "HS256", "RS384"] {
            assert!(verify_signature(&sign(&k, json!({ "alg": alg, "kid": "k1" }), &claims), std::slice::from_ref(&jwk)).is_err(), "{alg}");
        }
        let (h, rest) = good.split_once('.').unwrap();
        let (_, s) = rest.split_once('.').unwrap();
        let forged = format!("{h}.{}.{s}", URL_SAFE_NO_PAD.encode(json!({ "sub": "2" }).to_string()));
        assert_eq!(verify_signature(&forged, &[jwk]), Err(Bad::Signature));
        assert!(verify_signature("a.b", &[]).is_err());
    }

    #[test]
    fn tokens_for_others_are_refused() {
        let good = json!({ "iss": "https://id.example", "aud": "app", "nonce": "n", "exp": 1000, "sub": "1" });
        let check = |c: &Value| check_claims(c, "https://id.example", "app", "n", 900);
        check(&good).unwrap();
        for (field, value) in [
            ("iss", json!("https://evil.example")),
            ("aud", json!("other")),
            ("aud", json!(["app", "other"])),
            ("aud", json!(null)),
            ("nonce", json!("m")),
            ("nonce", json!(null)),
            ("exp", json!(900 - SKEW)),
            ("exp", json!(null)),
        ] {
            let mut c = good.clone();
            c[field] = value.clone();
            assert!(check(&c).is_err(), "{field}={value} accepted");
        }
        // Microsoft's shared issuer takes the tenant from the token, and
        // nothing but a tenant id fits in.
        let shared = "https://login.microsoftonline.com/{tenantid}/v2.0";
        let ms = |tid: &str, iss: &str| {
            let mut c = good.clone();
            (c["tid"], c["iss"]) = (json!(tid), json!(iss));
            check_claims(&c, shared, "app", "n", 900)
        };
        ms(MS_PERSONAL, &shared.replace("{tenantid}", MS_PERSONAL)).unwrap();
        assert!(ms(MS_PERSONAL, "https://login.microsoftonline.com/other/v2.0").is_err());
        assert!(ms("x/../y", "https://login.microsoftonline.com/x/../y/v2.0").is_err());
    }

    #[test]
    fn addresses_count_only_when_the_service_vouches_for_them() {
        let emails = |p: Provider, c: Value| account(&p, &c).unwrap().emails;
        let yes = vec!["bob@example.com".to_string()];
        let c = |more: Value| {
            let mut c = json!({ "sub": "1", "iss": "https://i", "email": "Bob@Example.com" });
            c.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            c
        };
        assert_eq!(emails(provider(Kind::Google, None), c(json!({ "email_verified": true }))), yes);
        assert!(emails(provider(Kind::Google, None), c(json!({ "email_verified": false }))).is_empty());
        assert!(emails(provider(Kind::Google, None), c(json!({}))).is_empty());
        assert_eq!(emails(provider(Kind::Oidc, None), c(json!({}))), yes);
        assert!(emails(provider(Kind::Oidc, None), c(json!({ "email_verified": false }))).is_empty());
        // Another organisation writing your address into its own account.
        let foreign = json!({ "tid": "11111111-2222-3333-4444-555555555555", "email_verified": true });
        assert!(emails(provider(Kind::Microsoft, None), c(foreign.clone())).is_empty());
        assert_eq!(emails(provider(Kind::Microsoft, Some("example.com")), c(foreign.clone())), yes);
        assert_eq!(emails(provider(Kind::Microsoft, None), c(json!({ "tid": MS_PERSONAL }))), yes);
        assert_eq!(emails(provider(Kind::Microsoft, None), c(json!({ "xms_edov": true }))), yes);
    }

    #[test]
    fn an_account_is_tied_to_its_user_at_the_first_sign_in() {
        let mut st = State::new("owner");
        let mut bob = User::new("bob", 0);
        bob.logins.push(Login { provider: "google".into(), email: "bob@example.com".into(), subject: None });
        st.users.push(bob);
        let acc = |sub: &str, mail: &str| Account { subject: sub.into(), emails: vec![mail.into()], shown: mail.into() };

        assert!(st.claim_login("google", &acc("1", "eve@example.com"), None).is_err());
        assert!(st.claim_login("microsoft", &acc("1", "bob@example.com"), None).is_err(), "another service");
        assert!(st.claim_login("google", &acc("1", "bob@example.com"), Some("owner")).is_err(), "not on the owner's computer");
        assert_eq!(st.claim_login("google", &acc("1", "bob@example.com"), Some("bob")).unwrap(), "bob");
        // The address moved to someone else: they are not bob.
        assert!(st.claim_login("google", &acc("2", "bob@example.com"), None).is_err());
        // Bob changed his address: still bob, and only bob.
        assert_eq!(st.claim_login("google", &acc("1", "robert@example.com"), None).unwrap(), "bob");
        assert!(st.claim_login("google", &acc("1", "robert@example.com"), Some("owner")).unwrap_err().contains("another user"));
    }

    #[test]
    fn issuers_must_be_https() {
        for ok in ["https://login.example.com", "https://id.example/realms/x", "http://127.0.0.1:9000", "http://localhost:8080/a"] {
            assert!(safe_url(ok), "{ok}");
        }
        for bad in ["http://login.example.com", "http://10.0.0.5", "ftp://x.example", "https://u:p@x.example", "login.example.com", ""] {
            assert!(!safe_url(bad), "{bad}");
        }
        assert!(provider(Kind::Microsoft, Some("a/../b")).validate().is_err());
        assert!(provider(Kind::Oidc, None).validate().is_err());
        provider(Kind::Google, None).validate().unwrap();
    }
}
