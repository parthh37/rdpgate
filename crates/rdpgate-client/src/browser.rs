//! Signing in with Google, Microsoft and others: opens the service's page in
//! the browser and waits for it to come back to this computer.
//!
//! The server makes the sign-in and checks its result. All that passes
//! through here is a one-time code that is useless without the server's
//! secret and this computer's key.

use crate::Result;
use rdpgate_core::wire::OAUTH_PORT;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

/// How long someone has to finish in the browser (the server's limit too).
const WAIT: Duration = Duration::from_secs(600);
const MAX_HEAD: usize = 16 * 1024;

/// Listens for the browser coming back. Made before the page is opened.
pub(crate) struct Waiting(Vec<TcpListener>);

impl Waiting {
    pub async fn start() -> Result<Waiting> {
        // Browsers may take "localhost" as either address.
        let mut l = Vec::new();
        for ip in ["127.0.0.1", "[::1]"] {
            l.extend(TcpListener::bind(format!("{ip}:{OAUTH_PORT}")).await);
        }
        if l.is_empty() {
            return Err(format!("Another sign-in is waiting for the browser, or another program uses port {OAUTH_PORT} on this computer."));
        }
        Ok(Waiting(l))
    }

    /// The code the browser comes back with for the sign-in named `state`.
    pub async fn code(self, state: &str, cancel: &AtomicBool) -> Result<String> {
        let accept = async |l: Option<&TcpListener>| match l {
            Some(l) => l.accept().await,
            None => std::future::pending().await,
        };
        let deadline = tokio::time::Instant::now() + WAIT;
        while tokio::time::Instant::now() < deadline {
            if cancel.load(Ordering::SeqCst) {
                return Err("Cancelled.".into());
            }
            let got = tokio::select! {
                r = accept(self.0.first()) => r,
                r = accept(self.0.get(1)) => r,
                _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
            };
            // One at a time is enough: this is this computer's own browser.
            if let Ok((tcp, _)) = got
                && let Ok(Some(r)) = tokio::time::timeout(Duration::from_secs(5), answer(tcp, state)).await
            {
                return r;
            }
        }
        Err("Signing in in the browser took too long. Try again.".into())
    }
}

/// Answers one request; `Some` when it was the one waited for.
async fn answer(mut tcp: TcpStream, state: &str) -> Option<Result<String>> {
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < MAX_HEAD {
        match tcp.read(&mut buf).await {
            Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    let result = callback(&String::from_utf8_lossy(&head), state);
    let (status, text) = match &result {
        Some(Ok(_)) => ("200 OK", "Almost done. Go back to RDP Gate; you can close this tab."),
        Some(Err(_)) => ("200 OK", "Not signed in. Go back to RDP Gate to try again; you can close this tab."),
        None => ("404 Not Found", "Nothing here."),
    };
    let body = format!(
        "<!doctype html><meta charset=utf-8><meta name=color-scheme content=\"light dark\"><title>RDP Gate</title>\
         <p style=\"font:18px system-ui;text-align:center;margin-top:20vh\">{text}</p>"
    );
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tcp.write_all(reply.as_bytes()).await;
    let _ = tcp.shutdown().await;
    result
}

/// Reads "GET /callback?code=…&state=… HTTP/1.1". Anything else, or another
/// sign-in's state, is not for us.
fn callback(head: &str, state: &str) -> Option<Result<String>> {
    let mut first = head.lines().next()?.split(' ');
    let path = first.next().filter(|m| *m == "GET").and(first.next())?;
    let url = Url::parse("http://localhost").ok()?.join(path).ok()?;
    let get = |k: &str| url.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned()).filter(|v| !v.is_empty());
    if url.path() != "/callback" || state.is_empty() || get("state").as_deref() != Some(state) {
        return None;
    }
    Some(match (get("code"), get("error").as_deref()) {
        (Some(code), None) => Ok(code),
        (_, Some("access_denied")) | (None, None) => Err("Signing in was cancelled in the browser.".into()),
        (_, Some(e)) => {
            let why = get("error_description").unwrap_or_else(|| e.into());
            Err(format!("The service refused: {}", crate::clean(&why)))
        }
    })
}

/// The `state` in the page to open, after checking it's a web page.
pub(crate) fn state_of(page: &str) -> Result<String> {
    let url = Url::parse(page).ok().filter(|u| u.scheme() == "https" || u.host_str() == Some("127.0.0.1"));
    let url = url.ok_or("the server sent something that isn't a sign-in page")?;
    url.query_pairs().find(|(k, _)| k == "state").map(|(_, v)| v.into_owned()).ok_or_else(|| "the server's sign-in page is incomplete".into())
}

/// Opens `url` in the default browser.
pub fn open(url: &str) -> Result<()> {
    use std::process::Command;
    let r = if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        // No shell in between, so nothing in the address is interpreted.
        Command::new(format!(r"{root}\System32\rundll32.exe")).args(["url.dll,FileProtocolHandler", url]).spawn()
    } else if cfg!(target_os = "macos") {
        Command::new("/usr/bin/open").arg(url).spawn()
    } else {
        Command::new("xdg-open").arg(url).spawn()
    };
    r.map(|_| ()).map_err(|e| format!("Could not open the browser: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_right_sign_in_counts() {
        let get = |q: &str| callback(&format!("GET /callback?{q} HTTP/1.1\r\nHost: localhost\r\n\r\n"), "s1");
        assert_eq!(get("code=4%2Fab%20c&state=s1"), Some(Ok("4/ab c".into())));
        assert_eq!(get("code=x&state=other"), None);
        assert_eq!(get("code=x"), None);
        assert!(get("error=access_denied&state=s1").unwrap().unwrap_err().contains("cancelled"));
        assert!(get("error=server_error&error_description=Oh+no&state=s1").unwrap().unwrap_err().contains("Oh no"));
        assert_eq!(callback("GET /favicon.ico HTTP/1.1\r\n\r\n", "s1"), None);
        assert_eq!(callback("POST /callback?code=x&state=s1 HTTP/1.1\r\n\r\n", "s1"), None);
        assert_eq!(callback("", "s1"), None);
    }

    #[test]
    fn only_web_pages_are_opened() {
        assert_eq!(state_of("https://accounts.google.com/o/oauth2/v2/auth?client_id=a&state=xyz").unwrap(), "xyz");
        for bad in ["file:///c:/x?state=1", "http://example.com/?state=1", "calc.exe", "https://example.com/"] {
            assert!(state_of(bad).is_err(), "{bad}");
        }
    }
}
