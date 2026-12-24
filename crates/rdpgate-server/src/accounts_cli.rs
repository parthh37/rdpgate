//! The commands for users, sign-in services, computers behind this one and
//! WireGuard.

use clap::Subcommand;
use rdpgate_server::accounts::{self, Limits};
use rdpgate_server::log::local;
use rdpgate_server::oidc::{Kind, Provider};
use rdpgate_server::state::THIS_PC;
use rdpgate_server::{admin, wireguard};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub enum Cmd {
    /// Add a person who may sign in, with their own computers, codes and accounts
    UserAdd {
        name: String,
    },
    UserList,
    /// Remove a user with all their computers and passkeys; their open access closes
    UserRemove {
        name: String,
    },
    /// Turn a user off: nothing of theirs signs in and open access closes
    UserDisable {
        name: String,
    },
    UserEnable {
        name: String,
    },
    /// Print an invite: one line a new computer joins with (RDP Gate app, or
    /// `rdpgate join`). Works once
    UserInvite {
        name: String,
        /// How long it works
        #[arg(long, default_value_t = accounts::INVITE_HOURS)]
        hours: u32,
        /// Also replace their 6-digit codes, e.g. after losing the phone
        #[arg(long)]
        new_codes: bool,
        /// Cancel this user's unused invites instead
        #[arg(long)]
        cancel: bool,
    },
    /// Let a user sign in with their account at a service (see provider-set)
    UserLogin {
        name: String,
        /// google, microsoft, github, or the id given to provider-set
        provider: String,
        /// The account's e-mail address
        email: String,
        /// Take it away instead
        #[arg(long)]
        remove: bool,
    },
    /// Limit when and how long a user may have access ("none" removes a limit)
    UserLimits {
        name: String,
        /// Last day, e.g. 2027-01-31
        #[arg(long)]
        until: Option<String>,
        /// Hours in this server's time, e.g. "mon-fri 08:00-18:00, sat 10:00-14:00"
        #[arg(long)]
        hours: Option<String>,
        /// Longest session in hours
        #[arg(long)]
        max_hours: Option<String>,
        /// Windows account their app fills in for Remote Desktop
        #[arg(long)]
        windows_account: Option<String>,
    },
    /// Which computers a user may use: "this-pc" and names from computer-list
    UserComputers {
        name: String,
        #[arg(required = true)]
        computers: Vec<String>,
    },
    /// Set up signing in with Google, Microsoft, GitHub or another OpenID
    /// Connect service. Without --client-id it shows what to register there
    ProviderSet {
        /// google, microsoft, github or oidc
        #[arg(value_parser = ["google", "microsoft", "github", "oidc"])]
        kind: String,
        #[arg(long)]
        client_id: Option<String>,
        /// For oidc: the service's address, e.g. https://login.example.com
        #[arg(long)]
        issuer: Option<String>,
        /// For microsoft: only this organisation's accounts (tenant id or domain)
        #[arg(long)]
        tenant: Option<String>,
        /// Name on the sign-in button
        #[arg(long)]
        name: Option<String>,
        /// To set up several of the same kind
        #[arg(long)]
        id: Option<String>,
    },
    ProviderList,
    /// Remove a sign-in service, and everyone's accounts at it
    ProviderRemove {
        id: String,
    },
    /// List another computer on this network, to reach through this one
    ComputerAdd {
        name: String,
        /// Its name or address, with :port if Remote Desktop isn't on 3389
        address: String,
    },
    ComputerList,
    ComputerRemove {
        name: String,
    },
    /// Gateway only ("on"): Remote Desktop always goes through the sign-in
    /// port, the firewall never opens and the RDP port isn't forwarded
    TunnelOnly {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Turn WireGuard on or off (needs WireGuard for Windows on this PC)
    Wireguard {
        #[arg(value_parser = ["on", "off"])]
        state: String,
        /// UDP port (default: as before, or 51820)
        #[arg(long)]
        port: Option<u16>,
        /// Private network for the tunnel, ending in .0 (default: as before, or 10.77.0.0)
        #[arg(long)]
        network: Option<Ipv4Addr>,
        /// Name or address computers reach this PC at (default: as before, or
        /// its domain name, or this network's public address; "" clears it)
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Add a computer or phone to WireGuard and show its configuration, once
    WireguardAdd {
        name: String,
        /// Whose it is (default: the owner)
        #[arg(long)]
        user: Option<String>,
        /// Open Remote Desktop as soon as its tunnel is up, without signing in
        #[arg(long)]
        trusted: bool,
        /// Its own public key, so its private key never leaves it
        #[arg(long)]
        public_key: Option<String>,
        /// Write the configuration to this file instead of showing it
        #[arg(long)]
        out: Option<PathBuf>,
        /// Invert the QR code for terminals with a light background
        #[arg(long)]
        invert: bool,
    },
    WireguardList,
    WireguardRemove {
        name: String,
    },
}

/// "none" (or nothing) removes a limit.
fn clear(v: Option<String>) -> Option<String> {
    v.map(|v| if v.trim().eq_ignore_ascii_case("none") { String::new() } else { v })
}

pub fn run(cmd: Cmd, data: &Path) -> Result<(), String> {
    match cmd {
        Cmd::UserAdd { name } => {
            accounts::add_user(data, &name)?;
            println!("Added user {name:?}.");
            println!("Next, to let their computer in: rdpgate-server user-invite {name}");
            println!("For signing in with Google and others: rdpgate-server user-login {name} google someone@example.com");
        }
        Cmd::UserList => {
            let providers = accounts::providers(data)?;
            for u in accounts::users(data)? {
                let state = match &u.closed {
                    Some(_) if u.user.disabled => "  OFF",
                    Some(_) => "  (no access right now)",
                    None if u.owner => "  (owner)",
                    None => "",
                };
                println!("{}{state}", u.user.name);
                println!("    signs in with   {}", u.methods(&providers));
                for l in &u.user.logins {
                    println!("                    {} {}{}", l.provider, l.email, if l.subject.is_none() { " (not used yet)" } else { "" });
                }
                println!("    computers       {}", if u.devices.is_empty() { "none enrolled".into() } else { u.devices.join(", ") });
                println!("    may use         {}", if u.computers.is_empty() { "nothing".into() } else { u.computers.join(", ") });
                if u.passkeys + u.wireguard + u.invites > 0 {
                    println!("    also            {} passkey(s), {} WireGuard, {} open invite(s)", u.passkeys, u.wireguard, u.invites);
                }
                if !u.limits().is_empty() {
                    println!("    limits          {}", u.limits());
                }
                if let Some(a) = &u.user.windows_account {
                    println!("    Windows account {a}");
                }
            }
        }
        Cmd::UserRemove { name } => {
            accounts::remove_user(data, &name)?;
            println!("Removed {name:?} with their computers and passkeys. Open access of theirs closes within seconds.");
        }
        Cmd::UserDisable { name } => {
            accounts::set_user_enabled(data, &name, false)?;
            println!("{name:?} is off. Open access of theirs closes within seconds.");
        }
        Cmd::UserEnable { name } => {
            accounts::set_user_enabled(data, &name, true)?;
            println!("{name:?} can sign in again.");
        }
        Cmd::UserInvite { name, cancel: true, .. } => {
            println!("Cancelled {} invite(s) of {name:?}.", accounts::cancel_invites(data, &name)?);
        }
        Cmd::UserInvite { name, hours, new_codes, .. } => {
            let (line, expires) = accounts::invite(data, &name, hours, new_codes)?;
            println!("Invite for {name:?}: works for one computer, once, until {}.\n", local(expires));
            println!("{line}\n");
            println!("In the RDP Gate app on their computer, choose \"I have an invite\" and paste it");
            println!("(or run: rdpgate join). Send it privately: whoever uses it first signs in as {name:?}.");
        }
        Cmd::UserLogin { name, provider, email, remove } => {
            if remove {
                accounts::remove_login(data, &name, &provider, &email)?;
                println!("{name:?} can't sign in with {email} any more.");
            } else {
                accounts::add_login(data, &name, &provider, &email)?;
                println!("{name:?} can sign in with {email}.");
            }
        }
        Cmd::UserLimits { name, until, hours, max_hours, windows_account } => {
            let l = Limits { until: clear(until), hours: clear(hours), max_hours: clear(max_hours), windows_account: clear(windows_account) };
            accounts::set_user_limits(data, &name, &l)?;
            let u = accounts::users(data)?.into_iter().find(|u| u.user.name == name).ok_or("no such user")?;
            println!("{name}: {}", if u.limits().is_empty() { "no limits of their own".into() } else { u.limits() });
        }
        Cmd::UserComputers { name, computers } => {
            accounts::set_user_computers(data, &name, &computers)?;
            println!("{name:?} may use: {}", computers.join(", "));
        }
        Cmd::ProviderSet { kind, client_id, issuer, tenant, name, id } => {
            let kind = Kind::parse(&kind).ok_or("unknown kind of service")?;
            let Some(client_id) = client_id else { return register_help(data, kind) };
            let secret = Zeroizing::new(rpassword::prompt_password("Client secret: ").map_err(|e| e.to_string())?);
            println!("Checking the service…");
            let p = Provider {
                id: id.unwrap_or_default(),
                kind,
                name: name.unwrap_or_default(),
                client_id,
                client_secret: secret.to_string(),
                issuer,
                tenant,
            };
            accounts::set_provider(data, p)?;
            println!("Saved. Now say whose accounts may sign in: rdpgate-server user-login <user> {} someone@example.com", kind.id());
        }
        Cmd::ProviderList => {
            let list = accounts::providers(data)?;
            if list.is_empty() {
                println!("No sign-in services. Set one up with: rdpgate-server provider-set google");
            }
            for p in list {
                println!("{:<12} {:<20} client {}", p.id, p.name, p.client_id);
            }
        }
        Cmd::ProviderRemove { id } => {
            accounts::remove_provider(data, &id)?;
            println!("Removed {id:?}. Nobody can sign in with it any more.");
        }
        Cmd::ComputerAdd { name, address } => {
            accounts::add_computer(data, &name, &address)?;
            println!("Added {name:?}. Say who may use it, e.g.: rdpgate-server user-computers <user> {THIS_PC} {name}");
        }
        Cmd::ComputerList => {
            println!("{THIS_PC:<20} this computer");
            for c in accounts::computers(data)? {
                println!("{:<20} {} port {}", c.name, c.host, c.port);
            }
        }
        Cmd::ComputerRemove { name } => {
            accounts::remove_computer(data, &name)?;
            println!("Removed {name:?}.");
        }
        Cmd::TunnelOnly { state } => {
            accounts::set_tunnel_only(data, state == "on")?;
            if state == "on" {
                println!("Remote Desktop now goes through this server's sign-in port only. The firewall stays closed to everyone.");
                println!("If you forwarded the Remote Desktop port on the router by hand, remove that. Browsers and the Android app can't sign in this way.");
            } else {
                println!("Signing in opens the firewall for that address again. The app can still go through the server when asked to.");
            }
            restart();
        }
        Cmd::Wireguard { state, port, network, endpoint } => {
            if state == "off" {
                accounts::wireguard_off(data)?;
                println!("WireGuard is off. Its computers are kept for if you turn it on again.");
            } else {
                let w = accounts::wireguard_info(data)?;
                let port = port.unwrap_or(w.port);
                accounts::wireguard_on(data, port, network.unwrap_or(w.network), endpoint.or(w.endpoint).as_deref())?;
                println!("WireGuard is on, UDP port {port}. If the router isn't set up automatically, forward that port to this PC.");
                if !wireguard::installed() {
                    println!("{} RDP Gate uses it as soon as it's there.", wireguard::INSTALL_HINT);
                }
                println!("Next: rdpgate-server wireguard-add <name>");
            }
            restart();
        }
        Cmd::WireguardAdd { name, user, trusted, public_key, out, invert } => {
            let user = match user {
                Some(u) => u,
                None => admin::owner(data)?,
            };
            let p = accounts::add_peer(data, &name, &user, trusted, public_key.as_deref())?;
            println!("Added {name:?} for {user:?}.\n");
            if let Some(out) = out {
                rdpgate_core::keystore::write_private(&out, p.conf.as_bytes()).map_err(|e| format!("{}: {e}", out.display()))?;
                println!("Its configuration is in {}: import it in WireGuard on that computer, then delete it here.", out.display());
            } else {
                println!("{}", p.conf);
                if p.complete {
                    println!("Import this in WireGuard on that computer (save it as {name}.conf), or scan it with a phone:");
                    crate::print_qr(&p.conf, invert)?;
                    println!("It contains the computer's private key and isn't shown again.");
                }
            }
            if trusted {
                println!("Remote Desktop opens for it whenever its tunnel is up: anyone holding that computer gets as far as the Windows sign-in.");
            }
        }
        Cmd::WireguardList => {
            let w = accounts::wireguard_info(data)?;
            match (w.on, &w.status.error) {
                (false, _) => println!("WireGuard is off (rdpgate-server wireguard on)."),
                (true, Some(e)) => println!("WireGuard is on, but: {e}"),
                (true, None) => println!("WireGuard is on, UDP port {}.", w.port),
            }
            for p in &w.peers {
                let seen = match w.status.seen.get(&p.name) {
                    _ if w.status.connected(&p.name) => "connected".to_string(),
                    Some(t) => format!("last seen {}", local(*t)),
                    None => "never connected".into(),
                };
                println!("{:<20} {:<12} {:<16} {seen}{}", p.name, p.ip, p.user, if p.trusted { ", trusted" } else { "" });
            }
        }
        Cmd::WireguardRemove { name } => {
            accounts::remove_peer(data, &name)?;
            println!("Removed {name:?}. It's cut off within seconds.");
        }
    }
    Ok(())
}

fn restart() {
    match rdpgate_server::service::restart() {
        Ok(()) => println!("Service restarted."),
        Err(e) => println!("Restart the service to apply it: rdpgate-server service-restart ({e})"),
    }
}

/// What to do at the service before `provider-set … --client-id`.
fn register_help(data: &Path, kind: Kind) -> Result<(), String> {
    println!("Register this server with {} first:\n", kind.label());
    if let Some(url) = kind.console() {
        println!("  1. Open {url}");
    } else {
        println!("  1. Open your service's settings for applications (clients)");
    }
    println!("  2. Create {}, with these redirect addresses:\n", kind.app_type());
    for u in accounts::redirect_urls(data)? {
        println!("       {u}");
    }
    if let Some(note) = kind.note() {
        println!("\n     {note}");
    }
    println!("\n  3. Copy its client ID and a client secret, then run:\n");
    let extra = if kind == Kind::Oidc { " --issuer https://login.example.com" } else { "" };
    println!("       rdpgate-server provider-set {} --client-id <client ID>{extra}\n", kind.id());
    Ok(())
}
