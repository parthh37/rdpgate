//! The pages for users, sign-in services, the gateway and WireGuard.

use super::{Confirm, Done, Page, ServerApp, gap};
use eframe::egui::{self, RichText, TextEdit};
use rdpgate_server::accounts::{self, Limits, PeerSetup, UserInfo, WireGuardInfo};
use rdpgate_server::admin::{Overview, when};
use rdpgate_server::oidc::{Kind, Provider};
use rdpgate_server::state::{Computer, THIS_PC};

use rdpgate_ui::{self as theme, Qr, TEXT, Tone, card, muted, primary, titled_card};
use std::path::Path;
use zeroize::Zeroizing;

/// What these pages show and what is being typed into them.
#[derive(Default)]
pub struct Accounts {
    pub users: Vec<UserInfo>,
    pub providers: Vec<Provider>,
    pub computers: Vec<Computer>,
    pub wireguard: WireGuardInfo,
    new_user: String,
    /// The last invite made: for whom, the line, when it expires.
    invite: Option<(String, String, i64)>,
    editing: Option<UserForm>,
    service: Option<ServiceForm>,
    new_computer: (String, String),
    /// WireGuard's port and public name while they're being changed.
    wg_settings: Option<(u16, String)>,
    new_peer: PeerForm,
    /// A new WireGuard computer's setup, shown once.
    peer: Option<(String, PeerSetup, Option<Qr>)>,
}

/// One user's settings as they're edited.
struct UserForm {
    name: String,
    until: String,
    hours: String,
    max_hours: String,
    windows_account: String,
    computers: Vec<String>,
    provider: String,
    email: String,
}

struct ServiceForm {
    kind: Kind,
    /// The one being changed; empty for a new one.
    id: String,
    name: String,
    client_id: String,
    secret: Zeroizing<String>,
    /// Issuer or tenant.
    extra: String,
}

#[derive(Default)]
struct PeerForm {
    name: String,
    user: String,
    trusted: bool,
    public_key: String,
}

impl Accounts {
    pub fn refresh(&mut self, data: &Path) {
        self.users = accounts::users(data).unwrap_or_default();
        self.providers = accounts::providers(data).unwrap_or_default();
        self.computers = accounts::computers(data).unwrap_or_default();
        self.wireguard = accounts::wireguard_info(data).unwrap_or_default();
    }

    /// Shows a new computer's setup once; `None` if it couldn't be made.
    pub fn show_peer(&mut self, name: String, setup: PeerSetup) {
        let qr = setup.complete.then(|| Qr::new(&setup.conf).ok()).flatten();
        self.new_peer = PeerForm::default();
        self.peer = Some((name, setup, qr));
    }
}

fn field(ui: &mut egui::Ui, label: &str, text: &mut String, hint: &str, width: f32) -> egui::Response {
    let l = theme::field_label(ui, label);
    ui.add(TextEdit::singleline(text).hint_text(hint).desired_width(width)).labelled_by(l.id)
}

/// A choice of user; nothing to choose while there is only one.
pub fn user_choice(ui: &mut egui::Ui, id: &str, users: &[UserInfo], chosen: &mut String) {
    if !users.iter().any(|u| u.user.name == *chosen) {
        *chosen = users.first().map(|u| u.user.name.clone()).unwrap_or_default();
    }
    if users.len() > 1 {
        let l = theme::field_label(ui, "Whose it is");
        let box_ = egui::ComboBox::from_id_salt(id).selected_text(chosen.as_str()).width(200.0);
        let r = box_.show_ui(ui, |ui| {
            for u in users {
                ui.selectable_value(chosen, u.user.name.clone(), &u.user.name);
            }
        });
        r.response.labelled_by(l.id);
    }
}

impl ServerApp {
    /// Says how it went and shows the result.
    fn did(&mut self, r: Result<String, String>) -> bool {
        let ok = r.is_ok();
        self.say(r);
        self.refresh();
        ok
    }

    // ---- users ---------------------------------------------------------------

    pub(super) fn users_ui(&mut self, ui: &mut egui::Ui) {
        theme::page_title(ui, "Users", "Everyone has their own computers, codes and accounts, and only gets to the computers you give them.");
        titled_card(ui, "Add a person", None, |ui| {
            ui.horizontal(|ui| {
                ui.add(TextEdit::singleline(&mut self.accounts.new_user).hint_text("e.g. maria").desired_width(220.0));
                let name = self.accounts.new_user.trim().to_string();
                if ui.add_enabled(!name.is_empty(), primary("Add")).clicked()
                    && self.did(accounts::add_user(&self.data, &name).map(|()| format!("Added {name}. Next, invite their computer.")))
                {
                    self.accounts.new_user.clear();
                }
            });
            ui.label(muted("Windows still asks for a Windows account: give each person their own in Windows Settings > Accounts, and allow it to use Remote Desktop. Windows 10 and 11 let one person at a time use this PC over Remote Desktop.").small());
        });
        for u in self.accounts.users.clone() {
            gap(ui);
            self.user_card(ui, &u);
        }
    }

    fn user_card(&mut self, ui: &mut egui::Ui, u: &UserInfo) {
        let name = &u.user.name;
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(name).strong().size(16.0).color(TEXT));
                if u.owner {
                    theme::pill(ui, Tone::Info, "Owner");
                }
                match &u.closed {
                    Some(_) if u.user.disabled => {
                        theme::pill(ui, Tone::Bad, "Off");
                    }
                    Some(why) => {
                        theme::pill(ui, Tone::Warn, "No access right now").on_hover_text(why);
                    }
                    None => {}
                }
            });
            egui::Grid::new(("user", name)).num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
                let mut row = |what: &str, text: String| {
                    ui.label(muted(what));
                    ui.label(text);
                    ui.end_row();
                };
                let or = |s: String, empty: &str| if s.is_empty() { empty.to_string() } else { s };
                row("Signs in with", u.methods(&self.accounts.providers));
                row("Connects from", or(u.devices.join(", "), "no computer yet"));
                row("May use", or(u.computers.iter().map(|c| shown(c)).collect::<Vec<_>>().join(", "), "nothing"));
                if !u.limits().is_empty() {
                    row("Limits", u.limits());
                }
                if u.invites > 0 {
                    row("Invites", format!("{} not used yet", u.invites));
                }
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Invite a computer").on_hover_text("One line to paste into the RDP Gate app there. It works once, for 24 hours.").clicked() {
                    match accounts::invite(&self.data, name, accounts::INVITE_HOURS, false) {
                        Ok((line, expires)) => {
                            self.accounts.invite = Some((name.clone(), line, expires));
                            self.status = None;
                            self.refresh();
                        }
                        Err(e) => self.say(Err(e)),
                    }
                }
                if u.invites > 0 && ui.button("Cancel invites").clicked() {
                    self.accounts.invite = None;
                    let r = accounts::cancel_invites(&self.data, name).map(|n| format!("Cancelled {n} invite(s)."));
                    self.did(r);
                }
                let editing = self.accounts.editing.as_ref().is_some_and(|f| f.name == *name);
                if ui.button(if editing { "Close" } else { "Edit…" }).clicked() {
                    self.accounts.editing = (!editing).then(|| UserForm {
                        name: name.clone(),
                        until: u.user.until.map(accounts::day).unwrap_or_default(),
                        hours: u.user.hours.as_ref().map(|h| h.to_string()).unwrap_or_default(),
                        max_hours: u.user.max_hours.map(|h| h.to_string()).unwrap_or_default(),
                        windows_account: u.user.windows_account.clone().unwrap_or_default(),
                        computers: u.computers.clone(),
                        provider: self.accounts.providers.first().map(|p| p.id.clone()).unwrap_or_default(),
                        email: String::new(),
                    });
                }
                if ui.button(if u.user.disabled { "Turn on" } else { "Turn off" }).clicked() {
                    let on = u.user.disabled;
                    let said = if on { "can sign in again." } else { "is off. Access they have open closes within seconds." };
                    self.did(accounts::set_user_enabled(&self.data, name, on).map(|()| format!("{name} {said}")));
                }
                if !u.owner && ui.button("Remove…").clicked() {
                    self.confirm = Some(Confirm::RemoveUser(name.clone()));
                }
            });
            if let Some((_, line, expires)) = self.accounts.invite.clone().filter(|(n, ..)| n == name) {
                ui.add_space(6.0);
                ui.label(muted(format!(
                    "In the RDP Gate app on their computer: \"I have an invite\", then paste this. It works once, until {}. \
                     Send it privately: whoever uses it first signs in as {name}.",
                    when(Some(expires))
                )));
                theme::code_box(ui, &line, 3);
                if ui.button("Copy invite").clicked() {
                    ui.ctx().copy_text(line);
                }
            }
            if self.accounts.editing.as_ref().is_some_and(|f| f.name == *name) {
                ui.add_space(6.0);
                ui.separator();
                self.user_form(ui, u);
            }
        });
    }

    fn user_form(&mut self, ui: &mut egui::Ui, u: &UserInfo) {
        let Some(mut f) = self.accounts.editing.take() else { return };
        let mut open = true;
        ui.label(RichText::new("Accounts they sign in with").strong());
        if self.accounts.providers.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(muted("Set up Google, Microsoft or another service first."));
                if ui.link("Sign-in services").clicked() {
                    self.page = Page::Services;
                }
            });
        }
        for l in &u.user.logins {
            ui.horizontal(|ui| {
                let service = self.accounts.providers.iter().find(|p| p.id == l.provider).map_or(l.provider.as_str(), |p| p.name.as_str());
                ui.label(format!("{service}: {}", l.email));
                if l.subject.is_none() {
                    ui.label(muted("not used yet").small());
                }
                if ui.small_button("Remove").clicked() {
                    let r = accounts::remove_login(&self.data, &f.name, &l.provider, &l.email);
                    self.did(r.map(|()| format!("{} can't sign in with {} any more.", f.name, l.email)));
                }
            });
        }
        if !self.accounts.providers.is_empty() {
            ui.horizontal(|ui| {
                let list = &self.accounts.providers;
                let name = list.iter().find(|p| p.id == f.provider).map_or("Choose", |p| p.name.as_str());
                egui::ComboBox::from_id_salt("login-service").selected_text(name).show_ui(ui, |ui| {
                    for p in list {
                        ui.selectable_value(&mut f.provider, p.id.clone(), &p.name);
                    }
                });
                ui.add(TextEdit::singleline(&mut f.email).hint_text("someone@example.com").desired_width(240.0));
                if ui.add_enabled(!f.email.trim().is_empty(), egui::Button::new("Add account")).clicked()
                    && self.did(accounts::add_login(&self.data, &f.name, &f.provider, &f.email).map(|()| format!("{} can sign in with {}.", f.name, f.email.trim())))
                {
                    f.email.clear();
                }
            });
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Computers they may use").strong());
        ui.horizontal_wrapped(|ui| {
            for c in std::iter::once(THIS_PC).chain(self.accounts.computers.iter().map(|c| c.name.as_str())) {
                let mut on = f.computers.iter().any(|x| x == c);
                if ui.checkbox(&mut on, shown(c)).changed() {
                    f.computers.retain(|x| x != c);
                    if on {
                        f.computers.push(c.into());
                    }
                }
            }
        });
        ui.add_space(6.0);
        ui.label(RichText::new("Limits (empty for none)").strong());
        field(ui, "Hours, in this PC's time", &mut f.hours, "mon-fri 08:00-18:00, sat 10:00-14:00", 320.0);
        field(ui, "Last day", &mut f.until, "2027-01-31", 140.0);
        field(ui, "Longest session, in hours", &mut f.max_hours, "4", 140.0);
        field(ui, "Windows account their app fills in", &mut f.windows_account, r"PC-NAME\maria", 240.0);
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.add(primary("Save")).clicked() {
                let limits = Limits {
                    until: Some(f.until.clone()),
                    hours: Some(f.hours.clone()),
                    max_hours: Some(f.max_hours.clone()),
                    windows_account: Some(f.windows_account.clone()),
                };
                let r = accounts::set_user_limits(&self.data, &f.name, &limits)
                    .and_then(|()| accounts::set_user_computers(&self.data, &f.name, &f.computers));
                open = !self.did(r.map(|()| format!("Saved {}.", f.name)));
            }
            if ui.button("Cancel").clicked() {
                open = false;
            }
        });
        if open {
            self.accounts.editing = Some(f);
        }
    }

    // ---- sign-in services ----------------------------------------------------

    pub(super) fn services_ui(&mut self, ui: &mut egui::Ui) {
        theme::page_title(
            ui,
            "Sign-in services",
            "Let people sign in with an account they already have instead of a 6-digit code. You choose whose accounts, under Users. Their computer's key is still needed in the app.",
        );
        titled_card(ui, "Set up", None, |ui| {
            if self.accounts.providers.is_empty() {
                ui.label(muted("None yet."));
            }
            for p in self.accounts.providers.clone() {
                ui.horizontal(|ui| {
                    theme::dot(ui, Tone::Good);
                    ui.label(RichText::new(&p.name).strong());
                    let users = self.accounts.users.iter().filter(|u| u.user.logins.iter().any(|l| l.provider == p.id)).count();
                    ui.label(muted(format!("{users} user(s)")));
                    if ui.button("Change…").clicked() {
                        self.accounts.service = Some(ServiceForm {
                            kind: p.kind,
                            id: p.id.clone(),
                            name: p.name.clone(),
                            client_id: p.client_id.clone(),
                            secret: Zeroizing::default(),
                            extra: p.issuer.clone().or(p.tenant.clone()).unwrap_or_default(),
                        });
                    }
                    if ui.button("Remove…").clicked() {
                        self.confirm = Some(Confirm::RemoveService(p.id.clone(), p.name.clone()));
                    }
                });
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for kind in Kind::ALL {
                    let taken = kind != Kind::Oidc && self.accounts.providers.iter().any(|p| p.id == kind.id());
                    let label = if kind == Kind::Oidc { "Another service…".to_string() } else { format!("{}…", kind.label()) };
                    if !taken && ui.button(label).clicked() {
                        self.accounts.service = Some(ServiceForm {
                            kind,
                            id: String::new(),
                            name: String::new(),
                            client_id: String::new(),
                            secret: Zeroizing::default(),
                            extra: String::new(),
                        });
                        self.status = None;
                    }
                }
            });
        });
        let Some(mut f) = self.accounts.service.take() else { return };
        let mut open = true;
        gap(ui);
        titled_card(ui, f.kind.label(), None, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("1. Create");
                ui.label(f.kind.app_type());
                match f.kind.console() {
                    Some(url) => ui.hyperlink_to("here", url),
                    None => ui.label("in your service's settings"),
                };
                ui.label("with these redirect addresses:");
            });
            for url in accounts::redirect_urls(&self.data).unwrap_or_default() {
                ui.horizontal(|ui| {
                    ui.monospace(&url);
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(url);
                    }
                });
            }
            if let Some(note) = f.kind.note() {
                ui.label(muted(note).small());
            }
            ui.add_space(6.0);
            ui.label("2. Copy the client ID and a client secret it gives you:");
            field(ui, "Client ID", &mut f.client_id, "", 420.0);
            let l = theme::field_label(ui, "Client secret");
            let hint = if f.id.is_empty() { "" } else { "leave empty to keep the one saved" };
            ui.add(TextEdit::singleline(&mut *f.secret).password(true).hint_text(hint).desired_width(420.0)).labelled_by(l.id);
            match f.kind {
                Kind::Oidc => {
                    field(ui, "Issuer address", &mut f.extra, "https://login.example.com", 420.0);
                    field(ui, "Name on the button", &mut f.name, "e.g. Company account", 240.0);
                }
                Kind::Microsoft => {
                    field(ui, "Organisation (optional)", &mut f.extra, "tenant id or domain; empty for any Microsoft account", 420.0);
                    ui.label(muted("For work or school accounts, enter your organisation: without it Microsoft doesn't confirm their addresses.").small());
                }
                _ => {}
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let ready = self.busy.is_none() && !f.client_id.trim().is_empty() && (!f.id.is_empty() || !f.secret.trim().is_empty());
                if ui.add_enabled(ready, primary("Save")).clicked() {
                    // Another service of the "other" kind gets an id of its own.
                    let count = self.accounts.providers.iter().filter(|p| p.kind == f.kind).count();
                    let id = match f.kind {
                        _ if !f.id.is_empty() => f.id.clone(),
                        Kind::Oidc if count > 0 => format!("oidc{}", rdpgate_core::random_token::<3>().replace(['-', '_'], "x").to_lowercase()),
                        k => k.id().to_string(),
                    };
                    let p = Provider {
                        id,
                        kind: f.kind,
                        name: f.name.clone(),
                        client_id: f.client_id.clone(),
                        client_secret: f.secret.to_string(),
                        issuer: (f.kind == Kind::Oidc).then(|| f.extra.clone()),
                        tenant: (f.kind == Kind::Microsoft).then(|| f.extra.clone()),
                    };
                    let data = self.data.clone();
                    let ctx = ui.ctx().clone();
                    self.run(&ctx, "Checking the service…", move || Done::ServiceSaved(accounts::set_provider(&data, p)));
                }
                if ui.button("Cancel").clicked() {
                    open = false;
                }
            });
        });
        if open {
            self.accounts.service = Some(f);
        }
    }

    /// The service was saved: close its form, and say what's next.
    pub(super) fn service_saved(&mut self, r: Result<(), String>) {
        if r.is_ok() {
            self.accounts.service = None;
        }
        self.say(r.map(|()| "Saved. Now add people's accounts under Users > Edit.".into()));
    }

    // ---- gateway -------------------------------------------------------------

    pub(super) fn gateway_ui(&mut self, ui: &mut egui::Ui, o: &Overview) {
        let ctx = ui.ctx().clone();
        theme::page_title(
            ui,
            "Gateway",
            "Remote Desktop can go through this PC's sign-in port instead of an opening in the firewall. That way it also reaches other computers on this network.",
        );
        titled_card(ui, "Computers behind this PC", Some("They need Remote Desktop on, and to accept it from this PC. Nobody can use one until you give it to them under Users."), |ui| {
            for c in self.accounts.computers.clone() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&c.name).strong());
                    ui.monospace(format!("{}:{}", c.host, c.port));
                    let users: Vec<&str> =
                        self.accounts.users.iter().filter(|u| u.user.may_reach(&c.name)).map(|u| u.user.name.as_str()).collect();
                    ui.label(muted(if users.is_empty() { "nobody may use it yet".into() } else { format!("used by {}", users.join(", ")) }));
                    if ui.button("Remove").clicked() {
                        self.did(accounts::remove_computer(&self.data, &c.name).map(|()| format!("Removed {}.", c.name)));
                    }
                });
            }
            let (mut name, mut address) = std::mem::take(&mut self.accounts.new_computer);
            field(ui, "Name", &mut name, "e.g. office", 200.0);
            field(ui, "Name or address on this network", &mut address, "192.168.1.20 or office-pc", 280.0);
            ui.add_space(4.0);
            let ready = !name.trim().is_empty() && !address.trim().is_empty();
            if ui.add_enabled(ready, primary("Add computer")).clicked()
                && self.did(accounts::add_computer(&self.data, &name, &address).map(|()| format!("Added {}. Give it to people under Users > Edit.", name.trim())))
            {
                (name, address) = Default::default();
            }
            self.accounts.new_computer = (name, address);
        });
        gap(ui);
        titled_card(ui, "Gateway only", None, |ui| {
            let mut on = o.tunnel_only;
            if ui.add_enabled(self.busy.is_none(), egui::Checkbox::new(&mut on, "Never open the firewall: everyone goes through this PC")).changed() {
                match accounts::set_tunnel_only(&self.data, on) {
                    Ok(()) => self.restart(&ctx, if on { "The firewall stays closed to everyone now." } else { "Signing in opens the firewall again." }),
                    Err(e) => self.say(Err(e)),
                }
            }
            ui.label(muted(
                "The strictest setup: the Remote Desktop port needs no forwarding, and nobody who shares a network with someone signed in gets \
                 near it. Browsers and the Android app can't sign in this way, and access opened in the firewall before closes.",
            ).small());
        });
    }

    // ---- WireGuard -----------------------------------------------------------

    pub(super) fn wireguard_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let w = self.accounts.wireguard.clone();
        theme::page_title(
            ui,
            "WireGuard",
            "Optional: a VPN to this PC only. The WireGuard app on a computer or phone connects, then people sign in as usual, through the tunnel.",
        );
        card(ui, |ui| {
            ui.horizontal(|ui| {
                match (w.on, w.installed, &w.status.error) {
                    (false, ..) => theme::pill(ui, Tone::Neutral, "Off"),
                    (true, false, _) => theme::pill(ui, Tone::Bad, "WireGuard isn't installed"),
                    (true, true, Some(_)) => theme::pill(ui, Tone::Bad, "Problem"),
                    (true, true, None) if w.status.up => theme::pill(ui, Tone::Good, "On"),
                    _ => theme::pill(ui, Tone::Warn, "Starting…"),
                };
                if let Some(a) = w.address.filter(|_| w.on) {
                    ui.label(muted(format!("This PC is {a} in the tunnel, UDP port {}.", w.port)));
                }
            });
            if !w.installed {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Install WireGuard for Windows on this PC first:");
                    ui.hyperlink_to("wireguard.com/install", "https://www.wireguard.com/install/");
                });
            } else if let Some(e) = &w.status.error {
                ui.label(muted(e).small());
            }
            let (mut port, mut endpoint) = self.accounts.wg_settings.take().unwrap_or((w.port, w.endpoint.clone().unwrap_or_default()));
            let l = theme::field_label(ui, "UDP port (forwarded to this PC automatically where the router allows it)");
            ui.add(egui::DragValue::new(&mut port).range(1..=65535)).labelled_by(l.id);
            field(ui, "Name computers reach this PC at (optional)", &mut endpoint, "its domain name, or this network's public address", 340.0);
            let changed = (port, endpoint.trim()) != (w.port, w.endpoint.as_deref().unwrap_or_default());
            if changed {
                self.accounts.wg_settings = Some((port, endpoint.clone()));
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let label = if w.on { "Save" } else { "Turn on" };
                if ui.add_enabled(self.busy.is_none() && (changed || !w.on), primary(label)).clicked() {
                    match accounts::wireguard_on(&self.data, port, w.network, Some(&endpoint)) {
                        Ok(()) => {
                            self.accounts.wg_settings = None;
                            self.restart(&ctx, "WireGuard is on.");
                        }
                        Err(e) => self.say(Err(e)),
                    }
                }
                if w.on && ui.add_enabled(self.busy.is_none(), egui::Button::new("Turn off")).clicked() {
                    match accounts::wireguard_off(&self.data) {
                        Ok(()) => self.restart(&ctx, "WireGuard is off; its computers are kept."),
                        Err(e) => self.say(Err(e)),
                    }
                }
            });
        });
        if !w.on {
            return;
        }
        gap(ui);
        titled_card(ui, "Computers and phones", None, |ui| {
            for p in &w.peers {
                ui.horizontal(|ui| {
                    let on = w.status.connected(&p.name);
                    theme::dot(ui, if on { Tone::Good } else { Tone::Neutral });
                    ui.label(RichText::new(&p.name).strong());
                    let seen = match w.status.seen.get(&p.name) {
                        _ if on => "connected".to_string(),
                        Some(t) => format!("last seen {}", when(Some(*t))),
                        None => "never connected".into(),
                    };
                    ui.label(muted(format!("{}  ·  {}  ·  {seen}", p.user, p.ip)));
                    let mut trusted = p.trusted;
                    if ui.checkbox(&mut trusted, "Trusted").on_hover_text(TRUSTED_HELP).changed() {
                        let said = if trusted { "Remote Desktop opens for it whenever its tunnel is up." } else { "It signs in like the others now." };
                        self.did(accounts::set_peer_trusted(&self.data, &p.name, trusted).map(|()| format!("{}: {said}", p.name)));
                    }
                    if ui.button("Remove").clicked() {
                        self.did(accounts::remove_peer(&self.data, &p.name).map(|()| format!("Removed {}. It's cut off within seconds.", p.name)));
                    }
                });
            }
            let mut f = std::mem::take(&mut self.accounts.new_peer);
            field(ui, "Name", &mut f.name, "e.g. phone", 200.0);
            user_choice(ui, "peer-user", &self.accounts.users, &mut f.user);
            field(ui, "Its own public key (optional)", &mut f.public_key, "empty: a key is made for it here", 400.0);
            ui.checkbox(&mut f.trusted, "Trusted: open Remote Desktop as soon as its tunnel is up").on_hover_text(TRUSTED_HELP);
            ui.add_space(4.0);
            if ui.add_enabled(self.busy.is_none() && !f.name.trim().is_empty(), primary("Add")).clicked() {
                let (data, name, user, trusted, key) = (self.data.clone(), f.name.trim().to_string(), f.user.clone(), f.trusted, f.public_key.clone());
                self.run(&ctx, "Adding it…", move || {
                    Done::PeerAdded(accounts::add_peer(&data, &name, &user, trusted, Some(&key)).map(|p| (name, p)))
                });
            }
            self.accounts.new_peer = f;
        });
        let Some((name, setup, qr)) = &self.accounts.peer else { return };
        let mut close = false;
        gap(ui);
        titled_card(ui, &format!("Set {name} up"), Some("Shown once. Anyone who has it can connect as this computer."), |ui| {
            if let Some(qr) = qr {
                ui.label("On a phone: in the WireGuard app, add a tunnel from this QR code.");
                theme::draw_qr(ui, qr, 3.0);
            }
            ui.label("On a computer: in WireGuard, add an empty tunnel and paste this over what's there.");
            theme::code_box(ui, &setup.conf, 10);
            if !setup.complete {
                ui.label(muted("Put that computer's own private key in the PrivateKey line there."));
            }
            ui.horizontal(|ui| {
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(setup.conf.clone());
                }
                close = ui.button("Done").clicked();
            });
        });
        if close {
            self.accounts.peer = None;
        }
    }
}

const TRUSTED_HELP: &str = "Its tunnel being up is enough: no passphrase, code or account. Anyone holding that computer or phone \
    gets as far as the Windows sign-in, so use it only for ones you trust.";

/// A computer's name as people know it.
fn shown(name: &str) -> String {
    if name == THIS_PC { "this PC".into() } else { name.into() }
}
