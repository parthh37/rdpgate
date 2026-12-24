//! RDP Gate desktop app for macOS and Windows: set up this computer's device
//! key once, then sign in with passphrase + 6-digit code and Remote Desktop
//! opens. Shares its settings folder with the `rdpgate` command-line tool.

#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui::{self, RichText, TextEdit};
use ed25519_dalek::SigningKey;
use rdpgate_client::settings::{COLORS, Choice, Display, SCALES};
use rdpgate_client::gateway::THIS_PC;
use rdpgate_client::{self as client, FollowEvent, Grant, Identity, Joined, RdpCheck, RdpSettings, winpass};
use rdpgate_core::update::{Available, Component};
use rdpgate_ui::{self as theme, MUTED, Qr, Tone, muted, primary, primary_wide};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use zeroize::Zeroizing;

/// Passed to the relaunched app when Direct3D couldn't start (Windows).
const OPENGL_ARG: &str = "--opengl";

fn main() -> eframe::Result {
    rdpgate_core::update::cleanup_previous();
    let opengl = !cfg!(windows) || std::env::args().any(|a| a == OPENGL_ARG);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("RDP Gate")
            .with_inner_size([500.0, 640.0])
            .with_min_inner_size([420.0, 520.0]),
        #[cfg(windows)]
        renderer: if opengl { eframe::Renderer::Glow } else { eframe::Renderer::Wgpu },
        ..Default::default()
    };
    let result = eframe::run_native("RDP Gate", options, Box::new(|cc| {
        theme::apply(&cc.egui_ctx);
        Ok(Box::new(GateApp::new()))
    }));
    // A window can only be opened once per process, so try OpenGL in a new one.
    if result.is_err()
        && !opengl
        && let Ok(exe) = std::env::current_exe()
        && std::process::Command::new(exe).arg(OPENGL_ARG).spawn().is_ok()
    {
        return Ok(());
    }
    result
}

/// The steps of getting a computer ready, shown at the top of each.
const STEPS: [&str; 3] = ["Create key", "Enroll", "Connect"];

enum Screen {
    Setup,
    Enroll(Identity),
    /// Joined with an invite: the codes that came with it, shown once.
    Codes(Joined, Option<Qr>),
    Main,
}

struct Session {
    grant: Grant,
    key: SigningKey,
    check: RdpCheck,
    /// Remote Desktop was started (not when access opened by itself at launch).
    launched: bool,
    /// Auto mode, while it is following this computer's address.
    follower: Option<Follower>,
    /// Other computers opened through the server too. Dropping one closes it.
    also: Vec<Grant>,
}

impl Session {
    /// Remote Desktop is running through this program right now.
    fn carries(&self) -> bool {
        std::iter::once(&self.grant).chain(&self.also).filter_map(|g| g.through.as_ref()).any(|g| g.in_use())
    }
}

/// Auto mode, in a thread of its own so it keeps following this computer's
/// address while the window is minimised (egui doesn't repaint then).
/// Dropping it stops the thread.
struct Follower {
    rx: Receiver<FollowEvent>,
    stop: Arc<AtomicBool>,
}

impl Drop for Follower {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Starts auto mode for `grant` if the server turned it on for this computer.
fn start_follow(ctx: &egui::Context, dir: PathBuf, grant: &Grant, key: SigningKey) -> Option<Follower> {
    grant.auto.as_ref()?;
    let cfg = client::load_config(&dir).ok()?;
    let (tx, rx) = channel();
    let stop = Arc::new(AtomicBool::new(false));
    let (grant, flag, ctx) = (grant.clone(), stop.clone(), ctx.clone());
    std::thread::spawn(move || {
        let Ok(rt) = rt() else { return };
        rt.block_on(client::keep_following(&dir, &cfg, &key, grant, &flag, |ev| {
            let _ = tx.send(ev);
            ctx.request_repaint();
        }));
    });
    Some(Follower { rx, stop })
}

/// Checks the Remote Desktop certificate, writes the connection file and,
/// with `open`, opens Remote Desktop for a fresh grant.
fn launch(dir: &std::path::Path, cfg: &client::ClientConfig, grant: Grant, key: SigningKey, open: bool) -> Result<Box<Session>, String> {
    // A certificate mismatch is an error: never launch into an interception.
    let check = rt()?.block_on(client::verify_rdp(&grant))?;
    let rdp_file = client::write_rdp_file(dir, cfg, &grant)?;
    if open {
        client::launch_rdp(&rdp_file)?;
    }
    Ok(Box::new(Session { grant, key, check, launched: open, follower: None, also: vec![] }))
}

/// A computer's name as people know it.
fn computer_name(name: &str) -> &str {
    if name == THIS_PC { "The server itself" } else { name }
}

/// Self-update progress, shown as a banner.
enum Upd {
    Idle,
    Checking,
    UpToDate,
    Available(Box<Available>),
    Installing,
    Installed { version: String, relaunch: PathBuf },
    Failed(String),
}

enum UpdMsg {
    Checked(Result<Option<Available>, String>),
    Installed(Result<(String, PathBuf), String>),
}

/// Starts the freshly installed version and quits this one.
fn relaunch(target: &std::path::Path) {
    let started = if cfg!(target_os = "macos") {
        std::process::Command::new("/usr/bin/open").arg("-n").arg(target).spawn()
    } else {
        std::process::Command::new(target).spawn()
    };
    if started.is_ok() {
        std::process::exit(0);
    }
}

/// Results of work done off the UI thread (Argon2 and the network are slow).
enum Done {
    Created(Result<Identity, String>),
    SignedIn(Result<Box<Session>, String>),
    Locked(Result<String, String>),
    Joined(Result<Joined, String>),
    /// The server said how this computer's user can sign in.
    Asked(Result<client::Profile, String>),
    /// Another computer was opened in the same session.
    Also(Result<Grant, String>),
}

struct GateApp {
    dir: PathBuf,
    screen: Screen,
    // setup form
    device: String,
    username: String,
    pass1: Zeroizing<String>,
    pass2: Zeroizing<String>,
    // server card
    card_text: String,
    /// Joining with an invite instead of a server card.
    invite: String,
    has_invite: bool,
    // sign-in form
    passphrase: Zeroizing<String>,
    code: String,
    /// This computer is remembered (kept signed in, or auto mode): Connect
    /// needs no passphrase or code.
    remembered: bool,
    /// Show the passphrase and code form even so.
    use_code: bool,
    /// "Keep me signed in" on the sign-in form.
    keep_signed_in: bool,
    /// Open access for this computer's address as soon as the app starts,
    /// once, when it is remembered.
    open_at_start: bool,
    /// Remote Desktop settings, as saved.
    rdp: RdpSettings,
    /// The Windows account Remote Desktop signs in with, as typed.
    win_user: String,
    win_pass: Zeroizing<String>,
    /// A Windows password is saved in the system's credential store.
    win_saved: bool,
    session: Option<Session>,
    /// Waiting for a sign-in in the browser; set it to stop waiting.
    in_browser: Option<Arc<AtomicBool>>,
    /// Asking before closing the window would cut Remote Desktop off.
    closing: bool,
    quit: bool,
    busy: Option<&'static str>,
    status: Option<(bool, String)>,
    rx: Option<Receiver<Done>>,
    upd: Upd,
    upd_rx: Option<Receiver<UpdMsg>>,
    upd_started: bool,
}

fn default_device_name() -> String {
    // GUI apps on macOS get no HOSTNAME variable; ask the system instead.
    let mac_name = || {
        std::process::Command::new("/usr/sbin/scutil")
            .args(["--get", "LocalHostName"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or(())
    };
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| if cfg!(target_os = "macos") { mac_name() } else { Err(()) })
        .unwrap_or_else(|_| "my-computer".into());
    let s: String = raw
        .trim_end_matches(".local")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .take(32)
        .collect();
    if s.trim_matches('-').is_empty() { "my-computer".into() } else { s }
}

/// A grid row: `label`, then a drop-down of every choice of its kind.
fn choice<T: Choice>(ui: &mut egui::Ui, label: &str, value: &mut T) {
    ui.label(label);
    egui::ComboBox::from_id_salt(label).selected_text(value.label()).show_ui(ui, |ui| {
        for &c in T::ALL {
            ui.selectable_value(value, c, c.label());
        }
    });
    ui.end_row();
}

fn rt() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())
}

impl GateApp {
    fn new() -> Self {
        let dir = client::default_dir();
        let screen = if client::is_set_up(&dir) { Screen::Main } else { Screen::Setup };
        let remembered = client::trust::is_remembered(&dir);
        let cfg = client::load_config(&dir).ok();
        GateApp {
            remembered,
            use_code: false,
            // Remembered by auto mode before this option existed: ticked too.
            keep_signed_in: remembered || cfg.as_ref().is_some_and(|c| c.keep_signed_in),
            open_at_start: remembered,
            rdp: cfg.as_ref().map(|c| c.rdp.clone()).unwrap_or_default(),
            win_user: cfg.and_then(|c| c.rdp_username).unwrap_or_default(),
            win_pass: Default::default(),
            win_saved: winpass::is_saved(&dir),
            dir,
            screen,
            device: default_device_name(),
            username: String::new(),
            pass1: Default::default(),
            pass2: Default::default(),
            card_text: String::new(),
            invite: String::new(),
            has_invite: false,
            passphrase: Default::default(),
            code: String::new(),
            session: None,
            in_browser: None,
            closing: false,
            quit: false,
            busy: None,
            status: None,
            rx: None,
            upd: Upd::Idle,
            upd_rx: None,
            upd_started: false,
        }
    }

    fn start_update_check(&mut self, ctx: &egui::Context) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        client::mark_update_checked(&self.dir);
        std::thread::spawn(move || {
            let _ = tx.send(UpdMsg::Checked(client::check_update()));
            ctx.request_repaint();
        });
        self.upd = Upd::Checking;
        self.upd_rx = Some(rx);
    }

    fn start_update_install(&mut self, ctx: &egui::Context, av: Available) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = client::install_update(&av, Component::App).map(|p| (av.version.to_string(), p));
            let _ = tx.send(UpdMsg::Installed(r));
            ctx.request_repaint();
        });
        self.upd = Upd::Installing;
        self.upd_rx = Some(rx);
    }

    /// Checks once a day at launch (if enabled, and only once set up, so
    /// first-time setup is never interrupted) and installs automatically
    /// when the user allowed it.
    fn poll_update(&mut self, ctx: &egui::Context, auto_check: bool) {
        if auto_check && !self.upd_started {
            self.upd_started = true;
            if client::load_config(&self.dir).map(|c| client::update_due(&c)).unwrap_or(false) {
                self.start_update_check(ctx);
            }
        }
        let Some(rx) = &self.upd_rx else { return };
        let Ok(msg) = rx.try_recv() else { return };
        self.upd_rx = None;
        match msg {
            UpdMsg::Checked(Ok(None)) => self.upd = Upd::UpToDate,
            UpdMsg::Checked(Ok(Some(av))) => {
                let auto = client::load_config(&self.dir).map(|c| c.auto_update).unwrap_or(false);
                if auto {
                    self.start_update_install(ctx, av);
                } else {
                    self.upd = Upd::Available(Box::new(av));
                }
            }
            UpdMsg::Installed(Ok((version, relaunch))) => self.upd = Upd::Installed { version, relaunch },
            UpdMsg::Checked(Err(e)) | UpdMsg::Installed(Err(e)) => self.upd = Upd::Failed(e),
        }
    }

    fn update_banner(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        match &self.upd {
            Upd::Installed { version, relaunch: target } => {
                let target = target.clone();
                theme::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        theme::pill(ui, Tone::Good, &format!("Updated to {version}"));
                        if ui.button("Restart now").clicked() {
                            relaunch(&target);
                        }
                    });
                });
            }
            Upd::Available(av) => {
                let av = (**av).clone();
                theme::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        theme::pill(ui, Tone::Info, &format!("Version {} is available", av.version));
                        if ui.button("Install update").clicked() {
                            self.start_update_install(&ctx, av);
                        }
                    });
                });
            }
            Upd::Installing => {
                theme::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Installing update…");
                    });
                });
            }
            _ => return,
        }
        ui.add_space(10.0);
    }

    /// Version and "Check for updates", at the bottom of every screen.
    fn update_footer(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(muted(format!("RDP Gate {}", client::VERSION)).small());
            match &self.upd {
                Upd::Checking => {
                    ui.spinner();
                }
                Upd::UpToDate => {
                    ui.label(muted("You have the latest version.").small());
                }
                Upd::Failed(e) => {
                    ui.label(RichText::new(format!("Update: {e}")).small().color(theme::BAD));
                }
                _ => {}
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let busy = matches!(self.upd, Upd::Checking | Upd::Installing);
                if ui.add_enabled(!busy, egui::Button::new("Check for updates").small()).clicked() {
                    let ctx = ui.ctx().clone();
                    self.start_update_check(&ctx);
                }
            });
        });
    }

    fn run(&mut self, ctx: &egui::Context, label: &'static str, job: impl FnOnce() -> Done + Send + 'static) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(job());
            ctx.request_repaint();
        });
        self.rx = Some(rx);
        self.busy = Some(label);
        self.status = None;
    }

    /// Opens access for this remembered computer, with no passphrase or code,
    /// and with `open_rdp` Remote Desktop too.
    fn connect(&mut self, ctx: &egui::Context, cfg: &client::ClientConfig, label: &'static str, open_rdp: bool) {
        let (dir, cfg) = (self.dir.clone(), cfg.clone());
        self.run(ctx, label, move || {
            Done::SignedIn((|| {
                let (grant, key) = rt()?.block_on(client::open_remembered(&dir, &cfg))?;
                launch(&dir, &cfg, grant, key, open_rdp)
            })())
        });
    }

    /// What auto mode found since the last frame.
    fn poll_follow(&mut self) {
        let Some(s) = self.session.as_mut() else { return };
        let ev = match &s.follower {
            Some(f) => f.rx.try_recv().ok(),
            None => s.grant.through.as_ref().filter(|g| g.ended() && !s.carries()).map(|_| FollowEvent::Closed),
        };
        let Some(ev) = ev else { return };
        match ev {
            FollowEvent::Moved { grant, check, .. } => {
                self.status = Some((true, format!("This computer's address changed. Access moved to {} automatically.", grant.ip)));
                (s.grant, s.check) = (grant, check);
            }
            FollowEvent::Closed => {
                self.session = None;
                self.remembered = client::trust::is_remembered(&self.dir);
                let again = if self.remembered { " You're still signed in: Connect opens it again." } else { "" };
                self.status = Some((true, format!("Access has closed.{again}")));
            }
            FollowEvent::Ended(e) => {
                s.follower = None;
                s.grant.auto = None;
                self.remembered = client::trust::is_remembered(&self.dir);
                self.status = Some((false, format!("Access no longer follows this computer's address: {e}")));
            }
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.rx else { return };
        let Ok(done) = rx.try_recv() else { return };
        self.rx = None;
        self.busy = None;
        self.in_browser = None;
        match done {
            Done::Joined(Ok(j)) => {
                self.invite.clear();
                self.has_invite = false;
                self.pass1 = Default::default();
                self.pass2 = Default::default();
                self.passphrase = Default::default();
                self.win_user = client::load_config(&self.dir).ok().and_then(|c| c.rdp_username).unwrap_or_default();
                self.status = Some((true, format!("Joined as {}.", j.profile.user)));
                self.screen = match &j.otpauth {
                    Some(uri) => {
                        let qr = Qr::new(uri).ok();
                        Screen::Codes(j, qr)
                    }
                    None => Screen::Main,
                };
            }
            Done::Joined(Err(e)) => {
                // The key may have been made before the server was asked:
                // only the invite is left to do then.
                if matches!(self.screen, Screen::Setup)
                    && let Ok(id) = client::identity(&self.dir)
                {
                    self.passphrase = std::mem::take(&mut self.pass1);
                    self.pass2 = Default::default();
                    self.screen = Screen::Enroll(id);
                }
                self.status = Some((false, e));
            }
            Done::Asked(Ok(p)) => {
                let services: Vec<&str> = p.services().map(|m| m.name.as_str()).collect();
                if services.is_empty() {
                    self.status = Some((true, "Only 6-digit codes are set up for you. The person who runs the server can add Google, Microsoft and others.".into()));
                }
            }
            Done::Also(Ok(g)) => {
                self.status = Some((true, format!("Opening {}.", g.other_computer().unwrap_or("the server"))));
                if let Some(s) = &mut self.session {
                    // One of each; opening it again reuses the way there.
                    if !s.also.iter().any(|a| a.other_computer() == g.other_computer()) {
                        s.also.push(g);
                    }
                }
            }
            Done::Asked(Err(e)) | Done::Also(Err(e)) => self.status = Some((false, e)),
            Done::Created(Ok(id)) => {
                self.win_user = self.username.trim().to_string();
                self.pass1 = Default::default();
                self.pass2 = Default::default();
                self.screen = Screen::Enroll(id);
            }
            Done::SignedIn(Ok(s)) => {
                let msg = match (&s.check, s.launched) {
                    _ if s.grant.through.is_some() => match s.grant.other_computer() {
                        Some(name) => format!("Signed in. {name} is reached through your server."),
                        None => "Signed in. Remote Desktop goes through your server.".into(),
                    },
                    (RdpCheck::Verified, true) => format!("Access open for {}. Remote Desktop verified and opening…", s.grant.ip),
                    (RdpCheck::Verified, false) => format!("Access open for {}. Remote Desktop verified: connect whenever you like.", s.grant.ip),
                    (RdpCheck::Unchecked(why), _) => {
                        format!("Access open for {}. Couldn't verify the Remote Desktop certificate ({why}).", s.grant.ip)
                    }
                };
                let newly = s.grant.remembered && !self.remembered;
                let msg = if newly {
                    format!("{msg} You'll stay signed in: next time, RDP Gate opens access as soon as it starts.")
                } else if let Some(why) = client::not_kept(&s.grant).filter(|_| self.keep_signed_in) {
                    format!("{msg} Couldn't keep you signed in: {why}")
                } else {
                    msg
                };
                self.status = Some((true, msg));
                self.passphrase = Default::default();
                self.code.clear();
                self.use_code = false;
                self.remembered = client::trust::is_remembered(&self.dir);
                let mut s = *s;
                s.follower = start_follow(ctx, self.dir.clone(), &s.grant, s.key.clone());
                self.session = Some(s);
            }
            Done::Locked(Ok(ip)) => {
                self.status = Some((true, format!("Access closed for {ip}.")));
                self.session = None;
            }
            Done::SignedIn(Err(e)) => {
                // Connecting may have found this computer is no longer remembered.
                self.remembered = client::trust::is_remembered(&self.dir);
                self.status = Some((false, e));
            }
            Done::Created(Err(e)) | Done::Locked(Err(e)) => self.status = Some((false, e)),
        }
    }

    fn setup_ui(&mut self, ui: &mut egui::Ui) {
        theme::steps(ui, &STEPS, 0);
        ui.add_space(12.0);
        theme::titled_card(
            ui,
            "Set up this computer",
            Some("RDP Gate creates a private key for this computer. You enroll it on the server once; after that this computer can sign in."),
            |ui| {
                ui.checkbox(&mut self.has_invite, "I have an invite");
                if self.has_invite {
                    self.invite_box(ui);
                }
                ui.add_space(4.0);
                theme::field_label(ui, "This computer");
                ui.add(TextEdit::singleline(&mut self.device).hint_text("macbook").desired_width(f32::INFINITY));
                theme::field_label(ui, "Windows user (optional)");
                ui.add(TextEdit::singleline(&mut self.username).hint_text("the account you sign in to Windows with").desired_width(f32::INFINITY));
                theme::field_label(ui, "Passphrase");
                ui.add(
                    TextEdit::singleline(&mut *self.pass1)
                        .password(true)
                        .hint_text(format!("at least {} characters", client::MIN_PASSPHRASE))
                        .desired_width(f32::INFINITY),
                );
                theme::field_label(ui, "Repeat passphrase");
                ui.add(TextEdit::singleline(&mut *self.pass2).password(true).desired_width(f32::INFINITY));
                ui.add_space(2.0);
                ui.label(muted("The passphrase encrypts the key on this computer. It is never sent anywhere and cannot be recovered.").small());
                ui.add_space(8.0);
                let label = if self.has_invite { "Join" } else { "Create device key" };
                if primary_wide(ui, self.busy.is_none(), label).clicked() {
                    if *self.pass1 != *self.pass2 {
                        self.status = Some((false, "The passphrases don't match.".into()));
                    } else if self.has_invite {
                        let (dir, pass, device) = (self.dir.clone(), self.pass1.clone(), self.device.trim().to_string());
                        let user = Some(self.username.trim().to_string()).filter(|u| !u.is_empty());
                        let invite = self.invite.clone();
                        let ctx = ui.ctx().clone();
                        self.run(&ctx, "Joining…", move || {
                            Done::Joined((|| {
                                // Before making a key for it.
                                rdpgate_core::wire::Invite::decode(&invite)?;
                                client::create_device(&dir, &device, user, &pass, false)?;
                                let key = client::unlock(&dir, &pass)?;
                                rt()?.block_on(client::join(&dir, &key, &invite))
                            })())
                        });
                    } else {
                        let (dir, pass, device) = (self.dir.clone(), self.pass1.clone(), self.device.trim().to_string());
                        let user = Some(self.username.trim().to_string());
                        let ctx = ui.ctx().clone();
                        self.run(&ctx, "Creating key…", move || Done::Created(client::create_device(&dir, &device, user, &pass, false)));
                    }
                }
            },
        );
    }

    fn invite_box(&mut self, ui: &mut egui::Ui) {
        ui.add(
            TextEdit::multiline(&mut self.invite)
                .hint_text("rdpgate-invite:…")
                .font(egui::TextStyle::Monospace)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .margin(egui::Margin::symmetric(10, 8)),
        );
    }

    /// Joining a server with an invite, for a computer that has its key.
    fn invite_ui(&mut self, ui: &mut egui::Ui) {
        self.invite_box(ui);
        theme::field_label(ui, "This computer");
        ui.add(TextEdit::singleline(&mut self.device).desired_width(f32::INFINITY));
        theme::field_label(ui, "Passphrase");
        ui.add(TextEdit::singleline(&mut *self.passphrase).password(true).desired_width(f32::INFINITY));
        ui.add_space(4.0);
        let ready = self.busy.is_none() && !self.invite.trim().is_empty() && !self.passphrase.is_empty();
        if ui.add_enabled(ready, primary("Join")).clicked() {
            let (dir, pass, device, invite) = (self.dir.clone(), self.passphrase.clone(), self.device.trim().to_string(), self.invite.clone());
            let ctx = ui.ctx().clone();
            self.run(&ctx, "Joining…", move || {
                Done::Joined((|| {
                    rdpgate_core::wire::Invite::decode(&invite)?;
                    let key = client::unlock(&dir, &pass)?;
                    client::rename_device(&dir, &device)?;
                    rt()?.block_on(client::join(&dir, &key, &invite))
                })())
            });
        }
    }

    /// The 6-digit codes that came with an invite. Returns true when done.
    fn codes_ui(&mut self, ui: &mut egui::Ui, joined: &Joined, qr: Option<&Qr>) -> bool {
        theme::titled_card(
            ui,
            "Your 6-digit codes",
            Some("Scan this with an authenticator app on your phone (Google or Microsoft Authenticator, 1Password, …). Signing in needs a code from it."),
            |ui| {
                if let Some(qr) = qr {
                    theme::draw_qr(ui, qr, 4.0);
                }
                if let Some(key) = joined.code_key() {
                    ui.label(muted("Or type this key into the app instead:"));
                    ui.label(RichText::new(key).monospace());
                }
                ui.label(RichText::new("It isn't shown again, and anyone who has it can make your codes.").small().color(theme::WARN));
                ui.add_space(6.0);
                primary_wide(ui, true, "I've added it").clicked()
            },
        )
    }

    /// Paste box for the server card. Returns true once a valid card is saved.
    fn card_ui(&mut self, ui: &mut egui::Ui) -> bool {
        ui.add(
            TextEdit::multiline(&mut self.card_text)
                .hint_text("rdpgate-card:…")
                .font(egui::TextStyle::Monospace)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .margin(egui::Margin::symmetric(10, 8)),
        );
        if ui.add_enabled(!self.card_text.trim().is_empty(), primary("Save server card")).clicked() {
            match client::set_card(&self.dir, &self.card_text) {
                Ok(fp) => {
                    self.status = Some((true, format!("Server card saved. Server key fingerprint {fp}.")));
                    self.card_text.clear();
                    return true;
                }
                Err(e) => self.status = Some((false, e)),
            }
        }
        false
    }

    fn enroll_ui(&mut self, ui: &mut egui::Ui, id: &Identity) {
        theme::steps(ui, &STEPS, 1);
        ui.add_space(12.0);
        ui.checkbox(&mut self.has_invite, "I have an invite");
        if self.has_invite {
            theme::titled_card(ui, "Join with an invite", None, |ui| self.invite_ui(ui));
            return;
        }
        theme::titled_card(
            ui,
            "1  Add this computer on the server",
            Some("On the server, open RDP Gate Server > Computers and paste this into Add a computer (or run it in PowerShell as Administrator)."),
            |ui| {
                // One line that never wraps: a wrapped copy pastes into PowerShell
                // as two commands, and the key alone is "not recognized".
                theme::code_line(ui, &id.enroll_command());
                ui.horizontal(|ui| {
                    if ui.button("Copy command").clicked() {
                        ui.ctx().copy_text(id.enroll_command());
                        self.status = Some((true, "Copied. Paste it into RDP Gate Server > Computers on the server.".into()));
                    }
                    ui.label(RichText::new(&id.fingerprint).monospace().small().color(MUTED));
                });
                ui.label(muted("The server shows this fingerprint too; check they match.").small());
            },
        );
        ui.add_space(10.0);
        let saved = theme::titled_card(ui, "2  Paste the server card", Some("The server shows it once the computer is added."), |ui| self.card_ui(ui));
        if saved {
            self.screen = Screen::Main;
        }
    }

    fn main_ui(&mut self, ui: &mut egui::Ui) {
        let cfg = match client::load_config(&self.dir) {
            Ok(c) => c,
            Err(e) => {
                theme::notice(ui, Tone::Bad, &e, false);
                return;
            }
        };
        let server = match client::card(&cfg) {
            Ok(c) => rdpgate_core::wire::fingerprint(&c.server_key())[..9].to_string(),
            Err(_) => {
                theme::steps(ui, &STEPS, 1);
                ui.add_space(12.0);
                ui.checkbox(&mut self.has_invite, "I have an invite");
                if self.has_invite {
                    theme::titled_card(ui, "Join with an invite", None, |ui| self.invite_ui(ui));
                    return;
                }
                theme::titled_card(
                    ui,
                    "Paste the server card",
                    Some("RDP Gate Server > Computers on the server shows it."),
                    |ui| self.card_ui(ui),
                );
                return;
            }
        };

        if let Some(s) = &self.session {
            let (grant, key) = (s.grant.clone(), s.key.clone());
            let verified = s.check == RdpCheck::Verified;
            let through = s.grant.through.is_some();
            let following = s.follower.is_some() && !through;
            let to = computer_name(s.grant.other_computer().unwrap_or(THIS_PC)).to_string();
            // Every other computer of theirs, one click away.
            let others: Vec<String> = match &cfg.profile {
                Some(p) if through => {
                    let open = s.grant.other_computer().unwrap_or(THIS_PC);
                    p.computers.iter().filter(|c| *c != open).cloned().collect()
                }
                _ => vec![],
            };
            let (ip, left, held) = (s.grant.ip.to_string(), client::minutes_left(s.grant.expires), s.grant.while_connected());
            theme::card(ui, |ui| {
                ui.horizontal(|ui| {
                    theme::pill(ui, Tone::Good, "Access open");
                    if verified {
                        theme::pill(ui, Tone::Info, "Certificate verified");
                    }
                    if following {
                        theme::pill(ui, Tone::Info, "Follows your IP");
                    }
                });
                ui.add_space(6.0);
                if through {
                    ui.label(muted("Connected through your server to"));
                    ui.label(RichText::new(&to).size(22.0).strong().color(theme::TEXT));
                    ui.label(muted("Keep RDP Gate open: Remote Desktop runs through it."));
                } else {
                    ui.label(muted("Remote Desktop is open for"));
                    ui.label(RichText::new(&ip).monospace().size(26.0).strong().color(theme::TEXT));
                }
                ui.label(muted(format!("Start Remote Desktop within {left}. {held}")));
                if following {
                    ui.label(muted(
                        "If this computer's IP address changes, RDP Gate notices within seconds and moves access with it. \
                         Keep RDP Gate open (minimised is fine).",
                    ));
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    // Written again, so changed settings apply.
                    if ui.add(primary("Open Remote Desktop")).clicked()
                        && let Err(e) = client::write_rdp_file(&self.dir, &cfg, &grant).and_then(|f| client::launch_rdp(&f))
                    {
                        self.status = Some((false, e));
                    }
                    if self.win_saved
                        && !winpass::fills_in()
                        && ui.add(egui::Button::new("Copy Windows password").min_size(egui::vec2(0.0, 36.0))).clicked()
                    {
                        self.status = Some(match winpass::copy_for_paste(&self.dir) {
                            Ok(()) => (true, "Copied. Paste it when Windows App asks; the clipboard is cleared in 45 seconds.".into()),
                            Err(e) => (false, e),
                        });
                    }
                    if ui.add_enabled(self.busy.is_none(), egui::Button::new("Close access now").min_size(egui::vec2(0.0, 36.0))).clicked() {
                        let (dir, cfg, grant) = (self.dir.clone(), cfg.clone(), grant.clone());
                        let ctx = ui.ctx().clone();
                        self.run(&ctx, "Closing…", move || {
                            Done::Locked(rt().and_then(|rt| rt.block_on(client::lock_grant(&dir, &cfg, &key, &grant))))
                        });
                    }
                });
                if !others.is_empty() {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(muted("Also open"));
                        for name in others {
                            if ui.add_enabled(self.busy.is_none(), egui::Button::new(computer_name(&name))).clicked() {
                                self.open_also(ui.ctx(), &cfg, &grant, name);
                            }
                        }
                    });
                }
            });
            ui.add_space(10.0);
            if !through {
                theme::notice(
                    ui,
                    Tone::Warn,
                    "Anyone who shares your public IP (same Wi-Fi or mobile carrier) can reach the Windows login screen until access closes. They still need your Windows password.",
                    false,
                );
            }
            self.connection_ui(ui);
            return;
        }

        if self.remembered && !self.use_code {
            // Kept signed in: open access for wherever this computer is now,
            // as soon as the app starts. Remote Desktop opens on Connect.
            if std::mem::take(&mut self.open_at_start) && self.busy.is_none() {
                let ctx = ui.ctx().clone();
                self.connect(&ctx, &cfg, "Opening access for this computer's IP address…", false);
            }
            theme::card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(RichText::new("Connect to Remote Desktop").strong().size(16.0).color(theme::TEXT));
                        ui.label(muted(format!("{}  ·  server {server}", cfg.device)).small());
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        theme::pill(ui, Tone::Info, "Signed in");
                    });
                });
                ui.add_space(6.0);
                ui.label(muted(
                    "You're signed in on this computer: no passphrase or code until its hardware changes. \
                     RDP Gate opens access for its IP address when it starts, and moves it when that address changes.",
                ));
                self.computer_ui(ui, &cfg);
                ui.add_space(8.0);
                let go = ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (primary_wide(ui, self.busy.is_none(), "Connect").clicked() || go) && self.busy.is_none() {
                    let ctx = ui.ctx().clone();
                    self.connect(&ctx, &cfg, "Finding your server and connecting…", true);
                }
                ui.add_space(2.0);
                if ui.add(egui::Button::new(muted("Sign in another way instead").small()).frame(false)).clicked() {
                    self.use_code = true;
                }
            });
            self.details_ui(ui, &cfg);
            return;
        }

        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new("Sign in to Remote Desktop").strong().size(16.0).color(theme::TEXT));
                    ui.label(muted(format!("{}  ·  server {server}", cfg.device)).small());
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    theme::pill(ui, Tone::Neutral, "Closed");
                });
            });
            ui.add_space(10.0);
            self.computer_ui(ui, &cfg);
            theme::field_label(ui, "Passphrase");
            ui.add(TextEdit::singleline(&mut *self.passphrase).password(true).desired_width(f32::INFINITY));
            // Codes too while the server hasn't said, and with nothing else.
            let services: Vec<_> = cfg.profile.iter().flat_map(|p| p.services()).cloned().collect();
            let codes = services.is_empty() || cfg.profile.as_ref().is_some_and(|p| p.has_codes());
            if codes {
                theme::field_label(ui, "6-digit code");
                ui.add(
                    TextEdit::singleline(&mut self.code)
                        .char_limit(6)
                        .hint_text("from your authenticator app")
                        .font(egui::FontId::monospace(18.0))
                        .desired_width(f32::INFINITY),
                );
            }
            ui.add_space(4.0);
            if client::trust::supported()
                && ui
                    .checkbox(&mut self.keep_signed_in, "Keep me signed in on this computer")
                    .on_hover_text(
                        "No passphrase or code next time, until this computer's hardware changes. RDP Gate then opens access \
                         for this computer's IP address as soon as it starts. Anyone using your account on this computer \
                         can do the same, so only tick this on a computer you keep locked.",
                    )
                    .changed()
            {
                if let Err(e) = client::set_keep_signed_in(&self.dir, self.keep_signed_in) {
                    self.status = Some((false, e));
                }
                // Unticking it signs this computer out.
                self.remembered = client::trust::is_remembered(&self.dir);
            }
            ui.add_space(8.0);
            let submit = codes && ui.input(|i| i.key_pressed(egui::Key::Enter)) && self.code.len() == 6;
            if ((codes && primary_wide(ui, self.busy.is_none(), "Sign in and open Remote Desktop").clicked()) || submit) && self.busy.is_none() {
                let (dir, pass, code) = (self.dir.clone(), self.passphrase.clone(), self.code.trim().to_string());
                let (ctx, cfg) = (ui.ctx().clone(), client::ClientConfig { keep_signed_in: self.keep_signed_in, ..cfg.clone() });
                self.run(&ctx, "Finding your server and signing in…", move || {
                    let result = (|| {
                        let key = client::unlock(&dir, &pass)?;
                        let grant = rt()?.block_on(client::sign_in(&dir, &cfg, &key, &code))?;
                        launch(&dir, &cfg, grant, key, true)
                    })();
                    Done::SignedIn(result)
                });
            }
            for m in &services {
                ui.add_space(4.0);
                let button = egui::Button::new(RichText::new(format!("Sign in with {}", m.name)).strong()).min_size(egui::vec2(ui.available_width(), 38.0));
                let ready = self.busy.is_none() && !self.passphrase.is_empty();
                if ui.add_enabled(ready, button).on_disabled_hover_text("Type your passphrase first: it unlocks this computer's key.").clicked() {
                    self.sign_in_with(ui.ctx(), &cfg, m.id.clone());
                }
            }
            if services.is_empty()
                && ui
                    .add_enabled(!self.passphrase.is_empty() && self.busy.is_none(), egui::Button::new(muted("Other ways to sign in").small()).frame(false))
                    .on_hover_text("Asks the server whether you can sign in with Google, Microsoft or another account.")
                    .on_disabled_hover_text("Type your passphrase first.")
                    .clicked()
            {
                let (dir, cfg, pass) = (self.dir.clone(), cfg.clone(), self.passphrase.clone());
                let ctx = ui.ctx().clone();
                self.run(&ctx, "Asking your server…", move || {
                    Done::Asked(client::unlock(&dir, &pass).and_then(|key| rt()?.block_on(client::info(&dir, &cfg, &key))))
                });
            }
            if self.remembered && ui.add(egui::Button::new(muted("Back to one-click Connect").small()).frame(false)).clicked() {
                self.use_code = false;
            }
        });
        self.details_ui(ui, &cfg);
    }

    /// Signs in with an account at a service, in the browser.
    fn sign_in_with(&mut self, ctx: &egui::Context, cfg: &client::ClientConfig, service: String) {
        let (dir, pass) = (self.dir.clone(), self.passphrase.clone());
        let cfg = client::ClientConfig { keep_signed_in: self.keep_signed_in, ..cfg.clone() };
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        self.run(ctx, "Finish signing in in your browser…", move || {
            Done::SignedIn((|| {
                let key = client::unlock(&dir, &pass)?;
                let grant = rt()?.block_on(client::sign_in_with(&dir, &cfg, &key, &service, client::browser::open, &flag))?;
                launch(&dir, &cfg, grant, key, true)
            })())
        });
        self.in_browser = Some(cancel);
    }

    /// Opens another computer behind the server in the same session.
    fn open_also(&mut self, ctx: &egui::Context, cfg: &client::ClientConfig, grant: &Grant, name: String) {
        // Opened before: its way there is still up.
        let known = self.session.iter().flat_map(|s| &s.also).find(|g| g.other_computer().unwrap_or(THIS_PC) == name).cloned();
        let (dir, cfg, grant) = (self.dir.clone(), cfg.clone(), grant.clone());
        let job = move || {
            let grant = match known {
                Some(g) => g,
                None => grant.to_computer(&name)?,
            };
            rt()?.block_on(client::verify_rdp(&grant))?;
            client::launch_rdp(&client::write_rdp_file(&dir, &cfg, &grant)?)?;
            Ok(grant)
        };
        self.run(ctx, "Opening…", move || Done::Also(job()));
    }

    /// Which computer to connect to, for people who may use several.
    fn computer_ui(&mut self, ui: &mut egui::Ui, cfg: &client::ClientConfig) {
        let Some(p) = cfg.profile.as_ref().filter(|p| p.computers.len() > 1) else { return };
        theme::field_label(ui, "Computer");
        let mut chosen = cfg.target().to_string();
        egui::ComboBox::from_id_salt("computer").selected_text(computer_name(&chosen)).width(ui.available_width()).show_ui(ui, |ui| {
            for c in &p.computers {
                ui.selectable_value(&mut chosen, c.clone(), computer_name(c));
            }
        });
        if chosen != cfg.target()
            && let Err(e) = client::set_route(&self.dir, Some(&chosen), cfg.through_server)
        {
            self.status = Some((false, e));
        }
    }

    /// "Remote Desktop settings": the Windows sign-in and the options written
    /// into the connection file. Changes are saved straight away.
    fn connection_ui(&mut self, ui: &mut egui::Ui) {
        ui.add_space(10.0);
        let before = self.rdp.clone();
        theme::card(ui, |ui| {
            egui::CollapsingHeader::new(RichText::new("Remote Desktop settings").strong()).show(ui, |ui| {
                self.windows_sign_in_ui(ui);
                let s = &mut self.rdp;

                ui.separator();
                ui.label(RichText::new("Display").strong());
                egui::Grid::new("display").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    choice(ui, "Show the remote desktop", &mut s.display);
                    if s.display == Display::Window {
                        ui.label("Window size");
                        ui.horizontal(|ui| {
                            let mut custom = s.width != 0;
                            if ui.checkbox(&mut custom, "Custom").changed() {
                                (s.width, s.height) = if custom { (1600, 900) } else { (0, 0) };
                            }
                            if custom {
                                ui.add(egui::DragValue::new(&mut s.width).range(200..=8192));
                                ui.label("×");
                                ui.add(egui::DragValue::new(&mut s.height).range(200..=8192));
                            } else {
                                ui.label(muted("match this screen"));
                            }
                        });
                        ui.end_row();
                    }
                    choice(ui, "When the window is resized", &mut s.resize);
                    ui.label("Scale");
                    let scale = |v: u32| if v == 0 { "Match this computer".to_string() } else { format!("{v}%") };
                    egui::ComboBox::from_id_salt("scale").selected_text(scale(s.scale)).show_ui(ui, |ui| {
                        for v in SCALES {
                            ui.selectable_value(&mut s.scale, v, scale(v));
                        }
                    });
                    ui.end_row();
                    ui.label("Colours");
                    egui::ComboBox::from_id_salt("colors").selected_text(format!("{}-bit", s.colors)).show_ui(ui, |ui| {
                        for v in COLORS {
                            ui.selectable_value(&mut s.colors, v, format!("{v}-bit"));
                        }
                    });
                    ui.end_row();
                    choice(ui, "Windows key combinations go to", &mut s.keys);
                });
                ui.checkbox(&mut s.connection_bar, "Show the connection bar in full screen");

                ui.separator();
                ui.label(RichText::new("This computer's devices").strong());
                egui::Grid::new("sound").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    choice(ui, "Sound from the remote computer", &mut s.audio);
                });
                ui.checkbox(&mut s.clipboard, "Clipboard (copy and paste between the two)");
                ui.checkbox(&mut s.microphone, "Microphone");
                ui.checkbox(&mut s.cameras, "Cameras");
                ui.checkbox(&mut s.drives, "Drives (all of this computer's disks)");
                ui.checkbox(&mut s.printers, "Printers");
                ui.checkbox(&mut s.smart_cards, "Smart cards");
                ui.label(muted("Each one shared lets the remote computer use it while you're connected.").small());

                ui.separator();
                ui.label(RichText::new("Experience").strong());
                egui::Grid::new("speed").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    choice(ui, "Connection speed", &mut s.speed);
                });
                ui.checkbox(&mut s.wallpaper, "Desktop background");
                ui.checkbox(&mut s.font_smoothing, "Font smoothing");
                ui.checkbox(&mut s.visual_effects, "Window animations and themes");
                ui.checkbox(&mut s.auto_reconnect, "Reconnect if the connection drops");

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.add_enabled(*s != RdpSettings::default(), egui::Button::new("Restore defaults").small()).clicked() {
                        *s = RdpSettings::default();
                    }
                    ui.label(muted("Applied each time RDP Gate opens Remote Desktop.").small());
                });
            });
        });
        if self.rdp != before
            && let Err(e) = client::set_rdp_settings(&self.dir, &self.rdp)
        {
            self.status = Some((false, e));
        }
    }

    /// The Windows account, and "Remember my Windows password".
    fn windows_sign_in_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Windows sign-in").strong());
        theme::field_label(ui, "Windows user");
        let edit = ui.add(TextEdit::singleline(&mut self.win_user).hint_text("the account you sign in to Windows with").desired_width(f32::INFINITY));
        if edit.lost_focus() {
            let saved = client::load_config(&self.dir).ok().and_then(|c| c.rdp_username).unwrap_or_default();
            if self.win_user.trim() != saved {
                let had = self.win_saved;
                if let Err(e) = client::set_rdp_username(&self.dir, &self.win_user) {
                    self.status = Some((false, e));
                }
                self.win_saved = winpass::is_saved(&self.dir);
                if had && !self.win_saved {
                    self.status = Some((true, "Windows user changed, so the saved password was forgotten.".into()));
                }
            }
        }
        if !winpass::supported() {
            return;
        }
        if self.win_saved {
            ui.horizontal(|ui| {
                theme::pill(ui, Tone::Good, "Password saved");
                ui.label(muted(format!("in {}", winpass::store_name())).small());
            });
            if !winpass::fills_in() {
                ui.label(
                    muted(
                        "Windows App can't take a password from another app, so it still asks. \
                         Use Copy Windows password, then paste it.",
                    )
                    .small(),
                );
            }
            if ui.button("Forget saved password").clicked() {
                winpass::forget(&self.dir);
                self.win_saved = winpass::is_saved(&self.dir);
                self.status = Some((true, "Saved Windows password forgotten. Remote Desktop asks for it again.".into()));
            }
            return;
        }
        theme::field_label(ui, "Windows password");
        ui.add(TextEdit::singleline(&mut *self.win_pass).password(true).desired_width(f32::INFINITY));
        let how = if winpass::fills_in() {
            "Kept in Windows Credential Manager, never in a file. Remote Desktop then signs in by itself."
        } else {
            "Kept in the macOS Keychain, never in a file. Windows App can't take it from another app, \
             so RDP Gate copies it for you to paste."
        };
        ui.label(muted(how).small());
        let ready = !self.win_user.trim().is_empty() && !self.win_pass.is_empty();
        if ui.add_enabled(ready, egui::Button::new("Remember my Windows password")).clicked() {
            match winpass::save(&self.dir, &self.win_user, &self.win_pass) {
                Ok(()) => {
                    self.win_user = self.win_user.trim().to_string();
                    self.status = Some((true, format!("Windows password saved in {}.", winpass::store_name())));
                }
                Err(e) => self.status = Some((false, e)),
            }
            self.win_pass = Default::default();
            self.win_saved = winpass::is_saved(&self.dir);
        }
    }

    /// "This computer and server", below the sign-in card.
    fn details_ui(&mut self, ui: &mut egui::Ui, cfg: &client::ClientConfig) {
        self.connection_ui(ui);
        ui.add_space(10.0);
        theme::card(ui, |ui| {
            egui::CollapsingHeader::new(RichText::new("This computer and server").strong()).show(ui, |ui| {
                if let Ok(id) = client::identity(&self.dir) {
                    ui.label(muted("Device key"));
                    ui.label(RichText::new(&id.fingerprint).monospace().small());
                    if ui.button("Copy enrollment command").clicked() {
                        ui.ctx().copy_text(id.enroll_command());
                        self.status = Some((true, "Copied. Paste it into RDP Gate Server > Computers on the server.".into()));
                    }
                }
                if let Some(a) = cfg.last_known {
                    ui.label(muted(format!("Server last seen at {a}")));
                }
                if self.remembered {
                    ui.separator();
                    ui.label(muted("You're signed in on this computer: it connects without a passphrase or code."));
                    if ui.button("Sign out (forget this computer)").clicked() {
                        if let Err(e) = client::set_keep_signed_in(&self.dir, false) {
                            client::trust::forget(&self.dir);
                            self.status = Some((false, e));
                        }
                        self.keep_signed_in = false;
                        self.remembered = client::trust::is_remembered(&self.dir);
                        self.status = Some((true, "Forgotten. Next time, sign in with your passphrase and code.".into()));
                    }
                }
                ui.separator();
                let mut through = cfg.through_server;
                if ui
                    .checkbox(&mut through, "Always go through the server")
                    .on_hover_text(
                        "Remote Desktop then runs inside RDP Gate's own connection instead of an opening in the server's firewall. \
                         Nobody else on your network can reach the Windows sign-in, and it works where the Remote Desktop port is \
                         blocked. RDP Gate must stay open meanwhile.",
                    )
                    .changed()
                    && let Err(e) = client::set_route(&self.dir, cfg.computer.as_deref(), through)
                {
                    self.status = Some((false, e));
                }
                ui.separator();
                let mut auto = cfg.auto_update;
                if ui.checkbox(&mut auto, "Update automatically (signed updates only)").changed() {
                    let _ = client::set_auto_update(&self.dir, auto);
                }
                ui.separator();
                ui.label(muted("Replace the server card:"));
                self.card_ui(ui);
            });
        });
    }

    /// Closing the window ends Remote Desktop when it runs through here, so
    /// ask first. Checked often enough to notice when a session ends too.
    fn closing_ui(&mut self, ctx: &egui::Context) {
        let Some(s) = self.session.as_ref().filter(|s| s.grant.through.is_some()) else {
            self.closing = false;
            return;
        };
        ctx.request_repaint_after(std::time::Duration::from_secs(1));
        if ctx.input(|i| i.viewport().close_requested()) && !self.quit && s.carries() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.closing = true;
        }
        if !self.closing {
            return;
        }
        egui::Modal::new(egui::Id::unique("closing")).show(ctx, |ui| {
            ui.set_max_width(360.0);
            ui.heading("Disconnect Remote Desktop?");
            ui.label("It runs through RDP Gate, so closing this window ends the connection. Your programs there stay open.");
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.add(primary("Disconnect and close")).clicked() {
                    self.quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if ui.button("Keep open").clicked() {
                    self.closing = false;
                }
            });
        });
    }

    /// What the top bar says about this computer.
    fn state_pill(&self) -> (Tone, &'static str) {
        match self.screen {
            Screen::Setup => (Tone::Neutral, "Not set up"),
            Screen::Enroll(_) => (Tone::Warn, "Enrolling"),
            Screen::Codes(..) => (Tone::Good, "Joined"),
            Screen::Main if self.session.is_some() => (Tone::Good, "Access open"),
            Screen::Main => (Tone::Info, "Ready"),
        }
    }
}

impl eframe::App for GateApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll(&ctx);
        self.poll_follow();
        self.poll_update(&ctx, matches!(self.screen, Screen::Main));
        self.closing_ui(&ctx);
        let bar = egui::Frame::new().fill(theme::BAR).inner_margin(egui::Margin::symmetric(16, 10));
        egui::Panel::top("brand").frame(bar).show(ui, |ui| {
            ui.horizontal(|ui| {
                theme::brand(ui, "RDP Gate", "Remote Desktop, closed until it's you");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (tone, text) = self.state_pill();
                    theme::pill(ui, tone, text);
                });
            });
        });
        egui::Panel::bottom("updates").frame(bar.inner_margin(egui::Margin::symmetric(16, 6))).show(ui, |ui| {
            self.update_footer(ui);
        });
        let body = egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::same(16));
        egui::CentralPanel::default().frame(body).show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                self.update_banner(ui);
                match &self.screen {
                    Screen::Setup => self.setup_ui(ui),
                    Screen::Enroll(id) => {
                        let id = id.clone();
                        self.enroll_ui(ui, &id);
                    }
                    Screen::Codes(..) => {
                        // Taken out for the call, and put back unless it's done.
                        if let Screen::Codes(j, qr) = std::mem::replace(&mut self.screen, Screen::Main)
                            && !self.codes_ui(ui, &j, qr.as_ref())
                        {
                            self.screen = Screen::Codes(j, qr);
                        }
                    }
                    Screen::Main => self.main_ui(ui),
                }
                ui.add_space(12.0);
                if let Some(label) = self.busy {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(label);
                        if let Some(cancel) = &self.in_browser
                            && ui.button("Cancel").clicked()
                        {
                            cancel.store(true, Ordering::SeqCst);
                        }
                    });
                }
                if let Some((ok, msg)) = &self.status
                    && theme::notice(ui, Tone::from_ok(*ok), msg, true)
                {
                    self.status = None;
                }
            });
        });
    }
}

