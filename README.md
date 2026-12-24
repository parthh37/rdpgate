<p align="center"><img src="docs/assets/logo.png" width="96" height="96" alt=""></p>

<h1 align="center">RDP Gate</h1>

<p align="center"><b>Windows Remote Desktop that stays closed to the internet until you sign in.</b><br>
One agent on the Windows PC. A small app on your Mac, PC or Android phone. No static IP, no DNS name, no VPN.</p>

<p align="center">
<a href="https://github.com/parthh37/rdpgate/actions/workflows/ci.yml"><img src="https://github.com/parthh37/rdpgate/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://github.com/parthh37/rdpgate/releases/latest"><img src="https://img.shields.io/github/v/release/parthh37/rdpgate?include_prereleases" alt="Release"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

---

Exposing Remote Desktop (TCP 3389) to the internet invites constant password guessing and every future RDP vulnerability. RDP Gate keeps the port **closed** in Windows Firewall. When you sign in, it opens it **for your current IP address only** (over IPv6, your network's /64, since a Mac or PC rotates several addresses there), keeps it open while you're connected, and closes it again when you leave.

- **Signing in** takes this computer's private key **plus** a 6-digit code from any authenticator app. You can optionally also sign in from a browser with a passkey (needs your own domain). Or tick [Keep me signed in](#keep-me-signed-in-sign-in-once-then-just-connect): that computer signs in once, then opens access by itself whenever the app starts, until its hardware changes, and its access follows its IP within seconds.
- **For one person or several.** Give [each person](#several-people) their own computers, codes, working hours and end date, and let them in with a one-line invite.
- **Sign in the way you like:** 6-digit codes, or an account at [Google, Microsoft, GitHub or any OpenID Connect service](#sign-in-with-google-microsoft-and-others).
- **A gateway when you want one.** Remote Desktop can run [through the sign-in connection](#gateway-remote-desktop-through-the-server), with no opening in the firewall at all, and reach other computers on that network too. [WireGuard](#wireguard) works as well.
- **No static IP, no DNS, no DuckDNS.** The server publishes its address as an **encrypted, signed beacon** in a secret GitHub gist. The gist only ever holds ciphertext, though GitHub (like any website) sees the IP address each update comes from.
- **Spoof-resistant end to end.** Your computers pin the server's identity key, so a fake server, a hijacked address or a man-in-the-middle on the RDP port is detected *before* anything is sent or Remote Desktop opens. See [Spoofing](#spoofing).
- **One thing on the server:** `rdpgate-server.exe`, installed by a normal Setup wizard that also hardens RDP and the firewall and runs it as a Windows service.
- **Easy install, signed auto-updates:** Setup wizards for Windows, a drag-to-Applications disk image for Mac. Every program updates itself, but only to releases signed with the project's release key.
- **Written in Rust**, built on rustls, RustCrypto and webauthn-rs. No OpenSSL, no runtime dependencies.

Website: **https://parthh37.github.io/rdpgate/** · Step-by-step guide: **[Operation guide](https://parthh37.github.io/rdpgate/guide.html)**

<p align="center">
<img src="docs/assets/screenshots/server-overview.png" width="560" alt="RDP Gate Server: the overview of the PC you connect to">
<img src="docs/assets/screenshots/app-open.png" width="230" alt="The RDP Gate app with access open for one IP address">
</p>
<p align="center"><sub>RDP Gate Server on the Windows PC, and the app on the computer you connect from (sample data). More on the <a href="https://parthh37.github.io/rdpgate/#screens">website</a>.</sub></p>

## How it works

```
                         secret GitHub gist
                 ┌────── "v1.<ciphertext>" ◀────── publishes {ip, port, time}
                 │       (signed by the server key,      when the IP changes
                 ▼        encrypted with the beacon key)          │
 Your Mac / PC                                         Windows PC at home
┌───────────────────────────┐  TLS 1.3 :47443  ┌────────────────────────────────────┐
│ RDP Gate app              │ ───────────────▶ │ rdpgate-server (Windows service)   │
│ 1. read + decrypt beacon  │ ◀── server proves│  proves identity key first         │
│ 2. check server identity  │     its key      │  checks device signature + code    │
│ 3. device key + code      │ ───────────────▶ │  adds ONE firewall rule:           │
│ 4. check RDP certificate  │                  │   allow TCP 3389 from YOUR IP      │
│ 5. open Remote Desktop    │ ───── RDP ─────▶ │ Remote Desktop (NLA + password)    │
└───────────────────────────┘    :3389         └────────────────────────────────────┘
```

What an attacker on the internet has to get past, from the outside in:

| Layer | What it does |
|---|---|
| **Hidden** | Port 3389 is closed by default. The sign-in port answers only clients that speak the RDP Gate protocol (or browsers asking for your exact domain), limits each source to a few connections, and goes silent for sources that keep failing. |
| **Enrolled device** | Every desktop request is signed with an Ed25519 key you enrolled on the server. The signature covers the TLS 1.3 session's exported keying material, so a captured request can't be replayed or relayed. The key is stored encrypted under your passphrase (Argon2id with 64 MiB, then XChaCha20-Poly1305). |
| **Second factor** | A one-time 6-digit code (each code works once; 10 wrong codes lock that computer until you unlock it), or a passkey with fingerprint, face or PIN. |
| **One public address, for a while** | The allow rule names a single public IP. Private and carrier-NAT addresses are refused, because they can stand for many machines. The rule lasts 10 minutes if you don't connect, stays while you're connected, and is capped at 12 hours. Leftover rules are swept at every start and every few minutes. |
| **Windows itself** | Network Level Authentication, TLS-only RDP, your Windows password and an account lockout policy, all set by the installer. |

## Spoofing

| If someone… | What happens |
|---|---|
| …fakes your IP address to use your opening | The grant uses the address from a completed TCP + TLS handshake, never headers or anything the client sends. Blind TCP spoofing can't finish a handshake. UDP (no handshake) is **off** unless you enable it. |
| …runs a fake server (hijacks DNS, gets a certificate, or takes over your old IP) | Before the app sends anything, the server must sign this TLS connection's keying material with the identity key your app pinned from the server card. A fake server fails, even with a valid certificate. The app reports it and sends nothing: not even its device name or your code. |
| …forges or replays the beacon | Beacons are signed with the server key (a stolen GitHub token can't forge one) and time-stamped (the app refuses any beacon older than one it has seen). An attacker can at most delete it; the app then falls back to the last address that worked. |
| …intercepts the RDP connection after the firewall opens | The server reads its own Remote Desktop certificate and sends its fingerprint over the authenticated channel. The app checks the RDP port presents that same certificate and **refuses to launch Remote Desktop** if it doesn't. |
| …replays a sign-in | Every request is bound to one TLS connection. Each code works once. Each passkey challenge works once. |
| …phishes a passkey | Passkeys only work on your exact domain. The one remaining gap is a hijacked domain combined with a live relay, so browser sign-in is off unless you configure a domain, and the desktop app doesn't depend on DNS at all. |

## Limitations (please read)

- **Shared public IPs.** While access is open, anyone behind the same public IP (hotel Wi-Fi, an office, mobile-carrier NAT) can reach the Windows *login screen*. They still need your Windows password. Close access when you're done (button in the app, or `rdpgate lock`). Going [through the server](#gateway-remote-desktop-through-the-server) avoids this altogether.
- **One Remote Desktop session at a time on Windows 10 and 11.** That's Windows' own limit, and RDP Gate doesn't change it: when a second person connects to the same PC, the first is disconnected. For several people at once, give them different PCs [behind the gateway](#gateway-remote-desktop-through-the-server), or use Windows Server with Remote Desktop Services licences.
- **This isn't Microsoft's RD Gateway.** RDP Gate's gateway has its own protocol, so people connect with the RDP Gate app, not by entering a gateway server in Remote Desktop Connection.
- **Not independently audited.** The building blocks are well reviewed, and RDP Gate has had an internal adversarial review (all findings fixed), but no third-party audit. `webauthn-rs 0.6.1-dev` is a pre-release (pure Rust; 0.5 needs OpenSSL).
- **Not code-signed by Apple/Microsoft yet.** On macOS, right-click the app and choose **Open** the first time. On Windows, at the SmartScreen prompt choose **More info**, then **Run anyway**. Verify downloads with `SHA256SUMS.txt`. (Updates are signed with RDP Gate's own release key regardless.)
- **Nothing is unbreakable.** RDP Gate removes the internet-facing attack surface. It can't protect a Windows PC that's already compromised, or a stolen laptop together with your passphrase and phone.
- **Windows Home** can't host Remote Desktop.
- **Android** signs in with passphrase and 6-digit code (then, when it stays signed in, with your fingerprint, face or screen lock): no invites, no Google or Microsoft, and no gateway yet (it can't sign in to a server that is gateway only). WireGuard's own Android app works alongside it. Staying signed in needs Android 11 or later, and the app doesn't update itself: install new APKs from [Releases](https://github.com/parthh37/rdpgate/releases) (your settings and key are kept). On mobile data, the IPv4 address is usually carrier-grade NAT, which RDP Gate refuses because it stands for many people; it works over IPv6 when both your carrier and your home connection have it, or over Wi-Fi.
- **Sleep.** A sleeping PC can't answer, and nothing on the internet can wake it. Setup turns off sleep on mains power for desktops (not laptops), and the service keeps the PC awake from sign-in until access closes. Choosing Sleep, closing a laptop lid or a flat battery still put it to sleep.

## Setup

You need: a Windows 10/11 **Pro, Enterprise or Education** PC, or Windows Server; admin access to your router; a GitHub account for the beacon (ideally one used only for this, see step 1); and on a Mac or Android device, Microsoft's free **Windows App** ([Mac App Store](https://apps.apple.com/app/windows-app/id1295203466), [Google Play](https://play.google.com/store/apps/details?id=com.microsoft.rdc.androidx)).

### 1. Install the server

**First, make a GitHub token for the beacon, on a GitHub account used just for this.** A token with Gists access can read and change *every* gist on its account, including your other secret gists, and GitHub can't limit it to one gist. With a free account used only for the beacon, a leaked token exposes nothing else. (Secret gists are unlisted, not private: anyone with the link can read one. That's why the beacon is encrypted.) On that account, create a fine-grained token at <https://github.com/settings/personal-access-tokens/new> with **only** *Account permissions → Gists: Read and write*.

Then download **`RDP-Gate-Server-Setup-<version>.exe`** from [Releases](https://github.com/parthh37/rdpgate/releases) and run it on the Windows PC. The wizard asks for:
- **when to close Remote Desktop**: *now*, or *after your first sign-in* through RDP Gate. Pick the second if you're installing over Remote Desktop (Setup pre-selects it when it detects that), because closing it now would disconnect you and nothing is enrolled yet to get back in;
- whether to set up browser sign-in with your own domain (only for passkeys),
- whether to allow sign-in from computers on your home network (for example a laptop on the same Wi-Fi), set an account lockout policy, stop the PC sleeping, show the status icon next to the clock, or allow UDP.

Setup then hardens the PC without opening any console window. At the end, **RDP Gate Server** opens with a **Finish setting up** list: paste the token (Network), scan the QR code for 6-digit codes, add your computers and, if you chose it, set up your domain. Each step has a **Set up…** button, and the list goes away once everything is done. If you reinstall over an earlier install, your token, codes and computers are kept. Setup's own record is in `C:\ProgramData\RDPGate\logs\setup.log`; if something stops it, it says what in a message.

<details><summary>Prefer a script? (portable zip)</summary>

Unzip `RDP-Gate-<version>-Windows-Server.zip` and, in PowerShell as Administrator, run `Set-ExecutionPolicy -Scope Process Bypass; .\install-server.ps1`. Run this way, it asks for the token and shows the QR code in the PowerShell window itself. The same options are available as switches: `-Protect Now|AfterSignIn`, `-DomainSetup` / `-PublicHost`, `-AllowUdp`, `-Lan On|Off`, `-SkipLockout`, `-SkipSleep`, `-NoBeacon`, `-NoTotp`, `-RdpPublicPort`.
</details>

Setup does the following, in this order (with *after your first sign-in*, the two firewall steps wait: the service does them once a computer has signed in through RDP Gate **and** connected to Remote Desktop, and that address keeps its own opening so its session stays up; `rdpgate-server status` shows `Protection: PENDING` until then, and `rdpgate-server protect` does it immediately):
- installs `rdpgate-server.exe` to `C:\Program Files\RDPGate`. Its data goes in `C:\ProgramData\RDPGate`, which it takes ownership of and locks to SYSTEM and Administrators.
- sets Windows Firewall to **block inbound by default** and disables every rule that exposes the RDP port, including "any port" and port-range rules. It **stops** if Group Policy still exposes RDP.
- only then turns on Remote Desktop with NLA, TLS, high encryption and patched-CredSSP only.
- sets account lockout to 15 minutes after 10 wrong passwords (unless you untick it).
- stops a desktop PC sleeping or hibernating on mains power, so it can always be reached (unless you untick it). On a laptop it only warns, and battery settings are never changed.
- creates the server identity, publishes the first beacon, and starts the `RDPGate` service. It runs as SYSTEM and starts at boot whether or not anyone signs in to Windows. Windows restarts it after any failure, it exits and restarts itself if part of it stops working, and a scheduled task (`\RDPGate\Watchdog` in Task Scheduler) starts it again within 5 minutes if it was stopped any other way.

  It also survives a wrong clock after a reboot (a virtual machine reading its hardware clock in the wrong time zone, a dead CMOS battery): sign-in is checked against the time, so the service reads the real time from the internet and uses that whenever this PC's clock is off, and Setup makes Windows Time start at boot and sync. And it starts the RDP Gate icon in every signed-in session if the Startup folder didn't. The icon shows which computers have access open and whether Remote Desktop is connected, notifies you when one signs in, and turns amber with a notification when something needs attention, such as Windows Firewall turned off.

Uninstall it from **Settings → Apps → RDP Gate Server**. It asks whether to **put back the settings Setup changed**: Windows Firewall (on or off, as before), the Remote Desktop firewall rules and settings, the lockout policy, sleep on mains power, and the router forwards RDP Gate added. Setup records these before its first change. Answer *No* to keep Remote Desktop blocked from the network. Your RDP Gate data in `C:\ProgramData\RDPGate` is kept either way. From a script: `uninstall-server.ps1 -Restore [-RemoveData]`.

If Windows Firewall is off when you install, Setup turns it on (it's what keeps Remote Desktop closed).

### 2. Your router (usually automatic)

You don't need to touch Windows Firewall: Setup opens the sign-in port for RDP Gate only and keeps Remote Desktop closed, and the service re-checks this at every start.

Setup also **forwards the ports on your router automatically** (UPnP), and the service keeps those forwards renewed. `rdpgate-server status` shows whether it worked. If your router has UPnP turned off, or refuses, forward these by hand:

| External | → Windows PC | Purpose |
|---|---|---|
| TCP 47443 | 47443 | Sign-in |
| TCP 3389 | 3389 | Remote Desktop: closed until someone signs in |

Either way, give the PC a fixed (reserved) LAN address in your router's DHCP settings. If Setup reports **carrier-grade NAT**, your ISP shares one public IP among many customers and nothing can reach your PC from outside: ask the ISP for a public IPv4 address (often free).

The Mac and PC apps only make outgoing connections and need no open ports.

### 3. Set up 6-digit codes (on the server)

It's step 2 of **Finish setting up** in RDP Gate Server, right after Setup. To do it later (or with a new phone), open **RDP Gate Server** from the Start menu → **6-digit codes**: it shows the QR code and asks for the code your app shows. (Command line: `rdpgate-server totp-setup`.)

### 4. Enroll each computer you'll connect from

- **Mac:** open **`RDP-Gate-<version>-macOS.dmg`** and drag **RDP Gate** to Applications. The first time, right-click it and choose **Open** (the build isn't notarized yet).
- **Windows:** run **`RDP-Gate-Client-Setup-<version>.exe`**. It installs just for you, with no administrator rights needed, and adds a Start menu entry.
- **Android:** see [Android](#android) below.

Enter a name for this computer and a passphrase. The app then shows this computer's key (`rdpgate-ed25519:…`) with a **Copy** button. On the server, open **RDP Gate Server** from the Start menu → **Computers**, paste it under **Add a computer** and choose **Add computer**.

The window shows the device fingerprint (check it matches the app) and a **server card** (`rdpgate-card:…`) with **Copy server card**. Paste the card into the app. The card pins the server's identity key and holds the beacon key. Keep it private: it reveals where to find your PC, though it can't sign in by itself. (Command line: `rdpgate-server device-add macbook rdpgate-ed25519:…`.)

#### Android

On the phone or tablet, download **`RDP-Gate-<version>-Android.apk`** from [Releases](https://github.com/parthh37/rdpgate/releases) and open it. Android asks to **allow your browser to install apps** the first time: allow it, install, then turn it off again if you like. Also install Microsoft's free **[Windows App](https://play.google.com/store/apps/details?id=com.microsoft.rdc.androidx)** from Google Play: it runs the Remote Desktop session.

Enroll the phone the same way as a computer: name it and choose a passphrase, copy the phone's enrollment line (`rdpgate-server device-add <name> rdpgate-ed25519:…`) to **RDP Gate Server → Computers** (send it to yourself, or type it on the PC). The line fills in the phone's name, and the server only lets the phone in under that exact name. Check the fingerprints match, then paste the server card back into the app. Each phone gets its own key, so you can remove it on its own.

### 5. Connect

- **App:** passphrase + 6-digit code → **Sign in and open Remote Desktop**. The app finds the server, verifies it, opens the firewall, checks the RDP certificate, and launches Remote Desktop.
- **Command line:** `rdpgate connect` (and `rdpgate lock` when you're done).
- **Android:** passphrase + 6-digit code → **Sign in and open Remote Desktop**. The app finds and verifies the server the same way, opens the firewall for the phone's address, checks the RDP certificate and hands the connection to Microsoft's Windows App (**Open Remote Desktop** does it again). Tick **Keep me signed in on this phone** (Android 11 or later) and from then on opening the app asks for your fingerprint, face or screen lock instead: that opens access and Remote Desktop, with no passphrase or code. If Windows App doesn't pick it up, add the address the app shows as a PC in Windows App by hand (you only do this once if the address stays the same).

To use all your monitors, share drives or change other Remote Desktop options, or to have Remote Desktop remember your Windows password, see [Remote Desktop settings](#remote-desktop-settings-and-your-windows-password).

Test from outside your home network, for example over a phone hotspot. To sign in from inside your own network too (a laptop on the same Wi-Fi), tick **Also allow sign-in from computers on my home network** in Setup, or run `rdpgate-server lan on`. The server then puts its home-network address in the encrypted beacon, and the app connects to it directly when you are at home (no router loop-back needed) and to your public address everywhere else. Give the PC a reserved address in your router so that address stays the same. Sign-in from the router's own address is always refused: some routers make every connection from the internet look like it, so a grant for it could open Remote Desktop to everyone.

### Keep me signed in: sign in once, then just Connect

Tick **Keep me signed in on this computer** under the code when you sign in (`rdpgate connect --keep-signed-in` on the command line). Then:

- **No more passphrase or code.** The server **remembers** that computer, and the app shows a single **Connect** button from then on. This lasts until that computer's **hardware changes**, until you sign in once without the tick, or until you choose **Sign out (forget this computer)** in the app (`rdpgate forget`). On the server, **Forget** next to the computer (`rdpgate-server device-forget macbook`) does the same.
- **Access opens as soon as the app starts.** When RDP Gate opens on a computer that's kept signed in, it finds the server, tells it this computer's current IP address and opens access for it, without a click. **Open Remote Desktop** (or your own saved connection) then just works. **Connect** opens access and Remote Desktop together.
- **Your IP can change.** While access is open, the app watches this computer's network every second. The moment it changes (Wi-Fi to hotspot, a new address from the router, rotating IPv6), it asks the server, which opens the new address and closes the old one; it retries every few seconds while the new network comes up. It also checks with the server every 15 seconds, for an address your ISP changes without your network noticing. Keep the app open (minimised is fine). On the command line: `rdpgate connect --follow`.
- **Access still closes** as usual (time to connect, longest session, **Close access now**). Following never opens it by itself. Click **Connect** when you want it again.

The server decides whether computers may stay signed in: **RDP Gate Server → Computers → Let computers stay signed in** (`rdpgate-server keep-signed-in on|off`). It's on by default; turning it off forgets every computer kept signed in, at once.

**Auto mode** is the server-side version, for one computer: **RDP Gate Server → Computers → Auto mode**, or `rdpgate-server device-auto macbook on`. That computer can stay signed in even while staying signed in is off for the rest. Turning auto mode off forgets it.

How it's tied to the computer: the app keeps the unlocked device key and the server's token sealed for your user account on that machine (Windows DPAPI, the macOS Keychain), so a copy of the settings folder is useless elsewhere. Every request also carries a digest of the computer's hardware IDs (the motherboard's UUID, and on Windows also the installation's ID; never the IDs themselves). If that changes, the server forgets the computer and it signs in with passphrase and code again. On Android the sealed copy opens only with a secret kept under a key in the phone's Keystore, which works only right after a fingerprint, face or screen-lock check; the digest is of the phone's ID for the app, and adding a fingerprint or removing the screen lock signs the phone out. Every request is still signed with the device key, and the server's identity is still checked first.

**The trade-off:** a remembered computer skips both the passphrase and the 6-digit code. Anyone who can use your account on it can open Remote Desktop's login screen (they still need your Windows password). Stay signed in only on computers you keep locked, and forget a lost one on the server. On Android a remembered phone still needs your fingerprint, face or screen lock each time. Remembering is supported in the Mac, Windows and Android (11 or later) apps; the CLI on Linux keeps asking for passphrase and code.

### Several people

You, who set the server up, are its **owner**. To let someone else in, open **RDP Gate Server → Users**, add them and choose **Invite a computer**. Send them the line it shows (`rdpgate-invite:…`), privately. In the RDP Gate app on their computer they tick **I have an invite**, paste it and choose a passphrase. That's all: the invite brings the server card and enrolls the computer, and shows them a QR code for their own 6-digit codes unless you gave them another way to sign in. An invite works once, for 24 hours.

Under **Edit…** you decide, for each person:

- which accounts they [sign in with](#sign-in-with-google-microsoft-and-others);
- which computers they may use: this PC, and [others behind it](#gateway-remote-desktop-through-the-server);
- on which **days and hours** (this PC's time), until which **date**, and for how long at a time;
- the Windows account their app fills in.

**Turn off** or **Remove** someone, take a computer away or let their hours run out, and access they have open closes within seconds.

RDP Gate only opens the way to Windows. Each person still needs a **Windows account** of their own that is allowed to use Remote Desktop, and Windows 10 and 11 let one person at a time use a PC that way (see [Limitations](#limitations-please-read)). Everyone who may manage RDP Gate is an administrator of this PC; the people you add here can only sign in.

```text
rdpgate-server user-add maria
rdpgate-server user-invite maria
rdpgate-server user-limits maria --hours "mon-fri 08:00-18:00" --until 2027-01-31 --max-hours 4
```

### Sign in with Google, Microsoft and others

People can sign in with an account they already have instead of a 6-digit code: Google, Microsoft, GitHub, or any service that speaks OpenID Connect (Keycloak, Authentik, Okta and so on). The app opens the browser, they sign in there, and access opens. The app still asks for their passphrase, because the computer's own key is always needed too.

1. Open **RDP Gate Server → Sign-in services** and choose one. It shows where to register your server with that service and the exact redirect addresses to enter. It's free with Google, Microsoft and GitHub, and the client ID and secret you get are yours: nothing goes through us.
2. Paste the client ID and secret. RDP Gate checks the service before it saves them.
3. Under **Users → Edit…**, add the address each person signs in with. Nobody else gets in, whatever account they have.

The first time someone signs in, their account's permanent ID is stored with their address, so somebody who gets hold of the address later isn't let in. For Microsoft work or school accounts, enter your organisation's tenant.

Services also appear on the [browser sign-in page](#optional-browser-sign-in-with-a-passkey) if you have one. On the command line: `rdpgate-server provider-set google` explains the steps, `rdpgate-server user-login maria google maria@example.com` adds an address, and `rdpgate connect --with google` signs in.

### Gateway: Remote Desktop through the server

Normally RDP Gate opens the Remote Desktop port for your address. It can also carry Remote Desktop **inside its own signed-in connection**:

- **Always go through the server** (in the app, under *This computer and server*, or `rdpgate connect --through-server on`): no opening is made in the firewall for you, so nobody who shares your public IP can reach the Windows sign-in, and it works on networks that block port 3389.
- **Other computers.** Under **RDP Gate Server → Gateway**, list computers on the server's network by name or address, and give them to people under **Users**. They pick one in the app. Nothing needs installing on those computers: they need Remote Desktop on, and to accept it from the server.
- **Gateway only** (same page, or `rdpgate-server tunnel-only on`) makes this the only way in: the firewall never opens to anyone and the Remote Desktop port needs no forwarding. Browser sign-in and the Android app don't work then.

Keep the RDP Gate app open while you're connected, because Remote Desktop runs through it. It listens on an address only your own computer can reach (`127.0.0.1`), but any program running on your computer can use it while access is open, just as with a VPN. The app checks the Remote Desktop certificate of the server itself. It can't vouch for the computers behind it, so Remote Desktop shows its own certificate warning there, and a saved Windows password isn't filled in.

### WireGuard

If you'd rather use a VPN, RDP Gate can run one with [WireGuard](https://www.wireguard.com/), which must be installed on the server (RDP Gate never downloads it for you). Turn it on under **RDP Gate Server → WireGuard**, then add a computer or phone: you get a QR code for a phone and a configuration to paste on a computer, shown once.

- The tunnel leads to **this PC only**, not to the rest of your network or the internet.
- By default it only replaces the way there: people sign in as usual, inside the tunnel.
- Mark a device **Trusted** and Remote Desktop opens for it whenever its tunnel is up, with no other sign-in. Anyone holding that device then gets as far as the Windows sign-in.

It uses UDP port 51820 (you can change it), which is forwarded on your router automatically where UPnP works. If your public address changes, enter a domain name for the server there, because WireGuard doesn't read the beacon.

### Remote Desktop settings and your Windows password

Open **Remote Desktop settings** below the sign-in card. Changes are saved straight away (in `config.json`, with the server card) and apply every time RDP Gate opens Remote Desktop, including **Open Remote Desktop** while access is open. They are the options Remote Desktop Connection shows under *Show Options*:

| Group | Settings | Default |
|---|---|---|
| Display | Full screen, full screen on **all monitors**, or in a window (window size: match this screen or a custom size); when the window is resized: change the remote resolution, scale the picture, or neither; display scale; colour depth; where Windows key combinations go; connection bar in full screen | Full screen, resolution follows the window, scale and size match this computer, 32-bit, keys go to the remote computer in full screen |
| This computer's devices | **Clipboard**, sound (play here, on the remote computer, or not at all), microphone, cameras, drives, printers, smart cards | Clipboard on and sound here; nothing else shared |
| Experience | Connection speed (detect, LAN, broadband, slow), desktop background, font smoothing, window animations and themes, reconnect if the connection drops | Detect, all on |

On the command line, `rdpgate settings` shows them and `rdpgate settings --display all-monitors --clipboard off --drives on --audio remote` changes them (`rdpgate settings --help` lists every option; `--reset` goes back to the defaults). Microsoft's Windows App on the Mac reads the same connection file and ignores the few options it doesn't support.

**Remember my Windows password** (same section; `rdpgate password` on the command line) keeps your Windows user name and password in the system's credential store, never in a file: **Windows Credential Manager** or the **macOS Keychain**. **Forget saved password** (`rdpgate password --forget`) removes it. Changing the Windows user forgets it too.

- **Windows:** Remote Desktop signs in without asking. Each launch hands the password to Remote Desktop Connection the way its own *Remember me* does (a `TERMSRV/<address>` credential). Only the address in use keeps a copy, and forgetting removes them all. On a PC joined to a work domain, Windows may refuse saved credentials for a home PC ("does not allow the use of saved credentials"). That is the *Allow delegating saved credentials with NTLM-only server authentication* policy, which is off on domain-joined PCs and on for others. Remote Desktop then just asks as before.
- **Mac:** Windows App can't take a password from a connection file or from another app, so it still asks. RDP Gate fills in the user name, and **Copy Windows password** (`rdpgate password --copy`) puts the password on the clipboard for you to paste. It's cleared after 45 seconds if it's still there.

### Optional: browser sign-in with a passkey

Browsers bind passkeys to a domain name, never an IP, so this needs a domain you control with DNS records pointing at your home (an "A" record for IPv4, and "AAAA" for IPv6 if you have it), plus dynamic DNS if those addresses change. It also needs a certificate for that name as PEM files you renew yourself: RDP Gate doesn't fetch one, because Let's Encrypt only checks ports 80 and 443, which RDP Gate never uses. Get one with a DNS check instead ([win-acme](https://www.win-acme.com/), or certbot with your DNS provider's plugin); the service picks up renewed files within an hour. Tick it in Setup, or open **RDP Gate Server → Browser sign-in → Set up with my domain**: it shows the records to create with Copy buttons, checks them for you, takes the certificate files, then turns sign-in on. The sign-in page is at `https://your.domain:47443/…`. The same from PowerShell:

```powershell
rdpgate-server domain-setup      # domain, DNS record + live check, certificate files, first passkey
rdpgate-server passkey-enroll    # more passkeys: one-time link, open it on your Mac/iPhone/PC
```

Both show the exact records to create, check them until they resolve to this PC (and warn about a Cloudflare proxy, or a record that points elsewhere), and keep your beacon, devices and other settings. `domain-setup --remove` turns browser sign-in off.

The sign-in page shows which IP it opened, lets you close access early, and shows the Remote Desktop certificate fingerprint to compare.

## Updates

Every program keeps itself up to date, and only ever installs a release signed with the RDP Gate release key:

| Program | Automatic | By hand |
|---|---|---|
| Server | Checks daily, installs, then restarts the service on the new version. Signed-in computers keep their access and Remote Desktop stays connected. `"auto_update": false` in config.json turns it off. | RDP Gate Server → Overview → **Check for updates**, or `rdpgate-server update` (`--check` to only look) |
| Android app | No: install the new `RDP-Gate-<version>-Android.apk` from Releases over the old one. | The same |
| Desktop app | Checks once a day at launch. Installs and offers **Restart now**. There's a toggle under *This computer and server*. | **Check for updates** at the bottom of every screen, even before setup |
| `rdpgate` CLI | Once a day, after a successful `connect`. | `rdpgate update`, `rdpgate auto-update on\|off` |

Each release has a manifest (`rdpgate-update.json`) listing every file's SHA-256 and size, signed with Ed25519. The programs embed the public key. They refuse a manifest with a bad signature, anything older than what they run, and any download that doesn't match its signed hash. GitHub, a network attacker or anyone who can edit release files can't push code to your machines without the release key.

## Releasing (maintainers)

*Actions → Release → Run workflow*, then pick `patch`, `minor` or `major`. The workflow:
1. works out the next version;
2. builds and tests on Windows and macOS, compiling the Setup installers and the disk image, and builds the Android APK, signed with the keystore in the `ANDROID_KEYSTORE_BASE64` secret (with `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD`; without them the release has no APK);
3. signs the update manifest with the `RDPGATE_UPDATE_KEY` secret;
4. **only then** commits the version bump, tags it, and publishes the release.

A failed build publishes nothing. Locally, `scripts/bump-version.sh minor` bumps the version, and `scripts/build-release.sh` builds unsigned packages for testing.

The release key's private half lives in the repository secret and in the maintainer's offline backup. Losing it means users must reinstall manually once to trust a new key.

## Administration

Everything here is also in the **RDP Gate Server** window (Start menu, and a desktop icon if you kept it in Setup). It asks for Administrator rights when it opens and works over Remote Desktop:

| Page | What you can do |
|---|---|
| Overview | Whether the service is running (Start / Restart), whether Remote Desktop is closed to others (and close it now if it's still pending), the beacon, the router, open access, updates |
| Users | Add people, invite their computers, choose their accounts, computers, hours and end date, turn them off or remove them |
| Computers | Add a computer (paste its key), copy the server card, see last sign-ins, unlock or remove a computer |
| 6-digit codes | Set them up or move them to a new phone, for each person: a QR code to scan, then confirm a code |
| Sign-in services | Set up Google, Microsoft, GitHub or another OpenID Connect service |
| Gateway | Other computers reachable through this PC, and gateway only |
| WireGuard | Turn it on, add computers and phones, see which are connected |
| Network | The GitHub token for the beacon, sign-in from your home network, forwarding the router ports |
| Browser sign-in | The guided domain setup, passkeys, one-time links to add a passkey |
| Activity log | Sign-ins, refusals, firewall openings and closings, beacon and update activity |

Setup also puts an **RDP Gate icon next to the clock** for everyone who signs in (untick it in Setup if you don't want it). Its dot shows the service at a glance: green running, amber starting or stopping, red stopped. Hover it for the state, click it to open RDP Gate Server, right-click it to start a stopped service. If the service stays stopped, it tells you with a notification. On Windows 11, new icons first appear under the **^** arrow: drag it onto the taskbar to keep it in view.

The same from PowerShell as Administrator:

```text
rdpgate-server status                  # identity, beacon, warnings, open firewall grants
rdpgate-server card                    # print the server card again
rdpgate-server device-list | device-remove NAME | device-unlock NAME
rdpgate-server device-auto NAME on|off # auto mode: remember that computer, follow its IP (off forgets it)
rdpgate-server device-forget NAME      # sign a remembered computer out: passphrase and code again
rdpgate-server keep-signed-in on|off   # let computers stay signed in when they ask (off forgets them)
rdpgate-server passkey-list | passkey-remove NAME
rdpgate-server user-list | user-add NAME | user-remove NAME | user-disable NAME | user-enable NAME
rdpgate-server user-invite NAME        # one line that lets a new computer in, once (--hours, --cancel)
rdpgate-server user-limits NAME        # --hours "mon-fri 08:00-18:00" --until 2027-01-31 --max-hours 4
rdpgate-server user-computers NAME this-pc office   # which computers they may use
rdpgate-server user-login NAME google someone@example.com   # an account they sign in with
rdpgate-server provider-set google     # sign-in services: what to register, then --client-id
rdpgate-server computer-add office 192.168.1.20     # a computer behind this one
rdpgate-server tunnel-only on|off      # everyone goes through this PC; the firewall never opens
rdpgate-server wireguard on|off        # then wireguard-add NAME, wireguard-list, wireguard-remove NAME
rdpgate-server beacon-setup            # new token or gist
rdpgate-server domain-setup            # browser sign-in with your domain (guided); --remove to turn off
rdpgate-server protect                 # close Remote Desktop to non-signed-in addresses now (if pending)
rdpgate-server update [--check]        # signed self-update
rdpgate-server lan on|off              # sign-in from computers on this network (e.g. your laptop at home)
rdpgate-server router                  # forward router ports now (UPnP) and report
rdpgate-server totp-setup --force      # new authenticator secret
```

Logs: `C:\ProgramData\RDPGate\logs\rdpgate.log`. Every refusal (`DENY`), sign-in (`GRANT open`), RDP connection, lockout, beacon update and closure is recorded.

Settings live in `C:\ProgramData\RDPGate\config.json`; restart the service after editing (`rdpgate-server service-restart`, which keeps signed-in computers connected; `Restart-Service RDPGate` closes their access):

| Key | Default | Meaning |
|---|---|---|
| `public_port` | 47443 | External port forwarded to the agent (never 80 or 443) |
| `listen` | `["0.0.0.0:47443"]` | Local sign-in address(es) (never port 80 or 443) |
| `ipv6` | true | Also listen on IPv6 (`[::]` next to each `0.0.0.0`) and publish this PC's public IPv6 address in the beacon |
| `rdp_port` / `rdp_public_port` | 3389 | Local RDP port / external port clients use |
| `allow_udp` | false | Also open UDP for signed-in addresses |
| `upnp` | true | Forward the ports on the router automatically |
| `allow_private_sources` | false | Grant LAN / carrier-NAT source addresses, and publish this PC's LAN address in the beacon (`rdpgate-server lan on` or `off`) |
| `grant_minutes` | 10 | Time to start a session after signing in. Also in **RDP Gate Server → Overview → Time limits**; changes apply within seconds, no restart |
| `max_hours` | 12 | Longest session: a connected session stays open until this cap (up to 168). Changing it also moves the cap of sessions already open |
| `tunnel_only` | false | Gateway only (`rdpgate-server tunnel-only on`) |
| `wireguard` | — | WireGuard's port, network and private key, set by `rdpgate-server wireguard on` |
| `keep_awake` | true | Keep the PC from sleeping while a grant is open (`powercfg /requests` shows it) |
| `desktop_login` / `web_login` | true / false | Turn either sign-in method on or off (`web_login` needs `public_host` and `tls`) |
| `public_host`, `tls` | — | Domain, and `{ "cert_file": …, "key_file": … }` (PEM) for browser sign-in. Renewed files are picked up within an hour |
| `beacon` | — | `{ "gist_id": …, "token": … }`, set by `beacon-setup` |
| `auto_update` / `update_prereleases` | true / true | Signed self-updates; include pre-releases (all 0.x) |

Uninstall: `& "C:\Program Files\RDPGate\uninstall-server.ps1"` (add `-RemoveData` to delete settings).

## Troubleshooting

- **"answered but is NOT your server"**: something other than your server answered at that address. If the server was reinstalled (new identity), paste the new server card. Otherwise, treat it as a spoofing attempt.
- **"The server refused this computer"**: the device isn't enrolled, or your IP is temporarily blocked after repeated failures.
- **"this computer is locked after too many wrong codes"**: run `rdpgate-server device-unlock NAME` on the server.
- **"Another sign-in is waiting for the browser, or another program uses port 47480"**: the browser comes back to the app on that port. Finish or cancel the other sign-in, or close the program using it.
- **Google, Microsoft or GitHub says the redirect address is wrong**: it must be exactly `http://localhost:47480/callback` in that service's settings (and the second address RDP Gate shows, for browser sign-in).
- **A computer behind the server doesn't answer**: check Remote Desktop is on there and that its firewall accepts it from the server. `rdpgate.log` on the server says what it tried.
- **"is not a public address"**: you signed in from your own network. Either test from outside, or run `rdpgate-server lan on`.
- **Can't reach the server from outside**: run `rdpgate-server router`. It re-applies the router forwards and tells you if UPnP is off or the ISP uses carrier-grade NAT.
- **"Port 47443 is already used by …" during Setup**: another program holds the port. Stop it, or run the script with `-ListenPort 8443` and forward the router's 47443 to 8443. RDP Gate never uses ports 80 or 443, so it can share a PC and router with a web server or VPN.
- **Beacon errors in `status`**: check the GitHub token still has Gists access (`rdpgate-server beacon-setup` to replace it).
- **Microsoft account with "passwordless" sign-in**: RDP needs a password. Turn off "Require Windows Hello sign-in for Microsoft accounts", or use a local account.

## Building from source

```bash
cargo test --workspace
cargo build --release -p rdpgate-server -p rdpgate-client -p rdpgate-app
./scripts/build-release.sh        # macOS: builds every package into dist/ (needs cargo-xwin for Windows)
./scripts/build-android.sh        # Android APK (debug; `release` for a release build): needs the NDK, cargo-ndk, Gradle, JDK 17
```

| Crate | |
|---|---|
| `crates/rdpgate-core` | Wire protocol (Ed25519 + TLS channel binding), beacon & server card, RDP certificate probe, TOTP, encrypted key file |
| `crates/rdpgate-server` | The Windows agent: TLS, beacon publisher, users, sign-in services, passkey portal, firewall grants, gateway, WireGuard, service |
| `crates/rdpgate-client` | Client library and the `rdpgate` command-line tool |
| `crates/rdpgate-app` | The desktop app (egui) for macOS and Windows |
| `crates/rdpgate-android` | The client library for the Android app (JNI) |
| `android/` | The Android app (Kotlin, Jetpack Compose); Gradle project |
| `crates/rdpgate-release` | Release tooling: signing key and signed update manifest |
| `packaging/` | Inno Setup scripts (`server.iss`, `client.iss`), PowerShell hardening, macOS bundle files |

## Roadmap

See [ROADMAP.md](ROADMAP.md). Next up: signed builds, privilege separation, and invites and other sign-ins on Android.

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
