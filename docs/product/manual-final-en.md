# Marock Linux — Final User Manual (English)

**Privacy is architecture. Security is verification.**

> **Status: experimental — read this first.** Marock Linux is derived
> from Tails 7.19.1 and is **not** a finished, externally audited, or
> "stable" product. The internal final audit remains **NO-GO** for any
> stable/release/sale claim until its gates pass with evidence (see
> §11). "Final" in this document's title means this is the consolidated
> edition of the manual — it does **not** mean the system is final.
> This manual describes what the system does today, with its honest
> limits. Read it completely before trusting Marock with important
> data.
>
> Spanish mirror: [`manual-usuario.md`](manual-usuario.md). If the two
> ever disagree, the more restrictive (more honest) statement wins
> until they are reconciled.
>
> **Which build are you running?** Features marked *Unreleased tree*
> (dm-verity enforcement in Secure Mode, presence confirmation,
> Identities) exist in the source tree and in recent experimental CI
> images, but are **not** in the shipped `0.3.0-experimental`
> installer image. As of 2026-12-19 the latest experimental CI image
> is still awaiting full verification on the physical Lenovo
> (Secure/Normal boot, agentd, firewall/Anti-Chupón, toolbox apps,
> animations, Tor connection, Identities). Nothing in this manual
> should be read as "proven on hardware" unless it says so.

---

## 1. What Marock Linux is

Marock Linux is a *live* operating system (it boots from USB and does
not install itself on the computer's disk) derived from Tails, focused
on privacy:

- **Amnesic by default**: when you shut down, the session disappears.
  Nothing is saved unless you create and unlock encrypted
  persistence.
- **All traffic through Tor**: no application goes directly to the
  Internet.
- **Optional encrypted boot (Secure Mode)**: the BOOT and SYSTEM
  partitions live encrypted with LUKS2 and are unlocked with a single
  password you type before the system loads.
- **Marock's own apps in the GNOME menu** (folder **Marock**):
  firewall and Anti-Chupón, per-app network, camera/microphone/
  GPS/Bluetooth, encryption, persistence, 3D Tor relay map, profiles,
  anti-stingray, killswitch, emergency Duress PIN, and isolated
  Identities.
- **Default wallpaper**: "ML" in large white letters on a black
  background, dark theme, automatic screen lock, and automount/
  autorun disabled.

Marock is **not** Tails "with another name", but it does not hide its
origin either: the base is Tails verified by SHA-256 and OpenPGP
signature, and Normal Mode behaves like Tails. What Marock adds is
the encrypted-boot layer and the control tools described here.

### What Marock does not do

- It does not protect against compromised firmware or hardware,
  physical keyloggers, or someone watching you type your password.
- There is no master or recovery password by default. If you forget
  your password and did not create a recovery slot, the encrypted
  data is lost. By design.
- It does not claim Secure Boot: enrolling a MOK with the guided flow
  is **not** enough today to authenticate `grub.cfg`, the kernel
  command line, the initrd, or the squashfs (see §11).
- Anti-Chupón is accounting and transparent denial on top of Tails'
  Tor enforcement: it never bypasses Tor and never circumvents
  carrier billing or telecom controls.
- Identities are not separate operating-system users (see §5.13):
  they share the session uid, the kernel, and the Tor daemon.

---

## 2. Boot modes

When you power on from the USB you will see the GRUB menu (10
seconds; if you touch nothing, the default entry boots):

| Entry | What it does |
|---|---|
| **Marock Linux (Normal Mode)** *(default)* | Boots like Tails. It does **not** touch the encrypted BOOT, SYSTEM, or persistence partitions: they stay sealed. Ideal for daily use without unlocking anything. |
| **Marock Linux (Secure Mode)** | GRUB asks for your single password on a text screen (TTY) **before the menu and before the system**. It unlocks the encrypted BOOT partition and, from there, SYSTEM. Wrong password = no boot, no rescue shell. |
| **Marock First-Boot Setup (TTY wizard)** | First time only: creates your password and provisions the encrypted partitions (see §3). |

In both modes (Normal and Secure) the Marock apps are in the GNOME
menu. The difference is that in Normal Mode your encrypted data stays
closed until you explicitly open it from the apps.

> **Updating Secure Mode requires reprovisioning.** Secure Mode boots
> the kernel/initrd copied into the encrypted BOOT partition at
> provisioning time. Reflashing the stick alone does **not** update
> that copy — an old Secure system keeps booting the old code. To
> move Secure Mode to a newer image you must reprovision: flash the
> new image, enter First-Boot Setup, and when offered, type `BORRAR`
> then `CREATE` (see §3.3 and §9). Back up your persistence first:
> reprovisioning destroys access to it.

---

## 3. Installation

### What you need

- An x86_64 computer with UEFI (tested target: Lenovo IdeaPad
  L340-15API, Ryzen 7 3700U / Vega 10; other compatible x86_64
  machines may work, untested).
- A USB stick of **16 GB or more** for the installer image (the
  wizard uses the free space for the encrypted partitions).
  **Flashing destroys access to whatever was on the stick**, but it
  does not physically overwrite the whole medium: unassigned space
  can retain recoverable old data (see step 4 of §3.3).
- A trusted computer to verify the download.

### 3.1 Download and verify

Download the installer image
(`marock-linux-<version>-experimental-installer-amd64.img`) or the
ISO from the official location named in the release notes, together
with `SHA256SUMS`. **Verify the SHA-256 before writing anything**; if
it does not match, do not use it.

In PowerShell:

```powershell
Get-FileHash .\marock-linux-0.3.0-experimental-installer-amd64.img
```

On Linux/macOS: `sha256sum <file>` and compare against `SHA256SUMS`.

> The ISO is not encrypted (an ISO9660 image cannot be LUKS-encrypted
> and still boot): its protection is the checksum and the version
> metadata. Encryption lives in the installed USB the wizard creates.
> `SHA256SUMS` is currently **unsigned** — there is no Marock release
> signing key yet — so a matching checksum only proves the file
> matches that checksum file, not who published it (see §9).

### 3.2 Flash the USB stick

- **Rufus**: select the `.img` and write in **DD mode** (with `.img`
  the choice does appear).
- **balenaEtcher**: select the `.img` and the stick, directly.

### 3.3 First boot: create your password

1. Power on the computer and open the boot menu (**F12** on the
   Lenovo); choose the USB stick. Keep the BIOS in UEFI mode, no
   Legacy.
2. In the GRUB menu, go down to **"Marock First-Boot Setup (TTY
   wizard)"** and press Enter.
3. Before the system loads, the TTY wizard appears:
   - Create your **single boot password**: minimum 14 characters;
     better a phrase of 20+ with 3 or more words. You type it twice,
     with no echo on screen.
   - **Optional recovery slot** (recommended): a recovery passphrase
     you must store **off** the USB stick.
   - **Optional encrypted persistence**, with its own passphrase, off
     by default.
   - Type `CREATE` to confirm.
4. The wizard overwrites BOOT, SYSTEM, and PERSIST (if you asked for
   it) entirely with zeros before encrypting them with LUKS2, then
   copies the system (~1.8 GB). On a slow stick the overwrite adds
   several minutes: plug in mains power. **Do not remove the stick
   or power off.** It is a *logical* overwrite: flash wear-leveling
   can retain old cells no host write can reach, so it is not a
   physical secure-erase guarantee for a reused stick. Free space
   outside those partitions is untouched and may retain recoverable
   old data; if the stick ever held anything sensitive, use a new
   one or verifiably secure-erase it first.
5. When it finishes you will see "SETUP COMPLETE"; press Enter and
   the machine powers off.

If the wizard fails, it leaves a `marock-wizard.log` file on the
MAROCKESP partition; keep a photo of the exact screen and that log.

**Interrupted installation (power cut, forced off mid-wizard):**
re-enter **First-Boot Setup**. If the wizard finds half-provisioned
Marock partitions and the ESP does **not** carry the "already
provisioned" marker, it offers typing `BORRAR` to delete **only**
those interrupted partitions (partial BOOT/SYSTEM/PERSIST; ESP and
MAROCKLIVE are not touched) and retry without reflashing. First
check the disk identity it shows on screen — if the disk does not
report as removable, confirm it is your USB stick and not an
internal drive. Deleting an interrupted persistence destroys its
contents, and cancelling after `BORRAR` does not restore it. If it
instead says the stick is **already provisioned** (marker present),
do not use Setup: boot Secure Mode — unless you are deliberately
reprovisioning to update Secure Mode (§2, §9), in which case follow
the wizard's reprovisioning warning and back up first. If it cannot
read the ESP or the identity changes, it refuses to delete anything
(fail-closed): do not force it; reflash from a verified image. This
recovery flow does not yet have complete evidence on the physical
Lenovo; treat it as experimental.

### 3.4 Later boots

- **Normal**: touch nothing; after 10 s it boots like Tails.
- **Secure**: choose "Marock Linux (Secure Mode)", type your password
  at the TTY prompt, and you will reach the welcome screen (Greeter).

---

## 4. First steps in the session

1. On the welcome screen choose language/keyboard and start. The
   administration password is optional; Marock does not need it for
   its apps (the `marock-agentd` daemon performs privileged
   operations against a strict allowlist).
2. Connect to Wi-Fi as in Tails. Everything will leave through Tor.
3. Open **Activities → Marock folder** to see the apps.
4. **Bluetooth starts off** by default; it can be revived for the
   session only from the privacy page. Camera, microphone, and
   location do **not** start off by default: switch them off on the
   privacy page if you will not use them (and cover the camera for
   maximum certainty).

### Presence confirmation

Destructive or *de-protecting* actions (erasing persistence,
lowering the firewall, turning on camera/microphone/GPS/Bluetooth,
restoring network or killswitch, configuring Duress, pinning Tor
relays/countries, restoring or pruning backups…) require a
**single-use code** that expires in 90 seconds, allows 3 attempts,
and is bound to the action and its parameters. The code is shown
only in the verified Marock GUI or on the console (tty); it **never
travels in a desktop notification** (any process in your session
could monitor the session bus and read it: a notification, if one
appears, is only a code-less alert). Typing words such as `BORRAR`,
`RESTAURAR`, or `PODAR` is only a typo guard, not the authorization.
Before typing the code, check that the described action is exactly
the one you initiated; if you are asked for a code you did not
trigger, ignore it: nothing will run. With no safe delivery channel
the action is refused (fail-closed); it never falls back to sending
the code by notification. This channel was redesigned after the
notification path was found capturable by other session processes,
and a real session-bus test plus evidence in a real GNOME session on
the Lenovo are still pending: do not treat it as proven.

> If the Marock daemon is not running, the apps show the error and
> **do not fake success**. That is the correct behavior.

---

## 5. The Marock apps

They all live in the **Marock** folder of the GNOME menu. Several are
pages of a single GUI (`marock-control`); Tor, Profiles,
Anti-Stingray, Killswitch, and Identities are their own apps.

### 5.1 Marock Control Center

Dashboard: boot mode (Normal/Secure), Tor state, camera/microphone
state, and Anti-Chupón totals. It is the starting point for seeing
"how am I doing" at a glance.

### 5.2 Marock Firewall and Anti-Chupón

Firewall-mode selector and a per-app counter table (sent, received,
blocked):

- **Normal**: Tails-compatible; Anti-Chupón counters active.
- **Secure**: designed to deny by default (only Tor leaves; DNS,
  IPv6, and LAN denied and counted); still without a leak test on
  physical hardware.
- **Lockdown**: Secure + ICMP denied.

Anti-Chupón counts and alerts; it **never** accepts or redirects
traffic outside Tor. In Secure/Lockdown, captive portals (hotel/
airport Wi-Fi) will not work: switch to Normal to sign in to the
portal, then switch back to Secure.

### 5.3 Marock Per-App Network

Each app set to **Tor** or **No network**. There is no direct
Internet exit: that would break anonymity. "No network" launches the
app in a network-less scope (`PrivateNetwork`), useful for opening
suspicious documents. Launching the app from a terminal can bypass
the wrapper, but it still leaves only through Tor, never in clear.

### 5.4 Marock Camera and Microphone (privacy)

Switches at **operating-system level**, not per app:

- **Camera**: unloads the `uvcvideo` module, blacklists it, and
  blocks the USB video class via USBGuard if present.
- **Microphone**: capture mute in PipeWire/ALSA and removal of USB
  audio. The internal microphone shares the audio chip with the
  speakers, so capture is muted instead of killing the module
  (documented in the app).
- **GPS/Location**: masks `geoclue` and `iio-sensor-proxy`; GNOME
  location off. The Lenovo has no real GPS chip: this turns off
  Wi-Fi/IP geolocation.
- **Bluetooth**: `rfkill block` + masked service. It always starts
  off; turning it on lasts only for the session.
- **"Kill Wi-Fi + Ethernet" button**: one click cuts both networks
  at system level (`rfkill`, NetworkManager off, wired interfaces
  down) until you press it again. It is independent of the
  killswitch, and after a reboot the network is available again.
- Anti-tracking summary: Wi-Fi MAC randomization, hostname, and time
  zone. Tails' generic values (UTC) are kept: personalizing them
  would create a fingerprint.

Turning camera/microphone off is at system level, **not** a physical
switch: compromised firmware is out of scope. For maximum certainty,
cover the camera.

### 5.5 Marock Encryption

LUKS status of the partitions (metadata only; it never unlocks or
mounts anything on its own), **change the boot password**, and **add
a recovery passphrase** (asks for the current password). It acts
only on the BOOT device verified by LUKS label.

### 5.6 Persistent Space (Marock) / Marock Encrypted Persistence

It replaces the stock Tails app: Tails' bind-mount presets are
replaced by **Marock's LUKS2 persistence**, with its own passphrase
separate from the boot password. You can:

- **Create** persistence (size of your choice) if the wizard did not.
- **Unlock / lock** it whenever you want. In Normal Mode it is
  **never** unlocked automatically; unlocking happens after login,
  not on the welcome screen.
- **Change the passphrase**.
- **Crypto-erase**: destroys the LUKS keys. It is **irreversible**:
  not even with the passphrase can the data be recovered. The
  partition remains; the data does not.

When unlocked, the `Persistent/`, `dotfiles/`, and `marock/` folders
are mounted; `Persistent/` is linked into your home folder. It does
not replicate Tails' presets (automatic bookmarks, printers, etc.).

### 5.7 Marock Duress PIN

Emergency PIN of **6 to 12 digits**. When configuring it you can
optionally enable **erasing persistence** when it triggers. On
trigger: it cuts the radios (`rfkill`), locks the session, wipes the
clipboard, erases persistence if you enabled that, and **powers the
machine off**.

Warnings:

- It is an **app-level** PIN, not a boot-level one: it does not
  replace a strong password and does not protect you if you are
  forced to unlock first.
- Erasure is **irreversible**.
- After 5 failed attempts there is a temporary lockout (15 min).
- Without unlocked persistence, the PIN lives only in the session
  (amnesic): you must reconfigure it at every boot.
- Forgotten PIN = no recovery.

Test it carefully, and never with unique data that has no backup.

### 5.8 Marock Tor — Relay Map

3D globe with the real relays from Tor's consensus (if Tor is not
running, the app says so; it **never invents relays**), colored by
role (guard/exit/middle), with arcs for your current circuits.

- **Live Tor location**: a banner updated every 5 s with the exit
  relay's country (geoip, approximate) and a change log. It is not
  your real location: it is where your traffic *appears* to be.
- **New identity** (NEWNYM): fresh circuits; it does not change your
  guard.
- **Automatic rotation**: how often circuits change, in minutes
  (0 = off). Rotating too often can harm anonymity; the app warns
  below 10 minutes.
- **Random relay** (exit/entry/both) and **manual selection** of any
  relay in the table as exit or entry.
- **Pin a country** for exit/entry, or **exclude countries**.
- **ISP protection**: bridge status (obfs4/Snowflake/meek) and
  anti-leak protections. Without bridges your ISP sees that you use
  Tor (not what you do inside it); with bridges the traffic is
  disguised, with no absolute guarantee. Bridges are only enabled
  if already configured from the welcome screen; Marock never
  invents addresses and does not accept lines pasted from random
  sites — a malicious bridge sees your IP and that you use Tor, so
  get bridges only through the welcome screen / official Tor
  channels and do not share your obfs4 lines. Quick guide: **obfs4**
  is the most block-resistant (private lines), **Snowflake** the
  easiest but slowest, **meek** the last resort. The panel only
  says "ACTIVE" when Tor confirms the bridges and their plugin; if
  bootstrap is not at 100%, the app warns the connection is not yet
  confirmed, and if applying a mode fails, the previous state is
  restored. Addresses are never shown. The change lasts **only this
  session**: after a reboot the welcome screen rules. VPN-over-Tor
  is not offered: it usually harms anonymity.
- Utilities: restart Tor, clear node preferences, view circuits,
  copy fingerprints.

> ⚠️ **Anonymity warning**: pinning countries or a specific relay is
> the **most identifiable** thing you can do; it shrinks your
> anonymity set. Tor's automatic selection is the safe default.
> **"Back to automatic"** restores the safe selection in one click.
> Use pinning only if you understand the cost.

### 5.9 Marock Profiles

Multi-profile GUI. Built-in profiles:

| Profile | Summary |
|---|---|
| **Normal** | Normal firewall, camera/mic/Bluetooth on, GPS off, automatic Tor, no rotation or bridges. |
| **Blindado (Armored)** | Secure firewall, all tracking off, rotation every 10 min. |
| **Lockdown** | Lockdown firewall, everything off, rotation every 5 min. |
| **Anti-ISP** | Secure firewall, tracking off, Snowflake bridges, rotation 10 min. Requires bridges configured on the welcome screen. |
| **Changing location** | Secure firewall, tracking off, rotation 3 min with random exit. |

Note: applying the **Normal** profile turns camera, microphone, and
Bluetooth on even though Bluetooth starts off at boot; that is your
explicit action, and after a reboot Bluetooth starts off again.

You can create **custom profiles** (firewall, bridges, camera/mic/
GPS/Bluetooth toggles, rotation, exit country, random exit), save
the current state as a profile, preview what applying changes,
delete profiles, and export/import them as JSON. Applying is "best
effort" per step: if something fails, the app reports it step by
step. Without unlocked persistence, profiles live only in the
session.

### 5.10 Marock Anti-Stingray

Defense against fake networks on this hardware (experimental
heuristics, no "enterprise" claim):

- **Wi-Fi scan and analysis**: evil twin (same SSID with
  inconsistent security; an open clone of your WPA2 network is
  critical), signal jumps, weak WEP/TKIP, hidden clones, channel
  anomalies.
- **Pin a network (BSSID pin)**: pin your trusted network; if it
  appears with a different BSSID or different security, the alert
  fires.
- **Background guard**: every 30 s it checks the connection, gateway
  MAC changes (ARP spoofing), rogue DHCP, and LAN DNS offered under
  a Tor-only policy. On-screen alert and **auto-disconnect** if you
  are joined to a suspicious AP (on by default, configurable).
- **Kill cellular/WWAN**: modem-driver blacklist, WWAN `rfkill`, and
  ModemManager masked.

> Honest limit: a laptop without an SDR or a cellular modem **does
> not directly detect a cellular IMSI catcher (stingray)**. The
> defense is to kill the WWAN surface and hunt fake Wi-Fi networks,
> which is the real vector against this machine. Legitimate mesh/
> multi-AP networks can cause false positives; that is why
> auto-disconnect only acts if you are connected to the suspicious
> AP.

### 5.11 Marock Killswitch

Optional and **off by default**. If you arm it and Tor dies or loses
bootstrap, it cuts all network instantly (nftables drop-all except
loopback + `rfkill` Wi-Fi/WWAN/Bluetooth + NetworkManager off) so
not one byte leaves outside Tor.

- **Panic button**: immediate cut, with confirmation.
- **Restore**: always manual; the network does not come back on its
  own. Bluetooth and WWAN stay blocked for privacy after restoring.
- **Grace period**: it never triggers in the first 120 s after boot
  (Tor bootstrap) or for brief drops (<30 s).
- **Encrypted cross-shutdown log** (optional, its own password of at
  least 12 characters): records events, total armed time, triggers,
  and whether shutdown was clean. At the next boot, when you unlock
  it, the app shows how much time passed and the history; **if it
  was left armed and shutdown was not clean** (power cut, crash), it
  **auto-activates** until you restore manually. Without unlocked
  persistence the log does not survive shutdown (the app warns you).
  Elapsed time is approximate (pre-Tor/NTP clock). Forgotten log
  password = unreadable log, no recovery.

The killswitch cuts the network; it **does not erase data** — that
is the Duress PIN's job.

### 5.12 Encrypted backup (Backup tab)

In **Marock Control Center → Backup** you can create encrypted
backups of your persistence on **another** USB stick, restore them,
and prune (delete) old backups. Restore and prune are destructive:
they require the presence-confirmation code (§4); typing `RESTAURAR`
or `PODAR` alone authorizes nothing. A backup you never test-restore
is not a backup: do a test restore before depending on it, and never
keep the only copy on the same stick you are backing up. It is
essential before reflashing (§9), because reflashing destroys access
to persistence.

### 5.13 Marock Identities

Isolated secondary identities, GrapheneOS-style as far as a live OS
allows (see [`identidades.md`](identidades.md)). Each identity has:

- Its **own encrypted vault** (scrypt + ChaCha20 + HMAC),
- An **isolated home** at `~/Identidades/<name>`,
- A **separate Tor Browser profile**.

From the **Marock Identities** GUI you can list, create, unlock/open
the home of, and delete identities (deletion requires typing
`BORRAR` and overwrites the vault). Identities persist **only if
encrypted persistence is already unlocked**; otherwise they live in
session RAM and vanish at shutdown.

Honest limits: an identity is **not a separate OS user**. All
identities share the amnesia uid, the kernel, the Tor daemon, and
the network namespace; separation is files/vault/browser-profile
only. Separate Tor circuits come only from browser-profile isolation,
not from a per-identity Tor daemon. Deletion on flash/overlay is
best-effort. Do not use Identities to keep apart activities whose
linkage would endanger you — use separate sticks and separate
sessions for that.

---

## 6. Tor in Marock: what to expect

- Everything leaves through Tor; the firewall denies the rest
  according to the mode.
- Your ISP can see that you use Tor unless you use **bridges**
  configured on the welcome screen (obfs4/Snowflake/meek).
- The "location" sites see is the exit relay's; it changes with your
  circuits. The 3D map shows it live.
- Do not pin relays/countries without a concrete need (see the
  warning in §5.8). Do not use VPN-over-Tor on your own expecting
  more anonymity.
- **Tor is slow or does not connect:** give bootstrap time first and
  check the Tor app/GUI state before changing anything. Check the
  system clock (a badly wrong clock breaks Tor), whether bridges are
  configured on the welcome screen, and whether Tor Browser connects
  even if the Marock Tor GUI does not — that distinction tells you
  whether Tor itself or only the Marock layer is failing. Do not
  "fix" it by lowering the firewall, disabling Tor enforcement, or
  adding aggressive rotation: that trades anonymity for speed. If it
  still does not connect, photograph the exact bootstrap percentage/
  error and note the boot mode; that is the evidence needed to
  diagnose it. (As of 2026-12-19, Tor connection on the physical
  Lenovo with the latest experimental image is still being verified;
  it is not yet proven fixed on hardware.)

---

## 7. Persistence: golden rules

1. Its own strong passphrase, different from the boot password.
2. Unlock it only when you need it; lock it when you finish.
3. Anything saved outside `Persistent/` is lost at shutdown.
4. Crypto-erase and Duress-with-erasure are irreversible.
5. Keep an encrypted backup, off the stick, of anything you cannot
   afford to lose.

---

## 8. Duress and killswitch: before enabling them

- Read §5.7 and §5.11 completely.
- Test the killswitch first without arming the log: arm it, press
  panic, restore. Confirm you get the network back.
- Configure Duress only if you understand that the optional erasure
  destroys persistence forever.
- Neither protects against physical coercion or against an attacker
  who has already unlocked your session.

---

## 9. Updates

Marock follows Tails: when Tails publishes a security release,
Marock is rebuilt on top of it. Today **there is no Marock release
signing key**: `SHA256SUMS` is unsigned, so the checksum only proves
the file matches that checksum file, not who published it. Confirm
the version through an independent channel when one is published,
and do not accept images from third parties. Update by downloading
the new image, verifying it (§3.1), and reflashing. ⚠ Reflashing the
same stick **destroys access** to BOOT/SYSTEM/persistence (the image
rewrites the GPT and the wizard recreates the encrypted partitions):
persistence is **not** carried over. Before reflashing, make a
verified encrypted backup on another stick (Backup tab in Marock
Control Center) and confirm it restores.

Remember §2: reflashing alone does not update the Secure Mode system
copied into encrypted BOOT at provisioning time. After flashing a
new image, reprovision (`BORRAR` then `CREATE` in First-Boot Setup)
or Secure Mode will keep booting the old code while Normal Mode
boots the new one — the exact confusion that made a fixed image look
unfixed. There is no silent automatic update: you decide when.

---

## 10. Frequently asked questions

**Is Normal Mode "less secure"?**
It is Tails' behavior, with the Marock apps available, but without
unlocking the encrypted system. Secure Mode adds encrypted boot with
a password before the system.

**Can I use Normal Mode without touching my encrypted data?**
Yes: that is exactly what it is for. BOOT, SYSTEM, and persistence
stay sealed until you open them.

**I forgot my boot password.**
Use the recovery slot if you created one. If not, there is no
recovery: by design there is no master password.

**Why doesn't hotel Wi-Fi work in Secure?**
The captive portal needs DNS/LAN, which are denied in Secure/
Lockdown. Switch the firewall to Normal, sign in to the portal, and
switch back to Secure.

**Secure Mode powers off again and again.**
That is fail-closed behavior: password rejected after the retries, a
dm-verity/manifest verification that does not match, or the app
layer not installing completely. Do not keep typing your password if
the boot screen looks different from usual (possible ESP tampering,
§11): photograph the exact screen and reprovision from a verified
image, restoring your encrypted backup. Normal Mode remains
available without touching the encrypted partitions.

**I reflashed the new image but Secure Mode shows the same errors.**
Secure Mode boots the copy inside encrypted BOOT from provisioning
time; reflashing does not update it. Back up persistence, then
reprovision with `BORRAR` + `CREATE` (§2, §9) and test again.

**Tor does not connect. Is it my Wi-Fi?**
Not necessarily. Check bootstrap state/time, the system clock,
bridges on the welcome screen, and Tor Browser vs. the Marock Tor
GUI (§6). Photograph the exact error; do not lower protections to
make it connect.

**The app says the daemon is not responding.**
The apps do not fake success. Restart the session; if it persists,
note the exact error and the boot entry you used. A daemon that
fails to start (for example a systemd namespace error) also takes
the firewall/Anti-Chupón and most toolbox apps with it — report the
exact message rather than working around it.

**Can I always pin my Tor exit to one country?**
You can, but it makes you more identifiable (§5.8). Automatic is the
recommendation.

**Does anti-stingray detect a cellular stingray?**
Not directly without an SDR/modem (§5.10). It kills the cellular
surface and hunts fake Wi-Fi networks.

**Are Identities like GrapheneOS user profiles?**
As close as a live OS allows, but not equal: separate encrypted
vault, isolated home, and separate Tor Browser profile — same uid,
kernel, and Tor daemon (§5.13).

**Where are my profiles and settings stored?**
In the session (amnesic) unless persistence is unlocked, in which
case profiles, Wi-Fi pins, killswitch config, its encrypted log, and
Identities are mirrored there.

**Bluetooth does not appear.**
It starts off on purpose. Turn it on from the privacy page, for the
session only.

---

## 11. Honest limits and project status

- **Experimental, not externally audited.** The internal audit keeps
  a NO-GO on calling it "stable" or selling it as a finished product
  until, with evidence: a complete physical Lenovo test (wizard,
  Secure, Normal, negative tests), a signed Secure Boot chain, the
  offline release-key ceremony, an external audit, and legal review.
  Open gaps are tracked in [`grietas.md`](grietas.md).
- **Secure Boot is not claimed.** The guided MOK flow can enroll a
  key, but today that does not authenticate `grub.cfg`, the command
  line, the initrd, or the squashfs: the state remains
  `protected=false`. The ESP is unencrypted FAT32 (UEFI requires
  it); without a signed chain, anyone holding the stick for a while
  can replace the password prompt (evil-maid). If boot looks
  different, do not type your password.
- **dm-verity in Secure** *(Unreleased tree; not in the shipped
  0.3.0-experimental image)*: the wizard builds the dm-verity tree
  and a signed manifest (Ed25519), and Secure verifies the signature
  and the full tree before exposing the system, powering off on any
  mismatch. But the key is **per-installation** and lives inside the
  encrypted BOOT: it detects someone writing SYSTEM without your
  password; it does not prove official origin, and whoever has the
  password can extract it and re-sign. Authenticated anti-rollback
  is still pending.
- **No plausible deniability**: partition labels and LUKS metadata
  reveal that the stick carries encrypted Marock even if you never
  open it in Normal Mode.
- **Presence confirmation** (§4) was redesigned so the code never
  travels over the session bus; the real session-bus test and
  real-GNOME/Lenovo evidence are still pending. Do not treat it as
  proven.
- **Identities** (§5.13) share uid/kernel/Tor daemon; they are
  file/vault/browser-profile separation, not OS users.
- **Tor on hardware**: connection/bootstrap with the latest
  experimental image on the physical Lenovo is still being verified
  (2026-12-19); a green CI build is not hardware proof.
- The GUIs are verified by compilation, `--help`, and protocol/unit
  tests; full visual evidence in a real GNOME session on the Lenovo
  is still part of the test sheet, not yet evidence.
- nftables rules are really validated in CI/Lenovo; the development
  environment does not allow `nft -c` with netlink.
- Compromised firmware/hardware, coercion, and password observation
  are out of scope.
- One single key opens BOOT+SYSTEM by design: whoever has it, gets
  in. Protect it like your house key. GRUB unlocks LUKS2 with
  PBKDF2 only (no Argon2id at that stage), mitigated with maximum
  tolerable iterations, an enforced strong password, and an
  Argon2id slot for later stages.

If something fails, keep a photo of the exact screen, the boot entry
you chose, and any log the system leaves (`marock-wizard.log` on
MAROCKESP if it was the wizard). That is what allows fixing it
without guessing.

---

## Licenses and attribution

Marock Linux code is GPL-3.0-or-later: you may use, study, modify,
and redistribute it — including charging for support, hardware, or
distribution — as long as you provide the corresponding source code
under the same license; the GPL does not allow closing derived code.
Marock is derived from Tails (GPL-3.0-or-later, © the Tails
developers) and includes Debian packages under their own licenses;
see [`../../LICENSES/`](../../LICENSES/) in the source tree. Marock
Linux is an independent project, with no affiliation with or
endorsement by the Tails project or The Tor Project; "Tails" and
"Tor" are trademarks of The Tor Project, Inc., cited only to describe
the origin.
