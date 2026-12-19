# Marock Linux — User Manual

**Privacy is architecture. Security is verification.**

Marock Linux is an independent privacy-focused live operating system derived
from Tails 7.19.1, for x86_64/UEFI computers (target hardware: Lenovo
IdeaPad L340-15API; other compatible PCs may work and are untested).

> **Status: 0.3.0-experimental (installer image + GNOME app suite).**
> Marock is not production-ready and has not passed an independent
> security audit. Do not trust it with your safety until a release
> explicitly says otherwise. Read [Honest limits](#honest-limits) first.

Marock Linux is not affiliated with or endorsed by the Tails project or
The Tor Project. "Tails" is a trademark of The Tor Project, Inc.; it is
used here only to describe what Marock is derived from. "Tor" is a
trademark of The Tor Project, Inc.

---

## 1. What you get

Two artifacts, with different properties:

| Artifact | What it is | Protection |
|---|---|---|
| **Marock ISO** | Transport + live medium. Boots Normal Mode. | SHA-256 checksum (unsigned today; signed metadata is a target gate, no release key exists yet). **Not encrypted** — anyone can read it. An ISO cannot be LUKS-encrypted and still boot. |
| **Installer image (`.img`)** | Flash to a 16+ GiB USB; first boot provisions encrypted partitions on the same stick. | LUKS2-encrypted BOOT + SYSTEM partitions, unlocked by your single boot password. |

Two modes on the installed USB:

- **Marock Normal Mode** (default entry, 10 s timeout) — upstream-compatible
  behavior with Tor enforcement intact. The Marock apps are available, but
  the encrypted partitions stay sealed: Normal Mode does not mount or
  unlock them. Their partition labels and LUKS metadata are still visible
  to anyone who inspects the stick — there is no plausible deniability.
  Use it when you want a clean live session without your encrypted data.
- **Marock Secure Mode** — asks your boot password in a text (TTY) prompt
  **before the boot menu and before the OS**. It unlocks the
  LUKS2-encrypted BOOT partition (kernel, initramfs and menu live inside
  ciphertext); a random keyfile inside BOOT then unlocks the LUKS2 system
  partition. The keyfile never appears on the kernel command line.
  Fail-closed: wrong password, limited retries, then poweroff. No rescue
  shell.

The session is **amnesic by default**: nothing is written to the USB
unless you create and unlock encrypted persistence (section 5). There is
no swap and no hibernation.

## 2. Install

You need: a trusted computer to verify the download, a 16+ GiB USB stick
(it will be erased), and a UEFI x86_64 computer.

1. **Download** the installer image and its `SHA256SUMS` from the official
   Marock release location only.
2. **Verify** before writing anything:
   ```sh
   sha256sum -c SHA256SUMS
   ```
   Stop if the checksum differs. A checksum only proves the file matches
   the checksum file — confirm the release through an independent channel
   when one is published.
3. **Flash** the `.img` to the USB stick with Rufus (**DD mode**) or
   balenaEtcher. This destroys access to whatever was on the stick,
   but it does not physically overwrite the whole medium: space left
   unassigned can retain recoverable old data (see step 5).
4. **Boot** the target computer from the USB in UEFI mode (often F12 for
   the boot menu; exact key varies by vendor).
5. **First boot only:** choose **Marock First-Boot Setup**. A text wizard
   runs before the OS and asks you to create your **single boot
   password** (typed twice, echo off). It must be strong: at least 14
   characters with mixed classes, or a long passphrase. Optionally add a
   recovery passphrase and encrypted persistence. Type `CREATE` to
   confirm. The wizard first overwrites the whole BOOT, SYSTEM and
   PERSIST (if requested) partitions with zeros, then encrypts them
   (LUKS2; BOOT 512 MiB, SYSTEM 4 GiB) in the stick's free space and
   ends with **SETUP COMPLETE**, then powers off. On a slow stick the
   overwrite adds several minutes: plug in power and do not remove
   the USB. It is a *logical* overwrite — flash wear-leveling can
   retain old cells no host write can reach, so it is not a physical
   secure-erase guarantee for a reused stick. Free space outside
   those partitions is untouched and may retain recoverable old
   data; if the stick ever held anything sensitive, use a new one or
   verifiably secure-erase it first.
6. **Every later boot:** pick **Marock Linux (Secure Mode)** and type your
   boot password at the TTY prompt, or let the default **Normal Mode**
   start after 10 seconds.

**Interrupted setup (power cut, forced off mid-wizard):** re-enter
**First-Boot Setup**. If the wizard finds half-provisioned Marock
partitions and the ESP has **no** "already provisioned" marker, it
offers typing `BORRAR` to delete **only** those interrupted
partitions (partial BOOT/SYSTEM/PERSIST; ESP and MAROCKLIVE are not
touched) and retry without re-flashing. Check the disk identity it
shows first — if the disk does not report as removable, confirm it is
your USB stick and not an internal drive. Deleting an interrupted
persistence destroys its contents, and cancelling after `BORRAR`
does not restore it. If it instead says the stick is **already
provisioned** (marker present), do not use Setup: boot Secure Mode.
If it cannot read the ESP or the identity changes, it refuses to
delete anything (fail-closed): do not force it; re-flash from a
verified image. This recovery flow does not yet have complete
evidence on the physical Lenovo; treat it as experimental. On wizard
failure it leaves `marock-wizard.log` on the MAROCKESP partition —
photograph the exact screen and keep that log.

> **Write your password down offline** (password manager or sealed note).
> There is no master key, no escrow, and no reset. A forgotten boot
> password means the encrypted system is gone; a forgotten persistence
> passphrase means that data is gone.

## 3. The desktop and Marock apps

The GNOME menu has a **Marock** folder (black ML wallpaper by default).
Bluetooth is **off at boot** (rfkill + masked service + driver blacklist);
turn it on from the privacy app only when you need it — it returns to off
at reboot. Camera, microphone and location do **not** start off by
default: switch them off in the privacy app if you will not use them
(and cover the camera for maximum certainty).

### Presence confirmation

Destructive or *de-protecting* actions (erasing persistence, lowering
the firewall, enabling camera/mic/GPS/Bluetooth, restoring network or
killswitch, setting up Duress, pinning Tor relays/countries, restoring
or pruning backups…) require a **single-use code** that expires in
90 seconds, allows 3 attempts, and is bound to the action and its
parameters. The code is shown only in the verified Marock GUI or on
the console (tty); it **never travels in a desktop notification** —
any process in your session could monitor the session bus and read
it, so a notification, if one appears, is only a code-less alert.
Typing words such as `BORRAR`, `RESTAURAR` or `PODAR` is only a typo
guard, not the authorization. Before typing the code, check that the
described action is exactly the one you initiated; if you are asked
for a code you did not trigger, ignore it: nothing will run. With no
safe delivery channel the action is refused (fail-closed); it never
falls back to sending the code by notification. This channel was
redesigned after the notification path was found capturable by other
session processes, and a real session-bus test plus evidence in a
real GNOME session on the Lenovo are still pending: do not treat it
as proven.

| App | What it does |
|---|---|
| **Control Center** | Dashboard: boot mode, Tor state, camera/mic state, Anti-Chupón traffic totals, security posture. |
| **Firewall & Anti-Chupón** | Firewall modes (normal / secure / lockdown) and live traffic counters. Secure and lockdown deny DNS, IPv6 and LAN egress; only Tor leaves the machine. Anti-Chupón is transparent anti-data-drain accounting and alerts — it never bypasses Tor and never circumvents carrier billing. |
| **Per-App Network** | Choose per application: **Tor** or **no network**. There is deliberately no direct clearnet option. |
| **Camera & Microphone** | System-level kill switches for camera, microphone, GPS/location and Bluetooth, plus a one-button **kill Wi-Fi + Ethernet** toggle. |
| **Encryption** | LUKS partition status (metadata only — never unlocks anything), change boot password, add a recovery passphrase. |
| **Encrypted Persistence** | Replaces the stock persistence app: create, unlock, lock, re-passphrase or crypto-erase Marock LUKS2 persistence (section 5). |
| **Duress PIN** | Emergency PIN app (section 7). |
| **Tor — Relay Map** | 3D globe of real Tor relays, circuit view, relay rotation, manual/random relay selection, anti-ISP bridges panel (section 6). |
| **Profiles** | One-click security profiles (section 8). |
| **Anti-Stingray** | Rogue-network guard (section 9). |
| **Killswitch** | Optional network killswitch with encrypted log (section 10). |

Apps ask a small root daemon to perform privileged actions; the daemon
accepts only a fixed allowlist of validated actions from the local user.
If the daemon is not running, apps show a clear error instead of
pretending success.

## 4. Firewall modes

- **Normal** — Tails-compatible egress; captive portals and the Unsafe
  Browser keep working. Anti-Chupón still counts traffic.
- **Secure** — designed as default-deny egress except loopback,
  established traffic, DHCP and Tor itself; DNS, IPv6 and LAN are
  dropped and counted. A leak test on physical hardware is still
  pending, so treat this as design intent, not measured proof.
  Captive portals will not work in this mode: sign in under Normal, then
  switch back.
- **Lockdown** — Secure plus ICMP dropped.

Counters reset when the ruleset reloads; they are a session view, not a
billing record.

## 5. Encrypted persistence

Persistence is **off by default** and has its **own passphrase**, separate
from the boot password. In **Encrypted Persistence** you can:

- **Create** a LUKS2 volume (Argon2id) of a chosen size in the USB's free
  space. It is left locked after creation.
- **Unlock** it explicitly after login. Normal Mode never unlocks it
  automatically. The `Persistent` folder is linked into your home.
- **Lock** it again, **change its passphrase**, or **crypto-erase** it by
  typing the confirmation word. Erasure destroys the LUKS header: the
  partition remains, the data does not.

Limits: Marock persistence does not replicate the upstream feature presets
(automatic bind-mounts for browser bookmarks, mail, printers, etc.). You
get `Persistent/`, `dotfiles/` and `marock/` folders. Unlocking happens
after login, not on the welcome screen.

## 6. Tor tools — and a warning

The relay map shows relays from Tor's real consensus (country positions
are approximate centroids). You can view circuits, request a **new
identity**, set **automatic circuit rotation** every N minutes, pin an
exit/entry **country** or a **specific relay**, pick a **random relay**,
and configure **bridges** (obfs4 / Snowflake / meek) so your ISP cannot
easily see that you use Tor. Bridge lines must already be configured on
the welcome screen; the app never invents bridge addresses.

> **Warning:** Tor's automatic guard and relay selection is the safe
> default. Pinning countries or specific relays, or rotating very
> frequently, shrinks your anonymity set and can fingerprint you. These
> controls exist because users asked for them; the defaults stay
> automatic, and **Back to automatic** undoes any pinning. A new identity
> does not change your guard relay.

The live "Tor location" banner shows the exit relay's country — that is
where your traffic appears to come from, not your physical location.

## 7. Duress PIN

Set a PIN (6 to 12 digits) in the Duress app. Entering it triggers, immediately: radios
off (rfkill), session lock, clipboard wipe, optional crypto-erase of
persistence **only if you enabled that at setup**, then poweroff. Five
wrong attempts lock the app for 15 minutes.

Honest scope: this is an **app-level** duress feature. It is not a LUKS
duress slot, it does not open a decoy system, and it cannot help if the
machine is already off or seized before you can use it. Without unlocked
persistence the PIN exists only for the session. A forgotten PIN cannot
be recovered.

## 8. Profiles

Built-in profiles apply a whole posture in one click:

- **Normal** — Tails-compatible, Tor automatic, no rotation. Applying
  it turns camera, microphone and Bluetooth **on**, even though
  Bluetooth starts off at boot; that is your explicit action, and
  Bluetooth is off again after reboot.
- **Blindado (Armored)** — Secure firewall, camera/mic/GPS/Bluetooth off,
  rotation every 10 minutes.
- **Lockdown** — Lockdown firewall, all tracking off, rotation 5 minutes.
- **Anti-ISP** — Secure firewall, tracking off, Snowflake bridges,
  rotation 10 minutes.
- **Changing location** — Secure firewall, tracking off, rotation
  3 minutes with random exit.

You can create custom profiles, save the current state as a profile, and
export/import them as JSON. Profiles live in the session unless
persistence is unlocked. Applying a profile is best-effort per step and
reports every failure; it never claims success it did not achieve.
Frequent rotation and random exits can reduce anonymity (section 6).

## 9. Anti-Stingray guard

A laptop without a radio receiver or cellular modem **cannot directly
detect a cellular IMSI catcher**. Marock's defense is to remove the
attack surface and hunt fake Wi-Fi networks:

- Cellular/WWAN drivers are blacklisted and the modem stack can be
  killed from the app.
- Wi-Fi scans are analyzed for **evil twins** (same network name with
  inconsistent security, e.g. an open clone of your WPA2 network), weak
  WEP/TKIP, hidden clones and signal/channel anomalies.
- **Pin** a trusted network: if it later appears with a different BSSID
  or security, you get an alert.
- The background guard checks every 30 seconds for gateway-MAC changes
  (ARP spoofing), rogue DHCP servers and unexpected LAN DNS, alerts you,
  and — if auto-disconnect is on — drops a suspicious connection.
- Wi-Fi uses randomized MAC addresses for scanning and connecting, and
  prefers protected management frames (PMF).

Heuristics can false-positive on legitimate mesh/multi-AP networks;
auto-disconnect only fires when you are actually joined to a suspicious
access point.

## 10. Killswitch (optional)

Off by default. When armed, if Tor dies or loses bootstrap, the
killswitch cuts all network egress (firewall drop-all except loopback,
rfkill, NetworkManager off) so nothing leaves outside Tor. A red
**Panic** button cuts the network immediately. Restoring is always
manual. There is a boot grace period so Tor can bootstrap.

With a log passphrase set, the killswitch keeps an **encrypted log** in
persistence: arming, triggers, durations and whether the last shutdown
was clean. Next boot, the app shows how much time passed and the
history; if the previous shutdown was **not clean** (power cut, crash,
forced off) while armed, it **re-activates automatically** until you
restore. Without unlocked persistence the log cannot survive a reboot,
and the app says so. Elapsed time is approximate (the clock may be
wrong before Tor synchronizes it). The killswitch cuts the network; it
does not erase data — that is the Duress PIN's job.

## 11. Backup, updates and re-flashing

The **Backup** tab in Control Center creates encrypted backups of your
persistence on another USB, and can restore or prune them. Restore and
prune are destructive: they require the presence-confirmation code
above; typing `RESTAURAR`/`PODAR` alone authorizes nothing. Test that
a backup actually restores before you depend on it.

Marock follows Tails: when Tails ships a security release, Marock is
rebuilt on it. There is **no Marock release signing key yet**:
`SHA256SUMS` is unsigned, so a checksum only proves the file matches
that checksum file, not who published it. Confirm releases through an
independent channel when one is published, and never accept images
from third parties. There is no silent auto-update: you decide when.

⚠ Re-flashing the same stick **destroys access** to BOOT, SYSTEM and
persistence (the image rewrites the partition table and the wizard
recreates the encrypted partitions): persistence is **not** carried
over. Before re-flashing, make a verified encrypted backup on a
different USB and confirm it restores.

## 12. Recovery and troubleshooting

- **Forgotten password:** unrecoverable by design. Check Caps Lock and
  keyboard layout first (early-boot layout may differ). Otherwise
  re-flash and re-provision; persistence with a remembered passphrase can
  still be unlocked from a fresh install.
- **Secure Mode will not unlock:** confirm you are typing the boot
  password (not the persistence passphrase). Retries are limited and the
  machine powers off — that is intentional.
- **Secure Mode powers off again and again:** that is fail-closed
  behavior — rejected password after retries, a dm-verity/manifest
  mismatch, or the app layer not installing completely. Do not keep
  typing your password if the boot screen looks different from usual
  (possible ESP tampering; see limits): photograph the exact screen
  and re-provision from a verified image, restoring your encrypted
  backup. Normal Mode remains available without touching the
  encrypted partitions.
- **Wi-Fi captive portal fails:** switch the firewall to Normal, sign in,
  switch back to Secure.
- **An app shows a daemon error:** the privileged helper is not running;
  the app will not fake the action. Reboot; if it persists, report it
  with the exact error text.
- **Something looks tampered with** (unexpected boot prompt, changed
  menu): stop, do not type your password, and re-provision from a
  verified image. Boot files on the ESP are not authenticated today, even after
  guided MOK enrollment (see limits).

## Honest limits

- **Experimental, not externally audited.** The internal verdict is
  NO-GO for any "stable" claim or sale as a finished product until,
  with evidence: a complete physical Lenovo test (wizard, Secure,
  Normal, negative tests), a signed Secure Boot chain, the offline
  release-key ceremony, an external audit and legal review.
- **Secure Boot is not claimed.** The guided MOK flow can enroll a
  key, but today that does not authenticate `grub.cfg`, the kernel
  command line, the initrd or the squashfs: the state remains
  `protected=false`. The ESP is unencrypted FAT32 (UEFI requires it);
  without a signed chain, anyone holding the stick briefly can
  replace the password prompt (evil-maid). If boot looks different,
  do not type your password.
- **dm-verity in Secure Mode**: the wizard builds the dm-verity tree
  and an Ed25519-signed manifest, and Secure Mode verifies the
  signature and the full tree before exposing the system, powering
  off on any mismatch. But the key is **per-installation** and lives
  inside the encrypted BOOT: it catches someone writing SYSTEM
  without your password, it does not prove official origin, and
  whoever has the password can extract it and re-sign. Authenticated
  anti-rollback is still pending.
- **GRUB unlocks LUKS2 with PBKDF2 only** (no Argon2id at that stage):
  mitigated with maximum tolerable iterations, an enforced strong
  password, and an Argon2id slot for later stages.
- **One single key opens boot + system**, by design. Anyone who learns
  it and holds the USB can boot Secure Mode. Persistence keeps its own
  passphrase.
- **Firmware/hardware compromise, hardware keyloggers and physical
  coercion are out of scope** for any software. There is no
  signature-antivirus theater; defense is immutability, confinement,
  egress denial and amnesia.
- GUI apps are verified by compilation, protocol tests and unit tests;
  visual verification on real hardware is part of the test sheet, not
  yet evidence.
- Relay positions, exit country and elapsed-time displays are
  approximations, labeled as such in the apps.

## Licenses and attribution

Marock Linux code is GPL-3.0-or-later: you may use, study, modify and
redistribute it — including charging for support, hardware or
distribution — as long as you provide the corresponding source under
the same license; the GPL does not allow closing derived code. It is
derived from Tails
(GPL-3.0-or-later, © the Tails developers) and includes Debian packages
under their own licenses; see `LICENSES/` in the source tree. Marock
Linux is an independent project, not affiliated with or endorsed by the
Tails project or The Tor Project.
