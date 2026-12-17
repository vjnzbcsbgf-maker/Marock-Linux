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
| **Marock ISO** | Transport + live medium. Boots Normal Mode. | SHA-256 + signed metadata. **Not encrypted** — anyone can read it. An ISO cannot be LUKS-encrypted and still boot. |
| **Installer image (`.img`)** | Flash to a 16+ GiB USB; first boot provisions encrypted partitions on the same stick. | LUKS2-encrypted BOOT + SYSTEM partitions, unlocked by your single boot password. |

Two modes on the installed USB:

- **Marock Normal Mode** (default entry, 10 s timeout) — upstream-compatible
  behavior with Tor enforcement intact. The Marock apps are available, but
  the encrypted partitions stay sealed: Normal Mode never mounts, unlocks,
  or probes them. Use it when you want a clean live session without your
  encrypted data.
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
   balenaEtcher. This erases the stick completely.
4. **Boot** the target computer from the USB in UEFI mode (often F12 for
   the boot menu; exact key varies by vendor).
5. **First boot only:** choose **Marock First-Boot Setup**. A text wizard
   runs before the OS and asks you to create your **single boot
   password** (typed twice, echo off). It must be strong: at least 14
   characters with mixed classes, or a long passphrase. Optionally add a
   recovery passphrase and encrypted persistence. Type `CREATE` to
   confirm. The wizard provisions the encrypted BOOT (512 MiB) and SYSTEM
   (4 GiB) partitions in the stick's free space and ends with
   **SETUP COMPLETE**, then powers off.
6. **Every later boot:** pick **Marock Linux (Secure Mode)** and type your
   boot password at the TTY prompt, or let the default **Normal Mode**
   start after 10 seconds.

> **Write your password down offline** (password manager or sealed note).
> There is no master key, no escrow, and no reset. A forgotten boot
> password means the encrypted system is gone; a forgotten persistence
> passphrase means that data is gone.

## 3. The desktop and Marock apps

The GNOME menu has a **Marock** folder (black ML wallpaper by default).
Bluetooth is **off at boot** (rfkill + masked service + driver blacklist);
turn it on from the privacy app only when you need it — it returns to off
at reboot.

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
- **Secure** — default-deny egress except loopback, established traffic,
  DHCP and Tor itself. DNS, IPv6 and LAN are dropped and counted.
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

Set a PIN in the Duress app. Entering it triggers, immediately: radios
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

- **Normal** — Tails-compatible, Tor automatic, no rotation.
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

## 11. Recovery and troubleshooting

- **Forgotten password:** unrecoverable by design. Check Caps Lock and
  keyboard layout first (early-boot layout may differ). Otherwise
  re-flash and re-provision; persistence with a remembered passphrase can
  still be unlocked from a fresh install.
- **Secure Mode will not unlock:** confirm you are typing the boot
  password (not the persistence passphrase). Retries are limited and the
  machine powers off — that is intentional.
- **Wi-Fi captive portal fails:** switch the firewall to Normal, sign in,
  switch back to Secure.
- **An app shows a daemon error:** the privileged helper is not running;
  the app will not fake the action. Reboot; if it persists, report it
  with the exact error text.
- **Something looks tampered with** (unexpected boot prompt, changed
  menu): stop, do not type your password, and re-provision from a
  verified image. Without enrolled Secure Boot keys, boot files on the
  ESP are not authenticated (see limits).

## Honest limits

- **Experimental, unaudited.** The independent auditor's verdict is NO-GO
  for any "stable"/production claim until physical Secure-mode boot,
  negative/tamper tests, Secure Boot proof and a second audit pass.
- **Secure Boot is not claimed** until you enroll the Marock MOK key.
  Remastering breaks upstream signatures; without MOK the ESP/stage-0 is
  unauthenticated (evil-maid risk).
- **dm-verity + signed manifest are designed and unit-tested but not yet
  enforced** in the Secure boot path. Encryption hides content; it does
  not by itself prove the system is untampered.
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

Marock Linux code is GPL-3.0-or-later. It is derived from Tails
(GPL-3.0-or-later, © the Tails developers) and includes Debian packages
under their own licenses; see `LICENSES/` in the source tree. Marock
Linux is an independent project, not affiliated with or endorsed by the
Tails project or The Tor Project.
