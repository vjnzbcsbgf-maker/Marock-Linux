# Marock Linux — Store copy (EN) · $125 tier

> **INTERNAL PUBLISH GATE — DO NOT PUBLISH AS A LIVE OFFER YET.**
> Marock Linux is **0.3.0-experimental**, not stable, and not externally
> audited. The internal final audit verdict is **NO-GO** for selling it as a
> finished product until its evidence gates pass (complete physical Secure
> Mode proof on the reference Lenovo, enrolled MOK with a proven signed boot
> chain, a real offline release-signing key, presence confirmation proven in
> a real session, reused-media sanitization evidence, and an external audit).
> Until then: **no checkout, no pre-orders, no deposits, no countdowns, no
> artificial scarcity.** This page is ready-to-publish copy for when the
> gates pass, plus a free, no-commitment waitlist in the meantime. Every
> claim below must be re-verified against the exact image being sold before
> checkout opens; if a claim's evidence does not exist, the claim comes out.

---

## Storefront banner (always visible above the price)

**Experimental software. Read this before you pay.**
Marock Linux is an independent, privacy-focused live system derived from
Tails. It is not externally audited yet, and no tool can guarantee anonymity.
If you need the mature, audited option today, use stock Tails — it is free,
and we will happily point you to it. Buy Marock only if you want encrypted
boot and system-level exposure controls and you accept experimental status.

## Product title

**Marock Linux Verified USB 64 GB + Assisted Setup — $125 USD**

*Your USB. Your key. Your system.*

Shipping and taxes are **not** included in the $125 and will be shown in
full before you pay. There is no discounted "was" price: $125 is the only
price this tier has ever had, and we do not invent anchor prices.

## What you are paying for (and what you are not)

The software is free and open source (GPL-3.0-or-later for Marock's own code;
Tails and Debian components keep their licenses). You can download the same
image for free, verify it yourself, and redistribute it under the GPL. A
self-downloaded, self-verified image is **not** cryptographically inferior
to this USB.

The $125 pays for things that are not the code:

- a branded 64 GB USB drive, imaged and verified unit by unit against the
  published hash, with a tamper-evident seal;
- a printed quick-start guide and the verification hash on paper, so you can
  check the drive when it arrives;
- **one hour of assisted setup** (remote): first boot, creating your boot
  password, optional encrypted persistence, recovery slot, and a basic
  threat-model conversation for your situation;
- **30 days of initial support** in published hours (English/Spanish);
- a warranty on the physical drive (replacement if the medium is defective);
- a fixed **$10 per unit set aside for the pending external security audit**,
  with the balance published. Setting money aside does **not** make Marock
  "audited" — that word is earned only when a report exists.

It does **not** buy: exclusive software, guaranteed anonymity, recovery of a
lost password, Secure Boot, certification of your computer, or 24/7 support.

### Where the $125 goes (illustrative allocation, updated before launch)

| Allocation | USD |
|---|---:|
| Branded 64 GB USB drive | 15 |
| Imaging, per-unit verification, seal, packaging, printed guide | 10 |
| Assisted setup session (1 h) | 60 |
| Initial support reserve (30 days) | 15 |
| Payment processing (~4%) | 5 |
| Warranty / returns reserve (returned drives are destroyed, never resold) | 5 |
| External audit fund | 10 |
| Operations | 5 |
| **Total** | **125** |

This is an allocation of the price, not a claim about the software's
"market value." If real quotes break these numbers, we change the price or
the included support — we never cut verification and never inflate a claim.

## What Marock does — with the honest qualifier attached

- **Encrypted boot, one key.** A TTY wizard on first boot creates your single
  boot password before the OS loads. BOOT and SYSTEM live in LUKS2
  partitions; the system keyfile never travels on the kernel command line.
  The drive ships **unprovisioned**: your password is created by you, on your
  machine, never by us.
  *Qualifier: the ESP with the bootloader stays in clear (stock UEFI firmware
  cannot read LUKS) and is not authenticated today. Secure Boot is not
  claimed until a signed chain with an enrolled MOK is proven on hardware.
  dm-verity with a per-install signed manifest is implemented in the current
  tree and tested locally/QEMU; it authenticates SYSTEM against a
  SYSTEM-only writer, not official origin, and the shipped
  0.3.0-experimental image does not enforce it yet. Full physical Secure
  Mode evidence is still pending.*
- **Normal Mode that leaves your data sealed.** Boots close to stock Tails
  with the Marock app overlay, without unlocking or mounting your encrypted
  partitions.
  *Qualifier: in Normal Mode, protection is Tails' protection; the full
  Marock armor lives in Secure Mode.*
- **Firewall + Anti-Chupón.** nftables designed default-deny in Secure Mode:
  only the Tor user may egress; DNS, IPv6 and LAN are denied. Anti-Chupón
  counts and shows traffic that tries to leave outside Tor.
  *Qualifier: not yet leak-tested on physical hardware. Anti-Chupón is
  transparent accounting and alerting — never carrier-billing circumvention
  or "free data."*
- **Sensors under your control.** Bluetooth is off at boot at system level;
  camera, microphone and GPS/location have system-level GUI switches, plus a
  one-click Wi-Fi + Ethernet kill.
  *Qualifier: camera and microphone do **not** start off today — switch them
  off in the GUI or apply a profile that does. The internal microphone is
  muted at capture level (PipeWire/ALSA), its module is not unloaded. Root
  can reverse any switch.*
- **Tor relay map, profiles, killswitch, Duress PIN.** A 3D map of real
  consensus relays with live circuits and rotation; one-click profiles
  (Normal, Armored, Lockdown, Anti-ISP, Changing Location); an optional
  killswitch with an encrypted cross-shutdown log; an in-app duress PIN.
  *Qualifier: manually pinning countries or relays **reduces** anonymity —
  the app warns you and automatic stays the default, as Tor recommends.
  Exit location is GeoIP country of the exit relay: approximate. The
  killswitch is optional and off by default; its cross-session log needs
  unlocked persistence. The duress PIN is app-level, not boot-level.*
- **Rogue-network guard.** Evil-twin Wi-Fi detection, BSSID pinning,
  rogue gateway/DHCP/DNS watching, cellular/WWAN surface removed, automatic
  disconnect from a suspicious network.
  *Qualifier: a laptop without an SDR cannot directly detect a cellular IMSI
  catcher; the defense is removing the WWAN surface and hunting fake Wi-Fi.
  Heuristics can false-positive on legitimate mesh networks.*
- **Encrypted persistence, explicitly unlocked.** A LUKS2/Argon2id volume
  with its own passphrase, separate from the boot password, off by default.
  *Qualifier: it does not replicate Tails' automatic persistence presets
  (bookmarks, printers…); it is an encrypted volume with a persistent folder
  and dotfiles. Lose the passphrase without a recovery slot and the data is
  gone — we cannot recover it, by design.*

## Compatibility — narrow, on purpose

x86_64 with UEFI. Reference hardware: Lenovo IdeaPad L340-15API (Ryzen 7
3700U / Vega 10). Other PCs are **untested**; we claim no general
compatibility. If your machine is not the reference model, the free download
is the right first step — test before you pay for hardware and setup. If the
drive does not boot on a machine matching the published requirements, the
medium warranty and return terms below apply.

## Who should not buy this

- Anyone whose safety depends on audited, production-ready software today.
  Use stock Tails.
- Anyone expecting guaranteed anonymity, "military grade" anything, or
  protection against compromised firmware/hardware or physical coercion.
  Software cannot promise that; we won't pretend it can.
- Anyone who needs us to recover a forgotten password. There is no backdoor
  and no master key. That is the point.

## Shipping, returns, warranty — two separate promises

- **The physical drive** is warranted against defects: a defective medium is
  replaced free during the warranty period stated at checkout. Returns follow
  the published window and condition terms shown before payment.
- **Returned or reused drives are never resold as "verified."** Reused-media
  sanitization is not proven end to end (flash wear-leveling can retain
  unreachable old cells; logical overwrite is not guaranteed physical
  erasure), so a returned drive is destroyed/recycled and replaced with a
  new one. The cost sits in the warranty reserve, not on the next customer.
- **The experimental software** is provided "as is," without warranty of any
  kind, including fitness for a particular purpose — including anonymity.
  The medium warranty never implies a software security guarantee.
- Check the tamper seal and the printed hash on arrival. If the seal is
  broken, do not enter any password; contact support for a replacement.

## Privacy of the store itself

We collect the minimum data needed to ship your order and process payment
through the declared payment processor. No hidden trackers, no selling data,
no telemetry in the product. A privacy notice matching the real checkout
flow is published before checkout opens — not after.

## FAQ

**Why pay $125 for free software?**
For the branded drive, per-unit verification, tamper seal, printed guide,
one hour of assisted setup, 30 days of support, medium warranty, and the
$10 audit-fund contribution. The download is free and the GPL lets you
redistribute the software; no tier closes the code.

**Is Marock more anonymous than Tails?**
We do not claim that. Anonymity depends on Tor and on your behavior. Marock
adds control over your machine — what boots, what egresses, which sensors
are live — not guaranteed extra anonymity.

**Is it audited?**
Not independently, yet. The internal audit keeps a NO-GO on "stable" until
named gates pass with evidence. Part of your $125 funds that external audit;
until its report exists, "audited" is a word we do not use about ourselves.

**What if I forget my boot password?**
Without a recovery slot you created, the encrypted data cannot be recovered.
Not by us, not by anyone. The assisted setup includes creating recovery and
storing it off the drive.

**Can I use Normal Mode without my password?**
Yes — it boots like Tails with your encrypted partitions sealed and
untouched.

**Does Anti-Chupón give me free data?**
No. It counts and blocks traffic outside Tor. It does not evade any
carrier's billing.

**Does it really detect Stingrays?**
It detects fake Wi-Fi networks and removes the laptop's cellular surface. A
cellular IMSI catcher is not directly detectable without specialized radio
hardware, and saying otherwise would be lying.

**Why is there no checkout button today?**
Because the audit gates above have not all passed. Join the free waitlist —
no deposit, no commitment, no countdown. We would rather sell later and
honestly than now and inflated. Do not pay anyone selling "Marock Linux"
outside the official channels linked here: today there is no official sale.

## Disclaimers

- **Experimental:** Marock Linux is provided "as is," without warranty of any
  kind, express or implied. Use at your own risk.
- **No affiliation:** Marock Linux is an independent project, not affiliated
  with or endorsed by Tails or The Tor Project. "Tails" is a trademark of
  The Tor Project, Inc.; "Tor" and the Onion logo are trademarks of The Tor
  Project, Inc. Mentions here are nominative, describing the technical base.
- **Anonymity:** no tool guarantees anonymity. Tor, Tails and Marock reduce
  specific risks; your behavior, hardware and environment still matter.
  Compromised firmware/hardware and physical coercion are out of scope for
  any software.
- **Encryption ≠ authentication:** see the encrypted-boot qualifier above.
  Until an enrolled MOK, a proven signed boot chain and an offline release
  key exist, origin authentication remains open, and this page says so next
  to the feature it affects.
- **Data:** lose your passwords without recovery and your encrypted data is
  lost. Keep backups of what matters off the drive.
- **Legal:** verify that using Tor, bridges and encryption is legal in your
  jurisdiction. Marock does not facilitate billing evasion or unauthorized
  access to other people's networks.
- **Price:** $125 USD plus shipping and taxes shown before payment, once
  checkout opens. No pre-orders or deposits while the NO-GO stands.

*Privacy is architecture. Security is verification.*
