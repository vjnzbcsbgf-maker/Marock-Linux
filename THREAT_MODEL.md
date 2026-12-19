# Marock Linux — Threat Model

| Field | Value |
|---|---|
| Version | 0.2 (audit-300 update; register R-01…R-24) |
| Date | 2026-12-18 |
| Owner | Agent 24 — Security Auditor |
| Baseline | `docs/BASELINE.md` (Tails 7.19.1; Marock 0.3.0-experimental) |
| Status | **Experimental. Not stable, not production-ready, not independently audited. No valuation is claimed as proven.** |

> Privacy is architecture. Security is verification. Every claim in this
> document is labelled by evidence level: **[upstream]** inherited from Tails
> and only valid if unmodified, **[design]** specified but not yet proven by
> test, **[verified]** proven by a named test, **[limitation]** explicitly
> not protected. Since 0.1 some Marock claims have local/QEMU test evidence
> (dm-verity Secure enforcement, init-bottom fail-closed, whole-partition
> wipe regression); **none has complete physical-Lenovo evidence yet**, and
> the presence-confirmation gate G-04 was reopened by audit 300 (R-21).
> Code presence is never, by itself, a [verified] claim.

## 1. Scope and method

This model covers: the Marock ISO (transport/live medium), the installed
Marock USB (ESP + LUKS2 system partition + optional LUKS2 persistence),
Normal Mode, Marock Secure Mode, the build/release pipeline, and the target
hardware class (Lenovo IdeaPad L340-15API, AMD Ryzen 7 3700U / Radeon
Vega 10, and compatible x86_64/UEFI machines).

Method: asset/actor enumeration, trust-boundary analysis, STRIDE per
boundary, and abuse-case walkthroughs (§8). It must be re-reviewed at every
phase gate and whenever boot, crypto, network, or update design changes.
Challenges to `docs/BASELINE.md` belong in agent reports with evidence, not
in silent redesigns.

Out of scope: protecting a user who voluntarily discloses their identity,
opsec of accounts used inside a session, and the security of services the
user connects to. Those are real risks; Marock does not solve them.

## 2. System summary (per baseline)

```text
Marock ISO (ISO9660, NOT encrypted; SHA-256 sums currently UNSIGNED —
  no Marock release key exists yet, signed metadata is target design)
  └─ Normal Mode ........ upstream Tails behaviour [upstream, if unmodified]

Installed Marock USB (single stick: ESP + MAROCKLIVE + BOOT + SYSTEM)
  ├─ ESP (FAT32, plaintext): shim / GRUB            ← unauthenticated
  │                                                    unless Secure Boot
  │                                                    + MOK-signed chain
  │                                                    (protected=false today)
  ├─ MAROCKLIVE (FAT32 installer medium, serial 4D41-524C): must stay
  │    blocked as live-boot fallback in Secure (R-22)
  ├─ LUKS2 BOOT (single boot password, GRUB PBKDF2 + Argon2id slot):
  │    kernel/initrd + random SYSTEM keyfile + per-install Ed25519
  │    manifest key — authenticates SYSTEM only against writers
  │    without the boot password; proves no official origin
  ├─ LUKS2 SYSTEM (keyfile from BOOT, Argon2id)
  │    └─ squashfs (read-only) + dm-verity tree + signed manifest,
  │         verified fail-closed in initramfs [code+local tests;
  │         physical Lenovo proof pending]
  │    └─ tmpfs overlay (volatile, discarded at shutdown) [design]
  └─ Optional LUKS2 PERSIST (separate passphrase, off by default)

Network: Tails Tor enforcement preserved untouched [upstream];
Anti-Chupón adds default-deny nftables rules, byte accounting and
unexpected-traffic alerts on top; it never bypasses Tor [design].
```

Two facts drive most of this model:

1. **Encryption ≠ authentication.** LUKS2 hides content at rest; it does
   not prove the boot code asking for the passphrase is genuine.
2. **Remastering breaks upstream Secure Boot signatures.** The prototype
   ISO path is only Secure-Boot-authenticated if the user enrolls a
   Marock MOK key. Without enrollment, the ESP is attacker-writable.

## 3. Assets

| # | Asset | Confidentiality | Integrity | Availability | Notes |
|---|---|---|---|---|---|
| A1 | User identity / unlinkability of activity | Critical | High | Medium | The core Tails promise; Marock must not shrink the anonymity set (§7). |
| A2 | Persistence contents (files, keys, config) | Critical | High | Medium | Only asset whose loss is usually irreversible for the user. |
| A3 | LUKS2 passphrases / recovery keys | Critical | High | Medium | Never in boot args, logs, temp files, or plaintext anywhere. |
| A4 | System image (squashfs) | Low (public code) | Critical | High | Confidentiality is not the goal; tamper-evidence is. |
| A5 | Boot chain (firmware → shim → GRUB/UKI → initramfs → kernel) | Low | Critical | High | Whoever controls initramfs controls passphrase entry. |
| A6 | Session data in RAM / tmpfs overlay | Critical | High | Low | Must vanish at shutdown; swap/hibernation must stay off. |
| A7 | Network metadata (who talks to whom, volume, timing) | Critical | Medium | Medium | Tor mitigates; Anti-Chupón accounting itself creates metadata (R-15). |
| A8 | Release signing key + pinned manifest key | Critical | Critical | High | Compromise = silent malicious updates/images for all users. |
| A9 | Build provenance (source, ISO hash, signatures) | Medium | Critical | Medium | Without it, no other claim is checkable. |
| A10 | Hardware/firmware state of host machine | Medium | High | Medium | Marock runs on machines it does not control. |

## 4. Actors (threat agents)

| # | Actor | Access / capability | Motivation | In scope? |
|---|---|---|---|---|
| T1 | Network observer (ISP, LAN operator, captive portal) | Sees all traffic leaving the machine; can block, throttle, inject at LAN layer | Surveillance, censorship, billing | Yes — primary |
| T2 | Global passive adversary | Observes large fraction of Tor entry/exit traffic; traffic correlation | De-anonymisation | Partially — Tor's known limit, inherited |
| T3 | Malicious / curious website or Tor exit relay | Sees browser behaviour, exit traffic content if unencrypted | Fingerprinting, exploitation | Yes |
| T4 | Thief / finder of the USB stick | Physical possession, unlimited offline time, forensic tools | Read persistence, reuse identity | Yes — primary for encryption |
| T5 | "Evil maid" (temporary physical access, returns device) | Can rewrite ESP/GRUB/initramfs, add hardware implants, then wait for next boot | Capture passphrase, persistent implant | Yes — primary for boot integrity; only partly mitigable |
| T6 | Forensic examiner after seizure (device powered off) | Lab imaging, cold-boot if recently powered, chip-off on flash | Evidence extraction | Yes |
| T7 | Coercive actor (legal or physical pressure on the user) | Can compel passphrase disclosure | Access | **No** — no technical defence claimed (§7) |
| T8 | Malicious application / document inside session | Code execution as amnesia user, possibly privilege escalation | Exfiltrate, persist, de-anonymise | Yes |
| T9 | Supply-chain attacker | Compromised mirror, GitHub/GitLab account, build host, signing key, upstream dependency | Mass compromise | Yes |
| T10 | Firmware / hardware attacker | Malicious UEFI, AMD PSP / management firmware, BadUSB, DMA-capable device, hardware keylogger | Below-OS persistence | **No** — documented limitation |
| T11 | Accidental self-harm (the user) | Weak/reused passphrase, recovery key stored with USB, persistence misuse, ignoring update prompts | — | Yes — design must fail safe |
| T12 | Upstream-lag attacker | Exploits a Tails/Debian/Tor vulnerability already fixed upstream but not yet in Marock | Any of the above | Yes — fork-specific risk (R-18) |

## 5. Trust boundaries

| # | Boundary | Trusted side | Untrusted side | Crossing controls |
|---|---|---|---|---|
| B1 | Firmware → bootloader | UEFI firmware (assumed, unverifiable) | ESP contents | Secure Boot + enrolled MOK [design]; otherwise **none** |
| B2 | Bootloader/initramfs → encrypted system | initramfs + pinned manifest key | LUKS2 partition contents | Passphrase (Argon2id), dm-verity root hash vs signed manifest [design] |
| B3 | System image → session | Read-only verified squashfs | tmpfs overlay, user processes | Overlay discarded at shutdown; AppArmor/seccomp/namespaces [upstream+design] |
| B4 | Session → persistence | Unlocked persistence volume | Everything else, incl. other sessions | Separate LUKS2 passphrase; opt-in unlock only [design] |
| B5 | Machine → network | Tor client + firewall | LAN, ISP, internet | Tails Tor enforcement [upstream]; Anti-Chupón default-deny + accounting [design] |
| B6 | Browser → web | Tor Browser as shipped upstream | Websites, exit relays | **No Marock modifications** (fingerprinting, §7) |
| B7 | Build host → release | Maintainer build + signing key | Mirrors, downloads, user machine | SHA-256 + signed metadata; reproducible build [design, unproven] |
| B8 | Host hardware → OS | CPU/RAM as presented | DMA devices, USB peripherals, firmware | IOMMU where available; USBGuard-style policy [design]; firmware **not** trusted-but-unavoidable |

## 6. Attack vectors

### 6.1 Boot and at-rest
- **V1 ESP tampering (T5):** replace GRUB/initramfs with a passphrase
  logger. LUKS2 cannot detect this; only Secure Boot with enrolled key
  (B1) mitigates, and only if firmware itself is honest (T10 excluded).
- **V2 Offline brute force (T4/T6):** image the LUKS2 partition, attack a
  weak passphrase at Argon2id cost. Strength is entirely passphrase
  entropy; no rate limiting exists offline.
- **V3 System-image substitution (T5/T9):** swap squashfs for a backdoored
  one. Mitigated by dm-verity + signed manifest [design] — but only if
  the verifying initramfs is itself authentic (depends on V1).
- **V4 Rollback (T5/T9):** reinstall an older, vulnerable but validly
  signed Marock. Needs anti-rollback (version floor in manifest) —
  not yet designed (R-04).
- **V5 Boot-parameter injection (T5):** edit GRUB entries/cmdline to add
  debug shells, disable lockdown/AppArmor, or leak secrets. UKI with
  embedded cmdline mitigates [design]; editable GRUB config does not.
- **V6 Flash remanence (T6):** wear-levelling on USB flash means
  "deleted"/overwritten plaintext (e.g. during provisioning) may survive
  chip-off. Mitigation is procedural: encrypt from first write.

### 6.2 Runtime
- **V7 Malicious app/document (T8):** exploit → attempt non-Tor egress,
  read persistence if unlocked, fingerprint hardware. Mitigations:
  Tor enforcement + default-deny [upstream/design], AppArmor, seccomp,
  namespaces, persistence locked by default.
- **V8 Kernel/LSM escape (T8):** privilege escalation voids B3/B5.
  Mitigated only by upstream patch speed (T12) and minimal attack surface.
- **V9 RAM exposure (T6/T10):** cold-boot, DMA via peripheral, swap or
  hibernation writing secrets to disk. Swap/hibernation must be off and
  tested; RAM wipe on shutdown is best-effort, never guaranteed.
- **V10 BadUSB / malicious peripheral (T5/T10):** HID injection at the
  passphrase prompt or in session. Partially mitigable by USB policy;
  a hardware keylogger between keyboard and machine is not.
- **V11 Side channels (T3/T8):** CPU (Ryzen) speculative-execution and
  cache timing, timing of Tor circuits. Kernel mitigations inherited
  [upstream]; residual risk accepted and documented.

### 6.3 Network and privacy
- **V12 DNS/IPv6/captive-portal leaks (T1):** any path around Tor
  de-anonymises. Tails enforcement [upstream] + Anti-Chupón leak tests
  [design]; every firewall change is a regression risk.
- **V13 Traffic correlation (T2):** entry/exit timing-volume analysis.
  Inherited Tor limitation; Marock adds no defence and must not claim one.
- **V14 Fingerprinting / anonymity-set shrinkage (T3):** any Marock-visible
  difference (browser, fonts, network behaviour, update cadence) makes
  Marock users distinguishable from Tails users — a smaller, more
  interesting set. This is Marock's most subtle self-inflicted risk.
- **V15 Accounting metadata (T4/T8):** Anti-Chupón per-process byte counts
  and alerts, if persisted or logged, become a forensic record of user
  activity. Accounting must be volatile, minimal, and user-visible.
- **V16 LAN attacks (T1):** ARP/DHCP spoofing, malicious captive portal,
  time manipulation. Tor + no inbound services mitigate; clock skew can
  harm Tor and certificate validation.
- **V17 MAC / hardware identifiers (T1):** Wi-Fi MAC randomisation
  [upstream] has limits (probe behaviour, firmware blobs); proprietary
  Wi-Fi firmware is unauditable code on the network boundary.

### 6.4 Supply chain and lifecycle
- **V18 Update staleness (T12):** if Tails incremental updates do not
  apply to the remastered ISO / LUKS2 layout, users silently run old,
  vulnerable code. An update path is a security feature, not a luxury.
- **V19 Signing-key compromise (T9):** release/manifest key theft enables
  undetectable malicious images (A8). Needs offline storage, rotation
  and revocation procedures — not yet defined (R-04).
- **V20 Build compromise / non-reproducibility (T9):** prototype path
  remasters an official ISO; if its signature/hash is not verified, or
  the remaster is not reproducible, provenance (A9) is assertion, not proof.
- **V21 Recovery-path abuse (T4/T11):** recovery keys, header backups or
  rescue procedures stored with the USB convert encryption into theatre.
- **V22 Social engineering (T9/T11):** fake Marock downloads, fake
  "Anti-Chupón free data" claims. Marock never circumvents carrier
  billing; any build claiming to is not Marock.
- **V23 Session-bus eavesdropping of presence codes (T8):** any uid-1000
  process can `BecomeMonitor`/eavesdrop the session bus under the default
  `session.conf` policy; no rootfs bus policy restricts it. A presence
  secret sent via `org.freedesktop.Notifications.Notify` is therefore
  readable by the very process class it must exclude, and pid/params
  binding does not help when the requester is the attacker. Secrets must
  never travel on the session bus; notifications may only be code-free
  notices (R-21 / G-04, reopened).
- **V24 Installer-medium fallback misidentification (T5):** blocking the
  live-boot fallback depends on matching MAROCKLIVE's blkid UUID, which
  for FAT32 is the short serial form (`4D41-524C`), not a long UUID.
  Validating the wrong format either kills Secure in the real layout
  (availability, and pressure to bypass) or, if "fixed" by skipping the
  block, lets live-boot fall back to the unverified installer medium
  (integrity). Tests must use the real FAT serial form (R-22 / G-31).
- **V25 Plaintext remanence inside encrypted partitions (T4/T6):**
  `luksFormat` does not encrypt unwritten sectors. On a reused stick,
  prior plaintext in the interior of BOOT/SYSTEM/PERSIST (beyond wiped
  edges and copied payload; PERSIST worst, never formatted inside by
  the wizard) stays raw-readable without any passphrase. Whole-partition
  logical overwrite before `luksFormat` mitigates; flash wear-levelling
  still prevents a physical-erasure guarantee, and unassigned space is
  out of scope unless explicitly wiped (R-23 / G-32).

## 7. What Marock protects — and what it does not

### 7.1 Versus upstream Tails

| Property | Tails 7.19.1 [upstream] | Marock Normal Mode | Marock Secure Mode |
|---|---|---|---|
| Tor-enforced networking, leak protection | Yes | Same, if unmodified | Same + Anti-Chupón accounting/default-deny [design] |
| Amnesic session (RAM-only, no traces on host) | Yes | Same, if unmodified | Same [design] |
| Optional encrypted persistence | Yes (LUKS) | Same | Separate LUKS2 partition, own passphrase [design] |
| System image encrypted at rest | No (public image) | No | **Yes — LUKS2 partition** [design]; value is anti-tamper/anti-inspection, not secrecy of public code |
| System image integrity at boot | Secure Boot signatures (official image) | **Weakened**: remaster breaks upstream signatures unless MOK enrolled | dm-verity + signed manifest [design], **plus** Secure Boot only with enrolled MOK |
| Boot code authentication | Yes, via Secure Boot on official image | No, unless MOK enrolled | No, unless MOK enrolled — **the key residual gap (R-01)** |
| Anonymity set | Large (all Tails users) | Same only if indistinguishable | **Smaller** if any observable difference exists (V14) |
| Update mechanism | Tested incremental updates | At risk (V18) | At risk (V18); no designed path yet |
| Independent audit / track record | Extensive | None | None — Agent 30 audit pending |
| Traffic accounting / unexpected-traffic alerts | Basic | No | Yes [design], with metadata caveat (V15) |

**Honest summary:** Secure Mode trades a large, audited anonymity set and
a tested update path for at-rest encryption and (code-enforced, hardware-unproven) verified-root properties
Tails does not offer. That trade is only worth it if V1 (boot-code
authentication), V14 (distinguishability) and V18 (updates) are solved
and tested. Until then Marock is an experiment, not a Tails replacement.

### 7.2 Explicitly NOT protected

- Compromised firmware, AMD PSP/management firmware, malicious hardware,
  hardware keyloggers/implants (T10).
- Coercion of the user, including compelled passphrase disclosure (T7).
  The duress PIN (minimum 6) is app-level only — not a LUKS decoy slot
  and not plausible deniability; do not imply otherwise.
- Global passive traffic correlation against Tor (T2/V13).
- A passphrase that is weak, reused, observed, or stored with the device.
- Data the user copies out of persistence, uploads, or reveals in-session.
- The host machine's other disks/OS if the user mounts or modifies them.
- Availability: a thief or censor can always destroy/block the USB/network.
- "Free data": Anti-Chupón is accounting and default-deny only. It does
  not bypass carrier billing or telecommunications access controls.
- Physical attacks beyond the demonstrated capability: no claim is made
  against lab-grade forensics on a recently powered machine (V9).

## 8. Abuse-case walkthroughs (acceptance tests in disguise)

1. **Stolen USB, powered off (T4):** attacker images stick → ESP readable
   (expected), LUKS2 partitions opaque → success = passphrase entropy +
   Argon2id cost only. Test: offline attack cost measurement, Agent 10/25.
2. **Evil maid, no MOK enrolled (T5):** attacker swaps initramfs → next
   boot logs passphrase → **Marock currently loses.** Test must demonstrate
   detection with MOK enrolled and document failure without it (Agent 09).
3. **Evil maid, MOK enrolled (T5):** tampered UKI refused by Secure Boot;
   tampered squashfs refused by dm-verity. Test: bit-flip each layer
   (Agents 09/25/27).
4. **Malicious document (T8):** payload tries direct DNS/IPv6/TCP egress →
   blocked and alerted by Anti-Chupón, nothing leaves outside Tor.
   Test: leak suite (Agents 16/17/18).
5. **Seizure minutes after shutdown (T6):** cold-boot/DMA attempt →
   residual RAM risk documented, not denied (Agent 13).
6. **Fake download (T9):** today only unsigned SHA-256 sums exist, so a
   replaced download can carry replaced hashes — Marock currently loses
   this case until the offline release-key ceremony (G-03) is done;
   then mismatch must be obvious and blocking (Agents 28/29).
7. **Monitor on the session bus (T8):** uid-1000 process calls
   `BecomeMonitor`, requests `camera_set`/`firewall_set normal`, and
   tries to harvest the presence code → success = nothing capturable on
   the bus; confirmation only via verified GUI/tty or fail-closed.
   Test: real session bus + GNOME/Lenovo evidence (R-21).
8. **Real-layout Secure boot (T5):** ESP+MAROCKLIVE(FAT `4D41-524C`)+
   BOOT+SYSTEM on one stick → Secure must boot verified *and* the
   installer-medium fallback must stay blocked. Test: corrected blkid
   stub, QEMU, physical Lenovo (R-22).
9. **Reused stick provisioning (T4/T6):** seed a plaintext pattern in
   the interior/free space of future BOOT/SYSTEM/PERSIST, provision,
   raw-scan → pattern must not appear outside LUKS headers; unassigned
   space and wear-levelling limits stated, not promised away (R-23).

## 9. Security requirements traceability

| Req | Requirement | Owner | Evidence required before release |
|---|---|---|---|
| SR-1 | No secret in boot args, logs, temp files, or repo | 07, 10 | Grep + boot-log inspection test |
| SR-2 | Secure Mode refuses tampered squashfs/manifest | 08, 11 | Bit-flip tests (§8.3) |
| SR-3 | Secure Boot status stated truthfully in UI/docs, incl. no-MOK case | 05, 06, 28 | Boot tests with/without MOK |
| SR-4 | No non-Tor egress (IPv4/IPv6/DNS) in either mode | 15–18 | Leak test suite, zero unexplained traffic |
| SR-5 | Swap/hibernation off; overlay volatile; clean shutdown | 12, 13 | Runtime inspection + shutdown test |
| SR-6 | Persistence isolated, locked by default, separate passphrase | 14 | Cross-session leakage test |
| SR-7 | No browser/fingerprint changes vs upstream | 19 | Fingerprint diff vs stock Tails |
| SR-8 | Reproducible build or verified-ISO remaster provenance | 03, 04, 29 | Two independent builds, identical hash — or documented impossibility |
| SR-9 | Working update path with anti-rollback | 01, 29 | Upgrade test from previous release |
| SR-10 | Key rotation/revocation + recovery procedures tested | 08, 10, 28 | Tabletop + restore drill |
| SR-11 | Independent audit sign-off (Agent 30) | 30 | `audits/final-audit.md` approving release |
| SR-12 | Presence secret never on session bus; de-protecting actions need verified GUI/tty or fail closed (R-21) | agentd | Real-bus `BecomeMonitor` test as uid 1000 + GNOME/Lenovo evidence |
| SR-13 | Secure boots in real layout and installer fallback stays blocked with FAT serial `4D41-524C` (R-22) | installer | Corrected stub (done) + QEMU + physical Lenovo Secure boot |
| SR-14 | No prior plaintext raw-readable inside BOOT/SYSTEM/PERSIST after provisioning a reused stick (R-23) | wizard | Seeded-pattern QEMU provisioning test + Kingston timing; wear-levelling limit stated |
| SR-15 | Interrupted-install recovery refuses unsafe disks and only deletes on exact `BORRAR` (G-33) | wizard | PATH-stub tests (done) + QEMU `wizard-interrupted` + recovery/persistence branches + Lenovo |

## 10. Open vulnerability & risk register (initial, 2026-12-16)

Severity = impact × likelihood **for the intended user**, pre-mitigation.
Status `Open` = known and unresolved at project start; none of these is a
surprise to be discovered later — they are the starting backlog.

| ID | Finding | Sev | Status | Owner |
|---|---|---|---|---|
| R-01 | ESP/GRUB/initramfs unauthenticated without enrolled MOK; remaster breaks upstream Secure Boot signatures → evil-maid passphrase capture (V1) | Critical | Open — accepted only if documented in UI/docs (SR-3) | 05, 06, 09 |
| R-02 | Marock properties have code+local/QEMU evidence only; no complete physical-Lenovo Secure/GUI evidence, so no claim is hardware-[verified] | Critical | Open | 25, 27, 30 |
| R-03 | Full from-source build impossible in this VM (no `/dev/kvm`); prototype is an ISO remaster, reproducibility unproven (V20) | High | Open | 03, 04 |
| R-04 | Signing/manifest key management, rotation, revocation, anti-rollback undefined (V4, V19) | High | Open | 08, 29 |
| R-05 | Update path for remastered/LUKS2 layout undesigned → stale vulnerable installs (V18) | High | Open | 01, 29 |
| R-06 | Passphrase strength is the only defence against offline attack; no strength policy/UX defined (V2) | High | Open | 10, 28 |
| R-07 | Anonymity-set shrinkage / distinguishability from Tails unmeasured (V14) | High | Open | 19 |
| R-08 | Target hardware (IdeaPad L340-15API) untested: UEFI, Wi-Fi firmware, IOMMU/DMA, suspend behaviour unknown | Medium | Open | 23, 26 |
| R-09 | RAM/swap/hibernation/shutdown-wipe behaviour unverified in Marock layout (V9) | Medium | Open | 13 |
| R-10 | Persistence cross-session leakage and metadata untested (B4) | Medium | Open | 14 |
| R-11 | Kernel/LSM/seccomp posture inherited, not reviewed for Marock changes | Medium | Open | 20–22 |
| R-12 | USB peripheral policy (BadUSB/HID injection) undesigned (V10) | Medium | Open | 23 |
| R-13 | Proprietary Wi-Fi/firmware blobs unauditable; MAC-randomisation limits untested (V17) | Medium | Accepted limitation, document | 15, 26 |
| R-14 | No dedicated security contact mailbox or PGP key for disclosure (see `SECURITY.md`) | Medium | Open | 24, 29 |
| R-15 | Anti-Chupón accounting could create forensic metadata if persisted/logged (V15) | Medium | Open — must be volatile by design | 16 |
| R-16 | Anti-Chupón default-deny could break Tor/updates or cause alert fatigue → users disable it | Medium | Open | 16, 18 |
| R-17 | Recovery/header-backup procedures could become an encryption bypass if stored with device (V21) | Medium | Open | 10, 28 |
| R-18 | Fork patch lag vs Tails/Debian/Tor security advisories; no monitoring process yet (T12) | High | Open | 02, 24 |
| R-19 | Flash wear-levelling remanence: logical overwrite cannot guarantee physical erasure of a reused stick; unassigned space not wiped by default (V6, see R-23) | Medium | Accepted limitation only if stated before CREATE; never promise physical erasure | 10 |
| R-20 | Clock manipulation via LAN/NTP affecting Tor/certificates (V16) | Low | Open | 15, 17 |
| R-21 | Presence code capturable via session-bus `BecomeMonitor`/eavesdrop by any uid-1000 process → de-protection/de-anonymisation with no human present (V23, G-04 reopened). Code now: verified GUI → tty, notification code-free, fail-closed if undeliverable | Critical | Open — needs real-bus monitor test, tests purged of the old insecure channel expectation, GNOME/Lenovo evidence | agentd |
| R-22 | Secure died in the real provisioned layout: FAT32 MAROCKLIVE short UUID (`4D41-524C`) rejected by long-UUID validation; test stub masked it with an impossible long UUID (V24, G-31). Code accepts FAT form verbatim, blocks all MAROCKLIVE | Critical | Open — code-fixed, stub corrected (installer suite 38 OK/1 skipped); needs QEMU + physical Secure boot | installer |
| R-23 | Prior plaintext survived raw-readable inside BOOT/SYSTEM/PERSIST on reused sticks (edge-only wipe; PERSIST unformatted inside) despite an overwrite claim (V25, G-32). Code overwrites whole partitions pre-`luksFormat` with readback; summary states time cost + wear-levelling limit | High | Open — local seeded-pattern regression passes; needs QEMU provisioning pattern test, Kingston timing, explicit unassigned-space decision | wizard |
| R-24 | Interrupted-install recovery (`BORRAR`) and disk validation were text-assert-only; recovery/persistence wizard branches unexercised (G-33). PATH-stub behavioural tests now cover deletion order and refusal cases | High | Open — needs QEMU `wizard-interrupted`, real-answer recovery/persistence branches, physical Lenovo | wizard |

Release is blocked while any Critical/High item lacks either a tested
mitigation or an explicit, user-visible accepted-limitation statement
approved by Agent 30.

## 11. Review cadence

- Re-review at each phase gate (research → design → prototype → security
  → validation → release) and on any upstream Tails security advisory.
- Agent 24 maintains this register; Agent 25 (red team) tries to falsify
  it; Agent 30 (independent final auditor) may block release over it.
- New findings get an `R-xx` ID here first, then a fix — never the reverse.
