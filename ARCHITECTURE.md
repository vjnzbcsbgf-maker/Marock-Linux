# Marock Linux — System Architecture

Status: phase 1–3 design baseline, 2026-12-16. Binding inputs:
[`docs/BASELINE.md`](docs/BASELINE.md) and
[`AGENT_OWNERSHIP.md`](AGENT_OWNERSHIP.md). Where this document and a
specialist document disagree, the baseline wins until an ADR here supersedes it.

Marock Linux is an independent, experimental derivative of **Tails 7.19**
(released 2026-12-08; Tor Browser 16.0.4, Tor client 0.4.9.18, Linux
6.12.121). It is not Tails, is not endorsed by the Tails project, and does
not inherit Tails' security guarantees automatically. Every guarantee below
is stated with the mechanism that provides it and the boundary where it stops.

## 1. Design principles

1. Security by design; least privilege; defense in depth.
2. Reproducible builds and verified software provenance.
3. Encryption and authentication are separate properties; both are required
   where claimed, and neither is claimed from the other.
4. Minimal attack surface, no telemetry, no undocumented network connections.
5. Fail safe: on verification failure, stop before mounting or networking —
   never fall back to an unverified image.
6. Never disable an upstream security mechanism to make customization easier.
7. No plaintext secrets in boot arguments, logs, temporary files, or the repo.
8. No simulated security features. If a property cannot be implemented or
   tested in this environment, it is documented as a limitation with the exact
   test that would prove it on proper hardware (see §9).

## 2. Artifact model

An ISO9660 image cannot itself be LUKS-encrypted and still boot, so Marock
ships two artifacts with different trust properties. Conflating them is the
single most likely source of false claims; they are kept separate everywhere.

| Artifact | Purpose | Confidentiality at rest | Integrity |
|---|---|---|---|
| **Marock ISO** | Transport + live medium; Normal Mode | None (plaintext by design) | Published SHA-256 + signed release metadata, verified by the user before writing |
| **Installed Marock USB** | Secure Mode medium, provisioned at install/first boot | LUKS2 system partition (user-chosen passphrase) + optional separate LUKS2 persistence | dm-verity over the squashfs, root hash checked against a signed manifest; signed UKI where Secure Boot is enrolled |

### 2.1 Installed USB layout

```text
Installed Marock USB (GPT)
├── p1  ESP            FAT32   shim / GRUB / signed UKI (kernel+initramfs+cmdline)
│                              — plaintext by necessity; integrity from Secure
│                                Boot signatures only, if enrolled (ADR-004)
├── p2  marock-system  LUKS2   Argon2id KDF, user passphrase, AES-XTS-512
│   └── unlocked → squashfs (read-only) + dm-verity hash tree
│                  + signed manifest (verity root hash, versions, hashes)
└── p3  marock-persist LUKS2   OPTIONAL, separate passphrase, own filesystem
                               — never required to boot; never holds system files
```

The passphrase is chosen by the user at provisioning and is never shared,
embedded, defaulted, or recoverable by the project. Losing it loses p2/p3;
recovery is re-provisioning from a verified ISO (see `docs/recovery.md`,
Agent 28), not a backdoor.

### 2.2 Two build paths

| Path | Where | Output | Trust note |
|---|---|---|---|
| **Prototype (remaster)** | This workspace VM (no `/dev/kvm`) | Experimental ISO remastered from the official, signature-verified Tails 7.19 ISO | Remastering breaks upstream Secure Boot signatures; Secure Boot holds only if the user enrolls a Marock MOK key. Labeled experimental everywhere. |
| **Source (overlay)** | Debian Trixie+ host with KVM + Vagrant/libvirt | `rake build` on the Tails source tree with Marock overlay patches | The reproducible, release-grade path. Documented here; not executable in this VM, so no claim is made from it until run. |

## 3. Boot profiles

### 3.1 Normal Mode (ISO or USB, upstream-compatible)

Normal Mode preserves upstream Tails behavior and security mechanisms
unchanged: live-boot from squashfs, tmpfs overlay, Tor enforcement, MAC
anonymization, amnesic session, optional Tails persistence semantics.

```mermaid
flowchart TD
    A[UEFI firmware] --> B[shim / GRUB<br/>Normal entry]
    B --> C[Linux kernel + upstream initramfs]
    C --> D[live-boot: mount squashfs<br/>read-only from ISO/USB]
    D --> E[tmpfs overlay<br/>volatile writes only]
    E --> F[systemd → Tails greeter]
    F --> G[Session: all traffic via Tor<br/>firewall default-deny]
    G --> H[Shutdown: RAM wipe<br/>overlay discarded]
```

Trust boundary: the medium is plaintext. Anyone with the ISO/USB can read and
modify the system image; protection is the user verifying SHA-256/signature
*before* writing the medium, plus upstream mechanisms at runtime. Normal Mode
makes **no** at-rest confidentiality or tamper-evidence claim for the medium.

### 3.2 Marock Secure Mode (installed USB only)

Secure Mode boots only from the installed layout of §2.1. Authentication
(passphrase) happens in the initramfs, before any encrypted content is read
and before any network interface is brought up.

```mermaid
flowchart TD
    A[UEFI firmware] -->|Secure Boot verify, if enrolled| B[shim → GRUB<br/>Secure entry]
    B --> C[Signed UKI: kernel + Marock initramfs<br/>+ fixed cmdline]
    C --> D{LUKS2 p2 present?}
    D -- no --> X[Halt: not an installed<br/>Marock USB. No fallback.]
    D -- yes --> E[Prompt passphrase<br/>no echo, no logging]
    E --> F[cryptsetup open<br/>Argon2id → dm-crypt]
    F -- wrong passphrase /<br/>retries exhausted --> X
    F --> G[Verify signed manifest<br/>pinned public key in initramfs]
    G -- bad signature --> X
    G --> H[dm-verity: check root hash<br/>against manifest]
    H -- mismatch --> X
    H --> I[Mount squashfs READ-ONLY<br/>over dm-verity device]
    I --> J[tmpfs overlay<br/>volatile writes only]
    J --> K[systemd → greeter<br/>network still down]
    K --> L{Unlock persistence p3?<br/>optional, separate passphrase}
    L -- yes --> M[Mount persistence<br/>isolated from base system]
    L -- no --> N[Amnesic session]
    M --> O[Network up: Tor enforcement<br/>+ Anti-Chupón accounting]
    N --> O
    O --> P[Shutdown: close LUKS volumes,<br/>RAM wipe, overlay discarded]
```

ASCII equivalent of the security-critical segment:

```text
firmware ──verify──▶ UKI ──▶ initramfs ──passphrase──▶ LUKS2 open (dm-crypt)
                                                        │
                              signed manifest ◀──verify──┤
                              dm-verity root hash ◀──────┘
                                                        │ ok only
                              squashfs ro + tmpfs overlay ──▶ session (Tor-only)
                              any check fails ──▶ HALT (no network, no fallback)
```

Properties, each tied to its mechanism:

- **Confidentiality at rest** — LUKS2/dm-crypt on p2 (and p3). Stops at the
  ESP: kernel, initramfs and boot entries are plaintext.
- **System integrity** — dm-verity over the squashfs + signed manifest whose
  root hash is checked in the initramfs with a pinned public key. A modified
  squashfs fails verity and the boot halts; it is never mounted.
- **Boot-chain integrity** — only as strong as Secure Boot enrollment
  (ADR-004). Without an enrolled Marock/MOK key, an attacker with physical
  access can replace the UKI/initramfs and phish the passphrase; Secure Mode
  then provides confidentiality against offline reading, not against an
  evil-maid bootkit. This limitation is stated in user docs, not buried.
- **No secret leakage** — passphrase exists only in initramfs memory, is never
  placed in boot arguments, logs, or files, and key material is wiped on
  failure and shutdown (Agents 07, 10, 13).

### 3.3 Profile comparison

| Property | Normal Mode | Secure Mode |
|---|---|---|
| Medium | ISO or USB | Installed USB only |
| System image at rest | Plaintext | LUKS2-encrypted |
| System integrity check | User verifies ISO hash/signature pre-write | dm-verity + signed manifest at every boot |
| Authentication before system access | No | Yes (passphrase in initramfs) |
| Secure Boot | Upstream signatures on unmodified ISO; broken by remaster unless MOK enrolled | Signed UKI; holds only with enrolled key |
| Persistence | Upstream Tails semantics | Optional separate LUKS2 partition, own passphrase |
| Network | Tor enforcement (upstream) | Tor enforcement (upstream, untouched) + Anti-Chupón accounting/default-deny additions |
| Session amnesia | Yes (tmpfs overlay) | Yes (tmpfs overlay); persistence only if explicitly unlocked |
| Failure behavior | Upstream | Halt before mount/network; no fallback to Normal |

## 4. Runtime architecture

```text
┌─────────────────────────────────────────────────────────────────┐
│ Applications (Tor Browser unmodified, upstream app set)         │
├─────────────────────────────────────────────────────────────────┤
│ Session layer: greeter, MAC anonymization, metadata handling    │
├──────────────────┬──────────────────────┬───────────────────────┤
│ Tor enforcement  │ Anti-Chupón          │ Firewall (nftables)   │
│ (upstream,       │ accounting + anomaly │ default-deny;         │
│  untouched)      │ alerts (additive)    │ never bypasses Tor    │
├──────────────────┴──────────────────────┴───────────────────────┤
│ Kernel 6.12.121 (upstream config + reviewed hardening deltas)   │
│ AppArmor / lockdown / seccomp / namespaces (upstream-first)     │
├─────────────────────────────────────────────────────────────────┤
│ Root: squashfs ro (dm-verity in Secure) + tmpfs overlay         │
│ Persistence: optional LUKS2, isolated, off by default           │
├─────────────────────────────────────────────────────────────────┤
│ Storage: ESP (plaintext) │ LUKS2 system │ LUKS2 persistence     │
└─────────────────────────────────────────────────────────────────┘
```

### 4.1 Root filesystem and overlay (Agents 11, 12, 14)

- Base system is a read-only squashfs; in Secure Mode it is additionally
  dm-verity-verified. There is no supported path to modify it in place —
  updates are new signed images, re-provisioned.
- All session writes go to a tmpfs overlay, discarded at shutdown. Volatile
  and persistent data are separated by mount, not by convention.
- Persistence is opt-in per boot, on its own LUKS2 partition with its own
  passphrase, and cannot shadow system binaries or boot configuration.

### 4.2 Network and Anti-Chupón (Agents 15–19)

- Tails' Tor enforcement is preserved untouched: all traffic via Tor, DNS
  through Tor, IPv6 handled per upstream policy, firewall default-deny.
- **Anti-Chupón** is a transparent anti-data-drain layer *on top*: nftables
  default-deny additions that never bypass Tor, per-process/interface byte
  accounting, unexpected-background-traffic detection with user-visible
  alerts, and DNS/IPv6 leak tests. It makes traffic visible and blockable;
  it does not provide free mobile data, bypass carrier billing, or defeat
  telecommunications access controls, and no document or UI may imply it does.
- No additional VPN layer and no Tor Browser modifications: both would make
  users more distinguishable and weaken anonymity (Agent 19).

### 4.3 Kernel and hardening (Agents 20–23)

Upstream kernel configuration is the default. Marock deltas must be
individually justified, hardware-tested on the target (Lenovo IdeaPad
L340-15API, Ryzen 7 3700U / Radeon Vega 10), and reversible. AppArmor,
lockdown, seccomp and namespace policies start from upstream profiles;
tightening is allowed, loosening requires an ADR. Swap and hibernation stay
off (RAM exposure, Agent 13); USB/DMA/IOMMU posture is documented per
hardware, not assumed (Agent 23).

### 4.4 Memory and shutdown (Agent 13)

No swap, no hibernation to disk. Shutdown closes LUKS volumes, discards the
overlay, and runs upstream RAM-wipe behavior. Cold-boot/DMA attacks against a
running or recently powered machine are out of scope (§5) and stated as such.

## 5. Trust boundaries and threat model summary

Full threat model: `THREAT_MODEL.md` (Agent 24). Summary of boundaries:

```mermaid
flowchart LR
    subgraph Untrusted
        NET[Network / ISP / carrier]
        PHYS[Attacker with the powered-off USB]
        MAID[Attacker with repeated physical access]
    end
    subgraph Boundary1["Boundary: medium at rest"]
        ESP[ESP: plaintext, signature-only]
        P2[LUKS2 system: passphrase + verity]
        P3[LUKS2 persistence: separate passphrase]
    end
    subgraph Boundary2["Boundary: running system"]
        INIT[initramfs: passphrase handling]
        SYS[Verified ro root + tmpfs overlay]
        TOR[Tor enforcement + firewall]
    end
    subgraph OutOfScope["Out of scope"]
        FW[Compromised firmware / malicious hardware]
        RUN[Attacker with the unlocked, running session]
    end
    PHYS --> ESP
    PHYS --> P2
    MAID --> ESP
    NET --> TOR
    INIT --> P2
    SYS --> TOR
```

| Adversary | In scope? | Defense / honest limit |
|---|---|---|
| Network observer, ISP, carrier | Yes | Tor enforcement, DNS/IPv6 leak tests, Anti-Chupón accounting |
| Thief with powered-off installed USB | Yes | LUKS2 (Argon2id) confidentiality; verity integrity |
| Tampered system image | Yes | dm-verity + signed manifest; boot halts on mismatch |
| Evil maid (repeated physical access, no Secure Boot enrollment) | Partially | Can replace ESP/UKI and phish passphrase. Mitigated only by enrolled Secure Boot key + user vigilance; documented, not solved |
| Compromised firmware, malicious hardware, DMA/cold-boot on running machine | No | Stated limitation; no claim made |
| Attacker with unlocked session / coerced passphrase | No | No plausible-deniability or duress feature is claimed |

## 6. Agent organization and dependency graph

Thirty specialized agents in six divisions. Ownership of paths is defined in
`AGENT_OWNERSHIP.md`; each agent edits only its owned paths plus its report
`audits/reports/agent-XX.md`. Security-sensitive changes require independent
review (Agents 09, 24, 25, 30) before integration by the orchestrator.

```mermaid
flowchart TD
    subgraph A["A · Architecture"]
        A01[01 Chief Architect]
        A02[02 Upstream Research]
        A03[03 Distribution]
        A04[04 Build Infra]
    end
    subgraph B["B · Boot security"]
        A05[05 UEFI]
        A06[06 Bootloader]
        A07[07 Initramfs]
        A08[08 Crypto Boot]
        A09[09 Boot Auditor]
    end
    subgraph C["C · Encryption & rootfs"]
        A10[10 LUKS2]
        A11[11 Root FS]
        A12[12 Overlay]
        A13[13 Memory]
        A14[14 Persistence]
    end
    subgraph D["D · Privacy & network"]
        A15[15 Network Arch]
        A16[16 Anti-Chupón]
        A17[17 Tor]
        A18[18 Firewall]
        A19[19 Fingerprinting]
    end
    subgraph E["E · Kernel hardening"]
        A20[20 Kernel]
        A21[21 LSM]
        A22[22 Seccomp/NS]
        A23[23 USB/Hardware]
    end
    subgraph F["F · Quality & release"]
        A24[24 Security Auditor]
        A25[25 Red Team]
        A26[26 Compatibility]
        A27[27 Automated Tests]
        A28[28 Documentation]
        A29[29 Release]
        A30[30 Final Auditor]
    end

    A02 --> A01
    A01 --> A03
    A01 --> A05
    A01 --> A15
    A01 --> A24
    A02 --> A03
    A03 --> A04
    A05 --> A06
    A06 --> A07
    A08 --> A07
    A10 --> A07
    A10 --> A14
    A11 --> A12
    A11 --> A07
    A12 --> A14
    A13 --> A12
    A15 --> A16
    A15 --> A17
    A15 --> A18
    A17 --> A19
    A18 --> A16
    A20 --> A21
    A20 --> A22
    A23 --> A26
    A04 --> A27
    A07 --> A09
    A08 --> A09
    A06 --> A09
    A24 --> A25
    A09 --> A25
    A16 --> A25
    A17 --> A25
    A27 --> A25
    A26 --> A29
    A04 --> A29
    A28 --> A29
    A24 --> A30
    A25 --> A30
    A09 --> A30
    A29 --> A30
    A30 -->|approve / block| A29
```

Reading the graph: an arrow `X → Y` means Y depends on X's output and must
not finalize before X is reviewed. Critical path for a bootable Secure Mode:
02 → 01 → 05 → 06 → 07 (with 08, 10, 11) → 09 → 27 → 25 → 30 → 29.
Divisions D and E proceed in parallel once 01/15/20 baselines exist, but
their results gate release through 24/25/30, not through the boot path.

Coordination rules:

- Every completion report contains: files changed, implementation details,
  tests executed, test results (real output), known limitations, remaining
  risks. "Done" without evidence is not done.
- Conflicting changes are resolved by the Chief Architect against the
  baseline and ADRs, not by last-writer-wins.
- No agent commits or pushes; integration and GitHub upload belong to the
  orchestrator. No apt installs; only the toolset listed in the baseline.

## 7. Architecture Decision Records

### ADR-001 — Base on Tails 7.19, track upstream, never fork silently
Context: latest stable Tails is 7.19 (2026-12-08), source at
`gitlab.tails.net/tails/tails`. Decision: Marock is a derivative with an
explicit, reviewable delta set (overlay patches / remaster steps), rebased on
each upstream security release. Consequences: upstream advisories are checked
before every release (Agent 02); any Marock delta that conflicts with an
upstream security fix loses.

### ADR-002 — Two artifacts: plaintext ISO, encrypted installed USB
Context: ISO9660 cannot be LUKS-encrypted and still boot. Decision: the ISO
is transport/live medium protected by hash + signed metadata; encryption
lives on the installed USB layout (§2.1). Consequences: no document may call
the ISO "encrypted"; Secure Mode exists only on installed media.

### ADR-003 — LUKS2 + dm-verity + signed manifest, all three
Context: encryption ≠ authentication. Decision: LUKS2 (Argon2id, AES-XTS-512)
for confidentiality, dm-verity for squashfs integrity, signed manifest
(pinned key in initramfs) binding the verity root hash to a release.
Consequences: boot halts on any verification failure; key rotation requires
a new signed UKI/initramfs.

### ADR-004 — Secure Boot is conditional on key enrollment
Context: remastering breaks upstream signatures; Marock cannot ship a
Microsoft-signed shim. Decision: Secure Boot claims hold only with a signed
UKI and a user-enrolled Marock/MOK key; otherwise the evil-maid limitation
(§5) is stated plainly. Consequences: enrollment UX and documentation are
release-blocking (Agents 05, 28), and marketing language is audited (Agent 30).

### ADR-005 — User-chosen passphrase, no embedded or shared secret
Context: a shared secret would make encryption decorative. Decision:
passphrase is set at provisioning, never stored, never recoverable; system
and persistence passphrases are independent. Consequences: recovery =
re-provision from verified ISO; support docs must say so.

### ADR-006 — Read-only verified root + tmpfs overlay; persistence isolated
Context: uncontrolled persistent modification destroys both integrity and
amnesia. Decision: squashfs ro (+verity in Secure), tmpfs overlay discarded
at shutdown, persistence opt-in on a separate LUKS2 partition that cannot
shadow system files. Consequences: updates are whole-image replacements.

### ADR-007 — Tor enforcement untouched; Anti-Chupón is additive accounting
Context: weakening or bypassing Tor to "save data" would destroy anonymity.
Decision: upstream Tor/firewall policy is preserved; Anti-Chupón adds
default-deny rules, byte accounting and anomaly alerts only. No carrier
billing circumvention, no extra VPN, no Tor Browser changes. Consequences:
any Anti-Chupón rule that could leak or fingerprint is rejected by Agents
17/19 review.

### ADR-008 — Two build paths, honestly labeled
Context: this VM has no `/dev/kvm`; the official Tails build needs Debian +
KVM + Vagrant. Decision: prototype = remaster of the signature-verified
official ISO (experimental label); release-grade = source overlay built on a
proper host. Consequences: reproducibility claims apply only to the source
path once actually run and verified (Agent 04); prototype images never claim
production readiness.

### ADR-009 — Fail closed, no fallback between profiles
Context: silently falling back from Secure to Normal on error would train
users to ignore tampering signals. Decision: Secure Mode failure halts with
a clear message and no network; Normal Mode is chosen explicitly at the boot
menu, never by error path. Consequences: recovery documentation is part of
the security design, not an afterthought.

### ADR-010 — Target hardware first, generic claims last
Context: primary target is the Lenovo IdeaPad L340-15API (Ryzen 7 3700U,
Radeon Vega 10). Decision: compatibility is claimed per tested machine
(Agent 26); "compatible x86_64/UEFI" means the design targets it, not that
every machine is verified. Consequences: the compatibility matrix lists
tested vs. untested explicitly.

## 8. Repository structure

```text
marock-linux/
├── README.md  LICENSES/  SECURITY.md  THREAT_MODEL.md
├── ARCHITECTURE.md  ROADMAP.md  AGENT_OWNERSHIP.md
├── docs/        baseline, upstream, boot/encryption/network/privacy, recovery
├── boot/        uefi/, grub/ (Normal + Secure entries)
├── initramfs/   encrypted-volume discovery, manifest/verity verification
├── kernel/      config/, lsm/
├── rootfs/      config/, verity/, overlay/
├── encryption/  luks2/, authenticated-boot/
├── firewall/    nftables/, anti-chupon/
├── privacy/     tor.md, memory.md, fingerprinting.md
├── persistence/ optional encrypted persistence design + tooling
├── build/       remaster + source-overlay build automation
├── tests/       harness/, boot-integrity/, tor-leaks/, red-team/, hardware/
├── audits/      boot-integrity, red-team, final-audit, reports/agent-XX.md
├── scripts/     memory/, release/
├── security/    lsm.md, seccomp-namespaces.md
└── releases/    checksums, signed metadata, release notes
```

## 9. Known limitations (phase 1–3)

- No `/dev/kvm` in this workspace: the from-source Tails build and full
  Secure Boot/QEMU-OVMF validation with enrolled keys cannot be completed
  here; exact tests are specified in `ROADMAP.md` gates and specialist docs.
- Physical USB boot and Lenovo L340-15API validation require the target
  hardware; until Agent 26 reports real results, compatibility is a design
  target, not a verified claim.
- Evil-maid resistance without Secure Boot enrollment is not provided (§5).
- Marock is experimental. It must not be declared production-ready until
  every release acceptance criterion in `ROADMAP.md` is met with evidence.
