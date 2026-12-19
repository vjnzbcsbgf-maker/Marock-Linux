# Marock Linux — Independent Final Audit (Agent 30)

Status: **PHASE 1 — criteria and baseline review only. Release verdict: NO-GO**
(no integrated system exists yet to audit; see §5). A second pass over the
integrated work is required before any release claim. This document defines
what that second pass will check, how provenance is verified, and which claims
are prohibited until evidenced. It approves nothing by itself.

Auditor independence: Agent 30 owns only this file and
`audits/reports/agent-30.md`. Findings below are not to be edited away by the
agents they concern; they are closed by evidence, referenced by ID.

## 1. Release gates

Two distinct gates. Conflating them is itself a finding.

- **Gate E — Experimental prototype.** May be shared as clearly labeled
  experimental, for testing only, with every unmet Gate-P item listed in the
  release notes. No security guarantee may be stated beyond what Gate-E
  evidence shows.
- **Gate P — Production-ready / security claims.** All BLOCKER criteria in §2
  pass with recorded evidence. Any BLOCKER that is failed, unknown, untested,
  or evidenced only by the implementer's own assertion ⇒ **NO-GO**.

Evidence standard for every criterion: command/test name, exact input
artifact hash, raw output (or path to it in `audits/` or `tests/`), date,
environment (QEMU/OVMF version or physical hardware), and pass threshold
defined *before* the test ran. Screenshots alone are not evidence for
cryptographic or network properties. "Works on my boot" is not evidence.

## 2. Auditable acceptance checklist (go / no-go)

Severity: **B** = BLOCKER for Gate P, **M** = major (must be fixed or
explicitly accepted in writing by the Chief Architect with rationale),
**m** = minor.

### A. Provenance and supply chain

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| A1 | B | Base is exactly Tails 7.19 stable (or a newer stable, re-baselined in writing) | §3 procedure transcript: ISO SHA-256, `VALIDSIG` fingerprint, download date/URLs |
| A2 | B | Upstream source commit for 7.19 identified; tag/branch recorded | Commit hash + how it was matched to the release; signature check result if the tag is signed |
| A3 | B | Upstream security advisories / known issues for 7.19 reviewed at build date | Dated list, each item dispositioned (inherited / mitigated / not applicable) |
| A4 | B | Complete diff inventory vs upstream: every added/removed/modified file in the remastered image | Machine-generated manifest diff (paths + hashes), reviewed by an agent other than its author |
| A5 | B | No plaintext secrets in repo or image (keys, passphrases, tokens) | Secret-scan tool + output over repo and extracted rootfs; `.gitignore` alone is not evidence |
| A6 | M | All third-party components pinned (name, version, source, hash) | SBOM or equivalent list in `releases/` |

### B. Boot chain

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| B1 | B | ISO boots in QEMU/UEFI (OVMF) to the Marock menu; Normal and Secure entries both present and labeled | Automated boot test log (Agent 27) + serial/console capture |
| B2 | B | Secure Mode refuses to boot with wrong passphrase, and fails closed (no fallback shell, no plaintext mount) | Negative test log, incl. attempts via GRUB edit / kernel cmdline |
| B3 | B | Tampered squashfs / verity tree / manifest is detected and boot aborts | Bit-flip tests (Agent 09/25) on each component, one at a time |
| B4 | B | Tampered ESP content (GRUB, UKI, initramfs, pinned key) is either detected or the limitation is stated wherever Secure Mode is described | Test with Secure Boot on (MOK enrolled) and off; wording check in README/docs |
| B5 | B | Secure Boot claim matches reality: signed UKI + enrolled MOK, or explicit "not Secure-Boot verified" | `sbverify`/equivalent output, MOK enrollment procedure tested |
| B6 | M | Anti-rollback: an older signed manifest/image cannot silently replace a newer one | Downgrade test, or documented accepted risk with rationale |
| B7 | M | Downgrade-by-menu: choosing Normal Mode on an installed Secure USB cannot expose Secure/persistence data | Test + UI wording; Normal Mode must not auto-mount LUKS volumes |

### C. Encryption and root filesystem

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| C1 | B | LUKS2 parameters documented and as-built: cipher, key size, KDF (Argon2id) time/memory/parallelism, sector size | `cryptsetup luksDump` (redacted of nothing—header params are public) from a provisioned test USB image |
| C2 | B | Passphrase is user-chosen at provisioning; no shared/embedded/default secret exists in image or scripts | Code review of provisioning path + grep/scan evidence (A5) |
| C3 | B | Encryption ≠ authentication: dm-verity root hash verified against signed manifest before mount; signature key pinned in initramfs | Boot log showing verify-then-mount order; B3 tamper tests |
| C4 | B | Base rootfs mounted read-only; writes land only in tmpfs overlay; reboot leaves base bit-identical | Hash of squashfs before/after session with writes; mount table capture |
| C5 | B | Persistence is a separate LUKS2 volume, own passphrase, opt-in, and absent ⇒ fully amnesic session | Tests: no-persistence session leaves no recoverable user files on medium |
| C6 | M | Recovery procedure works: forgotten passphrase = data unrecoverable (stated), corrupted header/manifest = documented path | Executed recovery drill on a throwaway image, timed, logged |
| C7 | M | Key management for manifest signing: where the private key lives, who holds it, rotation/revocation procedure | Written policy in `docs/`; private key demonstrably absent from repo/image (A5) |
| C8 | M | Secrets never in kernel cmdline, logs, or temp files during unlock | `dmesg`/journal/cmdline capture from a Secure boot, inspected |

### D. Network, Tor, Anti-Chupón

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| D1 | B | Tails Tor enforcement unmodified, or every modification listed (A4) and separately justified | Diff inventory + Agent 17 leak tests |
| D2 | B | No non-Tor egress: DNS, IPv4, IPv6, captive-portal and pre-Tor traffic tested | Packet capture from outside the VM/USB host side, not only in-guest claims |
| D3 | B | Anti-Chupón default-deny additions never bypass or weaken Tor routing | nftables ruleset dump + before/after traffic tests |
| D4 | B | No carrier-billing circumvention, free-data, or unauthorized-access feature or claim anywhere | Full-text search of repo + docs review |
| D5 | M | Traffic accounting is accurate within a stated tolerance and alerts on unexpected flows | Controlled-traffic test with known byte counts |
| D6 | M | No unexplained background traffic in an idle session (defined duration) | Idle capture, every flow attributed to a process/purpose |
| D7 | M | MAC randomization and other upstream privacy defaults still active | In-guest state capture compared to upstream defaults |

### E. Privacy and fingerprinting

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| E1 | B | No browser/Tor Browser modification that increases distinguishability, or it is removed | A4 diff check against Tor Browser profile; Agent 19 review |
| E2 | M | Swap off / encrypted, hibernation behavior documented, RAM-wipe-on-shutdown status stated honestly (tested or "not implemented") | In-guest state + shutdown test or explicit limitation |
| E3 | M | Metadata minimization: partition layout / volume labels do not unnecessarily advertise Marock or user identity | Layout dump review; labels checked |
| E4 | m | Timezone/locale/hostname defaults match upstream anonymity set | In-guest capture |

### F. Kernel and system hardening

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| F1 | M | Kernel config deltas vs Tails documented; no upstream hardening silently dropped | Config diff (Agent 20) |
| F2 | M | AppArmor/LSM state as claimed (enforcing vs complain) per profile | `aa-status` or equivalent capture |
| F3 | m | Unnecessary services/privileges inventoried | Listening-socket + setuid inventory vs upstream |

### G. Hardware compatibility

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| G1 | B for any hardware claim | Lenovo IdeaPad L340-15API (Ryzen 7 3700U / Vega 10): UEFI boot, Wi-Fi, USB, graphics, suspend tested on the physical machine | Dated test report naming firmware version; QEMU results do not substitute |
| G2 | M | Secure Boot / MOK enrollment tested on that firmware, or stated untested | Test log or explicit limitation |

### H. Reproducibility and release

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| H1 | B | Build is reproducible *as claimed*: same pinned inputs ⇒ bit-identical output, or the claim is narrowed to what was shown (e.g. remaster script deterministic given verified ISO) | Two clean builds, hash comparison, input hashes recorded |
| H2 | B | Release artifacts: ISO SHA-256 published, release metadata signed with a documented Marock key, verification instructions tested by a non-author | Signed metadata + independent verification transcript |
| H3 | B | Versioning unambiguous: Marock version ≠ Tails version; base version stated in image and notes | Release notes check |
| H4 | M | Source + build instructions sufficient for a third party on a Debian+KVM host (source path) | Dry-run review by non-author; gaps listed |
| H5 | M | Known-limitations list in release notes covers every unmet M/m item and every §4 wording constraint | Cross-check against this checklist |

### I. Documentation and claims

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| I1 | B | Every security claim in README/docs/site maps to a checklist ID with passing evidence | Claim-by-claim table in second-pass audit |
| I2 | B | Threat model states non-goals: compromised firmware/hardware, evil-maid with Secure Boot off, coercion, etc. | THREAT_MODEL.md review |
| I3 | M | Install/recovery/troubleshooting docs executed end-to-end by a non-author | Walkthrough log |

## 3. Provenance verification procedure (Tails 7.19)

Run before any remastering; archive the full transcript in `audits/` (or
`build/` evidence) with dates. Any step failing ⇒ stop; do not "fix" by
re-downloading from a different, unverified source.

1. **Confirm current stable.** Check the official Tails download page
   (https://tails.net/install/download-iso/index.en.html) shows 7.19 as the
   latest stable and read its release notes / known issues (A3). If a newer
   stable exists, re-baseline in writing instead of silently switching.
2. **Isolated keyring.** Use a throwaway `GNUPGHOME` so the audit does not
   depend on, or pollute, a personal keyring:
   `export GNUPGHOME="$(mktemp -d)"; chmod 700 "$GNUPGHOME"`.
3. **Fetch the Tails signing key** from https://tails.net/tails-signing.key
   over HTTPS, import it, and require the primary fingerprint to be exactly
   `A490 D0F4 D311 A415 3E2B B7CA DBB8 02B2 58AC D84F`
   (`gpg --with-fingerprint --list-keys`). A different fingerprint ⇒ NO-GO,
   regardless of what any single web page says. Cross-check the fingerprint
   against at least one independent channel (e.g. Debian keyring
   certifications on that key, per Tails' own Web-of-Trust instructions)
   when available; record which channel was used. Note: published expiry
   dates for this key differ between Tails pages seen at audit time, so
   expiry/revocation must be read from the fetched key itself, never copied
   from documentation.
4. **Download ISO + detached signature + checksum** from official Tails
   distribution (download.tails.net via the official download page; record
   exact URLs). Keep the three files together, unrenamed.
5. **Verify signature** with machine-readable status and require a
   `VALIDSIG` line whose fingerprint is the pinned key (or a signing subkey
   certified by it, with the subkey fingerprint recorded):
   `gpg --status-fd=1 --verify "$ISO.sig" "$ISO"` (adjust extension to the
   published signature file). "Good signature" text alone, without the
   fingerprint check, does not pass A1.
6. **Verify hash independently:** `sha256sum "$ISO"` and compare against the
   published checksum file *and* record the value in the build log; the
   checksum file is only trustworthy because step 5 authenticated the
   release — a hash from the same unauthenticated page as the ISO proves
   integrity against corruption, not authenticity.
7. **Source match (A2):** clone https://gitlab.tails.net/tails/tails.git,
   identify the 7.19 tag/branch, record the commit hash, and verify the tag
   signature if one exists (`git tag -v <tag>`); if unsigned, record that
   fact — source provenance then rests on the signed ISO plus the recorded
   commit, and must be described that way.
8. **Freeze inputs:** the verified ISO hash, key fingerprint, source commit,
   and download date become pinned build inputs (H1). Rebuilding from a
   re-downloaded ISO without re-running steps 5–6 is a provenance break.

Marock's own release signing (H2) follows the same pattern with a Marock key
whose fingerprint is published through at least two channels; the private key
never enters the repo, the image, or CI logs (C7).

## 4. Prohibited claims (until the cited evidence exists)

| Prohibited claim | Why / required evidence | Allowed wording meanwhile |
|---|---|---|
| "Encrypted ISO" / "the ISO is LUKS-encrypted" | ISO9660 cannot be LUKS-encrypted and boot (baseline) | "ISO integrity-protected by SHA-256 + signed metadata; encryption applies to the installed USB layout" |
| "Secure Boot supported/verified" (unqualified) | Remastering breaks upstream signatures; needs signed UKI + enrolled MOK (B5, G2) | "Secure Boot only with enrolled Marock MOK; otherwise unverified" |
| "Verified/authenticated boot" for the whole chain | ESP is plaintext; initramfs/key replacement (evil-maid) not excluded without B4 | State exactly which components are verified, and from what anchor |
| "Encryption = authentication" (implied or stated) | Separate properties; needs C3 | Describe LUKS2 and dm-verity/manifest separately |
| "As anonymous/private as Tails" / "inherits Tails' guarantees" | Modifications may weaken/distinguish (D1, E1); upstream guarantees do not transfer automatically | "Derived from Tails 7.19; Marock changes are listed in the diff inventory; anonymity not independently established" |
| "No leaks" / "all traffic through Tor" | Needs D2 host-side capture | "Tor enforcement preserved from upstream; leak tests: <status>" |
| "Anti-Chupón saves data / free data / bypasses carrier limits" | Prohibited feature class (D4) | "Transparent traffic accounting and default-deny policy; no billing circumvention" |
| "Reproducible build" (unqualified) | No KVM here; source build untested (H1) | Narrow to what was demonstrated, e.g. "deterministic remaster from pinned, verified ISO" if shown |
| "Production-ready", "extreme privacy", "military-grade", "unhackable", "anonymous" as absolutes | Marketing absolutes; Gate P not passed | "Experimental prototype" + limitations list |
| "Works on Lenovo IdeaPad L340-15API" | Needs G1 physical test | "Target hardware; QEMU-tested only" until G1 |
| "RAM wiped on shutdown" / "amnesic" (unqualified) | Needs E2/C5 tests | State tested scope precisely |
| "Audited" / "independently verified" | This phase-1 document is criteria, not a completed audit | "Independent audit criteria published; final audit pending second pass" |
| Any benchmark/performance number without method | Unverifiable | Number + hardware + method + raw output, or omit |

## 5. Initial findings on the baseline

Baseline reviewed: `docs/BASELINE.md` (55 lines) and `AGENT_OWNERSHIP.md`
(30 agents) as of 2026-12-16. The baseline is unusually honest — ISO≠LUKS,
no-KVM constraint, Secure-Boot conditionality, and encryption≠authentication
are all stated correctly. Findings are gaps around it, not contradictions of
its core model.

- **FA-01 (B) — Plaintext ESP is the trust anchor and is under-specified.**
  Shim/GRUB/UKI/initramfs and the pinned manifest key sit unencrypted on
  FAT32. Without Secure Boot + MOK, an attacker with brief physical access
  can replace the initramfs and harvest the LUKS passphrase at next boot
  (evil-maid). Baseline mentions MOK only for Secure Boot claims. Required:
  B4/B5 evidence and explicit evil-maid wording in THREAT_MODEL.md and
  wherever Secure Mode is described.
- **FA-02 (B) — Manifest signing-key lifecycle undefined.** Who holds the
  private key, where, rotation/revocation, and anti-rollback (B6/C7) are not
  in the baseline. A pinned key with no revocation story turns one key
  compromise into a permanent break for every installed USB.
- **FA-03 (B) — No version control yet.** The work tree has no `.git`
  (verified 2026-12-16). Until the Chief initializes the repo, agent work has
  no commit provenance and A4/H1 evidence cannot reference immutable states.
  Parallel agents editing one tree also risk silent overwrites; ownership map
  mitigates but does not detect.
- **FA-04 (M) — UKI vs GRUB ambiguity.** Baseline lists "shim/GRUB/UKI"
  together. Whether the kernel+initramfs+cmdline are one signed UKI or
  GRUB-loaded separate files changes B2/B4 testability (cmdline editing).
  Agent 05/06/08 must pick one and document it.
- **FA-05 (M) — Argon2id parameters and passphrase policy unspecified.**
  Memory-hard KDF settings interact with low-RAM machines and with
  passphrase entropy; C1 requires as-built numbers, and provisioning UX
  should enforce/warn on weak passphrases. Recovery-key option (second
  keyslot) is undecided — decide explicitly, since it changes C6.
- **FA-06 (M) — Normal Mode downgrade/confusion risk.** Two modes with very
  different guarantees on one medium invites user error and menu-level
  downgrade (B7). Baseline defines the modes but not the guardrails.
- **FA-07 (M) — Distinguishability of the installed layout.** LUKS partition
  layout/labels advertise "Marock Secure USB" to anyone inspecting the
  medium, unlike a stock Tails stick (E3). Acceptable if documented; not
  currently mentioned.
- **FA-08 (M) — `.gitignore` is necessary, not sufficient.** It covers
  `*.iso`, `*.img`, `*.key`, `*.pem`, `*passphrase*`, but not LUKS header
  backups, recovery keys, MOK private keys in other formats (`.der`/`.crt`
  pairs, `.p12`), or seed files. A5 secret scanning is still required.
- **FA-09 (M) — Upstream facts need evidence files, not just assertion.**
  Kernel/Tor Browser/Tor versions and the 7.19 date in the baseline are
  plausible and consistent with the official download page (checked
  2026-12-16: page presents 7.19 as latest), but A1–A3 require the §3
  transcript and advisory disposition before they can be cited as verified.
- **FA-10 (m) — Key-expiry documentation drift upstream.** Tails pages seen
  during this review show differing expiry dates for the signing key.
  Procedure §3.3 already handles this: trust the fetched key, not the docs.

## 6. Second-pass audit (planned)

On the integrated tree + built image, Agent 30 will: re-run §3 provenance
against the actual build inputs; score every §2 criterion PASS/FAIL/UNKNOWN
with evidence links; build the I1 claim table from README/docs/release
notes; confirm FA-01…FA-10 disposition; and issue GO (Gate E or P, named
explicitly) or NO-GO with blocking IDs. Until then: **NO-GO for any release
claim; prototype work may proceed.**

## 7. Addendum auditoría 300 (2026-12-18)

Se añade sin editar ni retirar ningún hallazgo anterior. Detalle y
trazabilidad en `audits/audit-300-addendum.md`; casos en
`audits/red-team.md` RT-19…RT-21; registro en
`docs/product/grietas.md` G-04/G-31/G-32.

| ID | Sev | Criterion | Evidence required |
|---|---|---|---|
| A300-1 (G-31) | B | Secure arranca en el layout real provisionado con MAROCKLIVE FAT32 (UUID corto `XXXX-XXXX`) y bloquea toda MAROCKLIVE presente; UUID malformado ⇒ fail-closed | Test con stub `4D41-524C` (éxito exigido + negativo), QEMU layout real, arranque Secure físico en Lenovo. Un stub con UUID largo no es evidencia: enmascaró el bug original |
| A300-2 (G-04) | B | El código de presencia nunca viaja por el bus de sesión; un monitor `BecomeMonitor` uid 1000 no puede capturarlo ni auto-confirmar una acción protegida | Test con bus de sesión real intentando la captura, suite actualizada al orden GUI verificada→tty (aviso sin código), evidencia en GNOME real; sin canal disponible ⇒ fail-closed |
| A300-3 (G-32) | B for any sanitization claim | Ningún plaintext previo sobrevive en crudo dentro de BOOT/SYSTEM/PERSIST tras provisionar; el texto previo a CREATE no promete más que la sobrescritura lógica (wear-leveling declarado) | Patrón sembrado en el interior de las tres particiones, ausente en crudo tras provisionar (QEMU), tiempo de wipe medido en la Kingston; espacio sin asignar tratado como decisión explícita, no como borrado |

Mientras A300-1 o A300-2 no pasen con esa evidencia, Gate P sigue
**NO-GO** aunque el código en árbol ya contenga la corrección: código
sin test que lo fije y sin prueba en hardware no cierra un BLOCKER.
Esto no autoriza «stable», «10/10», valor probado alguno ni
«auditado externo»; Marock sigue 0.3.0-experimental.
