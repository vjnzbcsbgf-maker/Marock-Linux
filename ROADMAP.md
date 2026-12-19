# Marock Linux — Roadmap

Status: **0.3.0-experimental** (Tails 7.19.1 derivado), 2026-12-18.
No es stable, no está auditado externamente y el NO-GO sigue vigente:
venta como producto real sigue bloqueada hasta cerrar los gates de
abajo con evidencia. Binding inputs:
[`docs/BASELINE.md`](docs/BASELINE.md), [`ARCHITECTURE.md`](ARCHITECTURE.md)
(ADRs), [`AGENT_OWNERSHIP.md`](AGENT_OWNERSHIP.md) y el registro vivo
[`docs/product/grietas.md`](docs/product/grietas.md) (G-01…G-33), que
manda sobre cualquier resumen de este roadmap si discrepan.

Estado honesto a 2026-12-18:

- Probado: v0.1.0 ISO booteó en la Lenovo física (Wi-Fi/audio PASS);
  imagen instaladora USB (GPT ESP+MAROCKLIVE) con wizard TTY que
  aprovisiona LUKS2 BOOT+SYSTEM (+PERSIST opcional), GRUB por defecto
  Marock Normal con timeout 10 s; QEMU E2E verde en la pasada de 95.
- Cerrado **en código+tests locales/QEMU**, sin evidencia física
  completa todavía: dm-verity impuesto en Secure (clave de firma por
  instalación dentro de BOOT cifrado; no prueba origen oficial),
  init-bottom fail-closed en Secure, backup sin cadena de symlinks,
  duress PIN ≥6, `boot_slots` GUI (solo metadatos), flujo MOK guiado
  con `protected=false` (enrolar no autentica grub.cfg/cmdline/
  initrd/squashfs) y tooling de firma fail-closed **sin clave real**.
- **Reabierto/añadido por la auditoría 300** (ver grietas.md):
  G-04/P0 el código de presencia viajaba en claro por el bus de
  sesión (capturable vía BecomeMonitor por el mismo uid; el código
  ya ordena GUI verificada → tty y la notificación es aviso sin
  código, pero faltan test con bus real, actualizar el test que aún
  espera el canal viejo —`test_channel_order_and_gui_gate` falla— y
  evidencia GNOME/Lenovo); G-31/P0 Secure moría en el layout real
  porque `is_uuid` rechazaba el UUID FAT corto `4D41-524C` de
  MAROCKLIVE (código corregido aceptando formato FAT sin ensanchar
  `is_uuid`, bloquea todas las MAROCKLIVE presentes y el stub ya
  devuelve `4D41-524C` exigiendo éxito, suite instalador 38 OK/1
  skipped; faltan re-ejecutar QEMU y arranque Secure físico en la
  Lenovo: arreglado en código+unit, no probado en hardware); G-32/P1
  remanencia en claro dentro de BOOT/SYSTEM/PERSIST en USB
  reutilizada (código ya sobrescribe la partición entera con
  readback; falta test QEMU con patrón sembrado, tiempo real en la
  Kingston y decisión sobre el espacio sin asignar, que puede
  retener datos recuperables y nunca se promete borrado);
  G-33/P1 BORRAR/validación de disco ya tienen tests conductuales
  con stubs PATH (orden de borrado y rechazos sin `parted rm`,
  etiquetas duplicadas), pero falta el modo QEMU
  `wizard-interrupted`, las ramas recovery/persistence con
  respuestas reales (wizard-full teclea `n`/`n`) y la prueba
  física: un stub verde no prueba timing kernel/udev.
- Sigue abierto: G-01 ESP sin autenticar sin MOK+cadena firmada,
  G-03 sin clave offline de release (descargas/updates sin firmar),
  prueba física Lenovo completa (SETUP COMPLETE, Secure, Normal,
  BORRAR, negativos), auditoría externa y revisión legal.

Rules for every phase:

- A phase gate is passed only with **evidence**: command output, test logs,
  hashes, or audit reports in the repo. Assertions do not pass gates.
- A gate that cannot be executed in this environment (no `/dev/kvm`, no
  target hardware) is marked **BLOCKED-ENV** with the exact command/procedure
  that would pass it elsewhere. It is never marked passed by simulation.
- Security-sensitive work requires independent review (Agents 09, 24, 25, 30)
  before the orchestrator integrates it. No agent commits or pushes.
- If a requirement cannot be safely implemented, the limitation is documented
  instead of the feature being simulated.

## Phase 1 — Research

Goal: verified upstream facts and modification points.

Work: Agent 02 (upstream source, boot/rootfs/persistence mechanisms,
advisories), Agent 01 (this architecture), Agent 24 (threat model draft),
Agent 19 (fingerprinting constraints), Agent 26 (target-hardware profile).

Gate G1 — all must hold:

- [ ] Tails 7.19 identified as latest stable with source (tails.net,
      2026-12-08) and the 7.19 tag/branch verified in
      `gitlab.tails.net/tails/tails` — tag name and commit hash recorded in
      `docs/upstream-tails.md`.
- [ ] Official ISO SHA-256 and signature verified with `gpg`/`sha256sum`;
      full command output recorded. A mismatch stops the project here.
- [ ] Upstream security advisories since 7.19 listed; each marked
      applicable / not applicable with a reason.
- [ ] Boot, squashfs, overlay and persistence mechanisms documented from
      source, with file paths, not from memory.
- [ ] `ARCHITECTURE.md` ADRs approved or challenged with evidence in agent
      reports; no silent divergence.

## Phase 2 — Design

Goal: complete, reviewable design for boot, encryption, rootfs and network.

Work: Agents 05–08 (UEFI, bootloader, initramfs, authenticated boot),
10–14 (LUKS2, rootfs/verity, overlay, memory, persistence), 15–18 (network,
Anti-Chupón, Tor, firewall), 20–23 (kernel, LSM, seccomp, hardware),
24 (threat model), 28 (install/recovery docs draft).

Gate G2 — all must hold:

- [ ] Boot diagrams for Normal and Secure Mode reviewed by Agents 05, 06, 09;
      every trust boundary in `ARCHITECTURE.md` §5 has a named mechanism or a
      stated limitation.
- [ ] LUKS2 parameters fixed and justified (Argon2id cost, AES-XTS-512, key
      slots, header backup policy) in `docs/encryption.md`; no embedded or
      default secret anywhere in the repo — verified by grep over the tree
      with zero hits for passphrase/key material.
- [ ] dm-verity + signed-manifest format specified (fields, signature
      algorithm, pinned-key location, rotation procedure) in
      `docs/authenticated-boot.md` and `docs/root-filesystem.md`.
- [ ] Anti-Chupón specification states explicitly: accounting + alerts +
      default-deny additions only; no carrier-billing circumvention, no Tor
      bypass. Reviewed by Agents 17 and 19 for leak/fingerprint risk.
- [ ] Failure behavior specified for every check (wrong passphrase, bad
      signature, verity mismatch, missing partition): halt, no network, no
      fallback (ADR-009).
- [ ] `THREAT_MODEL.md` covers at minimum: network observer, stolen USB,
      tampered image, evil maid with/without Secure Boot, compromised
      firmware (out of scope), unlocked session (out of scope).

## Phase 3 — Prototype

Goal: a real, bootable experimental image and an installed-USB layout,
built by the remaster path (ADR-008) and labeled experimental.

Work: Agents 03, 04 (distribution structure, build automation), 06, 07
(boot entries, initramfs hooks), 10, 11 (provisioning, verity generation),
16, 18 (Anti-Chupón + nftables), 27 (test harness), 29 (checksums/metadata
format).

Gate G3 — all must hold:

- [ ] Build script remasters the signature-verified Tails 7.19 ISO
      end-to-end from a clean checkout; `shellcheck` clean,
      `set -euo pipefail`, `--dry-run` on destructive steps.
- [ ] Produced ISO boots in QEMU (BIOS and UEFI/OVMF) to the greeter in
      Normal Mode; boot log captured by the Agent 27 harness. Secure Boot
      result recorded honestly: expected to fail without enrolled MOK on the
      remaster path — that failure is documented, not hidden.
- [ ] Provisioning script creates the installed layout (ESP + LUKS2 system +
      optional LUKS2 persistence) on a **file-backed disk image** in tests,
      with a test passphrase supplied at runtime and never written to the repo.
- [ ] Secure Mode boots from that disk image in QEMU/OVMF: passphrase prompt
      in initramfs, LUKS2 unlock, manifest signature check, dm-verity mount
      read-only, tmpfs overlay, greeter reached, network down until session.
- [ ] Negative tests pass (each must halt before mount/network, verified by
      harness log): wrong passphrase; 1-byte corruption of squashfs (verity
      mismatch); corrupted manifest signature; missing system partition.
- [ ] ISO SHA-256 published in `releases/`; rebuilding from the same inputs
      produces a bit-identical ISO, or every differing byte is explained
      (timestamps, ordering) with a plan to eliminate it.

## Phase 4 — Security hardening and audit

Goal: hardening integrated, network isolation proven, independent audit.

Work: Agents 13, 20–23 (memory, kernel, LSM, seccomp, USB/DMA), 15–19
(network/privacy validation), 09 (boot-integrity audit), 24 (security audit),
25 (red team), 17 (Tor leak tests).

Gate G4 — all must hold:

- [ ] Firewall default-deny verified by test: non-Tor egress attempts
      (direct TCP, UDP, DNS to a non-Tor resolver, IPv6) all blocked and
      logged; zero unexplained connections in a 30-minute idle capture.
- [ ] Anti-Chupón accounting matches interface counters within 1% over a
      controlled transfer; an injected unexpected-traffic process triggers
      an alert; blocked traffic is visibly indicated in the UI/logs.
- [ ] Tor leak suite (Agent 17) passes: DNS, IPv6, and clearnet-bypass
      probes show no leak outside Tor.
- [ ] No swap, no hibernation, RAM-wipe on shutdown verified in the running
      image (`/proc/swaps` empty, shutdown hook log present).
- [ ] AppArmor profiles enforcing (not complain) for shipped services;
      kernel config deltas from upstream each justified in `kernel/config/`.
- [ ] Red-team report (Agent 25) covers: tampered ESP/UKI, tampered
      squashfs, persistence shadowing system files, passphrase in logs/cmdline
      (must be absent), recovery from corrupted image. Every critical finding
      fixed or the release blocked.
- [ ] Boot-integrity audit (Agent 09) independently reproduces the tamper
      tests of G3 and signs off, or blocks.
- [ ] G-04 presence confirmation proven, not asserted: test with a real
      session bus where a uid-1000 `BecomeMonitor` client cannot capture
      any secret (the code must never travel over the session bus;
      notification, if used, is a code-less notice), stale tests that
      expected the notification channel updated, and GNOME/Lenovo
      evidence that GUI/tty delivery works or fails closed.
- [ ] G-31 regression covered with reality: installer test stub already
      returns the short FAT serial (`4D41-524C`) for MAROCKLIVE and
      requires success (38 OK/1 skipped, 2026-12-18); still required:
      Secure boot succeeds in the real ESP+MAROCKLIVE+BOOT+SYSTEM
      layout in QEMU and on the physical Lenovo. Unit green alone
      does not close G-31.
- [ ] G-33 interrupted-install recovery proven end to end: QEMU
      `wizard-interrupted` mode provisions halfway, reboots into
      Setup, types `BORRAR` and completes; recovery/persistence
      wizard branches exercised with real `y` answers (not only
      `n`/`n`); stub tests alone do not count as hardware evidence.
- [ ] G-32 remanence proven: QEMU test seeds a plaintext pattern in the
      free interior of BOOT/SYSTEM/PERSIST, provisions, and finds no
      pattern in raw reads outside the LUKS header; wizard copy states
      the logical-overwrite/wear-leveling limit and that unassigned
      space is untouched (explicit opt-in erase or documented warning,
      never a default promise).

## Phase 5 — Validation on real targets

Goal: prove it on the hardware and media users will actually use.

Work: Agent 26 (Lenovo IdeaPad L340-15API: Ryzen 7 3700U, Radeon Vega 10,
Wi-Fi, USB, UEFI), Agent 27 (automated regression), Agent 28 (docs tested by
following them literally), Agent 25 (recovery drills).

Gate G5 — all must hold; items needing hardware this VM lacks stay
BLOCKED-ENV until run on the target, with the exact procedure recorded:

- [ ] Physical USB boot on the L340-15API in Normal and Secure Mode;
      Wi-Fi, display (Vega 10), USB and suspend/resume behavior recorded in
      `docs/compatibility-lenovo.md` with kernel/firmware versions.
- [ ] Secure Boot with enrolled Marock/MOK key boots the signed UKI;
      a tampered UKI is rejected by firmware. Without enrollment, the
      documented limitation is confirmed to match actual behavior.
- [ ] Encrypted-storage recovery drill: forgotten passphrase → documented
      re-provisioning path works from a verified ISO; LUKS header backup
      restore tested on a throwaway volume.
- [ ] Source-path build on a Debian + KVM host (`rake build` with overlay)
      produces a bootable image; reproducibility checked by two independent
      builds with identical SHA-256, or differences explained byte-wise.
- [ ] Installation and recovery docs followed verbatim by someone other than
      their author; every deviation fixed in the docs.
- [ ] Full-wipe provisioning timed on the real Kingston/Lenovo (the
      whole-partition zeroing added for G-32 costs minutes on slow USB):
      published time range matches measurement, and an interrupted
      install is retried via the wizard's `BORRAR` path without
      reflashing, photographed end to end.

## Phase 6 — Release

Goal: signed, documented, auditable release — or an explicit decision not to
release.

Work: Agent 29 (packaging, checksums, signed metadata, release notes),
Agent 28 (final docs), Agent 30 (independent final audit: provenance,
claims, approve/block), orchestrator (integration, GitHub upload).

Gate G6 — release acceptance criteria, all must hold:

- [ ] ISO boots (G3/G5 evidence) and boot process is documented.
- [ ] Encryption works as designed (G3 positive + negative tests).
- [ ] Root filesystem integrity verified (verity + manifest, G3/G4).
- [ ] Network policies tested; no unexplained traffic (G4).
- [ ] Recovery procedures work (G5 drill).
- [ ] Source provenance documented: upstream version, tag, commit, ISO hash,
      signature verification, complete Marock delta list.
- [ ] Independent security audit (Agents 24, 30) completed; all critical
      findings resolved; every public claim traceable to a mechanism and a
      test — Agent 30 rejects unverified claims.
- [ ] SHA-256 checksums and signed release metadata published in `releases/`;
      versioning and release notes state experimental vs. production status
      honestly. **Marock is not declared production-ready unless every box
      above is checked with evidence.**
- [ ] Commercial honesty gate (only if sold): price justified item by
      item by hardware + support + audit/maintenance costs actually
      incurred — no invented valuation, no "stable"/"10/10"/externally
      audited claim without the corresponding evidence; GPL compliance
      (source offer, licence texts, SBOM complete) since GPL permits
      selling without closing the code; legal checklist closed
      (firmware redistribution per blob, trademark/Tails-derivative
      naming, consumer/warranty and privacy notices, vulnerability
      disclosure mailbox + patch SLA after upstream Tails releases).

## Dependencies and critical path

```text
G1 research ─▶ G2 design ─▶ G3 prototype ─▶ G4 hardening/audit ─▶ G5 hardware ─▶ G6 release
                  │              │                 │                    │
                  └─ D/E design  └─ 27 harness     └─ 09/24/25 audits   └─ 26 Lenovo, MOK, source build
                     in parallel    from day one     gate the phase      (BLOCKED-ENV until hardware)
```

Critical path: 02 → 01 → 05/06/07 (+08/10/11) → 04/27 → 09/25 → 26 → 30 → 29.
Network/privacy (15–19) and kernel hardening (20–23) run in parallel from
Phase 2 and gate Phase 4, not the prototype boot path.

## Milestones (evidence-based, no calendar promises)

| Milestone | Definition of done |
|---|---|
| M1 Verified baseline | G1 passed; upstream facts in repo |
| M2 Approved design | G2 passed; ADRs unchallenged or superseded |
| M3 Bootable prototype | G3 passed; experimental ISO + Secure Mode disk image boot in QEMU |
| M4 Hardened + audited | G4 passed; red-team and boot audits signed off |
| M5 Hardware-validated | G5 passed on the L340-15API and a KVM build host |
| M6 Release | G6 passed; Agent 30 approves; signed metadata published |

Until M6, every artifact is labeled **experimental** and every document
states the Secure Boot / evil-maid limitation where it matters. The
audit-300 gates (G-04, G-31, G-32, G-33) sit on the critical path between M3
and M5: code fixes alone do not move a milestone; the bus-real test,
the FAT-UUID regression, the QEMU remanence and wizard-interrupted tests and the physical
Lenovo run do.
