# Red-Team Validation Plan — Marock Linux (Agent 25)

Scope: authorized, defensive validation of Marock's own boot, encryption,
integrity, network and recovery properties (BASELINE.md artifact model:
ISO = transport/live medium; installed USB = ESP + LUKS2 system partition
with dm-verity squashfs + signed manifest; optional separate LUKS2
persistence). No third-party targets, no carrier/billing circumvention,
no real secrets in tests. A test that cannot run here is documented with
the exact environment that would prove it — never simulated as passed.

## Threats exercised

1. **Tampered manifest / boot files (evil maid, modified USB).** Edited
   hashes, wrong signing key, rollback to an older signed manifest, and an
   unlisted extra EFI binary must all fail closed before unlock/mount.
2. **Wrong passphrase.** LUKS2 must reject it (Argon2id); correct
   passphrase must still work. No passphrase material in logs/argv.
3. **Corrupted system image.** Byte-flipped and truncated squashfs, and a
   corrupted dm-verity data image, must be detected. LUKS payload tamper
   is explicitly *not* detectable by LUKS alone (encryption ≠
   authentication) — the signed manifest + verity root hash must catch it.
4. **Network bypass.** From inside the guest: direct clearnet TCP, direct
   UDP DNS, direct IPv6 must be blocked by Tails Tor enforcement +
   Anti-Chupón default-deny; Tor SOCKS must remain reachable. DNS-resolver
   path is Agent 17's `tests/tor-leaks/` scope.
5. **Failed-boot recovery.** Corrupt manifest → fail closed → restore
   signed backup → boot proceeds. Corrupt LUKS header → unlock fails →
   header-backup restore → unlock succeeds. Recovery must never fall back
   to an unauthenticated image.

## Test matrix

| ID | Case | Where | Status |
|---|---|---|---|
| RT-01 | Valid signed manifest passes reference verifier | build VM | automated |
| RT-02 | Tampered manifest rejected | build VM | automated |
| RT-03 | Corrupted squashfs rejected | build VM | automated |
| RT-04 | Truncated squashfs rejected | build VM | automated |
| RT-05 | Rollback counter rejected | build VM | automated |
| RT-06 | Unlisted ESP file rejected | build VM | automated |
| RT-07 | Wrong-key signature rejected | build VM | automated |
| RT-08 | LUKS2 wrong passphrase rejected / correct accepted | build VM | automated |
| RT-09 | LUKS payload tamper undetected by LUKS alone (documented) | build VM | automated |
| RT-10 | dm-verity valid verifies / corrupted fails | build VM | automated |
| RT-11 | Manifest corruption fails closed; backup restore recovers | build VM | automated |
| RT-12 | LUKS header corruption + header-backup restore | build VM | automated |
| RT-13 | Empty-netns isolation + default-deny nft fixture syntax | build VM | automated (sanity only) |
| RT-14 | Guest direct-egress bypass attempts blocked | QEMU guest / USB | script ready, needs booted image |
| RT-15 | UEFI boot + recovery boot under OVMF, marker assert | QEMU (TCG, no KVM here) | script ready, needs ISO |
| RT-16 | Secure Boot with enrolled Marock MOK; unsigned image refused | QEMU secboot OVMF / Lenovo | needs signed UKI + MOK enrollment |
| RT-17 | Physical USB boot, wrong passphrase at initramfs prompt, tampered ESP on Lenovo L340-15API | target hardware | needs hardware (Agent 26) |
| RT-18 | Persistence isolation: Secure Mode without persistence passphrase exposes no user data | guest | needs installed-layout image |

Implementation: `tests/red-team/redteam.py` (RT-01..RT-13, TAP-like
output, temp-dir fixtures, per-run throwaway passphrases),
`tests/red-team/net_bypass_guest.sh` (RT-14, dry-run by default, refuses
to send traffic without `--inside-marock`),
`tests/red-team/qemu_boot_recovery.sh` (RT-15/16, `--dry-run`, read-only
ISO, copied OVMF vars). Manifest cases use Agent 09's
`tests/boot-integrity/verify_manifest.py` as reference verifier; the
initramfs (Agent 07) must enforce the same checks at boot — passing here
proves the *specification*, not yet the boot path.

## Rules of engagement

- Own artifacts and fixtures only; no scanning or attacking external hosts
  (RT-14 probes are single handshakes/DNS queries from our own guest to
  well-known anycast resolvers, to prove egress is blocked).
- No destructive action outside temp dirs; guest/QEMU scripts are
  read-only toward the image under test.
- Fixture crypto parameters (reduced Argon2id iter-time) are test-only
  speed-ups and must never ship; production parameters are Agent 10's.
- Findings that fail are release blockers for Agent 30, not warnings.

## Findings so far

- LUKS2 secondary header: corrupting only the primary header magic does
  **not** break unlock — cryptsetup recovers from the secondary header
  (offset 16384 in the fixture). Good resilience; RT-12 therefore destroys
  both headers before exercising header-backup restore. Recovery docs
  (Agent 28) should tell users a single-header corruption may self-heal.
- RT-09 confirms LUKS2 alone does not detect payload tampering; integrity
  depends entirely on the signed manifest + dm-verity being enforced in
  the initramfs before mount (Agents 07/08/11). Release blocker if absent.
- This container blocks netlink (seccomp), so `nft --check` cannot run
  here even for syntax validation; RT-13 reports this instead of passing
  silently. Run the nft check in the guest or CI.

## Known limitations

- No ISO or installed-layout image exists yet in this phase, so RT-14..
  RT-18 cannot execute here; scripts are ready and dry-run verified.
- This VM has no `/dev/kvm`: QEMU runs under TCG emulation (slow, timing
  results not representative).
- Fixture manifest uses a placeholder verity root hash; binding the real
  root hash end-to-end (veritysetup → manifest → initramfs) is RT-10 +
  Agent 07/08/11 integration, to re-test on the first real image.
- Firmware compromise, malicious hardware, DMA and cold-boot attacks are
  out of scope for these tests (see THREAT_MODEL.md, Agent 24).

## Addendum auditoría 300 (2026-12-18): RT-19…RT-21

Casos nuevos derivados de G-04/G-31/G-32 (`docs/product/grietas.md`,
trazabilidad en `audits/audit-300-addendum.md`). Ninguno está cerrado
por existir en esta tabla: se cierra ejecutándolo con la evidencia
indicada. Hasta entonces son blockers de Gate P, no warnings.

| ID | Caso | Dónde | Estado |
|---|---|---|---|
| RT-19 | Layout real ESP+MAROCKLIVE(FAT32, UUID corto `4D41-524C`)+BOOT+SYSTEM: Secure bloquea el fallback del instalador y arranca; UUID FAT malformado o MAROCKLIVE extra sin bloquear ⇒ fail-closed (poweroff, sin Normal disfrazado) | QEMU layout provisionado + Lenovo | código acepta `is_fat_uuid`; stub del test aún devuelve UUID largo ⇒ camino real sin cubrir; falta QEMU+Lenovo |
| RT-20 | Proceso uid 1000 hace `BecomeMonitor` en el bus de sesión, pide una acción protegida (p. ej. `camera_set`, `firewall_set normal`) y trata de capturar y devolver el código de presencia en <90 s desde su propio pid: debe capturar, como mucho, el aviso sin código, y la acción no debe ejecutarse sin GUI verificada/tty | bus de sesión real (dbus-daemon) + GNOME real en Lenovo | código ya no envía el secreto por el bus (GUI→tty, aviso sin código); `test_channel_order_and_gui_gate` aún espera el canal viejo y falla; falta test con bus real |
| RT-21 | Patrón en claro sembrado en el interior (no en los primeros/últimos 16 MiB) de BOOT, SYSTEM y PERSIST de una USB reutilizada: tras provisionar, el patrón no aparece en lectura cruda fuera de la cabecera LUKS; el espacio sin asignar se reporta aparte, nunca como borrado | QEMU + Kingston/Lenovo (tiempo de wipe medido) | regresión local 64 MiB pasa; falta QEMU con las tres particiones y medición en hardware; wear-leveling = límite documentado, no garantía física |
