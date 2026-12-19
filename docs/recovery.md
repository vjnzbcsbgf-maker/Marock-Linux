# Marock Linux — Recovery and Troubleshooting

> **Read this before you need it.** Marock's encryption has no backdoor, no
> master key, no escrow, and no support reset. Most "recovery" below means
> restoring from backups you made in advance, or reinstalling. If a procedure
> here seems to offer a shortcut around a passphrase or an integrity check,
> you have misread it — stop and re-read.

## 0. Security assumptions (explicit)

- Recovery is performed from a **trusted** machine and a **verified** Marock
  live USB (see `docs/installation.md` section 2). Recovering on a
  compromised host can leak passphrases and void every guarantee.
- Firmware and hardware are not malicious. Nothing here recovers trust after
  firmware compromise; that requires vendor firmware recovery/replacement,
  outside Marock's scope.
- Encryption ≠ authentication. Unlocking LUKS2 proves you know a passphrase;
  it does not prove the system image is untampered. That is dm-verity + the
  signed manifest's job. Never bypass a verity/manifest failure to "get in".
- The ESP is unencrypted. If Secure Boot + enrolled MOK were not in force,
  assume boot files could have been modified while the stick was out of your
  control, and re-provision from a verified ISO instead of "repairing".
  Honest current limit (0.3.0-experimental, grietas G-01): there is no
  Marock-signed boot chain yet, so enrolling a MOK key alone does **not**
  authenticate `grub.cfg`/cmdline/initrd/squashfs, and Secure Boot today
  authenticates only the upstream shim/GRUB/kernel. Do not treat "MOK
  enrolled" as evil-maid protection until a signed chain exists and is
  proven on the target machine. Likewise dm-verity in Secure Mode uses a
  per-installation signing key stored inside the encrypted BOOT partition:
  it detects SYSTEM tampering by someone without the boot passphrase, but
  it does not prove official origin (no offline release key yet, G-03).
- Header backups and passphrases are equivalent in power to the data itself.
  Anyone holding a header backup **and** a passphrase that was valid when the
  backup was made can unlock the volume — even if you later changed or
  removed that passphrase.

### What is actually on the stick

Normal Mode and Secure Mode live on the **same** USB stick, not two:

| Partition | PARTLABEL | Contents | Opened by |
|---|---|---|---|
| p1 | (ESP, FAT label `MAROCKESP`) | shim/GRUB, `grub.cfg` | — plaintext, integrity only |
| p2 | `MAROCKLIVE` (FAT32) | Normal Mode live system | — plaintext |
| p3 | `MAROCK-BOOT` | LUKS2 (`marock-boot`): kernel/initrd, SYSTEM keyfile, per-install verity signing key | boot passphrase (PBKDF2 slot for GRUB + Argon2id slot), or the optional **recovery passphrase** if you created one |
| p4 | `MAROCK-SYSTEM` | LUKS2 (`marock-system`): squashfs + dm-verity tree + signed manifest | random keyfile inside BOOT (normal path), or the recovery passphrase slot if created |
| p5 (optional) | `MAROCK-PERSIST` | LUKS2 (`marock-persistence`): your persistent files | its **own** passphrase only — no recovery slot, not the boot/recovery passphrase |

Consequences that matter below: losing BOOT (header or passphrase, with no
recovery passphrase) also loses SYSTEM, because SYSTEM's keyfile lives
inside BOOT; persistence is independent of both; and the recovery
passphrase, if the wizard created one, is a second way into BOOT+SYSTEM —
never into persistence.

## 1. Golden rules

1. **Stop writing to the affected stick.** Every write can destroy the
   metadata you are trying to save. Image it first if the data matters:
   `sudo dd if=/dev/sdX of=marock-backup.img bs=16M status=progress conv=fsync`
   (to a different, larger disk; the image contains encrypted data and the
   LUKS header — protect it like the stick itself).
2. Identify devices by model/size/serial (`lsblk -o NAME,SIZE,MODEL,SERIAL`),
   never by letter alone. Device letters change between boots.
3. Never run `cryptsetup luksFormat`, `mkfs`, or a partitioner on a volume
   you hope to recover. Formatting over a LUKS container is irreversible,
   complete data loss.
4. Do not disable Secure Boot, verity, or Tor enforcement as a "fix". If a
   check fails, find out why; a silenced alarm is not a repair.
5. Change one thing at a time and write down what you changed (especially
   firmware settings, with their previous values).

## 2. Forgotten passphrase = data lost

There is no recovery for a forgotten LUKS2 passphrase. Not for the system
partition, not for persistence, not by the developers, not with the ISO, not
with a header backup alone (the backup still requires a valid passphrase).

What you *can* do:

- **Boot passphrase forgotten, recovery passphrase created in the wizard:**
  type the recovery passphrase at the GRUB cryptodisk prompt instead. It
  opens BOOT, and the keyfile inside then opens SYSTEM as usual — that is
  exactly what it is for. It does **not** open persistence. Afterwards, do
  not improvise slot surgery with `luksChangeKey`: BOOT carries two slots
  for the boot passphrase (PBKDF2 for GRUB, Argon2id for the initramfs)
  plus the recovery slot, and changing only one slot leaves the others
  alive and can break GRUB or initramfs unlock. There is no verified
  in-place rotation for the "boot forgotten, recovery works" case today:
  either keep using the recovery passphrase at the prompt (accepting it
  is now your daily boot passphrase, no longer an offline-only secret),
  or back up your persistence data while unlocked and re-provision with
  fresh passphrases and header backups (section 3.1). If you declined the recovery
  passphrase in the wizard, this path does not exist — there is no way to
  add it after the fact without a working boot passphrase.
- **Check the obvious first:** Caps Lock, Num Lock, and keyboard layout.
  Early-boot layout may differ from your desktop layout; characters like
  `@`, `"`, `-`, `_`, `y`/`z` move between layouts. Try typing the passphrase
  visibly in a non-secret field of a trusted system to see what the layout
  produces — then clear it.
- **Try your recorded copy:** password manager, sealed offline note. This is
  why installation tells you to record it before you need it.
- **System partition forgotten, persistence remembered (or vice versa):**
  they are separate volumes with separate passphrases, but be clear-eyed
  about the tooling: the current first-boot wizard has **no**
  preserve-persistence option. Re-provisioning, and the interrupted-setup
  `BORRAR` cleanup, delete the `MAROCK-BOOT`/`MAROCK-SYSTEM`/
  `MAROCK-PERSIST` partitions — persistence included. If persistence
  still unlocks, copy its data to encrypted backup **before**
  re-provisioning, or image the whole stick first (section 1) so the
  partition can be restored byte-for-byte later. Do not assume a
  "keep my files" checkbox exists.
- **Both forgotten:** the data is gone. Re-provision from a verified ISO
  (`docs/installation.md` section 4) with new passphrases. The old ciphertext
  is indistinguishable from random data; securely erasing the stick is then
  about the ESP and metadata, not about "unlocking" anything.

Do not pay anyone, install any tool, or follow any guide claiming to bypass
LUKS2/Argon2id. At best it is a scam; at worst it is malware harvesting your
other credentials.

## 3. Damaged LUKS header

The LUKS2 header + keyslots sit at the start of the encrypted partition. If
they are destroyed (wrong `dd`, `mkfs` on the raw device, failing flash) the
volume key is gone and the data is unrecoverable **even with the correct
passphrase** — unless you have a header backup from before the damage.

### 3.1 Make header backups (before disaster)

From a trusted Linux system, with the installed USB attached but its volumes
**not** mounted:

```sh
lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE   # identify the LUKS partitions
sudo cryptsetup luksDump /dev/sdXN       # confirm it is the right volume
sudo cryptsetup luksHeaderBackup /dev/sdXN \
     --header-backup-file marock-boot-luks-header.img
# Repeat for SYSTEM (MAROCK-SYSTEM) and, if present, PERSIST
# (MAROCK-PERSIST), each with a distinct filename. All three.
```

Back up **all three** LUKS volumes, BOOT first: BOOT's header is the one
whose loss is hardest to survive, because the SYSTEM keyfile and the
per-install verity signing key live inside BOOT. With BOOT's header gone
and no header backup, SYSTEM is unopenable by the normal path even with
the correct boot passphrase (the recovery passphrase slot on SYSTEM, if
you created one, is the only exception, and it still does not restore
BOOT). A SYSTEM-only or PERSIST-only backup set is incomplete.

Store backups encrypted (e.g. `gpg -c`), offline, and **not** on the same
stick. Label them with the volume UUID (`cryptsetup luksUUID /dev/sdXN`),
date, and which partition they belong to. Re-back-up after **every**
passphrase change/addition/removal and destroy superseded backups: restoring
an old backup resurrects every passphrase valid at backup time.

### 3.2 Restore a header

Only restore a backup onto the exact volume it came from. A mismatched
restore overwrites the target's keyslots and can destroy the only metadata
matching its ciphertext.

```sh
# 1) Inspect the backup first; confirm UUID/labels match your records.
sudo cryptsetup luksDump marock-boot-luks-header.img

# 2) Make sure the volume is not open/mounted.
sudo cryptsetup close <mapper-name>   # if it was open; ignore "not active"

# 3) Restore (overwrites on-disk LUKS metadata; type YES when asked).
sudo cryptsetup luksHeaderRestore /dev/sdXN \
     --header-backup-file marock-boot-luks-header.img

# 4) Test the passphrase without mounting anything.
sudo cryptsetup open --test-passphrase /dev/sdXN && echo "passphrase OK"
```

Then boot Secure Mode normally and let dm-verity verify the system. A header
restore fixes metadata only: if the damage extended into the encrypted
payload, that data stays lost, and a verity failure after restore means the
system image itself is damaged/tampered — re-provision, don't bypass.

### 3.3 No header backup

If `cryptsetup isLuks /dev/sdXN` fails and you have no backup, the volume is
cryptographically dead. LUKS2 stores some metadata twice, so *minor*
corruption may still unlock — try `cryptsetup luksDump` and a normal unlock
attempt on a **copy/image** of the partition, never experiments on the only
original. If that fails: re-provision the system partition from a verified
ISO; restore user data from your own backups. Anyone promising more is
selling something.

## 4. Boot failures

Work from the outside in. Note the exact error text/screen before changing
anything; "it doesn't boot" is not a diagnosis.

### 4.1 USB stick not in the boot menu

- Try another USB port (prefer a direct port over a hub), another stick, and
  re-write the image from the verified ISO (a truncated `dd` boots nowhere).
- Confirm UEFI boot is enabled and Legacy/CSM is not forcing legacy mode.
  On the Lenovo IdeaPad L340-15API: boot menu typically **F12**/Fn+F12,
  firmware setup typically **F2**/Fn+F2 (confirm in your manual).
- Check the stick on a second machine. If it boots there, the problem is
  this machine's firmware settings, not Marock.

### 4.2 "Secure Boot violation" / image rejected

Honest current state (0.3.0-experimental, grietas G-01/G-03): there is
**no Marock MOK key and no Marock-signed boot chain yet** — no release
key ceremony has happened, so there is no verified MOK certificate or
fingerprint to enroll, whatever older text implies. Do not enroll a key
someone hands you "for Marock", and do not treat enrolling any key as
evil-maid protection: today Secure Boot authenticates only the upstream
Tails shim/GRUB/kernel, not `grub.cfg`, the cmdline, the initrd, or the
squashfs. If boot is rejected, suspect a modified/corrupted ESP or a
firmware setting change: re-provision from a verified ISO rather than
re-signing unknown binaries, and if you disable Secure Boot to boot,
do it knowing the ESP is then unauthenticated — do not keep claiming
its protection.

### 4.3 MokManager never appears / enrollment "did nothing"

This only applies once a real Marock MOK key exists and you enrolled it
yourself; until then there is nothing legitimate to enroll (section
4.2). When that day comes: enrollment is requested from a running Linux
(`mokutil --import`) and confirmed at the **next** boot in MokManager —
skipping that screen, or letting it time out, means no enrollment.
Verify state instead of assuming: `mokutil --sb-state` and
`mokutil --list-enrolled`, and compare the enrolled fingerprint against
the one published through an independent channel at release time, not
against a file that arrived with the image. Some firmware requires
Secure Boot enabled (and not in Setup Mode) for MokManager to run;
record original firmware values before changing them.

### 4.4 Passphrase prompt loops / "No key available"

- Layout/Caps Lock first (section 2). Then confirm you are unlocking the
  right stick/partition — system and persistence passphrases are different.
- If the correct passphrase worked before and now never does, suspect header
  damage (section 3) or a swapped/tampered stick. Image the stick, test on
  the image, restore the header backup if you have one.
- Repeated guessing gains nothing against Argon2id and risks nothing being
  learned except that you are guessing. Stop and use your recorded copy.

### 4.5 dm-verity / signed-manifest verification failure

This is the integrity system working. The system image does not match what
was signed — corruption, incomplete provisioning, failing flash, or
tampering. **Do not bypass it, do not boot the squashfs manually "just to
check", and do not copy files off a failed-verity system and trust them.**

Recovery: re-provision from a verified ISO
(`docs/installation.md` sections 2 and 4). Remember the wizard has no
preserve-persistence option (section 2): image the stick and/or back up
persistence data first, or re-provisioning destroys it too. If verity
fails again on fresh media, replace the stick; if it fails across sticks and
machines, treat it as a release defect and report it with exact error text.

### 4.6 Boots Normal Mode but not Secure Mode (or vice versa)

- Both modes live on the **same** stick (section 0 table): Normal Mode
  is the plaintext `MAROCKLIVE` partition, Secure Mode is
  BOOT+SYSTEM(+PERSIST). They can still fail independently — Normal
  booting proves the ESP/live partitions and firmware path work, and
  says nothing about the LUKS volumes; identify which mode actually
  failed before "fixing" the other.
- Secure Mode additionally needs: correct boot (or recovery)
  passphrase, intact BOOT/SYSTEM LUKS2 headers, and passing
  verity/manifest. Test in that order using sections 4.2–4.5.
- A system that boots Secure Mode **without** a passphrase prompt is a
  critical defect, not a convenience. Stop using it and report it.

### 4.7 Black screen / hang after unlock

- Remove other USB devices, try a direct port, and give slow flash media
  time before power-cycling; repeated hard power-offs during writes corrupt
  filesystems.
- Try Normal Mode from the live stick on the same machine to separate
  hardware/firmware problems from Secure Mode problems.
- On the target Lenovo (Ryzen 7 3700U / Vega 10), record firmware version and
  exact hang point when reporting; graphics/Wi-Fi issues are compatibility
  bugs, not reasons to weaken Tor, firewall, or encryption settings.

## 5. Persistence problems

- Persistence will not unlock: same rules as section 2/3 — layout, correct
  (separate) passphrase, header backup. No passphrase, no data.
- **Persistence "not found" but the partition exists:** discovery accepts
  GPT PARTLABEL `MAROCK-PERSIST` **or** LUKS label `marock-persistence`
  (ext4 label `MAROCK-PERSIST`), but the backend's destructive operations
  (erase, format, passphrase change) require **both** PARTLABEL and LUKS
  label together — either alone is spoofable on a foreign disk. So a
  volume can be visible/unlockable yet refuse erase/change: that is a
  label mismatch, not data loss, and the standalone provisioner now
  refuses to create such half-recognised volumes. A volume made by an
  older standalone provisioner may carry the label `MarockData` and be
  invisible. Do **not** reformat. Verify first
  (`sudo cryptsetup isLuks /dev/sdXN`,
  `sudo cryptsetup luksDump /dev/sdXN | grep -i label`, and
  `lsblk -o NAME,PARTLABEL,LABEL /dev/sdXN`), image the stick
  (section 1), then fix whichever label is wrong in place: LUKS label via
  `sudo cryptsetup config /dev/sdXN --label marock-persistence`, GPT
  PARTLABEL via your partitioner (e.g. `sgdisk --change-name=N:MAROCK-PERSIST`
  on the parent disk, `N` = the partition number — double-check it).
  Re-check both labels before booting. Relabelling changes metadata
  only; it neither needs nor bypasses the passphrase, and it cannot fix a
  damaged header (section 3).
- **Re-provisioning persistence is final:** both the wizard and the
  standalone provisioner now overwrite the *whole* partition with zeros
  (verified readback) before `luksFormat`, precisely so old plaintext
  cannot survive raw inside the new LUKS container on a reused stick
  (G-32). After that overwrite there is nothing to recover, header backup
  or not. Conversely, a stick formatted by older tooling without the full
  overwrite may still contain pre-format plaintext in unwritten sectors —
  treat such a stick as having exposed that old data, not as sanitised.
  The overwrite is logical only: flash wear-leveling may retain old cells,
  and unassigned space outside the partitions is not touched.
  Two paths do **not** get that overwrite and must not inherit its claim:
  persistence created later from the GUI (`persistence.py:create()` runs
  `luksFormat` + `mkfs.ext4` only, so prior plaintext in the new extent's
  unwritten sectors can survive readable raw — on a reused stick that
  held sensitive data, create persistence in the wizard or with the
  standalone provisioner, or use a new stick), and GUI persistence erase
  (`cryptsetup erase`, header crypto-erase only: the ciphertext stays on
  the stick, and a header backup taken before the erase plus its
  passphrase resurrects it; it is not an overwrite or forensic erasure).
- **Standalone provisioner interrupted after formatting:** if
  `marock-persistence-provision.sh --apply` died after `luksFormat` but
  before creating the ext4, the volume is fine — do **not** re-run it
  with `--force-wipe`. Either finish by hand
  (`cryptsetup open /dev/sdXN marock-persist-provision`, then
  `mkfs.ext4 -L MAROCK-PERSIST /dev/mapper/marock-persist-provision`,
  then `cryptsetup close marock-persist-provision`), or just boot Marock
  and unlock persistence once: the backend creates the ext4 on a blank
  volume at first unlock. Interrupted *during* the zero overwrite, by
  contrast, means the old contents are already gone.
- Persistence unlocks but files are missing/corrupt: stop writing, image
  the partition, and restore from your own file backups. Filesystem repair
  tools (`fsck`) on the only copy can convert recoverable corruption into
  permanent loss; run them on an image first.
- Remember what persistence is: the one place data survives reboot, hence
  the highest-value target on the stick. Minimise what you store, back it up
  encrypted elsewhere, and never let convenience talk you into plaintext
  copies "temporarily".

## 6. Network / Anti-Chupón alarms

- Blocked-traffic alerts and accounting anomalies are the default-deny layer
  doing its job. Investigate which process/interface generated the traffic;
  do not whitelist broadly to silence it.
- If Tor cannot connect, follow upstream Tails troubleshooting (bridges,
  captive portals, clock skew) — never "fix" connectivity by routing around
  Tor, disabling the firewall, or enabling clearnet DNS/IPv6 paths.
- Anti-Chupón detects and accounts for unexpected data consumption; it does
  not provide free mobile data and must never be used to bypass carrier
  billing or access controls. Traffic it cannot attribute is a finding to
  report, not a feature to exploit.

## 7. When to stop and re-provision

Re-provision from a verified ISO instead of repairing when any of these
hold: verity/manifest failure; Secure Boot rejection you cannot explain
(there is no Marock MOK key to re-enroll yet, section 4.2); the stick was
out of your control (the ESP is unauthenticated today, section 0);
header damage without a backup; or you cannot explain *why* it failed.
Back up persistence data first — re-provisioning destroys it (section 2).
A privacy system you cannot account for is not recovered — it is merely
running.

## 8. Reporting a problem

Include: Marock version and ISO SHA-256, mode (Normal/Secure), machine and
firmware version, exact error text, what changed since it last worked, and
which sections above you already tried. **Never** include passphrases, header
backups, private keys, or persistence contents in a report.
