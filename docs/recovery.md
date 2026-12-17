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
- Header backups and passphrases are equivalent in power to the data itself.
  Anyone holding a header backup **and** a passphrase that was valid when the
  backup was made can unlock the volume — even if you later changed or
  removed that passphrase.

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

- **Check the obvious first:** Caps Lock, Num Lock, and keyboard layout.
  Early-boot layout may differ from your desktop layout; characters like
  `@`, `"`, `-`, `_`, `y`/`z` move between layouts. Try typing the passphrase
  visibly in a non-secret field of a trusted system to see what the layout
  produces — then clear it.
- **Try your recorded copy:** password manager, sealed offline note. This is
  why installation tells you to record it before you need it.
- **System partition forgotten, persistence remembered (or vice versa):**
  they are separate volumes with separate passphrases. Re-provisioning the
  system does not have to destroy persistence **only if** the provisioning
  tool explicitly offers to preserve it and you select the correct target —
  verify device identity twice; when in doubt, image the stick first
  (section 1) and accept that a mistake is final.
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
     --header-backup-file marock-system-luks-header.img
# Repeat for the persistence partition, with a distinct filename.
```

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
sudo cryptsetup luksDump marock-system-luks-header.img

# 2) Make sure the volume is not open/mounted.
sudo cryptsetup close <mapper-name>   # if it was open; ignore "not active"

# 3) Restore (overwrites on-disk LUKS metadata; type YES when asked).
sudo cryptsetup luksHeaderRestore /dev/sdXN \
     --header-backup-file marock-system-luks-header.img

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

Expected if the MOK key is not enrolled: the remastered prototype is not
signed by the upstream chain. Enroll the verified MOK key
(`docs/installation.md` section 5) — do not simply disable Secure Boot and
keep claiming its protection. If the key *is* enrolled and boot is still
rejected, suspect a modified/corrupted ESP or UKI: re-provision from a
verified ISO rather than re-signing unknown binaries.

### 4.3 MokManager never appears / enrollment "did nothing"

- Enrollment is requested from a running Linux (`mokutil --import`) and
  confirmed at the **next** boot in MokManager. Skipping that screen, or
  letting it time out, means no enrollment.
- Verify state instead of assuming: `mokutil --sb-state` and
  `mokutil --list-enrolled`. Compare the enrolled fingerprint with the
  release notes.
- Some firmware requires Secure Boot enabled (and not in Setup Mode) for
  MokManager to run. Record original firmware values before changing them.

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

Recovery: re-provision the system partition from a verified ISO
(`docs/installation.md` sections 2 and 4). Preserve persistence only via the
provisioning tool's explicit option, after imaging the stick. If verity
fails again on fresh media, replace the stick; if it fails across sticks and
machines, treat it as a release defect and report it with exact error text.

### 4.6 Boots Normal Mode but not Secure Mode (or vice versa)

- Normal Mode lives on the ISO/live stick; Secure Mode lives on the
  installed stick. They fail independently — identify which stick/mode
  actually failed before "fixing" the other.
- Secure Mode additionally needs: correct passphrase, intact LUKS2 header,
  passing verity/manifest, and (under Secure Boot) the enrolled MOK key.
  Test in that order using sections 4.2–4.5.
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

Re-provision from a verified ISO (and re-enroll/verify MOK) instead of
repairing when any of these hold: verity/manifest failure; Secure Boot
rejection with the correct key enrolled; the stick was out of your control
without Secure Boot in force; header damage without a backup; or you cannot
explain *why* it failed. A privacy system you cannot account for is not
recovered — it is merely running.

## 8. Reporting a problem

Include: Marock version and ISO SHA-256, mode (Normal/Secure), machine and
firmware version, exact error text, what changed since it last worked, and
which sections above you already tried. **Never** include passphrases, header
backups, private keys, or persistence contents in a report.
