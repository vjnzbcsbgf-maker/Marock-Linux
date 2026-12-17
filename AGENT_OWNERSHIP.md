# Agent ownership map — Marock Linux (phase 1–3)

Repo root: ~/workspace/projects/marock-linux-work
Each agent edits ONLY its owned paths + audits/reports/agent-XX.md.

| Agent | Role | Owned paths |
|---|---|---|
| 01 | Chief Systems Architect | ARCHITECTURE.md, ROADMAP.md |
| 02 | Tails Upstream Researcher | docs/upstream-tails.md |
| 03 | Linux Distribution Engineer | rootfs/README.md, rootfs/config/, LICENSES/ |
| 04 | Build Infrastructure Engineer | build/ |
| 05 | UEFI Security Engineer | docs/boot-security.md, boot/uefi/ |
| 06 | Bootloader Engineer | boot/grub/ |
| 07 | Initramfs Engineer | initramfs/ |
| 08 | Cryptographic Boot Engineer | docs/authenticated-boot.md, encryption/authenticated-boot/ |
| 09 | Boot Integrity Auditor | audits/boot-integrity.md, tests/boot-integrity/ |
| 10 | LUKS2 Engineer | docs/encryption.md, encryption/luks2/ |
| 11 | Root Filesystem Engineer | docs/root-filesystem.md, rootfs/verity/ |
| 12 | OverlayFS Engineer | rootfs/overlay/ |
| 13 | Memory Security Engineer | privacy/memory.md, scripts/memory/ |
| 14 | Persistence Security Engineer | persistence/ |
| 15 | Network Architecture Engineer | docs/network-security.md |
| 16 | Anti-Chupón Engineer | docs/anti-chupon.md, firewall/anti-chupon/ |
| 17 | Tor Integration Engineer | privacy/tor.md, tests/tor-leaks/ |
| 18 | Firewall Engineer | firewall/nftables/ |
| 19 | Privacy Fingerprinting Researcher | docs/privacy-model.md, privacy/fingerprinting.md |
| 20 | Kernel Security Engineer | kernel/config/ |
| 21 | LSM Engineer | kernel/lsm/, security/lsm.md |
| 22 | Syscall Isolation Engineer | security/seccomp-namespaces.md |
| 23 | USB/Hardware Security Engineer | docs/hardware-security.md, tests/hardware/ |
| 24 | Security Auditor | THREAT_MODEL.md, SECURITY.md |
| 25 | Red-Team Validation Engineer | audits/red-team.md, tests/red-team/ |
| 26 | Compatibility Engineer | docs/compatibility-lenovo.md |
| 27 | Automated Testing Engineer | tests/harness/ |
| 28 | Documentation Engineer | docs/installation.md, docs/recovery.md |
| 29 | Release Engineer | releases/, scripts/release/ |
| 30 | Independent Final Auditor | audits/final-audit.md |

Chief (orchestrator) owns: README.md, .gitignore, docs/BASELINE.md,
AGENT_OWNERSHIP.md, integration, ISO build, GitHub upload.
