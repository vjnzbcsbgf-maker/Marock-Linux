# Agent 24 — Security Auditor: report (phase 1)

Date: 2026-12-16. Inputs read: `docs/BASELINE.md`, `AGENT_OWNERSHIP.md`.
No git commit/push, no apt, no files edited outside owned paths.

## Files changed

| File | Lines | SHA-256 |
|---|---:|---|
| `THREAT_MODEL.md` (new) | 298 | `87d52e6c6826346ea961782e6933372f8fc2c84cda8761e71e761d4dfb542242` |
| `SECURITY.md` (new) | 156 | `d5dc25742593539f44b2c7fe53b5b15026710eb7c7dd55ff910a6308e7f45fbd` |
| `audits/reports/agent-24.md` (new) | this file | — |

## Implementation details

`THREAT_MODEL.md` v0.1:
- Evidence labelling for every claim: [upstream] / [design] / [verified] /
  [limitation]. Explicit statement that **no Marock-specific claim is
  [verified] yet** and the system is experimental, not a Tails replacement.
- 10 assets (A1–A10) with C/I/A ratings; 12 threat actors (T1–T12) incl.
  network observer, global passive adversary, thief, evil maid, forensic
  examiner, coercive actor, malicious app, supply-chain, firmware attacker,
  user self-harm, and fork patch-lag attacker; 8 trust boundaries (B1–B8).
- 22 attack vectors (V1–V22) across boot/at-rest, runtime, network/privacy,
  supply chain/lifecycle.
- Marock vs Tails table (Normal / Secure Mode) plus explicit
  "NOT protected" list: compromised firmware/PSP, coercion, Tor traffic
  correlation, weak passphrase, carrier-billing circumvention (never).
- Honest trade-off statement: Secure Mode gains at-rest encryption and
  verified root, but risks a smaller anonymity set, a broken update path,
  and unauthenticated boot code without enrolled MOK.
- 6 abuse-case walkthroughs written as acceptance tests with owning agents.
- 11 traceable security requirements (SR-1…SR-11) with evidence required.
- Initial open vulnerability/risk register R-01…R-20 with severity, status
  and owner; release blocked on unresolved Critical/High without tested
  mitigation or user-visible accepted limitation approved by Agent 30.

`SECURITY.md` v0.1:
- Supported-versions table (none stable; pre-release = no guarantee),
  upstream-lag warning, reporting route that invents no mailbox/PGP key
  (gap logged as R-14): private vulnerability reporting if available,
  otherwise a detail-free public issue requesting a private channel;
  upstream flaws redirected to Tails/Tor/Debian/kernel processes.
- Safe harbour, disclosure timeline targets (ack 7 d, triage 14 d,
  fix/disclose 90 d), severity convention, scope in/out.
- Binding contributor rules (no plaintext secrets, encryption ≠ integrity,
  no telemetry, no fingerprinting changes, Anti-Chupón limits).
- Download-verification procedure and ISO-not-encrypted / MOK caveats.

## Tests executed

Documentation validation only — there is no code in my owned paths, and no
security property can be test-verified from documents. Commands run in the
repo root (python3 structural check + grep scans), real output:

```text
THREAT_MODEL.md lines 298 words 3314 headings 18
  inconsistent table blocks: []
SECURITY.md lines 156 words 1200 headings 9
  inconsistent table blocks: []
R-ids in TM: ['R-01', ..., 'R-20']        (all 20 present, contiguous)
SR-ids: SR-1 ... SR-11                    (grep -oE 'SR-[0-9]+' | sort -uV)
secret scan: no secret-like strings       (password/passphrase assignment,
                                           private-key header, AKIA pattern)
trailing whitespace / tabs: clean
```

## Test results

Pass: both documents structurally consistent (tables, ID registers
contiguous, cross-references from `SECURITY.md` resolve to register IDs in
`THREAT_MODEL.md`), no secret-like strings, no invented contact details.

## Known limitations

- Threat model is analysis, not evidence: every Secure Mode property is
  [design] until Agents 09/25/27 produce boot, tamper and leak tests.
- Target hardware (Lenovo IdeaPad L340-15API) behaviour assumed, not
  measured: UEFI/Secure Boot, IOMMU/DMA, Wi-Fi firmware, suspend (R-08).
- No security mailbox/PGP key exists yet, so the disclosure route is a
  stopgap (R-14). Maintainer must create one before any public release.
- Severity ratings are judgement calls for the intended user; Agent 25
  (red team) should try to falsify them, Agent 30 may re-rate.

## Remaining risks (top of register)

- R-01 Critical: ESP/GRUB/initramfs unauthenticated without enrolled MOK;
  remaster breaks upstream Secure Boot signatures → evil-maid passphrase
  capture. LUKS2 does not mitigate this.
- R-02 Critical: nothing Marock-specific is test-verified yet.
- R-03/R-05 High: remaster prototype, reproducibility unproven (no
  `/dev/kvm` here), update path undesigned → stale vulnerable installs.
- R-04 High: signing/manifest key rotation, revocation, anti-rollback
  undefined. R-07 High: distinguishability from Tails unmeasured.
- R-18 High: no process yet monitoring Tails/Debian/Tor advisories for
  fork patch lag. Full register: `THREAT_MODEL.md` §10.
