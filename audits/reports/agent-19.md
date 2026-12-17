# Agent 19 — Privacy Fingerprinting Researcher: report

Phase 1–3. Read `docs/BASELINE.md` and `AGENT_OWNERSHIP.md` first; edited
only owned paths. No git commit/push, no apt, no code changes.

## Files changed

- `docs/privacy-model.md` (new, 242 lines / 13,802 bytes) — complete
  privacy model.
- `privacy/fingerprinting.md` (new, 180 lines / 10,811 bytes) —
  fingerprinting surfaces, change rules, normative forbidden list.
- `audits/reports/agent-19.md` (this report).

Docs in English per baseline; user-facing summary to the orchestrator in
Spanish.

## Implementation details

- Governing principle: **indistinguishability from stock Tails 7.19**.
  Marock users are a smaller population than Tails users, so any
  network/browser/forensic-observable deviation shrinks the anonymity set.
  Local-only changes (LUKS2, dm-verity, boot menu, local Anti-Chupón
  accounting) are acceptable only if they emit no network signal, add no
  telemetry, and do not alter traffic shape/timing/destinations. Normal
  and Secure Mode must be network-identical.
- Browser fingerprinting: ship Tor Browser exactly as upstream (version,
  prefs, fonts, letterboxing, security level, en-US/UTC surface); no
  extensions, pref-hardening packs, custom UA/search/homepage, DoH, or
  substitute browsers. User guidance documented, not enforced by deviation.
- MAC/local-network identity: preserve upstream MAC anonymization as the
  single mechanism (no second randomization layer — leak races plus a
  distinguishable pattern), neutral randomized hostname, upstream DHCP
  fingerprint, no directed Wi-Fi probes by default, upstream IPv6/mDNS/
  NTP/captive-portal behavior, no Marock probe/update endpoints.
- Metadata: surface upstream MAT2 with stated limits (content-level
  identifiers, printer codes, filenames/timestamps survive), neutral USB
  labels, metadata-clean reproducible release artifacts, no Marock
  identifiers in generated files.
- Persistent-data minimization: amnesic default; persistence only in the
  separate LUKS2 partition, per-feature opt-in default-off with linking
  warnings; Dotfiles/additional-software flagged highest-risk; no
  Marock-created persistent identifiers (install ID, stable machine-id,
  surviving accounting DB); documented persistence-destruction procedure
  with flash wear-leveling caveat.
- Anti-Chupón boundary (binding constraints for Agent 16): local-only
  accounting/alerts, zero telemetry/update pings, no padding/shaping/
  cover traffic, no default VPN/proxy/DNS layer.
- Secure shutdown: upstream sequence preserved (persistence LUKS lock,
  overlay teardown, RAM wipe — Agents 12/13), no hibernation/swap/crash
  dumps, emergency shutdown on medium removal must work in both modes,
  screen-lock ≠ shutdown warning, no passphrase logging/fallback.
- **Forbidden modifications F-01…F-28** (`privacy/fingerprinting.md` §4):
  12 browser items (extensions, pref packs, locale/timezone, security
  level/letterboxing, fonts/GPU, UA spoofing, homepage/search, DoH/proxy,
  substitute browsers, persistent profile/sync, WebRTC/permission tweaks,
  JS-off default), 10 network items (branded hostname/DHCP, second MAC
  layer, custom probes/NTP, telemetry/update checks, torrc/traffic
  shaping, default bridges, IPv6/mDNS/services beyond upstream, default
  VPN, Anti-Chupón egress, pre-configured accounts/infrastructure), 6
  persistence/metadata items (default persistence/identifiers, phoning-
  home packages, branded labels, dirty release artifacts, removing MAT2,
  weakening any upstream mechanism). Each is forbidden as default,
  pre-install, or documented recommendation.
- Change gate: any surface-touching change must be required by the
  encrypted-boot design or fix a verified leak, be unobservable or
  byte-identical to Tails in equivalence tests, add no identifier/
  destination, and get Agent 19 + 24 sign-off.

## Tests executed

Documentation checks only (no bootable image exists yet):

```
$ wc -l -c docs/privacy-model.md privacy/fingerprinting.md
 242 13802 docs/privacy-model.md
 180 10811 privacy/fingerprinting.md
$ grep -o 'F-[0-9][0-9]' privacy/fingerprinting.md | sort -u
F-01 F-02 ... F-28        (all 28 present, sequential)
$ grep -c '^- \*\*F-' privacy/fingerprinting.md
28
$ grep -n '^#' docs/privacy-model.md privacy/fingerprinting.md
(10 sections in privacy-model.md, 6 in fingerprinting.md — structure as intended)
```

## Test results

- Both documents created in owned paths only; forbidden list complete and
  sequentially numbered F-01…F-28; cross-references between the two files
  and to baseline/owning agents (02, 04, 10, 11, 12, 13, 14, 15, 16, 17,
  18, 24, 25, 27, 28, 29) in place.
- No runtime/privacy tests run — none possible until an image exists. The
  required equivalence test plan (browser fingerprint diff, local-network
  capture diff, full-egress capture, persistence/forensic audit,
  regression gate) is specified in `docs/privacy-model.md` §9 and
  `privacy/fingerprinting.md` §5.

## Known limitations

- Upstream internals asserted from Tails' documented design (exact MAC
  randomization pattern, hostname generation, DHCP option set in 7.19)
  still need source confirmation by Agent 02 and packet-capture
  confirmation before user-facing claims.
- Secure Mode's medium is forensically distinguishable from a stock Tails
  USB by design (LUKS2 layout, boot entries); the model claims network/
  browser indistinguishability only, and requires stating this to users.
- Fingerprinting equivalence is necessary, not sufficient: user behavior
  (logins, pseudonym reuse, writing style) is out of system control.

## Remaining risks

- Any Marock component (especially Anti-Chupón, initramfs unlock UX,
  update flow) shipping a network-visible deviation would silently shrink
  the anonymity set; the §5 equivalence tests must be a release gate
  (Agents 24/27/30), not optional.
- Remastered-prototype Secure Boot/MOK caveat (baseline) interacts with
  user trust; privacy docs must not claim superiority over Tails until
  equivalence tests pass on QEMU and the Lenovo IdeaPad L340-15API.
- Persistence features (Dotfiles, additional software) remain the most
  likely path for users to fingerprint themselves; UI warnings are
  Agent 14/28 dependencies.
