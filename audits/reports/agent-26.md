# Agent 26 — Compatibility Engineer report

Date: 2026-12-16. Scope per AGENT_OWNERSHIP.md: `docs/compatibility-lenovo.md`
only, plus this report. No git commit/push, no apt, no other paths touched.

## Files changed

- `docs/compatibility-lenovo.md` (new, 238 lines / 2064 words)
- `audits/reports/agent-26.md` (this file)

## Implementation details

Desk research with cited sources (18 references in the document):

- **Machine**: IdeaPad L340-15API, type 81LW; Lenovo PSREF confirms
  Ryzen 7 3700U + Radeon RX Vega 10, 802.11ac 1×1 Wi-Fi/BT M.2,
  2× USB-A 3.1 Gen 1 + 1× USB-C 3.1 Gen 1 (data only), Gigabit Ethernet,
  firmware TPM 2.0, camera shutter.
- **GPU**: Picasso `1002:15d8`, driver `amdgpu` reported *works* in
  linux-hardware.org probes of this exact model (kernels 5.15–6.1, below
  Tails 7.19's 6.12.121). Needs `firmware-amd-graphics` (`amdgpu/picasso_*.bin`
  set, enumerated from a Picasso `dmesg` log). Tails documents an RX Vega
  GDM failure with `iommu=soft` workaround — recommended as fallback only,
  not default (IOMMU weakening; Agents 05/23 to concur).
- **Wi-Fi — two shipped variants**, the key finding: Qualcomm QCA9377
  (`168c:0042`, `ath10k_pci`, `firmware-atheros`) and Realtek RTL8821CE
  (`10ec:c821`, `rtw88_8821ce`, `firmware-realtek`, `rtw88/rtw8821c_fw.bin`),
  each evidenced by probes of 81LW units. Image must carry both firmware
  packages. Explicitly rejected a low-quality aggregator claim of
  Intel AC-9560/RTL8822BE for this model (conflates Intel siblings).
- **RTL8821CE risk**: upstream power-save freeze/wedge reports (other
  vendors, kernels 6.13/6.19) with workarounds noted; recommendation is a
  ≥4 h soak test before pre-applying any workaround.
- **UEFI/Secure Boot**: F2 setup, F12/Novo boot menu, SB toggle under
  Security tab (Lenovo docs). Normal Mode should boot with SB on (Tails
  SB support since 4.5); remastered prototype needs enrolled MOK per
  BASELINE — "disable Secure Boot" must not be the product instruction.
  BitLocker-recovery warning when toggling SB; shim SBAT caveat noted.
- **USB/storage**: USB-A port preferred; Tails floor 8 GB, Marock
  installed layout ⇒ recommend ≥32 GB pending Agents 10/14 partition sizes.
- **Acceptance**: 15-item on-device test matrix (B1–B6 boot/SB, F1 firmware
  manifest, G1 graphics, W1–W4 Wi-Fi incl. MAC randomization + soak,
  P1–P2 power/input) with pass criteria. Document states plainly that
  nothing is proven until that matrix runs on the physical unit.

## Tests executed

No physical L340-15API available in this workspace; no hardware test was
run or simulated. Local document checks only:

```
$ wc -l -w docs/compatibility-lenovo.md
 238 2064 docs/compatibility-lenovo.md
$ grep -nE 'TODO|FIXME|XXX|lorem' docs/compatibility-lenovo.md
no placeholders
$ grep -oE '\[[0-9]+\]' docs/compatibility-lenovo.md | sort -u
[1] [2] [3] [4] [5] [6] [7] [8] [9] [10] [11] [12] [13] [14] [15] [16] [17] [18]
```

All 18 citation markers used in the body are defined in §9 Sources, with
URLs copied verbatim from search results.

## Test results

- Document checks: pass (above).
- Hardware compatibility: **unverified on device** — evidence is vendor
  spec + third-party probes of the same model, labelled as such.

## Known limitations

- Which Wi-Fi variant Mario's unit has is unknown; identification step is
  in the doc (§2/§4) and test W1.
- Firmware presence in the actual Tails 7.19 image not yet checked
  (test F1; needs Agent 04's image/manifest).
- BIOS version of the target unit, MOK-enrollment acceptance, suspend,
  audio/camera/touchpad under Tails 7.19: all unproven.
- Probe evidence is from other distros/kernels (5.3–6.1), not Tails.

## Remaining risks

1. RTL8821CE power-save freeze could appear on kernel 6.12 — soak test W3
   is a release gate for units with that card.
2. Vega GDM failure may force `iommu=soft` on this unit, trading DMA
   isolation for a working display — needs a recorded decision.
3. Remaster firmware pruning silently breaking GPU/Wi-Fi — F1 manifest
   check should be automated in CI (Agents 04/27).
4. Closed firmware blobs (GPU/Wi-Fi/microcode) and AMD PSP/fTPM are inside
   the trust boundary — for Agent 24's threat model, not a compat fix.
5. Secure Boot with enrolled MOK on this specific Lenovo firmware is
   assumed, not demonstrated (test B6).
