# Marock Linux — Privacy & Terms of Sale (no trackers)

> **Status: draft, 2026-12-19 — not legal advice, and not an offer to sell.**
> Marock Linux is **0.3.0-experimental**. The internal auditor's **NO-GO for
> stable / real-product sale claims still stands** (see
> `docs/product/grietas.md`, `docs/product/business-model.md` and
> `docs/product/privacidad-terminos.md` §3). Nothing in this document opens a
> checkout, authorizes pre-orders or deposits, or permits describing Marock
> as stable, externally audited, or guaranteed anonymous. Before any charge,
> every `<PLACEHOLDER>` below must be replaced with real, reviewed facts and
> the whole text reviewed by qualified counsel in the selling jurisdiction
> (consumer protection, tax/invoicing, crypto export, firmware licences).
> If a placeholder remains, the honest offer is: free experimental download,
> or a clearly labelled donation/beta — nothing else.
>
> Spanish companion: `docs/product/privacidad-terminos.md`. If the two ever
> disagree on a security limit, the stricter limit prevails and the other
> text must be corrected before publication.

---

## 1. The no-trackers commitment

"Your Data, Your Own" applies to the shop exactly as it applies to the OS.
A privacy product whose storefront profiles its buyers has already failed.

### 1.1 The operating system

- **No telemetry, no phone-home, no accounts.** Marock sends no usage
  statistics, crash reports, device identifiers or session data to its
  developer. There is no Marock server receiving data from your session,
  and no registration, email or name is needed to use the system.
- **No analytics or advertising SDKs**, and no third-party trackers, in the
  image. Marock's own apps process their data locally, in RAM or — only if
  you unlock it — in your encrypted persistence.
- **Amnesic by default.** Like Tails, the session lives in RAM and is wiped
  at shutdown; only what you explicitly save to encrypted persistence
  survives, under your own passphrase.
- This is a design commitment, not a setting: a future version that changed
  data handling (e.g. an optional update service) would have to update this
  policy *before* release and announce the change in the release notes.

What Marock cannot promise: your ISP can see that you connect to Tor
(bridges reduce, not eliminate, this), sites you visit apply their own
policies inside Tor Browser's limits, downloads/updates you start contact
their servers, and local metadata (LUKS labels/UUIDs, SSIDs, security
posture) can be visible to other processes in the session. There is no
plausible deniability of the medium. Full limits:
`privacidad-terminos.md` §1.2–§1.3 and §3.

### 1.2 The website and storefront (binding build rules)

Any Marock site, landing page, download page or shop **must** be built so
that a visitor can verify the claim, not merely read it:

- **No analytics, pixels, session replay, heatmaps, A/B-test beacons,
  fingerprinting scripts, social embeds, or advertising cookies** — first-
  or third-party, "privacy-friendly" counters included. No visit counter
  is installed by default; adding one requires an explicit, recorded
  decision and a matching update to this section *before* it ships.
- **No third-party requests on page load**: no external fonts, CDNs,
  captcha, maps, video or chat widgets. Everything the page needs is
  served from the same origin, so merely reading about Marock does not
  disclose the visit to a third party.
- **No cookies or local storage for marketing or measurement.** If a future
  checkout strictly needs a functional cookie (e.g. cart state), it must be
  first-party, session-scoped where possible, listed by name/purpose/
  lifetime in this document before launch, and never used to profile.
- **Server logs are not "tracking", but they are not nothing.** The host
  necessarily sees IP addresses to serve pages and downloads, and download
  hosts (e.g. GitHub) keep their own logs under their own policies. The
  published policy must name the actual host(s), what logs exist, who can
  read them, and the retention period `<LOG-RETENTION>` — it must never
  claim "we see nothing" while a host logs requests.
- **No dark patterns**: no pre-ticked boxes, no countdown/scarcity theatre,
  no discount anchored to a price never charged, no consent wall for
  trackers that should not exist in the first place.

### 1.3 If you buy or donate: the minimum, declared

Selling a physical USB or a service unavoidably creates order data. The
rule is minimum necessary, named in advance, never sold or rented:

| Data | Why | Who sees it | Kept |
|---|---|---|---|
| Name + shipping address | Deliver the medium | Seller, carrier `<CARRIER>` | `<ORDER-RETENTION>` (tax/consumer law may set a floor) |
| Email (or chosen contact) | Receipt, delivery and safety notices | Seller, mail provider `<MAIL-PROVIDER>` if any | `<ORDER-RETENTION>` |
| Payment details | Take payment | Payment processor `<PROCESSOR>` only — card numbers never touch Marock systems | Per `<PROCESSOR>` policy, linked at checkout |
| Invoice/tax data | Legal invoicing (e.g. CFDI in Mexico) | Seller, tax authority as required | `<TAX-RETENTION>` |
| Support messages you send | Answer you | Seller | `<SUPPORT-RETENTION>`; scrub secrets before sending (§5) |

- The checkout page must link the processor's and carrier's privacy
  policies *before* payment and state plainly that they, not Marock,
  process payment/shipping data under their own terms. "No trackers"
  never means hiding the processor's own fraud-prevention signals.
- **No marketing list by default.** Buying or donating does not subscribe
  you to anything. Any future mailing list is separate, opt-in, double
  opt-in where required, and unsubscribable without an account.
- **No sale or sharing of buyer data** for advertising, profiling or data
  brokerage, ever; disclosure only to the processors above, or where law
  compels it — and then only the minimum compelled.
- Pseudonymous purchase routes (e.g. crypto donation, pickup) may be
  offered where lawful and practical, with their real limits stated:
  shipping still needs an address, and tax law may still need an invoice.
  Never promise anonymity of purchase that the fulfilment chain cannot
  deliver.
- **Your rights**: access, correction and deletion of your order/support
  data on request to `<PRIVACY-CONTACT>`, subject to records the law
  requires keeping (invoices, tax). Deleting order data does not revoke
  your GPL rights in the software (§2.1), and exercising a right never
  requires creating an account.

### 1.4 Downloads

The free download is the same software as any paid medium. Downloading
requires no account, email or payment. Hashes are published beside the
image; until a real offline release-signing key exists and is published
through an independent channel, every image is an **unsigned experimental
build** and a same-site SHA-256 detects corruption, not origin
(`SECURITY.md` §6). The download host's logging is disclosed per §1.2.

---

## 2. Terms of sale (apply only once the gates in §6 pass)

### 2.1 What is — and is not — being sold

Marock is built on Tails 7.19.1, Debian and Tor. Marock's own code is
**GPL-3.0-or-later**; every component keeps its own licence
(`LICENSES/`, `docs/product/licensing.md`).

- A price may cover only: the physical medium, preparation and
  unit-by-unit verification, packaging/seal, shipping, taxes, support
  time actually offered, warranty reserve, and a transparently disclosed
  contribution to funding the pending external audit. It never buys
  exclusive software rights, stronger anonymity than the free download,
  a lost-key recovery that does not exist, or an audit that has not
  happened. Funding an audit is not being audited.
- Every buyer receives the full GPL freedoms, including copying and
  redistributing the software, even commercially. No EULA, activation
  key, DRM, "personal use only" or anti-redistribution term may be added;
  support contracts may condition the *service*, never the *software
  rights*. The corresponding-source offer (valid ≥ 3 years, zero
  placeholders, real monitored contact) ships in/on every sold medium.
- Marock is not affiliated with or endorsed by the Tails project, The Tor
  Project or Debian; those names are used nominatively only ("based on
  Tails", "includes Tor").
- Anti-Chupón is transparent traffic accounting/alerting. It is never
  sold as free data, carrier-billing evasion, or circumvention of any
  operator's charges.

### 2.2 Price, payment, delivery

- The price shown before payment is the **total**: medium/service,
  shipping, and taxes/fees, each itemized, in the currency charged.
  Any tier table must say what the price pays for and what it does not
  buy (`business-model.md` §4.1–§4.2); illustrative prices are not
  quotations.
- **No pre-orders, deposits or paid waitlists while the NO-GO stands.**
  Interest may be registered free, without commitment or scarcity claims.
- A USB is shipped **unprovisioned**: the buyer creates the passphrase at
  first boot. Never ship a medium provisioned with a known or seller-set
  passphrase, and never ask a buyer to send theirs.
- Delivery estimate, carrier, tracking (and the privacy cost of tracking),
  customs/export restrictions and the list of destinations served must be
  stated before payment: `<DELIVERY-TERMS>`. Strong cryptography and Tor
  are regulated in some places; the buyer must verify lawful import/use,
  and the seller must not ship where sale/export is prohibited.

### 2.3 Returns, defects, and destroyed media

- Consumer rights that the law of the buyer's jurisdiction does not allow
  excluding (withdrawal, conformity, mandatory warranty) apply in full;
  nothing here waives them. The concrete window, process and who pays
  return shipping must be published before checkout:
  `<RETURNS-TERMS>`.
- **A returned or reused medium never re-enters stock as "verified"**
  after a reformat: sanitization of reused media is not proven end to
  end and flash wear-leveling prevents guaranteeing physical erasure
  (grieta G-32). Returns are destroyed/recycled and replaced with new
  media; that cost sits in the warranty reserve, not on the next buyer.
- Defective-medium replacement is separate from software behaviour:
  the medium warranty `<MEDIUM-WARRANTY>` covers the physical USB, not
  anonymity, fitness for a purpose, or compatibility with all hardware.

### 2.4 Support — scope written before payment

- Channel, language(s), hours and response target: `<SUPPORT-TERMS>`.
  No SLA is promised unless written in the offer bought.
- Support never includes recovering encrypted data without the buyer's
  passphrase or recovery slot: **lost passphrase = data unrecoverable by
  design**, including by the developer. This sentence belongs on the
  product page, in the box, and in the first-boot wizard — not only here.
- Security updates: upstream Tails releases drive the schedule. Until a
  signed update channel and a published patch window exist, no update
  SLA may be sold; if Marock cannot rebase promptly after a Tails
  security release, sales pause until it can.

### 2.5 Warranty disclaimer and liability (software)

TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW, THE SOFTWARE IS
PROVIDED "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTIES OF ANY KIND,
INCLUDING MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, SECURITY,
ANONYMITY OR NON-INFRINGEMENT. It is not guaranteed invulnerable, free
of errors, or functional on all hardware. Mandatory consumer guarantees
for a paid product are not excluded by this paragraph (§2.3), and any
additional commercial warranty exists only if written in the concrete
offer. Liability is limited to the maximum extent the law permits,
without excluding liability the law does not allow excluding (e.g.
intent or gross negligence, per jurisdiction). The buyer is responsible
for backups on a separate medium and for keeping the recovery key off
the USB: strong encryption makes mistakes final.

---

## 3. Security claims that may not be made (yet)

Sales, landing and packaging text must not contradict
`privacidad-terminos.md` §3 or `licensing.md` §8.1. Until the linked gate
closes with dated evidence, prohibited claims include: "stable",
"externally audited", any score ("10/10", "military grade") or proven
monetary valuation; "Secure Mode protects you end-to-end" (physical
Secure boot + negatives unevidenced, ESP/MOK chain unauthenticated, no
release key); "presence confirmation stops malware" (G-04 evidence
pending); "reused USB wiped clean" (G-32); "more anonymous than Tails"
— stock Tails remains today the mature, proven option, and the sales
page must say so; "100% anonymous"; anti-stingray "blocking" (a laptop
without SDR/modem cannot directly detect a cellular IMSI catcher).
Allowed because true and checkable: "based on Tails 7.19.1",
"GPL-3.0-or-later, source available", "experimental", the exact feature
list with its documented limits, and a price breakdown with dated
assumptions. Every future claim gets an evidence row *before* it ships,
and is withdrawn if a regression invalidates it. If marketing ever says
more than this document, this document prevails and the marketing is
corrected.

---

## 4. Acceptable use

Marock is a general-purpose privacy tool, not directed at minors and
collecting no data from them. The user is responsible for lawful use in
their jurisdiction, for evaluating the documented limits before trusting
it with data whose loss or exposure would cause grave harm, and for
their own operational security: logging into a personal identity,
opening documents that phone home, fixing relays/countries manually or
rotating circuits aggressively can each shrink or break anonymity
regardless of the OS.

## 5. Contact, support hygiene, security reports

- Seller identity, legal form, address and jurisdiction:
  `<SELLER-IDENTITY>` — required before any sale; a privacy product may
  minimize *buyer* data, it may not hide the *seller* from consumer law.
- Privacy requests: `<PRIVACY-CONTACT>`. Support: `<SUPPORT-CONTACT>`.
  Security reports: follow `SECURITY.md`; no dedicated mailbox or PGP key
  exists yet, so do not post exploitable details, passphrases, SSIDs,
  personal data or persistence contents in a public issue — and scrub
  photos/logs before sending them for support. Marock never sends them
  for you.

## 6. Gate checklist before checkout opens

No item, no checkout. Evidence is archived, dated, and linked from the
claim it supports:

- [ ] Auditor NO-GO lifted with evidence (physical Secure/Normal boot and
      negatives on the Lenovo, MOK chain, offline release key, G-04/G-31/
      G-32 evidence, reproducibility, external audit) — or the offer is
      explicitly free/donation/beta with "experimental" as prominent as
      any price.
- [ ] Every `<PLACEHOLDER>` in this document replaced; seller, tax/
      invoicing, returns, support scope and retention periods real.
- [ ] Tracker audit of the live site: network capture shows zero
      third-party requests on load, zero non-essential cookies/storage,
      no analytics/pixel/fingerprint code in the shipped bundle; CSP and
      referrer policy set so outbound links leak as little as possible.
- [ ] Data map matches reality: test purchase traced end to end
      (site → processor → carrier → inbox → invoice), each processor
      named in §1.3 with its policy linked pre-payment, retention and
      deletion actually performed on schedule.
- [ ] GPL: source offer completed with real pins, shipped with the
      medium, valid ≥ 3 years; per-blob firmware commercial-redistribution
      clearance signed off (`licensing.md` §5, grieta G-29).
- [ ] Claims register: every public claim dated and tied to evidence;
      prohibited-claims list (§3) checked against landing, packaging
      and ads; honest Tails-stock comparison present.
- [ ] Crypto/export and destination list reviewed; tax/consumer terms
      reviewed by counsel in the selling jurisdiction.

---

*End of draft. Pending: legal review, seller identity/jurisdiction,
processor/carrier selection, retention periods, returns/support terms,
and the evidence gates above. Until then: free, experimental, no
trackers — and nothing for sale as a proven product.*
