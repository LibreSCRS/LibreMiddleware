# PKCS#15 — Applet File System Map

## Overview

| Property | Value |
|----------|-------|
| Applet | PKCS#15 cryptographic token |
| Standard | ISO/IEC 7816-15 (Cryptographic Information Application) |
| Application AID | Discovered via AID SELECT or EF.DIR fallback |
| Authentication | PIN verification (per-object access control) |
| Scope | International standard — found on various card platforms |
| Plugin | `pkcs15` |

## File System Structure

### ASCII Tree

```
MF (3F00)
├── EF.DIR (2F00) — Application directory (fallback discovery)
├── DF.PKCS15 (discovered via AID or EF.DIR path)
│   ├── EF.ODF — Object Directory File (pointers to all object containers)
│   ├── EF.TokenInfo — Card/token metadata (label, serial, manufacturer)
│   ├── EF.CDF — Certificate Directory File (certificate index)
│   │   └── Certificate objects (X.509 certs at referenced paths)
│   ├── EF.PrKDF — Private Key Directory File (private key index)
│   │   └── Private key references (on-card, non-extractable)
│   ├── EF.PuKDF — Public Key Directory File (public key index)
│   │   └── Public key objects
│   └── EF.AODF — Authentication Object Directory File (PIN index)
│       └── PIN objects (verification references)
```

### Mermaid Diagram

```mermaid
graph TD
  MF["MF (3F00)"] --> EFDIR["EF.DIR<br/>2F00 — App directory"]
  MF --> DF["DF.PKCS15<br/>(AID or path from EF.DIR)"]
  DF --> ODF["EF.ODF<br/>Object Directory"]
  DF --> TI["EF.TokenInfo<br/>Card metadata"]
  ODF --> CDF["EF.CDF<br/>Certificate Directory"]
  ODF --> PrKDF["EF.PrKDF<br/>Private Key Directory"]
  ODF --> PuKDF["EF.PuKDF<br/>Public Key Directory"]
  ODF --> AODF["EF.AODF<br/>Auth Object Directory"]
  CDF --> CERTS["X.509 Certificates"]
  PrKDF --> KEYS["Private Keys<br/>(non-extractable)"]
  AODF --> PINS["PIN Objects"]
```

## Standard Objects

### Object Directory File (ODF)

The ODF is the root index. It contains ASN.1-encoded pointers to all object container files:

| Pointer | Target | Description |
|---------|--------|-------------|
| `privateKeysPath` | EF.PrKDF | Private key directory |
| `publicKeysPath` | EF.PuKDF | Public key directory |
| `trustedPublicKeysPath` | Trusted PuKDF | Trusted public keys (CA keys) |
| `secretKeysPath` | Secret KDF | Symmetric key directory |
| `certificatesPath` | EF.CDF | Certificate directory |
| `trustedCertificatesPath` | Trusted CDF | Trusted/CA certificates |
| `usefulCertificatesPath` | Useful CDF | Useful (intermediate) certificates |
| `dataObjectsPath` | EF.DODF | Data object directory |
| `authObjectsPath` | EF.AODF | Authentication object directory |

### TokenInfo

Provides card-level metadata:

| Field | Description |
|-------|-------------|
| `label` | Human-readable token name |
| `serialNumber` | Unique token serial number |
| `manufacturer` | Card/token manufacturer |

### Certificate Objects (CDF)

Each certificate entry contains:

| Field | Description |
|-------|-------------|
| `label` | Human-readable certificate label |
| `id` | Object identifier the card files the certificate under. It finds the candidate key; the public key decides the pair (see below) |
| `authority` | Whether this is a CA certificate |
| `path` | File path to the X.509 certificate data |

### Private Key Objects (PrKDF)

Each private key entry contains:

| Field | Description |
|-------|-------------|
| `label` | Human-readable key label |
| `id` | Object identifier the card files the key under; shared with its certificate and its public key record. Never the key's name |
| `keySizeBits` | Key size (e.g. 2048 for RSA-2048) |
| `path` | File path to the key reference |
| `accessFlags` | Access control flags |
| `keyReference` | On-card key reference from `CommonKeyAttributes`; the card command selects the key by it when present, otherwise by the last two bytes of `path`. It stays inside the plugin: a host names the key by its `KeyId`, the fingerprint of its public key |
| `canDerive` | `KeyUsageFlags` `derive` bit (bit 8): the card allows key agreement with this key. The PKCS#15 plugin performs none, so it does not offer the key for it |
| `userConsent` | Per-operation consent count from `CommonObjectAttributes`; non-zero means the card wants the PIN for every operation with this key (PKCS#11 `CKA_ALWAYS_AUTHENTICATE`) |

#### How a key gets its name and its certificate

The plugin names a key by its `KeyId`: the SHA-256 of the key's public key
in one canonical encoding. The public key comes from one of two places:

- **The public key directory (EF.PuKDF).** When exactly one PuKDF record
  carries the key's `id` and the public key it leads to can be read and
  decoded, that is the card's own copy of the key. A certificate whose
  public key equals it is paired with the key as `Proven`, whatever the
  `id`s say; a certificate filed under the key's `id` that carries a
  different key is `KeyMismatch` and its key is not offered.
- **The certificate.** When the card has no such copy — no PuKDF, no record
  under the `id`, more than one, a file the card does not have — the key is
  described by the certificates filed under its `id`, provided there is at
  least one and all of them carry the same key. The pair is `CardDeclared`.

A public key file the card refuses for any other reason is not taken as
"the card has no copy": nothing is concluded about the key, and the read is
tried again on the next call. A key that cannot be described either way has
no name and is not listed. Whichever way it was described, a signature made
with the key is verified with that public key before it leaves the plugin.

### PIN Objects (AODF)

Each PIN entry contains:

| Field | Description |
|-------|-------------|
| `label` | Human-readable PIN label |
| `pinReference` | PIN reference byte for VERIFY command |
| `pinType` | Encoding: BCD, ASCII, UTF-8, HalfNibbleBCD, ISO 9564-1 |
| `minLength` | Minimum PIN length |
| `maxLength` | Maximum PIN length |
| `storedLength` | Padded length stored on card |
| `padChar` | Padding character |
| `needsPadding` | `PinFlags` needs-padding bit: the card takes the value filled up to `storedLength` with `padChar` |
| `path` | File path for PIN verification context |
| `local` | Whether PIN is local to this DF |
| `initialized` | `PinFlags` initialized bit, as written at personalisation; not the PIN's current state |
| `unblockDisabled` | Whether PIN unblocking is disabled |

A PIN is named by its `PinId`, built from this record: `pinReference` as
declared (local bit included), and a scope — `Global` when the PIN is not
`local`; `Application` when it is local and `path` is absent or is the
PKCS#15 application's own DF; `Df` with that path (without the leading
`3F00`) when it is local to another DF. The label is for display only.

#### Where the state of a PIN and a key comes from

The directory record says what a PIN is, not what state it is in. What the
plugin publishes as `PinStatusEntry` depends on the card:

- **A card whose state the plugin reads from the card** (a card of the second
  applet-suite generation, recognised by its token label and confirmed by
  reading one of its PIN objects). The PIN's own data object gives the state
  (`Transport` included), the counters (`retriesLeft`, `retriesMax`,
  `usesLeft`, `usesMax`, `unblocksLeft`) and the lengths; the object's access
  conditions give `canChange`, `activatable`, `unblockable`, `unblockedBy`,
  `unblockStyle` and `recovery`. Where no object the plugin was shown defines
  what an unblock condition names, and no PIN that was read grants it, the PIN
  the directory record names (its `authId`) is offered instead, if that other
  record alone in the directory carries the identifier, the condition can
  reach the DF its PIN lives in, and that PIN was read and can be presented.
  The unblock then takes a new value too when the change needs no PIN, when it
  is granted to the unblocking PIN, or when the change condition is the same
  undefined one; otherwise it only gives the tries back. A condition the card
  does define is never overruled by the directory. This rule holds for this
  generation alone: on every other card, one without an unblocking PIN
  included, nothing is offered from it. A key's own object gives
  `KeyData::activationPending` (the key is deactivated) and, with its access
  conditions, `KeyData::activatable`. A PIN's and a key's own object is read
  again on each call; `maxLength` is never above `storedLength`. The objects
  that define an access condition are looked for once in a card session,
  within a time budget: an answer the budget cut short, or one the card
  refused, stays unproven for the rest of that card session, until the card
  is inserted again.
  Only the answer "referenced data not found" counts as the absence of an
  object: an object the card refuses to show, or an answer that does not read
  as an object, leaves what depends on it unknown (`PinState::Unknown`,
  `false`, no counter). The one exception is the unblock above: a definition
  the card refused, or the budget cut short, is one the plugin was not shown,
  so the PIN the directory names is offered there too. The PIN operations on
  such a card present the PIN in a command of its own, then change, reset or
  activate in the same DF with nothing selected in between;
  `activateSigningKey` answers `Ok` when the key reads back as active. A PIN
  whose own object the call could not read whole is not presented: `changePIN`
  and `activateTransportPin` answer `PluginError` without `retriesLeft`. In
  these operations a value is filled up to `storedLength` only where
  `needsPadding` is set; signing presents the PIN as on every other card. A
  session under secure messaging is not read this way.
- **The same card through the OpenSC card plugin.** The plugin reads the same
  objects through its OpenSC driver (`sc_get_data()`):
  every PIN in its own DF, then the key of a PIN in transport mode, then the
  number the unblock condition of a PIN or the activation condition of a key
  names, asked once in the DF of the object that names it, with no search
  past it; a number that turns out to be undefined there falls to the PIN the
  directory names, by the rule above. The number of a change condition is not
  asked for, nor one a PIN that was read grants directly. What this does not
  prove is not offered: a change granted only to another PIN keeps the
  family's answer. An unblock is offered with the one other PIN that was read
  and satisfies its condition, also where the condition names an alternative
  that was not read: any one of them is enough. `readKeys` reads the PIN of a
  key that waits for its activation, and offers the activation when the card
  grants it to that PIN in normal mode; as through the PKCS#15 plugin, the
  step runs only while the PIN is operational. Each step -- `changePIN`,
  `activateTransportPin`, `unblockPIN`, `activateSigningKey` -- reads the
  state afresh and runs only when that reading offers it (`Unsupported`
  otherwise). A value outside the lengths the card takes is refused before any
  command (`InvalidPin`), by the same rule as through the PKCS#15 plugin; for
  a PIN whose record asks for padding the directory is read first, so that
  refusal follows that read.
  Under one card lock each step
  reads the directory first where the record asks for padding, selects the
  DF, for the activation reads the key's control part (it must still wait
  for its activation, or no VERIFY is sent), sends VERIFY and then the step,
  and clears what the VERIFY granted (`sc_logout`, which selects the
  application again). The unblocking PIN is presented while the DF of the
  PIN it unblocks is current: under its own reference where it lives there,
  under its global reference (bit 8 clear) where it lives in the root --
  the card finds a PIN of the root from another DF only so -- and not at
  all (`Unsupported`) where it lives in any other DF. The PKCS#15 plugin
  follows the same rule. After an
  accepted VERIFY, a refusal of the step is `PluginError` (or
  `KeyActivationFailed`) without `retriesLeft`, never a wrong PIN; a failure
  of the clearing after a step the card accepted does not change its
  outcome. An operation with a key behind a PIN runs only with that PIN
  deposited for it, on both interfaces, as through the PKCS#15 plugin. Under
  secure messaging the listings and the steps are the same, over the one
  channel that is live, whichever plugin opened it. Three things
  differ there. The DF of a certificate or public key file is selected before
  the file: the card answers a file of a DF that is not current in plain, and
  so ends the channel. The clearing after a step is not sent: selecting the
  application clears nothing there, and a grant lasts until the channel ends.
  And a listing in which the channel ends all the same is made once more,
  without the questions about conditions. A step in which that happens before
  its VERIFY ends in `PluginError` with no try spent.
- **Every other card.** The state follows from the record's flags
  (`initialized`, `unblockDisabled`, the change-disabled bit), the `authId`
  chain and what is known of the card's family; `retriesLeft` is asked from
  the card only where that query is known not to spend a try.
  `KeyData::activationPending` stays `false`, which does not say the key is
  active.

## Applet Discovery

The PKCS#15 applet supports two discovery mechanisms, tried in order:

1. **AID SELECT** — direct selection of the PKCS#15 application by AID
2. **EF.DIR fallback** — read `MF/2F00` (EF.DIR), parse application templates to find the PKCS#15 DF path, then select by path

This dual approach ensures compatibility with cards that do not support AID-based selection.

## Current Usage

In LibreSCRS, the PKCS#15 applet is currently found alongside eMRTD on foreign eID cards. These cards expose both:
- An eMRTD applet for travel document data (biometrics, MRZ)
- A PKCS#15 applet for PKI operations (certificates, PIN-protected signing)

The PKCS#15 implementation could theoretically work standalone on any ISO 7816-15 compliant card.

## Implementation Reference

- Types: `lib/pkcs15/src/pkcs15_types.h`
- Card interface: `lib/pkcs15/src/pkcs15_card.h`
- ASN.1 parsers: `lib/pkcs15/src/pkcs15_parser.h`
- Key classes: `pkcs15::PKCS15Card`, `pkcs15::PKCS15Profile`
- Parser functions: `parseODF()`, `parseTokenInfo()`, `parseCDF()`, `parsePrKDF()`, `parseAODF()`
