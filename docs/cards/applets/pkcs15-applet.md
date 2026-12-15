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
| `maxRetries` | Maximum retry count before blocking |
| `padChar` | Padding character |
| `path` | File path for PIN verification context |
| `local` | Whether PIN is local to this DF |
| `initialized` | Whether PIN has been set |
| `unblockDisabled` | Whether PIN unblocking is disabled |

A PIN is named by its `PinId`, built from this record: `pinReference` as
declared (local bit included), and a scope — `Global` when the PIN is not
`local`; `Application` when it is local and `path` is absent or is the
PKCS#15 application's own DF; `Df` with that path (without the leading
`3F00`) when it is local to another DF. The label is for display only.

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
