# Bundled certificates

This directory bundles a curated set of Serbian PKI certificates used by
LibreMiddleware as a fallback trust store when no live Trusted List (TL)
is configured, or for issuers that are not (yet) listed in any TL.

## Authoritative source: Serbian TL

For document-signing trust the **authoritative source is the Serbian
Trusted List** at `https://www.mit.gov.rs/TrustedList/TSL-RS.xml`,
loaded eagerly by `NativeSigningService` when the application
configures a `TrustedListEntry` for it (LibreCelik does so by default).

Certificates that already appear in the Serbian TL by exact
SHA-256(DER) match are NOT shipped here, to avoid duplication and to
keep the trust surface in one place.

## What stays bundled

What is left covers two needs the TL does not satisfy:

1. **Offline / no-TL operation** — when a deployment runs without a
   configured TL, `BundledCertsProvider` still supplies the MUP chain
   anchors needed to verify Serbian eID certificate chains.
2. **Card-side roots not in TL** — the personalisation
   ("formatization") document signer, used to verify the card's
   document security object, not to verify signed documents.

`BundledCertsProvider` descends exactly one level below this directory:
every subdirectory listed below is walked, flat files directly in this
directory are loaded too, and nothing deeper or outside is looked at.

## Subdirectories

- `rs-mup/` — Ministry of Interior CAs: the self-signed root and the
  resource intermediate of each generation that issues cards still in
  field use (`MUPCA Root 3` / `MUPCA Resursi 3` from 2014, `MUP Root
  CA 4` / `MUP Resursi CA 4` from 2020).
- `rs-mup-format/` — card personalisation: the `StrongSecurityFormat`
  document signers issued by `MUPCA Resursi`, `_06` to `_09`, valid
  between 2013 and 2026. Each is an anchor by itself, because the
  certificate of `MUPCA Resursi` is one OpenSSL rejects (see below). All
  of them have expired and all of them stay: a card is valid for years
  after the certificate that signed its data. Newer cards carry a signer
  under `MUP Resursi CA 4` and need no file here.

This list is load-bearing: a test asserts that the subdirectories named
here and the subdirectories on disk are the same set, in both
directions. Adding or removing one means editing this section.

## Superseded material

Earlier MUP CA generations, the formatization signers of other lines,
and the unrelated Chamber of Commerce root are not bundled. Most of them
cannot be loaded at all: their `serialNumber` uses non-minimal DER
INTEGER encoding, which OpenSSL 3.5+ rejects; the few that parse
sign no card data.

When in doubt, prefer adding a TL configuration over bundling new
files here.
