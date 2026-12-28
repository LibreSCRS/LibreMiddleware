# Contributing to a LibreSCRS Card Plugin

> **Scope (LM 5.0):** Plugins are an **internal modular-driver pattern**.
> They live in-tree under `LibreMiddleware/lib/<name>/` and
> `LibreMiddleware/lib/<name>-plugin/`, are built and tested as part of
> the LibreMiddleware build, and reach the card only through the public
> `CardSession` calls (`transmit`, `transmitRaw`, the transaction calls,
> `reconnect`, the channel accessors), through small header-only adapters
> that hand the internal card libraries what they expect.
>
> Out-of-tree (third-party) plugin authoring is **not supported in 5.0**:
> it needs a stable plugin C++ ABI, which is reserved for a later cycle,
> to be informed by a concrete real consumer rather than guessed
> pre-emptively.
>
> This document is therefore a **guide for in-tree contributors** —
> contributors adding support for additional national document types,
> applet families, or card platforms inside the LibreMiddleware tree.

This guide walks through adding support for a new smart card type to
LibreMiddleware. The process has three phases: investigating the card,
implementing the plugin, and submitting a pull request.

## Prerequisites

### Hardware

- A PC/SC-compatible smart card reader (contact or contactless, depending on
  the card)
- A physical smart card of the type you want to support

### Software

- CMake 3.24 or later
- A C++23-capable compiler (GCC 13+, Clang 16+, AppleClang 16+ with `-fexperimental-library`)
- PC/SC library (`pcsclite`) on Linux; macOS: CryptoTokenKit, part of the system; no PC/SC library
- LibreMiddleware built from source (see top-level README)

### Knowledge

- Basic understanding of ISO 7816 APDUs (SELECT, READ BINARY, status words)
- Familiarity with TLV (Tag-Length-Value) encoding
- Comfort reading hex dumps

---

## Phase 1: Card Investigation

Start by scanning the card with `card_mapper` to discover its file system
structure and generate documentation scaffolding.

### Step 1: Discover the card

Insert the card into your reader and run:

```bash
./card_mapper --discover --scaffold <plugin-name> --verbose --output-dir docs/cards/
```

Replace `<plugin-name>` with a short identifier for your card type (e.g.,
`mynewcard`). This command:

1. Connects to the first available reader via PC/SC
2. Reads the card's ATR (Answer To Reset)
3. Probes known AIDs (from EF.DIR and existing `*_protocol.h` headers)
4. Walks the file system for each detected applet
5. Attempts TLV parsing of each file's contents

### Step 2: Review the generated output

The tool produces several files:

| Generated File | Location | Purpose |
|----------------|----------|---------|
| Applet doc(s) | `docs/cards/applets/<applet>-applet.md` | File system tree, data element tables, read procedure, APDU trace |
| Profile doc | `docs/cards/profiles/<profile>-profile.md` | ATR patterns, list of applets present on the card |
| Draft protocol header | `lib/<plugin-name>/src/<plugin_name>_protocol.h` | AID, FID, and TLV tag constants (generic names) |

The `--verbose` flag appends a full APDU trace section to each applet doc,
which is invaluable for debugging.

### Step 3: Refine the documentation

The auto-generated docs use generic names (e.g., `kTag_0x060A`, `kFile_0F02`).
You need to manually improve them:

- **Rename tags** to meaningful names based on card specifications or observed
  data (e.g., `kTag_0x060A` becomes `kTagSurname`)
- **Describe field semantics** in the data element tables (type, encoding,
  expected values)
- **Add card-specific notes** such as authentication requirements, card
  generations, or known quirks
- **Verify the file system tree** matches your understanding of the card's
  structure

### Step 4: Handle existing applets

If your card contains an applet that is already documented (e.g., CardEdge),
you do not need to create a new applet doc for it. Instead:

- Reference the existing applet doc from your profile doc
- Only create or update the **profile doc** to describe this particular
  combination of applets

See `docs/cards/applets/` for existing applet documentation examples, such as
`eid-serbian-applet.md`.

---

## Phase 2: Plugin Implementation

This phase covers the in-tree authoring flow: a pair of libraries under
`lib/`, wired into the LM build via `librescrs_add_plugin()`, with direct
access to the `LIBRESCRS_INTERNAL_BUILD`-gated APDU helpers.

### Directory structure

Create your plugin as a pair of libraries under `lib/`:

```
lib/<name>/                    # Core card logic (no plugin dependency)
├── CMakeLists.txt
├── src/
│   ├── <name>_protocol.h       # AID, FID, TLV tag constants
│   ├── <name>_card.h           # Card class declaration (internal header)
│   ├── <name>_card.cpp         # Card class implementation
│   └── <name>_types.h          # Data structs returned to the plugin

lib/<name>-plugin/             # CardPlugin adapter
├── CMakeLists.txt
├── manifest.json              # pluginId, capabilities, atrs
└── src/
    └── <name>_card_plugin.cpp # CardPlugin interface implementation
```

The separation between core logic (`lib/<name>/`) and plugin adapter
(`lib/<name>-plugin/`) keeps the card-reading code reusable without depending
on the plugin framework. Both directories are built as part of the
LibreMiddleware tree; the plugin target inherits `LIBRESCRS_INTERNAL_BUILD`
via the `librescrs_add_plugin()` CMake helper.

### Implement the CardPlugin interface

Your plugin must implement the `CardPlugin` interface defined in
`include/LibreSCRS/Plugin/CardPlugin.h`. The key methods are:

```cpp
class CardPlugin {
public:
    // Identification — set ONCE in your derived ctor via the protected
    // setIdentity() helper; non-virtual accessors below.
    const std::string& pluginId() const noexcept;       // e.g., "mynewcard"
    int probePriority() const noexcept;                 // lower = probed first

    // Capabilities — bitfield.
    virtual CardCapabilities capabilities() const = 0;
    // e.g. return CardCapabilities::PKI | CardCapabilities::PinManagement;

    // Manifest-driven ATR set. Plugins override this to expose the ATRs
    // declared in their manifest.json (the manifest2header codegen emits a
    // generated::<plugin>::kAtrs array — typical override is a one-liner
    // returning that span). Allocation-free; static lifetime.
    [[nodiscard]] virtual std::span<const Atr> supportedAtrs() const noexcept = 0;

    // Detection — fast path is non-virtual: canHandle() does an
    // allocation-free set-membership check against supportedAtrs(). Plugins
    // do NOT override canHandle(); they populate manifest.json:atrs instead.
    [[nodiscard]] bool canHandle(std::span<const std::uint8_t> atr) const noexcept;

    // Fallback for cards whose ATR is ambiguous or shared (e.g. PIV): probe
    // a live session via AID SELECT. The ATR is also passed in so plugins
    // can combine ATR and AID checks without re-reading the ATR. Default
    // implementation returns false.
    [[nodiscard]] virtual bool canHandleConnection(std::span<const std::uint8_t> atr,
                                                   LibreSCRS::SmartCard::CardSession& session) const;

    // Data reading — public NVI entry point. Returns ReadResult (status
    // classification + data). The wrapper observes a CancelToken and
    // short-circuits before dispatching to doReadCard(). Plugins do NOT
    // override readCard(); they override the protected doReadCard() seam.
    [[nodiscard]] ReadResult readCard(LibreSCRS::SmartCard::CardSession& session,
                                      GroupCallback onGroup = {},
                                      LibreSCRS::CancelToken token = {}) const;

protected:
    // Override seam for readCard(). Treated as atomic from a cancellation
    // standpoint — the only honest cancellation point is the pre-dispatch
    // short-circuit in the public wrapper.
    [[nodiscard]] virtual ReadResult doReadCard(LibreSCRS::SmartCard::CardSession& session,
                                                GroupCallback onGroup) const = 0;

    // Derived constructors call this ONCE to fix identity.
    void setIdentity(std::string id, int priority) noexcept;
};
```

> **NVI pattern:** the public `readCard()` is non-virtual; it observes the
> `CancelToken`, then dispatches to the protected virtual `doReadCard()` that
> derived classes override. Every card operation has this shape —
> `readCertificates()`, `readKeys()`, `readKeyUse()`, `getPINList()`,
> `changePIN()`, `unblockPIN()`, `sign()`, `decipher()`,
> `activateTransportPin()` and `activateSigningKey()` — and so has
> `depositPin()`: twelve public wrappers in all, over `doReadCertificates()`,
> `doReadKeys()` and so on. The wrapper catches whatever the override throws,
> logs it, and returns the failure the result type already has (`PluginError`,
> a communication error, `false`, or an empty result), so no exception reaches
> the host from any plugin. The same idea applies to detection: `canHandle()`
> is non-virtual and derives its result from the `supportedAtrs()` override
> that plugins provide via their manifest.

> **APDU access:** `CardSession` is the opaque public handle for an
> active card connection, and its public calls are the only way a plugin
> reaches the card:
>
> - `CardSession::transmit` sends a command through the session's
>   secure-messaging channel when one is open, answers
>   `TransportError::Kind::ChannelUnusable` when a secure-messaging channel
>   has failed, and sends it plain otherwise;
> - `CardSession::transmitRaw` sends bytes as given, in one exchange, and
>   answers `TransportError::Kind::SecureChannelActive` (nothing sent) while
>   a secure-messaging channel is live;
> - `beginTransaction` / `endTransaction` / `isTransactionHeld`,
>   `reconnect`, `channelState`, `carriesSecureMessaging` and
>   `forgetCurrentApplet` cover the rest.
>
> The card libraries take the internal interfaces `SmartCard::IConnection`
> / `SmartCard::CardConnection` and `SecureChannel::ISecureChannel`. A
> plugin hands them `SmartCard::SessionConnection`
> (`<smartcard/session_connection.h>`) and `SecureChannel::SessionChannel`
> (`<LibreSCRS_internal/SecureChannel/SessionChannel.h>`): header-only
> adapters over those calls, so their vtables and typeinfo are the
> plugin's own and the plugin imports nothing but public symbols. The
> export gate (`ci/scripts/abi-snapshot.sh`) fails a plugin that imports
> anything else.

**Detection strategy:** Populate the `atrs` array in `manifest.json` for fast
ATR-based matching (`canHandle()` derives its result from `supportedAtrs()`,
which the manifest codegen wires up automatically). If ATR alone is not
sufficient (e.g. multiple card types share an ATR), override
`canHandleConnection()` for AID-based detection on a live connection.

**PKI support:** If the card supports cryptographic operations (certificate
reading, digital signing), return the appropriate
`CardCapabilities` bits from `capabilities()` (typically
`CardCapabilities::PKI | CardCapabilities::PinManagement`) and override the
optional key and PIN methods described next.

#### Keys and PINs

A host never names a key by a label, a file identifier or the card's own key
iD, and never names a PIN by its label. A key is named by its `KeyId` — the
SHA-256 of its public key in one canonical encoding — and a PIN by its
`PinId` — the reference byte the card declares plus the scope it is valid
in. Your plugin publishes those names and takes them back:

```cpp
protected:
    // What the card holds.
    std::vector<KeyData> doReadKeys(CardSession& session) const override;
    std::vector<CertificateData> doReadCertificates(CardSession& session) const override;
    std::vector<PinStatusEntry> doGetPINList(CardSession& session) const override;

    // Operations with a key, named by KeyData::id.
    SignResult doSign(CardSession& session, const KeyId& key,
                      std::span<const std::uint8_t> data, SignMechanism mechanism) const override;
    DecipherResult doDecipher(CardSession& session, const KeyId& key,
                              std::span<const std::uint8_t> ciphertext,
                              DecipherMechanism mechanism) const override;
    PINResult doActivateSigningKey(CardSession& session, const KeyId& key,
                                   const Secure::String& signPin) const override;

    // Operations on a PIN, named by PinStatusEntry::id.
    PINResult doChangePIN(CardSession& session, const PinId& pin,
                          const Secure::String& oldPin, const Secure::String& newPin) const override;
    PINResult doUnblockPIN(CardSession& session, const PinId& pin, const PinId& puk,
                           const Secure::String& pukValue, const Secure::String& newPin) const override;
    PINResult doActivateTransportPin(CardSession& session, const PinId& pin,
                                     const Secure::String& transportValue,
                                     const Secure::String& newPin) const override;

    // The PIN a later doSign / doDecipher presents; an empty value erases it.
    bool doDepositPin(CardSession& session, const PinId& pin, const Secure::String& value) override;
```

What the plugin MUST return:

- **One `KeyData` per key, from `doReadKeys()`.** `id`, `publicKey` and
  `keyInfo` come from `CanonicalPublicKey` — `fromSpki`, `fromCertificate`,
  `fromRsaPublicKey` or `fromEcPoint`, whichever fits the bytes the card
  gives you. Never hash the card's bytes yourself: the same key reaches you
  in several encodings, and only the canonical one gives the same `KeyId`
  every time. A key whose public key you cannot obtain has no name and is
  not listed; no two entries may carry the same `id`. Set `protection` and
  `pin` from the key's own record: `KeyProtection::Pin` with the `PinId` of
  the PIN it names, `None` only when the card names no PIN object for the
  key, and leave the default `Unknown` when you cannot tell — such a key is
  described and never used.
- **Capability flags that are true only for what you will run.** `canSign`,
  `canDecipher`, `canDerive` and `canSignPss` are what a host offers
  operations from, and both in-tree plugins enforce them: an operation the
  flag does not allow is refused with `PluginError` before the PIN is
  presented. Do the same.
- **A `pairing` per certificate, from `doReadCertificates()`.** Pair by
  public key, not by the card's iD: `Proven` when the card holds its own
  copy of the key's public key (one that was not made from a certificate)
  and it equals the certificate's; `CardDeclared` when the card has no such
  copy and the pair is the one it files together; `KeyMismatch` when the
  card's own copy differs; `NoKey` otherwise. Set `key` to the paired
  `KeyData::id` exactly when the pairing is `Proven` or `CardDeclared`
  (`offersKey()`). The `Pairing` documentation says what counts as the
  card's own copy.
- **One `PinId` per PIN, computed in one place.** Build it by the rule in the
  `PinId` documentation (reference byte as declared, local bit included;
  `Global`, `Application` or `Df` from the PIN's flags and path) and use
  that one value everywhere: in `PinStatusEntry::id` and `unblockedBy`, in
  `KeyData::pin`, and when you look a PIN or a deposit up. A `PinId` you
  publish and a `PinId` you later search by must not be able to differ. An
  id that names no PIN of the card, or more than one, is `PluginError`
  before any command that could spend a try — there is no default PIN.
- **`KeyMismatch` for a signature that does not verify.** After the card
  answers, bring the reply to the form `SignMechanism` states — ECDSA as raw
  `r || s`, RSA at exactly the modulus length (left-pad a shorter reply with
  zeros) — and call `signatureVerifies(key.publicKey, mechanism, data,
  signature)`. Return the signature only when it says `true`; otherwise
  return `SignResultOutcome::KeyMismatch` with no signature. A signature
  that does not verify under the named key never leaves the plugin.

`CanonicalPublicKey` (`<LibreSCRS/Plugin/KeyData.h>`) and
`signatureVerifies` (`<LibreSCRS/Plugin/SignatureCheck.h>`) are public
helpers for exactly this; a plugin outside this repository uses the same
two.

The PIN for a signature or a decryption is not verified in a call of its
own: the host deposits it with `depositPin(session, *key.pin, value)` and the
plugin presents the value deposited under that key's `PinId`, and no other,
inside the `doSign()` / `doDecipher()` transaction. Keep deposits per
session and per `PinId`; an empty value erases one deposit and nothing else.

PIN / PUK / CAN material is carried by `LibreSCRS::Secure::String` —
contents are `OPENSSL_cleanse`d on destruction. `doChangePIN`,
`doUnblockPIN`, `doActivateTransportPin`, `doActivateSigningKey`,
`doDepositPin` and `setCredentials` all take `const Secure::String&` for
secret parameters; a `PinId` and a `KeyId` are names, not secrets.

`doGetPINList()` reports each credential's lifecycle counters in its
`PinStatusEntry` (retries / uses / unblocks, each `std::optional<int>` —
leave `std::nullopt` for anything the card cannot report), the PIN that
unblocks it (`unblockedBy`, engaged exactly when `unblockable`) and the keys
it protects (`protects`). Cards with transport PINs or activatable signing
keys should also override `doActivateTransportPin()` and
`doActivateSigningKey()`, and a card with a verified unblock command
`doUnblockPIN()`. The four virtuals added last to the plugin interface are
`doReadKeys()`, `doUnblockPIN()`, `doDepositPin()` and `doReadKeyUse()`, in
that order at the end of the table.

`doReadKeyUse()` is optional. A plugin that reads the state of keys and PINs
from the card overrides it to read one key and its PIN instead of all of them,
which is what a host needs before each signature. Return a value only when
every read it needed succeeded and the key can be used; the empty answer sends
the host to the two listings. Check what you can before the first command: a
key you have not listed yet, one whose protection is `Unknown`, or a card whose
state you do not read, must cost nothing. The default does exactly that.

Publish what the card shows, or what is verified about its family, and
nothing else:

- **`false` and `Unknown` mean "not shown".** `canChange`, `activatable` and
  `unblockable` default to `false`, `state` to `PinState::Unknown`, every
  counter to `std::nullopt`. A card that gave no answer on this read gets
  those values too; never fill one in from what the card usually says.
- **`canChange`** is `true` for a PIN the holder can change through
  `doChangePIN()`. If you read the condition of the change from the card, set
  `false` where the card shows the holder cannot, and answer `Unsupported`
  from `doChangePIN()` for that PIN.
- **`activatable`** is `true` for a PIN in `PinState::Transport` that the
  holder can replace through `doActivateTransportPin()`: read from the card
  where you read the state, otherwise known of the family.
- **`retriesMax`** is the card's value where the card exposes it, otherwise
  the family's.
- **`KeyData::activationPending`** is `true` only for a key whose state you
  read from the card as waiting for activation; `false` does not say the key
  is active. **`KeyData::activatable`** is `true` only when the card lets the
  key's PIN activate it and you have the command.

The entry points that send a PIN follow the published record:

- **Refuse before you present.** What the record does not offer is
  `Unsupported`, and a value outside the PIN's length rule is `InvalidPin`,
  both before any command that could spend a try.
- **An empty value is `InvalidPin`**, without `retriesLeft`, and no PIN
  command is sent: with a value left out, a PIN command becomes another
  command that the card may accept. The exception is a card or a reader that
  takes the PIN on the device itself. An empty `newPin` in `doUnblockPIN()`
  is the form of the call that sets no new PIN, not an empty value.
- **A status after an accepted PIN is not a verdict on the PIN.** Once the
  card has accepted the value, a refusal of the command that follows is
  `PluginError`, or `KeyActivationFailed` from `doActivateSigningKey()`,
  without `retriesLeft`.
- **`doActivateSigningKey()` answers `Ok` for a key that is active.** Where
  you read the key's state, read it again after the command; a command the
  card accepted without the key becoming active is `KeyActivationFailed`.

**Credentials:** If the card requires authentication before reading (e.g.,
PACE for eMRTD), override `setCredentials()` to accept key-value pairs
from the caller. The value parameter is `const Secure::String&`. A PIN is
not one of them: it arrives through `depositPin()`.

**Export functions:** Your plugin shared library must export two C-linkage
functions. The `LIBRESCRS_DECLARE_CARD_PLUGIN` macro emits both for you.

### Learn from existing plugins

There is no invented example here: the plugins below are the ones this
repository actually builds, and each is a complete worked example of the
flow above — core library, adapter, manifest and export macro.

| Plugin | Card Type | Key Files |
|--------|-----------|-----------|
| `rs-eid` | Serbian eID | `lib/rs-eid/`, `lib/rs-eid-plugin/` |
| `eu-vrc` | EU Vehicle Registration (Directive 2003/127/EC) | `lib/eu-vrc/`, `lib/eu-vrc-plugin/` |
| `rs-health` | Serbian health card | `lib/rs-health/`, `lib/rs-health-plugin/` |
| `emrtd` | eMRTD / passport (ICAO 9303) | `lib/emrtd/`, `lib/emrtd-plugin/` |
| `opensc` | OpenSC fallback (CardEdge PKI applet among others, and the second applet suite, whose PIN and key state it reads from the card) | `lib/opensc-plugin/` |
| `pkcs15` | PKCS#15 generic applet | `lib/pkcs15/`, `lib/pkcs15-plugin/` |

### Write tests

Every plugin must include tests. Place them alongside your plugin code or in a
dedicated test directory.

**Unit tests (no hardware required):**

- TLV parsing of sample data buffers
- Protocol constant correctness
- Data conversion logic

These tests should always run, regardless of whether a card reader or card is
present.

**Hardware tests (card required):**

- Use `GTEST_SKIP()` to skip when the card is not present:

```cpp
TEST(MyNewCardTest, ReadCard)
{
    auto conn = connectToReader();
    if (!conn) {
        GTEST_SKIP() << "No card reader or card not present";
    }
    // ... test card reading ...
}
```

**PIN handling:**

Never hardcode PINs in test code. Use the `LIBRESCRS_TEST_PIN` environment
variable:

```cpp
TEST(MyNewCardTest, VerifyPIN)
{
    const char* pin = std::getenv("LIBRESCRS_TEST_PIN");
    if (!pin) {
        GTEST_SKIP() << "LIBRESCRS_TEST_PIN not set";
    }
    // ... test PIN verification with pin ...
}
```

PIN entry has a limited number of retries before the card is permanently
blocked (typically 3 attempts). Use the project's `g_pinFailed` flag and
`SKIP_IF_PIN_FAILED()` macro to abort remaining PIN tests after the first
failure.

---

## What This Doc Does NOT Cover

This guide is scoped to in-tree contribution. The following are **out
of scope for LM 5.0** and intentionally not documented here:

- **Third-party packaging or distribution** of plugins outside the
  LibreMiddleware source tree. Plugins are built as part of LM and
  ship in the same package.
- **ABI stability promises** for the `CardPlugin` C++ interface across
  LM versions. `kCardPluginAbiVersion` is a build-time handshake for
  in-tree plugins, not a stable contract for external binary plugins.
  In-tree plugins are recompiled with LM in lockstep.
- **`librescrs_add_plugin()` use from outside the LM source tree.**
  The CMake helper is part of the LM build system, not a published
  installable artefact.

When and if a real out-of-tree consumer materialises (a community
contributor with a named card platform, a partner program, or a
sandboxed extension like the future macOS CTK appex), a stable plugin
ABI will be designed, informed by that consumer's actual shape.

---

## Phase 3: PR Submission

### PR checklist

Before submitting your pull request, verify that all of the following are
included:

- [ ] **Applet doc(s)** in `docs/cards/applets/<applet-name>-applet.md` —
  one per applet type on the card (skip if applet doc already exists)
- [ ] **Profile doc** in `docs/cards/profiles/<profile-name>-profile.md` —
  describing the applet combination on this card
- [ ] **Protocol header** (`*_protocol.h`) with finalized AID, FID, and TLV
  tag definitions (no generic names remaining)
- [ ] **Plugin implementation** implementing the `CardPlugin` interface
- [ ] **Tests** — both unit tests (no hardware) and hardware tests (with
  `GTEST_SKIP()` when card is not present)
- [ ] **SPDX license headers** on all new source files

### Reviewer verification

Reviewers will typically not have access to the physical card, so verification
is code-based:

1. **Protocol header review** — verify that `*_protocol.h` constants (AIDs,
   FIDs, TLV tags) are consistent with the applet doc
2. **Plugin code review** — verify that the read procedure in code matches the
   applet doc's documented read procedure
3. **Unit test review** — run unit tests (no hardware needed) to verify parsing
   and data conversion logic
4. **Live verification (optional)** — if the reviewer has access to the card,
   they can run `./card_mapper --plugin <name>` to compare tool output against
   the submitted applet doc

---

## Document Organization

LibreMiddleware uses a two-layer documentation structure for card mappings:

### Applet docs (`docs/cards/applets/`)

An **applet doc** is the full technical reference for a single applet type. It
contains:

- Application AID
- File system tree (ASCII + Mermaid diagram)
- Data element tables (tag, field key, name, type, example)
- Read procedure with APDU sequences
- APDU trace (if generated with `--verbose`)

Each applet is documented exactly once. Multiple cards that contain the same
applet (e.g., CardEdge) reference the same applet doc.

### Profile docs (`docs/cards/profiles/`)

A **profile doc** describes a physical card by listing which applets are
present on it. It contains:

- ATR patterns
- Table of applets with links to their applet docs
- Card-specific notes

Profiles are organized by **applet combination**, not by country. If two
countries' eID cards contain the same set of applets, they share a single
profile doc. Country-specific notes go in the card-specific notes section.

### Examples

See the existing documentation for reference:

- Applet doc: `docs/cards/applets/eid-serbian-applet.md`
- Profile docs: `docs/cards/profiles/` (when available)

---

## card_mapper Quick Reference

### Common commands

```bash
# Scan an unknown card, generate all docs
card_mapper --discover --output-dir docs/cards/

# Scan unknown card and scaffold a new plugin
card_mapper --discover --scaffold mynewcard --verbose --output-dir docs/cards/

# Map a known plugin's applet from a card in the reader
card_mapper --plugin eid --output docs/cards/applets/eid-serbian-applet.md

# Map with APDU trace for debugging
card_mapper --plugin eid --verbose --output docs/cards/applets/eid-serbian-applet.md

# Use a specific reader when multiple are connected
card_mapper --discover --reader "Alcor Micro AU9560"
```

### No secrets

`card_mapper` takes no PIN, PUK, MRZ or access number and presents none to
the card. Files the card protects appear as `[AUTH REQUIRED]` in the output,
and PIN and key state that cannot be read without a secret is printed as
`Unknown`, a counter as `-`. See `tools/card_mapper/README.md` for what `--discover` reads and
sends.

### Output options

| Flag | Description |
|------|-------------|
| `--output <file>` | Write single applet doc to a file (`--plugin` mode) |
| `--output-dir <dir>` | Write all docs to a directory (`--discover` mode, default: `docs/cards/`) |
| `--verbose` | Append APDU trace section |
| No output flags | Print to stdout |

For full usage details, run `card_mapper --help`.
