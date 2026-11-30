// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

/// @file
/// @brief Plugin ABI version constant @ref
///        LibreSCRS::Plugin::kCardPluginAbiVersion and the small aggregate
///        types (@ref LibreSCRS::Plugin::SignMechanism,
///        @ref LibreSCRS::Plugin::PINResult,
///        @ref LibreSCRS::Plugin::SignResult, …) shared across plugins
///        without depending on @ref LibreSCRS::Plugin::CardPlugin.
///
/// @par Thread-safety
/// All types in this header are plain value aggregates; thread-compatible
/// per API-POLICY §8.

#include <LibreSCRS/Export.h>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace LibreSCRS::Plugin {

/// @brief Current plugin ABI revision.
///
/// @note Plugin loaders MUST reject any plugin whose `card_plugin_abi_version()`
///       differs from this value. v7 adds the activation-profile virtuals
///       (`activationProfile` / `seedCredentials`) to @ref
///       LibreSCRS::Plugin::CardPlugin, changing its vtable layout. v8 appends
///       the `doDecipher` virtual as the final vtable slot (raw on-card RSA
///       decrypt surface).
///
///       v9 covers three shape changes at once, two of which reached `main`
///       under the v8 number and are recorded here because raising the number
///       does not rescue anyone who already built against them: the
///       `readCounters` virtual was inserted into the MIDDLE of the table
///       rather than appended, @ref LibreSCRS::Plugin::CardPlugin grew three
///       members (`sizeof` 80 -> 168), and the superseded `getPINTriesLeft`
///       slot is now removed. v9 also appends
///       @ref LibreSCRS::Plugin::CertificateData::alwaysAuthenticate (`sizeof` 88 -> 96 on the
///       canonical layout) and, behind it,
///       @ref LibreSCRS::Plugin::CertificateData::canDerive and
///       @ref LibreSCRS::Plugin::CertificateData::canSignPss (they fill
///       padding; `sizeof` stays 96), the PinIncorrect / PinBlocked
///       values of SignResultOutcome and DecipherResultOutcome, and
///       @ref LibreSCRS::Plugin::DecipherMechanism::ECDH_RAW, and the three
///       `RSA_PSS_SHA*` values of @ref LibreSCRS::Plugin::SignMechanism. v9 is also the first
///       plugin ABI revision that moves together with the shared objects'
///       SONAME.
inline constexpr std::uint32_t kCardPluginAbiVersion = 9;

/// @brief Capability flags describing what a plugin can do.
///
/// Bitfield letting callers ask specific questions ("does this plugin read
/// identity data?", "does it implement PIN management?") rather than
/// inferring from a single summary flag. Composable via `|`; testable via
/// `hasCapability`.
///
/// Plugins return their flag set from `CardPlugin::capabilities`. Callers
/// wrap the result with `hasCapability` when checking a specific bit, or
/// compare bitwise with `&` / `|` when combining multiple flags.
///
/// @since 4.0
enum class CardCapabilities : std::uint32_t {
    None = 0,                ///< No capabilities advertised (sentinel).
    PKI = 1U << 0,           ///< readCertificates + sign work.
    IdentityData = 1U << 1,  ///< readCard returns useful identity/document fields.
    EmrtdCrypto = 1U << 2,   ///< eMRTD-family crypto (BAC/PACE/PA/AA/CA) supported.
    PinManagement = 1U << 3, ///< getPINList/changePIN implemented.
};

/// @brief Bitwise OR for `CardCapabilities` flags.
[[nodiscard]] constexpr CardCapabilities operator|(CardCapabilities a, CardCapabilities b) noexcept
{
    return static_cast<CardCapabilities>(static_cast<std::uint32_t>(a) | static_cast<std::uint32_t>(b));
}
/// @brief Bitwise AND for `CardCapabilities` flags.
[[nodiscard]] constexpr CardCapabilities operator&(CardCapabilities a, CardCapabilities b) noexcept
{
    return static_cast<CardCapabilities>(static_cast<std::uint32_t>(a) & static_cast<std::uint32_t>(b));
}
/// @brief True when @p flag is present in @p set.
[[nodiscard]] constexpr bool hasCapability(CardCapabilities set, CardCapabilities flag) noexcept
{
    return (set & flag) != CardCapabilities::None;
}

/// @brief Card answer-to-reset (ATR) match descriptor.
///
/// Combines the canonical ATR bytes with an optional bit-wise mask. When
/// @ref mask is `std::nullopt`, @ref matches performs a byte-wise exact
/// equality check (and rejects length mismatches). When @ref mask is
/// populated, the candidate ATR must have the same length as @ref bytes,
/// and `(candidate[i] & mask[i]) == (bytes[i] & mask[i])` must hold for
/// every byte.
///
/// @par Design rationale
/// Replaces hand-rolled `canHandle` byte loops in every plugin with a
/// single, declarative descriptor. The `std::optional<mask>` shape — rather
/// than a sentinel "all-ones mask" — makes the "no mask, exact match"
/// intent explicit at construction sites and lets the runtime path skip
/// the per-byte AND in the common case (Stroustrup, *A Tour of C++* 3e
/// §13.5: prefer `optional` over sentinel encodings when the absent state
/// is semantically distinct from any value).
///
/// @since 4.0 — the single source of truth for a plugin's ATR set is its
/// @c manifest.json, which a CMake codegen step lowers to a constexpr
/// `kAtrs` array; the plugin's @ref CardPlugin::supportedAtrs override
/// returns a `std::span` over that array.
struct LIBRESCRS_PUBLIC_API Atr
{
    /// @brief Canonical ATR byte sequence advertised by the plugin.
    std::vector<std::uint8_t> bytes;

    /// @brief Optional bit-wise mask paired with @ref bytes.
    ///
    /// @par Length contract
    /// When @ref mask is engaged, its size MUST equal @ref bytes.size().
    /// @ref matches enforces this defensively (returns @c false on length
    /// mismatch) so a misconstructed @ref Atr cannot match an unrelated
    /// candidate, but plugin manifests are expected to honour the
    /// invariant — the codegen step that lowers @c manifest.json into
    /// the constexpr @c kAtrs array preserves the manifest's byte/mask
    /// pairing verbatim. A length mismatch reaching the matcher means
    /// the manifest itself is malformed.
    std::optional<std::vector<std::uint8_t>> mask;

    /// @brief True iff @p candidate matches this descriptor.
    ///
    /// @note Empty-pattern semantics: an @ref Atr with empty @ref bytes
    ///       matches an empty @p candidate (trivially) and rejects every
    ///       non-empty @p candidate (length mismatch). Plugin manifests
    ///       should not register an empty ATR — the empty ATR matches no
    ///       real card — but the matcher's behaviour is well-defined.
    /// @note Mask-length mismatch (`mask->size() != bytes.size()` when
    ///       @ref mask is engaged) yields @c false rather than undefined
    ///       behaviour; see @ref mask for the upstream invariant.
    [[nodiscard]] bool matches(std::span<const std::uint8_t> candidate) const noexcept;

    /// @brief Defaulted exact-equality on (bytes, mask). Distinct from
    ///        @ref matches: this compares two descriptors for identity,
    ///        not a descriptor against a candidate ATR.
    /// @note Provided for test-fixture and container-key uses; per-byte.
    [[nodiscard]] bool operator==(const Atr&) const noexcept = default;
};

/// @brief Structured outcome classification for PIN operations.
enum class PINResultOutcome : std::uint8_t {
    Unspecified,         ///< Default; caller has not classified the outcome.
    Ok,                  ///< PIN operation succeeded.
    UserCancelled,       ///< User cancelled the credential prompt.
    MissingFields,       ///< Provider returned Ok but required fields were absent.
    InvalidPin,          ///< Card rejected the PIN.
    Blocked,             ///< Card reports the PIN is now blocked.
    PluginError,         ///< Plugin-internal error (e.g., APDU failure).
    Unsupported,         ///< Plugin does not implement this PIN flow (default base impl).
    KeyActivationFailed, ///< PIN verify succeeded but the key ACTIVATE step failed.
};

/// @brief Result of a PIN verify/change/unblock operation.
///
/// @note Use @ref ok to query the success predicate — it is derived from
///       @ref outcome so the two cannot disagree.
struct PINResult
{
    /// @brief Card-reported retries remaining; @c std::nullopt when unknown.
    std::optional<int> retriesLeft;
    /// @brief True if the card now reports the PIN as blocked.
    bool blocked = false;

    /// @brief Structured outcome classification. The @c Unsupported value
    ///        signals that the plugin's default base implementation was
    ///        hit — i.e. the plugin has not overridden the PIN flow.
    ///        Callers can then distinguish "plugin chose not to implement"
    ///        from a genuine operation failure.
    PINResultOutcome outcome = PINResultOutcome::Unspecified;

    /// @brief Success predicate derived from @ref outcome.
    ///
    /// Equivalent to `outcome == PINResultOutcome::Ok`. Provided as a member
    /// so call-sites read uniformly across `PINResult` and `SignResult` even
    /// though the underlying enum differs.
    ///
    /// @since 4.0
    [[nodiscard]] bool ok() const noexcept
    {
        return outcome == PINResultOutcome::Ok;
    }
};

/// @brief Descriptor for a certificate stored on the card.
struct CertificateData
{
    /// @brief Human-readable label (PKCS#15 CDF label, where available).
    std::string label;
    /// @brief Certificate body in DER encoding.
    std::vector<std::uint8_t> derBytes;
    /// @brief Plugin-defined handle of the matching private key, when known.
    ///
    /// Pass it back to sign / decipher unchanged. It is a key reference or a
    /// key-file id, whichever the plugin selects the key by; hosts treat it
    /// as opaque. An engaged optional carries a concrete handle; a
    /// disengaged optional means "no private key associated", "plugin cannot
    /// determine the handle" or "the handle names more than one key" and the caller should fall back to label-based
    /// matching or mark the cert as verify-only.
    ///
    /// @since 4.0
    std::optional<std::uint16_t> keyFID;

    /// @brief Card-side CKA_ID of this certificate's key/cert pair — the
    ///        PKCS#15 object identifier (iD), which the PKCS#11 bridge surfaces
    ///        verbatim as @c CKA_ID.
    ///
    /// This is the reuse-safe discriminator to hand to
    /// @ref LibreSCRS::Signing::SigningRequest::Builder::keyId so the signing
    /// engine selects THIS exact key — the label is not unique on multi-cert
    /// cards. **Distinct from @ref keyFID**, which is the plugin's handle for the
    /// matching key (a different value): @ref keyFID is what sign / decipher
    /// take, @ref ckaId is the PKCS#11 object selector used on the in-process signing
    /// path. Empty when the plugin cannot determine the object id (the caller
    /// then falls back to label / auto-select).
    ///
    /// @since 5.0
    std::vector<std::uint8_t> ckaId;

    /// @brief The card requires the PIN to be presented again before EVERY
    ///        operation with this certificate's private key, not once per
    ///        session.
    ///
    /// Read from the card, never derived: PKCS#15 @c CommonObjectAttributes
    /// @c userConsent (any non-zero value), or OpenSC's @c user_consent for
    /// OpenSC-bound cards -- the value PKCS#11 publishes as
    /// @c CKA_ALWAYS_AUTHENTICATE (the PIV Digital Signature key, 9C, is one).
    /// A host that holds the PIN must not reuse it for such a key: collect it
    /// for each operation and erase it afterwards (for a plugin that keeps a
    /// signing PIN, @ref CardPlugin::setCredentials with key @c "pin" and an
    /// empty value). @c false when the card does not ask, and when no private
    /// key is paired with the certificate.
    ///
    /// @code
    /// for (const auto& cert : plugin.readCertificates(session)) {
    ///     if (cert.alwaysAuthenticate) {
    ///         // ask for the PIN for this signature; never reuse a cached one
    ///     }
    /// }
    /// @endcode
    ///
    /// @since 5.0
    bool alwaysAuthenticate = false;

    /// @brief This plugin performs EC key agreement with this certificate's
    ///        private key: @ref CardPlugin::decipher with
    ///        @ref DecipherMechanism::ECDH_RAW will run.
    ///
    /// True only when the card allows the key to derive (the PKCS#15 key usage
    /// @c derive bit) AND this plugin implements ECDH for it. A host offers key
    /// agreement from this flag (PKCS#11 @c CKA_DERIVE, @c CKM_ECDH1_DERIVE), so
    /// a card bit the plugin cannot act on stays @c false -- offering it would
    /// cost the user a PIN prompt and end in
    /// @ref DecipherResultOutcome::NotImplemented. @c false when no private key
    /// is paired with the certificate.
    ///
    /// @code
    /// for (const auto& cert : plugin.readCertificates(session)) {
    ///     if (cert.canDerive && cert.keyFID) {
    ///         auto r = plugin.decipher(session, *cert.keyFID, peerPoint,
    ///                                  DecipherMechanism::ECDH_RAW);
    ///         // r.plaintext holds Z: derive the key from it, then erase it
    ///     }
    /// }
    /// @endcode
    ///
    /// @since 5.0
    bool canDerive = false;

    /// @brief This plugin signs RSASSA-PSS with this certificate's private
    ///        key: @ref CardPlugin::sign with @ref SignMechanism::RSA_PSS_SHA256,
    ///        @ref SignMechanism::RSA_PSS_SHA384 or
    ///        @ref SignMechanism::RSA_PSS_SHA512 will run.
    ///
    /// True only for an RSA key the card lets sign, on a card this plugin can
    /// make an RSASSA-PSS signature with. A host offers RSASSA-PSS from this
    /// flag (PKCS#11 @c CKM_RSA_PKCS_PSS, TLS 1.3 client authentication), so a
    /// key the plugin cannot sign it with stays @c false -- offering it would
    /// only end in a refusal. Which refusal depends on the plugin: one that
    /// implements no RSASSA-PSS answers @ref SignResultOutcome::NotImplemented,
    /// while the OpenSC plugin, which implements it for other keys, answers
    /// @ref SignResultOutcome::PluginError for a key whose flag is @c false;
    /// both refuse before the PIN is presented, so a host must not read
    /// @c NotImplemented as the only sign of a key that cannot. The flag is
    /// per key, not per hash: a modulus too short for one hash and a salt as
    /// long (RFC 8017 9.1.1) is still refused for that hash with
    /// @ref SignResultOutcome::PluginError, before the PIN is presented.
    /// @c false when no private key is paired with the certificate.
    ///
    /// @code
    /// for (const auto& cert : plugin.readCertificates(session)) {
    ///     if (cert.canSignPss && cert.keyFID) {
    ///         // digest: the 32 bytes of SHA-256 over the message, computed here
    ///         auto r = plugin.sign(session, *cert.keyFID, digest,
    ///                              SignMechanism::RSA_PSS_SHA256);
    ///         // r.signature: RSASSA-PSS, MGF1 over SHA-256, 32-byte salt
    ///     }
    /// }
    /// @endcode
    ///
    /// @since 5.0
    bool canSignPss = false;

    /// @brief Defaulted member-wise equality.
    [[nodiscard]] bool operator==(const CertificateData&) const noexcept = default;
};

/// @brief Cryptographic mechanism for on-card signing.
///
/// For the three ECDSA mechanisms @p data is the hash the caller computed:
/// 32, 48 or 64 bytes, accepted by every ECDSA mechanism alike -- the
/// enumerator names the hash the caller used, it does not fix the length. A
/// hash longer than the key's field is signed by its leftmost
/// `ceil(fieldBits / 8)` bytes (FIPS 186-4 6.4), as OpenSC does. A
/// successful @ref LibreSCRS::Plugin::SignResult::signature is the raw signature `r || s`: two
/// big-endian integers of exactly `ceil(fieldBits / 8)` bytes each,
/// left-padded with zeros (96 bytes for P-384), never the DER
/// `SEQUENCE { r, s }` some cards answer with. The PKCS#15 plugin also
/// checks it with the key's certificate before returning it. A plugin that
/// cannot determine the key's field size returns
/// @ref LibreSCRS::Plugin::SignResultOutcome::PluginError before the PIN is presented or the
/// card is asked to sign; an input of another length is refused before
/// anything reaches the card.
/// Plugins that do not implement ECDSA MUST return
/// @ref LibreSCRS::Plugin::SignResultOutcome::NotImplemented for these mechanisms rather than
/// producing an RSA-signed blob.
enum class SignMechanism : std::uint8_t {
    RSA_PKCS,
    /// @brief ECDSA over a hash the caller computed with SHA-256. NIST P-256 typical.
    ECDSA_SHA256,
    /// @brief ECDSA over a hash the caller computed with SHA-384. NIST P-384 typical.
    ECDSA_SHA384,
    /// @brief ECDSA over a hash the caller computed with SHA-512. NIST P-521 typical.
    ECDSA_SHA512,
    /// @brief RSA PKCS#1 v1.5 over SHA-256 of a raw message.
    ///
    /// Unlike @ref RSA_PKCS (where `data` is a complete caller-built
    /// DigestInfo the card signs verbatim), here `data` is the **raw message**
    /// and the plugin produces the PKCS#1 v1.5 signature over its SHA-256,
    /// exactly as the PKCS#11 module does for `CKM_SHA256_RSA_PKCS`: the
    /// DigestInfo built on the host where the card signs one, the hash
    /// computed **on-card** where the card insists on it (certain IAS-ECC
    /// SSCDs, e.g. SCE 8.0-C2V0, reject a caller-supplied DigestInfo). A
    /// plugin with no RSA signing at all returns
    /// @ref SignResultOutcome::NotImplemented. @ref RSA_SHA1, @ref RSA_SHA384
    /// and @ref RSA_SHA512 are the same over their hash.
    ///
    /// @note Appended last so this is an ABI-additive enumerator (the enum's
    ///       `std::uint8_t` layout is unchanged); it does not require a
    ///       `kCardPluginAbiVersion` bump. Plugins built against an older enum
    ///       simply never receive this value.
    /// @since 5.0
    RSA_SHA256,
    /// @brief RSA PKCS#1 v1.5 over SHA-1 of a raw message, as @ref RSA_SHA256.
    ///
    /// Appended, like @ref RSA_SHA384 and @ref RSA_SHA512, so the three are
    /// ABI-additive in the same way @ref RSA_SHA256 is.
    /// @since 5.0
    RSA_SHA1,
    /// @brief RSA PKCS#1 v1.5 over SHA-384 of a raw message, as @ref RSA_SHA256.
    /// @since 5.0
    RSA_SHA384,
    /// @brief RSA PKCS#1 v1.5 over SHA-512 of a raw message, as @ref RSA_SHA256.
    /// @since 5.0
    RSA_SHA512,
    /// @brief RSASSA-PSS (RFC 8017 section 8.1) over a SHA-256 digest the
    ///        caller computed.
    ///
    /// The input is a digest, unlike @ref RSA_SHA256, @ref RSA_SHA1,
    /// @ref RSA_SHA384 and @ref RSA_SHA512, whose input is the raw message:
    /// `data` is exactly the 32 bytes of the SHA-256 digest, as for the
    /// `ECDSA_SHA*` mechanisms. The mask generation function is MGF1 over the
    /// same hash and the salt is as long as the digest; a successful
    /// @ref SignResult::signature is one block of the key's modulus length.
    /// An input of another length is refused before anything reaches the
    /// card. A plugin that makes no RSASSA-PSS signature returns
    /// @ref SignResultOutcome::NotImplemented -- never a PKCS#1 v1.5
    /// signature over the same bytes. @ref RSA_PSS_SHA384 and
    /// @ref RSA_PSS_SHA512 are the same over their hash (48 and 64 bytes).
    /// @ref CertificateData::canSignPss says which keys a plugin signs these
    /// with.
    ///
    /// @note Appended last, like @ref RSA_SHA256: an ABI-additive enumerator
    ///       that needs no `kCardPluginAbiVersion` bump. A plugin built
    ///       against an older enum answers it as a mechanism it does not know.
    /// @since 5.0
    RSA_PSS_SHA256 = 8,
    /// @brief RSASSA-PSS over a SHA-384 digest the caller computed, as
    ///        @ref RSA_PSS_SHA256. The input is the 48-byte digest, not the
    ///        raw message.
    ///
    /// Appended, ABI-additive in the same way @ref RSA_PSS_SHA256 is.
    /// @since 5.0
    RSA_PSS_SHA384 = 9,
    /// @brief RSASSA-PSS over a SHA-512 digest the caller computed, as
    ///        @ref RSA_PSS_SHA256. The input is the 64-byte digest, not the
    ///        raw message.
    ///
    /// Appended, ABI-additive in the same way @ref RSA_PSS_SHA256 is.
    /// @since 5.0
    RSA_PSS_SHA512 = 10,
};

/// @brief Structured outcome for on-card signing.
///
/// Distinguishes "plugin does not implement signing" from a genuine
/// signing failure. A plugin that advertises `CardCapabilities::PKI`
/// but does not override `CardPlugin::sign` returns @ref NotImplemented.
///
/// @since 4.0
enum class SignResultOutcome : std::uint8_t {
    Unspecified,    ///< Default; caller has not classified the outcome.
    Ok,             ///< Signature produced successfully.
    NotImplemented, ///< Plugin base default hit — no `sign()` override.
    PluginError,    ///< Plugin-internal / card-side signing failure.
    /// @brief Cancellation observed via @ref LibreSCRS::CancelToken.
    ///
    /// Returned by the @ref CardPlugin::readCard / @ref CardPlugin::sign
    /// wrapper when the @c token argument reports @c isCancelled() at entry.
    /// PC/SC-backed plugins treat APDU exchange as atomic and do not observe
    /// cancellation mid-operation.
    /// @since 4.0
    Cancelled,
    /// @brief The card refused the PIN presented for this operation (a PIN
    ///        deposited with @ref CardPlugin::setCredentials and presented in
    ///        the operation's own transaction). Nothing was signed. The
    ///        remaining tries are not carried here; @ref CardPlugin::getPINList
    ///        reports them. Appended in ABI 9.
    /// @since 5.0
    PinIncorrect,
    /// @brief The PIN is blocked: the card refused the operation's PIN and
    ///        reports it blocked. Appended in ABI 9.
    /// @since 5.0
    PinBlocked,
};

/// @brief Result of an on-card signing operation.
///
/// @note Use @ref ok to query the success predicate.
struct SignResult
{
    /// @brief Raw signature bytes (format depends on `SignMechanism`).
    std::vector<std::uint8_t> signature;

    /// @brief Structured outcome classification.
    SignResultOutcome outcome = SignResultOutcome::Unspecified;

    /// @brief Success predicate derived from @ref outcome.
    ///
    /// Equivalent to `outcome == SignResultOutcome::Ok`. Uniform shape with
    /// @ref PINResult::ok so downstream call-sites read the same across
    /// both types.
    ///
    /// @since 4.0
    [[nodiscard]] bool ok() const noexcept
    {
        return outcome == SignResultOutcome::Ok;
    }

    /// @brief Named factory for the cancellation outcome.
    ///
    /// Returned by the NVI @ref CardPlugin::sign wrapper when its
    /// @c token argument reports @c isCancelled() at entry. Keeps the
    /// API surface consistent with other named factories
    /// (@ref ReadResult::ok, @ref ReadResult::communicationError,
    /// @ref ReadResult::unsupportedCard).
    ///
    /// @since 4.0
    [[nodiscard]] static SignResult cancelled() noexcept
    {
        SignResult r;
        r.outcome = SignResultOutcome::Cancelled;
        return r;
    }
};

/// @brief Cryptographic mechanism for an on-card private-key operation that
///        returns a secret: RSA decryption and EC key agreement.
/// @note SR cards are PKCS#1 v1.5 only (no OAEP). A future card+driver that
///       reports OAEP support would extend this enum; until then the proxy
///       advertises only v1.5 decrypt.
/// @note Append-only: a plugin built against an older header never receives a
///       value it did not know.
/// @since 5.0
enum class DecipherMechanism : std::uint8_t {
    RSA_PKCS1_V15, ///< RSA decrypt, PKCS#1 v1.5 padding stripped by the backend.
    /// @brief ECDH key agreement with the card's EC private key, no KDF.
    ///
    /// The input is the other party's public point, uncompressed:
    /// `04 || X || Y`, `1 + 2 * ceil(fieldBits / 8)` bytes (97 for P-384). A
    /// successful @ref DecipherResult::plaintext is the raw shared secret Z, the
    /// x-coordinate of the product, exactly `ceil(fieldBits / 8)` bytes -- a
    /// SECRET the caller erases once it has derived its key. A plugin checks the
    /// point's length and leading byte before the card sees it; whether the
    /// point lies on the key's curve is the caller's to check (a plugin may not
    /// know the curve). Runs for a key whose @ref CertificateData::canDerive is
    /// @c true; otherwise the answer is @ref DecipherResultOutcome::NotImplemented
    /// or @ref DecipherResultOutcome::PluginError. Appended in ABI 9.
    /// @since 5.0
    ECDH_RAW,
};

/// @brief Structured outcome for on-card decryption (mirrors @ref SignResult).
/// @since 5.0
enum class DecipherResultOutcome : std::uint8_t {
    Unspecified,
    Ok,
    NotImplemented, ///< Plugin base default hit — no decipher override.
    PluginError,    ///< Plugin-internal / card-side failure.
    Cancelled,      ///< Cancellation observed via CancelToken at the wrapper.
    /// @brief The card refused the PIN presented for this operation (a PIN
    ///        deposited with @ref CardPlugin::setCredentials and presented in
    ///        the operation's own transaction). Nothing was deciphered. The
    ///        remaining tries are not carried here; @ref CardPlugin::getPINList
    ///        reports them. Appended in ABI 9.
    /// @since 5.0
    PinIncorrect,
    /// @brief The PIN is blocked: the card refused the operation's PIN and
    ///        reports it blocked. Appended in ABI 9.
    /// @since 5.0
    PinBlocked,
};

/// @brief Result of an on-card decryption operation.
/// @since 5.0
struct DecipherResult
{
    /// @brief The recovered plaintext (@ref DecipherMechanism::RSA_PKCS1_V15)
    ///        or the shared secret Z (@ref DecipherMechanism::ECDH_RAW).
    ///        Secret in both cases: the caller cleanses it after use.
    std::vector<std::uint8_t> plaintext;
    DecipherResultOutcome outcome = DecipherResultOutcome::Unspecified;
    [[nodiscard]] bool ok() const noexcept
    {
        return outcome == DecipherResultOutcome::Ok;
    }
    /// @brief Cancellation result (mirrors @ref SignResult::cancelled).
    /// @since 5.0
    [[nodiscard]] static DecipherResult cancelled() noexcept
    {
        DecipherResult r;
        r.outcome = DecipherResultOutcome::Cancelled;
        return r;
    }
};

} // namespace LibreSCRS::Plugin
