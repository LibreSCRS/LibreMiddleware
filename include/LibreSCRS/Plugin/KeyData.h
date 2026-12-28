// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

/// @file
/// @brief @ref LibreSCRS::Plugin::KeyData — one key of a card —,
///        @ref LibreSCRS::Plugin::KeyUse — that key and its PIN as they stand
///        before a use — and @ref LibreSCRS::Plugin::CanonicalPublicKey, the
///        one place a public key is turned into its
///        @ref LibreSCRS::Plugin::KeyId.
///
/// @par Thread-safety
/// All three types are plain value types; concurrent reads of one object are
/// safe, a write needs external synchronisation (thread-compatible per
/// API-POLICY §8). The four @ref LibreSCRS::Plugin::CanonicalPublicKey
/// factories are pure functions and safe to call from any thread.
///
/// @since 5.0

#include <LibreSCRS/Certificate/ParsedCertificate.h>
#include <LibreSCRS/Export.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace LibreSCRS::Plugin {

/// @brief One key on the card, named by its @ref KeyId.
///
/// What @ref CardPlugin::readKeys returns, one per key the plugin can name.
/// The capability flags (@ref canSign, @ref canDecipher, @ref canDerive,
/// @ref canSignPss) are not hints: both in-tree plugins refuse an operation
/// the flag does not allow, before the PIN is presented, so a host offers an
/// operation from the flag and nothing else.
///
/// @par Thread-safety
/// Value type; thread-compatible.
/// @since 5.0
struct KeyData
{
    /// Identity of the key: SHA-256 of @ref publicKey.
    KeyId id;

    /// The public key as a canonical SubjectPublicKeyInfo, DER
    /// (@ref CanonicalPublicKey::spki).
    std::vector<std::uint8_t> publicKey;

    /// Algorithm, size and curve, derived from the CANONICAL form in
    /// @ref publicKey (@ref CanonicalPublicKey::info), not from the encoding a
    /// certificate carries. It therefore differs on purpose from
    /// @ref Certificate::ParsedCertificate::publicKey of a certificate over
    /// the same key in one case: a key the certificate carries under
    /// @c id-RSASSA-PSS has @c algorithmOid @c rsaEncryption here. An EC key
    /// the certificate carries with explicit parameters of a known curve is
    /// described by the name of that curve, here as there.
    Certificate::PublicKeyInfo keyInfo;

    /// Label from the card. For display only.
    std::string label;

    /// The card's own iD of the key, used to find candidates on the card.
    /// Never an identity: two cards, or two objects, may share it.
    std::vector<std::uint8_t> cardId;

    /// How the key is protected. The conservative default is
    /// @ref KeyProtection::Unknown: such a key is described and never used.
    KeyProtection protection = KeyProtection::Unknown;

    /// The PIN that protects the key. Set if and only if @ref protection is
    /// @ref KeyProtection::Pin.
    std::optional<PinId> pin;

    /// What the holder has to do before the key can be used, when the card
    /// family has such a step.
    std::optional<LocalizedText> activationGuidance;

    /// @brief The card allows signing with the key and the plugin can do it:
    ///        @ref CardPlugin::sign will run for it.
    ///
    /// Enforced, not advisory: @ref CardPlugin::sign with a key whose flag
    /// is @c false ends in @ref SignResultOutcome::PluginError before the
    /// PIN is presented and before the card is asked to sign.
    bool canSign = false;

    /// @brief The card allows deciphering with the key and the plugin can do
    ///        it: @ref CardPlugin::decipher with
    ///        @ref DecipherMechanism::RSA_PKCS1_V15 will run.
    ///
    /// Enforced as @ref canSign is. A plugin that deciphers refuses a key
    /// whose flag is @c false with @ref DecipherResultOutcome::PluginError
    /// before the PIN is presented.
    bool canDecipher = false;

    /// @brief This plugin performs EC key agreement with the key:
    ///        @ref CardPlugin::decipher with
    ///        @ref DecipherMechanism::ECDH_RAW will run.
    ///
    /// True only when the card allows the key to derive (the PKCS#15 key
    /// usage @c derive bit) AND this plugin implements ECDH for it. A host
    /// offers key agreement from this flag (PKCS#11 @c CKA_DERIVE,
    /// @c CKM_ECDH1_DERIVE), so a card bit the plugin cannot act on stays
    /// @c false -- offering it would cost the user a PIN prompt and end in a
    /// refusal: @ref DecipherResultOutcome::NotImplemented from a plugin
    /// that implements no key agreement,
    /// @ref DecipherResultOutcome::PluginError, before the PIN is presented,
    /// from one that implements it for other keys.
    ///
    /// @code
    /// for (const KeyData& key : plugin.readKeys(session)) {
    ///     if (key.canDerive) {
    ///         auto r = plugin.decipher(session, key.id, peerPoint,
    ///                                  DecipherMechanism::ECDH_RAW);
    ///         // r.plaintext holds Z: derive the key from it, then erase it
    ///     }
    /// }
    /// @endcode
    bool canDerive = false;

    /// @brief This plugin signs RSASSA-PSS with the key:
    ///        @ref CardPlugin::sign with @ref SignMechanism::RSA_PSS_SHA256,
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
    ///
    /// @code
    /// for (const KeyData& key : plugin.readKeys(session)) {
    ///     if (key.canSignPss) {
    ///         // digest: the 32 bytes of SHA-256 over the message, computed here
    ///         auto r = plugin.sign(session, key.id, digest,
    ///                              SignMechanism::RSA_PSS_SHA256);
    ///         // r.signature: RSASSA-PSS, MGF1 over SHA-256, 32-byte salt
    ///     }
    /// }
    /// @endcode
    bool canSignPss = false;

    /// @brief The card requires the PIN to be presented again before EVERY
    ///        operation with the key, not once per session.
    ///
    /// Read from the card, never derived: PKCS#15 @c CommonObjectAttributes
    /// @c userConsent (any non-zero value), or OpenSC's @c user_consent for
    /// OpenSC-bound cards -- the value PKCS#11 publishes as
    /// @c CKA_ALWAYS_AUTHENTICATE (the PIV Digital Signature key, 9C, is one).
    /// A host that holds the PIN must not reuse it for such a key: collect it
    /// for each operation, deposit it (@ref CardPlugin::depositPin under
    /// @ref pin) and erase the deposit afterwards; @ref ScopedPinDeposit does
    /// both. @c false when the card does not ask.
    ///
    /// @code
    /// for (const KeyData& key : plugin.readKeys(session)) {
    ///     if (key.alwaysAuthenticate) {
    ///         // ask for the PIN for this signature; never reuse a cached one
    ///     }
    /// }
    /// @endcode
    bool alwaysAuthenticate = false;
    /// The key waits for an activation step before its first use. @c true
    /// only when the plugin read that state from the card. The PKCS#15
    /// plugin and the OpenSC plugin both set it, for a card whose key state
    /// they read: the first from the card's own objects, the second through
    /// the card's driver. @c false does not say the key is active: a plugin
    /// that did not read the state, or got no answer, leaves it @c false
    /// too. Under secure messaging the OpenSC plugin reads it, and the
    /// PKCS#15 plugin does not.
    bool activationPending = false;
    /// The plugin can run that activation step
    /// (@ref CardPlugin::activateSigningKey): the card declares that the
    /// key's PIN (@ref pin) may activate the key, and the plugin has the
    /// command for it. @c false when either is not shown. While that PIN is
    /// still in transport mode (@ref PinState::Transport),
    /// @ref CardPlugin::activateSigningKey answers
    /// @ref PINResultOutcome::Unsupported: the PIN goes through
    /// @ref CardPlugin::activateTransportPin first.
    bool activatable = false;

    /// Member-wise equality.
    [[nodiscard]] bool operator==(const KeyData&) const noexcept = default;
};

/// @brief One key and the PIN that protects it, as the card shows them right
///        now.
///
/// What @ref CardPlugin::readKeyUse returns, and only when every read it
/// needed succeeded. The life cycle of the key and the state of the PIN are
/// read from the card by that call. The identity, the label and the
/// capabilities of the key, and which PIN protects it, are those the plugin
/// read when it listed the keys of the session, so a value is no proof that
/// the same card is still in the reader.
///
/// @par Thread-safety
/// Value type; thread-compatible.
/// @since 5.0
struct KeyUse
{
    /// The key, as @ref CardPlugin::readKeys describes it. It does not wait
    /// for an activation step.
    KeyData key;

    /// The PIN @ref KeyData::pin of @ref key names; empty exactly when
    /// @ref KeyData::protection is @ref KeyProtection::None. Of the entry
    /// @ref PinStatusEntry::id, @ref PinStatusEntry::label,
    /// @ref PinStatusEntry::kind, @ref PinStatusEntry::state,
    /// @ref PinStatusEntry::retriesLeft, @ref PinStatusEntry::retriesMax,
    /// @ref PinStatusEntry::usesLeft, @ref PinStatusEntry::usesMax,
    /// @ref PinStatusEntry::unblocksLeft, @ref PinStatusEntry::minLength,
    /// @ref PinStatusEntry::maxLength and @ref PinStatusEntry::protects are
    /// those of @ref CardPlugin::getPINList. As there, a counter is empty when
    /// the card does not give it, also beside @ref PinState::Operational.
    /// Every other field says what can be done about the PIN. The card is not
    /// asked for that here: those fields hold their default and offer nothing,
    /// so read them from the list.
    std::optional<PinStatusEntry> pin;

    /// Member-wise equality.
    [[nodiscard]] bool operator==(const KeyUse&) const noexcept = default;
};

/// @brief A public key in its canonical form, and the @ref KeyId that follows
///        from it.
///
/// Made only by one of the four factories. Each DECODES the key and builds the
/// SubjectPublicKeyInfo again, so one key gives one @ref spki and one @ref id
/// whatever encoding it arrived in:
/// - RSA, whether the input names @c rsaEncryption or @c id-RSASSA-PSS:
///   @c rsaEncryption with NULL parameters over an @c RSAPublicKey with minimal
///   INTEGERs. PSS parameters of the key are not part of the identity — the
///   same modulus and exponent are the same key on the card.
/// - EC: the named-curve OID when the parameters, named or explicit, are those
///   of a known curve, otherwise the same explicit parameters encoded again;
///   the point always uncompressed. The point has to lie on the curve.
/// - Ed25519, Ed448, X25519, X448: the RFC 8410 form.
/// - Anything else (DSA, DH, an unknown algorithm, an EC key on a named curve
///   that is not known) has no canonical form here and is
///   @ref Error::Kind::UnsupportedAlgorithm.
///
/// The @ref id is therefore NOT the digest of the input bytes, and not the
/// digest of the SubjectPublicKeyInfo as a certificate happens to carry it.
///
/// @par Thread-safety
/// Value type; thread-compatible. The factories are pure functions, safe to
/// call concurrently from any thread.
/// @par Exceptions
/// The factories report every failure of the input through @ref Result; the
/// only exception that leaves them is @c std::bad_alloc.
/// @since 5.0
struct LIBRESCRS_PUBLIC_API CanonicalPublicKey
{
    /// Identity of the key: SHA-256 of @ref spki.
    KeyId id;

    /// Canonical SubjectPublicKeyInfo, DER.
    std::vector<std::uint8_t> spki;

    /// Algorithm, size and curve, derived from the CANONICAL form in
    /// @ref spki, not from the encoding a certificate carries. It therefore
    /// differs on purpose from @ref Certificate::ParsedCertificate::publicKey
    /// of a certificate over the same key in one case: a key the certificate
    /// carries under @c id-RSASSA-PSS has @c algorithmOid @c rsaEncryption
    /// here. An EC key the certificate carries with explicit parameters of a
    /// known curve is described by the name of that curve, here as there.
    Certificate::PublicKeyInfo info;

    /// @brief Why a factory gave no key.
    ///
    /// @par Thread-safety
    /// Value type; thread-compatible.
    /// @since 5.0
    struct LIBRESCRS_PUBLIC_API Error
    {
        /// @brief Failure classification.
        /// @since 5.0 — append-only.
        enum class Kind : std::uint8_t {
            Malformed,            ///< The bytes do not decode as the encoding the factory names.
            UnsupportedAlgorithm, ///< Well-formed, but the algorithm or named curve has no canonical form here.
        };

        /// Failure classification.
        Kind kind;
        /// Translator-friendly message. Mandatory, never empty.
        LocalizedText userMessage;
        /// Detail for logs: which factory, and why. Never bytes of a key or
        /// of a certificate.
        std::optional<std::string> diagnosticDetail;

        /// @brief Field-wise constructor.
        /// @param k Failure classification.
        /// @param msg User-facing message; must not be empty.
        /// @param diag Optional detail for logs.
        Error(Kind k, LocalizedText msg, std::optional<std::string> diag = std::nullopt) noexcept;

        /// @brief Deleted: a default-constructed @ref LocalizedText would
        ///        render as an empty string.
        Error() = delete;
    };

    /// @brief What every factory returns.
    using Result = std::expected<CanonicalPublicKey, Error>;

    /// @brief From a DER SubjectPublicKeyInfo.
    /// @param spkiDer The whole input is the key; trailing bytes are
    ///        @ref Error::Kind::Malformed.
    /// @par Thread-safety
    /// Pure function; safe to call from any thread.
    /// @since 5.0
    [[nodiscard]] static Result fromSpki(std::span<const std::uint8_t> spkiDer);

    /// @brief From the public key of a DER X.509 certificate.
    /// @param certificateDer The whole input is the certificate; trailing
    ///        bytes are @ref Error::Kind::Malformed.
    /// @par Thread-safety
    /// Pure function; safe to call from any thread.
    /// @since 5.0
    [[nodiscard]] static Result fromCertificate(std::span<const std::uint8_t> certificateDer);

    /// @brief From a DER PKCS#1 @c RSAPublicKey
    ///        (SEQUENCE { modulus, publicExponent }).
    /// @param rsaPublicKeyDer The whole input is the key; trailing bytes are
    ///        @ref Error::Kind::Malformed.
    /// @par Thread-safety
    /// Pure function; safe to call from any thread.
    /// @since 5.0
    [[nodiscard]] static Result fromRsaPublicKey(std::span<const std::uint8_t> rsaPublicKeyDer);

    /// @brief From an EC point and the parameters of its curve.
    ///
    /// The shape of @p point is decided by its length against the field width
    /// of the curve, never by its first byte (the OCTET STRING tag @c 04 is
    /// also the prefix of an uncompressed point). With @c n the field width in
    /// bytes:
    /// -# @p point is a bare point when it is @c 1+2n bytes starting with
    ///    @c 04, or @c 1+n bytes starting with @c 02 or @c 03;
    /// -# otherwise it is a wrapped point when it is one DER OCTET STRING with
    ///    a definite length in the minimal form, covering exactly the rest of
    ///    the input, whose content is a bare point by rule 1;
    /// -# otherwise it is @ref Error::Kind::Malformed.
    ///
    /// @param point The bare point (@c 04||X||Y or @c 02/03||X), or the same
    ///        point inside a DER OCTET STRING.
    /// @param ecParametersDer DER @c ECParameters: the OID of a named curve,
    ///        or explicit parameters. The whole input is the parameters.
    /// @par Thread-safety
    /// Pure function; safe to call from any thread.
    /// @since 5.0
    [[nodiscard]] static Result fromEcPoint(std::span<const std::uint8_t> point,
                                            std::span<const std::uint8_t> ecParametersDer);
};

} // namespace LibreSCRS::Plugin
