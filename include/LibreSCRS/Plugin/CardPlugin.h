// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

/// @file
/// @brief @ref LibreSCRS::Plugin::CardPlugin — abstract base every card
///        driver plugin `.so` / `.dylib` implements.

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/SecretParameter.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Export.h>
#include <LibreSCRS/Plugin/ActivationProfile.h>
#include <LibreSCRS/Plugin/CardData.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/ReadResult.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Forward decl — TrustStore is fully declared in <LibreSCRS/Trust/TrustStore.h>;
// this public header keeps it as a forward decl since only shared_ptr<const TrustStore>
// appears in the signature of the optional setTrustStore() method.
namespace LibreSCRS::Trust {
class TrustStore;
}

namespace LibreSCRS::Plugin {

namespace detail {
// Friend-only test seam to @ref CardPlugin's protected activation surface.
// Forward-declared here so @ref CardPlugin can befriend it; DEFINED inline in
// the NON-installed internal header
// <LibreSCRS_internal/Plugin/CardPluginActivationAccessor.h>, so the
// protected @ref CardPlugin::activationProfile stays out of the public SDK.
// Mirrors the sanctioned @ref LibreSCRS::SmartCard::Internal::ActiveChannelAccessor
// idiom (see CardSession.h). ABI-inert: a friend declaration adds no exported
// symbol and no vtable slot.
struct CardPluginActivationAccessor;
} // namespace detail

/// @brief Abstract base class implemented by each card-family plugin.
///
/// Plugins are instantiated once by @ref CardPluginService and shared across
/// readers. Methods are @c const with respect to plugin identity and
/// configuration, with the documented exception of the session-keyed mutators
/// @ref setCredentials, @ref depositPin and @ref clearCredentials (see their
/// Doxygen for the per-session storage invariant).
///
/// @par Thread-safety
/// Plugins are required to be **thread-safe** (see API-POLICY §8): a single
/// @ref CardPlugin instance services all reader sessions in the host process,
/// so plugin implementations MUST be safe under concurrent invocation
/// **from different sessions**. The contract is per-session, not per-plugin:
/// simultaneous calls into the same plugin against
/// distinct @ref LibreSCRS::SmartCard::CardSession objects are required
/// to be well-defined; concurrent calls against the *same* session are
/// the caller's responsibility (see
/// @ref LibreSCRS::SmartCard::CardSession's thread-safety contract).
/// Plugin-internal per-session storage (the @ref setCredentials cache, the
/// PINs of @ref depositPin, any session-keyed mutables) MUST be keyed by
/// `&session` (or an equivalent per-session identity) and protected by an
/// internal mutex when updated concurrently — a plugin-scoped map keyed only
/// by a credential name or a @ref PinId would corrupt cross-session state.
///
/// @note ABI version is @c 9 (see `kCardPluginAbiVersion`). Plugin loaders
///       reject any plugin whose `card_plugin_abi_version()` differs from
///       this value. v7 added the @ref activationProfile / @ref
///       seedCredentials activation virtuals consumed by the @ref readCard
///       NVI wrapper; v8 appended the @ref doDecipher vtable slot
///       (ABI-additive — see the note on @ref decipher) and the
///       @ref setCscaAnchorDirectory host-to-plugin channel. v9 removes the
///       superseded `getPINTriesLeft` slot and also retroactively covers two
///       shape changes that reached `main` under the v8 number: the
///       `readCounters` virtual was inserted into the MIDDLE of the
///       vtable rather than appended, and this class grew three members
///       (`sizeof` 80 -> 168). v9 is also the first plugin ABI revision
///       that moves together with the shared objects' SONAME.
///       The `RSA_PSS_SHA*` values appended to @ref SignMechanism travel
///       through the existing @ref doSign slot and move nothing.
///
/// @note v9 also carries the identity of keys and PINs. Every entry point
///       that uses a key takes its @ref KeyId (@ref sign, @ref decipher,
///       @ref activateSigningKey) and every one that names a PIN takes its
///       @ref PinId (@ref changePIN, @ref unblockPIN,
///       @ref activateTransportPin, @ref depositPin); each of those virtuals
///       changed its parameters in the slot it already had. Four slots are
///       appended at the end of the table, in this order: @ref doReadKeys,
///       @ref doUnblockPIN, @ref doDepositPin and @ref doReadKeyUse.
///       @ref CertificateData and @ref PinStatusEntry changed shape with them:
///       the key handle, the card's key iD and the per-key flags left
///       @ref CertificateData for @ref KeyData, which @ref readKeys returns,
///       and a certificate now carries its @ref Pairing and the @ref KeyId it
///       is paired with; a @ref PinStatusEntry carries its @ref PinId, the PIN
///       that unblocks it and the keys it protects in place of the bare
///       reference byte and the key-activation fields.
///       @ref SignResultOutcome::KeyMismatch is appended. The number stays 9
///       because v9 has not been released; a host and its plugins are rebuilt
///       from one revision.
///
/// @par Exceptions
/// Twelve entry points are public non-virtual wrappers over the protected
/// @c do… virtual a plugin overrides: the card operations @ref readCard,
/// @ref readCertificates, @ref readKeys, @ref readKeyUse, @ref getPINList,
/// @ref changePIN, @ref unblockPIN, @ref sign, @ref decipher,
/// @ref activateTransportPin and @ref activateSigningKey, and
/// @ref depositPin. The wrapper catches whatever that override throws, logs
/// it, and returns the failure the result type already has (a @c PluginError
/// outcome, a communication error, @c false, or an empty result where the type
/// has no failure value). A plugin may therefore throw from those overrides,
/// and a host never sees an exception from them, whichever plugin it loaded.
/// The remaining virtuals are called directly and must not throw.
///
/// Method groups:
///  - Identification (@ref pluginId, @ref probePriority) — set via @ref setIdentity
///  - Capabilities (@ref capabilities)
///  - Card matching (@ref canHandle, @ref canHandleConnection)
///  - Data reading (@ref readCard — unified, with optional streaming callback)
///  - Keys and certificates (@ref readKeys, @ref readKeyUse,
///    @ref readCertificates, @ref sign, @ref decipher,
///    @ref activateSigningKey)
///  - PINs (@ref getPINList, @ref changePIN, @ref unblockPIN,
///    @ref activateTransportPin, @ref depositPin)
///  - Auth (@ref preReadAuth)
///  - Session credentials (@ref setCredentials, @ref clearCredentials) —
///    non-`const`, mutate per-session storage
class LIBRESCRS_PUBLIC_API CardPlugin
{
public:
    /// @brief Virtual destructor.
    ///
    /// Declared out-of-line (defined in
    /// `lib/plugin/src/card_plugin_key_function.cpp`) to act as the
    /// Itanium-ABI key function for this class (Itanium C++ ABI §5.1): the
    /// vtable and typeinfo are emitted with it instead of as weak copies in
    /// every translation unit that defines a derived class. The exported
    /// copy lives in `libLibreSCRS_Plugin` and no other LibreSCRS library.
    ///
    /// A card plugin module links the plugin implementation privately and is
    /// loaded with `RTLD_LOCAL`, so it carries its own hidden copy of the
    /// vtable and typeinfo. Type identity of `CardPlugin` across the
    /// host/plugin boundary is therefore not guaranteed: the host reaches a
    /// plugin only through its virtual interface, never through
    /// `dynamic_cast`, `typeid` or a `catch` on a plugin-layer type thrown
    /// across that boundary.
    virtual ~CardPlugin();

    // -- Identification ------------------------------------------------------

    /// @brief Stable identifier for this plugin (used as @ref CardData::cardType).
    ///
    /// Set once by the derived constructor via @ref setIdentity; never changes
    /// thereafter. The returned reference is valid for the plugin's lifetime.
    [[nodiscard]] const std::string& pluginId() const noexcept
    {
        return pluginIdValue;
    }

    /// @brief Ordering hint; lower numeric values are probed first.
    ///
    /// The "highest-priority match" phrase used in
    /// @ref CardPluginService::findPluginForCard means "the plugin with the
    /// smallest @ref probePriority integer among those that report
    /// @ref canHandle true". In other words: lower numbers win.
    ///
    /// Set once by the derived constructor via @ref setIdentity.
    [[nodiscard]] int probePriority() const noexcept
    {
        return probePriorityValue;
    }

    // -- Capabilities --------------------------------------------------------

    /// @brief Return the capability flags supported by this plugin.
    ///
    /// Callers use `hasCapability` to test individual flags.
    [[nodiscard]] virtual CardCapabilities capabilities() const = 0;

    // -- Card matching -------------------------------------------------------

    // Two-phase probe: the fast phase uses ATR bytes only (no card I/O); the
    // fallback phase uses AID selection on a live connection.

    /// @brief All ATRs this plugin claims via static registration.
    ///
    /// Returns a span over the plugin's compile-time ATR table (delivered
    /// by the codegen step from @c manifest.json). Plugins MUST NOT
    /// return dynamically allocated arrays — the registry treats the span
    /// as static-lifetime and may cache it.
    ///
    /// @par Why a span and not a vector
    /// Per Stroustrup, *A Tour of C++* 3e §11.3, `std::span` is the right
    /// non-owning view for a contiguous range whose lifetime is managed
    /// elsewhere. Returning a `vector` here would oblige every caller to
    /// pay an allocation on every probe; returning a `span` over an
    /// inline-defined `kAtrs` array is allocation-free and makes the
    /// "static lifetime" contract explicit at the type level.
    ///
    /// @since 4.0
    [[nodiscard]] virtual std::span<const Atr> supportedAtrs() const noexcept = 0;

    /// @brief Default ATR match — derived from @ref supportedAtrs set
    ///        membership. Final at the base; plugins that need richer
    ///        per-card matching should override @ref canHandleConnection
    ///        instead.
    ///
    /// The signature accepts `std::span<const std::uint8_t>` so existing
    /// `std::vector<std::uint8_t>` callers convert implicitly. Per Meyers,
    /// *Effective Modern C++* Item 13 (prefer non-member, non-friend
    /// functions to member functions when reasonable), this is kept as a
    /// member because the lookup over `supportedAtrs()` is part of the
    /// `CardPlugin` contract — but it is non-virtual final to remove the
    /// override burden from every plugin (NVI, Item 39 of *Effective C++*
    /// 3e: provide a public non-virtual interface that calls a private
    /// virtual implementation).
    ///
    /// @since 4.0
    [[nodiscard]] bool canHandle(std::span<const std::uint8_t> atr) const noexcept;

    /// @brief Fallback match using AID selection on a live connection.
    ///
    /// Called only if @ref canHandle returned false for all plugins. The ATR
    /// bytes observed when the session opened are passed in the first
    /// parameter so plugins that want to combine an AID probe with a
    /// secondary ATR check do not have to re-read the ATR. The second
    /// parameter is the live card session for AID SELECT probing. Default
    /// implementation returns false.
    /// @return @c true if this plugin recognises the card via AID probe;
    ///         @c false otherwise.
    /// @since 4.0
    [[nodiscard]] virtual bool canHandleConnection(std::span<const std::uint8_t> /*atr*/,
                                                   LibreSCRS::SmartCard::CardSession& /*session*/) const
    {
        return false;
    }

    // -- Data reading --------------------------------------------------------

    /// @brief Callback delivering groups progressively as they are read.
    ///
    /// First argument is the plugin's @ref pluginId so the GUI can look up
    /// the correct widget plugin before the final cardDataReady fires.
    using GroupCallback = std::function<void(const std::string& cardType, const CardFieldGroup&)>;

    /// @brief Read and return all card data as a structured @ref ReadResult.
    ///
    /// Public non-virtual entry point (NVI, *Effective C++* 3e Item 39):
    /// observes @p token and short-circuits before dispatching to the
    /// virtual @ref doReadCard implementation when
    /// @ref LibreSCRS::CancelToken::isCancelled() returns true. The
    /// default-constructed token preserves the simple call shape for
    /// uncancellable callers; new callers thread a
    /// @ref LibreSCRS::CancelToken through from a `std::jthread` /
    /// `std::async` / Swift `Task` cancellation source.
    ///
    /// @param session   Live card session.
    /// @param onGroup   Optional streaming callback. When empty (default),
    ///                  the plugin returns all groups at once inside
    ///                  @ref ReadResult::data. When non-empty, the plugin
    ///                  calls @p onGroup for each group as it becomes
    ///                  available; the returned @ref ReadResult::data still
    ///                  carries the full set for the final result when
    ///                  @ref ReadResult::status is @ref ReadResult::Status::Ok.
    /// @param token Cancellation token. Default-constructed = no cancellation.
    ///              The wrapper observes @c token.isCancelled() and short-circuits
    ///              before dispatching to @ref doReadCard. PC/SC-backed plugins
    ///              do not observe cancellation between APDU exchanges (atomic
    ///              transport — @c SCardTransmit cannot be aborted on
    ///              Linux/pcsclite).
    /// @return @ref ReadResult with a status classification;
    ///         @ref ReadResult::Status::CommunicationError when the
    ///         implementation threw.
    /// @since 4.0
    /// @note NVI wrapper. Plugins override @ref doReadCard instead.
    [[nodiscard]] ReadResult readCard(LibreSCRS::SmartCard::CardSession& session, GroupCallback onGroup = {},
                                      CancelToken token = {}) const;

protected:
    /// @brief Plugin-side implementation of @ref readCard. Operation is treated
    ///        as atomic from a cancellation standpoint; the base wrapper handles
    ///        the only honest cancellation point (pre-dispatch short-circuit).
    ///        Plugins targeting non-PC/SC transports MAY add an additive
    ///        @c CancelToken-taking overload in 4.x without ABI break.
    /// @since 4.0
    [[nodiscard]] virtual ReadResult doReadCard(LibreSCRS::SmartCard::CardSession& session,
                                                GroupCallback onGroup) const = 0;

public:
    // -- PKI -----------------------------------------------------------------

    /// @brief Return all certificates accessible on the card.
    ///
    /// Each entry says how it relates to a key of @ref readKeys
    /// (@ref CertificateData::pairing) and, when its key is offered for
    /// operations, which key that is (@ref CertificateData::key).
    /// @return The certificates; empty when the card has none, the plugin
    ///         does not read them, or its implementation threw.
    /// @note NVI wrapper. Plugins override @ref doReadCertificates instead.
    [[nodiscard]] std::vector<CertificateData> readCertificates(LibreSCRS::SmartCard::CardSession& session) const;

protected:
    /// @brief Plugin-side implementation of @ref readCertificates. Default: empty.
    [[nodiscard]] virtual std::vector<CertificateData>
    doReadCertificates(LibreSCRS::SmartCard::CardSession& /*session*/) const
    {
        return {};
    }

public:
    /// @brief Return per-PIN status for all PINs exposed by the card.
    /// @return The entries; empty when the card exposes none or the
    ///         implementation threw.
    /// @note NVI wrapper. Plugins override @ref doGetPINList instead.
    [[nodiscard]] std::vector<PinStatusEntry> getPINList(LibreSCRS::SmartCard::CardSession& session) const;

    /// @brief Return every key on the card the plugin can name.
    ///
    /// Each entry is named by its @ref KeyData::id, the value the key-taking
    /// entry points accept. A key whose public key the plugin cannot obtain
    /// has no identity and is not listed. No two entries carry the same id.
    ///
    /// One signature, from the list of keys to the result. @c pinFromUser is
    /// the value the host has just collected from the holder (a
    /// @ref LibreSCRS::Secure::String), @c digest the SHA-256 of the message;
    /// @ref ScopedPinDeposit is in `<LibreSCRS/Plugin/PinDeposit.h>`. The
    /// mechanism follows the key: the example takes an EC key, which signs
    /// that digest with @c ECDSA_SHA256; for an RSA key
    /// (@c PublicKeyAlgorithm::RSA) it would be one of the RSA mechanisms,
    /// with the input that mechanism names.
    /// @code
    /// const std::vector<KeyData> keys = plugin.readKeys(session);
    /// const auto key = std::ranges::find_if(keys, [](const KeyData& k) {
    ///     return k.canSign && k.protection != KeyProtection::Unknown &&
    ///            k.keyInfo.algorithm == LibreSCRS::Certificate::PublicKeyAlgorithm::ECDSA;
    /// });
    /// if (key == keys.end())
    ///     return; // the card has no EC key this plugin signs with
    ///
    /// // The PIN lives in the plugin for this operation and no longer. A
    /// // plugin that does not take the deposit makes the constructor throw
    /// // (depositPin answered false): nothing is signed without it.
    /// std::optional<ScopedPinDeposit> deposit;
    /// try {
    ///     if (key->protection == KeyProtection::Pin)
    ///         deposit.emplace(plugin, session, *key->pin, pinFromUser);
    /// } catch (const std::runtime_error&) {
    ///     return; // not deposited
    /// }
    ///
    /// const SignResult r = plugin.sign(session, key->id, digest, SignMechanism::ECDSA_SHA256);
    /// switch (r.outcome) {
    /// case SignResultOutcome::Ok:
    ///     use(r.signature); // already checked with key->publicKey
    ///     break;
    /// case SignResultOutcome::KeyMismatch:
    ///     // The card answered, but not with a signature of the key that was
    ///     // named. Nothing is returned, and another PIN prompt cannot help:
    ///     // report the card as unusable for this key.
    ///     break;
    /// case SignResultOutcome::PinIncorrect:
    /// case SignResultOutcome::PinBlocked:
    ///     // getPINList says how many tries the PIN *key->pin has left.
    ///     break;
    /// default:
    ///     break; // not signed; PluginError is not a hint to retry
    /// }
    /// @endcode
    ///
    /// @param session Live card session.
    /// @return The keys; empty when the card has none, the plugin does not
    ///         list them, or its implementation threw.
    /// @par Thread-safety
    /// As for the class: safe against calls on other sessions; calls on the
    /// same @p session are serialised by the caller.
    /// @note NVI wrapper. Plugins override @ref doReadKeys instead.
    /// @since 5.0
    [[nodiscard]] std::vector<KeyData> readKeys(LibreSCRS::SmartCard::CardSession& session) const;

    /// @brief Read the state of the one key @p key and of its PIN from the
    ///        card: what a host needs before it asks for that PIN.
    ///
    /// A short cut past @ref readKeys and @ref getPINList, which read every
    /// key and every PIN. No answer is not a verdict on the key: the host
    /// then makes the two listings and goes by them.
    /// @code
    /// if (const auto use = plugin.readKeyUse(session, keyId);
    ///     use && (!use->pin || use->pin->state == PinState::Operational)) {
    ///     // ready: ask for the PIN use->pin names, or for none; say how many
    ///     // tries are left only when use->pin->retriesLeft holds a number
    /// } else {
    ///     const auto keys = plugin.readKeys(session);
    ///     const auto pins = plugin.getPINList(session);
    ///     // decide from the listings
    /// }
    /// @endcode
    ///
    /// @param session Live card session.
    /// @param key     The key, as published in @ref KeyData::id.
    /// @return The key and its PIN; see @ref KeyUse for the fields that hold.
    ///         A value also for a PIN that is blocked or in transport mode.
    ///         Empty, without a question to the card about either, when the
    ///         plugin has no such read for this card, when it has not read the
    ///         keys of @p session yet (@ref readCertificates and @ref readKeys
    ///         do), when the card needs a secure channel and none is open or
    ///         the plugin has not taken up the card under it yet, when @p key
    ///         names no single key or its PIN no single PIN of the card, and
    ///         when its protection is @ref KeyProtection::Unknown. Empty also
    ///         when a read fails, when the card shows a life cycle of the key
    ///         other than active, or the PIN as inactive, and when the
    ///         implementation threw. A key whose object shows no life cycle is
    ///         active.
    /// @par Thread-safety
    /// As for the class: safe against calls on other sessions; calls on the
    /// same @p session are serialised by the caller.
    /// @note NVI wrapper. Plugins override @ref doReadKeyUse instead.
    /// @since 5.0
    [[nodiscard]] std::optional<KeyUse> readKeyUse(LibreSCRS::SmartCard::CardSession& session, const KeyId& key) const;

protected:
    /// @brief Plugin-side implementation of @ref getPINList. Default: empty.
    [[nodiscard]] virtual std::vector<PinStatusEntry> doGetPINList(LibreSCRS::SmartCard::CardSession& /*session*/) const
    {
        return {};
    }

public:
    /// @brief Change the PIN @p pin.
    ///
    /// Callers pass the old and new PIN directly as
    /// @ref LibreSCRS::Secure::String. Collecting them from the user is the
    /// caller's responsibility.
    ///
    /// @param session   Live card session.
    /// @param pin       The PIN to change, as published in
    ///                  @ref PinStatusEntry::id. There is no "default PIN":
    ///                  an id that names no PIN of the card, or more than
    ///                  one, is refused before anything but reading reaches
    ///                  the card.
    /// @param oldPin    Current PIN value; cleansed on @p oldPin destruction.
    /// @param newPin    New PIN value; cleansed on @p newPin destruction.
    /// @return PINResult describing the outcome;
    ///         @ref PINResultOutcome::PluginError when @p pin names no
    ///         single PIN of the card, or when the implementation threw;
    ///         @ref PINResultOutcome::Unsupported when the plugin has no
    ///         change operation, and, from a plugin that reads the state of
    ///         the PIN from the card, when @ref PinStatusEntry::canChange of
    ///         @p pin is @c false on that read -- the card got reads only;
    ///         @ref PINResultOutcome::InvalidPin when a value is empty or
    ///         breaks the length rule of @p pin, with no PIN command sent,
    ///         and when the card refuses @p oldPin (@c retriesLeft is then
    ///         set); @ref PINResultOutcome::Blocked when the card reports
    ///         the PIN blocked. Where the plugin presents @p oldPin in a
    ///         command of its own before the change, a change the card
    ///         refuses after accepting @p oldPin is
    ///         @ref PINResultOutcome::PluginError without @c retriesLeft:
    ///         that answer is no verdict on the PIN. So is, from a plugin
    ///         that reads the state of the PIN from the card, a call for
    ///         which the PIN's own object could not be read whole: no
    ///         value is presented then, and the offer in the PIN list stays.
    /// @par Empty value
    /// A plugin that has this entry point answers an empty @p oldPin or
    /// @p newPin with
    /// @ref PINResultOutcome::InvalidPin, without @c retriesLeft, and sends
    /// no PIN command; what the plugin does before every operation (opening
    /// its channel, binding to the card) may come first. The value is
    /// checked before @p pin is looked up, so this is the answer for an id
    /// that names nothing on the card too. The exception is a card or a
    /// reader that takes the PIN on the device itself: an empty value there
    /// asks for that entry.
    /// @par Thread-safety
    /// As for the class: safe against calls on other sessions; calls on the
    /// same @p session are serialised by the caller.
    /// @note NVI wrapper. Plugins override @ref doChangePIN instead.
    [[nodiscard]] PINResult changePIN(LibreSCRS::SmartCard::CardSession& session, const PinId& pin,
                                      const LibreSCRS::Secure::String& oldPin,
                                      const LibreSCRS::Secure::String& newPin) const;

    /// @brief Unblock the PIN @p pin with the unblocking code @p puk.
    ///
    /// @param session  Live card session.
    /// @param pin      The blocked PIN, as published in @ref PinStatusEntry.
    /// @param puk      The unblocking code that resets @p pin.
    /// @param pukValue Value of the unblocking code; cleansed on destruction.
    /// @param newPin   New value for @p pin; cleansed on destruction. EMPTY
    ///                 means "no new PIN": the card keeps the value @p pin
    ///                 had. Whether a new value is required, forbidden or
    ///                 optional is a property of the card; a request that
    ///                 does not fit is refused before any command is sent.
    /// @return PINResult describing the outcome (@c retriesLeft refers to
    ///         the unblocking code);
    ///         @ref PINResultOutcome::Unsupported when the plugin or the card
    ///         has no unblock operation for @p pin
    ///         (@ref PinStatusEntry::unblockable is @c false, or its
    ///         @ref PinStatusEntry::unblockStyle is
    ///         @ref UnblockStyle::Unknown) -- from a plugin that reads the
    ///         state of the PIN from the card, as that read shows it at the
    ///         time of the call;
    ///         @ref PINResultOutcome::PluginError when @p pin names no single
    ///         PIN of the card, when @p puk is not the PIN that unblocks it
    ///         (@ref PinStatusEntry::unblockedBy), when @p newPin is present
    ///         where the card takes none or absent where the card requires
    ///         one, or when the implementation threw;
    ///         @ref PINResultOutcome::InvalidPin when @p pukValue is empty or
    ///         longer than the card stores, or @p newPin breaks the length
    ///         rule of @p pin, and when the card refuses the unblocking code;
    ///         @ref PINResultOutcome::Blocked when the card reports the
    ///         unblocking code blocked. Every refusal but the card's own
    ///         comes before any command that could spend a try. Where the
    ///         plugin presents the unblocking code in a command of its own
    ///         before the reset, a reset the card refuses after accepting
    ///         the code is @ref PINResultOutcome::PluginError without
    ///         @c retriesLeft: that answer is no verdict on the code. The
    ///         accepted code has all the same spent one of its uses, where
    ///         the card counts them (@ref PinStatusEntry::usesLeft).
    /// @par Empty value
    /// A plugin that has this entry point answers an empty @p pukValue with
    /// @ref PINResultOutcome::InvalidPin, without @c retriesLeft, and sends
    /// no PIN command; what the plugin does before every operation (opening
    /// its channel, binding to the card) may come first. The value is
    /// checked before @p pin is looked up, so this is the answer for an id
    /// that names nothing on the card too. The exception is a card or a
    /// reader that takes the PIN on the device itself: an empty value there
    /// asks for that entry. An empty @p newPin is not an empty value in
    /// this sense: it is the form of the call that sets no new PIN.
    /// @par Thread-safety
    /// As for the class: safe against calls on other sessions; calls on the
    /// same @p session are serialised by the caller.
    /// @note NVI wrapper. Plugins override @ref doUnblockPIN instead.
    /// @since 5.0
    [[nodiscard]] PINResult unblockPIN(LibreSCRS::SmartCard::CardSession& session, const PinId& pin, const PinId& puk,
                                       const LibreSCRS::Secure::String& pukValue,
                                       const LibreSCRS::Secure::String& newPin) const;

protected:
    /// @brief Plugin-side implementation of @ref changePIN.
    /// @note Safe default: reports PIN change as unsupported
    ///       (`outcome == PINResultOutcome::Unsupported`), so a caller that
    ///       reaches the default base implementation can distinguish "plugin
    ///       did not implement changePIN" from a real card-side failure.
    ///       The default does not look at the values, so an empty one is
    ///       @c Unsupported here as well. An override answers an empty value
    ///       with `PINResultOutcome::InvalidPin` (see @ref changePIN), so
    ///       `InvalidPin` without @c retriesLeft can also mean that the
    ///       value was empty and the card was not asked.
    [[nodiscard]] virtual PINResult doChangePIN(LibreSCRS::SmartCard::CardSession& session, const PinId& pin,
                                                const LibreSCRS::Secure::String& oldPin,
                                                const LibreSCRS::Secure::String& newPin) const
    {
        // 4.0 hardening: static_assert sits in the function body, not
        // at namespace scope, so a maintainer who relaxes the parameter to
        // `const std::string&` trips the assertion at the relaxed declaration's
        // own body — not at a sentinel that has no syntactic connection to
        // the changed line.
        static_assert(LibreSCRS::Auth::SecretParameter<decltype(oldPin)>,
                      "doChangePIN oldPin parameter must be Secure::String const&");
        static_assert(LibreSCRS::Auth::SecretParameter<decltype(newPin)>,
                      "doChangePIN newPin parameter must be Secure::String const&");
        (void)session;
        (void)pin;
        (void)oldPin;
        (void)newPin;
        PINResult r;
        r.outcome = PINResultOutcome::Unsupported;
        return r;
    }

public:
    /// @brief Perform on-card signing with the key @p key names.
    ///
    /// Public non-virtual entry point (NVI, *Effective C++* 3e Item 39 —
    /// same rationale as @ref readCard: a public non-virtual interface
    /// dispatching to a protected virtual implementation lets the wrapper
    /// observe @p token and short-circuit before dispatching to
    /// @ref doSign when @ref LibreSCRS::CancelToken::isCancelled() returns true).
    ///
    /// @param session      Live card session.
    /// @param key          Identity of the key that signs: a @ref KeyData::id
    ///                     @ref readKeys reported for @p session. An identity
    ///                     that names no key of the card, or more than one,
    ///                     is refused before a PIN is presented.
    /// @param data         Bytes to sign. Interpretation (raw vs. hash) is
    ///                     defined by @p mechanism. The wrapper does NOT take
    ///                     ownership of @p data and does NOT zero the buffer
    ///                     on early exit; callers are responsible for
    ///                     cleansing the buffer post-call when its contents
    ///                     are sensitive (4.0 hardening).
    /// @param mechanism    Cryptographic mechanism — see @ref SignMechanism.
    /// @param token Cancellation token. Default = no cancellation. Observed at
    ///              the wrapper for pre-dispatch short-circuit.
    /// @return @ref SignResult whose @ref SignResult::ok evaluates to false on
    ///         any failure. A signature that comes back was checked with the
    ///         public key of @p key (@ref KeyData::publicKey) first:
    ///         @ref SignResultOutcome::KeyMismatch when what the card
    ///         returned does not verify with the named key's public key --
    ///         no signature is returned then.
    ///         @ref SignResultOutcome::PluginError when @p key names no
    ///         single key of the card, names a key the plugin does not sign
    ///         with (@ref KeyData::canSign is @c false) or one whose
    ///         protection is @ref KeyProtection::Unknown -- all three before
    ///         a PIN is presented -- and when the implementation threw. The
    ///         wrapper sets @ref SignResultOutcome::Cancelled for the early
    ///         short-circuit case (since 4.0).
    /// @note PIN for the operation: the value deposited for @p session under
    ///       the PIN the key names (@ref depositPin with @ref KeyData::pin) is
    ///       what a plugin that signs presents to the card (VERIFY), and it
    ///       signs in the SAME card transaction, so nothing can come between
    ///       the two. A deposit under any other @ref PinId is not used. A
    ///       host using a key whose @ref KeyData::alwaysAuthenticate is
    ///       @c true MUST use this path -- deposit, call this, then erase the
    ///       deposit (@ref ScopedPinDeposit does both ends): the card is
    ///       never asked to verify the PIN in a separate call, because such a
    ///       key's verified state does not survive between two plugin calls.
    ///       A refused PIN is reported as @ref SignResultOutcome::PinIncorrect,
    ///       or @ref SignResultOutcome::PinBlocked when the card reports the
    ///       PIN blocked. A key of @ref KeyProtection::None runs without a
    ///       VERIFY whatever is deposited.
    /// @note With nothing deposited for the PIN of a @ref KeyProtection::Pin
    ///       key, a plugin is free to refuse or to let the card decide: the
    ///       PKCS#15 plugin answers @ref SignResultOutcome::PluginError and
    ///       presents no PIN; the OpenSC plugin sends the operation to the
    ///       card without a VERIFY unless the key is
    ///       @ref KeyData::alwaysAuthenticate, and the card answers by the
    ///       state the session is in. On a card whose PIN and key state it
    ///       reads from the card's own objects it refuses, as the PKCS#15
    ///       plugin does.
    /// @since 4.0
    /// @note NVI wrapper. Plugins override @ref doSign instead.
    [[nodiscard]] SignResult sign(LibreSCRS::SmartCard::CardSession& session, const KeyId& key,
                                  std::span<const std::uint8_t> data, SignMechanism mechanism,
                                  CancelToken token = {}) const;

    /// @brief RSA decryption or EC key agreement with the on-card key
    ///        @p key names (a @ref KeyData::id @ref readKeys reported).
    ///
    /// Public NVI (mirrors @ref sign): the wrapper observes @p token and
    /// short-circuits to @ref DecipherResultOutcome::Cancelled before
    /// dispatching to @ref doDecipher. What @p ciphertext carries depends on
    /// @p mechanism: for @ref DecipherMechanism::RSA_PKCS1_V15 the RSA block,
    /// whose PKCS#1 v1.5 padding the backend strips from the recovered
    /// plaintext; for @ref DecipherMechanism::ECDH_RAW the other party's
    /// uncompressed public point, and the shared secret Z comes back. The
    /// wrapper does NOT cleanse @p ciphertext (it is not secret), but what
    /// comes back IS -- the caller owns cleansing the returned bytes. An
    /// implementation that throws is reported as
    /// @ref DecipherResultOutcome::PluginError.
    /// A plugin that implements the mechanism refuses, with
    /// @ref DecipherResultOutcome::PluginError and before a PIN is presented,
    /// a @p key that names no single key of the card, a key whose
    /// @ref KeyData::canDecipher (for @ref DecipherMechanism::RSA_PKCS1_V15)
    /// or @ref KeyData::canDerive (for @ref DecipherMechanism::ECDH_RAW) is
    /// @c false, and a key of @ref KeyProtection::Unknown. A plugin that does
    /// not implement it answers @ref DecipherResultOutcome::NotImplemented.
    /// @note PIN for the operation: as for @ref sign. The value deposited for
    ///       @p session under the PIN the key names (@ref depositPin with
    ///       @ref KeyData::pin) is presented to the card (VERIFY) in the SAME
    ///       card transaction as the operation. A host using a key whose
    ///       @ref KeyData::alwaysAuthenticate is @c true MUST use this path
    ///       -- deposit, call this, then erase the deposit: such a key's
    ///       verified state does not survive between two plugin calls. A
    ///       refused PIN is reported as @ref DecipherResultOutcome::PinIncorrect,
    ///       or @ref DecipherResultOutcome::PinBlocked when the card reports
    ///       the PIN blocked.
    /// @since 5.0
    /// @note NVI wrapper. Plugins override @ref doDecipher instead.
    [[nodiscard]] DecipherResult decipher(LibreSCRS::SmartCard::CardSession& session, const KeyId& key,
                                          std::span<const std::uint8_t> ciphertext, DecipherMechanism mechanism,
                                          CancelToken token = {}) const;

protected:
    /// @brief Plugin-side implementation of @ref sign. Operation is treated as
    ///        atomic; the base wrapper handles the pre-dispatch short-circuit.
    ///
    /// What an override owes the host, beyond signing:
    /// - @p key is looked up among the keys the plugin describes
    ///   (@ref doReadKeys). No key, more than one, a key whose
    ///   @ref KeyData::canSign is @c false or whose protection is
    ///   @ref KeyProtection::Unknown is answered with
    ///   @ref SignResultOutcome::PluginError, before a PIN is presented.
    /// - The PIN presented is the one deposited under the key's own
    ///   @ref KeyData::pin (@ref doDepositPin), in the transaction that signs.
    /// - The card's answer is brought to the form @ref SignMechanism states
    ///   -- ECDSA as raw `r || s`, an RSA signature of exactly the modulus
    ///   length, a shorter card reply left-padded with zeros (the same
    ///   integer, RFC 8017 I2OSP) -- and then checked with
    ///   @ref signatureVerifies against the key's @ref KeyData::publicKey.
    ///   What does not verify is @ref SignResultOutcome::KeyMismatch with an
    ///   empty signature; a signature never leaves the plugin unchecked. An
    ///   RSA signature shorter than the modulus is refused by that check and
    ///   by the signing service's own.
    /// @since 4.0
    [[nodiscard]] virtual SignResult doSign(LibreSCRS::SmartCard::CardSession& session, const KeyId& key,
                                            std::span<const std::uint8_t> data, SignMechanism mechanism) const
    {
        (void)session;
        (void)key;
        (void)data;
        (void)mechanism;
        SignResult r;
        r.outcome = SignResultOutcome::NotImplemented;
        return r;
    }

public:
    /// @brief Optional token-info group (PKCS#15 TokenInfo, or equivalent).
    [[nodiscard]] virtual CardFieldGroup readTokenInfo(LibreSCRS::SmartCard::CardSession& /*session*/) const
    {
        return {};
    }

    // -- Session credentials -------------------------------------------------

    /// @brief Store an opaque credential on the session for two-phase auth.
    ///
    /// Keys are plugin-specific (e.g. "mrz_doc_number", "can", "mrz_dob",
    /// "mrz_expiry") — not secret. Values are @ref LibreSCRS::Secure::String
    /// so the plugin's stored copy is cleansed on replacement / clear /
    /// destruction.
    ///
    /// @param session Live card session — used as the per-session key for the
    ///                plugin's internal credential storage.
    /// @param key     Plugin-defined credential identifier (not secret).
    /// @param value   Credential value; cleansed on @p value destruction.
    ///
    /// @note Plugin implementations MUST key credential storage by
    ///       `&session` (or an equivalent per-session identity — see
    ///       @ref LibreSCRS::Plugin::makeSessionKey, built on
    ///       @ref LibreSCRS::SmartCard::CardSession::generation). A
    ///       plugin-scoped map keyed only by the credential
    ///       label would corrupt concurrent multi-session use, since the
    ///       same plugin instance services all reader sessions.
    /// @note If the plugin cannot safely scope credentials per session, it
    ///       SHOULD exclude `CardCapabilities::PinManagement` from its
    ///       @ref capabilities bitfield and leave this method at the
    ///       no-op default.
    /// @note The PIN of a key is not a credential of this method: it is
    ///       deposited with @ref depositPin, under the @ref PinId it belongs
    ///       to. A key this method does not know is ignored.
    /// @note Non-`const` since ABI v6 (4.0). The earlier `const`
    ///       qualifier was cosmetic — plugins held their per-session cache
    ///       in `mutable` members guarded by an internal mutex, which hid
    ///       the mutation from callers. Dropping `const` makes the
    ///       mutation intent explicit; plugins no longer need `mutable`
    ///       storage. The plugin is still expected to make the call
    ///       thread-safe under concurrent use of different sessions.
    virtual void setCredentials(LibreSCRS::SmartCard::CardSession& session, std::string_view key,
                                const LibreSCRS::Secure::String& value)
    {
        // 4.0 hardening: see doChangePIN above for rationale.
        static_assert(LibreSCRS::Auth::SecretParameter<decltype(value)>,
                      "setCredentials value parameter must be Secure::String const&");
        (void)session;
        (void)key;
        (void)value;
    }

    /// @brief Clear any cached credentials for @p session so the next read starts fresh.
    ///
    /// Called when a card is removed or a new card inserted on the same
    /// reader. Non-`const` since ABI v6 (4.0) — see the note on
    /// @ref setCredentials for why.
    virtual void clearCredentials(LibreSCRS::SmartCard::CardSession& /*session*/) noexcept {}

    /// @brief Deposit @p value for the PIN @p pin on @p session, for the
    ///        plugin to present to the card inside a later operation.
    ///
    /// An EMPTY @p value erases the deposit for @p pin and nothing else:
    /// deposits for other PINs and the session's other plugin state stay,
    /// unlike @ref clearCredentials, which forgets the whole session. Nothing
    /// is sent to the card; a @p pin the card does not know is accepted and
    /// simply never used. The value is used only by an operation with a key
    /// whose @ref KeyData::pin equals @p pin (@ref sign, @ref decipher); a
    /// host that holds it for longer than one operation erases it when it is
    /// done, and @ref ScopedPinDeposit does that for one scope.
    ///
    /// Where a plugin keeps the value decides when it can take one. A plugin
    /// that keys its deposits by the session alone takes a value at any time
    /// (the PKCS#15 plugin). A plugin that keeps them in the state it creates
    /// when it recognises the card has nowhere to put a value before
    /// @ref canHandleConnection accepted @p session, and answers @c false
    /// (the OpenSC plugin). A host deposits for the plugin the registry
    /// matched with the card, after the match, and reads @c false as "not
    /// deposited".
    ///
    /// @param session Live card session — the per-session key of the deposit.
    /// @param pin     The PIN the value belongs to.
    /// @param value   PIN value; cleansed on destruction.
    /// @return @c true when the plugin's state after the call is the one
    ///         asked for: the value is held, or (empty @p value) no value is
    ///         held for @p pin. @c false when the plugin does not keep PINs
    ///         or has no state for @p session yet, and was asked to hold a
    ///         value, or when its implementation threw.
    /// @par Thread-safety
    /// As for @ref setCredentials: non-`const`, mutates per-session storage;
    /// safe against calls on other sessions, and calls on the same
    /// @p session are serialised by the caller.
    /// @note NVI wrapper. Plugins override @ref doDepositPin instead.
    /// @since 5.0
    [[nodiscard]] bool depositPin(LibreSCRS::SmartCard::CardSession& session, const PinId& pin,
                                  const LibreSCRS::Secure::String& value);

protected:
    // -- Channel activation --------------------------------------------------

    /// @brief Declare the secure-messaging (or plain) channel this plugin
    ///        needs before reading @p session.
    ///
    /// The @ref readCard NVI wrapper consults this once per read: a profile
    /// that @ref ActivationProfile::requiresActivation drives the wrapper's
    /// channel-acquisition path (@ref seedCredentials, then the channel
    /// itself, with the single BAC fallback the profile allows), keeping the acquired channel alive for
    /// the duration of @ref doReadCard. A plain profile (the default) short-
    /// circuits the wrapper straight to @ref doReadCard with no channel.
    ///
    /// The same profile feeds the @ref preReadAuth derivation, so a plugin
    /// declares its activation requirement in exactly one place.
    ///
    /// @param session Live card session (unused by the default).
    /// @return The activation descriptor; @ref ActivationProfile::plain by
    ///         default (no secure messaging).
    [[nodiscard]] virtual ActivationProfile activationProfile(LibreSCRS::SmartCard::CardSession& /*session*/) const
    {
        return ActivationProfile::plain();
    }

    /// @brief Push any plugin-stored secrets into the session's per-session
    ///        credential cache before channel activation.
    ///
    /// Called by the @ref readCard NVI wrapper immediately before it
    /// acquires the channel, and only when @p profile
    /// @ref ActivationProfile::requiresActivation. Plugins that retain a
    /// secret captured during an earlier prompt (e.g. a CAN entered for a
    /// prior read on the same reader) seed it here so the activation walk
    /// finds it in the cache rather than re-prompting. Default is a no-op for
    /// plugins that carry no retained secrets.
    ///
    /// @par Mutation
    /// May mutate the plugin's per-session store (the same store backing
    /// @ref setCredentials). The method is @c const on the plugin's identity
    /// but is permitted to update session-keyed mutable storage under the
    /// plugin's internal mutex, consistent with the per-session-cache
    /// invariant documented on @ref setCredentials.
    ///
    /// @par Ordering
    /// MUST run before activation so the seeded secrets are visible to
    /// the channel acquisition's cache-or-provider resolution.
    ///
    /// @param session Live card session — the per-session key for any seeded
    ///                credential storage.
    /// @param profile The activation profile about to be driven.
    virtual void seedCredentials(LibreSCRS::SmartCard::CardSession& /*session*/,
                                 const ActivationProfile& /*profile*/) const
    {}

public:
    // -- Pre-read auth --------------------------------------------------------

    /// @brief Describe the pre-read authentication this card requires.
    ///
    /// The base derives this from the plugin's @ref activationProfile: a plain
    /// profile reports @ref Auth::PreReadAuthMethod::None; a PACE profile keyed
    /// on a CAN reports @ref Auth::PreReadAuthMethod::Can; any other
    /// activating profile reports @ref Auth::PreReadAuthMethod::Mrz. Most
    /// plugins therefore declare their requirement once via @ref
    /// activationProfile and leave this method alone.
    ///
    /// @note A plugin that decides its channel requirement at RUNTIME (e.g. a
    ///       generic PKCS#15 plugin that probes the card to tell a plain card
    ///       from a PACE-CAN IAS-ECC SSCD) MAY override this method when the
    ///       static @ref activationProfile derivation would under-report — the
    ///       pkcs15 plugin is the canonical in-tree example, returning Can
    ///       once its probe has established the card needs PACE. Overrides must
    ///       remain consistent with the channel the plugin actually activates.
    ///
    /// @return The unlock method required before data reads.
    ///
    /// Defined out-of-line in @c lib/plugin/src/card_plugin.cpp so the
    /// derivation lives next to the activation machinery it mirrors.
    [[nodiscard]] virtual Auth::PreReadAuthMethod preReadAuth(LibreSCRS::SmartCard::CardSession& session) const;

    // -- Trust anchors (@since 4.0) ------------------------------------------

    /// @brief Inject the unified trust store the plugin should use for any
    ///        operation that needs trust anchors (e.g. card-data signature
    ///        verification on rs-eid).
    ///
    /// Public NVI; plugins implement @ref doSetTrustStore. The first
    /// successful call sets the @c trustStoreInjected single-shot guard;
    /// subsequent calls are silent no-ops. This enforces the
    /// "single-injection, monotonic store" invariant the design relies on
    /// (see "Re-injection" below) without requiring every plugin override
    /// to police it.
    ///
    /// @par Lifecycle
    /// Called once during plugin lifecycle by @ref CardPluginService
    /// immediately after a successful plugin load, before the plugin is
    /// exposed via @ref CardPluginService::plugins or any candidate-lookup
    /// path. The @ref CardPluginService construction is the only injection
    /// point, so plugins can rely on the pointer being either non-null
    /// (registry was given a TrustStore) or never delivered at all (registry
    /// was constructed without one) — never both, and never twice.
    ///
    /// @par Lifetime
    /// The pointer remains valid for the plugin's lifetime; the plugin must
    /// not drop the shared_ptr until destruction.
    ///
    /// @par Re-injection
    /// Hard-disallowed by the @c trustStoreInjected guard. A second call
    /// returns immediately without re-invoking @ref doSetTrustStore — the
    /// original injection wins.
    ///
    /// @par Mutability of the underlying store
    /// @since 4.0. The trust store handed in here is **monotonically growing**. The
    /// host (typically @ref LibreSCRS::Trust::TrustStoreService) may add
    /// trust anchors to the same store *after* injection — eager
    /// Trusted-List fetches complete asynchronously, and lazy fetches can
    /// land at @c sign() time. Plugins MUST NOT cache
    /// @ref LibreSCRS::Trust::TrustStore::enumerableAnchors() at injection
    /// time and assume immutability. Recommended pattern: query the
    /// TrustStore on each verification need (the cost is bounded by the
    /// store's internal shared-mutex). If a future ABI ships a per-store
    /// observer hook, it will be added on the @ref LibreSCRS::Trust::TrustStore
    /// itself (NOT on this method) so plugins can subscribe directly.
    ///
    /// @since 4.0
    /// @note @c noexcept: the wrapper performs only a single atomic flag
    ///       test-and-set plus an unqualified call to @ref doSetTrustStore,
    ///       which is itself contract-bound noexcept. Plugins whose trust-
    ///       store-acquisition logic could legitimately throw must catch
    ///       internally and surface the failure on the next @c readCard /
    ///       @c sign call as a Status::CommunicationError or equivalent.
    /// @see LibreSCRS::Trust::TrustStore::enumerableAnchors
    ///
    /// Body lives in @c lib/plugin/src/card_plugin.cpp so the public
    /// header carries the declaration only and downstream consumers do
    /// not transitively pull <atomic> through the inline definition.
    void setTrustStore(std::shared_ptr<const LibreSCRS::Trust::TrustStore> trustStore) noexcept;

    /// @brief Override point for @ref setTrustStore.
    ///
    /// Plugins that need trust anchors override this to cache the pointer
    /// for use during @ref readCard or other methods. Default is a no-op
    /// for plugins that have no trust-anchor needs.
    ///
    /// Called at most once per plugin instance — the public
    /// @ref setTrustStore wrapper enforces the single-shot contract.
    ///
    /// @note @c noexcept by contract: the wrapper is noexcept and any
    ///       throw across this boundary is a contract violation. Plugins
    ///       whose acquisition logic could throw must catch internally.
    ///
    /// @since 4.0 (NVI seam introduced).
    virtual void doSetTrustStore(std::shared_ptr<const LibreSCRS::Trust::TrustStore> /*trustStore*/) noexcept {}

    /// @brief Tell this plugin where the HOST keeps the country-signing
    ///        (CSCA) certificates it holds, for the passive-authentication
    ///        chain check on a travel document.
    ///
    /// @par Why the path is an argument and not something a plugin looks up
    /// A trust anchor is the whole of what a passive-authentication badge
    /// means. This directory used to be named by an environment variable,
    /// which is set by anything running as the person at the keyboard: a
    /// process in that session could mint a certification authority of its
    /// own, point the variable at it, and have a document it had forged
    /// reported as chaining to a country signing certificate — a green badge
    /// issued on the attacker's say-so. That read was removed and nothing
    /// took its place, so a host that really had imported anchors still got
    /// "no anchor source configured" on every document. This method is what
    /// took its place: the path arrives from the host that loaded the plugin,
    /// through this interface, and from nowhere else. A plugin MUST NOT
    /// consult the environment for it.
    ///
    /// @param dir a directory of certificate files — DER or PEM, in any file
    ///        naming, with no @c c_rehash run needed. An EMPTY path means no
    ///        anchor source, which is what a plugin sees when no host ever
    ///        called this, and is answered as "not configured" rather than as
    ///        a verdict about a document.
    ///
    /// @par Lifecycle
    /// Single-shot, like @ref setTrustStore and for a sharper version of the
    /// same reason: a directory any caller could re-point at any moment would
    /// be the mutable ambient source this replaced, only in-process. The
    /// first call wins; every later call is a silent no-op.
    /// @ref CardPluginService::setCscaAnchorDirectory is how a host ordinarily
    /// makes this call — once, for every plugin it loaded.
    ///
    /// @par What travels, and what does not
    /// The PATH travels; the anchors never do. Their bytes are read at each
    /// verification, so a master list imported long after the host published
    /// the path is picked up by the next document read with no re-injection —
    /// and a set of anchors withdrawn by a later import stops being used for
    /// the same reason.
    ///
    /// @par Thread-safety
    /// Thread-safe. The publication and every concurrent
    /// @ref cscaAnchorDirectory read are serialised internally, because a host
    /// may publish after the registry has been handed out (the Linux agent
    /// does: its configuration is only assembled once the bus object exists).
    ///
    /// @since 5.0
    void setCscaAnchorDirectory(std::filesystem::path dir);

    /// @brief The directory a host published through
    ///        @ref setCscaAnchorDirectory.
    /// @return that directory, or an EMPTY path when no host published one —
    ///         which a plugin must report as "not configured" and never as a
    ///         finding about the document in front of it.
    /// @since 5.0
    [[nodiscard]] std::filesystem::path cscaAnchorDirectory() const;

protected:
    /// @brief Plugin-side implementation of @ref decipher. Treated as atomic;
    ///        the base wrapper handles the pre-dispatch cancel short-circuit.
    ///
    /// @note Appended as a single new vtable slot in 5.0 (ABI-additive,
    ///       introduced under ABI v8) rather than shifting the existing
    ///       slots. Do not relocate it above an existing virtual. Later
    ///       additions (@ref doActivateTransportPin,
    ///       @ref doActivateSigningKey, @ref doReadKeys, @ref doUnblockPIN,
    ///       @ref doDepositPin, @ref doReadKeyUse) appended after it; the
    ///       append anchor for future virtuals sits on @ref doReadKeyUse — the
    ///       true LAST virtual. The v8 -> v9 bump (removal of the superseded
    ///       `getPINTriesLeft` slot, and the readCounters virtual's mid-table
    ///       insertion earlier in this class) does not move any slot in this
    ///       decipher region; nor does v9's turning the PIN and certificate
    ///       entry points into wrappers, which renamed each of their virtuals
    ///       in its slot.
    /// @since 5.0
    [[nodiscard]] virtual DecipherResult doDecipher(LibreSCRS::SmartCard::CardSession& session, const KeyId& key,
                                                    std::span<const std::uint8_t> ciphertext,
                                                    DecipherMechanism mechanism) const
    {
        (void)session;
        (void)key;
        (void)ciphertext;
        (void)mechanism;
        DecipherResult r;
        r.outcome = DecipherResultOutcome::NotImplemented;
        return r;
    }

public:
    // -- Credential lifecycle ------------------------------------------------

    /// @brief Activate a transport-mode PIN: set the holder's value using
    ///        the issuance transport value (card op: CHANGE REFERENCE DATA;
    ///        exact command form is family-specific).
    /// @param session         Live card session.
    /// @param pin             The transport-mode PIN, as published in
    ///                        @ref PinStatusEntry::id.
    /// @param transportValue  Transport PIN value; cleansed on destruction.
    /// @param newPin          Holder's new PIN value; cleansed on destruction.
    /// @return PINResult describing the outcome;
    ///         @ref PINResultOutcome::PluginError when @p pin names no
    ///         single PIN of the card, or when the implementation threw;
    ///         @ref PINResultOutcome::Unsupported when the plugin cannot
    ///         take @p pin out of transport mode
    ///         (@ref PinStatusEntry::activatable is @c false; from a plugin
    ///         that reads the state of the PIN from the card, as that read
    ///         shows it at the time of the call) -- no value is presented;
    ///         @ref PINResultOutcome::InvalidPin when a value is empty, when
    ///         @p transportValue is longer than the card stores or
    ///         @p newPin breaks the length rule of @p pin, with no PIN
    ///         command sent, and when the card refuses @p transportValue
    ///         (@c retriesLeft is then set);
    ///         @ref PINResultOutcome::Blocked when the card reports the PIN
    ///         blocked. Where the plugin presents @p transportValue in a
    ///         command of its own before the change, a change the card
    ///         refuses after accepting it is
    ///         @ref PINResultOutcome::PluginError without @c retriesLeft:
    ///         that answer is no verdict on the PIN. So is, from a plugin
    ///         that reads the state of the PIN from the card, a call for
    ///         which the PIN's own object could not be read whole: no
    ///         value is presented then, and the offer in the PIN list stays.
    /// @par Empty value
    /// A plugin that has this entry point answers an empty
    /// @p transportValue or @p newPin with
    /// @ref PINResultOutcome::InvalidPin, without @c retriesLeft, and sends
    /// no PIN command; what the plugin does before every operation (opening
    /// its channel, binding to the card) may come first. The value is
    /// checked before @p pin is looked up, so this is the answer for an id
    /// that names nothing on the card too. The exception is a card or a
    /// reader that takes the PIN on the device itself: an empty value there
    /// asks for that entry.
    /// @par Thread-safety
    /// As for the class: safe against calls on other sessions; calls on the
    /// same @p session are serialised by the caller.
    /// @note NVI wrapper. Plugins override @ref doActivateTransportPin instead.
    /// @since 5.0
    [[nodiscard]] PINResult activateTransportPin(LibreSCRS::SmartCard::CardSession& session, const PinId& pin,
                                                 const LibreSCRS::Secure::String& transportValue,
                                                 const LibreSCRS::Secure::String& newPin) const;

    /// @brief Activate the (deactivated) signing key @p key: VERIFY the PIN
    ///        that protects it and perform the key ACTIVATE, self-contained
    ///        within one locked session/transaction (PIN-ALWAYS lock
    ///        discipline). On success the plugin clears any security state
    ///        it established before returning.
    /// @param session  Live card session.
    /// @param key      The key to activate, as published in @ref KeyData::id.
    /// @param signPin  Value of the PIN that protects @p key
    ///                 (@ref KeyData::pin); cleansed on destruction.
    /// @return `Ok` on success: from a plugin that reads the state of the
    ///         key from the card, the key was read after the command and is
    ///         active; `Unsupported` when the plugin cannot
    ///         activate @p key (@ref KeyData::activatable is false), or
    ///         knows no activation command for the card's family, and, from
    ///         a plugin that reads the state of the key's PIN from the card,
    ///         when that PIN is not in @ref PinState::Operational — the PIN
    ///         is then not presented; `InvalidPin`/`Blocked` when the
    ///         VERIFY step fails (retriesLeft refers to the key's PIN), and
    ///         `InvalidPin` without a VERIFY when @p signPin is empty or
    ///         breaks the length rule of that PIN;
    ///         `KeyActivationFailed` when VERIFY succeeded but ACTIVATE
    ///         failed, which includes a command the card accepted after
    ///         which the key was not read back as active (it carries no
    ///         retriesLeft: that answer is no verdict on the PIN);
    ///         `PluginError` when @p key names no single key of the card,
    ///         when the key is not protected by a PIN the plugin can name
    ///         (@ref KeyData::protection is not @ref KeyProtection::Pin), or
    ///         when the implementation threw.
    /// @par Empty value
    /// A plugin that has this entry point answers an empty @p signPin with
    /// @ref PINResultOutcome::InvalidPin, without @c retriesLeft, and sends
    /// no PIN command; what the plugin does before every operation (opening
    /// its channel, binding to the card) may come first. The value is
    /// checked before @p key is looked up, so this is the answer for an id
    /// that names nothing on the card too. The exception is a card or a
    /// reader that takes the PIN on the device itself: an empty value there
    /// asks for that entry.
    /// @par Thread-safety
    /// As for the class: safe against calls on other sessions; calls on the
    /// same @p session are serialised by the caller.
    /// @note NVI wrapper. Plugins override @ref doActivateSigningKey instead.
    /// @since 5.0
    [[nodiscard]] PINResult activateSigningKey(LibreSCRS::SmartCard::CardSession& session, const KeyId& key,
                                               const LibreSCRS::Secure::String& signPin) const;

protected:
    /// @brief Plugin-side implementation of @ref activateTransportPin.
    /// @note Safe default: `PINResultOutcome::Unsupported` (base not overridden).
    /// @since 5.0
    [[nodiscard]] virtual PINResult doActivateTransportPin(LibreSCRS::SmartCard::CardSession& session, const PinId& pin,
                                                           const LibreSCRS::Secure::String& transportValue,
                                                           const LibreSCRS::Secure::String& newPin) const
    {
        static_assert(LibreSCRS::Auth::SecretParameter<decltype(transportValue)>,
                      "doActivateTransportPin transportValue parameter must be Secure::String const&");
        static_assert(LibreSCRS::Auth::SecretParameter<decltype(newPin)>,
                      "doActivateTransportPin newPin parameter must be Secure::String const&");
        (void)session;
        (void)pin;
        (void)transportValue;
        (void)newPin;
        PINResult r;
        r.outcome = PINResultOutcome::Unsupported;
        return r;
    }

    /// @brief Plugin-side implementation of @ref activateSigningKey.
    /// @note Safe default: `PINResultOutcome::Unsupported`.
    /// @since 5.0
    [[nodiscard]] virtual PINResult doActivateSigningKey(LibreSCRS::SmartCard::CardSession& session, const KeyId& key,
                                                         const LibreSCRS::Secure::String& signPin) const
    {
        static_assert(LibreSCRS::Auth::SecretParameter<decltype(signPin)>,
                      "doActivateSigningKey signPin parameter must be Secure::String const&");
        (void)session;
        (void)key;
        (void)signPin;
        PINResult r;
        r.outcome = PINResultOutcome::Unsupported;
        return r;
    }

    /// @brief Plugin-side implementation of @ref readKeys. Default: empty.
    ///
    /// An override returns one @ref KeyData per key it can name: the identity
    /// and public key from @ref CanonicalPublicKey, the PIN from the key's
    /// own record (@ref KeyData::pin, the same @ref PinId
    /// @ref doGetPINList publishes for that PIN), and capability flags that
    /// are @c true only for what the plugin will actually run -- they are
    /// enforced by @ref doSign and @ref doDecipher, not advisory. The
    /// certificates @ref doReadCertificates returns pair with these keys by
    /// public key (@ref Pairing).
    /// @note First of the four slots v9 appends for key and PIN identity;
    ///       @ref doUnblockPIN, @ref doDepositPin and @ref doReadKeyUse
    ///       follow it.
    /// @since 5.0
    [[nodiscard]] virtual std::vector<KeyData> doReadKeys(LibreSCRS::SmartCard::CardSession& /*session*/) const
    {
        return {};
    }

    /// @brief Plugin-side implementation of @ref unblockPIN.
    /// @note Safe default: `PINResultOutcome::Unsupported`.
    /// @since 5.0
    [[nodiscard]] virtual PINResult doUnblockPIN(LibreSCRS::SmartCard::CardSession& session, const PinId& pin,
                                                 const PinId& puk, const LibreSCRS::Secure::String& pukValue,
                                                 const LibreSCRS::Secure::String& newPin) const
    {
        static_assert(LibreSCRS::Auth::SecretParameter<decltype(pukValue)>,
                      "doUnblockPIN pukValue parameter must be Secure::String const&");
        static_assert(LibreSCRS::Auth::SecretParameter<decltype(newPin)>,
                      "doUnblockPIN newPin parameter must be Secure::String const&");
        (void)session;
        (void)pin;
        (void)puk;
        (void)pukValue;
        (void)newPin;
        PINResult r;
        r.outcome = PINResultOutcome::Unsupported;
        return r;
    }

    /// @brief Plugin-side implementation of @ref depositPin.
    /// @note Safe default: a plugin that keeps no PIN has nothing to erase
    ///       and cannot take one, so only an empty @p value is honoured.
    /// @since 5.0
    [[nodiscard]] virtual bool doDepositPin(LibreSCRS::SmartCard::CardSession& session, const PinId& pin,
                                            const LibreSCRS::Secure::String& value)
    {
        static_assert(LibreSCRS::Auth::SecretParameter<decltype(value)>,
                      "doDepositPin value parameter must be Secure::String const&");
        (void)session;
        (void)pin;
        return value.empty();
    }

    /// @brief Plugin-side implementation of @ref readKeyUse. Default: no
    ///        answer, with nothing sent to the card.
    ///
    /// Override it only where the state is read from the card, and answer
    /// from this call's reads alone: an answer built from anything the plugin
    /// already held would hide a PIN another application has just blocked.
    /// @note Declared as the LAST virtual in the class: future virtuals
    ///       must be appended AFTER this one so every existing vtable
    ///       slot keeps its position (ABI-additive evolution).
    /// @since 5.0
    [[nodiscard]] virtual std::optional<KeyUse> doReadKeyUse(LibreSCRS::SmartCard::CardSession& /*session*/,
                                                             const KeyId& /*key*/) const
    {
        return std::nullopt;
    }

protected:
    /// @brief Derived classes call this in their ctor to publish identity.
    ///
    /// The accessors (@ref pluginId, @ref probePriority) read back what was
    /// set here. Cannot be overridden; this is the only way to populate the
    /// identity fields.
    void setIdentity(std::string newId, int newPriority) noexcept
    {
        pluginIdValue = std::move(newId);
        probePriorityValue = newPriority;
    }

private:
    // Test seam: the internal accessor reaches the protected @ref
    // activationProfile so in-tree (LIBRESCRS_INTERNAL_BUILD) tests can pin
    // the profile verdict without the base class exposing it to SDK
    // consumers. Defined in the non-installed internal header noted at its
    // forward declaration above.
    friend struct detail::CardPluginActivationAccessor;

    // Project convention: no trailing underscores on member
    // variables. The `*Value` suffix mirrors the convention already
    // established for `purposeValue` / `fieldList` in
    // AuthRequirement.h, and addresses the ergonomic concern that a
    // derived plugin author writing `std::string id;` would otherwise
    // get two `id` members with no diagnostic. The public accessors
    // (@ref pluginId, @ref probePriority) are unchanged.
    std::string pluginIdValue;
    int probePriorityValue = 0;

    /// Single-shot guard for @ref setTrustStore. test_and_set returns true
    /// iff a previous call has already injected; the wrapper short-circuits
    /// in that case. atomic_flag is the lightest-weight C++ primitive that
    /// gives lock-free single-shot semantics (no atomic<bool> CAS loop).
    /// Default-initialised to the clear state per C++20 §31.7
    /// [atomics.flag]/4 — `ATOMIC_FLAG_INIT` removed: deprecated in C++20,
    /// removed in C++26.
    std::atomic_flag trustStoreInjectedFlag;

    /// Guards the two members below. A mutex rather than the atomic_flag
    /// pattern above because what is published here is a
    /// std::filesystem::path and not a word: a flag can make the INJECTION
    /// single-shot, but it cannot make a concurrent READ of the path
    /// race-free, and publication is not confined to registry construction —
    /// a host whose configuration is only assembled later publishes after the
    /// plugin set has been handed out.
    mutable std::mutex cscaAnchorDirectoryMtx;
    std::filesystem::path cscaAnchorDirectoryValue;
    /// Single-shot guard for @ref setCscaAnchorDirectory; see its "Lifecycle".
    bool cscaAnchorDirectoryPublished = false;
};

// 4.0 compile-time audit: every credential-bearing parameter on
// @ref CardPlugin's virtuals is @c Secure::String const&.
//
// One namespace-scope assertion pins the concept itself: "the canonical
// `const Secure::String&` reference satisfies the SecretParameter
// concept". The per-virtual assertions live INSIDE each function body
// (4.0 hardening) — that way a maintainer who relaxes a parameter
// to `const std::string&` trips the assertion at the relaxed declaration's
// own body, not at a sentinel that has no syntactic connection to the
// changed line.
//
// Per Stroustrup, *A Tour of C++* 3e §8.2: concepts replace SFINAE for
// template constraints; static_assert in the function body gives the same
// machine-check guarantee for the concrete API.

static_assert(LibreSCRS::Auth::SecretParameter<decltype(std::declval<const Secure::String&>())>,
              "SecretParameter concept must accept const Secure::String& (canonical credential reference)");

// Every plugin .so must export THREE functions with C linkage:
//   extern "C" LibreSCRS::Plugin::CardPlugin* create_card_plugin() noexcept;
//   extern "C" void destroy_card_plugin(LibreSCRS::Plugin::CardPlugin*) noexcept;
//   extern "C" uint32_t card_plugin_abi_version() noexcept;
//
// The create_card_plugin() return value is a raw pointer to heap-allocated
// storage. Ownership transfers to the caller (the plugin registry wraps it
// in std::shared_ptr<CardPlugin> with a deleter that forwards to
// destroy_card_plugin). Returning a raw pointer — not unique_ptr — keeps the
// entry point compatible with extern "C" linkage. Plugins should
// `return new MyPlugin();` inside the factory.
//
// destroy_card_plugin() MUST destroy the instance inside the plugin's own
// translation unit (typically `delete plugin;`). This pairs the allocator
// with the deleter: when the host application and the plugin are built
// against different C++ standard-library copies, crossing the .so boundary
// with raw `delete` would reach the host's allocator for storage produced
// by the plugin's allocator. Letting the plugin own both construction AND
// destruction eliminates that class of crash. The symbol is noexcept — a
// throwing destructor at unload time would abort the host.
//
// 4.0 ABI v6 requirement: Plugin loaders MUST reject a shared object that does
// not export destroy_card_plugin() as well as the create/version pair.
// See LibreSCRS/Plugin/CardPluginService.h (LoadOutcome::Status).
//
// Convenience: LibreSCRS/Plugin/PluginExport.h provides the
// LIBRESCRS_DECLARE_CARD_PLUGIN(Type, Version) macro that emits all three
// exports (with a compile-time ABI check via static_assert) in one line.
//
// ABI constraint: Plugins MUST be built with the same compiler and C++ standard
// library (libstdc++/libc++) as the host application. The ABI version check
// (kCardPluginAbiVersion) catches interface changes but cannot detect
// compiler or standard library mismatches.
//
// Plugin methods are const with respect to plugin identity and configuration.
// Session state (mutable) may be cached across calls for performance.
// Callers should batch related operations when possible.

} // namespace LibreSCRS::Plugin
