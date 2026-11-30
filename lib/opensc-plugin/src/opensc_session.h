// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware (opensc-plugin)."
#endif

#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/ReadResult.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SecureChannel/ChannelErrors.h>
#include <LibreSCRS_internal/Crypto/CleanseGuard.h>

#include <libopensc/opensc.h>
#include <libopensc/pkcs15.h>

#include "opensc_reader_bridge.h"
#include "opensc_user_consent.h"
#include "pin_family_quirks.h" // FamilyId
#include "sign_mechanism_rules.h"

namespace LibreSCRS::SmartCard {
class CardSession;
}

namespace LibreSCRS::SecureChannel {
class ISecureChannel;
}

namespace LibreSCRS::SmartCard::Internal {
struct APDUCommand;
struct APDUResponse;
} // namespace LibreSCRS::SmartCard::Internal

namespace LibreSCRS::OpenSc {

/// The OpenSC context of one plugin instance, shared by every session the
/// plugin claims and released when the plugin is destroyed. It is created the
/// way OpenSC's own PKCS#11 module creates its shared context, with a thread
/// context, because every lock inside libopensc is a no-op without one and
/// each reader's worker uses this context from its own thread.
///
/// A session holds a Lease for as long as it can touch the context. A lease
/// still held when the plugin is destroyed is a programming error (a session
/// that outlived its plugin): the destructor stops the process rather than
/// leave that session to use freed memory. The one known way there is an
/// operation the host abandoned while stuck in a transmit, which still holds
/// its session when the process shuts down; that process is exiting anyway.
class PluginContext
{
public:
    PluginContext() = default;
    ~PluginContext() noexcept;

    PluginContext(const PluginContext&) = delete;
    PluginContext& operator=(const PluginContext&) = delete;
    PluginContext(PluginContext&&) = delete;
    PluginContext& operator=(PluginContext&&) = delete;

    /// A session's claim on the context; moving it transfers the claim.
    class Lease
    {
    public:
        Lease() noexcept = default;
        ~Lease() noexcept
        {
            reset();
        }
        Lease(Lease&& other) noexcept;
        Lease& operator=(Lease&& other) noexcept;
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;

        /// The leased context; nullptr for an empty lease.
        [[nodiscard]] sc_context_t* get() const noexcept;
        void reset() noexcept;

    private:
        friend class PluginContext;
        explicit Lease(PluginContext& owner) noexcept;
        PluginContext* owner = nullptr;
    };

    /// The context, created on the first call and kept until destruction;
    /// nullptr when OpenSC cannot create one (the next call tries again).
    [[nodiscard]] sc_context_t* context();

    /// A claim on the context for one session. Call after context() succeeded.
    [[nodiscard]] Lease lease() noexcept;

private:
    std::mutex createMtx; // guards creation only; never held across card I/O
    sc_context_t* ctx = nullptr;
    std::atomic<std::size_t> leases{0};
};

/// Per-session OpenSC binding state. Held in the plugin's session map as
/// @c std::shared_ptr<OpenSCSession>: an operation pins the pointer under the
/// plugin's map mutex and releases that mutex BEFORE any I/O or activation, so
/// a concurrent probe/clearCredentials erase only removes the map entry — the
/// LAST shared_ptr owner (possibly the in-flight operation) runs the teardown.
///
/// Non-copyable and non-movable: after @c sc_connect_card the libopensc card
/// holds @c card->reader = &bridge->reader, and the per-session @ref opMutex
/// must never change address while an operation may be blocked on it.
struct OpenSCSession
{
    OpenSCSession() = default;
    ~OpenSCSession() noexcept
    {
        release();
    }

    OpenSCSession(const OpenSCSession&) = delete;
    OpenSCSession& operator=(const OpenSCSession&) = delete;
    OpenSCSession(OpenSCSession&&) = delete;
    OpenSCSession& operator=(OpenSCSession&&) = delete;

    /// The plugin's shared context. Never owned here: the plugin creates it
    /// once and releases it when it is destroyed.
    PluginContext::Lease context;
    sc_card_t* card = nullptr;
    sc_pkcs15_card_t* p15card = nullptr;
    std::string readerName;
    bool hasPKI = false;

    /// True when the probe deferred the bind behind a PACE gate: every
    /// operation then activates a secure channel through CardSession first
    /// and binds (once) UNDER the active holder.
    bool requiresPace = false;

    /// True while @ref card / @ref p15card are live. The raw (CardEdge) path
    /// binds at probe time; the deferred-PACE path binds inside
    /// @ref runUnderChannel.
    bool bound = false;

    /// Serialises libopensc calls against THIS session. Non-recursive by
    /// design: a credential-provider callback must never synchronously invoke
    /// another plugin operation on the same session (see the debug assert in
    /// @ref runUnderChannel).
    std::mutex opMutex;

    /// The PIN a host deposited with CardPlugin::setCredentials("pin") for the
    /// next key operation on this session. Presented to the card inside that
    /// operation's own card transaction (verifyThenRun), never in a separate
    /// call. Empty when none is deposited.
    /// @guarded_by opMutex
    LibreSCRS::Secure::String operationPin;

    /// Single-session bridge: owns the librescrs-bridge sc_reader + its
    /// private data at a stable heap address. Holds no connection of its
    /// own — each probe and operation binds the card session it was given
    /// (raw branch), or a live secure channel (tunnel branch), for its
    /// duration only.
    std::unique_ptr<LibreSCRS::OpenSc::Bridge::OpenScBridge> bridge;

    /// Partial teardown: tears down ONLY @ref p15card (unbind) and @ref card
    /// (disconnect through the bridge — zero PC/SC calls); @ref context and
    /// @ref bridge SURVIVE, so the next operation re-activates and re-binds
    /// over the same context.
    void resetCardState() noexcept;

private:
    /// Full teardown (destructor): partial teardown, then the bridge, then the
    /// lease on the plugin's context.
    void release() noexcept;
};

/// How many OpenSC contexts this plugin code has created and released in the
/// process. Only the tests read it: they hold a plugin to one context for its
/// whole lifetime, which no answer of the plugin's public surface reveals.
struct ContextCounts
{
    std::size_t created = 0;
    std::size_t released = 0;
};
[[nodiscard]] ContextCounts contextCountsForTest() noexcept;

/// Walk @c ctx->card_drivers for a driver whose @c short_name equals
/// @p shortName. Deferred-PACE claims are gated on the srbeid2 driver being
/// present — otherwise the claim would consume a CAN prompt only for the
/// bind to fail without a driver.
[[nodiscard]] bool driverPresent(const sc_context_t* ctx, std::string_view shortName) noexcept;

/// Resolve the on-card key object addressed by @p keyReference among the
/// enumerated PRKEY objects, restricted to @p keyType (the PKCS#15 object
/// type matching the requested mechanism family — e.g.
/// @c SC_PKCS15_TYPE_PRKEY_RSA for RSA_PKCS, @c SC_PKCS15_TYPE_PRKEY_EC for
/// the ECDSA mechanisms). Key references are only unique WITHIN a key
/// family on some cards, so an unfiltered reference lookup could address an
/// RSA key with an ECDSA request (or vice versa) when the references
/// collide.
[[nodiscard]] sc_pkcs15_object_t* selectKeyByReferenceAndType(sc_pkcs15_object_t* const* keyObjs, int keyCount,
                                                              std::uint16_t keyReference,
                                                              unsigned int keyType) noexcept;

/// ECDSA signature buffer length for a key over a @p fieldLengthBits-bit
/// field: EXACTLY 2*ceil(field/8) bytes (96 for P-384). Drivers write a
/// fixed-width r||s into the WHOLE buffer, r and s right-aligned in its
/// halves (converted from the card's DER, or as the card returned it), so the
/// buffer must never be sized
/// from an RSA idiom (modulus_length/8) nor resized from the driver's
/// return count — the output is the canonical fixed-width r||s.
[[nodiscard]] std::size_t ecdsaSignatureLength(std::size_t fieldLengthBits) noexcept;

/// Bytes of one EC field element: ceil(fieldLengthBits / 8). OpenSC spells it
/// BYTES4BITS, in a header it does not install.
[[nodiscard]] constexpr std::size_t ecFieldBytes(std::size_t fieldLengthBits) noexcept
{
    return (fieldLengthBits + 7) / 8;
}

/// The algorithm flags the card's driver advertises for an EC key over a
/// @p fieldLengthBits-bit field -- the entry sc_pkcs15_derive and
/// sc_pkcs15_compute_signature will use (sc_card_find_ec_alg). 0 without a
/// card, a field length, or such an entry.
[[nodiscard]] unsigned long ecAlgorithmFlags(sc_card_t* card, std::size_t fieldLengthBits) noexcept;

/// The plugin performs ECDH with @p key: an EC key whose usage includes
/// DERIVE, whose field length is known (without it there is no buffer size
/// and no peer-point width), on a card whose driver offers raw ECDH for that
/// field (@p cardEcFlags, from ecAlgorithmFlags, includes
/// SC_ALGORITHM_ECDH_CDH_RAW; without it sc_pkcs15_derive answers
/// NOT_SUPPORTED -- after the PIN). What CertificateData::canDerive reports.
[[nodiscard]] bool canDeriveWith(const sc_pkcs15_object_t& key, unsigned long cardEcFlags) noexcept;

/// The algorithm flags the card's driver advertises for an RSA key with a
/// @p modulusBits-bit modulus -- the entry sc_pkcs15_compute_signature will
/// use (sc_card_find_rsa_alg). 0 without a card, a modulus length, or such an
/// entry.
[[nodiscard]] unsigned long rsaAlgorithmFlags(sc_card_t* card, std::size_t modulusBits) noexcept;

/// The plugin signs RSASSA-PSS with @p key: an RSA key the card lets sign,
/// with a known modulus, on a card whose driver offers the raw RSA operation
/// for that size and no PSS padding of its own (@p cardRsaFlags, from
/// rsaAlgorithmFlags). OpenSC then builds the whole PSS block on the host,
/// with a salt as long as the hash, and the card only exponentiates. Without
/// raw RSA sc_pkcs15_compute_signature answers NOT_SUPPORTED -- after the
/// PIN; a driver that pads PSS itself is handed the digest and picks the salt.
/// What CertificateData::canSignPss reports.
[[nodiscard]] bool canSignPssWith(const sc_pkcs15_object_t& key, unsigned long cardRsaFlags) noexcept;

/// What sc_pkcs15_compute_signature is told for RSASSA-PSS over a digest of
/// @p hash: PSS padding, that hash, and MGF1 over the same hash. With no
/// mechanism parameters beside them OpenSC takes a salt as long as the hash.
/// 0 for SHA-1, which no RSASSA-PSS mechanism here names.
[[nodiscard]] constexpr unsigned long rsaPssFlags(LibreSCRS::Internal::Crypto::DigestInfoHash hash) noexcept
{
    using LibreSCRS::Internal::Crypto::DigestInfoHash;
    switch (hash) {
    case DigestInfoHash::Sha256:
        return SC_ALGORITHM_RSA_PAD_PSS | SC_ALGORITHM_RSA_HASH_SHA256 | SC_ALGORITHM_MGF1_SHA256;
    case DigestInfoHash::Sha384:
        return SC_ALGORITHM_RSA_PAD_PSS | SC_ALGORITHM_RSA_HASH_SHA384 | SC_ALGORITHM_MGF1_SHA384;
    case DigestInfoHash::Sha512:
        return SC_ALGORITHM_RSA_PAD_PSS | SC_ALGORITHM_RSA_HASH_SHA512 | SC_ALGORITHM_MGF1_SHA512;
    case DigestInfoHash::Sha1:
        return 0;
    }
    return 0;
}

/// The peer point ECDH_RAW accepts: uncompressed 04 || X || Y, exactly
/// 1 + 2 * ecFieldBytes(fieldLengthBits) bytes. Refuses compressed points
/// (02/03), the point at infinity (00) and a DER-wrapped point (it opens with
/// 04 too, so the length decides). Whether the point is on the curve is the
/// caller's check: OpenSC's field length does not name the curve.
[[nodiscard]] bool isUncompressedPeerPoint(std::span<const std::uint8_t> point, std::size_t fieldLengthBits) noexcept;

/// sc_pkcs15_bind with OpenSC's own PIN cache switched off. OpenSC keeps
/// every PIN a successful sc_pkcs15_verify_pin presented and replays it when
/// the card later wants it again; a PIN given to this plugin -- deposited for
/// one operation, or passed to changePIN -- is used for that call only and
/// must not outlive it inside OpenSC.
/// @return The sc_pkcs15_bind result.
[[nodiscard]] int bindWithoutPinCache(sc_card_t* card, sc_pkcs15_card_t** p15card) noexcept;

/// Makes the CardEdge (srbeid) signature key -- RSA, usage NONREPUDIATION -- ask
/// for its PIN on every use. The vendored emulator leaves user_consent unset
/// there, unlike the emulators of other national ID cards. The usage is the only
/// test: a signing key in an unexpected file still asks. Remove once the pinned
/// OpenSC sets the flag itself.
void supplementSrbeidSigningConsent(sc_pkcs15_card_t& p15card) noexcept;

/// The order every key operation keeps inside runUnderChannel: VERIFY the
/// deposited per-operation @p pin, then @p operation -- in ONE card
/// transaction, because runUnderChannel holds it across the whole callback.
/// A key that wants its PIN per operation (PIV 9C) loses the verified state
/// to any command between the two; the transaction keeps other processes
/// out, and the caller's card lock (sc_lock) keeps OpenSC's driver out.
/// @param pin          Deposited PIN; empty = nothing to present.
/// @param perOperation  The key wants its PIN for every operation (see
///                      requiresPerOperationAuth). Without a deposited PIN such
///                      a key's operation does not run: nothing reaches the
///                      card. Any other key runs as it always has.
/// @param verify        Presents the PIN; returns an OpenSC code (SC_SUCCESS = verified).
/// @param operation     The card operation; runs only after a successful VERIFY.
/// @return SC_SUCCESS when the operation ran; SC_ERROR_SECURITY_STATUS_NOT_SATISFIED
///         when a per-operation key had no PIN; otherwise the code @p verify
///         returned. In both failure cases the operation did not run.
template <typename Verify, typename Operation>
[[nodiscard]] int verifyThenRun(const LibreSCRS::Secure::String& pin, bool perOperation, Verify&& verify,
                                Operation&& operation)
{
    if (!pin.empty()) {
        const int rc = verify(pin);
        if (rc != SC_SUCCESS)
            return rc;
    } else if (perOperation) {
        return SC_ERROR_SECURITY_STATUS_NOT_SATISFIED;
    }
    operation();
    return SC_SUCCESS;
}

/// A key operation that did not run because of its PIN: the card's answer to
/// VERIFY of the deposited PIN (OpenSC's, when the card could not be locked
/// for it), or SC_ERROR_SECURITY_STATUS_NOT_SATISFIED when a per-operation key
/// had none.
struct RefusedPin
{
    int rc = SC_SUCCESS;
};

/// Present the PIN deposited on @p session to the PIN object guarding
/// @p key, then run @p operation -- both inside the caller's
/// runUnderChannel callback, so in one card transaction. With no PIN
/// deposited, @p operation runs unchanged for an ordinary key and not at all
/// for a key the card wants the PIN for per operation. A key no PIN guards
/// (an empty auth_id: the PIV Card Authentication key, 9E; a PrKDF entry
/// without an authId) runs without a VERIFY whether or not a PIN is
/// deposited -- there is no PIN object to present it to, and OpenSC's own
/// C_Sign presents none. The deposit stays where the host put it, for its
/// next operation with a guarded key.
///
/// OpenSC's card lock is held from before the VERIFY until @p operation
/// returns. Every libopensc call takes that lock for itself and drops it, and
/// a driver may send a command of its own each time the lock is first
/// obtained -- the PIV driver re-reads its Discovery Object there, held
/// transaction or not. Between sc_pkcs15_verify_pin and the operation that
/// read costs a key the card wants the PIN for immediately before every use
/// (PIV 9C) its verified state, and the operation answers 6982. Under a lock
/// already held the hook does not run, so nothing separates the two.
/// @return std::nullopt when @p operation ran; otherwise why it did not.
template <typename Operation>
[[nodiscard]] std::optional<RefusedPin> verifyDepositedPinThenRun(OpenSCSession& session, const sc_pkcs15_object_t& key,
                                                                  Operation&& operation)
{
    if (key.auth_id.len == 0 && !requiresPerOperationAuth(key)) {
        // No PIN object guards this key: a lookup by its empty auth_id finds
        // none, so a VERIFY here could only refuse an operation the card
        // runs without one.
        operation();
        return std::nullopt;
    }
    sc_pkcs15_object_t* pinObject = nullptr;
    auto verify = [&](const LibreSCRS::Secure::String& pin) {
        if (sc_pkcs15_find_pin_by_auth_id(session.p15card, &key.auth_id, &pinObject) != SC_SUCCESS ||
            pinObject == nullptr)
            return SC_ERROR_OBJECT_NOT_FOUND;
        const auto view = pin.view();
        return sc_pkcs15_verify_pin(session.p15card, pinObject, reinterpret_cast<const unsigned char*>(view.data()),
                                    view.size());
    };
    // The card whose OpenSC lock (sc_lock) is held until this goes away.
    std::unique_ptr<sc_card_t, decltype(&sc_unlock)> held(nullptr, &sc_unlock);
    if (!session.operationPin.empty() && session.p15card != nullptr && session.p15card->card != nullptr) {
        // sc_pkcs15_verify_pin would meet the same failure on its own lock.
        if (const int locked = sc_lock(session.p15card->card); locked != SC_SUCCESS)
            return RefusedPin{locked};
        held.reset(session.p15card->card);
    }
    const int rc = verifyThenRun(session.operationPin, requiresPerOperationAuth(key), verify, operation);
    if (rc == SC_SUCCESS)
        return std::nullopt;
    return RefusedPin{rc};
}

/// ECDH (DecipherMechanism::ECDH_RAW) with @p key, inside the caller's
/// runUnderChannel callback. What can be refused is refused before the card
/// sees a byte and before the PIN is presented -- a key canDeriveWith rejects
/// (no derive bit, no field length, no raw ECDH in @p cardEcFlags), a peer
/// point that is not uncompressed at the key's width -- because a PIN try
/// spent on an operation that cannot run is lost, and under PACE secure
/// messaging a plain error answer ends the session. Then the deposited PIN
/// and @p derive run in one transaction (verifyDepositedPinThenRun).
/// @p derive gets OpenSC's own C_DeriveKey flag, SC_ALGORITHM_ECDH_CDH_RAW,
/// and a buffer of exactly ecFieldBytes(field_length): a smaller one turns
/// sc_pkcs15_derive into a size query that answers 0 without asking the card.
/// Only a positive return with a full-width secret is a result; a 0 (size
/// query, or a key the card keeps on board) is not. The local buffer is
/// cleansed on every way out, a throw included.
/// @return As verifyDepositedPinThenRun. @p result is Ok only with Z in it.
template <typename Derive>
[[nodiscard]] std::optional<RefusedPin>
deriveEcdhBound(OpenSCSession& session, const sc_pkcs15_object_t& key, unsigned long cardEcFlags,
                std::span<const std::uint8_t> peerPoint, LibreSCRS::Plugin::DecipherResult& result, Derive&& derive)
{
    if (!canDeriveWith(key, cardEcFlags))
        return std::nullopt; // result stays Unspecified: PluginError at the caller, no PIN, nothing sent
    const auto* info = static_cast<const sc_pkcs15_prkey_info_t*>(key.data);
    if (!isUncompressedPeerPoint(peerPoint, info->field_length))
        return std::nullopt;
    const std::size_t secretBytes = ecFieldBytes(info->field_length);
    auto operation = [&] {
        std::vector<std::uint8_t> z(secretBytes);
        LibreSCRS::Internal::Crypto::CleanseGuard guard{z};
        std::size_t zLength = z.size();
        const int rc = derive(static_cast<unsigned long>(SC_ALGORITHM_ECDH_CDH_RAW), peerPoint.data(), peerPoint.size(),
                              z.data(), &zLength);
        if (rc > 0 && zLength == secretBytes) {
            result.plaintext = std::move(z); // the caller's to cleanse from here; guard wipes what stays in z
            result.outcome = LibreSCRS::Plugin::DecipherResultOutcome::Ok;
        }
    };
    return verifyDepositedPinThenRun(session, key, operation);
}

/// ECDSA over the caller's hash with @p key, inside the caller's
/// runUnderChannel callback. Refused off-card: an unknown field length (the
/// buffer would be empty) and an input that is no SHA-256/384/512 hash. The
/// buffer is EXACTLY ecdsaSignatureLength(field_length): drivers write a
/// fixed-width r || s into that whole buffer, r and s right-aligned in its
/// halves, and return its length or 0 -- OpenSC's own C_Sign reads 0 as the
/// whole buffer, and some drivers (EDO) answer so. The result is the
/// contract's r || s with no post-processing. Any other positive count is not
/// a result, nor is a buffer with an all-zero half: the buffer starts zeroed
/// and neither r nor s of a signature is 0, so such a half was never written.
/// @return As verifyDepositedPinThenRun. @p result is Ok only with a signature.
template <typename Compute>
[[nodiscard]] std::optional<RefusedPin> signEcdsaBound(OpenSCSession& session, const sc_pkcs15_object_t& key,
                                                       std::span<const std::uint8_t> hash,
                                                       LibreSCRS::Plugin::SignResult& result, Compute&& compute)
{
    const auto* info = static_cast<const sc_pkcs15_prkey_info_t*>(key.data);
    if (info == nullptr || info->field_length == 0 || !LibreSCRS::Plugin::Internal::isEcdsaDigestLength(hash.size()))
        return std::nullopt; // result stays Unspecified: PluginError at the caller, nothing sent
    auto operation = [&] {
        std::vector<std::uint8_t> sig(ecdsaSignatureLength(info->field_length));
        const int rc = compute(static_cast<unsigned long>(SC_ALGORITHM_ECDSA_HASH_NONE), hash.data(), hash.size(),
                               sig.data(), sig.size());
        if (rc < 0 || (rc > 0 && static_cast<std::size_t>(rc) != sig.size()))
            return; // an error, or not the full r || s the driver writes
        const auto half = static_cast<std::ptrdiff_t>(sig.size() / 2);
        const auto isZero = [](std::uint8_t b) { return b == 0; };
        if (std::all_of(sig.begin(), sig.begin() + half, isZero) || std::all_of(sig.begin() + half, sig.end(), isZero))
            return; // a half the driver never wrote
        result.signature = std::move(sig);
        result.outcome = LibreSCRS::Plugin::SignResultOutcome::Ok;
    };
    return verifyDepositedPinThenRun(session, key, operation);
}

/// An RSA signature with the RSA key @p key, inside the caller's
/// runUnderChannel callback. The mechanism picks what OpenSC is handed:
///  - @c RSA_PKCS: @p data is the caller's DigestInfo, padded PKCS#1 v1.5 by
///    OpenSC with no hashing on the card (@c SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01
///    | @c SC_ALGORITHM_RSA_HASH_NONE);
///  - @c RSA_SHA*: the same, over the DigestInfo built here from the raw
///    message;
///  - @c RSA_PSS_SHA*: @p data is the caller's digest, handed on unchanged
///    with rsaPssFlags of its hash.
/// One function for all three, so there is one way to the PIN
/// (verifyDepositedPinThenRun). Refused before the PIN is presented and
/// before the card sees a byte: a key with no advertised modulus, and for
/// RSASSA-PSS an input that is not the digest of the mechanism's hash, a
/// modulus too short for that hash and a salt as long (RFC 8017 9.1.1 step 3;
/// OpenSC would find out only after the PIN), and a key canSignPssWith
/// rejects on a card advertising @p cardRsaFlags. @p compute has the shape of
/// sc_pkcs15_compute_signature over the bound card and gets a buffer of the
/// modulus length.
/// @return As verifyDepositedPinThenRun. @p result is Ok only with a signature.
template <typename Compute>
[[nodiscard]] std::optional<RefusedPin>
signRsaBound(OpenSCSession& session, const sc_pkcs15_object_t& key, unsigned long cardRsaFlags,
             LibreSCRS::Plugin::SignMechanism mechanism, std::span<const std::uint8_t> data,
             LibreSCRS::Plugin::SignResult& result, Compute&& compute)
{
    const auto* info = static_cast<const sc_pkcs15_prkey_info_t*>(key.data);
    if (info == nullptr || info->modulus_length == 0)
        return std::nullopt; // result stays Unspecified: PluginError at the caller, nothing sent
    const std::size_t modulusBytes = (info->modulus_length + 7) / 8;
    unsigned long flags = SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01 | SC_ALGORITHM_RSA_HASH_NONE;
    std::vector<std::uint8_t> input(data.begin(), data.end());
    if (const auto pssHash = LibreSCRS::Plugin::Internal::rsaPssHash(mechanism)) {
        const auto hashBytes = LibreSCRS::Plugin::Internal::rsaPssDigestLength(mechanism);
        if (!hashBytes || data.size() != *hashBytes || modulusBytes < 2 * *hashBytes + 2 ||
            !canSignPssWith(key, cardRsaFlags))
            return std::nullopt;
        flags = rsaPssFlags(*pssHash);
    } else if (const auto hash = LibreSCRS::Plugin::Internal::rsaMessageHash(mechanism)) {
        input = LibreSCRS::Internal::Crypto::digestInfoOf(*hash, data);
        if (input.empty())
            return std::nullopt;
    } else if (mechanism != LibreSCRS::Plugin::SignMechanism::RSA_PKCS) {
        return std::nullopt;
    }
    auto operation = [&] {
        std::vector<std::uint8_t> sig(modulusBytes);
        const int rc = compute(flags, input.data(), input.size(), sig.data(), sig.size());
        if (rc < 0)
            return;
        sig.resize(static_cast<std::size_t>(rc));
        result.signature = std::move(sig);
        result.outcome = LibreSCRS::Plugin::SignResultOutcome::Ok;
    };
    return verifyDepositedPinThenRun(session, key, operation);
}

/// RSA PKCS#1 v1.5 decryption with the RSA key @p key, inside the caller's
/// runUnderChannel callback. A key with no advertised modulus has no block
/// size: refused before the PIN is presented and before the card sees a byte,
/// never decrypted into an empty buffer. @p decipher has the shape of
/// sc_pkcs15_decipher over the bound card and gets
/// @c SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_02 -- the decryption padding, which
/// makes libopensc run the card's raw transform and strip the type-02 padding
/// on the host (the srbeid driver advertises only @c SC_ALGORITHM_RSA_RAW) --
/// and a buffer of the key's block size. The buffer holds plaintext: it is
/// cleansed on every way out, a throw included, and only the bytes the card
/// returned are copied to @p result; a count it cannot hold is not a result.
/// @return As verifyDepositedPinThenRun. @p result is Ok only with plaintext.
template <typename Decipher>
[[nodiscard]] std::optional<RefusedPin> decipherRsaBound(OpenSCSession& session, const sc_pkcs15_object_t& key,
                                                         std::span<const std::uint8_t> ciphertext,
                                                         LibreSCRS::Plugin::DecipherResult& result, Decipher&& decipher)
{
    const auto* info = static_cast<const sc_pkcs15_prkey_info_t*>(key.data);
    if (info == nullptr || info->modulus_length == 0)
        return std::nullopt; // result stays Unspecified: PluginError at the caller, no PIN, nothing sent
    auto operation = [&] {
        std::vector<std::uint8_t> out((info->modulus_length + 7) / 8);
        LibreSCRS::Internal::Crypto::CleanseGuard wipe{out};
        const int rc = decipher(static_cast<unsigned long>(SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_02), ciphertext.data(),
                                ciphertext.size(), out.data(), out.size());
        if (rc < 0 || static_cast<std::size_t>(rc) > out.size())
            return;
        result.plaintext.assign(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(rc));
        result.outcome = LibreSCRS::Plugin::DecipherResultOutcome::Ok;
    };
    return verifyDepositedPinThenRun(session, key, operation);
}

/// The outcome a key operation reports when VERIFY of its deposited PIN
/// failed with @p rc. The card's verdict on the PIN is
/// read exactly as the OpenSC PKCS#11 slot reads it: a wrong PIN is
/// PinIncorrect, a blocked one PinBlocked, and every failure the PIN did not
/// cause stays PluginError.
[[nodiscard]] LibreSCRS::Plugin::SignResultOutcome signOutcomeForRefusedPin(int rc) noexcept;
/// @copydoc signOutcomeForRefusedPin
[[nodiscard]] LibreSCRS::Plugin::DecipherResultOutcome decipherOutcomeForRefusedPin(int rc) noexcept;

/// Maps libopensc's resolved card-driver identity to a quirk-table family.
/// Uses only the driver short_name that sc_connect_card already resolved —
/// no ATR probing or new detection; unrecognised drivers stay Unknown.
[[nodiscard]] LibreSCRS::Plugin::Internal::FamilyId familyFromDriverShortName(const char* shortName) noexcept;

/// EF.DIR content gate for the deferred-PACE claim: SELECT MF → SELECT
/// EF.DIR → READ BINARY to EOF (SW 6282 counts as success; chunks are
/// CONCATENATED before the search), all through @p transmit (wrapped or
/// raw — both probe paths share this shape; every SELECT is P2=0C without
/// Le). Returns true iff EF.DIR was readable AND advertises the
/// AppletSuiteGen2 AID prefix @c F3 81 00 00 02. An unreadable EF.DIR
/// declines conservatively — the generic pkcs15 plugin stays the fallback.
[[nodiscard]] bool efDirAdvertisesAppletSuiteGen2(
    const std::function<
        std::expected<LibreSCRS::SmartCard::Internal::APDUResponse, LibreSCRS::SmartCard::TransportError>(
            const LibreSCRS::SmartCard::Internal::APDUCommand&)>& transmit);

/// What @ref runUnderChannel observed. The operation combines this with its
/// own completion flag to produce the typed per-operation outcome; the
/// channel-run itself never invents operation results.
struct ChannelRunReport
{
    /// Channel activation failed; @ref activationError holds the reason.
    /// The session state is untouched (no resetCardState — nothing leaked;
    /// a still-bound session stays bound and the next operation simply
    /// re-activates over the same ctx/bridge).
    bool activationFailed = false;
    LibreSCRS::SecureChannel::ChannelActivationError activationError =
        LibreSCRS::SecureChannel::ChannelActivationError::None;

    /// Deferred bind (sc_connect_card + sc_pkcs15_bind) failed;
    /// @ref OpenSCSession::resetCardState already ran.
    bool bindFailed = false;

    /// The operation token was cancelled by the time the run finished. A
    /// COMPLETED operation still reports its real result; the caller maps
    /// cancellation to a typed Cancelled outcome only when the operation did
    /// not complete.
    bool cancelled = false;

    /// The secure channel left ChannelState::Open during the run (judged by
    /// STATE, never by SW pattern); @ref OpenSCSession::resetCardState
    /// already ran and the next operation re-activates (re-PACE) + re-binds.
    bool channelFatal = false;

    /// @c fn was invoked (activation and bind both succeeded).
    bool ran = false;
};

/// Run @p fn with the session's bridge routed through the channel this
/// session requires (live/PACE secure channel when @ref
/// OpenSCSession::requiresPace, raw branch otherwise), performing the
/// deferred bind under the active holder when needed. Serialises on
/// @ref OpenSCSession::opMutex. Activation goes through
/// @c CardSession::activateChannelWithSm (riding the live protocol when one
/// exists, PACE-CAN otherwise); the acquired holder spans the whole
/// libopensc call and the post-activation phase is @ref runWithChannelPtr.
[[nodiscard]] ChannelRunReport runUnderChannel(LibreSCRS::SmartCard::CardSession& cardSession, OpenSCSession& s,
                                               LibreSCRS::CancelToken token,
                                               const std::function<void(OpenSCSession&)>& fn);

/// Post-activation phase of @ref runUnderChannel, split out (ChangePinFn
/// seam precedent) so the bind/verdict/teardown mechanism is drivable with a
/// scripted channel double and no live PACE handshake: installs @p channel
/// (may be nullptr — the raw branch) plus @p token on the bridge, performs
/// the deferred bind when the session is not bound, invokes @p fn, then in
/// this exact order: reads the cancel token, judges fatality BY CHANNEL
/// STATE (never by SW pattern), clears the bridge channel/token, calls
/// @p releaseChannel (the production holder's RAII release), and finally
/// runs the partial teardown when the channel died or the bind failed.
/// Callers own the @ref OpenSCSession::opMutex serialisation.
[[nodiscard]] ChannelRunReport runWithChannelPtr(OpenSCSession& s, LibreSCRS::SecureChannel::ISecureChannel* channel,
                                                 LibreSCRS::CancelToken token,
                                                 const std::function<void(OpenSCSession&)>& fn,
                                                 const std::function<void()>& releaseChannel);

// Activation-error vocabulary, bound per operation-result type to the
// EXISTING LM outcome values (no new types). PIN and cancel outcomes are
// never collapsed into a generic plugin error: cancellation stays a typed
// cancelled outcome on every surface that has one, and PIN classification
// (InvalidPin/Blocked) is produced only by the card verbs themselves.

/// read-operation surface (doReadCard). Cancelled/UserCancelled →
/// ReadResult::cancelled(); CredentialsRequired / PaceWrongSecret →
/// authenticationFailed; transport-class errors → communicationError.
[[nodiscard]] LibreSCRS::Plugin::ReadResult
mapActivationErrorToReadResult(LibreSCRS::SecureChannel::ChannelActivationError err, const char* what);

/// PIN-operation surface (changePIN). Cancelled/UserCancelled →
/// UserCancelled; CredentialsRequired → MissingFields (the required
/// credential was absent); everything else → PluginError.
[[nodiscard]] LibreSCRS::Plugin::PINResultOutcome
mapActivationErrorToPinOutcome(LibreSCRS::SecureChannel::ChannelActivationError err) noexcept;

/// Signing surface (doSign). Cancelled/UserCancelled → Cancelled;
/// everything else → PluginError.
[[nodiscard]] LibreSCRS::Plugin::SignResultOutcome
mapActivationErrorToSignOutcome(LibreSCRS::SecureChannel::ChannelActivationError err) noexcept;

/// Decipher surface (doDecipher). Cancelled/UserCancelled → Cancelled;
/// everything else → PluginError.
[[nodiscard]] LibreSCRS::Plugin::DecipherResultOutcome
mapActivationErrorToDecipherOutcome(LibreSCRS::SecureChannel::ChannelActivationError err) noexcept;

} // namespace LibreSCRS::OpenSc
