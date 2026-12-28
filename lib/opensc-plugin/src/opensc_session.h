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
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/ReadResult.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SecureChannel/ChannelErrors.h>
#include <LibreSCRS/SmartCard/TransportError.h>
#include <LibreSCRS_internal/Crypto/CleanseGuard.h>

#include <libopensc/opensc.h>
#include <libopensc/pkcs15.h>

#include "auth_state_search.h"
#include "key_pairing.h"
#include "opensc_pin_classification.h"
#include "opensc_reader_bridge.h"
#include "opensc_user_consent.h"
#include "pin_family_quirks.h" // FamilyId
#include "pkcs15_types.h"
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

    /// Whether the driver of the card last connected is the one whose row
    /// reads state from the card (@ref connectAndBind). Outlives the binding
    /// (@ref resetCardState): a session is over one card.
    bool rowReadsState = false;

    /// Whether the binding was made under a secure channel. Of meaning only
    /// while @ref bound.
    bool boundUnderChannel = false;

    /// Serialises libopensc calls against THIS session. Non-recursive by
    /// design: a credential-provider callback must never synchronously invoke
    /// another plugin operation on the same session (see the debug assert in
    /// @ref runUnderChannel).
    std::mutex opMutex;

    /// The PIN values a host deposited with CardPlugin::depositPin for the key
    /// operations on this session, each under the PIN it belongs to. A value
    /// is presented to the card inside the operation's own card transaction
    /// (verifyThenRun), never in a separate call, and only for a key whose
    /// table row names that PIN. No entry holds an empty value.
    /// @guarded_by opMutex
    std::map<LibreSCRS::Plugin::PinId, LibreSCRS::Secure::String> pinDeposits;

    /// The highest count of tries the card gave for each PIN
    /// (@ref refreshTriesLeft), dropped when a change of the PIN is refused
    /// (@ref changePinOfSession). Outlives the binding
    /// (@ref resetCardState): a session is over one card.
    /// @guarded_by opMutex
    std::map<LibreSCRS::Plugin::PinId, int> highestTries;

    /// The keys of the bound card and its certificates, paired by public key
    /// (@ref keyTableOf): what readKeys and readCertificates answer from, and
    /// where the PIN list reads the keys each PIN protects. Engaged once a
    /// build judged every object it read and, where it asked about the state
    /// of the PINs, got an answer for each; a build that could not is handed
    /// to its caller and not kept, so the next call reads the card again.
    /// The state of a key is never part of it. Gone with the binding it was
    /// read from (@ref resetCardState).
    /// @guarded_by opMutex
    std::optional<LibreSCRS::Plugin::Internal::PairingTable> keyTable;

    /// The key object of each @c keyTable->keys entry, in the same order.
    /// They point into @ref p15card and die with it.
    /// @guarded_by opMutex
    std::vector<sc_pkcs15_object_t*> keyObjects;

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
/// NOT_SUPPORTED -- after the PIN). What KeyData::canDerive reports.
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
/// What KeyData::canSignPss reports.
[[nodiscard]] bool canSignPssWith(const sc_pkcs15_object_t& key, unsigned long cardRsaFlags) noexcept;

/// The plugin signs with @p key: an RSA or EC key the card lets sign, whose
/// size is known (it sizes the signature buffer). What KeyData::canSign
/// reports for a key whose protection the plugin can honour.
[[nodiscard]] bool canSignWith(const sc_pkcs15_object_t& key) noexcept;

/// The plugin deciphers with @p key: an RSA key the card lets decrypt or
/// unwrap, with a known modulus (the block size). An EC key agrees on keys
/// and deciphers nothing (@ref canDeriveWith). What KeyData::canDecipher
/// reports.
[[nodiscard]] bool canDecipherWith(const sc_pkcs15_object_t& key) noexcept;

/// The public key object @p pubkey holds the card's own copy of its key --
/// one that was not made from a certificate -- so a certificate can be checked
/// against it. A structural rule, with no driver named:
///  - an object an emulator made (@c emulated set) never is;
///  - a value carried in the object itself (@c direct.raw or @c direct.spki)
///    is, on a card OpenSC read as PKCS#15: its decoder took the value from
///    the card's public key directory. On an emulated card (@p cardEmulated,
///    SC_PKCS15_CARD_FLAG_EMULATED) the emulator filled it, from the
///    certificate;
///  - otherwise a path is, unless it is the path of a certificate
///    (@p certificatePaths: of every X.509 object of the card).
[[nodiscard]] bool isIndependentPublicKey(const sc_pkcs15_object_t& pubkey, bool cardEmulated,
                                          std::span<const sc_path_t> certificatePaths) noexcept;

/// What reading one object of the card for the key table came to.
enum class CardRead : std::uint8_t {
    Read,        ///< The object was read and decoded.
    Absent,      ///< The card says the file does not exist.
    Undecodable, ///< The card answered; what it holds is not the object.
    NoVerdict,   ///< The card refused, or the read failed: nothing is known about the object.
};

/// The outcome a step that ASKS THE CARD -- selecting a file, reading it, a
/// driver's own public key read -- stands for when it returned @p rc. Only a
/// missing file is @c Absent. Everything else that is not success is
/// @c NoVerdict: a refusal (a security status, a blocked or failed command),
/// a reader failure, and also a code that elsewhere means "cannot decode"
/// (not supported, invalid data), because from this step it describes the
/// driver or the exchange, not what the card holds. A key must not be
/// described from a certificate on the strength of any of them.
[[nodiscard]] CardRead cardReadOutcome(int rc) noexcept;

/// The outcome a step that only DECODES bytes already read stands for when it
/// returned @p rc: the bytes are the object, or they are not
/// (@c Undecodable). Running out of memory says nothing about the bytes.
[[nodiscard]] CardRead decodeOutcome(int rc) noexcept;

/// Reads the file at @p path whole into @p out; returns an OpenSC code. The
/// one step of the key table that asks the card.
using CardFileRead = std::function<int(const sc_path_t& path, bool privateObject, std::vector<std::uint8_t>& out)>;

/// The public key of the public key object @p object as a DER
/// SubjectPublicKeyInfo, with the card step and the decode step judged apart
/// (@ref cardReadOutcome, @ref decodeOutcome). A value the object carries is
/// only decoded. A key in a file is read through @p readFile and then decoded
/// the way OpenSC decodes that file. Where the card's driver reads public
/// keys itself the two steps cannot be told apart, so any failure but a
/// missing file is @c NoVerdict. A key type OpenSC does not decode is
/// @c Undecodable before anything is asked of the card or its driver; an
/// object with neither a value nor a path is @c Absent. An EC-family key
/// file OpenSC refuses -- it decodes a curve only by its name -- is handed
/// out as the card holds it when it opens with one whole SEQUENCE, that
/// element alone: @c Read, and whether those bytes are a key is for
/// CanonicalPublicKey::fromSpki to say. Zero filling behind the key of a
/// file is dropped in silence; anything else behind it is dropped with a
/// warning in the log, and the key in front of it is still the card's copy.
[[nodiscard]] CardRead readPublicKeySpki(sc_pkcs15_card_t* p15card, const sc_pkcs15_object_t& object,
                                         const CardFileRead& readFile, std::vector<std::uint8_t>& out);

/// The certificate of the certificate object @p object, DER as OpenSC parses
/// it, with the card step and the decode step judged apart like
/// @ref readPublicKeySpki. An object with neither a value nor a path is
/// @c Absent. Bytes the card holds that OpenSC does not parse are
/// @c Undecodable and are left in @p out as read; an empty file is
/// @c Undecodable with nothing in @p out. OpenSC takes the first object of
/// the file whatever follows it: zero filling is dropped in silence, anything
/// else with a warning in the log that names the certificate.
[[nodiscard]] CardRead readCertificateDer(sc_pkcs15_card_t* p15card, const sc_pkcs15_object_t& object,
                                          const CardFileRead& readFile, std::vector<std::uint8_t>& out);

/// What the card says about the private key @p key apart from its identity:
/// label, the card's iD, how it is protected and what the plugin does with
/// it. @c id, @c publicKey and @c keyInfo stay empty.
///
/// Protection: a key that names no PIN object and is not asked for per
/// operation is @c None; a key whose auth_id is the id of a row of @p pins is
/// @c Pin, with that row's @c PinId; a key that names a PIN the card does not
/// have, or wants its PIN per operation and names none, is @c Unknown and is
/// offered for nothing (every capability flag false). So is a key whose
/// auth_id more than one row carries, or whose row has a @c PinId another row
/// has too: a PIN that cannot be told from another is not presented.
/// @param pins          @ref pinTableOf of the card.
/// @param cardEcFlags   @ref ecAlgorithmFlags for the key's field.
/// @param cardRsaFlags  @ref rsaAlgorithmFlags for the key's modulus.
[[nodiscard]] LibreSCRS::Plugin::KeyData keyPolicyOf(const sc_pkcs15_object_t& key, std::span<const PinTableRow> pins,
                                                     unsigned long cardEcFlags, unsigned long cardRsaFlags);

/// @copydoc keyPolicyOf(const sc_pkcs15_object_t&, std::span<const PinTableRow>, unsigned long, unsigned long)
///
/// A key whose row of @p pins carries an id of @p inactivePins is @c Unknown
/// as well: the card says that PIN is not active, so it opens nothing.
/// @param inactivePins  The ids of the PINs the card said are not active.
[[nodiscard]] LibreSCRS::Plugin::KeyData keyPolicyOf(const sc_pkcs15_object_t& key, std::span<const PinTableRow> pins,
                                                     std::span<const LibreSCRS::Plugin::PinId> inactivePins,
                                                     unsigned long cardEcFlags, unsigned long cardRsaFlags);

/// The parsed objects of a bound card the key table is built from.
struct CardObjects
{
    std::span<sc_pkcs15_object_t* const> keys;         ///< SC_PKCS15_TYPE_PRKEY
    std::span<sc_pkcs15_object_t* const> publicKeys;   ///< SC_PKCS15_TYPE_PUBKEY
    std::span<sc_pkcs15_object_t* const> certificates; ///< SC_PKCS15_TYPE_CERT_X509
    std::span<sc_pkcs15_object_t* const> pins;         ///< SC_PKCS15_TYPE_AUTH_PIN
};

/// @brief The DF the card has current within one pass of state reads, in
///        the form @ref dfBelowRoot gives; empty when it is not known.
///
/// It holds what the pass's own selections left current and nothing else: it
/// is emptied before a selection is sent and filled only when the selection
/// succeeded, and emptied when an exchange fails. A query for an object does
/// not change it, also when the card refuses the query. The pass holds the
/// card locked for as long as it keeps one, so no other command reaches the
/// card in between, and lets it go when the pass ends: nothing is kept from
/// one call to the next.
using CurrentDf = std::optional<std::vector<std::uint8_t>>;

/// @brief Signature of the read of one PIN's state from the card, without
///        presenting the PIN, as consumed by the listing and change seams.
///        The id is the one the PIN's table row carries; it names the DF.
///
///        The fifth parameter, which may be nullptr, receives the PIN's object
///        as the card holds it -- its control part, and its usage part where
///        that was read -- whenever the card gave it, also for a PIN that is
///        not active. A read that does not fill it gives nothing to ask the
///        card about the PIN's conditions.
///
///        The last, which may be nullptr, is the DF that is current in the
///        pass the read belongs to (@ref CurrentDf): the DF of the PIN is not
///        selected again when it is the one named there, and what the read
///        leaves current is written back. With nullptr the DF is selected.
using ReadPinStateFn = int (*)(sc_pkcs15_card_t*, sc_pkcs15_object_t*, const LibreSCRS::Plugin::PinId&,
                               LibreSCRS::Plugin::Internal::PinCardFacts*, ::pkcs15::SdoObject*, CurrentDf*);

/// @brief What asking the card about one PIN came to.
struct PinStateOutcome
{
    enum class Kind : std::uint8_t {
        NotAsked, ///< Nothing was asked: the PIN derives from its directory object alone.
        Read,     ///< The card answered; @ref facts holds the answer.
        Inactive, ///< The card says the PIN object is not active.
        Failed,   ///< The read failed, or there was no place to ask in.
    };
    Kind kind = Kind::NotAsked;
    LibreSCRS::Plugin::Internal::PinCardFacts facts; ///< Meaningful for Read only.
    /// The PIN's object as the read gave it; empty when the read gave none.
    std::optional<::pkcs15::SdoObject> object;
};

/// @brief Signature of the read of one key's life cycle status from the
///        card, without using the key, as consumed by the listing of the
///        keys.
///
/// @p df is the DF the card holds the key's object in, @p keyReference names
/// the object there; the object is placed in the form of @p df below the
/// root that @ref dfBelowRoot gives over @p p15card. On SC_SUCCESS
/// @p lifeCycle holds the status byte as the card gives it, or -1 for a key
/// that shows none; after any other code it holds nothing. @p object, which
/// may be nullptr, receives the key's object as the card holds it whenever
/// the card gave it. @p current, which may be nullptr, is the DF current in
/// the pass the read belongs to, as for @ref ReadPinStateFn.
using ReadKeyStateFn = int (*)(sc_pkcs15_card_t* p15card, const sc_path_t& df, unsigned int keyReference,
                               int* lifeCycle, ::pkcs15::SdoObject* object, CurrentDf* current);

/// @brief Signature of one question for an authentication state: the control
///        part of the object @p number of the DF that is current, without a
///        selection of its own.
///
/// On SC_SUCCESS @p answer holds what the card said, judged by
/// LibreSCRS::pkcs15::sdoAnswer: the object, "no such object", or a refusal.
/// Any other code is a command that did not reach the card, and @p answer
/// holds nothing.
using AskAuthStateFn = int (*)(sc_card_t* card, std::uint8_t number, LibreSCRS::pkcs15::OwnNumberAnswer* answer);

/// Signature of the counter refresh (@c sc_pkcs15_get_pin_info): asks the card
/// about one PIN, presents nothing, and updates the object's auth info.
using RefreshPinInfoFn = int (*)(sc_pkcs15_card_t*, sc_pkcs15_object_t*);

/// The card reads the key table and the listings over it make. The first two
/// fill @c out for CardRead::Read; @c readCertificate also for
/// CardRead::Undecodable, with the bytes the card holds when it holds any.
/// The two state reads are asked only on the row that reads state from the
/// card's own objects.
struct KeyTableSources
{
    /// The public key of a public key object, as a DER SubjectPublicKeyInfo.
    std::function<CardRead(const sc_pkcs15_object_t& publicKey, std::vector<std::uint8_t>& out)> readPublicKey;
    /// A certificate object's certificate, DER.
    std::function<CardRead(const sc_pkcs15_object_t& certificate, std::vector<std::uint8_t>& out)> readCertificate;
    /// The state of one PIN; nullptr asks about none.
    ReadPinStateFn readPinState = nullptr;
    /// The life cycle status of one key; nullptr asks about none.
    ReadKeyStateFn readKeyState = nullptr;
    /// One question for an authentication state; nullptr asks none, and a
    /// condition that needs a question then stays unresolved.
    AskAuthStateFn askAuthState = nullptr;
    /// The count of one PIN, asked before every PIN list on a row that does
    /// not read state from the card's own objects (@ref refreshTriesLeft);
    /// nullptr asks about none.
    RefreshPinInfoFn refreshPinInfo = nullptr;
};

/// A key table and whether it may be kept.
struct KeyTableBuild
{
    LibreSCRS::Plugin::Internal::PairingTable table;
    /// The key object of each @c table.keys entry, in the same order.
    std::vector<sc_pkcs15_object_t*> keyObjects;
    /// False when a read came to CardRead::NoVerdict: the table then names
    /// fewer keys than the card may hold, and must be built again.
    bool complete = true;
};

/// Builds the key table of a card: one piece of evidence per private key, one
/// per certificate that could be read, paired by public key
/// (LibreSCRS::Plugin::Internal::pairKeysAndCertificates).
///
/// A key's independent public key is the one public key object under its iD,
/// when @ref isIndependentPublicKey accepts it and it reads and decodes. No
/// such object, more than one, a missing file or undecodable content leave
/// the key to be described by its certificates. A read that came to
/// CardRead::NoVerdict leaves the key out altogether: it is not described
/// from a certificate the card may contradict. Likewise a certificate whose
/// read came to no verdict is left out, and with it every key under its iD
/// that has no independent public key -- whether the certificates under that
/// iD agree is not known. A certificate that is absent is left out and
/// nothing else; one whose bytes do not decode is listed with them and pairs
/// with no key.
///
/// @param card  The connected card, for what its driver offers per key size;
///              may be nullptr (nothing is offered then).
[[nodiscard]] KeyTableBuild buildKeyTable(const sc_pkcs15_card_t& p15card, sc_card_t* card, const CardObjects& objects,
                                          const KeyTableSources& sources);

/// The reads of the bound card @p p15card: @ref readPublicKeySpki and
/// @ref readCertificateDer over sc_pkcs15_read_file, and the two state reads
/// through the card's driver.
[[nodiscard]] KeyTableSources keyTableSourcesOf(sc_pkcs15_card_t* p15card);

/// The key table of the bound session @p session, inside the caller's
/// runUnderChannel callback: the one the session keeps, or a newly built one
/// (kept when complete). Every key of the returned table comes with its key
/// object, kept or not -- a caller that resolves a key it was just told about
/// finds the object in the same answer. Building the table selects and reads
/// files -- the card's public keys and certificates -- and presents no PIN:
/// OpenSC's PIN cache is off (@ref bindWithoutPinCache), so a read never
/// replays one.
///
/// Under a secure channel the row that reads state has the DFs of those files
/// selected first (@ref selectDfsOfFiles).
///
/// On the row that reads state from the card's own objects a newly built table
/// then asks about the state of every PIN, after every other read. A key that
/// names a PIN the card says is not active is described with an unknown
/// protection (@ref keyPolicyOf). A table for which the card failed one of
/// those reads is handed to the caller and not kept: it would go on saying
/// that no PIN is inactive when not every PIN was asked about. A PIN the card
/// cannot be asked about at all holds nothing back, and a table no state was
/// read for is kept as before.
[[nodiscard]] KeyTableBuild keyTableOf(OpenSCSession& session);

/// @copydoc keyTableOf(OpenSCSession&)
/// @param sources  The card reads to build with.
[[nodiscard]] KeyTableBuild keyTableOf(OpenSCSession& session, const KeyTableSources& sources);

/// Under a secure channel, on the row that reads state from the card, selects
/// once each the DFs the certificates and the public keys of the bound card are
/// in, other than the root and the application: that card answers the selection
/// of a file by its path in plain, and so ends the channel, until its DF was
/// selected. Without a channel, and on every other row, nothing is sent. A file
/// whose path begins neither at the root nor at the application is passed over.
/// A failed selection is logged.
/// @return false when the channel ended.
[[nodiscard]] bool selectDfsOfFiles(OpenSCSession& session);

/// What a listing of the keys found: the keys, and for each the entry of the
/// PIN that protects it where that PIN was read for it.
struct KeyListing
{
    std::vector<LibreSCRS::Plugin::KeyData> keys;
    /// Per key, in the order of @c keys: its PIN's entry, derived from that
    /// read by the rule of the PIN list (@ref buildPinStatusEntries); empty
    /// where its PIN was not read.
    std::vector<std::optional<LibreSCRS::Plugin::PinStatusEntry>> pinEntries;
};

/// @ref readKeysOf, with what it read of each key's PIN.
[[nodiscard]] KeyListing keyListingOf(OpenSCSession& session, const KeyTableSources& sources);

/// What a listing of the PINs found: the entries, the rows of
/// @ref pinTableOf and the outcome of each row's read, in that order; the
/// outcomes are empty where nothing was read.
struct PinListing
{
    std::vector<LibreSCRS::Plugin::PinStatusEntry> entries;
    std::vector<PinTableRow> rows;
    std::vector<PinStateOutcome> states;
};

/// @ref pinListOf, with the rows and what their reads came to.
[[nodiscard]] PinListing pinListingOf(OpenSCSession& session, const KeyTableSources& sources);

/// What readKeys answers for the bound session @p session, inside the
/// caller's runUnderChannel callback: the keys of @ref keyTableOf, each as
/// its own object on the card stands right now.
///
/// On the row that reads state from the card's own objects every key is asked
/// about through @c sources.readKeyState, in the DF its directory record
/// names: the record's path when it is the root and one DF below it -- it
/// names the DF, and is passed whole -- and the application's DF for a record
/// without a path. A record that names its place any other way, one without a
/// path on a card that gave no application DF, and one whose reference is not
/// a key reference of the card, is not asked about. A key the card says is
/// deactivated waits for its activation step (KeyData::activationPending); the
/// PIN its record names is then read. Where that PIN does not grant the
/// activation condition itself, the other PINs are read, and where none of
/// them does, the number the condition names is asked in the key's DF. The key
/// can be activated (KeyData::activatable) when the card grants that to the
/// PIN in its normal mode. A key still being initialised, or terminated, is
/// offered for nothing. Any other answer changes nothing, and the first read
/// of a key or a PIN that fails ends the reads of that call. The answers go
/// into the records that are returned: they are read again by every call and
/// never kept with the table.
[[nodiscard]] std::vector<LibreSCRS::Plugin::KeyData> readKeysOf(OpenSCSession& session,
                                                                 const KeyTableSources& sources);

/// What getPINList answers for the bound session @p session, inside the
/// caller's runUnderChannel callback: one entry per PIN of the card, with
/// the keys of @ref keyTableOf it protects. On the row that reads state from
/// the card's own objects every PIN is asked about through
/// @c sources.readPinState by every call, then the key of each PIN in
/// transport mode, then each number a PIN's unblock condition or such a
/// key's activation condition names and no PIN read grants directly, once in
/// the DF of its object; the offers follow from the answers.
/// A PIN the card says is not active is left out. No PIN is presented.
[[nodiscard]] std::vector<LibreSCRS::Plugin::PinStatusEntry> pinListOf(OpenSCSession& session,
                                                                       const KeyTableSources& sources);

/// What readKeyUse answers for the bound session @p session, inside the
/// caller's runUnderChannel callback: the key @p key names and its PIN, each
/// as its own object on the card stands right now. Only on the row that reads
/// state from the card's own objects, and only from the table the session
/// keeps: none is built here.
///
/// Everything known before a command is judged first: one key under @p key,
/// with a known protection and a place to be asked in, and for a protected key
/// one PIN under its id that can be asked about. Then the key is read, and
/// after it the PIN, within one pass. A key that is not active ends it before
/// its PIN is read, and so does any read that fails; the answer is then empty.
///
/// The PIN's entry is that of @ref pinListOf as far as the PIN's own object
/// and the directory give it. No condition is asked about.
[[nodiscard]] std::optional<LibreSCRS::Plugin::KeyUse> keyUseOf(OpenSCSession& session, const KeyTableSources& sources,
                                                                const LibreSCRS::Plugin::KeyId& key);

/// @name The seams of the state reads
/// Defined in opensc_card_plugin.cpp, which documents each in full, and
/// declared here alone: the tests that drive them include this header.
/// @{

/// The production @ref ReadPinStateFn: the state of one PIN, read from the
/// card without presenting it, in the DF of the PIN's object.
int readPinStateFromCard(sc_pkcs15_card_t* p15card, sc_pkcs15_object_t* pinObj, const LibreSCRS::Plugin::PinId& id,
                         LibreSCRS::Plugin::Internal::PinCardFacts* facts, ::pkcs15::SdoObject* object,
                         CurrentDf* current);

/// The production @ref ReadKeyStateFn: the life cycle status of one key,
/// read through the driver without using the key; the driver hands back the
/// card's answer, and the library's rules read it.
int readKeyStateFromCard(sc_pkcs15_card_t* p15card, const sc_path_t& df, unsigned int keyReference, int* lifeCycle,
                         ::pkcs15::SdoObject* object, CurrentDf* current);

/// The production @ref AskAuthStateFn.
int askAuthStateOfCard(sc_card_t* card, std::uint8_t number, LibreSCRS::pkcs15::OwnNumberAnswer* answer);

/// One outcome per row of @ref pinTableOf over @p card, asked through
/// @p readFn; empty unless the row of @p driverShortName reads state from
/// the card's own objects.
std::vector<PinStateOutcome> readPinStates(sc_pkcs15_card_t& card, sc_pkcs15_object_t* const* pinObjs, int pinCount,
                                           const char* driverShortName, ReadPinStateFn readFn);

/// The PIN entries of @p card, each derived from its directory object and
/// from what the card said about it in @p states (@ref readPinStates).
std::vector<LibreSCRS::Plugin::PinStatusEntry> buildPinStatusEntries(const sc_pkcs15_card_t& card,
                                                                     sc_pkcs15_object_t* const* pinObjs, int pinCount,
                                                                     const char* driverShortName,
                                                                     std::span<const LibreSCRS::Plugin::KeyData> keys,
                                                                     std::span<const PinStateOutcome> states);

/// Asks the card, through @p refreshFn, how many tries each PIN has left. The
/// count in the directory object is otherwise the one read at the bind, and
/// none after a PIN was accepted.
///
/// A CardEdge card whose PIN is verified answers so without a count. The PIN's
/// count is then back at its initial value, which is never below a count the
/// card gave before: the object gets the highest of those in @p highest, or
/// keeps none. Of no other family: the PIV driver says "verified" from memory,
/// and goes on saying it while a wrong change or another program spends tries.
///
/// Asked only where the family row says a count can be read (@c probeSafe) and
/// the driver declares the question free of a try
/// (@c SC_CARD_CAP_ISO7816_PIN_INFO), and never about an unblocking code or a
/// security officer PIN. An object whose question fails is left as it is, and
/// a card that can no longer be reached is asked nothing more.
void refreshTriesLeft(sc_pkcs15_card_t& card, sc_pkcs15_object_t* const* pinObjs, int pinCount,
                      const char* driverShortName, RefreshPinInfoFn refreshFn,
                      std::map<LibreSCRS::Plugin::PinId, int>& highest);

/// Signature of the libopensc PIN-change entry point
/// (@c sc_pkcs15_change_pin) as consumed by the change-dispatch seam.
using ChangePinFn = int (*)(sc_pkcs15_card_t*, sc_pkcs15_object_t*, const unsigned char*, std::size_t,
                            const unsigned char*, std::size_t);

/// The change of the PIN @p pin names, with the counter of the result from
/// @p readStateFn when there is one, and from @p refreshFn only without a
/// state read.
LibreSCRS::Plugin::PINResult changePinWithSelector(sc_pkcs15_card_t* p15card, sc_pkcs15_object_t* const* pinObjs,
                                                   int pinCount, const LibreSCRS::Plugin::PinId& pin,
                                                   const LibreSCRS::Secure::String& oldPin,
                                                   const LibreSCRS::Secure::String& newPin, ChangePinFn changeFn,
                                                   RefreshPinInfoFn refreshFn, ReadPinStateFn readStateFn);

/// @ref changePinWithSelector on the bound session. A refused change may spend
/// a try of a PIN that stays verified, so the count kept for the PIN
/// (@ref OpenSCSession::highestTries) is dropped with it.
LibreSCRS::Plugin::PINResult changePinOfSession(OpenSCSession& session, const LibreSCRS::Plugin::PinId& pin,
                                                const LibreSCRS::Secure::String& oldPin,
                                                const LibreSCRS::Secure::String& newPin, ChangePinFn changeFn,
                                                RefreshPinInfoFn refreshFn);

/// @name The life cycle steps on the row that reads state from the card
/// Each runs inside the caller's runUnderChannel callback, and only on that
/// row: anywhere else it is @c Unsupported
/// before any command. In that order then: an empty value is refused
/// (@ref LibreSCRS::Plugin::Internal::refuseEmptySecret); a fresh listing
/// reads the card; a step that listing does not offer is @c Unsupported, and
/// one whose PIN or key it does not name once is @c PluginError, both before
/// any command of the step. Every step is one card lock: the DF of its
/// object, its commands, and the clearing of what they granted
/// (@c sc_logout); the outcome is the step's last command, and a failed
/// clearing after it is only logged. A value whose directory record asks
/// for padding is filled as the record says, the directory being read
/// before the DF is selected; a record that does not let it be filled is
/// @c PluginError before any PIN command.
/// @{

/// The change of a PIN: VERIFY of @p oldPin, then CHANGE REFERENCE DATA with
/// @p newPin. The fresh read must give the PIN's object whole (its control
/// and usage parts), or the change is @c PluginError; the counter of the
/// result is read after it, as @ref changePinWithSelector does. After an
/// accepted VERIFY, what the card answers is no verdict on @p oldPin: an
/// error, without a counter.
[[nodiscard]] LibreSCRS::Plugin::PINResult changePinOnTheCard(OpenSCSession& session, const KeyTableSources& sources,
                                                              const LibreSCRS::Plugin::PinId& pin,
                                                              const LibreSCRS::Secure::String& oldPin,
                                                              const LibreSCRS::Secure::String& newPin);

/// Leaving transport mode: the commands of @ref changePinOnTheCard, for a
/// PIN the fresh read finds in transport mode and offers to leave it.
[[nodiscard]] LibreSCRS::Plugin::PINResult
activateTransportPinOnTheCard(OpenSCSession& session, const KeyTableSources& sources,
                              const LibreSCRS::Plugin::PinId& pin, const LibreSCRS::Secure::String& transportValue,
                              const LibreSCRS::Secure::String& newPin);

/// The unblock of @p pin with the unblocking PIN @p puk: VERIFY of
/// @p pukValue, then RESET RETRY COUNTER, with @p newPin when it is not
/// empty. Refused as LibreSCRS::Plugin::Internal::unblockRequestRefusal
/// says when the request does not fit the unblock the PIN's entry offers.
[[nodiscard]] LibreSCRS::Plugin::PINResult unblockPinOnTheCard(OpenSCSession& session, const KeyTableSources& sources,
                                                               const LibreSCRS::Plugin::PinId& pin,
                                                               const LibreSCRS::Plugin::PinId& puk,
                                                               const LibreSCRS::Secure::String& pukValue,
                                                               const LibreSCRS::Secure::String& newPin);

/// The activation of a key that waits for it, while the PIN its record names
/// is operational (in transport mode, or blocked, it is @c Unsupported, as
/// through the pkcs15 plugin): the key's control part, which
/// must still say so and gives the identifier the activation names (or
/// @c KeyActivationFailed, with nothing presented); VERIFY of @p signPin, the
/// PIN its record names, in its normal mode; then the activation and the
/// key's control part again, which must say it is active (or
/// @c KeyActivationFailed, without a counter).
[[nodiscard]] LibreSCRS::Plugin::PINResult activateSigningKeyOnTheCard(OpenSCSession& session,
                                                                       const KeyTableSources& sources,
                                                                       const LibreSCRS::Plugin::KeyId& key,
                                                                       const LibreSCRS::Secure::String& signPin);

/// @}

/// @}

/// One key of a key table: its row and the key object the row was made from.
struct TableKey
{
    LibreSCRS::Plugin::KeyData policy;
    sc_pkcs15_object_t* object = nullptr;
};

/// The one key of @p build that carries the identity @p key. Nothing when the
/// table has no such key, or more than one.
[[nodiscard]] std::optional<TableKey> tableKeyOf(const KeyTableBuild& build, const LibreSCRS::Plugin::KeyId& key);

/// Whether the table @p session keeps already answers a request for @p key
/// with a refusal, without the card: it has no key under that identity, or
/// the key's protection is unknown. False when the session keeps no table --
/// the card has to be read to tell.
/// @pre The caller holds @c session.opMutex.
[[nodiscard]] bool keptTableRefuses(const OpenSCSession& session, const LibreSCRS::Plugin::KeyId& key);

/// What a key is asked to do.
enum class KeyOperation : std::uint8_t {
    Sign,     ///< A signature: KeyData::canSign.
    Decipher, ///< RSA decryption: KeyData::canDecipher.
    Derive,   ///< EC key agreement: KeyData::canDerive.
};

/// The operation a decipher request for @p mechanism is: key agreement for
/// @c ECDH_RAW, decryption otherwise.
[[nodiscard]] constexpr KeyOperation keyOperationOf(LibreSCRS::Plugin::DecipherMechanism mechanism) noexcept
{
    return mechanism == LibreSCRS::Plugin::DecipherMechanism::ECDH_RAW ? KeyOperation::Derive : KeyOperation::Decipher;
}

/// Whether the key @p policy describes is offered for @p operation: the card
/// lets it and the plugin can do it. A key that is not is refused before its
/// PIN is presented -- OpenSC would say so only afterwards.
[[nodiscard]] constexpr bool keyOffers(const LibreSCRS::Plugin::KeyData& policy, KeyOperation operation) noexcept
{
    switch (operation) {
    case KeyOperation::Sign:
        return policy.canSign;
    case KeyOperation::Decipher:
        return policy.canDecipher;
    case KeyOperation::Derive:
        return policy.canDerive;
    }
    return false;
}

/// @ref keptTableRefuses for @p operation: also when the table describes the
/// key as one not offered for it (@ref keyOffers).
/// @pre The caller holds @c session.opMutex.
[[nodiscard]] bool keptTableRefuses(const OpenSCSession& session, const LibreSCRS::Plugin::KeyId& key,
                                    KeyOperation operation);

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
/// @param perOperation  The operation needs its PIN presented for it: the key
///                      wants it every time (requiresPerOperationAuth), or the
///                      card's row asks for it. Without a deposited PIN such an
///                      operation does not run: nothing reaches the card. Any
///                      other key runs as it always has.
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

/// Present the PIN deposited on @p session for the PIN the key's table row
/// @p policy names to the PIN object guarding @p key, then run @p operation
/// -- both inside the caller's runUnderChannel callback, so in one card
/// transaction.
///
/// What the row says of the key's protection decides, and nothing is
/// recomputed from the object here:
///  - @c None (the card names no PIN object for the key: the PIV Card
///    Authentication key, 9E; a PrKDF entry without an authId): @p operation
///    runs without a VERIFY whether or not anything is deposited -- there is
///    no PIN object to present a PIN to, and OpenSC's own C_Sign presents
///    none. Deposits stay where the host put them.
///  - @c Pin: the deposit is looked up under @c *policy.pin, the id the PIN
///    list publishes for that PIN, and under no other. With one, VERIFY then
///    @p operation. Without one, @p operation does not run for a key the card
///    wants the PIN for per operation. On the row that reads state from the
///    card it runs for no key behind a PIN, on either interface: that card
///    answers a use nobody granted in plain, which would end a secure channel.
///    On the other rows it runs unchanged for a key without that wish, and the
///    card decides whether the session is verified.
///  - @c Unknown: @p operation does not run.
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
[[nodiscard]] std::optional<RefusedPin> verifyDepositedPinThenRun(OpenSCSession& session,
                                                                  const LibreSCRS::Plugin::KeyData& policy,
                                                                  const sc_pkcs15_object_t& key, Operation&& operation)
{
    using LibreSCRS::Plugin::KeyProtection;
    if (policy.protection == KeyProtection::None) {
        operation();
        return std::nullopt;
    }
    if (policy.protection != KeyProtection::Pin || !policy.pin)
        return RefusedPin{SC_ERROR_SECURITY_STATUS_NOT_SATISFIED};
    // find, never operator[]: a lookup must not write an empty deposit.
    static const LibreSCRS::Secure::String noDeposit;
    const auto deposit = session.pinDeposits.find(*policy.pin);
    const LibreSCRS::Secure::String& depositedPin = deposit == session.pinDeposits.end() ? noDeposit : deposit->second;

    sc_pkcs15_object_t* pinObject = nullptr;
    auto verify = [&](const LibreSCRS::Secure::String& pin) {
        // The PIN object is OpenSC's argument only; which deposit is
        // presented was decided by the row above.
        if (sc_pkcs15_find_pin_by_auth_id(session.p15card, &key.auth_id, &pinObject) != SC_SUCCESS ||
            pinObject == nullptr)
            return SC_ERROR_OBJECT_NOT_FOUND;
        const auto view = pin.view();
        return sc_pkcs15_verify_pin(session.p15card, pinObject, reinterpret_cast<const unsigned char*>(view.data()),
                                    view.size());
    };
    // The card whose OpenSC lock (sc_lock) is held until this goes away.
    std::unique_ptr<sc_card_t, decltype(&sc_unlock)> held(nullptr, &sc_unlock);
    if (!depositedPin.empty() && session.p15card != nullptr && session.p15card->card != nullptr) {
        // sc_pkcs15_verify_pin would meet the same failure on its own lock.
        if (const int locked = sc_lock(session.p15card->card); locked != SC_SUCCESS)
            return RefusedPin{locked};
        held.reset(session.p15card->card);
    }
    const int rc =
        verifyThenRun(depositedPin, session.rowReadsState || requiresPerOperationAuth(key), verify, operation);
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
deriveEcdhBound(OpenSCSession& session, const LibreSCRS::Plugin::KeyData& policy, const sc_pkcs15_object_t& key,
                unsigned long cardEcFlags, std::span<const std::uint8_t> peerPoint,
                LibreSCRS::Plugin::DecipherResult& result, Derive&& derive)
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
    return verifyDepositedPinThenRun(session, policy, key, operation);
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
[[nodiscard]] std::optional<RefusedPin>
signEcdsaBound(OpenSCSession& session, const LibreSCRS::Plugin::KeyData& policy, const sc_pkcs15_object_t& key,
               std::span<const std::uint8_t> hash, LibreSCRS::Plugin::SignResult& result, Compute&& compute)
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
    return verifyDepositedPinThenRun(session, policy, key, operation);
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
signRsaBound(OpenSCSession& session, const LibreSCRS::Plugin::KeyData& policy, const sc_pkcs15_object_t& key,
             unsigned long cardRsaFlags, LibreSCRS::Plugin::SignMechanism mechanism, std::span<const std::uint8_t> data,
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
    return verifyDepositedPinThenRun(session, policy, key, operation);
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
[[nodiscard]] std::optional<RefusedPin>
decipherRsaBound(OpenSCSession& session, const LibreSCRS::Plugin::KeyData& policy, const sc_pkcs15_object_t& key,
                 std::span<const std::uint8_t> ciphertext, LibreSCRS::Plugin::DecipherResult& result,
                 Decipher&& decipher)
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
    return verifyDepositedPinThenRun(session, policy, key, operation);
}

/// What a signature by identity left behind for its caller.
struct SignRun
{
    /// Why the key's PIN stopped the operation, when it did.
    std::optional<RefusedPin> refusedPin;
    /// The public key the key's table row describes it by: what the
    /// signature is judged with (@ref judgedSignature). Empty when no key was
    /// resolved.
    std::vector<std::uint8_t> publicKey;
    /// The description of that public key, from the same table row
    /// (@c KeyData::keyInfo): where the width of an RSA signature comes from.
    LibreSCRS::Certificate::PublicKeyInfo keyInfo;
};

/// A signature with the key the identity @p key names in the bound session's
/// key table, inside the caller's runUnderChannel callback. Reading the
/// card's public keys and certificates to resolve the identity is all that
/// reaches the card for a request that is refused: an identity that names no
/// key or more than one, a key whose protection is unknown, a key of another
/// family than @p mechanism's. The resolved key's row then decides the PIN
/// (verifyDepositedPinThenRun) and its object signs (signRsaBound,
/// signEcdsaBound over sc_pkcs15_compute_signature).
/// @return @p result is Ok only with a signature; it has not been judged.
[[nodiscard]] SignRun signWithKey(OpenSCSession& session, const LibreSCRS::Plugin::KeyId& key,
                                  LibreSCRS::Plugin::SignMechanism mechanism, std::span<const std::uint8_t> data,
                                  LibreSCRS::Plugin::SignResult& result);

/// RSA decryption or ECDH with the key the identity @p key names, inside the
/// caller's runUnderChannel callback; resolved and refused as @ref signWithKey
/// (decipherRsaBound over sc_pkcs15_decipher, deriveEcdhBound over
/// sc_pkcs15_derive).
/// @return As verifyDepositedPinThenRun. @p result is Ok only with a result.
[[nodiscard]] std::optional<RefusedPin> decipherWithKey(OpenSCSession& session, const LibreSCRS::Plugin::KeyId& key,
                                                        LibreSCRS::Plugin::DecipherMechanism mechanism,
                                                        std::span<const std::uint8_t> input,
                                                        LibreSCRS::Plugin::DecipherResult& result);

/// The signature of an Ok @p result, judged with @p publicKey (a canonical
/// SubjectPublicKeyInfo): returned only when it verifies as @p mechanism over
/// @p data. An RSA signature shorter than the modulus of the key @p keyInfo
/// describes (the key's @c KeyData::keyInfo) is the same integer without its
/// leading zero bytes and is left-padded to the modulus length first
/// (RFC 8017 4.1, I2OSP); a longer one is no signature of the key. What
/// does not verify comes back as KeyMismatch with no signature. A @p result
/// that is not Ok is returned as it is.
[[nodiscard]] LibreSCRS::Plugin::SignResult judgedSignature(LibreSCRS::Plugin::SignResult result,
                                                            std::span<const std::uint8_t> publicKey,
                                                            const LibreSCRS::Certificate::PublicKeyInfo& keyInfo,
                                                            LibreSCRS::Plugin::SignMechanism mechanism,
                                                            std::span<const std::uint8_t> data);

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

/// Whether a binding lets the bridge and @p card take extended reads: the
/// connected driver is srbeid2 and it set SC_CARD_CAP_APDU_EXT, with a secure
/// channel and without one. False for every other driver, whether or not it
/// set the capability.
[[nodiscard]] bool takesExtendedReads(const sc_card_t& card) noexcept;

/// Connects the card on @p s's bridge and binds it, the one binding of the
/// probe and of the deferred bind. The bridge starts at short-APDU sizes, so
/// a limit an earlier binding raised never outlives it. Between the two, the
/// bridge and the card take extended reads when @ref takesExtendedReads says
/// so: only the receive limit grows, the send limit stays 255. A refused
/// extended read is the bridge's to fall back from
/// (@ref Bridge::receiveExtendedReads).
/// @return the result of the connect when it failed, else of the bind.
[[nodiscard]] int connectAndBind(OpenSCSession& s) noexcept;

/// How @ref runUnderChannel takes a secure channel.
enum class ChannelEntry : std::uint8_t {
    /// The PKCS#15 application is selected, and the channel established where
    /// there is none.
    SelectApplication,
    /// The open channel as it stands, for an operation that sends nothing or
    /// selects every DF it reads from the root: no command, no new channel and
    /// no prompt. The operation does not run without an open channel, nor on a
    /// session whose card is not bound under it.
    AsItStands,
};

/// Run @p fn with the session's bridge routed through the channel this
/// session requires (live/PACE secure channel when @ref
/// OpenSCSession::requiresPace, raw branch otherwise; on the row that reads
/// state from the card also the channel another plugin left live on a contact
/// session, which is then bound once more under it), performing the
/// deferred bind under the active holder when needed. Serialises on
/// @ref OpenSCSession::opMutex. Activation goes through
/// @c CardSession::activateChannelWithSm (riding the live protocol when one
/// exists, PACE-CAN otherwise); the acquired holder spans the whole
/// libopensc call and the post-activation phase is @ref runWithChannelPtr.
/// @p entry says how a secure channel is taken; the raw branch is the same
/// for both.
[[nodiscard]] ChannelRunReport runUnderChannel(LibreSCRS::SmartCard::CardSession& cardSession, OpenSCSession& s,
                                               LibreSCRS::CancelToken token,
                                               const std::function<void(OpenSCSession&)>& fn,
                                               ChannelEntry entry = ChannelEntry::SelectApplication);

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

/// Performs one operation: @p body on the bound session, as @ref runUnderChannel.
using RunOperationFn = std::function<ChannelRunReport(const std::function<void(OpenSCSession&)>& body)>;
/// A listing of the bound session through the given reads.
using ListingFn = std::function<void(OpenSCSession& session, const KeyTableSources& sources)>;

/// One listing. When the secure channel ends in it, @p discardChannel drops
/// the channel and the whole listing is made once more, without the questions
/// for authentication states and tries left: the conditions the first are for
/// stay unresolved.
/// Never more than once. The first listing stands where the second does not run.
void listWithOneRepeat(const RunOperationFn& run, const std::function<void()>& discardChannel,
                       const ListingFn& listing);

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

/// @brief The DF @p path names, absolute and without the leading 3F00 (empty:
///        the master file), in the form the PKCS#15 plugin writes a DF in: a
///        path from the root without its 3F00, a path from the application
///        (3FFF) and an application identifier alone (the form OpenSC gives
///        a local PIN without a path) as the application's DF, and any other
///        path as it is written. Nothing for an identifier of another
///        application, and for a path from the application on a card that
///        gave no application DF.
[[nodiscard]] std::optional<std::vector<std::uint8_t>> dfBelowRoot(const sc_pkcs15_card_t& card, const sc_path_t& path);

} // namespace LibreSCRS::OpenSc
