// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include "auth_state_search.h"
#include "ecdsa_signature.h"
#include "pkcs15_types.h"

#include <smartcard/secure_buffer.h>

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace LibreSCRS::SecureChannel {
class ISecureChannel;
}

namespace LibreSCRS::SmartCard::Internal {
struct APDUResponse;
}

namespace pkcs15 {

class PKCS15Card
{
public:
    explicit PKCS15Card(LibreSCRS::SecureChannel::ISecureChannel& channel);

    bool probe();        // Try AID SELECT, then EF.DIR fallback
    bool selectApplet(); // Re-select using the method that worked in probe()

    PKCS15Profile readProfile();
    TokenInfo readTokenInfo(); // Lightweight: reads only EF(TokenInfo), no certs/keys/PINs
    /// @brief The certificate one EF.CDF record names, as the card holds it.
    ///
    /// @return The file's bytes; empty when the record names no file (an
    ///         empty path, or one that is not pairs of bytes: no command is
    ///         sent then), or the card does not have the file or yields
    ///         nothing from it. Why an answer is empty is in
    ///         @ref certificateReadStatus.
    /// @throws std::runtime_error when the reader or the channel fails -- a
    ///         failed exchange is not an absent certificate.
    std::vector<uint8_t> readCertificate(const CertificateInfo& cert);
    /// What ended the last @ref readCertificate, read like
    /// @ref publicKeyReadStatus: @c 9000 when it returned the certificate,
    /// sent no command because the record names no file, or the file was
    /// there and held nothing; the card's status word when it refused the
    /// file's SELECT or its first READ BINARY (@c 6A82: the card has no such
    /// file); @c 0 when the application could not be selected. Only @c 9000
    /// and @c 6A82 say the card has no such certificate -- any other refusal
    /// says nothing about it.
    [[nodiscard]] uint16_t certificateReadStatus() const noexcept
    {
        return lastCertificateStatus;
    }
    /// @brief The public key one EF.PuKDF record names, undecoded.
    ///
    /// A record that carries the key itself is answered with
    /// @c PublicKeyInfo::value -- the parser's DER re-encoding of the element
    /// in the record -- with no command sent. Otherwise the file at
    /// @c PublicKeyInfo::path is selected and read to its end, the way
    /// @ref readCertificate reads a certificate, and its bytes are returned as
    /// read. What encoding the card chose is the caller's to find out.
    ///
    /// @return The key's bytes; empty when the record names neither a value
    ///         nor a file (no command is sent then), or the card does not
    ///         have the file (e.g. @c 6A82) or yields nothing from it. Why an
    ///         answer is empty is in @ref publicKeyReadStatus.
    /// @throws std::runtime_error when the reader or the channel fails -- a
    ///         failed exchange is not an absent key.
    [[nodiscard]] std::vector<uint8_t> readPublicKey(const PublicKeyInfo& key);
    /// What ended the last @ref readPublicKey: @c 9000 when it returned the
    /// key, sent no command, or the file was there and held nothing; the
    /// card's status word when it refused the file's SELECT or its first READ
    /// BINARY (@c 6A82: the card has no such file); @c 0 when the application
    /// could not be selected. Only @c 6A82 says the card has no copy -- any
    /// other refusal (@c 6982, @c 6985, @c 6F00 ...) says nothing about it.
    [[nodiscard]] uint16_t publicKeyReadStatus() const noexcept
    {
        return lastPublicKeyStatus;
    }
    /// The path of the PKCS#15 application as the card's EF.DIR gave it to
    /// @ref probe, 3F00 first. Empty when the application is selected by its
    /// AID -- the card was never asked where it lives -- and so always empty
    /// on an object @ref probe was not run on, whatever the card's EF.DIR
    /// holds.
    [[nodiscard]] const std::vector<uint8_t>& applicationPath() const noexcept
    {
        return pkcs15Path;
    }
    PinResult verifyPIN(const PinInfo& pin, std::string_view pinValue);
    PinResult changePIN(const PinInfo& pin, std::string_view oldPin, std::string_view newPin);
    /// @brief CHANGE REFERENCE DATA (transport-PIN activation).
    ///
    /// Shared select/transmit/SW-map body for the ordinary change and the
    /// activation forms — changePIN delegates here with P1=0x00.
    /// @p oldValue and @p newValue belong to THIS SAME credential (the
    /// transport-born SIGN PIN activating to its holder value), so both run
    /// through encodePIN under @p pin's own storedLength/padChar — exactly
    /// like changePIN's oldPin/newPin.
    ///
    /// @param pin      The transport-born PIN being activated.
    /// @param oldValue Transport PIN value. May be empty for the P1=0x01
    ///                 prior-auth form (the transport value was already
    ///                 consumed by a preceding VERIFY): the old-data block
    ///                 is omitted entirely in that case, NOT padded to
    ///                 storedLength — padding would send a bogus
    ///                 padChar-filled block instead of the ISO command's
    ///                 true "old absent" shape.
    /// @param newValue Holder's new PIN value.
    /// @param p1       CHANGE REFERENCE DATA P1. Caller-supplied: the
    ///                 pkcs15-plugin resolves it from the family quirk
    ///                 table's transportChangeP1 row — never hardcoded
    ///                 here.
    /// @return The resulting PinResult.
    PinResult changeReferenceData(const PinInfo& pin, std::string_view oldValue, std::string_view newValue, uint8_t p1);
    /// @brief Changes a PIN by presenting it first: VERIFY, then CHANGE REFERENCE DATA carrying the new value
    ///        alone, as one sequence.
    ///
    /// The application is selected, then @p objectDf from the root (in the form of `objectDf` in
    /// @ref readPinObject), and from there to the end nothing is selected: on a card where a SELECT takes away
    /// what a PIN grants, the change would otherwise be refused. A caller that needs the right the PIN grants
    /// for anything after this call presents the PIN again.
    ///
    /// Both values are encoded the way the PIN's directory record declares: filled up to its stored length with
    /// its pad character where the record's needs-padding flag is set, as given where it is clear. They go out
    /// only under the reference @p pin carries: a card that does not know it is not asked under another one.
    ///
    /// @param pin      The PIN to change, in normal or in transport mode.
    /// @param objectDf The DF the PIN's object lives in.
    /// @param current  The value the card holds. Never empty.
    /// @param next     The value to change it to. Never empty.
    /// @return What the card said of @p current when it did not accept it (the tries left, or blocked), and
    ///         nothing was changed then. Once it accepted it: success exactly when it took the change. Any
    ///         refusal of the change is a failure that carries no tries, whatever its status word reads like,
    ///         and so is a DF that does not select, where nothing is presented.
    /// @throws std::invalid_argument before anything is sent: for an empty value; for a record that sets
    ///         needs-padding and carries no pad character or no stored length (none is assumed); for a value
    ///         longer than the stored length of such a record.
    /// @throws std::runtime_error when the reader or the channel fails.
    /// @note [HW-VERIFY]: the sequence has not been sent to a real card. Missing: a run of the consent-gated
    ///       hardware steps `change-user-pin-and-back` (normal mode) and `activate-signature-pin-and-key`
    ///       (transport mode) of `CardStateConsentHw`.
    PinResult changeAfterVerify(const PinInfo& pin, std::span<const std::uint8_t> objectDf, std::string_view current,
                                std::string_view next);
    /// @brief Unblocks a PIN by presenting the PIN that unblocks it first: VERIFY of @p unblockingPin, then
    ///        RESET RETRY COUNTER on @p target carrying the new value alone or nothing, as one sequence.
    ///
    /// The application is selected, then @p targetDf from the root (in the form of `objectDf` in
    /// @ref readPinObject) -- the DF @p target lives in, where the card counts what the presentation grants for
    /// the condition of the reset. @p unblockingPin is presented there under the reference that reaches it from
    /// that DF (@ref LibreSCRS::pkcs15::presentedReference): its record's, where it lives in @p targetDf, and
    /// the global one where it lives in the root. From there to the end nothing is selected. A caller that
    /// needs anything the presentation grants after this call presents again.
    ///
    /// Each value is encoded the way the directory record of the PIN it belongs to declares
    /// (see @ref changeAfterVerify): @p unblockingValue under @p unblockingPin, @p newValue under @p target.
    ///
    /// @param target          The PIN whose tries are reset.
    /// @param targetDf        The DF the object of @p target lives in.
    /// @param unblockingPin   The PIN that is presented.
    /// @param unblockingDf    The DF the object of @p unblockingPin lives in, in the same form.
    /// @param unblockingValue Its value. Never empty.
    /// @param newValue        The value @p target is set to; empty: the command carries no data and the value
    ///                        stays.
    /// @param p1              RESET RETRY COUNTER P1. Caller-supplied: the family row's byte for the data the
    ///                        command carries.
    /// @return What the card said of @p unblockingValue when it did not accept it (the tries left of
    ///         @p unblockingPin, or blocked), and nothing was reset then. Once it accepted it: success exactly
    ///         when it took the reset. Any refusal of the reset is a failure that carries no tries, whatever its
    ///         status word reads like, and so is a DF that does not select, where nothing is presented.
    /// @throws std::invalid_argument before anything is sent: for an empty @p unblockingValue, for a value
    ///         its record does not let encode (see @ref changeAfterVerify), and for an @p unblockingPin that no
    ///         reference reaches from @p targetDf.
    /// @throws std::runtime_error when the reader or the channel fails.
    /// @note [HW-VERIFY]: the sequence has not been sent to a real card. Missing: a run of the consent-gated
    ///       hardware steps `reset-signature-pin-counter` (no new value) and `unblock-user-pin` (with a new
    ///       value) of `CardStateConsentHw`.
    PinResult unblockAfterVerify(const PinInfo& target, std::span<const std::uint8_t> targetDf,
                                 const PinInfo& unblockingPin, std::span<const std::uint8_t> unblockingDf,
                                 std::string_view unblockingValue, std::string_view newValue, std::uint8_t p1);
    /// @brief ISO ACTIVATE (INS 0x44) for the deactivated SIGN key.
    ///
    /// Mirrors changeReferenceData's select/path/transmit shape: selects the applet then navigates to @p signPin's own
    /// DF — the SIGN key lives alongside its guarding PIN in the signature DF — before transmitting.
    ///
    /// @param signPin The SIGN PIN guarding the key's DF (selects the path;
    ///                not itself VERIFYed here — the caller VERIFYs
    ///                separately).
    /// @param p1      ACTIVATE P1. Caller-supplied: the pkcs15-plugin
    ///                resolves it from the family quirk table's
    ///                keyActivate row — never hardcoded here.
    /// @param p2      ACTIVATE P2. Same provenance as @p p1.
    /// @return The resulting PinResult. Unlike
    ///         verifyPIN/changePIN/changeReferenceData,
    ///         ACTIVATE carries no PIN-retry-shaped SW semantics of its own
    ///         (retriesLeft/blocked stay at their sentinel defaults in the
    ///         returned PinResult): @c 9000 is a fresh activation and
    ///         @c 6985 is the idempotent already-active case — BOTH are
    ///         reported as @c success so the caller can map either to an
    ///         already-succeeded outcome; anything else is a failure.
    PinResult activate(const PinInfo& signPin, uint8_t p1, uint8_t p2);
    /// @brief Activates a deactivated key by its own object: the object is read, the key's PIN is presented, the
    ///        object is activated under the identifier it was read with, and it is read again -- one sequence.
    ///
    /// The application is selected, then @p keyDf from the root (in the form of `objectDf` in
    /// @ref readPinObject), and from there to the end nothing is selected: on a card where a SELECT takes away
    /// what a PIN grants, the activation would otherwise be refused. A caller that needs the right the PIN
    /// grants for anything after this call presents the PIN again.
    ///
    /// The key's object is read the way @ref readKeyObject reads it, and the sequence goes on only for a key
    /// that reading shows deactivated: a card may activate an object in another state without asking for any
    /// right, so a key that is active, still being initialised, or was not read gets no command and its PIN is
    /// not presented. The identifier the command carries is the one the object gave, both bytes as read; none
    /// is put together from @p keyReference.
    ///
    /// The value is encoded the way the PIN's directory record declares (see @ref changeAfterVerify), and goes
    /// out only under the reference @p pin carries.
    ///
    /// @param keyReference The number the key's object is asked for under.
    /// @param keyDf        The DF the key's object lives in.
    /// @param pin          The PIN the key's directory record names.
    /// @param pinValue     Its value. Never empty.
    /// @return Nothing when the card did not accept the PIN and gave nothing to report of it: the key was not
    ///         read as deactivated or the DF did not select, and nothing was presented; or the card answered the
    ///         presentation with what is no verdict on the PIN, or refused it and told neither the tries left nor
    ///         that it is blocked (6300), and the key got no command. What the card said of @p pinValue
    ///         when it refused it (the tries left, or blocked): the key got no command then either. Once the
    ///         card accepted the PIN: success exactly when it took the command and the key's object, read
    ///         again, shows the key active. Anything else -- a refusal of the command, whatever its status word
    ///         reads like, or a key that does not read back as active -- is a failure that carries no tries.
    ///         A caller tells that failure from a refused PIN by the tries and the blocked mark alone.
    /// @throws std::invalid_argument before anything is sent: for an empty value, and for a value the PIN's
    ///         record does not let encode (see @ref changeAfterVerify).
    /// @throws std::runtime_error when the reader or the channel fails.
    /// @note [HW-VERIFY]: the sequence has not been sent to a real card. Missing: a run of the consent-gated
    ///       hardware step `activate-signature-pin-and-key` of `CardStateConsentHw`, which also shows that the
    ///       key's object reads after the PIN was presented and reads back as active.
    [[nodiscard]] std::optional<PinResult> activateKeyObject(std::uint8_t keyReference,
                                                             std::span<const std::uint8_t> keyDf, const PinInfo& pin,
                                                             std::string_view pinValue);
    int getPINTriesLeft(const PinInfo& pin);
    // Read the credential's full DOCP counters. Non-9000 / parse miss ⇒ all
    // absent (graceful). Read-only; never decrements a counter.
    CredentialCounters readCounters(const PinInfo& pin);

    /// The clock the search for authentication-state objects is timed by.
    using SearchClock = std::function<std::chrono::steady_clock::time_point()>;
    /// The time all the searches sharing one SdoSearchMemory may take together: one whole DF asked through at
    /// the pace a card answers a query for an object it does not hold, and a margin.
    static constexpr std::chrono::milliseconds kAuthStateSearchBudget{4000};
    [[nodiscard]] static std::chrono::steady_clock::time_point steadyNow()
    {
        return std::chrono::steady_clock::now();
    }

    /// The DF one run of object reads has made current, in the form of `objectDf` in @ref readPinObject; empty:
    /// not known. The caller of @ref readPinObject, @ref readPinObjectControl, @ref readKeyObject and
    /// @ref authStatesFor that reads several objects in a row owns one and passes it to each of them: the
    /// application is then selected once, a DF is selected only when it is not the current one, and from the DF
    /// that is current only the part of the path that is missing.
    ///
    /// It holds what the last SELECT of the run itself left current, and nothing else: it is emptied before
    /// any SELECT is sent and filled only when all of them succeeded, and emptied when an exchange fails. A
    /// command the card answers changes the current DF only when it is a SELECT, so an object query the card
    /// refuses leaves it as it was. A reset of the card changes it without one: the root is current then and
    /// no application is selected. That never goes unseen here, because the run holds the transaction, and
    /// under a held transaction the transport does not send a command again after a reset: the exchange fails,
    /// and this is emptied. The caller therefore keeps it for one run under one held transaction and no
    /// longer, and empties it or lets it go before anything else is sent to the card.
    using CurrentDf = std::optional<std::vector<std::uint8_t>>;

    /// Reads the PIN's own data object from the DF it lives in: the control part, then the usage part.
    /// nullopt: the control part was not read, or it is not a PIN object. usage stays empty if only that part failed.
    ///
    /// @p objectDf is the DF's absolute path without the leading 3F00 (empty: the master file), and becomes the
    /// object's `df`. The application is selected, then that path from the root, then the object is asked for
    /// under the PIN reference without its top bit. A reference carrying either of the two bits below the top one
    /// names no object: nothing is sent. "Not read" is every answer that is not the PIN object asked for, whole:
    /// a DF that does not select, a refusal, another object's identifier or type, a field that does not parse.
    /// Nothing is kept between calls: each one reads the card. With @p current, what it says is current is
    /// not selected again (@ref CurrentDf); the queries are the same.
    /// @throws std::runtime_error when the reader or the channel fails.
    [[nodiscard]] std::optional<::pkcs15::SdoObject>
    readPinObject(const PinInfo& pin, std::span<const std::uint8_t> objectDf, CurrentDf* current = nullptr);
    /// The control part alone, read the way @ref readPinObject reads it; `usage` is never set. One query at most.
    /// @throws std::runtime_error when the reader or the channel fails.
    [[nodiscard]] std::optional<::pkcs15::SdoObject>
    readPinObjectControl(const PinInfo& pin, std::span<const std::uint8_t> objectDf, CurrentDf* current = nullptr);
    /// nullopt: not read, or not a private-key object.
    ///
    /// Reads the control part of the key's own data object the way @ref readPinObject does, under the key
    /// reference as it is, unmasked. A reference above 7F names no object: nothing is sent.
    /// @throws std::runtime_error when the reader or the channel fails.
    [[nodiscard]] std::optional<::pkcs15::SdoObject>
    readKeyObject(std::uint8_t keyReference, std::span<const std::uint8_t> objectDf, CurrentDf* current = nullptr);
    /// One question of @ref authStatesFor: a DF, in the form of `objectDf` in @ref readPinObject, and the
    /// identifier whose defining object is looked for there.
    using AuthStateQuestion = LibreSCRS::pkcs15::AuthStateQuestion;
    /// The object numbers the caller knows a PIN or a key of the given DF holds.
    using HeldNumbers = std::function<std::vector<std::uint8_t>(std::span<const std::uint8_t> df)>;

    /// For every one of @p questions, in their order: the authentication-state object of the question's DF
    /// that defines its identifier, by value. Looks in @p memory first and records there what every search
    /// that ran came to; sends nothing once @p memory.spent reaches the budget. The searches are arranged so
    /// that the cheap answers come first and no object number is asked twice.
    ///
    /// Questions @p memory answers are answered from it. For the rest, first every question's own number is
    /// asked in its DF. Then each DF that still has an open question is asked through 01 to 1F in rising order,
    /// once, without the numbers @p heldIn gives for it and those asked already: every answer shows the object
    /// at that number, so one pass settles all the open questions of the DF, and ends as soon as none is open.
    /// The DF with the most open questions goes first; among equals, the one named first in @p questions.
    /// One question alone therefore costs 32 queries at most. The time the searches take, read from @p now,
    /// is added to @p memory.spent, an exchange that fails included.
    ///
    /// A number is empty only where the card says that no such object exists, and is "not this one" where it
    /// shows an object of another kind or identifier. Any other refusal -- an object that is there and closed
    /// to reading, a command the card does not take -- and an answer that does not read as an object may hide
    /// an object looked for, and end the search of that DF.
    ///
    /// @return per question: `Found` with the object; `Absent` only when the DF was asked through to the end
    ///         and none of those numbers holds it; `Unresolved` for everything else, which says nothing about
    ///         the card. `Unresolved` is recorded, so not searched again, for a question whose own number was
    ///         asked and whose DF the budget left unfinished, and for every question still open in a DF where
    ///         a number was refused otherwise than as empty or answered with what is no object. It is not
    ///         recorded for a question nothing was asked for: the budget was spent already, the DF did not
    ///         select, or the identifier is outside 01..7F and names no object. An object found by the query
    ///         that used the budget up is still `Found`.
    ///
    /// With @p current, a DF it says is current is not selected again (@ref CurrentDf): the queries, their
    /// order and the outcomes are the same.
    /// @throws std::runtime_error when the reader or the channel fails; nothing is recorded then.
    [[nodiscard]] std::vector<::pkcs15::SdoSearchOutcome>
    authStatesFor(std::span<const AuthStateQuestion> questions, const HeldNumbers& heldIn,
                  ::pkcs15::SdoSearchMemory& memory, const SearchClock& now = steadyNow, CurrentDf* current = nullptr);
    // @p accepts judges every signature the card returns, as the card wrote
    // it: one it refuses is not returned and the next attempt is tried. It is
    // required -- an empty one throws std::invalid_argument before anything
    // reaches the card, so no PIN is presented for a signature nobody checks.
    std::vector<uint8_t> sign(const PrivateKeyInfo& key, std::string_view pin, const PinInfo& pinInfo,
                              const std::vector<uint8_t>& digestInfo, const std::vector<uint8_t>& rawData,
                              SignScheme scheme, const EcdsaRawCheck& accepts);
    // Whether the last sign() tried every attempt, got at least one signature
    // from the card, and its judge accepted none. False after a signature the
    // judge accepted, when the card answered none, and when sign() was cut
    // short -- a refused PIN, a reader failure, a judge that threw.
    [[nodiscard]] bool signatureRefused() const noexcept
    {
        return lastSignatureRefused;
    }
    /// The card's refusal of the PIN the last @ref sign presented: a wrong
    /// PIN (63Cx, 6300) or a blocked one (6983). @c std::nullopt when the card
    /// accepted it or never answered with a refusal -- so an empty signature
    /// that carries no refusal is a failure the PIN did not cause.
    [[nodiscard]] const std::optional<PinResult>& pinRefusal() const noexcept
    {
        return lastPinRefusal;
    }

    // A PIN value as the PIN's directory record declares it goes to the card, for the sequences of a card whose
    // state is read from its own objects: filled up to storedLength with padChar when the record sets
    // needs-padding, as given otherwise. Throws std::invalid_argument when the record sets the flag and carries
    // no padChar or no storedLength, or the value is longer than storedLength: nothing is guessed or cut.
    static LibreSCRS::SmartCard::Internal::SecureBuffer encodeDeclaredPIN(std::string_view pin, const PinInfo& pinInfo);

private:
    struct KeyRefInfo
    {
        uint8_t keyTag;
        std::vector<uint8_t> keyRefData;
    };
    static KeyRefInfo resolveKeyRef(const PrivateKeyInfo& key);
    std::vector<uint8_t> tryMsePso(uint8_t sigAlgo, const KeyRefInfo& keyRef, const std::vector<uint8_t>& psoData,
                                   uint16_t expectedSigLen, uint16_t& lastSW);
    /// @brief MSE:Set CT with an OID-style algorithm reference (DO 80 with a
    ///        full BSI TR-03110 / ISO 7816-8 OID instead of the legacy 1-byte
    ///        algo). Required by certain IAS-ECC hash-on-card SSCDs (e.g.
    ///        SCE 8.0-C2V0) and other BSI-aligned QSCD cards which reject
    ///        the single-byte form.
    std::vector<uint8_t> tryMsePsoOid(std::span<const uint8_t> algoOid, const KeyRefInfo& keyRef,
                                      const std::vector<uint8_t>& psoData, uint16_t expectedSigLen, uint16_t& lastSW);
    static LibreSCRS::SmartCard::Internal::SecureBuffer encodePIN(std::string_view pin, const PinInfo& pinInfo);
    // Fold one inline VERIFY answer into lastPinRefusal: a refusal (wrong or blocked PIN) sets it, success clears
    // it, an answer that is no verdict on the PIN leaves it.
    void recordPinRefusal(const LibreSCRS::SmartCard::Internal::APDUResponse& resp);
    // Returns: 1=success, 0=PIN refused (wrong 0x63Cx or 0x6300, blocked 0x6983), -1=other failure
    int verifyPinInline(const PinInfo& pinInfo, const LibreSCRS::SmartCard::Internal::SecureBuffer& pinData);
    // VERIFY on the PIN's reference and, when the card does not know it and
    // the profile allows it, on the reference without the local bit. With
    // @p pinData null it is the status form (no PIN sent). Returns the card's
    // verdict on the PIN, or nothing when neither reference produced one.
    std::optional<PinResult> verifyLadder(const PinInfo& pin,
                                          const LibreSCRS::SmartCard::Internal::SecureBuffer* pinData);
    // The application, then the DF the PIN's directory record names: where VERIFY and CHANGE REFERENCE DATA
    // have always been sent from.
    void selectPinDf(const PinInfo& pin);
    // One VERIFY under @p reference, in the current DF; the status form when @p pinData is null. A refusal of
    // a presented PIN is recorded (see pinRefusal()).
    LibreSCRS::SmartCard::Internal::APDUResponse
    sendVerify(uint8_t reference, const LibreSCRS::SmartCard::Internal::SecureBuffer* pinData);
    // One CHANGE REFERENCE DATA under @p reference, in the current DF, with the data as given.
    LibreSCRS::SmartCard::Internal::APDUResponse
    sendChangeReferenceData(uint8_t reference, const LibreSCRS::SmartCard::Internal::SecureBuffer& oldData,
                            const LibreSCRS::SmartCard::Internal::SecureBuffer& newData, uint8_t p1);
    static std::vector<uint8_t> extractRawHash(const std::vector<uint8_t>& digestInfo);
    bool selectByPath(std::span<const uint8_t> path, uint8_t selectP2 = 0x00);
    // Selects the application, then the DF at @p objectDf (absolute, without the leading 3F00) from the root.
    bool selectObjectDf(std::span<const std::uint8_t> objectDf);
    // Makes @p objectDf current for a run of object reads that keeps @p current (see CurrentDf): nothing is sent
    // when it is current already; the application and the path from the root when nothing is known; otherwise
    // the path from the DF that is current when that DF is above it, and from the root when it is not. Without
    // @p current it is selectObjectDf(objectDf).
    bool enterObjectDf(std::span<const std::uint8_t> objectDf, CurrentDf* current);
    // The control part of the object numbered @p orf in the current DF; nothing when it was not read whole.
    // @p refused, when given, is set to whether the answer leaves open what the number holds: true when the card
    // refused the query otherwise than by saying that no object has this number, or answered with what does not
    // read as its object; false when it showed an object, or said that there is none.
    std::optional<::pkcs15::SdoObject> readSdoControl(std::uint8_t orf, bool* refused = nullptr);
    // The control part of the key object numbered @p keyReference in the current DF, read with nothing selected;
    // nothing when it was not read whole or is not a private-key object.
    std::optional<::pkcs15::SdoObject> readKeyObjectHere(std::uint8_t keyReference);
    std::vector<uint8_t> readSelectedFile();
    bool probeViaEfDir(); // EF.DIR fallback: read MF/2F00, find PKCS#15 path

    LibreSCRS::SecureChannel::ISecureChannel& channel;
    std::vector<uint8_t> pkcs15Path;         // Path discovered from EF.DIR (empty = use AID)
    uint8_t fileSelectP2 = 0x00;             // Discovered during probe/first selectByPath
    std::optional<PinResult> lastPinRefusal; // Set by verifyPinInline; see pinRefusal()
    bool lastSignatureRefused = false;       // Set by sign(); see signatureRefused()
    // The status word that made the last selectByPath fail (0 for a path it
    // could not walk), or cut the last readSelectedFile short; 9000 otherwise.
    uint16_t lastFileStatus = 0x9000;
    uint16_t lastPublicKeyStatus = 0x9000;   // Set by readPublicKey(); see publicKeyReadStatus()
    uint16_t lastCertificateStatus = 0x9000; // Set by readCertificate(); see certificateReadStatus()
};

} // namespace pkcs15
