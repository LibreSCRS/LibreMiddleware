// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief One table of card states of the second applet suite, and what a
///        plugin publishes for each.
///
/// Two plugins read such a card: the pkcs15 plugin, with the project's own
/// PKCS#15 layer, and the opensc plugin, through the driver of the suite.
/// For one card they must publish the same state of a PIN and of a key. The
/// table here is the only place that says what that state is; the tests of
/// both plugins read it, and judge what their plugin answered with the two
/// functions at the end of this file. An expectation changed here changes
/// what both tests ask for.

#pragma once

#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include "ScriptedSdoCard.h"
#include "ec_test_key.h"
#include "key_identity_helpers.h"

#include <apdu.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace LibreSCRS::TestSupport {

/// One record of a certificate directory: the certificate under the directory
/// id @p id, in the file @p file of the root. Its path is the SEQUENCE a Path
/// is; OpenSC lists no certificate from a record that leaves it out.
inline std::vector<std::uint8_t> certificateRecordWithPathSequence(std::uint8_t id, std::uint16_t file)
{
    const std::vector<std::uint8_t> path = {0x3F, 0x00, static_cast<std::uint8_t>(file >> 8),
                                            static_cast<std::uint8_t>(file & 0xFF)};
    return derTlv(0x30, joined({derTlv(0x30, {0x0C, 0x04, 0x43, 0x65, 0x72, 0x74}), derTlv(0x30, derTlv(0x04, {id})),
                                derTlv(0xA1, derTlv(0x30, derTlv(0x30, derTlv(0x04, path))))}));
}

/// The key the certificate of the signature key of
/// @ref secondSuiteCardWithCertificates certifies. Made for tests.
inline const EcTestKey& secondSuiteSignatureCertificateKey()
{
    static const EcTestKey key = makeEcTestKey("P-384");
    return key;
}

/// The key the certificate of the application's key of that card certifies.
/// Made for tests.
inline const EcTestKey& secondSuiteApplicationCertificateKey()
{
    static const EcTestKey key = makeEcTestKey("P-384");
    return key;
}

/// The measured card with a certificate for each of its two keys, which it
/// does not carry: a key the card names no public key for is described only
/// through its certificate.
inline ScriptedSdoCard secondSuiteCardWithCertificates()
{
    const EcTestKey& signing = secondSuiteSignatureCertificateKey();
    const EcTestKey& application = secondSuiteApplicationCertificateKey();
    constexpr std::uint16_t odf = 0x5031, cdf = 0x4404, signingFile = 0xC146, applicationFile = 0xC147;

    ScriptedSdoCard card = measuredShapeBCard();
    card.parentOf[cdf] = card.applicationDf;
    card.parentOf[signingFile] = ScriptedSdoCard::kMf;
    card.parentOf[applicationFile] = ScriptedSdoCard::kMf;
    card.files[odf] = joined({card.files[odf], {0xA4, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x04}});
    card.files[cdf] = joined({certificateRecordWithPathSequence(0x46, signingFile),
                              certificateRecordWithPathSequence(0x47, applicationFile)});
    card.files[signingFile] = signing.certDer;
    card.files[applicationFile] = application.certDer;
    return card;
}

/// The size of the files the certificates are kept in: the one certificate
/// file measured on the card. The other three are taken to be as large.
inline constexpr std::size_t kCardCertificateFileSize = 2187;
/// The size of the file of the card's copy of a public key, as measured.
inline constexpr std::size_t kCardPublicKeyFileSize = 592;

/// One record of a certificate directory: certificate @p id in the file at
/// @p path from the root.
inline std::vector<std::uint8_t> certificateRecordAt(std::uint8_t id, const std::vector<std::uint8_t>& path)
{
    return derTlv(0x30, joined({derTlv(0x30, {0x0C, 0x04, 0x43, 0x65, 0x72, 0x74}), derTlv(0x30, derTlv(0x04, {id})),
                                derTlv(0xA1, derTlv(0x30, derTlv(0x30, derTlv(0x04, path))))}));
}

/// One entry of the object directory: directory @p tag in file @p fid of the
/// application.
inline std::vector<std::uint8_t> odfEntry(std::uint8_t tag, std::uint16_t fid)
{
    return derTlv(tag,
                  derTlv(0x30, derTlv(0x04, {static_cast<std::uint8_t>(fid >> 8), static_cast<std::uint8_t>(fid)})));
}

/// A key made for this test, with its self-signed certificate: the issuers
/// whose certificates the card keeps beside the holder's.
inline const EcTestKey& issuer(int which)
{
    static const EcTestKey first = makeEcTestKey("P-384");
    static const EcTestKey second = makeEcTestKey("P-384");
    return which == 0 ? first : second;
}

/// The scripted card with the files a contact card of the second applet suite
/// holds, as measured on such a card, each in its place:
///  - in the application DF 5015: the object directory, the token
///    information, the private key directory, two public key directories,
///    three certificate directories, the authentication object directory, the
///    card's copy of the application key's public key (440D) and three
///    certificates (4409, 440A, 440C);
///  - in the signature DF 0DF5: the certificate of the signature key (0115).
/// Made up: which certificate is in which file and directory, the size of
/// three of the certificate files, and the record of the second public key
/// directory, which names the same copy of the key under an id no private key
/// has.
inline ScriptedSdoCard secondSuiteCardWithItsFiles()
{
    const auto& signing = secondSuiteSignatureCertificateKey();
    const auto& application = secondSuiteApplicationCertificateKey();
    constexpr std::uint16_t odf = 0x5031, puKdf = 0x4401, trustedPuKdf = 0x4402, cdf = 0x4404, trustedCdf = 0x4405,
                            usefulCdf = 0x4406, publicKey = 0x440D, applicationCertificate = 0x4409,
                            firstIssuerCertificate = 0x440A, secondIssuerCertificate = 0x440C,
                            signatureCertificate = 0x0115;
    const auto inApplication = [](std::uint16_t fid) {
        return std::vector<std::uint8_t>{
            0x3F, 0x00, 0x50, 0x15, static_cast<std::uint8_t>(fid >> 8), static_cast<std::uint8_t>(fid)};
    };
    const std::vector<std::uint8_t> inSignatureDf = {0x3F, 0x00, 0x0D, 0xF5, 0x01, 0x15};

    ScriptedSdoCard card = measuredShapeBCard();
    for (const std::uint16_t fid : {puKdf, trustedPuKdf, cdf, trustedCdf, usefulCdf, publicKey, applicationCertificate,
                                    firstIssuerCertificate, secondIssuerCertificate})
        card.parentOf[fid] = card.applicationDf;
    card.parentOf[signatureCertificate] = 0x0DF5;

    card.files[odf] = joined({card.files[odf], odfEntry(0xA1, puKdf), odfEntry(0xA2, trustedPuKdf), odfEntry(0xA4, cdf),
                              odfEntry(0xA5, trustedCdf), odfEntry(0xA6, usefulCdf)});
    card.files[cdf] = joined(
        {certificateRecordAt(0x46, inSignatureDf), certificateRecordAt(0x47, inApplication(applicationCertificate))});
    card.files[trustedCdf] = certificateRecordAt(0x81, inApplication(firstIssuerCertificate));
    card.files[usefulCdf] = certificateRecordAt(0x82, inApplication(secondIssuerCertificate));
    card.files[puKdf] = publicKeyRecord({0x47}, 0x47, PublicKeyAtPath{inApplication(publicKey)});
    card.files[trustedPuKdf] = publicKeyRecord({0x91}, 0x11, PublicKeyAtPath{inApplication(publicKey)});

    const auto filled = [](const std::vector<std::uint8_t>& object, std::size_t size) {
        return withFilling(object, size > object.size() ? size - object.size() : 0);
    };
    card.files[publicKey] = filled(spkiOf(application.certDer), kCardPublicKeyFileSize);
    card.files[applicationCertificate] = filled(application.certDer, kCardCertificateFileSize);
    card.files[firstIssuerCertificate] = filled(issuer(0).certDer, kCardCertificateFileSize);
    card.files[secondIssuerCertificate] = filled(issuer(1).certDer, kCardCertificateFileSize);
    card.files[signatureCertificate] = filled(signing.certDer, kCardCertificateFileSize);
    return card;
}

/// A new value of that card's signature PIN once out of transport mode. Made up.
inline constexpr std::string_view kSignaturePinInUseValue = "975310";

/// The card with its files as a holder has it in use: the signature PIN out
/// of transport mode, its key activated, six uses of the unblocking code gone.
inline ScriptedSdoCard secondSuiteCardInUse()
{
    ScriptedSdoCard card = secondSuiteCardWithItsFiles();
    auto& pin = card.pin(0x92);
    pin.transportAuthId = 0x00;
    pin.value.assign(kSignaturePinInUseValue.begin(), kSignaturePinInUseValue.end());
    card.setKeyLcs(0x05);
    card.pin(0x93).usesLeft = 24;
    return card;
}

/// The ids the three PINs of that card are published under: the user PIN and
/// the unblocking code, of the whole card, and the signature PIN, of the
/// signature DF. The card access number is not in the table: one plugin lists
/// it and the other does not, and neither reads a state for it.
inline const LibreSCRS::Plugin::PinId kScenarioUserPin{0x86, LibreSCRS::Plugin::PinScope::Global, {}};
inline const LibreSCRS::Plugin::PinId kScenarioSignaturePin{0x92, LibreSCRS::Plugin::PinScope::Df, {0x0D, 0xF5}};
inline const LibreSCRS::Plugin::PinId kScenarioUnblockingCode{0x93, LibreSCRS::Plugin::PinScope::Global, {}};

/// The directory ids of the card's two keys: the signature key, under the
/// signature PIN, and the key of the application, under the user PIN. They
/// name the key in a failure message; a key is found by its identity.
inline const std::vector<std::uint8_t> kScenarioSignatureKey{0x46};
inline const std::vector<std::uint8_t> kScenarioApplicationKey{0x47};

// ── the cards of the search for authentication states ───────────────────────
//
// The measured card with certificates, changed in one condition or one
// object each, for the cases that tell what a search that asks only each
// condition's own number may conclude.

/// The user PIN's change condition names the PIN's own identifier, the
/// number its object holds in the root: asking that number finds the PIN.
inline ScriptedSdoCard cardWhoseUserPinChangeNamesItsOwnNumber()
{
    ScriptedSdoCard card = secondSuiteCardWithCertificates();
    card.setAcl(ScriptedSdoCard::kMf, 0x06, {0x00, 0x06, 0x13, 0x00, 0x0C});
    return card;
}

/// The signature PIN's change condition names the unblocking code's
/// identifier, which no object of the signature DF defines: only the other
/// PIN is granted the change.
inline ScriptedSdoCard cardWhoseSignaturePinChangeNamesTheUnblockingCode()
{
    ScriptedSdoCard card = secondSuiteCardWithCertificates();
    card.setAcl(0x0DF5, 0x12, {0x00, 0x03, 0x29, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05});
    return card;
}

/// The signature PIN's unblock condition names the unblocking code's
/// identifier, which no object of the signature DF defines.
inline ScriptedSdoCard cardWhoseSignaturePinUnblockNamesTheUnblockingCode()
{
    ScriptedSdoCard card = secondSuiteCardWithCertificates();
    card.setAcl(0x0DF5, 0x12, {0x00, 0x2C, 0x03, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05});
    return card;
}

/// The authentication state that defines 29 held under the number 2C of the
/// signature DF instead of its own: the answer for 2C is the object 29 is
/// looked for by.
inline ScriptedSdoCard cardWhoseStateOf29IsHeldUnder2C()
{
    ScriptedSdoCard card = secondSuiteCardWithCertificates();
    ScriptedSdoCard::Object moved = card.object(0x0DF5, 0x29);
    moved.orf = 0x2C;
    card.objects[0x0DF5].erase(0x29);
    card.objects[0x0DF5][0x2C] = moved;
    return card;
}

/// What a rig answers in the card's place so that the control part of the
/// object @p object of the DF @p df is refused with @p statusWord: the same
/// number in another DF is answered by the card. @p card is the card the rig
/// answers from, read for its current DF; every refusal given is counted in
/// @p answered.
inline std::function<
    std::optional<LibreSCRS::SmartCard::Internal::APDUResponse>(const LibreSCRS::SmartCard::Internal::APDUCommand&)>
controlPartRefusedIn(const ScriptedSdoCard* card, std::uint16_t df, std::uint8_t object, std::uint16_t statusWord,
                     std::shared_ptr<std::size_t> answered)
{
    return [=](const LibreSCRS::SmartCard::Internal::APDUCommand& cmd)
               -> std::optional<LibreSCRS::SmartCard::Internal::APDUResponse> {
        const auto& q = cmd.data;
        const bool controlQuery = cmd.ins == 0xCB && cmd.p1 == 0x3F && cmd.p2 == 0xFF && q.size() == 10 &&
                                  q[0] == 0x4D && q[4] == 0xBF && q[8] == 0x62;
        if (!controlQuery || q[6] != object || card->currentDf() != df)
            return std::nullopt;
        if (answered)
            ++*answered;
        return LibreSCRS::SmartCard::Internal::APDUResponse{
            {}, static_cast<std::uint8_t>(statusWord >> 8), static_cast<std::uint8_t>(statusWord)};
    };
}

/// What both plugins publish for one PIN.
struct PinExpectation
{
    LibreSCRS::Plugin::PinId id;
    /// False: the PIN is not in the list at all, and nothing below is asked.
    bool listed = true;
    LibreSCRS::Plugin::PinState state = LibreSCRS::Plugin::PinState::Unknown;
    std::optional<int> retriesLeft;
    std::optional<int> retriesMax;
};

/// What both plugins publish for one key.
struct KeyExpectation
{
    /// Who the key is: the identity of the key its certificate certifies.
    LibreSCRS::Plugin::KeyId id;
    /// The directory id of its record, for a failure message only.
    std::vector<std::uint8_t> cardId;
    bool activationPending = false;
    bool canSign = false;
    bool canDecipher = false;
    bool canDerive = false;
    bool canSignPss = false;
    /// True: the key names no PIN a plugin could present.
    bool protectionUnknown = false;
};

/// A status word the card answers the query for the usage part of one PIN
/// object with, in place of that part. It carries no data and changes nothing
/// on the card.
struct UsageRefusal
{
    std::uint8_t object = 0; ///< Second byte of the object's identifier.
    std::uint16_t statusWord = 0;
};

/// One state of the card and what is published for it.
struct StateScenario
{
    std::string name;
    /// Turns the measured card with certificates into the state.
    std::function<void(ScriptedSdoCard&)> change;
    std::optional<UsageRefusal> usageRefusal;
    std::vector<PinExpectation> pins;
    std::vector<KeyExpectation> keys;
};

inline std::ostream& operator<<(std::ostream& out, const StateScenario& scenario)
{
    return out << scenario.name;
}

/// The card of @p scenario.
inline ScriptedSdoCard cardOf(const StateScenario& scenario)
{
    ScriptedSdoCard card = secondSuiteCardWithCertificates();
    if (scenario.change)
        scenario.change(card);
    return card;
}

/// What a rig answers in the card's place for @p scenario: the status word of
/// its refusal for the usage query of that one object, nothing for any other
/// command. Empty when the scenario refuses nothing. Every answer given is
/// counted in @p answered: a scenario that refuses must be seen to have
/// refused, or its state came about some other way.
inline std::function<
    std::optional<LibreSCRS::SmartCard::Internal::APDUResponse>(const LibreSCRS::SmartCard::Internal::APDUCommand&)>
answeredInsteadIn(const StateScenario& scenario, std::shared_ptr<std::size_t> answered)
{
    if (!scenario.usageRefusal)
        return {};
    return [refusal = *scenario.usageRefusal,
            answered = std::move(answered)](const LibreSCRS::SmartCard::Internal::APDUCommand& cmd)
               -> std::optional<LibreSCRS::SmartCard::Internal::APDUResponse> {
        const auto& q = cmd.data;
        const bool usageQuery = cmd.ins == 0xCB && cmd.p1 == 0x3F && cmd.p2 == 0xFF && q.size() == 11 && q[0] == 0x4D &&
                                q[4] == 0xBF && q[8] == 0x7F && q[9] == 0x41;
        if (!usageQuery || q[6] != refusal.object)
            return std::nullopt;
        if (answered)
            ++*answered;
        return LibreSCRS::SmartCard::Internal::APDUResponse{
            {}, static_cast<std::uint8_t>(refusal.statusWord >> 8), static_cast<std::uint8_t>(refusal.statusWord)};
    };
}

/// The table. Every scenario lists all three PINs and both keys.
inline const std::vector<StateScenario>& secondSuiteStateScenarios()
{
    using LibreSCRS::Plugin::PinState;
    using Pins = std::vector<PinExpectation>;
    using Keys = std::vector<KeyExpectation>;
    constexpr std::uint8_t userPin = 0x86, signaturePin = 0x92;
    constexpr std::uint8_t userPinObject = 0x06, unblockingCodeObject = 0x13;

    // The card as it was read: the signature PIN in transport mode, its key deactivated.
    const PinExpectation user{kScenarioUserPin, true, PinState::Operational, 3, 3};
    const PinExpectation signature{kScenarioSignaturePin, true, PinState::Transport, 3, 3};
    const PinExpectation unblocking{kScenarioUnblockingCode, true, PinState::Operational, 5, 5};
    const auto signatureKeyId = keyIdOf(secondSuiteSignatureCertificateKey().certDer);
    const auto applicationKeyId = keyIdOf(secondSuiteApplicationCertificateKey().certDer);
    const KeyExpectation signatureKey{signatureKeyId, kScenarioSignatureKey, true, true, false, false, false, false};
    const KeyExpectation applicationKey{
        applicationKeyId, kScenarioApplicationKey, false, true, false, false, false, false};

    const auto signatureKeyWith = [&signatureKey](auto change) {
        KeyExpectation key = signatureKey;
        change(key);
        return key;
    };
    const KeyExpectation activeSignatureKey = signatureKeyWith([](KeyExpectation& k) { k.activationPending = false; });
    const KeyExpectation unusableSignatureKey = signatureKeyWith([](KeyExpectation& k) {
        k.activationPending = false;
        k.canSign = false;
    });

    static const std::vector<StateScenario> scenarios{
        {"TheMeasuredState", {}, {}, Pins{user, signature, unblocking}, Keys{signatureKey, applicationKey}},
        {"TheUserPinBlocked",
         [](ScriptedSdoCard& card) { card.blockPin(userPin); },
         {},
         Pins{{kScenarioUserPin, true, PinState::Blocked, 0, 3}, signature, unblocking},
         Keys{signatureKey, applicationKey}},
        // No method of the card takes a PIN out of transport mode without presenting it: the field is set here.
        {"TheSignaturePinOutOfTransportMode",
         [](ScriptedSdoCard& card) { card.pin(signaturePin).transportAuthId = 0x00; },
         {},
         Pins{user, {kScenarioSignaturePin, true, PinState::Operational, 3, 3}, unblocking},
         Keys{signatureKey, applicationKey}},
        {"TheSignatureKeyActive",
         [](ScriptedSdoCard& card) { card.setKeyLcs(0x05); },
         {},
         Pins{user, signature, unblocking},
         Keys{activeSignatureKey, applicationKey}},
        {"TheSignatureKeyWithoutALifeCycle",
         [](ScriptedSdoCard& card) { card.setKeyLcs(std::nullopt); },
         {},
         Pins{user, signature, unblocking},
         Keys{activeSignatureKey, applicationKey}},
        {"TheSignatureKeyBeingInitialised",
         [](ScriptedSdoCard& card) { card.setKeyLcs(0x03); },
         {},
         Pins{user, signature, unblocking},
         Keys{unusableSignatureKey, applicationKey}},
        {"TheSignatureKeyTerminated",
         [](ScriptedSdoCard& card) { card.setKeyLcs(0x0F); },
         {},
         Pins{user, signature, unblocking},
         Keys{unusableSignatureKey, applicationKey}},
        {"TheSignaturePinBeingInitialised",
         [](ScriptedSdoCard& card) { card.setPinLcs(signaturePin, 0x03); },
         {},
         Pins{user, {kScenarioSignaturePin, false, PinState::Unknown, {}, {}}, unblocking},
         Keys{signatureKeyWith([](KeyExpectation& k) {
                  k.protectionUnknown = true;
                  k.canSign = false;
              }),
              applicationKey}},
        {"TheUnblockingCodeWithoutUses",
         [](ScriptedSdoCard& card) { card.exhaustPukUses(); },
         {},
         Pins{user, signature, {kScenarioUnblockingCode, true, PinState::Blocked, 5, 5}},
         Keys{signatureKey, applicationKey}},
        // The control part of the signature PIN names no tries left; its usage part says transport mode.
        {"NoTriesCounterAndTransportMode",
         [](ScriptedSdoCard& card) { card.pin(signaturePin).retriesLeft.reset(); },
         {},
         Pins{user, {kScenarioSignaturePin, true, PinState::Transport, {}, 3}, unblocking},
         Keys{signatureKey, applicationKey}},
        // The control part of the user PIN gives a maximum of no tries: published as the card gives it.
        {"AMaximumOfNoTries",
         [](ScriptedSdoCard& card) { card.pin(userPin).retriesMax = 0; },
         {},
         Pins{{kScenarioUserPin, true, PinState::Operational, 3, 0}, signature, unblocking},
         Keys{signatureKey, applicationKey}},
        // The user PIN has no tries left, and the card refuses the query for its usage part.
        {"NoTriesLeftAndTheUsagePartRefused", [](ScriptedSdoCard& card) { card.blockPin(userPin); },
         UsageRefusal{userPinObject, 0x6982},
         Pins{{kScenarioUserPin, true, PinState::Blocked, 0, 3}, signature, unblocking},
         Keys{signatureKey, applicationKey}},
        // The unblocking code has no uses left, and the card refuses the query for its usage part: its tries
        // are the card's count all the same.
        {"NoUsesLeftAndTheUsagePartRefused", [](ScriptedSdoCard& card) { card.exhaustPukUses(); },
         UsageRefusal{unblockingCodeObject, 0x6982},
         Pins{user, signature, {kScenarioUnblockingCode, true, PinState::Blocked, 5, 5}},
         Keys{signatureKey, applicationKey}},
    };
    return scenarios;
}

/// Judges the PIN list @p entries a plugin answered for @p scenario.
inline void expectPinsOf(const StateScenario& scenario, const std::vector<LibreSCRS::Plugin::PinStatusEntry>& entries)
{
    for (const PinExpectation& expected : scenario.pins) {
        SCOPED_TRACE("PIN reference " + std::to_string(expected.id.reference));
        const auto named = [&](const LibreSCRS::Plugin::PinStatusEntry& e) { return e.id == expected.id; };
        const auto at = std::find_if(entries.begin(), entries.end(), named);
        if (!expected.listed) {
            EXPECT_EQ(at, entries.end()) << "the PIN is listed";
            continue;
        }
        ASSERT_NE(at, entries.end()) << "the PIN is not listed";
        EXPECT_EQ(std::count_if(entries.begin(), entries.end(), named), 1) << "the id names more than one entry";
        EXPECT_EQ(at->state, expected.state);
        EXPECT_EQ(at->retriesLeft, expected.retriesLeft);
        EXPECT_EQ(at->retriesMax, expected.retriesMax);
    }
}

/// Judges the keys @p keys a plugin answered for @p scenario.
inline void expectKeysOf(const StateScenario& scenario, const std::vector<LibreSCRS::Plugin::KeyData>& keys)
{
    EXPECT_EQ(keys.size(), scenario.keys.size());
    for (const KeyExpectation& expected : scenario.keys) {
        SCOPED_TRACE("key " + std::to_string(expected.cardId.empty() ? 0 : expected.cardId.front()));
        const auto at = std::find_if(keys.begin(), keys.end(),
                                     [&](const LibreSCRS::Plugin::KeyData& k) { return k.id == expected.id; });
        ASSERT_NE(at, keys.end()) << "no key is described under that identity";
        EXPECT_EQ(at->activationPending, expected.activationPending);
        EXPECT_EQ(at->canSign, expected.canSign);
        EXPECT_EQ(at->canDecipher, expected.canDecipher);
        EXPECT_EQ(at->canDerive, expected.canDerive);
        EXPECT_EQ(at->canSignPss, expected.canSignPss);
        EXPECT_EQ(at->protection == LibreSCRS::Plugin::KeyProtection::Unknown, expected.protectionUnknown);
    }
}

} // namespace LibreSCRS::TestSupport
