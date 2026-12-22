// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief How the opensc-plugin names keys and PINs and pairs certificates
///        with keys, over synthetic sc_pkcs15 objects.
///
/// Pure struct construction, no card: the rules are functions of what OpenSC
/// already parsed, and the two reads the key table makes (a public key, a
/// certificate) are injected. The test target compiles the plugin translation
/// unit directly, like the other opensc-plugin seam tests.

#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>

#include <libopensc/opensc.h>
#include <libopensc/pkcs15.h>

#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <ec_test_key.h>
#include <log_capture.h>
#include <pin_id_vectors.h>
#include <rsa_test_key.h>
#include <test_certificate.h>

#include "opensc_pin_classification.h"
#include "opensc_session.h"

// Internal seam defined in lib/opensc-plugin/src/opensc_card_plugin.cpp
// (compiled into this test binary).
namespace LibreSCRS::OpenSc {
std::vector<LibreSCRS::Plugin::PinStatusEntry> buildPinStatusEntries(const sc_pkcs15_card_t& card,
                                                                     sc_pkcs15_object_t* const* pinObjs, int pinCount,
                                                                     const char* driverShortName,
                                                                     std::span<const LibreSCRS::Plugin::KeyData> keys);
} // namespace LibreSCRS::OpenSc

using LibreSCRS::OpenSc::CardRead;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::Pairing;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinScope;

namespace {

sc_path_t pathOf(const std::vector<std::uint8_t>& bytes)
{
    sc_path_t path{};
    // std::copy and not memcpy: an empty vector's data() may be null, and
    // memcpy takes no null source even for zero bytes.
    std::copy(bytes.begin(), bytes.end(), path.value);
    path.len = bytes.size();
    path.type = SC_PATH_TYPE_PATH;
    return path;
}

sc_pkcs15_id idOf(std::uint8_t value)
{
    sc_pkcs15_id id{};
    id.value[0] = value;
    id.len = 1;
    return id;
}

const std::vector<std::uint8_t> kApplication{0x3F, 0x00, 0x50, 0x15};
const std::vector<std::uint8_t> kCertificateFile{0x3F, 0x00, 0x50, 0x15, 0x43, 0x01};
const std::vector<std::uint8_t> kPublicKeyFile{0x3F, 0x00, 0x50, 0x15, 0x44, 0x01};

constexpr unsigned int kLocalPin = SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_LOCAL;

/// The parsed objects of one card, the way OpenSC hands them to the plugin.
/// Nothing here is OpenSC-allocated.
struct ParsedCard
{
    explicit ParsedCard(const std::vector<std::uint8_t>& applicationPath = kApplication)
    {
        application.path = pathOf(applicationPath);
        p15.file_app = &application;
    }

    sc_pkcs15_object_t* addPin(std::uint8_t id, int reference, unsigned int flags,
                               const std::vector<std::uint8_t>& path = {})
    {
        auto& info = pinInfos.emplace_back();
        info.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
        info.auth_id = idOf(id);
        info.attrs.pin.reference = reference;
        info.attrs.pin.flags = flags;
        info.path = pathOf(path);
        info.tries_left = 3;
        auto& object = objects.emplace_back();
        object.type = SC_PKCS15_TYPE_AUTH_PIN;
        object.data = &info;
        pins.push_back(&object);
        return &object;
    }

    sc_pkcs15_object_t* addKey(unsigned int type, std::uint8_t id, std::optional<std::uint8_t> authId,
                               unsigned int usage, std::size_t bits = 2048)
    {
        auto& info = keyInfos.emplace_back();
        info.id = idOf(id);
        info.usage = usage;
        info.key_reference = id;
        if (type == SC_PKCS15_TYPE_PRKEY_EC)
            info.field_length = bits;
        else
            info.modulus_length = bits;
        auto& object = objects.emplace_back();
        object.type = type;
        object.data = &info;
        if (authId)
            object.auth_id = idOf(*authId);
        keys.push_back(&object);
        return &object;
    }

    sc_pkcs15_object_t* addPublicKey(std::uint8_t id, const std::vector<std::uint8_t>& path)
    {
        auto& info = publicKeyInfos.emplace_back();
        info.id = idOf(id);
        info.path = pathOf(path);
        auto& object = objects.emplace_back();
        object.type = SC_PKCS15_TYPE_PUBKEY_RSA;
        object.data = &info;
        publicKeys.push_back(&object);
        return &object;
    }

    sc_pkcs15_object_t* addCertificate(std::uint8_t id, const std::vector<std::uint8_t>& path = kCertificateFile)
    {
        auto& info = certificateInfos.emplace_back();
        info.id = idOf(id);
        info.path = pathOf(path);
        auto& object = objects.emplace_back();
        object.type = SC_PKCS15_TYPE_CERT_X509;
        object.data = &info;
        certificates.push_back(&object);
        return &object;
    }

    [[nodiscard]] LibreSCRS::OpenSc::CardObjects parsed() const
    {
        return {keys, publicKeys, certificates, pins};
    }

    sc_file_t application{};
    sc_pkcs15_card_t p15{};
    std::deque<sc_pkcs15_auth_info_t> pinInfos;
    std::deque<sc_pkcs15_prkey_info_t> keyInfos;
    std::deque<sc_pkcs15_pubkey_info_t> publicKeyInfos;
    std::deque<sc_pkcs15_cert_info_t> certificateInfos;
    std::deque<sc_pkcs15_object_t> objects;
    std::vector<sc_pkcs15_object_t*> keys;
    std::vector<sc_pkcs15_object_t*> publicKeys;
    std::vector<sc_pkcs15_object_t*> certificates;
    std::vector<sc_pkcs15_object_t*> pins;
};

/// What the card answers when the key table reads an object: per object, an
/// outcome and the bytes that come with CardRead::Read.
struct ScriptedReads
{
    void answer(const sc_pkcs15_object_t* object, CardRead outcome, std::vector<std::uint8_t> bytes = {})
    {
        answers[object] = {outcome, std::move(bytes)};
    }

    [[nodiscard]] LibreSCRS::OpenSc::KeyTableSources sources()
    {
        const auto read = [this](const sc_pkcs15_object_t& object, std::vector<std::uint8_t>& out) {
            ++reads[&object];
            const auto it = answers.find(&object);
            if (it == answers.end())
                return CardRead::NoVerdict;
            out = it->second.second;
            return it->second.first;
        };
        return {read, read};
    }

    std::map<const sc_pkcs15_object_t*, std::pair<CardRead, std::vector<std::uint8_t>>> answers;
    std::map<const sc_pkcs15_object_t*, int> reads;
};

constexpr unsigned int kSign = SC_PKCS15_PRKEY_USAGE_SIGN;

} // namespace

// A public key object is the card's own copy of the key only when nothing
// made it from a certificate.
TEST(OpenscKeyPairing, IndependentSourceRule)
{
    const std::vector<sc_path_t> certificatePaths{pathOf(kCertificateFile)};
    std::uint8_t value[] = {0x30, 0x00};
    int emulator = 0; // what obj->emulated points to is the emulator's business

    struct Row
    {
        const char* name;
        bool cardEmulated;
        bool objectEmulated;
        bool spki;
        bool raw;
        std::vector<std::uint8_t> path;
        bool expected;
    };
    const Row rows[] = {
        {"a record that names its own file", false, false, false, false, kPublicKeyFile, true},
        {"a record that carries the key as an spki", false, false, true, false, {}, true},
        {"a record that carries the key raw", false, false, false, true, {}, true},
        {"a record with neither a file nor a value", false, false, false, false, {}, false},
        {"a record that names a certificate's file", false, false, false, false, kCertificateFile, false},
        {"an object the emulator made", true, true, false, false, kPublicKeyFile, false},
        {"an emulated card's spki value", true, false, true, false, {}, false},
        {"an emulated card's raw value", true, false, false, true, {}, false},
        {"an emulated card's record that names its own file", true, false, false, false, kPublicKeyFile, true},
    };
    ASSERT_EQ(std::size(rows), 9U);
    for (const auto& row : rows) {
        SCOPED_TRACE(row.name);
        sc_pkcs15_pubkey_info_t info{};
        info.path = pathOf(row.path);
        if (row.spki) {
            info.direct.spki.value = value;
            info.direct.spki.len = sizeof value;
        }
        if (row.raw) {
            info.direct.raw.value = value;
            info.direct.raw.len = sizeof value;
        }
        sc_pkcs15_object_t object{};
        object.type = SC_PKCS15_TYPE_PUBKEY_RSA;
        object.data = &info;
        if (row.objectEmulated)
            object.emulated = &emulator;

        EXPECT_EQ(LibreSCRS::OpenSc::isIndependentPublicKey(object, row.cardEmulated, certificatePaths), row.expected);
    }
}

// The rows every plugin names the same way, through this plugin's reading of
// an OpenSC auth object.
TEST(OpenscKeyPairing, PinIdVectors)
{
    for (const auto& vector : LibreSCRS::TestSupport::pinIdVectors()) {
        SCOPED_TRACE(vector.name);
        ParsedCard card(vector.applicationPath);
        const auto* pin = card.addPin(0x01, vector.reference,
                                      SC_PKCS15_PIN_FLAG_INITIALIZED | (vector.local ? SC_PKCS15_PIN_FLAG_LOCAL : 0U),
                                      vector.recordPath);

        EXPECT_EQ(LibreSCRS::OpenSc::pinIdOf(card.p15, *pin), vector.expected);
    }
}

// What OpenSC's own decoder leaves for a local PIN whose record carries no
// path, and a card OpenSC gave no application file.
TEST(OpenscKeyPairing, PinIdOfTheShapesOnlyOpenScProduces)
{
    {
        // No path, the application's AID written beside it.
        ParsedCard card;
        auto* pin = card.addPin(0x01, 0x92, kLocalPin);
        auto* info = static_cast<sc_pkcs15_auth_info_t*>(pin->data);
        info->path.aid.len = 4;
        info->path.aid.value[0] = 0xA0;
        EXPECT_EQ(LibreSCRS::OpenSc::pinIdOf(card.p15, *pin), (PinId{0x92, PinScope::Application, {}}));
    }
    {
        ParsedCard card;
        card.p15.file_app = nullptr;
        const auto* pin = card.addPin(0x01, 0x92, kLocalPin);
        EXPECT_EQ(LibreSCRS::OpenSc::pinIdOf(card.p15, *pin), (PinId{0x92, PinScope::Application, {}}));
    }
    {
        // Without an application file there is nothing a path could equal.
        ParsedCard card;
        card.p15.file_app = nullptr;
        const auto* pin = card.addPin(0x01, 0x92, kLocalPin, kApplication);
        EXPECT_EQ(LibreSCRS::OpenSc::pinIdOf(card.p15, *pin), (PinId{0x92, PinScope::Df, {0x50, 0x15}}));
    }
}

TEST(OpenscKeyPairing, KeyProtectionFromAuthId)
{
    ParsedCard card;
    card.addPin(0x01, 0x92, kLocalPin, {0x3F, 0x00, 0x0D, 0xF5});
    const auto pins = LibreSCRS::OpenSc::pinTableOf(card.p15, card.pins.data(), static_cast<int>(card.pins.size()));
    ASSERT_EQ(pins.size(), 1U);
    const auto policyOf = [&](const sc_pkcs15_object_t& key) {
        return LibreSCRS::OpenSc::keyPolicyOf(key, pins, /*cardEcFlags=*/0, /*cardRsaFlags=*/SC_ALGORITHM_RSA_RAW);
    };
    constexpr unsigned int kEveryUse = SC_PKCS15_PRKEY_USAGE_SIGN | SC_PKCS15_PRKEY_USAGE_DECRYPT;

    {
        // No PIN object guards it and the card does not ask per operation.
        const auto policy = policyOf(*card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x10, std::nullopt, kEveryUse));
        EXPECT_EQ(policy.protection, KeyProtection::None);
        EXPECT_FALSE(policy.pin.has_value());
        EXPECT_TRUE(policy.canSign);
        EXPECT_TRUE(policy.canDecipher);
        EXPECT_TRUE(policy.canSignPss);
        EXPECT_FALSE(policy.alwaysAuthenticate);
        EXPECT_EQ(policy.cardId, (std::vector<std::uint8_t>{0x10}));
    }
    {
        const auto policy = policyOf(*card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x11, 0x01, kEveryUse));
        EXPECT_EQ(policy.protection, KeyProtection::Pin);
        EXPECT_EQ(policy.pin, (PinId{0x92, PinScope::Df, {0x0D, 0xF5}}));
        EXPECT_TRUE(policy.canSign);
        EXPECT_TRUE(policy.canDecipher);
    }
    const auto expectOfferedForNothing = [](const LibreSCRS::Plugin::KeyData& policy) {
        EXPECT_EQ(policy.protection, KeyProtection::Unknown);
        EXPECT_FALSE(policy.pin.has_value());
        EXPECT_FALSE(policy.canSign);
        EXPECT_FALSE(policy.canDecipher);
        EXPECT_FALSE(policy.canDerive);
        EXPECT_FALSE(policy.canSignPss);
    };
    {
        // It names a PIN the card does not have.
        expectOfferedForNothing(policyOf(*card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x12, 0x7F, kEveryUse)));
    }
    {
        // The card wants a PIN for every operation and names none.
        auto* key = card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x13, std::nullopt, kEveryUse);
        key->user_consent = 1;
        const auto policy = policyOf(*key);
        expectOfferedForNothing(policy);
        EXPECT_TRUE(policy.alwaysAuthenticate);
    }
}

// A PIN that cannot be told from another is not the key's: two PIN records
// that come to one id, or two PIN objects under the id the key names. The
// key is offered for nothing, as with a PIN the card does not have.
TEST(OpenscKeyPairing, AKeyWhosePinCannotBeToldFromAnotherIsUnknown)
{
    constexpr unsigned int kEveryUse = SC_PKCS15_PRKEY_USAGE_SIGN | SC_PKCS15_PRKEY_USAGE_DECRYPT;
    const auto expectOfferedForNothing = [](const ParsedCard& card, const sc_pkcs15_object_t& key) {
        const auto pins = LibreSCRS::OpenSc::pinTableOf(card.p15, card.pins.data(), static_cast<int>(card.pins.size()));
        ASSERT_EQ(pins.size(), 2U);
        const auto policy = LibreSCRS::OpenSc::keyPolicyOf(key, pins, /*cardEcFlags=*/0, SC_ALGORITHM_RSA_RAW);
        EXPECT_EQ(policy.protection, KeyProtection::Unknown);
        EXPECT_FALSE(policy.pin.has_value());
        EXPECT_FALSE(policy.canSign);
        EXPECT_FALSE(policy.canDecipher);
        EXPECT_FALSE(policy.canDerive);
        EXPECT_FALSE(policy.canSignPss);
    };
    for (const auto& vector : LibreSCRS::TestSupport::sharedPinIdVectors()) {
        SCOPED_TRACE(vector.name);
        ParsedCard card(vector.first.applicationPath);
        const auto flagsOf = [](const LibreSCRS::TestSupport::PinIdVector& row) {
            return SC_PKCS15_PIN_FLAG_INITIALIZED | (row.local ? SC_PKCS15_PIN_FLAG_LOCAL : 0U);
        };
        const auto* first = card.addPin(0x01, vector.first.reference, flagsOf(vector.first), vector.first.recordPath);
        const auto* second =
            card.addPin(0x02, vector.second.reference, flagsOf(vector.second), vector.second.recordPath);
        ASSERT_EQ(LibreSCRS::OpenSc::pinIdOf(card.p15, *first), vector.first.expected);
        ASSERT_EQ(LibreSCRS::OpenSc::pinIdOf(card.p15, *second), vector.second.expected);
        ASSERT_EQ(vector.first.expected, vector.second.expected);

        expectOfferedForNothing(card, *card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x10, 0x01, kEveryUse));
        expectOfferedForNothing(card, *card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x11, 0x02, kEveryUse));
    }
    {
        // Two PIN objects under one object id, each with an id of its own.
        ParsedCard card;
        card.addPin(0x01, 0x92, kLocalPin, {0x3F, 0x00, 0x0D, 0xF5});
        card.addPin(0x01, 0x93, kLocalPin, {0x3F, 0x00, 0x0D, 0xF5});
        expectOfferedForNothing(card, *card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x10, 0x01, kEveryUse));
    }
    {
        // Control: two PINs that differ, each named by one key.
        ParsedCard card;
        card.addPin(0x01, 0x92, kLocalPin, {0x3F, 0x00, 0x0D, 0xF5});
        card.addPin(0x02, 0x93, kLocalPin, {0x3F, 0x00, 0x0D, 0xF5});
        const auto pins = LibreSCRS::OpenSc::pinTableOf(card.p15, card.pins.data(), 2);
        const auto policy = LibreSCRS::OpenSc::keyPolicyOf(
            *card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x10, 0x02, kEveryUse), pins, 0, SC_ALGORITHM_RSA_RAW);
        EXPECT_EQ(policy.protection, KeyProtection::Pin);
        EXPECT_EQ(policy.pin, (PinId{0x93, PinScope::Df, {0x0D, 0xF5}}));
    }
}

// A key whose PIN the card says is not active has no PIN this plugin could
// present: it is offered for nothing and names no PIN, as with a PIN the card
// does not have. Only the PIN the key names counts, and with no PIN known to
// be inactive the key is described as it always was.
TEST(OpenscKeyPairing, AKeyWhosePinIsInactiveIsUnknown)
{
    ParsedCard card;
    card.addPin(0x01, 0x92, kLocalPin, {0x3F, 0x00, 0x0D, 0xF5});
    card.addPin(0x02, 0x86, 0, {});
    const auto pins = LibreSCRS::OpenSc::pinTableOf(card.p15, card.pins.data(), static_cast<int>(card.pins.size()));
    ASSERT_EQ(pins.size(), 2U);
    constexpr unsigned int kEveryUse = SC_PKCS15_PRKEY_USAGE_SIGN | SC_PKCS15_PRKEY_USAGE_DECRYPT;
    const auto* key = card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x11, 0x01, kEveryUse);
    const auto policyWith = [&](const std::vector<PinId>& inactive) {
        return LibreSCRS::OpenSc::keyPolicyOf(*key, pins, inactive, /*cardEcFlags=*/0, SC_ALGORITHM_RSA_RAW);
    };
    const auto asAlways = LibreSCRS::OpenSc::keyPolicyOf(*key, pins, /*cardEcFlags=*/0, SC_ALGORITHM_RSA_RAW);
    ASSERT_EQ(asAlways.protection, KeyProtection::Pin);
    ASSERT_EQ(asAlways.pin, std::optional<PinId>{pins[0].id});
    ASSERT_TRUE(asAlways.canSign);

    const auto inactive = policyWith({pins[0].id});
    EXPECT_EQ(inactive.protection, KeyProtection::Unknown);
    EXPECT_FALSE(inactive.pin.has_value());
    EXPECT_FALSE(inactive.canSign);
    EXPECT_FALSE(inactive.canDecipher);
    EXPECT_FALSE(inactive.canDerive);
    EXPECT_FALSE(inactive.canSignPss);
    EXPECT_EQ(inactive.label, asAlways.label);
    EXPECT_EQ(inactive.cardId, asAlways.cardId);
    EXPECT_EQ(inactive.alwaysAuthenticate, asAlways.alwaysAuthenticate);

    EXPECT_EQ(policyWith({}), asAlways);
    EXPECT_EQ(policyWith({pins[1].id}), asAlways) << "another PIN of the card is inactive, not the key's";

    // A key no PIN guards is not touched by any PIN's state.
    const auto* open = card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x10, std::nullopt, kEveryUse);
    EXPECT_EQ(
        LibreSCRS::OpenSc::keyPolicyOf(*open, pins, std::vector<PinId>{pins[0].id, pins[1].id}, 0, SC_ALGORITHM_RSA_RAW)
            .protection,
        KeyProtection::None);
}

// The PinId a key is published with is the one its PIN is listed under: both
// read the one PIN table.
TEST(OpenscKeyPairing, TablePinIdIsTheDepositKey)
{
    struct Row
    {
        const char* name;
        std::vector<std::uint8_t> pinPath;
        PinId expected;
    };
    const Row rows[] = {
        {"a PIN whose path is the application's", kApplication, PinId{0x92, PinScope::Application, {}}},
        {"a PIN in a DF below", {0x3F, 0x00, 0x0D, 0xF5}, PinId{0x92, PinScope::Df, {0x0D, 0xF5}}},
    };
    for (const auto& row : rows) {
        SCOPED_TRACE(row.name);
        ParsedCard card;
        card.addPin(0x01, 0x92, kLocalPin, row.pinPath);
        const auto* key = card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x10, 0x01, kSign);
        const auto pinCount = static_cast<int>(card.pins.size());

        const auto pins = LibreSCRS::OpenSc::pinTableOf(card.p15, card.pins.data(), pinCount);
        const auto policy = LibreSCRS::OpenSc::keyPolicyOf(*key, pins, 0, 0);
        const auto listed = LibreSCRS::OpenSc::buildPinStatusEntries(card.p15, card.pins.data(), pinCount, nullptr, {});

        ASSERT_EQ(listed.size(), 1U);
        ASSERT_TRUE(policy.pin.has_value());
        EXPECT_EQ(*policy.pin, row.expected);
        EXPECT_EQ(listed[0].id, row.expected);
        EXPECT_EQ(*policy.pin, listed[0].id);
    }
}

TEST(OpenscKeyPairing, CanDecipherWith)
{
    ParsedCard card;
    EXPECT_TRUE(LibreSCRS::OpenSc::canDecipherWith(
        *card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x10, std::nullopt, SC_PKCS15_PRKEY_USAGE_DECRYPT)));
    EXPECT_FALSE(LibreSCRS::OpenSc::canDecipherWith(
        *card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x11, std::nullopt, SC_PKCS15_PRKEY_USAGE_SIGN)));
    EXPECT_FALSE(LibreSCRS::OpenSc::canDecipherWith(
        *card.addKey(SC_PKCS15_TYPE_PRKEY_EC, 0x12, std::nullopt, SC_PKCS15_PRKEY_USAGE_DERIVE, 256)));
    // A key with no advertised modulus has no block size to decipher into.
    EXPECT_FALSE(LibreSCRS::OpenSc::canDecipherWith(
        *card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x13, std::nullopt, SC_PKCS15_PRKEY_USAGE_DECRYPT, 0)));
}

TEST(OpenscKeyPairing, CanSignWith)
{
    ParsedCard card;
    EXPECT_TRUE(LibreSCRS::OpenSc::canSignWith(*card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x10, std::nullopt, kSign)));
    EXPECT_TRUE(LibreSCRS::OpenSc::canSignWith(
        *card.addKey(SC_PKCS15_TYPE_PRKEY_EC, 0x11, std::nullopt, SC_PKCS15_PRKEY_USAGE_NONREPUDIATION, 384)));
    EXPECT_FALSE(LibreSCRS::OpenSc::canSignWith(
        *card.addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x12, std::nullopt, SC_PKCS15_PRKEY_USAGE_DECRYPT)));
    EXPECT_FALSE(LibreSCRS::OpenSc::canSignWith(
        *card.addKey(SC_PKCS15_TYPE_PRKEY_EC, 0x13, std::nullopt, SC_PKCS15_PRKEY_USAGE_DERIVE, 256)));
    // Without a size there is no signature buffer.
    EXPECT_FALSE(LibreSCRS::OpenSc::canSignWith(*card.addKey(SC_PKCS15_TYPE_PRKEY_EC, 0x14, std::nullopt, kSign, 0)));
}

// Only a file the card says it does not have means "no copy"; a refusal or a
// reader failure says nothing about the card's content -- and neither does a
// code that means "cannot decode" when the step that returned it asked the card.
TEST(OpenscKeyPairing, OnlyAMissingFileIsAnAbsentObject)
{
    using LibreSCRS::OpenSc::cardReadOutcome;
    EXPECT_EQ(cardReadOutcome(SC_SUCCESS), CardRead::Read);
    EXPECT_EQ(cardReadOutcome(SC_ERROR_FILE_NOT_FOUND), CardRead::Absent);
    for (const int rc :
         {SC_ERROR_SECURITY_STATUS_NOT_SATISFIED, SC_ERROR_NOT_ALLOWED, SC_ERROR_CARD_CMD_FAILED, SC_ERROR_READER,
          SC_ERROR_TRANSMIT_FAILED, SC_ERROR_CARD_REMOVED, SC_ERROR_OUT_OF_MEMORY, SC_ERROR_INTERNAL,
          SC_ERROR_RECORD_NOT_FOUND, SC_ERROR_NOT_SUPPORTED, SC_ERROR_INVALID_DATA, SC_ERROR_INVALID_ASN1_OBJECT}) {
        SCOPED_TRACE(rc);
        EXPECT_EQ(cardReadOutcome(rc), CardRead::NoVerdict);
    }
}

// Bytes that were read either are the object or are not.
TEST(OpenscKeyPairing, AFailedDecodeIsAVerdictOnTheBytes)
{
    using LibreSCRS::OpenSc::decodeOutcome;
    EXPECT_EQ(decodeOutcome(SC_SUCCESS), CardRead::Read);
    for (const int rc : {SC_ERROR_NOT_SUPPORTED, SC_ERROR_INVALID_DATA, SC_ERROR_INVALID_ASN1_OBJECT,
                         SC_ERROR_ASN1_OBJECT_NOT_FOUND, SC_ERROR_ASN1_END_OF_CONTENTS}) {
        SCOPED_TRACE(rc);
        EXPECT_EQ(decodeOutcome(rc), CardRead::Undecodable);
    }
    EXPECT_EQ(decodeOutcome(SC_ERROR_OUT_OF_MEMORY), CardRead::NoVerdict);
}

namespace {

/// A card with a context and a driver that leaves public keys to OpenSC:
/// enough for OpenSC to decode what the file read hands it.
struct DecodingCard
{
    DecodingCard()
    {
        if (sc_establish_context(&card.ctx, "librescrs-key-pairing-test") != SC_SUCCESS)
            card.ctx = nullptr;
        card.ops = &operations;
        p15.card = &card;
        info.id = idOf(0x10);
        info.path = pathOf(kPublicKeyFile);
        object.type = SC_PKCS15_TYPE_PUBKEY_RSA;
        object.data = &info;
    }
    ~DecodingCard()
    {
        if (card.ctx != nullptr)
            sc_release_context(card.ctx);
    }
    DecodingCard(const DecodingCard&) = delete;
    DecodingCard& operator=(const DecodingCard&) = delete;

    /// Reads the public key object with a file read that answers @p rc and @p bytes.
    [[nodiscard]] CardRead read(int rc, std::vector<std::uint8_t> bytes, std::vector<std::uint8_t>& out)
    {
        const LibreSCRS::OpenSc::CardFileRead readFile = [&](const sc_path_t&, bool, std::vector<std::uint8_t>& file) {
            ++fileReads;
            file = bytes;
            return rc;
        };
        return LibreSCRS::OpenSc::readPublicKeySpki(&p15, object, readFile, out);
    }

    sc_card_operations operations{};
    sc_card_t card{};
    sc_pkcs15_card_t p15{};
    sc_pkcs15_pubkey_info_t info{};
    sc_pkcs15_object_t object{};
    int fileReads = 0;
};

/// The PKCS#1 RSAPublicKey inside @p spki: what a card keeps in a public key file.
std::vector<std::uint8_t> rsaPublicKeyOf(const std::vector<std::uint8_t>& spki)
{
    const std::uint8_t* in = spki.data();
    LibreSCRS::Internal::Crypto::EvpPkeyPtr key(d2i_PUBKEY(nullptr, &in, static_cast<long>(spki.size())));
    std::uint8_t* der = nullptr;
    const int length = key ? i2d_PublicKey(key.get(), &der) : -1;
    std::vector<std::uint8_t> out;
    if (length > 0)
        out.assign(der, der + length);
    OPENSSL_free(der);
    return out;
}

} // namespace

// The same OpenSC code is two different things: from the file read it says
// nothing about the card's content, from the decoding it says the content is
// not a key.
TEST(OpenscKeyPairing, ACodeIsJudgedByTheStepThatReturnedIt)
{
    const auto holder = LibreSCRS::TestSupport::makeRsaTestKey("holder");
    const auto spki = LibreSCRS::TestSupport::spkiOf(holder.certDer);
    const auto rsaPublicKey = rsaPublicKeyOf(spki);
    ASSERT_FALSE(rsaPublicKey.empty());
    std::vector<std::uint8_t> out;
    {
        DecodingCard card;
        ASSERT_NE(card.card.ctx, nullptr);
        EXPECT_EQ(card.read(SC_SUCCESS, rsaPublicKey, out), CardRead::Read);
        EXPECT_EQ(card.fileReads, 1);
        const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(out);
        ASSERT_TRUE(canonical.has_value());
        EXPECT_EQ(canonical->spki, spki) << "the key read from the file is the holder's";
    }
    for (const int rc : {SC_ERROR_NOT_SUPPORTED, SC_ERROR_INVALID_DATA, SC_ERROR_INVALID_ASN1_OBJECT,
                         SC_ERROR_SECURITY_STATUS_NOT_SATISFIED}) {
        SCOPED_TRACE(rc);
        DecodingCard card;
        EXPECT_EQ(card.read(rc, {}, out), CardRead::NoVerdict) << "the card step failed: no verdict";
    }
    {
        DecodingCard card;
        EXPECT_EQ(card.read(SC_ERROR_FILE_NOT_FOUND, {}, out), CardRead::Absent);
    }
    {
        // The file was read; what it holds is not a key.
        DecodingCard card;
        EXPECT_EQ(card.read(SC_SUCCESS, {0x04, 0x02, 0xAB, 0xCD}, out), CardRead::Undecodable);
    }
    {
        // A key type OpenSC does not decode is refused before the card or
        // its driver is asked: the object carries no value, names a file,
        // and the driver would read public keys itself -- neither is used.
        DecodingCard card;
        static int driverReads;
        driverReads = 0;
        card.operations.read_public_key = [](sc_card*, unsigned, sc_path*, unsigned, unsigned, unsigned char**,
                                             std::size_t*) -> int {
            ++driverReads;
            return SC_ERROR_NOT_SUPPORTED;
        };
        card.object.type = SC_PKCS15_TYPE_PUBKEY;
        EXPECT_EQ(card.read(SC_SUCCESS, rsaPublicKey, out), CardRead::Undecodable);
        EXPECT_EQ(card.fileReads, 0);
        EXPECT_EQ(driverReads, 0);
    }
    {
        // An EC key file that opens with SEQUENCE is a SubjectPublicKeyInfo,
        // and is decoded as one.
        const auto ecHolder = LibreSCRS::TestSupport::makeEcTestKey("P-256");
        const auto ecSpki = LibreSCRS::TestSupport::spkiOf(ecHolder.certDer);
        DecodingCard card;
        card.object.type = SC_PKCS15_TYPE_PUBKEY_EC;
        ASSERT_EQ(card.read(SC_SUCCESS, ecSpki, out), CardRead::Read);
        const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(out);
        ASSERT_TRUE(canonical.has_value());
        EXPECT_EQ(canonical->spki, ecSpki) << "the EC key read from the file is the holder's";
    }
    {
        // An object with neither a value nor a file names nothing to read.
        DecodingCard card;
        card.info.path = pathOf({});
        EXPECT_EQ(card.read(SC_SUCCESS, rsaPublicKey, out), CardRead::Absent);
        EXPECT_EQ(card.fileReads, 0);
    }
    {
        // Where the driver reads public keys itself, one call asks the card
        // and decodes: its "not supported" is not a verdict.
        DecodingCard card;
        card.operations.read_public_key = [](sc_card*, unsigned, sc_path*, unsigned, unsigned, unsigned char**,
                                             std::size_t*) -> int { return SC_ERROR_NOT_SUPPORTED; };
        EXPECT_EQ(card.read(SC_SUCCESS, rsaPublicKey, out), CardRead::NoVerdict);
        EXPECT_EQ(card.fileReads, 0);
    }
}

// A certificate file the driver cannot read is not "no certificate".
TEST(OpenscKeyPairing, ACertificateIsJudgedByTheStepThatFailed)
{
    const auto holder = LibreSCRS::TestSupport::makeRsaTestKey("holder");
    DecodingCard card;
    ASSERT_NE(card.card.ctx, nullptr);
    sc_pkcs15_cert_info_t info{};
    info.id = idOf(0x10);
    info.path = pathOf(kCertificateFile);
    sc_pkcs15_object_t object{};
    object.type = SC_PKCS15_TYPE_CERT_X509;
    object.data = &info;
    const auto read = [&](int rc, std::vector<std::uint8_t> bytes, std::vector<std::uint8_t>& out) {
        const LibreSCRS::OpenSc::CardFileRead readFile = [&](const sc_path_t&, bool, std::vector<std::uint8_t>& file) {
            file = bytes;
            return rc;
        };
        return LibreSCRS::OpenSc::readCertificateDer(&card.p15, object, readFile, out);
    };
    std::vector<std::uint8_t> out;

    EXPECT_EQ(read(SC_SUCCESS, holder.certDer, out), CardRead::Read);
    EXPECT_EQ(out, holder.certDer);
    EXPECT_EQ(read(SC_ERROR_NOT_SUPPORTED, {}, out), CardRead::NoVerdict);
    EXPECT_EQ(read(SC_ERROR_INVALID_ASN1_OBJECT, {}, out), CardRead::NoVerdict);
    EXPECT_EQ(read(SC_ERROR_FILE_NOT_FOUND, {}, out), CardRead::Absent);
    // Bytes that are no certificate are handed back as the card holds them;
    // an empty file hands back nothing.
    const std::vector<std::uint8_t> noCertificate{0x30, 0x03, 0x02, 0x01, 0x00};
    out.clear();
    EXPECT_EQ(read(SC_SUCCESS, noCertificate, out), CardRead::Undecodable);
    EXPECT_EQ(out, noCertificate);
    out.clear();
    EXPECT_EQ(read(SC_SUCCESS, {}, out), CardRead::Undecodable);
    EXPECT_TRUE(out.empty());
}

// OpenSC decodes an EC key only on a curve named by its object identifier. A
// card that writes the curve out as explicit parameters still keeps a
// SubjectPublicKeyInfo, and a file larger than the key is zero-filled behind
// it: both are the card's copy of the key.
TEST(OpenscKeyPairing, AnEcKeyFileWithItsCurveWrittenOutIsRead)
{
    using LibreSCRS::TestSupport::withFilling;
    const auto holder = LibreSCRS::TestSupport::makeEcTestKey("P-384");
    const auto named = LibreSCRS::TestSupport::spkiOf(holder.certDer);
    const auto writtenOut = LibreSCRS::TestSupport::spkiWithExplicitParams(holder.key.get());
    ASSERT_NE(writtenOut, named);
    std::vector<std::uint8_t> out;
    for (const auto& file : {writtenOut, withFilling(writtenOut, 7), withFilling(named, 472)}) {
        SCOPED_TRACE(file.size());
        DecodingCard card;
        ASSERT_NE(card.card.ctx, nullptr);
        card.object.type = SC_PKCS15_TYPE_PUBKEY_EC;
        out.clear();
        ASSERT_EQ(card.read(SC_SUCCESS, file, out), CardRead::Read);
        const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(out);
        ASSERT_TRUE(canonical.has_value());
        EXPECT_EQ(canonical->spki, named) << "the key read from the file is the holder's, its curve named";
    }
    // Whatever else follows the key, the copy that decodes stays the card's
    // copy: its first object is taken, and that is said. The same where
    // OpenSC decodes the key itself, on a curve it is named by.
    constexpr const char* kWarning = "holds more than the key";
    auto twice = writtenOut;
    twice.insert(twice.end(), writtenOut.begin(), writtenOut.end());
    for (const auto& file : {withFilling(writtenOut, 7, 0xFF), twice, withFilling(named, 7, 0xFF)}) {
        SCOPED_TRACE(file.size());
        DecodingCard card;
        card.object.type = SC_PKCS15_TYPE_PUBKEY_EC;
        const LibreSCRS::TestSupport::LogCapture log{"test.opensc"};
        out.clear();
        ASSERT_EQ(card.read(SC_SUCCESS, file, out), CardRead::Read);
        const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(out);
        ASSERT_TRUE(canonical.has_value());
        EXPECT_EQ(canonical->spki, named);
        EXPECT_TRUE(log.mentions(kWarning));
    }
    {
        const LibreSCRS::TestSupport::LogCapture log{"test.opensc"};
        DecodingCard card;
        card.object.type = SC_PKCS15_TYPE_PUBKEY_EC;
        ASSERT_EQ(card.read(SC_SUCCESS, withFilling(writtenOut, 7), out), CardRead::Read);
        EXPECT_FALSE(log.mentions(kWarning)) << "zero filling is expected";
    }
}

// Only an EC-family key file is handed on as the card holds it. A file
// OpenSC cannot decode as the RSA key its object says it is stays
// undecodable, although it is one whole SEQUENCE -- here even a key.
TEST(OpenscKeyPairing, AnRsaKeyFileOpenScRefusesIsNotHandedOn)
{
    const auto holder = LibreSCRS::TestSupport::makeEcTestKey("P-384");
    const auto writtenOut = LibreSCRS::TestSupport::spkiWithExplicitParams(holder.key.get());
    ASSERT_TRUE(LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(writtenOut).has_value());
    DecodingCard card;
    ASSERT_NE(card.card.ctx, nullptr);
    ASSERT_EQ(card.object.type, static_cast<unsigned int>(SC_PKCS15_TYPE_PUBKEY_RSA));
    std::vector<std::uint8_t> out;
    EXPECT_EQ(card.read(SC_SUCCESS, writtenOut, out), CardRead::Undecodable);
    EXPECT_TRUE(out.empty());
}

// A certificate file larger than the certificate hands out the certificate
// alone. OpenSC takes the first object whatever follows it; anything but zero
// filling behind it is at least said.
TEST(OpenscKeyPairing, ACertificateFileLargerThanTheCertificate)
{
    using LibreSCRS::TestSupport::withFilling;
    const auto holder = LibreSCRS::TestSupport::makeRsaTestKey("holder");
    const auto second = LibreSCRS::TestSupport::makeRsaTestKey("second");
    DecodingCard card;
    ASSERT_NE(card.card.ctx, nullptr);
    sc_pkcs15_cert_info_t info{};
    info.id = idOf(0x10);
    info.path = pathOf(kCertificateFile);
    sc_pkcs15_object_t object{};
    object.type = SC_PKCS15_TYPE_CERT_X509;
    object.data = &info;
    const auto read = [&](std::vector<std::uint8_t> bytes, std::vector<std::uint8_t>& out) {
        const LibreSCRS::OpenSc::CardFileRead readFile = [&](const sc_path_t&, bool, std::vector<std::uint8_t>& file) {
            file = bytes;
            return SC_SUCCESS;
        };
        return LibreSCRS::OpenSc::readCertificateDer(&card.p15, object, readFile, out);
    };
    constexpr const char* kWarning = "holds more than the certificate";
    // The warning names the certificate: the card's iD of it and its file.
    constexpr const char* kNamed = "certificate 10 (3F0050154301)";
    std::vector<std::uint8_t> out;
    {
        const LibreSCRS::TestSupport::LogCapture log{"test.opensc"};
        EXPECT_EQ(read(withFilling(holder.certDer, 1035), out), CardRead::Read);
        EXPECT_EQ(out, holder.certDer);
        EXPECT_FALSE(log.mentions(kWarning));
    }
    auto two = holder.certDer;
    two.insert(two.end(), second.certDer.begin(), second.certDer.end());
    for (const auto& file : {two, withFilling(holder.certDer, 20, 0xFF)}) {
        SCOPED_TRACE(file.size());
        const LibreSCRS::TestSupport::LogCapture log{"test.opensc"};
        out.clear();
        EXPECT_EQ(read(file, out), CardRead::Read);
        EXPECT_EQ(out, holder.certDer);
        EXPECT_TRUE(log.mentions(kWarning));
        EXPECT_TRUE(log.mentions(kNamed));
    }
}

// A certificate object with neither a value nor a path names nothing the card
// could hold: there is no certificate, and nothing is read to find that out.
TEST(OpenscKeyPairing, ACertificateObjectThatNamesNothingIsAbsent)
{
    DecodingCard card;
    ASSERT_NE(card.card.ctx, nullptr);
    sc_pkcs15_cert_info_t info{};
    info.id = idOf(0x10);
    sc_pkcs15_object_t object{};
    object.type = SC_PKCS15_TYPE_CERT_X509;
    object.data = &info;
    int fileReads = 0;
    const LibreSCRS::OpenSc::CardFileRead readFile = [&](const sc_path_t&, bool, std::vector<std::uint8_t>&) {
        ++fileReads;
        return SC_SUCCESS;
    };
    std::vector<std::uint8_t> out;

    EXPECT_EQ(LibreSCRS::OpenSc::readCertificateDer(&card.p15, object, readFile, out), CardRead::Absent);
    EXPECT_EQ(fileReads, 0);
}

namespace {

/// One key guarded by an application PIN, one certificate under the key's iD.
struct OneKeyCard : ParsedCard
{
    OneKeyCard()
    {
        addPin(0x01, 0x92, kLocalPin);
        key = addKey(SC_PKCS15_TYPE_PRKEY_RSA, 0x10, 0x01, kSign);
        certificate = addCertificate(0x10);
        reads.answer(certificate, CardRead::Read, holder.certDer);
    }

    [[nodiscard]] LibreSCRS::OpenSc::KeyTableBuild build()
    {
        return LibreSCRS::OpenSc::buildKeyTable(p15, nullptr, parsed(), reads.sources());
    }

    LibreSCRS::TestSupport::RsaTestKey holder = LibreSCRS::TestSupport::makeRsaTestKey("holder");
    sc_pkcs15_object_t* key = nullptr;
    sc_pkcs15_object_t* certificate = nullptr;
    ScriptedReads reads;
};

} // namespace

TEST(OpenscKeyTable, ThePublicKeyTheCardKeepsProvesTheCertificate)
{
    OneKeyCard card;
    const auto* publicKey = card.addPublicKey(0x10, kPublicKeyFile);
    card.reads.answer(publicKey, CardRead::Read, LibreSCRS::TestSupport::spkiOf(card.holder.certDer));

    const auto built = card.build();

    EXPECT_TRUE(built.complete);
    ASSERT_EQ(built.table.keys.size(), 1U);
    ASSERT_EQ(built.keyObjects.size(), 1U);
    EXPECT_EQ(built.keyObjects[0], card.key);
    const auto& key = built.table.keys[0];
    EXPECT_EQ(key.protection, KeyProtection::Pin);
    EXPECT_EQ(key.pin, (PinId{0x92, PinScope::Application, {}}));
    EXPECT_TRUE(key.canSign);
    EXPECT_EQ(key.cardId, (std::vector<std::uint8_t>{0x10}));
    EXPECT_EQ(key.publicKey, LibreSCRS::TestSupport::spkiOf(card.holder.certDer));
    ASSERT_EQ(built.table.certificates.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::Proven);
    EXPECT_EQ(built.table.certificates[0].key, key.id);
    EXPECT_EQ(built.table.certificates[0].derBytes, card.holder.certDer);
}

TEST(OpenscKeyTable, APublicKeyThatIsNotTheCertificatesIsAMismatch)
{
    OneKeyCard card;
    const auto other = LibreSCRS::TestSupport::makeRsaTestKey("other");
    const auto* publicKey = card.addPublicKey(0x10, kPublicKeyFile);
    card.reads.answer(publicKey, CardRead::Read, LibreSCRS::TestSupport::spkiOf(other.certDer));

    const auto built = card.build();

    EXPECT_TRUE(built.complete);
    ASSERT_EQ(built.table.keys.size(), 1U) << "the key is named by the public key the card keeps";
    EXPECT_EQ(built.table.keys[0].publicKey, LibreSCRS::TestSupport::spkiOf(other.certDer));
    ASSERT_EQ(built.table.certificates.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::KeyMismatch);
    EXPECT_FALSE(built.table.certificates[0].key.has_value());
}

TEST(OpenscKeyTable, ACardWithoutAPublicKeyObjectDeclaresThePair)
{
    OneKeyCard card;

    const auto built = card.build();

    EXPECT_TRUE(built.complete);
    ASSERT_EQ(built.table.keys.size(), 1U);
    ASSERT_EQ(built.table.certificates.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::CardDeclared);
    EXPECT_EQ(built.table.certificates[0].key, built.table.keys[0].id);
}

TEST(OpenscKeyTable, AMissingPublicKeyFileDeclaresThePair)
{
    OneKeyCard card;
    card.reads.answer(card.addPublicKey(0x10, kPublicKeyFile), CardRead::Absent);

    const auto built = card.build();

    EXPECT_TRUE(built.complete);
    ASSERT_EQ(built.table.keys.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::CardDeclared);
}

TEST(OpenscKeyTable, APublicKeyFileThatDoesNotDecodeDeclaresThePair)
{
    OneKeyCard card;
    card.reads.answer(card.addPublicKey(0x10, kPublicKeyFile), CardRead::Read, {0x30, 0x03, 0x02, 0x01, 0x00});

    const auto built = card.build();

    EXPECT_TRUE(built.complete);
    ASSERT_EQ(built.table.keys.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::CardDeclared);
}

// The card's copy read through the real decoding, in the shape a card keeps
// it -- the curve written out, zero filling behind the key: once the copy
// decodes, a certificate over another key is a mismatch, never a declared pair.
TEST(OpenscKeyTable, AKeyFileWithItsCurveWrittenOutContradictsTheCertificate)
{
    const auto onCard = LibreSCRS::TestSupport::makeEcTestKey("P-384");
    const auto certified = LibreSCRS::TestSupport::makeEcTestKey("P-384");
    ParsedCard card;
    DecodingCard decoding;
    ASSERT_NE(decoding.card.ctx, nullptr);
    card.addPin(0x01, 0x92, kLocalPin);
    card.addKey(SC_PKCS15_TYPE_PRKEY_EC, 0x10, 0x01, kSign, 384);
    const auto* certificate = card.addCertificate(0x10);
    card.addPublicKey(0x10, kPublicKeyFile)->type = SC_PKCS15_TYPE_PUBKEY_EC;
    ScriptedReads reads;
    reads.answer(certificate, CardRead::Read, certified.certDer);
    auto sources = reads.sources();
    sources.readPublicKey = [&](const sc_pkcs15_object_t& object, std::vector<std::uint8_t>& out) {
        const LibreSCRS::OpenSc::CardFileRead readFile = [&](const sc_path_t&, bool, std::vector<std::uint8_t>& file) {
            file = LibreSCRS::TestSupport::withFilling(LibreSCRS::TestSupport::spkiWithExplicitParams(onCard.key.get()),
                                                       7);
            return SC_SUCCESS;
        };
        return LibreSCRS::OpenSc::readPublicKeySpki(&decoding.p15, object, readFile, out);
    };

    const auto built = LibreSCRS::OpenSc::buildKeyTable(card.p15, nullptr, card.parsed(), sources);

    EXPECT_TRUE(built.complete);
    ASSERT_EQ(built.table.keys.size(), 1U) << "the key is named by the public key the card keeps";
    EXPECT_EQ(built.table.keys[0].publicKey, LibreSCRS::TestSupport::spkiOf(onCard.certDer));
    ASSERT_EQ(built.table.certificates.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::KeyMismatch);
    EXPECT_FALSE(built.table.certificates[0].key.has_value());
}

// The card refused the read, or the reader failed: that is not "the card has
// no copy", so the certificate must not stand in for the key.
TEST(OpenscKeyTable, AnUnjudgedPublicKeyReadDescribesNoKey)
{
    OneKeyCard card;
    card.reads.answer(card.addPublicKey(0x10, kPublicKeyFile), CardRead::NoVerdict);

    const auto built = card.build();

    EXPECT_FALSE(built.complete) << "a table with an unjudged read must be built again";
    EXPECT_TRUE(built.table.keys.empty());
    EXPECT_TRUE(built.keyObjects.empty());
    ASSERT_EQ(built.table.certificates.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::NoKey);
    EXPECT_FALSE(built.table.certificates[0].key.has_value());
}

// Two certificates under one iD declare a key only when they agree; with one
// of them unread nobody knows whether they do.
TEST(OpenscKeyTable, AnUnjudgedCertificateReadDeclaresNoKeyUnderItsId)
{
    OneKeyCard card;
    card.reads.answer(card.addCertificate(0x10, {0x3F, 0x00, 0x50, 0x15, 0x43, 0x02}), CardRead::NoVerdict);

    const auto built = card.build();

    EXPECT_FALSE(built.complete);
    EXPECT_TRUE(built.table.keys.empty());
    ASSERT_EQ(built.table.certificates.size(), 1U) << "the certificate that was read is still listed";
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::NoKey);
}

// A certificate the card does not have is no certificate: the rest stands.
TEST(OpenscKeyTable, AMissingCertificateFileIsLeftOut)
{
    OneKeyCard card;
    card.reads.answer(card.addCertificate(0x10, {0x3F, 0x00, 0x50, 0x15, 0x43, 0x02}), CardRead::Absent);

    const auto built = card.build();

    EXPECT_TRUE(built.complete);
    ASSERT_EQ(built.table.keys.size(), 1U);
    ASSERT_EQ(built.table.certificates.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::CardDeclared);
}

// Bytes the card holds that are no certificate are still reported, with no
// key: a host sees what the card keeps there. The key is described by the
// certificate that does decode. A file that holds nothing is left out.
TEST(OpenscKeyTable, ACertificateThatDoesNotDecodeIsListedWithoutAKey)
{
    const std::vector<std::uint8_t> noCertificate{0x30, 0x03, 0x02, 0x01, 0x00};
    OneKeyCard card;
    card.reads.answer(card.addCertificate(0x10, {0x3F, 0x00, 0x50, 0x15, 0x43, 0x02}), CardRead::Undecodable,
                      noCertificate);
    card.reads.answer(card.addCertificate(0x10, {0x3F, 0x00, 0x50, 0x15, 0x43, 0x03}), CardRead::Undecodable);

    const auto built = card.build();

    EXPECT_TRUE(built.complete);
    ASSERT_EQ(built.table.keys.size(), 1U);
    ASSERT_EQ(built.table.certificates.size(), 2U) << "the empty file is left out, the other is listed";
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::CardDeclared);
    EXPECT_EQ(built.table.certificates[1].derBytes, noCertificate);
    EXPECT_EQ(built.table.certificates[1].pairing, Pairing::NoKey);
    EXPECT_FALSE(built.table.certificates[1].key.has_value());
}

// On an emulated card a public key object's value came from the certificate:
// it is not read as a second witness.
TEST(OpenscKeyTable, AnEmulatedCardsPublicKeyValueIsNotRead)
{
    OneKeyCard card;
    card.p15.flags |= SC_PKCS15_CARD_FLAG_EMULATED;
    auto* publicKey = card.addPublicKey(0x10, {});
    auto spki = LibreSCRS::TestSupport::spkiOf(card.holder.certDer);
    auto* info = static_cast<sc_pkcs15_pubkey_info_t*>(publicKey->data);
    info->direct.spki.value = spki.data();
    info->direct.spki.len = spki.size();
    card.reads.answer(publicKey, CardRead::Read, spki);

    const auto built = card.build();

    EXPECT_EQ(card.reads.reads[publicKey], 0);
    ASSERT_EQ(built.table.certificates.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::CardDeclared);
}

// Two public key records under one iD name no one key.
TEST(OpenscKeyTable, TwoPublicKeyRecordsUnderOneIdAreNoWitness)
{
    OneKeyCard card;
    const auto spki = LibreSCRS::TestSupport::spkiOf(card.holder.certDer);
    const auto* first = card.addPublicKey(0x10, kPublicKeyFile);
    const auto* second = card.addPublicKey(0x10, {0x3F, 0x00, 0x50, 0x15, 0x44, 0x02});
    card.reads.answer(first, CardRead::Read, spki);
    card.reads.answer(second, CardRead::Read, spki);

    const auto built = card.build();

    EXPECT_EQ(card.reads.reads[first] + card.reads.reads[second], 0);
    EXPECT_TRUE(built.complete);
    ASSERT_EQ(built.table.certificates.size(), 1U);
    EXPECT_EQ(built.table.certificates[0].pairing, Pairing::CardDeclared);
}

// The keys each listed PIN protects are the keys published with its id.
TEST(OpenscKeyTable, ThePinListNamesTheKeysEachPinProtects)
{
    OneKeyCard card;
    card.addPin(0x02, 0x93, kLocalPin, {0x3F, 0x00, 0x0D, 0xF5}); // guards nothing
    const auto built = card.build();
    ASSERT_EQ(built.table.keys.size(), 1U);

    const auto listed = LibreSCRS::OpenSc::buildPinStatusEntries(
        card.p15, card.pins.data(), static_cast<int>(card.pins.size()), nullptr, built.table.keys);

    ASSERT_EQ(listed.size(), 2U);
    EXPECT_EQ(listed[0].id, (PinId{0x92, PinScope::Application, {}}));
    EXPECT_EQ(listed[0].protects, (std::vector<LibreSCRS::Plugin::KeyId>{built.table.keys[0].id}));
    EXPECT_EQ(listed[1].id, (PinId{0x93, PinScope::Df, {0x0D, 0xF5}}));
    EXPECT_TRUE(listed[1].protects.empty());
}

namespace LibreSCRS::OpenSc {
std::vector<sc_pkcs15_object_t*> allObjectsOfType(sc_pkcs15_card_t* p15card, unsigned int type);
} // namespace LibreSCRS::OpenSc

// Every object of a type is enumerated: a card with more keys than a fixed
// array held lost the rest, and a key that is not enumerated cannot be signed
// with.
TEST(OpenscObjectEnumeration, EveryKeyOfTheProfileIsEnumerated)
{
    sc_pkcs15_card_t* p15card = sc_pkcs15_card_new();
    ASSERT_NE(p15card, nullptr);
    constexpr int kKeys = 20;
    for (int i = 0; i < kKeys; ++i) {
        auto* obj = static_cast<sc_pkcs15_object_t*>(calloc(1, sizeof(sc_pkcs15_object_t)));
        ASSERT_NE(obj, nullptr);
        obj->type = SC_PKCS15_TYPE_PRKEY_RSA;
        ASSERT_EQ(sc_pkcs15_add_object(p15card, obj), SC_SUCCESS);
    }

    const auto keys = LibreSCRS::OpenSc::allObjectsOfType(p15card, SC_PKCS15_TYPE_PRKEY);
    EXPECT_EQ(keys.size(), static_cast<std::size_t>(kKeys));

    sc_pkcs15_card_free(p15card);
}
