// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// Signing with a key named by its identity, and the PIN deposited for the PIN
// that key names, through the plugin .so against a scripted card that signs.
//
// Every key and certificate is made in the test; the PINs are arbitrary
// strings the scripted card is told to accept. No card data is replayed.

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/SignatureCheck.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/detail/ChannelInjection.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS_internal/Crypto/DigestInfo.h>
#include <LibreSCRS_internal/SecureChannel/PlainChannel.h>
#include <session_access.h>

#include "ScriptedPkcs15Card.h"
#include "ec_test_key.h"
#include "pin_id_vectors.h"
#include "key_identity_helpers.h"
#include "rsa_test_key.h"

#include <apdu.h>
#include <pcsc_connection.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using LibreSCRS::Plugin::CanonicalPublicKey;
using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::Pairing;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResultOutcome;
using LibreSCRS::SecureChannel::PlainChannel;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::detail::ChannelInjector;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::SmartCard::Testing::makeDetachedCardSession;
using LibreSCRS::TestSupport::certificateRecord;
using LibreSCRS::TestSupport::describedKey;
using LibreSCRS::TestSupport::ecPrivateKeyRecordFor;
using LibreSCRS::TestSupport::EcTestKey;
using LibreSCRS::TestSupport::joined;
using LibreSCRS::TestSupport::keyIdOf;
using LibreSCRS::TestSupport::kPinFlagInitialized;
using LibreSCRS::TestSupport::kPinFlagLocal;
using LibreSCRS::TestSupport::makeEcTestKey;
using LibreSCRS::TestSupport::makeRsaTestKey;
using LibreSCRS::TestSupport::pinRecord;
using LibreSCRS::TestSupport::pkcs15Aid;
using LibreSCRS::TestSupport::PublicKeyAtPath;
using LibreSCRS::TestSupport::publicKeyFile;
using LibreSCRS::TestSupport::publicKeyRecord;
using LibreSCRS::TestSupport::rsaKeyRecord;
using LibreSCRS::TestSupport::rsaPublicKeyRecord;
using LibreSCRS::TestSupport::RsaTestKey;
using LibreSCRS::TestSupport::ScriptedPkcs15Card;
using LibreSCRS::TestSupport::spkiOf;
using LibreSCRS::TestSupport::tokenInfoWithLabel;

constexpr std::uint16_t kEfOdf = 0x5031;
constexpr std::uint16_t kEfTokenInfo = 0x5032;
constexpr std::uint16_t kPrkdfFid = 0x4401;
constexpr std::uint16_t kPukdfFid = 0x4402;
constexpr std::uint16_t kCdfFid = 0x4404;
constexpr std::uint16_t kAodfFid = 0x4408;
constexpr std::uint16_t kApplicationDf = 0x5015;
constexpr std::uint16_t kSignatureDf = 0x0DF5;
constexpr std::uint16_t kAuthPublicKeyFid = 0x440D;
constexpr std::uint16_t kSignPublicKeyFid = 0x440E;
constexpr std::uint16_t kAuthCertFid = 0x4410;
constexpr std::uint16_t kSignCertFid = 0x4411;

const std::vector<std::uint8_t> kAuthPublicKeyPath = {0x3F, 0x00, 0x50, 0x15, 0x44, 0x0D};
const std::vector<std::uint8_t> kSignPublicKeyPath = {0x3F, 0x00, 0x0D, 0xF5, 0x44, 0x0E};

constexpr std::uint8_t kAuthKeyReference = 0x47;
constexpr std::uint8_t kSignKeyReference = 0x46;
constexpr std::uint8_t kAuthPinReference = 0x86;
constexpr std::uint8_t kSignPinReference = 0x92;

// What the scripted card takes for each of its two PINs.
constexpr std::string_view kAuthPin = "1111";
constexpr std::string_view kSignPin = "2222";

const std::vector<std::uint8_t> kHash384(48, 0x37);

// EF.ODF: private keys, the public key directory, certificates and PINs.
std::vector<std::uint8_t> odf()
{
    return {0xA0, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x01, 0xA1, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x02,
            0xA4, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x04, 0xA8, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x08};
}

/// The scripted card with a PIN per reference and a signing key per key
/// reference: VERIFY takes only the value of the reference it names, MSE SET
/// chooses the key by the reference it carries, and PSO signs with that key.
struct SigningCard : ScriptedPkcs15Card
{
    /// PIN reference -> the value the card takes for it.
    std::map<std::uint8_t, std::string> pins;
    /// Key reference -> the EC key the card signs with under it.
    std::map<std::uint8_t, const EcTestKey*> ecKeys;
    /// The RSA key the card pads and signs a DigestInfo with, whatever the
    /// reference; nullptr signs with @ref ecKeys.
    const RsaTestKey* rsaKey = nullptr;

protected:
    std::optional<APDUResponse> answer(const APDUCommand& cmd) override
    {
        if (cmd.ins == 0x20 && !cmd.data.empty()) { // VERIFY with a PIN
            std::string value(cmd.data.begin(), cmd.data.end());
            while (!value.empty() && (value.back() == '\0' || value.back() == '\xFF'))
                value.pop_back();
            const auto pin = pins.find(cmd.p2);
            if (pin == pins.end())
                return APDUResponse{{}, 0x6A, 0x88};
            return pin->second == value ? APDUResponse{{}, 0x90, 0x00} : APDUResponse{{}, 0x63, 0xC2};
        }
        if (cmd.ins == 0x22) { // MSE SET: the key reference is the last byte
            keyReference = cmd.data.empty() ? std::optional<std::uint8_t>{} : cmd.data.back();
            return APDUResponse{{}, 0x90, 0x00};
        }
        if (cmd.ins == 0x2A && cmd.p1 == 0x9E && cmd.p2 == 0x9A) { // PSO COMPUTE DIGITAL SIGNATURE
            if (rsaKey != nullptr)
                return APDUResponse{rsaKey->signPkcs1(nullptr, cmd.data), 0x90, 0x00};
            const auto key = keyReference ? ecKeys.find(*keyReference) : ecKeys.end();
            if (key == ecKeys.end())
                return APDUResponse{{}, 0x6A, 0x88};
            return APDUResponse{key->second->signDer(cmd.data), 0x90, 0x00};
        }
        return std::nullopt;
    }

private:
    std::optional<std::uint8_t> keyReference;
};

struct Rig
{
    std::shared_ptr<CardSession> session;
    std::shared_ptr<SigningCard> card;
};

// A card with the four directories and nothing in them yet.
Rig makeRig(const std::string& readerName)
{
    Rig rig;
    rig.session = makeDetachedCardSession(readerName);
    rig.card = std::make_shared<SigningCard>();
    rig.card->files = {
        {kEfOdf, odf()}, {kEfTokenInfo, tokenInfoWithLabel("Sign By Key Token")},
        {kPrkdfFid, {}}, {kPukdfFid, {}},
        {kCdfFid, {}},   {kAodfFid, {}},
    };
    rig.card->selectableDfs = {0x3F00, kApplicationDf, kSignatureDf};
    rig.card->pins = {{kAuthPinReference, std::string{kAuthPin}}, {kSignPinReference, std::string{kSignPin}}};

    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setTransmitFilter([card = rig.card](const APDUCommand& cmd) { return (*card)(cmd); });
    // A detached session cannot run a SELECT-based activation: the channel is
    // installed, bound to the PKCS#15 AID.
    ChannelInjector::installForTesting(*rig.session, std::make_unique<PlainChannel>(conn, pkcs15Aid()));
    return rig;
}

// The two PINs: a global one for the authentication key, a local one of the
// signature DF for the signature key.
std::vector<std::uint8_t> twoPins()
{
    return joined({pinRecord("User PIN", {0x06}, kAuthPinReference, kPinFlagInitialized, {0x3F, 0x00}),
                   pinRecord("Signature PIN", {0x22}, kSignPinReference, kPinFlagLocal | kPinFlagInitialized,
                             {0x3F, 0x00, 0x0D, 0xF5})});
}

/// Two P-384 keys, each with the card's own copy of its public key and a
/// certificate over it. Auth: id 01, reference 0x47 in the application DF,
/// the global PIN. Sign: id 02, reference 0x46 in DF 0DF5, that DF's PIN.
struct TwoKeys
{
    Rig rig;
    std::shared_ptr<const EcTestKey> auth;
    std::shared_ptr<const EcTestKey> sign;
};

TwoKeys makeTwoKeys(const std::string& readerName)
{
    TwoKeys t{makeRig(readerName), std::make_shared<const EcTestKey>(makeEcTestKey("P-384")),
              std::make_shared<const EcTestKey>(makeEcTestKey("P-384"))};
    auto& files = t.rig.card->files;
    files[kAodfFid] = twoPins();
    files[kPrkdfFid] = joined({ecPrivateKeyRecordFor(0x01, kAuthKeyReference, {0x06}, kApplicationDf, false),
                               ecPrivateKeyRecordFor(0x02, kSignKeyReference, {0x22}, kSignatureDf, false)});
    files[kPukdfFid] = joined({publicKeyRecord({0x01}, kAuthKeyReference, PublicKeyAtPath{kAuthPublicKeyPath}),
                               publicKeyRecord({0x02}, kSignKeyReference, PublicKeyAtPath{kSignPublicKeyPath})});
    files[kCdfFid] = joined({certificateRecord(0x01, kAuthCertFid), certificateRecord(0x02, kSignCertFid)});
    files[kAuthPublicKeyFid] = publicKeyFile(spkiOf(t.auth->certDer));
    files[kSignPublicKeyFid] = publicKeyFile(spkiOf(t.sign->certDer));
    files[kAuthCertFid] = t.auth->certDer;
    files[kSignCertFid] = t.sign->certDer;
    t.rig.card->ecKeys = {{kAuthKeyReference, t.auth.get()}, {kSignKeyReference, t.sign.get()}};
    return t;
}

std::filesystem::path pluginDir()
{
    return std::filesystem::path(PLUGIN_DIR);
}

std::shared_ptr<CardPlugin> findPkcs15(CardPluginService& registry)
{
    for (const auto& p : registry.plugins()) {
        if (p->pluginId() == "pkcs15")
            return p;
    }
    return nullptr;
}

LibreSCRS::Secure::String secret(std::string_view value)
{
    return LibreSCRS::Secure::String{value};
}

bool isVerify(const APDUCommand& cmd)
{
    return cmd.ins == 0x20;
}

bool isMse(const APDUCommand& cmd)
{
    return cmd.ins == 0x22;
}

bool isPso(const APDUCommand& cmd)
{
    return cmd.ins == 0x2A;
}

std::size_t countSince(const std::vector<APDUCommand>& log, std::size_t mark, bool (*matches)(const APDUCommand&))
{
    return static_cast<std::size_t>(std::count_if(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(), matches));
}

// No PIN was presented, no key was chosen and nothing was signed.
void expectNothingBeyondReading(const std::vector<APDUCommand>& log)
{
    EXPECT_EQ(countSince(log, 0, isVerify), 0U) << "a VERIFY reached the card";
    EXPECT_EQ(countSince(log, 0, isMse), 0U) << "a MANAGE SECURITY ENVIRONMENT reached the card";
    EXPECT_EQ(countSince(log, 0, isPso), 0U) << "a PERFORM SECURITY OPERATION reached the card";
}

} // namespace

// A key identity the card does not have names no key: turned away before the
// PIN, whatever is deposited.
TEST(Pkcs15SignByKeyId, UnknownKeyIdIsRefusedBeforeVerify)
{
    auto t = makeTwoKeys("Sign By Key Reader 1");
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto auth = describedKey(*plugin, *t.rig.session, keyIdOf(t.auth->certDer));
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *auth.pin, secret(kAuthPin)));
    KeyId unknown;
    unknown.bytes.fill(0xEE);

    const auto result = plugin->sign(*t.rig.session, unknown, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());
    expectNothingBeyondReading(t.rig.card->log);
}

// Two key records over one public key: the identity would name both, so it
// names neither. readKeys describes no key and the identity signs nothing.
TEST(Pkcs15SignByKeyId, DuplicateKeyIdIsRefusedBeforeVerify)
{
    auto t = makeTwoKeys("Sign By Key Reader 2");
    auto& files = t.rig.card->files;
    files[kSignPublicKeyFid] = publicKeyFile(spkiOf(t.auth->certDer));
    files[kSignCertFid] = t.auth->certDer;
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, PinId{kAuthPinReference, PinScope::Global, {}}, secret(kAuthPin)));
    ASSERT_TRUE(
        plugin->depositPin(*t.rig.session, PinId{kSignPinReference, PinScope::Df, {0x0D, 0xF5}}, secret(kSignPin)));

    EXPECT_TRUE(plugin->readKeys(*t.rig.session).empty());
    const auto result = plugin->sign(*t.rig.session, keyIdOf(t.auth->certDer), kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());
    expectNothingBeyondReading(t.rig.card->log);
}

namespace {

// The authentication key of @ref makeTwoKeys on a card whose PIN directory is
// @p pins, with @p deposits deposited: the key stays described, its
// protection is unknown, and it signs nothing -- no PIN is presented.
void expectNoPinIsPresented(const std::string& readerName, const std::vector<std::uint8_t>& pins,
                            const std::vector<PinId>& deposits)
{
    auto t = makeTwoKeys(readerName);
    t.rig.card->files[kAodfFid] = pins;
    // Whatever reference the directory names, the card would take the value.
    for (std::uint8_t reference : {std::uint8_t{0x86}, std::uint8_t{0x87}, std::uint8_t{0x92}})
        t.rig.card->pins[reference] = std::string{kAuthPin};
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    for (const auto& deposit : deposits)
        ASSERT_TRUE(plugin->depositPin(*t.rig.session, deposit, secret(kAuthPin)));

    const auto auth = describedKey(*plugin, *t.rig.session, keyIdOf(t.auth->certDer));

    EXPECT_EQ(auth.protection, KeyProtection::Unknown);
    EXPECT_FALSE(auth.pin.has_value());
    EXPECT_FALSE(auth.canSign);
    const auto result = plugin->sign(*t.rig.session, auth.id, kHash384, SignMechanism::ECDSA_SHA384);
    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());
    expectNothingBeyondReading(t.rig.card->log);
}

} // namespace

// Two PIN records that come to one id: the id names neither, so the key one
// of them protects has no PIN this plugin may present. The key is still
// described; the value deposited under the shared id reaches no PIN.
TEST(Pkcs15SignByKeyId, KeyWhosePinIdNamesTwoPinsIsRefusedBeforeVerify)
{
    int reader = 0;
    for (const auto& vector : LibreSCRS::TestSupport::sharedPinIdVectors()) {
        SCOPED_TRACE(vector.name);
        const auto record = [](const LibreSCRS::TestSupport::PinIdVector& row, std::uint8_t objectId) {
            const std::uint8_t flags = static_cast<std::uint8_t>(kPinFlagInitialized | (row.local ? kPinFlagLocal : 0));
            return pinRecord(row.name, {objectId}, row.reference, flags, row.recordPath);
        };
        ASSERT_EQ(vector.first.expected, vector.second.expected);
        // The authentication key names the object whose id is 06: the first.
        expectNoPinIsPresented("Sign By Key Reader Shared Pin Id " + std::to_string(reader++),
                               joined({record(vector.first, 0x06), record(vector.second, 0x07)}),
                               {vector.first.expected});
    }
}

// Two PIN objects under the one id the key names: which of them protects the
// key is not known, so neither is presented, whatever is deposited for both.
TEST(Pkcs15SignByKeyId, KeyWhoseAuthIdNamesTwoPinsIsRefusedBeforeVerify)
{
    expectNoPinIsPresented("Sign By Key Reader Shared Auth Id",
                           joined({pinRecord("First", {0x06}, 0x86, kPinFlagInitialized, {0x3F, 0x00}),
                                   pinRecord("Second", {0x06}, 0x87, kPinFlagInitialized, {0x3F, 0x00})}),
                           {PinId{0x86, PinScope::Global, {}}, PinId{0x87, PinScope::Global, {}}});
}

// The PIN deposited for the authentication key's PIN is not the signature
// key's: the signature key finds no deposit and presents nothing.
TEST(Pkcs15SignByKeyId, DepositForAnotherPinIsNotPresented)
{
    auto t = makeTwoKeys("Sign By Key Reader 3");
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto auth = describedKey(*plugin, *t.rig.session, keyIdOf(t.auth->certDer));
    const auto sign = describedKey(*plugin, *t.rig.session, keyIdOf(t.sign->certDer));
    ASSERT_TRUE(auth.pin.has_value());
    ASSERT_TRUE(sign.pin.has_value());
    ASSERT_NE(*auth.pin, *sign.pin);
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *auth.pin, secret(kAuthPin)));

    const auto result = plugin->sign(*t.rig.session, sign.id, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    expectNothingBeyondReading(t.rig.card->log);

    // Control: the deposit is there, for the key whose PIN it is.
    EXPECT_EQ(plugin->sign(*t.rig.session, auth.id, kHash384, SignMechanism::ECDSA_SHA384).outcome,
              SignResultOutcome::Ok);
}

// A "pin" credential names no PIN: it is ignored like any credential the
// plugin does not know, and deposits nothing. The session holds a deposit --
// the other key's PIN -- so it is the lookup under the key's own PIN that
// finds nothing, not a session with nothing deposited.
TEST(Pkcs15SignByKeyId, LegacyPinCredentialIsIgnored)
{
    auto t = makeTwoKeys("Sign By Key Reader 4");
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto auth = describedKey(*plugin, *t.rig.session, keyIdOf(t.auth->certDer));
    const auto sign = describedKey(*plugin, *t.rig.session, keyIdOf(t.sign->certDer));
    ASSERT_TRUE(auth.pin.has_value());
    ASSERT_TRUE(sign.pin.has_value());
    ASSERT_NE(*auth.pin, *sign.pin);
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *sign.pin, secret(kSignPin)));
    plugin->setCredentials(*t.rig.session, "pin", secret(kAuthPin));

    const auto result = plugin->sign(*t.rig.session, auth.id, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    expectNothingBeyondReading(t.rig.card->log);
}

// The card refuses the public key file of the FIRST key record, so the table
// describes only the second. That key is still signed with through its own
// record: its PIN, in its DF, and its key reference -- not those of the
// record that was left out before it.
TEST(Pkcs15SignByKeyId, KeyAfterARecordLeftOutSignsThroughItsOwnRecord)
{
    auto t = makeTwoKeys("Sign By Key Reader Left Out Record");
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*t.rig.session);
    conn.setTransmitFilter([card = t.rig.card](const APDUCommand& cmd) {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x00 && cmd.data == std::vector<std::uint8_t>{0x44, 0x0D}) {
            card->log.push_back(cmd);
            return APDUResponse{{}, 0x69, 0x82}; // the authentication key's public key file
        }
        return (*card)(cmd);
    });
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto keys = plugin->readKeys(*t.rig.session);
    ASSERT_EQ(keys.size(), 1U) << "rig regression: the first record must be left out";
    const auto& sign = keys[0];
    ASSERT_EQ(sign.id, keyIdOf(t.sign->certDer));
    ASSERT_EQ(sign.pin, (PinId{kSignPinReference, PinScope::Df, {0x0D, 0xF5}}));
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *sign.pin, secret(kSignPin)));
    const auto mark = t.rig.card->log.size();

    const auto result = plugin->sign(*t.rig.session, sign.id, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::Ok);
    std::vector<std::uint8_t> verified;
    std::vector<std::vector<std::uint8_t>> selectedBeforeVerify;
    std::vector<std::uint8_t> chosen;
    std::vector<std::uint8_t> lastSelected;
    for (std::size_t i = mark; i < t.rig.card->log.size(); ++i) {
        const auto& cmd = t.rig.card->log[i];
        // The DF the card is in: the last DF selected below the master file.
        if (cmd.ins == 0xA4 && cmd.p1 == 0x00 &&
            (cmd.data == std::vector<std::uint8_t>{0x0D, 0xF5} || cmd.data == std::vector<std::uint8_t>{0x50, 0x15}))
            lastSelected = cmd.data;
        if (isVerify(cmd)) {
            verified.push_back(cmd.p2);
            selectedBeforeVerify.push_back(lastSelected);
        }
        if (isMse(cmd) && !cmd.data.empty())
            chosen.push_back(cmd.data.back());
    }
    EXPECT_EQ(verified, (std::vector<std::uint8_t>{kSignPinReference})) << "one VERIFY, to the signature key's PIN";
    EXPECT_EQ(selectedBeforeVerify, (std::vector<std::vector<std::uint8_t>>{{0x0D, 0xF5}}))
        << "presented in the DF of that PIN";
    EXPECT_EQ(chosen, (std::vector<std::uint8_t>{kSignKeyReference}));
    EXPECT_TRUE(
        LibreSCRS::Plugin::signatureVerifies(sign.publicKey, SignMechanism::ECDSA_SHA384, kHash384, result.signature));
}

// The named key signs: its own PIN is presented, its own reference is chosen,
// and the signature verifies with the public key readKeys published for it.
TEST(Pkcs15SignByKeyId, SignsWithTheNamedKeyAndItsPin)
{
    auto t = makeTwoKeys("Sign By Key Reader 5");
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto auth = describedKey(*plugin, *t.rig.session, keyIdOf(t.auth->certDer));
    const auto sign = describedKey(*plugin, *t.rig.session, keyIdOf(t.sign->certDer));
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *auth.pin, secret(kAuthPin)));
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *sign.pin, secret(kSignPin)));

    const struct
    {
        const KeyData& key;
        std::uint8_t pinReference;
        std::uint8_t keyReference;
    } cases[] = {{sign, kSignPinReference, kSignKeyReference}, {auth, kAuthPinReference, kAuthKeyReference}};
    for (const auto& c : cases) {
        SCOPED_TRACE(static_cast<int>(c.keyReference));
        const auto mark = t.rig.card->log.size();

        const auto result = plugin->sign(*t.rig.session, c.key.id, kHash384, SignMechanism::ECDSA_SHA384);

        ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
        EXPECT_TRUE(LibreSCRS::Plugin::signatureVerifies(c.key.publicKey, SignMechanism::ECDSA_SHA384, kHash384,
                                                         result.signature));
        std::vector<std::uint8_t> verified;
        std::vector<std::uint8_t> chosen;
        for (std::size_t i = mark; i < t.rig.card->log.size(); ++i) {
            const auto& cmd = t.rig.card->log[i];
            if (isVerify(cmd))
                verified.push_back(cmd.p2);
            if (isMse(cmd) && !cmd.data.empty())
                chosen.push_back(cmd.data.back());
        }
        EXPECT_EQ(verified, (std::vector<std::uint8_t>{c.pinReference})) << "the PIN of that key, once";
        EXPECT_EQ(chosen, (std::vector<std::uint8_t>{c.keyReference})) << "the reference of that key";
    }
}

// The judge is the key the card keeps, not the certificate: the certificate
// carries the key the card signed with, the card's own copy names another,
// and the signature is refused. A judge reading the certificate would pass it.
TEST(Pkcs15SignByKeyId, SignatureOfAnotherKeyIsKeyMismatchEcdsa)
{
    auto t = makeTwoKeys("Sign By Key Reader 6");
    const auto used = std::make_shared<const EcTestKey>(makeEcTestKey("P-384"));
    t.rig.card->files[kAuthCertFid] = used->certDer;
    t.rig.card->ecKeys[kAuthKeyReference] = used.get();
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = describedKey(*plugin, *t.rig.session, keyIdOf(t.auth->certDer));
    const auto certificates = plugin->readCertificates(*t.rig.session);
    ASSERT_EQ(certificates.size(), 2U);
    ASSERT_EQ(certificates[0].pairing, Pairing::KeyMismatch) << "rig: the certificate is over the key the card uses";
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *key.pin, secret(kAuthPin)));

    const auto result = plugin->sign(*t.rig.session, key.id, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::KeyMismatch);
    EXPECT_TRUE(result.signature.empty());
    EXPECT_GT(countSince(t.rig.card->log, 0, isPso), 0U) << "rig: the card signed";
}

TEST(Pkcs15SignByKeyId, SignatureOfAnotherKeyIsKeyMismatchRsa)
{
    auto rig = makeRig("Sign By Key Reader 7");
    const auto declared = makeRsaTestKey("the key the card's copy names");
    const auto used = makeRsaTestKey("the key the card signs with");
    auto& files = rig.card->files;
    files[kAodfFid] = twoPins();
    files[kPrkdfFid] = rsaKeyRecord(0x01, {0x06}, 0x4420);
    files[kPukdfFid] = rsaPublicKeyRecord({0x01}, 0x01, PublicKeyAtPath{kAuthPublicKeyPath}, 2048);
    files[kAuthPublicKeyFid] = publicKeyFile(spkiOf(declared.certDer));
    files[kCdfFid] = certificateRecord(0x01, kAuthCertFid);
    files[kAuthCertFid] = used.certDer;
    rig.card->rsaKey = &used;
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = describedKey(*plugin, *rig.session, keyIdOf(declared.certDer));
    ASSERT_TRUE(plugin->depositPin(*rig.session, *key.pin, secret(kAuthPin)));
    const std::vector<std::uint8_t> message{'t', 'o', ' ', 's', 'i', 'g', 'n'};
    const auto digestInfo =
        LibreSCRS::Internal::Crypto::digestInfoOf(LibreSCRS::Internal::Crypto::DigestInfoHash::Sha256, message);

    const auto result = plugin->sign(*rig.session, key.id, digestInfo, SignMechanism::RSA_PKCS);

    EXPECT_EQ(result.outcome, SignResultOutcome::KeyMismatch);
    EXPECT_TRUE(result.signature.empty());
    EXPECT_GT(countSince(rig.card->log, 0, isPso), 0U) << "rig: the card signed";

    // Control: the same card signing with the key its copy names is accepted.
    rig.card->rsaKey = &declared;
    const auto accepted = plugin->sign(*rig.session, key.id, digestInfo, SignMechanism::RSA_PKCS);
    ASSERT_EQ(accepted.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(declared.verifies(EVP_sha256(), message, accepted.signature));
}

// An empty value erases the deposit of the PIN it names and no other.
TEST(Pkcs15SignByKeyId, EmptyDepositErasesOnlyThatPin)
{
    auto t = makeTwoKeys("Sign By Key Reader 8");
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto auth = describedKey(*plugin, *t.rig.session, keyIdOf(t.auth->certDer));
    const auto sign = describedKey(*plugin, *t.rig.session, keyIdOf(t.sign->certDer));
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *auth.pin, secret(kAuthPin)));
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *sign.pin, secret(kSignPin)));

    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *auth.pin, secret("")));

    EXPECT_EQ(plugin->sign(*t.rig.session, sign.id, kHash384, SignMechanism::ECDSA_SHA384).outcome,
              SignResultOutcome::Ok)
        << "the other PIN's deposit went with the erased one";
    const auto mark = t.rig.card->log.size();
    EXPECT_EQ(plugin->sign(*t.rig.session, auth.id, kHash384, SignMechanism::ECDSA_SHA384).outcome,
              SignResultOutcome::PluginError)
        << "the erased deposit is still used";
    EXPECT_EQ(t.rig.card->log.size(), mark) << "a key without a deposit sends nothing";
}

// A key whose record names a PIN the card does not have is described and
// never used: once the profile is read, signing with it sends nothing.
TEST(Pkcs15SignByKeyId, KeyWithUnknownProtectionIsRefusedBeforeAnyApdu)
{
    auto t = makeTwoKeys("Sign By Key Reader 9");
    t.rig.card->files[kPrkdfFid] =
        joined({ecPrivateKeyRecordFor(0x01, kAuthKeyReference, {0x09}, kApplicationDf, false),
                ecPrivateKeyRecordFor(0x02, kSignKeyReference, {0x22}, kSignatureDf, false)});
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = describedKey(*plugin, *t.rig.session, keyIdOf(t.auth->certDer));
    ASSERT_EQ(key.protection, KeyProtection::Unknown);
    ASSERT_FALSE(key.pin.has_value());
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, PinId{kAuthPinReference, PinScope::Global, {}}, secret(kAuthPin)));
    const auto mark = t.rig.card->log.size();

    const auto result = plugin->sign(*t.rig.session, key.id, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(t.rig.card->log.size(), mark) << "the card saw a command for a key whose PIN is unknown";
}

// A key the card keeps a public key for needs no certificate: it is described
// by that copy and signs under its identity.
TEST(Pkcs15SignByKeyId, KeyWithoutACertificateSignsByItsPublicKeyRecord)
{
    auto t = makeTwoKeys("Sign By Key Reader 10");
    t.rig.card->files[kCdfFid] = certificateRecord(0x02, kSignCertFid);
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    ASSERT_EQ(plugin->readCertificates(*t.rig.session).size(), 1U) << "rig: only the signature key has a certificate";
    const auto key = describedKey(*plugin, *t.rig.session, keyIdOf(t.auth->certDer));
    ASSERT_TRUE(plugin->depositPin(*t.rig.session, *key.pin, secret(kAuthPin)));

    const auto result = plugin->sign(*t.rig.session, key.id, kHash384, SignMechanism::ECDSA_SHA384);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(t.auth->verifiesRaw(kHash384, result.signature));
}
