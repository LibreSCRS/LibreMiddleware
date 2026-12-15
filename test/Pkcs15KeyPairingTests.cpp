// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The keys a PKCS#15 card describes and the certificates paired with them,
// through the plugin .so against a scripted card: what the public key
// directory proves, what is only declared, and how each PIN is named.
//
// Every key and certificate is made in the test; no card data is replayed.

#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/detail/ChannelInjection.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS_internal/SecureChannel/PlainChannel.h>
#include <session_access.h>

#include "pkcs15_card.h"

#include "ScriptedPkcs15Card.h"
#include "ec_test_key.h"
#include "log_capture.h"
#include "pin_id_vectors.h"
#include "rsa_test_key.h"

#include <apdu.h>
#include <pcsc_connection.h>

#include <gtest/gtest.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using LibreSCRS::Plugin::CanonicalPublicKey;
using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::CertificateData;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::offersKey;
using LibreSCRS::Plugin::Pairing;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::SecureChannel::PlainChannel;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::detail::ChannelInjector;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::SmartCard::Testing::makeDetachedCardSession;
using LibreSCRS::TestSupport::certificateRecord;
using LibreSCRS::TestSupport::derTlv;
using LibreSCRS::TestSupport::ecPrivateKeyRecordFor;
using LibreSCRS::TestSupport::EcTestKey;
using LibreSCRS::TestSupport::joined;
using LibreSCRS::TestSupport::kPinFlagInitialized;
using LibreSCRS::TestSupport::kPinFlagLocal;
using LibreSCRS::TestSupport::LogCapture;
using LibreSCRS::TestSupport::makeEcTestKey;
using LibreSCRS::TestSupport::pinRecord;
using LibreSCRS::TestSupport::pkcs15Aid;
using LibreSCRS::TestSupport::PublicKeyAtPath;
using LibreSCRS::TestSupport::publicKeyFile;
using LibreSCRS::TestSupport::PublicKeyInRecord;
using LibreSCRS::TestSupport::publicKeyRecord;
using LibreSCRS::TestSupport::rsaKeyRecord;
using LibreSCRS::TestSupport::rsaPublicKeyRecord;
using LibreSCRS::TestSupport::ScriptedPkcs15Card;
using LibreSCRS::TestSupport::selfSigned;
using LibreSCRS::TestSupport::spkiOf;
using LibreSCRS::TestSupport::spkiWithExplicitParams;
using LibreSCRS::TestSupport::tokenInfoWithLabel;
using LibreSCRS::TestSupport::withFilling;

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
// ECParameters naming secp384r1.
const std::vector<std::uint8_t> kSecp384r1 = {0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22};

// EF.ODF: private keys, certificates and PINs, and -- with @p publicKeys --
// the public key directory.
std::vector<std::uint8_t> odf(bool publicKeys)
{
    std::vector<std::uint8_t> out = {0xA0, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x01};
    if (publicKeys)
        out.insert(out.end(), {0xA1, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x02});
    out.insert(out.end(), {0xA4, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x04});
    out.insert(out.end(), {0xA8, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x08});
    return out;
}

// What OpenSSL writes for the bare public key: an RSAPublicKey for an RSA
// key, the uncompressed point for an EC key.
std::vector<std::uint8_t> barePublicKey(EVP_PKEY* key)
{
    unsigned char* der = nullptr;
    const int length = i2d_PublicKey(key, &der);
    if (length <= 0)
        throw std::runtime_error("i2d_PublicKey failed");
    std::vector<std::uint8_t> out(der, der + length);
    OPENSSL_free(der);
    return out;
}

KeyId keyIdOf(std::span<const std::uint8_t> certDer)
{
    const auto canonical = CanonicalPublicKey::fromCertificate(certDer);
    if (!canonical)
        throw std::runtime_error("the test certificate has no canonical key");
    return canonical->id;
}

struct Rig
{
    std::shared_ptr<CardSession> session;
    std::shared_ptr<ScriptedPkcs15Card> card;
};

// A card with the directories of @ref odf and nothing in them yet.
Rig makeRig(const std::string& readerName, bool publicKeys = true)
{
    Rig rig;
    rig.session = makeDetachedCardSession(readerName);
    rig.card = std::make_shared<ScriptedPkcs15Card>();
    rig.card->files = {
        {kEfOdf, odf(publicKeys)},
        {kEfTokenInfo, tokenInfoWithLabel("Key Pairing Token")},
        {kPrkdfFid, {}},
        {kCdfFid, {}},
        {kAodfFid, {}},
    };
    if (publicKeys)
        rig.card->files[kPukdfFid] = {};
    rig.card->selectableDfs = {0x3F00, kApplicationDf, kSignatureDf};

    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setTransmitFilter([card = rig.card](const APDUCommand& cmd) { return (*card)(cmd); });
    // A detached session cannot run a SELECT-based activation: the channel is
    // installed, bound to the PKCS#15 AID.
    ChannelInjector::installForTesting(*rig.session, std::make_unique<PlainChannel>(conn, pkcs15Aid()));
    return rig;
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

// Reading keys, certificates and the PIN list is SELECT and READ BINARY and
// nothing else: no VERIFY, no signature, nothing that spends a try or uses a
// key.
void expectOnlySelectAndRead(const std::vector<APDUCommand>& log)
{
    for (std::size_t i = 0; i < log.size(); ++i)
        EXPECT_TRUE(log[i].ins == 0xA4 || log[i].ins == 0xB0)
            << "command " << i << " has INS " << std::hex << static_cast<unsigned>(log[i].ins);
}

std::size_t selectsOf(const std::vector<APDUCommand>& log, std::uint16_t fid)
{
    return static_cast<std::size_t>(std::count_if(log.begin(), log.end(), [fid](const APDUCommand& c) {
        return c.ins == 0xA4 && c.p1 == 0x00 &&
               c.data == std::vector<std::uint8_t>{static_cast<std::uint8_t>(fid >> 8),
                                                   static_cast<std::uint8_t>(fid & 0xFF)};
    }));
}

// ---------------------------------------------------------------------------
// The measured shape: two P-384 keys, each with a public key record, the
// second one's certificate over ANOTHER key.
// ---------------------------------------------------------------------------

struct MeasuredShape
{
    Rig rig;
    EcTestKey auth;
    EcTestKey sign;
    EcTestKey other; ///< the key the signature certificate carries instead
};

// Auth: reference 0x47 in the application DF, global PIN 0x86. Sign:
// reference 0x46 in DF 0DF5, local PIN 0x92 of that DF, PIN per operation.
MeasuredShape makeMeasuredShape(const std::string& readerName)
{
    MeasuredShape m{makeRig(readerName), makeEcTestKey("P-384"), makeEcTestKey("P-384"), makeEcTestKey("P-384")};
    auto& files = m.rig.card->files;
    files[kAodfFid] = joined(
        {pinRecord("User PIN", {0x06}, 0x86, kPinFlagInitialized, {0x3F, 0x00}),
         pinRecord("Signature PIN", {0x22}, 0x92, kPinFlagLocal | kPinFlagInitialized, {0x3F, 0x00, 0x0D, 0xF5})});
    files[kPrkdfFid] = joined({ecPrivateKeyRecordFor(0x01, 0x47, {0x06}, kApplicationDf, false),
                               ecPrivateKeyRecordFor(0x02, 0x46, {0x22}, kSignatureDf, true)});
    files[kPukdfFid] = joined({publicKeyRecord({0x01}, 0x47, PublicKeyAtPath{kAuthPublicKeyPath}),
                               publicKeyRecord({0x02}, 0x46, PublicKeyAtPath{kSignPublicKeyPath})});
    files[kCdfFid] = joined({certificateRecord(0x01, kAuthCertFid), certificateRecord(0x02, kSignCertFid)});
    files[kAuthPublicKeyFid] = publicKeyFile(spkiOf(m.auth.certDer));
    files[kSignPublicKeyFid] = publicKeyFile(spkiOf(m.sign.certDer));
    files[kAuthCertFid] = m.auth.certDer;
    files[kSignCertFid] = m.other.certDer;
    return m;
}

// ---------------------------------------------------------------------------
// One key (id 01, reference 0x47, the PIN whose id is 01) and one certificate
// (id 01), with whatever public key directory the case needs.
// ---------------------------------------------------------------------------

struct OneKeyShape
{
    /// The key's protecting PIN id; empty names none.
    std::vector<std::uint8_t> authId = {0x01};
    /// The public key directory; disengaged leaves it out of the ODF.
    std::optional<std::vector<std::uint8_t>> publicKeys = std::nullopt;
    /// The file 3F00/5015/440D; disengaged means the card has no such file.
    std::optional<std::vector<std::uint8_t>> publicKeyFileContent = std::nullopt;
    std::vector<std::uint8_t> certificate;
    std::uint8_t certificateId = 0x01;
};

Rig makeOneKeyRig(const std::string& readerName, const OneKeyShape& shape)
{
    auto rig = makeRig(readerName, shape.publicKeys.has_value());
    auto& files = rig.card->files;
    files[kAodfFid] = pinRecord("PIN", {0x01}, 0x01, kPinFlagInitialized, {0x3F, 0x00});
    files[kPrkdfFid] = ecPrivateKeyRecordFor(0x01, 0x47, shape.authId, kApplicationDf, false);
    if (shape.publicKeys)
        files[kPukdfFid] = *shape.publicKeys;
    if (shape.publicKeyFileContent)
        files[kAuthPublicKeyFid] = *shape.publicKeyFileContent;
    files[kCdfFid] = certificateRecord(shape.certificateId, kAuthCertFid);
    files[kAuthCertFid] = shape.certificate;
    return rig;
}

// The public key record of key 01 naming the file 3F00/5015/440D.
std::vector<std::uint8_t> recordNamingTheFile()
{
    return publicKeyRecord({0x01}, 0x47, PublicKeyAtPath{kAuthPublicKeyPath});
}

struct Read
{
    std::vector<CertificateData> certificates;
    std::vector<KeyData> keys;
    std::vector<PinStatusEntry> pins;
};

Read readAll(const Rig& rig)
{
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    if (plugin == nullptr)
        throw std::runtime_error("the pkcs15 plugin is not loaded");
    Read out;
    out.certificates = plugin->readCertificates(*rig.session);
    out.keys = plugin->readKeys(*rig.session);
    out.pins = plugin->getPINList(*rig.session);
    return out;
}

// A certificate carries a key exactly when its pairing offers one; a key
// names a PIN exactly when a PIN protects it, and this plugin never says a
// key needs none.
void expectInvariants(const Read& read, const std::string& rigName)
{
    for (const auto& certificate : read.certificates) {
        EXPECT_EQ(certificate.key.has_value(), offersKey(certificate.pairing)) << rigName;
        if (certificate.key.has_value()) {
            EXPECT_TRUE(std::any_of(read.keys.begin(), read.keys.end(),
                                    [&certificate](const KeyData& key) { return key.id == *certificate.key; }))
                << rigName << ": the certificate names a key the card's keys do not list";
        }
    }
    for (const auto& key : read.keys) {
        EXPECT_EQ(key.pin.has_value(), key.protection == KeyProtection::Pin) << rigName;
        EXPECT_NE(key.protection, KeyProtection::None) << rigName;
    }
}

struct NamedRig
{
    std::string name;
    std::function<Rig(const std::string& readerName)> make;
};

// Every card shape of this file, for the cases that hold on all of them.
std::vector<NamedRig> everyRig()
{
    return {
        {"measured shape", [](const std::string& reader) { return makeMeasuredShape(reader).rig; }},
        {"no public key directory",
         [](const std::string& reader) {
             return makeOneKeyRig(reader, {.certificate = makeEcTestKey("P-384").certDer});
         }},
        {"public key file missing",
         [](const std::string& reader) {
             return makeOneKeyRig(reader,
                                  {.publicKeys = recordNamingTheFile(), .certificate = makeEcTestKey("P-384").certDer});
         }},
        {"public key file undecodable",
         [](const std::string& reader) {
             return makeOneKeyRig(reader, {.publicKeys = recordNamingTheFile(),
                                           .publicKeyFileContent = std::vector<std::uint8_t>(91, 0x5A),
                                           .certificate = makeEcTestKey("P-384").certDer});
         }},
        {"public key in the record, another key's",
         [](const std::string& reader) {
             const auto recorded = spkiOf(makeEcTestKey("P-384").certDer);
             return makeOneKeyRig(reader, {.publicKeys = publicKeyRecord({0x01}, 0x47, PublicKeyInRecord{recorded}),
                                           .certificate = makeEcTestKey("P-384").certDer});
         }},
        {"key that names an unknown PIN",
         [](const std::string& reader) {
             const auto key = makeEcTestKey("P-384");
             return makeOneKeyRig(reader, {.authId = {0x55},
                                           .publicKeys = recordNamingTheFile(),
                                           .publicKeyFileContent = spkiOf(key.certDer),
                                           .certificate = key.certDer});
         }},
        {"key that names no PIN",
         [](const std::string& reader) {
             const auto key = makeEcTestKey("P-384");
             return makeOneKeyRig(reader, {.authId = {},
                                           .publicKeys = recordNamingTheFile(),
                                           .publicKeyFileContent = spkiOf(key.certDer),
                                           .certificate = key.certDer});
         }},
        {"certificate that is not a certificate",
         [](const std::string& reader) {
             return makeOneKeyRig(reader, {.certificate = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}});
         }},
    };
}

} // namespace

// ---------------------------------------------------------------------------
// The measured shape
// ---------------------------------------------------------------------------

// The authentication certificate is proven by the card's own copy of the
// public key; the signature certificate carries a key the card's copy
// contradicts, so no key is offered with it. Both keys stay described, each
// with the PIN its record names.
TEST(Pkcs15KeyPairing, MeasuredShapeThroughThePlugin)
{
    const auto m = makeMeasuredShape("Key Pairing Reader Measured");
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    const auto certificates = plugin->readCertificates(*m.rig.session);
    const auto keys = plugin->readKeys(*m.rig.session);

    ASSERT_EQ(certificates.size(), 2U);
    EXPECT_EQ(certificates[0].pairing, Pairing::Proven);
    ASSERT_TRUE(certificates[0].key.has_value());
    EXPECT_EQ(*certificates[0].key, keyIdOf(m.auth.certDer));
    EXPECT_EQ(certificates[0].derBytes, m.auth.certDer);
    EXPECT_EQ(certificates[1].pairing, Pairing::KeyMismatch);
    EXPECT_FALSE(certificates[1].key.has_value());
    EXPECT_EQ(certificates[1].derBytes, m.other.certDer);

    ASSERT_EQ(keys.size(), 2U);
    const auto& auth = keys[0];
    EXPECT_EQ(auth.id, keyIdOf(m.auth.certDer));
    EXPECT_EQ(auth.publicKey, spkiOf(m.auth.certDer));
    EXPECT_EQ(auth.cardId, (std::vector<std::uint8_t>{0x01}));
    EXPECT_EQ(auth.label, "KEY");
    EXPECT_EQ(auth.protection, KeyProtection::Pin);
    ASSERT_TRUE(auth.pin.has_value());
    EXPECT_EQ(*auth.pin, (PinId{0x86, PinScope::Global, {}}));
    EXPECT_TRUE(auth.canSign);
    EXPECT_FALSE(auth.canDecipher);
    EXPECT_FALSE(auth.canDerive);
    EXPECT_FALSE(auth.canSignPss);
    EXPECT_FALSE(auth.alwaysAuthenticate);
    EXPECT_FALSE(auth.activationPending);
    EXPECT_FALSE(auth.activatable);

    const auto& sign = keys[1];
    EXPECT_EQ(sign.id, keyIdOf(m.sign.certDer)) << "the key is the card's copy, not the certificate's";
    EXPECT_EQ(sign.cardId, (std::vector<std::uint8_t>{0x02}));
    EXPECT_EQ(sign.protection, KeyProtection::Pin);
    ASSERT_TRUE(sign.pin.has_value());
    EXPECT_EQ(*sign.pin, (PinId{0x92, PinScope::Df, {0x0D, 0xF5}}));
    EXPECT_TRUE(sign.canSign);
    EXPECT_TRUE(sign.alwaysAuthenticate);
}

// The same card as it keeps its files: each certificate and each public key
// sits in a file larger than itself, zero-filled behind the object; the
// signature key's copy writes its curve out as explicit parameters; and no
// directory record names a curve. The verdicts are those of the bare objects,
// and a certificate is published without the filling.
TEST(Pkcs15KeyPairing, MeasuredShapeInFilesLargerThanTheirObjects)
{
    auto m = makeMeasuredShape("Key Pairing Reader Measured Filled");
    auto& files = m.rig.card->files;
    files[kAuthPublicKeyFid] = withFilling(spkiOf(m.auth.certDer), 472);
    const auto writtenOut = spkiWithExplicitParams(m.sign.key.get());
    ASSERT_NE(writtenOut, spkiOf(m.sign.certDer)) << "the copy must not name its curve";
    files[kSignPublicKeyFid] = withFilling(writtenOut, 7);
    files[kAuthCertFid] = withFilling(m.auth.certDer, 20);
    files[kSignCertFid] = withFilling(m.other.certDer, 1035);
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    const auto certificates = plugin->readCertificates(*m.rig.session);
    const auto keys = plugin->readKeys(*m.rig.session);

    ASSERT_EQ(certificates.size(), 2U);
    EXPECT_EQ(certificates[0].pairing, Pairing::Proven);
    ASSERT_TRUE(certificates[0].key.has_value());
    EXPECT_EQ(*certificates[0].key, keyIdOf(m.auth.certDer));
    EXPECT_EQ(certificates[0].derBytes, m.auth.certDer);
    EXPECT_EQ(certificates[1].pairing, Pairing::KeyMismatch);
    EXPECT_FALSE(certificates[1].key.has_value());
    EXPECT_EQ(certificates[1].derBytes, m.other.certDer);

    ASSERT_EQ(keys.size(), 2U);
    EXPECT_EQ(keys[0].id, keyIdOf(m.auth.certDer));
    EXPECT_EQ(keys[1].id, keyIdOf(m.sign.certDer)) << "the key is the card's copy, not the certificate's";
    EXPECT_EQ(keys[1].publicKey, spkiOf(m.sign.certDer)) << "a known curve is named, however the card wrote it";
    ASSERT_TRUE(keys[1].pin.has_value());
    EXPECT_EQ(*keys[1].pin, (PinId{0x92, PinScope::Df, {0x0D, 0xF5}}));
    EXPECT_TRUE(keys[1].alwaysAuthenticate);
    expectOnlySelectAndRead(m.rig.card->log);
}

// A certificate file that holds anything behind the certificate but zero
// filling is not answered with its first object: no key is described from it.
TEST(Pkcs15KeyPairing, CertificateFileHoldingMoreThanTheCertificateOffersNoKey)
{
    const auto key = makeEcTestKey("P-384");
    const auto second = makeEcTestKey("P-384");
    const std::vector<std::pair<std::string, std::vector<std::uint8_t>>> files = {
        {"Second", joined({key.certDer, second.certDer})},
        {"Second Behind Filling", joined({withFilling(key.certDer, 16), second.certDer})},
        {"Other Filling", withFilling(key.certDer, 20, 0xFF)},
    };
    for (const auto& [name, file] : files) {
        SCOPED_TRACE(name);
        const auto rig = makeOneKeyRig("Key Pairing Reader Certificate And More " + name, {.certificate = file});
        const LogCapture log{"test.pkcs15"};

        const auto read = readAll(rig);

        ASSERT_EQ(read.certificates.size(), 1U);
        EXPECT_EQ(read.certificates[0].pairing, Pairing::NoKey);
        EXPECT_FALSE(read.certificates[0].key.has_value());
        EXPECT_EQ(read.certificates[0].derBytes, file) << "handed out as the card holds it";
        EXPECT_TRUE(read.keys.empty());
        EXPECT_TRUE(log.mentions("bytes after the certificate"));
    }
}

// ---------------------------------------------------------------------------
// How a PIN is named
// ---------------------------------------------------------------------------

TEST(Pkcs15KeyPairing, PinIdVectors)
{
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    int row = 0;
    for (const auto& vector : LibreSCRS::TestSupport::pinIdVectors()) {
        SCOPED_TRACE(vector.name);
        // The scripted card is selected by AID, so its application is the
        // default one; a row about another application needs another rig.
        ASSERT_EQ(vector.applicationPath, (std::vector<std::uint8_t>{0x3F, 0x00, 0x50, 0x15}));
        auto rig = makeRig("Key Pairing Reader Pin Vector " + std::to_string(row++));
        const std::uint8_t flags = static_cast<std::uint8_t>(kPinFlagInitialized | (vector.local ? kPinFlagLocal : 0));
        rig.card->files[kAodfFid] = pinRecord("PIN", {0x01}, vector.reference, flags, vector.recordPath);

        const auto pins = plugin->getPINList(*rig.session);

        ASSERT_EQ(pins.size(), 1U);
        EXPECT_EQ(pins[0].id, vector.expected);
    }
}

// A card selected by AID tells the plugin no application path; the default
// one stands in, so a local PIN of 3F00/5015 is the application's and a local
// PIN of another DF is not.
TEST(Pkcs15KeyPairing, ApplicationPathIsNeverEmpty)
{
    auto rig = makeRig("Key Pairing Reader Application Path");
    rig.card->files[kAodfFid] = joined(
        {pinRecord("Application PIN", {0x01}, 0x81, kPinFlagLocal | kPinFlagInitialized, {0x3F, 0x00, 0x50, 0x15}),
         pinRecord("Other PIN", {0x02}, 0x82, kPinFlagLocal | kPinFlagInitialized, {0x3F, 0x00, 0x0D, 0xF5})});
    {
        auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
        PlainChannel channel(conn, pkcs15Aid());
        pkcs15::PKCS15Card card(channel);
        (void)card.readProfile();
        ASSERT_TRUE(card.applicationPath().empty()) << "the rig must be a card that names no application path";
    }
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    const auto pins = plugin->getPINList(*rig.session);

    ASSERT_EQ(pins.size(), 2U);
    EXPECT_EQ(pins[0].id, (PinId{0x81, PinScope::Application, {}}));
    EXPECT_EQ(pins[1].id, (PinId{0x82, PinScope::Df, {0x0D, 0xF5}}));
}

// The PIN list names each PIN by its id and lists the keys it protects.
TEST(Pkcs15KeyPairing, PinListNamesPinsByIdAndListsProtectedKeys)
{
    const auto m = makeMeasuredShape("Key Pairing Reader Pin List");
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    const auto pins = plugin->getPINList(*m.rig.session);

    ASSERT_EQ(pins.size(), 2U);
    EXPECT_EQ(pins[0].id, (PinId{0x86, PinScope::Global, {}}));
    EXPECT_EQ(pins[0].protects, (std::vector<KeyId>{keyIdOf(m.auth.certDer)}));
    EXPECT_EQ(pins[1].id, (PinId{0x92, PinScope::Df, {0x0D, 0xF5}}));
    EXPECT_EQ(pins[1].protects, (std::vector<KeyId>{keyIdOf(m.sign.certDer)}));
    expectOnlySelectAndRead(m.rig.card->log);

    // One reference in two DFs is two PINs.
    auto twoDfs = makeRig("Key Pairing Reader Pin List Two DFs");
    twoDfs.card->files[kAodfFid] =
        joined({pinRecord("First", {0x01}, 0x92, kPinFlagLocal | kPinFlagInitialized, {0x3F, 0x00, 0x0D, 0xF5}),
                pinRecord("Second", {0x02}, 0x92, kPinFlagLocal | kPinFlagInitialized, {0x3F, 0x00, 0x0D, 0xF6})});

    const auto sameReference = plugin->getPINList(*twoDfs.session);

    ASSERT_EQ(sameReference.size(), 2U);
    EXPECT_EQ(sameReference[0].id, (PinId{0x92, PinScope::Df, {0x0D, 0xF5}}));
    EXPECT_EQ(sameReference[1].id, (PinId{0x92, PinScope::Df, {0x0D, 0xF6}}));
    EXPECT_NE(sameReference[0].id, sameReference[1].id);
    EXPECT_TRUE(sameReference[0].protects.empty());
    expectOnlySelectAndRead(twoDfs.card->log);
}

// ---------------------------------------------------------------------------
// A key whose PIN the card does not name
// ---------------------------------------------------------------------------

namespace {

void expectUnknownProtection(const std::vector<std::uint8_t>& authId, const std::string& readerName)
{
    const auto key = makeEcTestKey("P-384");
    const auto rig = makeOneKeyRig(readerName, {.authId = authId,
                                                .publicKeys = recordNamingTheFile(),
                                                .publicKeyFileContent = spkiOf(key.certDer),
                                                .certificate = key.certDer});

    const auto read = readAll(rig);

    ASSERT_EQ(read.keys.size(), 1U) << "the key stays described";
    EXPECT_EQ(read.keys[0].id, keyIdOf(key.certDer));
    EXPECT_EQ(read.keys[0].protection, KeyProtection::Unknown);
    EXPECT_FALSE(read.keys[0].pin.has_value());
    EXPECT_FALSE(read.keys[0].canSign);
    EXPECT_FALSE(read.keys[0].canDecipher);
    EXPECT_FALSE(read.keys[0].canDerive);
    EXPECT_FALSE(read.keys[0].canSignPss);
    ASSERT_EQ(read.pins.size(), 1U);
    EXPECT_TRUE(read.pins[0].protects.empty()) << "no PIN is said to protect it";
}

} // namespace

TEST(Pkcs15KeyPairing, KeyWhoseAuthIdNamesNoPinIsUnknown)
{
    expectUnknownProtection({0x55}, "Key Pairing Reader Unknown Auth Id");
}

TEST(Pkcs15KeyPairing, KeyWithEmptyAuthIdIsUnknown)
{
    expectUnknownProtection({}, "Key Pairing Reader Empty Auth Id");
}

// ---------------------------------------------------------------------------
// What the public key directory proves
// ---------------------------------------------------------------------------

namespace {

struct Paired
{
    CertificateData certificate;
    std::vector<KeyData> keys;
};

Paired pairOf(const Rig& rig)
{
    const auto read = readAll(rig);
    if (read.certificates.size() != 1)
        throw std::runtime_error("the rig must yield one certificate");
    return {read.certificates[0], read.keys};
}

void expectProven(const Paired& paired, std::span<const std::uint8_t> certDer)
{
    EXPECT_EQ(paired.certificate.pairing, Pairing::Proven);
    ASSERT_TRUE(paired.certificate.key.has_value());
    EXPECT_EQ(*paired.certificate.key, keyIdOf(certDer));
    ASSERT_EQ(paired.keys.size(), 1U);
    EXPECT_EQ(paired.keys[0].id, keyIdOf(certDer));
}

void expectCardDeclared(const Paired& paired, std::span<const std::uint8_t> certDer)
{
    EXPECT_EQ(paired.certificate.pairing, Pairing::CardDeclared);
    ASSERT_TRUE(paired.certificate.key.has_value());
    EXPECT_EQ(*paired.certificate.key, keyIdOf(certDer));
    ASSERT_EQ(paired.keys.size(), 1U);
    EXPECT_EQ(paired.keys[0].id, keyIdOf(certDer));
}

} // namespace

// A key written into the directory record is the card's own copy as much as
// one in a file: equal to the certificate's it proves the pair, different it
// contradicts it.
TEST(Pkcs15KeyPairing, PuKdfDirectValueIsIndependent)
{
    const auto key = makeEcTestKey("P-384");
    const auto same =
        makeOneKeyRig("Key Pairing Reader Direct Same",
                      {.publicKeys = publicKeyRecord({0x01}, 0x47, PublicKeyInRecord{spkiOf(key.certDer)}),
                       .certificate = key.certDer});
    expectProven(pairOf(same), key.certDer);

    const auto recorded = makeEcTestKey("P-384");
    const auto different =
        makeOneKeyRig("Key Pairing Reader Direct Different",
                      {.publicKeys = publicKeyRecord({0x01}, 0x47, PublicKeyInRecord{spkiOf(recorded.certDer)}),
                       .certificate = key.certDer});
    const auto paired = pairOf(different);
    EXPECT_EQ(paired.certificate.pairing, Pairing::KeyMismatch);
    EXPECT_FALSE(paired.certificate.key.has_value());
    ASSERT_EQ(paired.keys.size(), 1U);
    EXPECT_EQ(paired.keys[0].id, keyIdOf(recorded.certDer));
}

// The file holds a bare RSAPublicKey, not a SubjectPublicKeyInfo.
TEST(Pkcs15KeyPairing, PuKdfAsBareRsaPublicKey)
{
    const auto key = LibreSCRS::TestSupport::makeRsaTestKey();
    auto rig = makeRig("Key Pairing Reader Bare RSA");
    auto& files = rig.card->files;
    files[kAodfFid] = pinRecord("PIN", {0x01}, 0x01, kPinFlagInitialized, {0x3F, 0x00});
    files[kPrkdfFid] = rsaKeyRecord(0x01, {0x01}, 0x4412);
    files[kPukdfFid] = rsaPublicKeyRecord({0x01}, 0x01, PublicKeyAtPath{kAuthPublicKeyPath}, 2048);
    files[kAuthPublicKeyFid] = barePublicKey(key.key.get());
    files[kCdfFid] = certificateRecord(0x01, kAuthCertFid);
    files[kAuthCertFid] = key.certDer;

    expectProven(pairOf(rig), key.certDer);
}

// The file holds a bare EC point; the curve is in the directory record.
TEST(Pkcs15KeyPairing, PuKdfAsEcPointWithParameters)
{
    const auto key = makeEcTestKey("P-384");
    const auto rig =
        makeOneKeyRig("Key Pairing Reader Bare Point",
                      {.publicKeys = publicKeyRecord({0x01}, 0x47, PublicKeyAtPath{kAuthPublicKeyPath}, kSecp384r1),
                       .publicKeyFileContent = barePublicKey(key.key.get()),
                       .certificate = key.certDer});

    expectProven(pairOf(rig), key.certDer);
}

// The PKCS#15 "spki" choice wraps the SubjectPublicKeyInfo in [1], as an
// element of its own or in place of the SEQUENCE tag.
TEST(Pkcs15KeyPairing, PuKdfSpkiChoiceIsUnwrapped)
{
    const auto key = makeEcTestKey("P-384");
    const auto spki = spkiOf(key.certDer);
    const auto explicitRig = makeOneKeyRig(
        "Key Pairing Reader Spki Explicit",
        {.publicKeys = recordNamingTheFile(), .publicKeyFileContent = derTlv(0xA1, spki), .certificate = key.certDer});
    expectProven(pairOf(explicitRig), key.certDer);

    auto retagged = spki;
    retagged[0] = 0xA1;
    const auto implicitRig = makeOneKeyRig(
        "Key Pairing Reader Spki Implicit",
        {.publicKeys = recordNamingTheFile(), .publicKeyFileContent = retagged, .certificate = key.certDer});
    expectProven(pairOf(implicitRig), key.certDer);
}

// ---------------------------------------------------------------------------
// A card with no copy of the public key the plugin can read
// ---------------------------------------------------------------------------

TEST(Pkcs15KeyPairing, NoPuKdfIsCardDeclared)
{
    const auto key = makeEcTestKey("P-384");
    const auto rig = makeOneKeyRig("Key Pairing Reader No PuKDF", {.certificate = key.certDer});

    expectCardDeclared(pairOf(rig), key.certDer);
}

// The record names a file the card does not have (6A82).
TEST(Pkcs15KeyPairing, PuKdfFileMissingIsCardDeclared)
{
    const auto key = makeEcTestKey("P-384");
    const auto rig = makeOneKeyRig("Key Pairing Reader PuKDF File Missing",
                                   {.publicKeys = recordNamingTheFile(), .certificate = key.certDer});
    const LogCapture log{"test.pkcs15"};

    expectCardDeclared(pairOf(rig), key.certDer);
    EXPECT_GE(selectsOf(rig.card->log, kAuthPublicKeyFid), 1U) << "the card must have been asked for the file";
    EXPECT_TRUE(log.mentions("the public key its directory record names cannot be read"));
}

TEST(Pkcs15KeyPairing, PuKdfUndecodableIsCardDeclared)
{
    const auto key = makeEcTestKey("P-384");
    const auto rig = makeOneKeyRig("Key Pairing Reader PuKDF Undecodable",
                                   {.publicKeys = recordNamingTheFile(),
                                    .publicKeyFileContent = std::vector<std::uint8_t>(91, 0x5A),
                                    .certificate = key.certDer});
    const LogCapture log{"test.pkcs15"};

    expectCardDeclared(pairOf(rig), key.certDer);
    EXPECT_TRUE(log.mentions("the public key its directory record names does not decode"));
}

// A copy of the key that decodes stays the card's copy whatever follows it in
// the file -- other filling, or a second object: its first object is taken,
// and that is said. What follows a key never turns a contradicted
// certificate into a declared pair.
TEST(Pkcs15KeyPairing, PuKdfFileHoldingMoreThanTheKeyStillJudgesThePair)
{
    const auto key = makeEcTestKey("P-384");
    const auto recorded = makeEcTestKey("P-384");
    constexpr const char* kWarning = "holds more than the key";
    const auto tails = [](const std::vector<std::uint8_t>& spki) {
        return std::vector<std::pair<std::string, std::vector<std::uint8_t>>>{
            {"Second", joined({spki, spki})},
            {"Other Filling", withFilling(spki, 7, 0xFF)},
        };
    };
    for (const auto& [name, file] : tails(spkiOf(recorded.certDer))) {
        SCOPED_TRACE(name);
        const auto rig = makeOneKeyRig(
            "Key Pairing Reader Other Key And More " + name,
            {.publicKeys = recordNamingTheFile(), .publicKeyFileContent = file, .certificate = key.certDer});
        const LogCapture log{"test.pkcs15"};

        const auto paired = pairOf(rig);

        EXPECT_EQ(paired.certificate.pairing, Pairing::KeyMismatch);
        EXPECT_FALSE(paired.certificate.key.has_value());
        ASSERT_EQ(paired.keys.size(), 1U);
        EXPECT_EQ(paired.keys[0].id, keyIdOf(recorded.certDer));
        EXPECT_TRUE(log.mentions(kWarning));
    }
    for (const auto& [name, file] : tails(spkiOf(key.certDer))) {
        SCOPED_TRACE(name);
        const auto rig = makeOneKeyRig(
            "Key Pairing Reader Same Key And More " + name,
            {.publicKeys = recordNamingTheFile(), .publicKeyFileContent = file, .certificate = key.certDer});
        const LogCapture log{"test.pkcs15"};

        expectProven(pairOf(rig), key.certDer);
        EXPECT_TRUE(log.mentions(kWarning));
    }
    {
        // The copy with its curve written out, followed by other filling.
        const auto rig =
            makeOneKeyRig("Key Pairing Reader Written Out And More",
                          {.publicKeys = recordNamingTheFile(),
                           .publicKeyFileContent = withFilling(spkiWithExplicitParams(recorded.key.get()), 7, 0xFF),
                           .certificate = key.certDer});
        const LogCapture log{"test.pkcs15"};

        const auto paired = pairOf(rig);

        EXPECT_EQ(paired.certificate.pairing, Pairing::KeyMismatch);
        ASSERT_EQ(paired.keys.size(), 1U);
        EXPECT_EQ(paired.keys[0].id, keyIdOf(recorded.certDer));
        EXPECT_TRUE(log.mentions(kWarning));
    }
}

// Zero filling is dropped behind every form a key is written in as one
// element, and nothing is said about it.
TEST(Pkcs15KeyPairing, PuKdfZeroFillingBehindEveryOneElementForm)
{
    constexpr const char* kWarning = "holds more than the key";
    const auto key = makeEcTestKey("P-384");
    const auto spki = spkiOf(key.certDer);
    auto retagged = spki;
    retagged[0] = 0xA1;
    const std::vector<std::pair<std::string, std::vector<std::uint8_t>>> files = {
        {"Wrapped", withFilling(derTlv(0xA1, spki), 9)},
        {"Retagged", withFilling(retagged, 9)},
    };
    for (const auto& [name, file] : files) {
        SCOPED_TRACE(name);
        const auto rig = makeOneKeyRig(
            "Key Pairing Reader Filled " + name,
            {.publicKeys = recordNamingTheFile(), .publicKeyFileContent = file, .certificate = key.certDer});
        const LogCapture log{"test.pkcs15"};

        expectProven(pairOf(rig), key.certDer);
        EXPECT_FALSE(log.mentions(kWarning));
    }
    {
        const auto rsa = LibreSCRS::TestSupport::makeRsaTestKey();
        auto rig = makeRig("Key Pairing Reader Filled Bare RSA");
        auto& cardFiles = rig.card->files;
        cardFiles[kAodfFid] = pinRecord("PIN", {0x01}, 0x01, kPinFlagInitialized, {0x3F, 0x00});
        cardFiles[kPrkdfFid] = rsaKeyRecord(0x01, {0x01}, 0x4412);
        cardFiles[kPukdfFid] = rsaPublicKeyRecord({0x01}, 0x01, PublicKeyAtPath{kAuthPublicKeyPath}, 2048);
        cardFiles[kAuthPublicKeyFid] = withFilling(barePublicKey(rsa.key.get()), 242);
        cardFiles[kCdfFid] = certificateRecord(0x01, kAuthCertFid);
        cardFiles[kAuthCertFid] = rsa.certDer;
        const LogCapture log{"test.pkcs15"};

        expectProven(pairOf(rig), rsa.certDer);
        EXPECT_FALSE(log.mentions(kWarning));
    }
}

namespace {

// The certificates, keys and PINs the plugin reports now.
Read readThrough(CardPlugin& plugin, const Rig& rig)
{
    Read out;
    out.certificates = plugin.readCertificates(*rig.session);
    out.keys = plugin.readKeys(*rig.session);
    out.pins = plugin.getPINList(*rig.session);
    return out;
}

// Answers 6982 (security status not satisfied) to the SELECT of file @p fid,
// or to the READ BINARY that follows it, while @p refusing holds.
void refuseFile(const Rig& rig, std::uint16_t fid, std::uint8_t refusedIns, std::shared_ptr<bool> refusing)
{
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setTransmitFilter([card = rig.card, refusing = std::move(refusing), refusedIns, fid](const APDUCommand& cmd) {
        const bool selectsTheFile = cmd.ins == 0xA4 && cmd.p1 == 0x00 &&
                                    cmd.data == std::vector<std::uint8_t>{static_cast<std::uint8_t>(fid >> 8),
                                                                          static_cast<std::uint8_t>(fid & 0xFF)};
        const bool readsTheFile = cmd.ins == 0xB0 && card->selectedFid == fid;
        if (*refusing && (refusedIns == 0xA4 ? selectsTheFile : readsTheFile)) {
            card->log.push_back(cmd);
            return APDUResponse{{}, 0x69, 0x82};
        }
        return (*card)(cmd);
    });
}

} // namespace

// A card that refuses the public key file with anything but "no such file"
// has not said it has no copy: the key is not described -- in particular not
// from the certificate, which the card's copy might contradict -- while the
// certificate and the PIN are still reported, so the PIN can still be named.
// Nothing is remembered: every call asks for the file again, and once the
// card answers the pair is proven. Refused at the SELECT and at the READ
// BINARY alike.
TEST(Pkcs15KeyPairing, RefusedPuKdfReadIsNotAVerdict)
{
    int reader = 0;
    for (const std::uint8_t refusedIns : {std::uint8_t{0xA4}, std::uint8_t{0xB0}}) {
        SCOPED_TRACE(refusedIns == 0xA4 ? "SELECT refused" : "READ BINARY refused");
        const auto key = makeEcTestKey("P-384");
        const auto rig = makeOneKeyRig("Key Pairing Reader Refused " + std::to_string(reader++),
                                       {.publicKeys = recordNamingTheFile(),
                                        .publicKeyFileContent = spkiOf(key.certDer),
                                        .certificate = key.certDer});
        auto refusing = std::make_shared<bool>(true);
        refuseFile(rig, kAuthPublicKeyFid, refusedIns, refusing);
        CardPluginService registry{pluginDir()};
        auto plugin = findPkcs15(registry);
        ASSERT_NE(plugin, nullptr);

        const auto refused = readThrough(*plugin, rig);

        ASSERT_EQ(refused.certificates.size(), 1U) << "the certificate was read: it is reported";
        EXPECT_EQ(refused.certificates[0].derBytes, key.certDer);
        EXPECT_EQ(refused.certificates[0].pairing, Pairing::NoKey) << "not CardDeclared: the card refused";
        EXPECT_FALSE(refused.certificates[0].key.has_value());
        EXPECT_TRUE(refused.keys.empty()) << "the key is not described from the certificate";
        ASSERT_EQ(refused.pins.size(), 1U) << "the PIN is still named";
        EXPECT_EQ(refused.pins[0].id, (PinId{0x01, PinScope::Global, {}}));
        EXPECT_TRUE(refused.pins[0].protects.empty());
        EXPECT_EQ(selectsOf(rig.card->log, kAuthPublicKeyFid), 3U) << "each of the three calls asked again";

        *refusing = false;
        const auto certificates = plugin->readCertificates(*rig.session);

        ASSERT_EQ(certificates.size(), 1U);
        EXPECT_EQ(certificates[0].pairing, Pairing::Proven);
        ASSERT_TRUE(certificates[0].key.has_value());
        EXPECT_EQ(*certificates[0].key, keyIdOf(key.certDer));
        const auto pins = plugin->getPINList(*rig.session);
        ASSERT_EQ(pins.size(), 1U);
        EXPECT_EQ(pins[0].protects, (std::vector<KeyId>{keyIdOf(key.certDer)}));
        EXPECT_EQ(selectsOf(rig.card->log, kAuthPublicKeyFid), 4U) << "the complete table is kept";
    }
}

// The same for a certificate the card refuses: that is not a card without the
// certificate. A key only that certificate could describe is not described,
// the PIN is still named, nothing is remembered, and the next call reads the
// certificate again.
TEST(Pkcs15KeyPairing, RefusedCertificateReadIsNotCached)
{
    int reader = 0;
    for (const std::uint8_t refusedIns : {std::uint8_t{0xA4}, std::uint8_t{0xB0}}) {
        SCOPED_TRACE(refusedIns == 0xA4 ? "SELECT refused" : "READ BINARY refused");
        const auto key = makeEcTestKey("P-384");
        const auto rig = makeOneKeyRig("Key Pairing Reader Refused Certificate " + std::to_string(reader++),
                                       {.certificate = key.certDer});
        auto refusing = std::make_shared<bool>(true);
        refuseFile(rig, kAuthCertFid, refusedIns, refusing);
        CardPluginService registry{pluginDir()};
        auto plugin = findPkcs15(registry);
        ASSERT_NE(plugin, nullptr);

        const auto refused = readThrough(*plugin, rig);

        EXPECT_TRUE(refused.certificates.empty()) << "nothing was read of it";
        EXPECT_TRUE(refused.keys.empty());
        ASSERT_EQ(refused.pins.size(), 1U) << "the PIN is still named";
        EXPECT_EQ(selectsOf(rig.card->log, kAuthCertFid), 3U) << "each of the three calls asked again";

        *refusing = false;
        const auto read = readThrough(*plugin, rig);

        ASSERT_EQ(read.certificates.size(), 1U) << "the refusal was not remembered";
        EXPECT_EQ(read.certificates[0].pairing, Pairing::CardDeclared);
        ASSERT_EQ(read.keys.size(), 1U);
        EXPECT_EQ(read.keys[0].id, keyIdOf(key.certDer));
        EXPECT_EQ(read.certificates[0].key, read.keys[0].id);
        ASSERT_EQ(read.pins.size(), 1U);
        EXPECT_EQ(read.pins[0].protects, (std::vector<KeyId>{read.keys[0].id}));
        EXPECT_EQ(selectsOf(rig.card->log, kAuthCertFid), 4U) << "the complete table is kept";
    }
}

// Two certificates under one iD declare a key only when they agree; with one
// of them refused nobody knows whether they do, so the one that was read does
// not describe the key.
TEST(Pkcs15KeyPairing, RefusedCertificateAmongTwoUnderOneIdDeclaresNoKey)
{
    constexpr std::uint16_t kSecondCertFid = 0x4412;
    const auto key = makeEcTestKey("P-384");
    const auto rig = makeOneKeyRig("Key Pairing Reader Refused One Of Two Certificates", {.certificate = key.certDer});
    rig.card->files[kCdfFid] = joined({certificateRecord(0x01, kAuthCertFid), certificateRecord(0x01, kSecondCertFid)});
    rig.card->files[kSecondCertFid] = key.certDer;
    auto refusing = std::make_shared<bool>(true);
    refuseFile(rig, kSecondCertFid, 0xA4, refusing);
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    const auto refused = readThrough(*plugin, rig);

    EXPECT_TRUE(refused.keys.empty());
    ASSERT_EQ(refused.certificates.size(), 1U) << "the certificate that was read is still listed";
    EXPECT_EQ(refused.certificates[0].pairing, Pairing::NoKey);

    *refusing = false;
    const auto read = readThrough(*plugin, rig);

    ASSERT_EQ(read.keys.size(), 1U);
    ASSERT_EQ(read.certificates.size(), 2U);
    EXPECT_EQ(read.certificates[0].pairing, Pairing::CardDeclared);
    EXPECT_EQ(read.certificates[1].pairing, Pairing::CardDeclared);
}

// A certificate record that names no file -- a path that is not pairs of
// bytes -- names no certificate: that is a verdict, not a refusal. Nothing is
// asked of the card for it, and the table is kept: the second call reads no
// key file again.
TEST(Pkcs15KeyPairing, CertificateRecordWithoutAUsablePathIsAVerdict)
{
    const auto key = makeEcTestKey("P-384");
    const auto rig = makeOneKeyRig(
        "Key Pairing Reader Certificate Without A Path",
        {.publicKeys = recordNamingTheFile(), .publicKeyFileContent = spkiOf(key.certDer), .certificate = key.certDer});
    // The record of certificateRecord(0x01, ...), its path cut to three bytes.
    rig.card->files[kCdfFid] =
        derTlv(0x30, joined({derTlv(0x30, {0x0C, 0x04, 0x43, 0x65, 0x72, 0x74}), derTlv(0x30, derTlv(0x04, {0x01})),
                             derTlv(0xA1, derTlv(0x30, derTlv(0x04, {0x3F, 0x00, 0x44})))}));
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    const auto first = readThrough(*plugin, rig);

    EXPECT_TRUE(first.certificates.empty());
    ASSERT_EQ(first.keys.size(), 1U) << "the key is described by the card's own copy";
    EXPECT_EQ(first.keys[0].id, keyIdOf(key.certDer));
    EXPECT_EQ(selectsOf(rig.card->log, kAuthPublicKeyFid), 1U) << "the table of the first call is kept";

    const auto second = readThrough(*plugin, rig);

    EXPECT_EQ(second.keys.size(), 1U);
    EXPECT_EQ(selectsOf(rig.card->log, kAuthPublicKeyFid), 1U) << "the second call reads no key file";
}

// A key the card keeps its own copy of is described whatever became of the
// certificate; the certificate is still asked for again on the next call.
TEST(Pkcs15KeyPairing, RefusedCertificateReadLeavesAKeyWithItsOwnCopyDescribed)
{
    const auto key = makeEcTestKey("P-384");
    const auto rig = makeOneKeyRig(
        "Key Pairing Reader Refused Certificate Own Copy",
        {.publicKeys = recordNamingTheFile(), .publicKeyFileContent = spkiOf(key.certDer), .certificate = key.certDer});
    auto refusing = std::make_shared<bool>(true);
    refuseFile(rig, kAuthCertFid, 0xA4, refusing);
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    const auto refused = readThrough(*plugin, rig);

    EXPECT_TRUE(refused.certificates.empty());
    ASSERT_EQ(refused.keys.size(), 1U);
    EXPECT_EQ(refused.keys[0].id, keyIdOf(key.certDer));
    ASSERT_EQ(refused.pins.size(), 1U);
    EXPECT_EQ(refused.pins[0].protects, (std::vector<KeyId>{keyIdOf(key.certDer)}));

    *refusing = false;
    const auto certificates = plugin->readCertificates(*rig.session);

    ASSERT_EQ(certificates.size(), 1U);
    EXPECT_EQ(certificates[0].pairing, Pairing::Proven);
}

// One key of two is refused: the other is described and found where the card
// keeps it -- the table's source index survives the key that was left out.
TEST(Pkcs15KeyPairing, RefusedPuKdfReadLeavesTheOtherKeysDescribed)
{
    auto m = makeMeasuredShape("Key Pairing Reader Refused One Of Two");
    m.rig.card->files[kSignCertFid] = m.sign.certDer;
    auto refusing = std::make_shared<bool>(true);
    refuseFile(m.rig, kAuthPublicKeyFid, 0xA4, refusing);
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    const auto refused = readThrough(*plugin, m.rig);

    ASSERT_EQ(refused.keys.size(), 1U);
    EXPECT_EQ(refused.keys[0].id, keyIdOf(m.sign.certDer));
    EXPECT_EQ(refused.keys[0].pin, (PinId{0x92, PinScope::Df, {0x0D, 0xF5}}));
    EXPECT_TRUE(refused.keys[0].alwaysAuthenticate) << "the second record's own policy";
    ASSERT_EQ(refused.certificates.size(), 2U);
    EXPECT_EQ(refused.certificates[0].pairing, Pairing::NoKey);
    EXPECT_EQ(refused.certificates[1].pairing, Pairing::Proven);
    ASSERT_EQ(refused.pins.size(), 2U);
    EXPECT_TRUE(refused.pins[0].protects.empty());
    EXPECT_EQ(refused.pins[1].protects, (std::vector<KeyId>{keyIdOf(m.sign.certDer)}));

    *refusing = false;
    EXPECT_EQ(plugin->readKeys(*m.rig.session).size(), 2U);
}

// A reader that fails while the public key file is read has said nothing
// about the card: nothing is reported, nothing is remembered, and the next
// call reads again and proves the pair.
TEST(Pkcs15KeyPairing, TransportFailureIsNotAVerdict)
{
    const auto key = makeEcTestKey("P-384");
    const auto rig = makeOneKeyRig(
        "Key Pairing Reader Transport Failure",
        {.publicKeys = recordNamingTheFile(), .publicKeyFileContent = spkiOf(key.certDer), .certificate = key.certDer});
    auto failing = std::make_shared<bool>(true);
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setTransmitFilter(
        [card = rig.card,
         failing](const APDUCommand& cmd) -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
            if (*failing && cmd.ins == 0xB0 && card->selectedFid == kAuthPublicKeyFid) {
                return std::unexpected(LibreSCRS::SmartCard::TransportError{
                    LibreSCRS::SmartCard::TransportError::Kind::NoCardPresent, "card removed"});
            }
            return (*card)(cmd);
        });
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);

    EXPECT_TRUE(plugin->readCertificates(*rig.session).empty()) << "not CardDeclared: the read failed";
    EXPECT_TRUE(plugin->readKeys(*rig.session).empty());

    *failing = false;
    const auto certificates = plugin->readCertificates(*rig.session);

    ASSERT_EQ(certificates.size(), 1U);
    EXPECT_EQ(certificates[0].pairing, Pairing::Proven);
    ASSERT_TRUE(certificates[0].key.has_value());
    EXPECT_EQ(*certificates[0].key, keyIdOf(key.certDer));
}

// The pair is found by public key: the certificate's iD on the card names no
// key at all, and it is still proven with the key that carries its key.
TEST(Pkcs15KeyPairing, ProvenWhenCardIdDiffers)
{
    const auto key = makeEcTestKey("P-384");
    const auto rig = makeOneKeyRig("Key Pairing Reader Other Card Id", {.publicKeys = recordNamingTheFile(),
                                                                        .publicKeyFileContent = spkiOf(key.certDer),
                                                                        .certificate = key.certDer,
                                                                        .certificateId = 0x09});

    expectProven(pairOf(rig), key.certDer);
}

// ---------------------------------------------------------------------------
// One read per card session
// ---------------------------------------------------------------------------

TEST(Pkcs15KeyPairing, KeyFilesAreReadOncePerSession)
{
    const auto m = makeMeasuredShape("Key Pairing Reader Read Once");
    CardPluginService registry{pluginDir()};
    auto plugin = findPkcs15(registry);
    ASSERT_NE(plugin, nullptr);
    const auto fids = {kAuthPublicKeyFid, kSignPublicKeyFid, kAuthCertFid, kSignCertFid};

    ASSERT_EQ(plugin->readKeys(*m.rig.session).size(), 2U);
    ASSERT_EQ(plugin->readKeys(*m.rig.session).size(), 2U);
    ASSERT_EQ(plugin->readCertificates(*m.rig.session).size(), 2U);
    ASSERT_EQ(plugin->getPINList(*m.rig.session).size(), 2U);

    for (const auto fid : fids)
        EXPECT_EQ(selectsOf(m.rig.card->log, fid), 1U) << "file " << std::hex << fid;

    plugin->clearCredentials(*m.rig.session);
    ASSERT_EQ(plugin->readKeys(*m.rig.session).size(), 2U);

    for (const auto fid : fids)
        EXPECT_EQ(selectsOf(m.rig.card->log, fid), 2U)
            << "file " << std::hex << fid << " after the session was cleared";
    expectOnlySelectAndRead(m.rig.card->log);
}

// ---------------------------------------------------------------------------
// What holds on every card shape
// ---------------------------------------------------------------------------

TEST(Pkcs15KeyPairing, InvariantKeyPresentIffOffered)
{
    int reader = 0;
    std::set<Pairing> pairings;
    std::set<KeyProtection> protections;
    for (const auto& named : everyRig()) {
        const auto rig = named.make("Key Pairing Reader Invariant " + std::to_string(reader++));
        const auto read = readAll(rig);
        EXPECT_FALSE(read.certificates.empty()) << named.name;
        expectInvariants(read, named.name);
        for (const auto& certificate : read.certificates)
            pairings.insert(certificate.pairing);
        for (const auto& key : read.keys)
            protections.insert(key.protection);
    }
    // The shapes reach every pairing and both protections this plugin
    // reports: the invariant was not checked on empty answers.
    EXPECT_EQ(pairings,
              (std::set<Pairing>{Pairing::NoKey, Pairing::Proven, Pairing::CardDeclared, Pairing::KeyMismatch}));
    EXPECT_EQ(protections, (std::set<KeyProtection>{KeyProtection::Unknown, KeyProtection::Pin}));
}
