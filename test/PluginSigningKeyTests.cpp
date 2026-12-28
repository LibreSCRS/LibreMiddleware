// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// PluginSigningKey against a plugin that records every deposit and sign: what
// reaches the card, how often the PIN is presented, and when it is erased.

#include <gtest/gtest.h>

#include "native/native_utils.h"
#include "native/plugin_signing_key.h"

#include <LibreSCRS/Plugin/PinDeposit.h>
#include "types.h"

#include "card_signing_key.h"

#include "ec_test_key.h"
#include "rsa_test_key.h"
#include "signing_stub_plugin.h"
#include "soft_key_plugin.h"

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Secure/Buffer.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <pcsc_connection.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResult;
using LibreSCRS::Plugin::SignResultOutcome;
using LibreSCRS::TestSupport::SigningStubPlugin;
using libresign::PluginSigningKey;
using libresign::SignFailureException;
using libresign::SignFailureKind;

const std::vector<std::uint8_t> kDigestInfo{0x30, 0x31, 0x30, 0x0d, 0xAA, 0xBB};
const std::vector<std::uint8_t> kMessage{'m', 'e', 's', 's', 'a', 'g', 'e'};

// The key behind the signer's certificate: one for the whole binary.
const LibreSCRS::TestSupport::RsaTestKey& signerRsa()
{
    static const auto key = LibreSCRS::TestSupport::makeRsaTestKey("Plugin Key Signer");
    return key;
}

// What the card's key answers: PKCS#1 v1.5 is deterministic, so these are
// also the bytes a signature is expected to be.
std::vector<std::uint8_t> signatureOverMessage()
{
    return signerRsa().signPkcs1(EVP_sha256(), kMessage);
}

std::vector<std::uint8_t> signatureOverDigestInfo()
{
    return signerRsa().signPkcs1(nullptr, kDigestInfo);
}

// A plugin's answer that carries no signature.
SignResult outcome(SignResultOutcome o)
{
    SignResult r;
    r.outcome = o;
    return r;
}

// Ok, with the signer key's signature for what the call asked.
SignResult signedByTheKey(const SigningStubPlugin::SignCall& call)
{
    SignResult r;
    r.outcome = SignResultOutcome::Ok;
    r.signature = signerRsa().signPkcs1(call.mechanism == SignMechanism::RSA_PKCS ? nullptr : EVP_sha256(), call.data);
    return r;
}

// The key the certificate in @p certDer carries, as a plugin describes it:
// named by that public key, and protected by the stub's PIN.
KeyData keyOfCertificate(const std::vector<std::uint8_t>& certDer)
{
    const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(certDer);
    if (!canonical)
        throw std::runtime_error("the test certificate has no canonical key");
    KeyData k = SigningStubPlugin::syntheticKey();
    k.id = canonical->id;
    k.publicKey = canonical->spki;
    k.keyInfo = canonical->info;
    return k;
}

// The signer's key: the key of the signer's certificate, which a PIN protects.
KeyData signerKey(bool alwaysAuthenticate = false)
{
    KeyData k = keyOfCertificate(signerRsa().certDer);
    k.alwaysAuthenticate = alwaysAuthenticate;
    return k;
}

// A key the card names no PIN for.
KeyData keyWithoutPin()
{
    KeyData k = signerKey();
    k.protection = KeyProtection::None;
    k.pin.reset();
    return k;
}

// The signer's certificate, naming signerKey().
LibreSCRS::Plugin::CertificateData candidate()
{
    LibreSCRS::Plugin::CertificateData c;
    c.derBytes = signerRsa().certDer;
    c.pairing = LibreSCRS::Plugin::Pairing::CardDeclared;
    c.key = signerKey().id;
    return c;
}

const std::string_view kPin{"1234"};

struct Rig
{
    explicit Rig(bool alwaysAuthenticate = false, LibreSCRS::CancelToken token = {})
        : Rig(signerKey(alwaysAuthenticate), kPin, std::move(token))
    {}

    Rig(KeyData keyData, std::string_view pin, LibreSCRS::CancelToken token = {})
        : Rig(candidate(), std::move(keyData), pin, std::move(token))
    {}

    Rig(const LibreSCRS::Plugin::CertificateData& signer, KeyData keyData, std::string_view pin,
        LibreSCRS::CancelToken token = {})
        : plugin(std::make_shared<SigningStubPlugin>()),
          session(LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader")),
          key(plugin, session, signer, std::move(keyData), LibreSCRS::Secure::Buffer{pin}, {signer.derBytes},
              std::nullopt, std::move(token))
    {}

    std::shared_ptr<SigningStubPlugin> plugin;
    std::shared_ptr<LibreSCRS::SmartCard::CardSession> session;
    PluginSigningKey key;
};

SignFailureKind kindOf(const std::function<void()>& f)
{
    try {
        f();
    } catch (const SignFailureException& e) {
        return e.kind;
    }
    ADD_FAILURE() << "no SignFailureException";
    return SignFailureKind::EngineError;
}

using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::Internal::Crypto::X509Ptr;

EvpPkeyPtr makeEcKey()
{
    return EvpPkeyPtr(EVP_EC_gen("P-256"));
}

// A v3 certificate CN=subjectCn issued by CN=issuerCn, signed with issuerKey.
std::vector<std::uint8_t> makeCertDer(const std::string& subjectCn, const std::string& issuerCn, EVP_PKEY* subjectKey,
                                      EVP_PKEY* issuerKey)
{
    X509Ptr x(X509_new());
    X509_set_version(x.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 60L * 60 * 24 * 365);
    X509_set_pubkey(x.get(), subjectKey);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(x.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(subjectCn.c_str()), -1, -1, 0);
    X509_NAME_add_entry_by_txt(X509_get_issuer_name(x.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(issuerCn.c_str()), -1, -1, 0);
    X509_sign(x.get(), issuerKey, EVP_sha256());
    const int len = i2d_X509(x.get(), nullptr);
    std::vector<std::uint8_t> der(static_cast<std::size_t>(len));
    unsigned char* p = der.data();
    i2d_X509(x.get(), &p);
    return der;
}

} // namespace

// A card with two keys of one holder lists the authentication certificate
// before the signing one, and both before their CA. The chain the formats
// embed is the signer first, then its issuer, and never the sibling.
TEST(PluginSigningKey, ChainIsTheSignerThenItsIssuersWithoutSiblings)
{
    auto caKey = makeEcKey();
    auto authKey = makeEcKey();
    auto signKey = makeEcKey();
    ASSERT_TRUE(caKey && authKey && signKey);
    const auto caDer = makeCertDer("Holder CA", "Holder CA", caKey.get(), caKey.get());
    const auto authDer = makeCertDer("Holder Auth", "Holder CA", authKey.get(), caKey.get());
    const auto signDer = makeCertDer("Holder Sign", "Holder CA", signKey.get(), caKey.get());

    const KeyData signKeyData = keyOfCertificate(signDer);
    auto signer = candidate();
    signer.derBytes = signDer;
    signer.key = signKeyData.id;
    PluginSigningKey key(std::make_shared<SigningStubPlugin>(),
                         LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader"), signer,
                         signKeyData, LibreSCRS::Secure::Buffer{kPin}, {authDer, signDer, caDer}, std::nullopt, {});

    const auto chain = key.certificateChain();
    ASSERT_EQ(chain.size(), 2U);
    EXPECT_EQ(chain[0], signDer) << "x5c[0] and the leaf of buildOrderedChain must be the signer";
    EXPECT_EQ(chain[1], caDer);
    const auto ordered = libresign::native_utils::buildOrderedChain(chain, {caDer});
    ASSERT_FALSE(ordered.empty());
    EXPECT_EQ(ordered.front(), signDer);
}

TEST(PluginSigningKey, SignsRsaSha256OnCardWhenPluginHasIt)
{
    Rig r;
    r.plugin->respond = signedByTheKey;

    EXPECT_EQ(r.key.sign(kDigestInfo, "SHA256withRSA", kMessage), signatureOverMessage());
    ASSERT_EQ(r.plugin->signCalls.size(), 1U);
    EXPECT_EQ(r.plugin->signCalls[0].mechanism, SignMechanism::RSA_SHA256);
    EXPECT_EQ(r.plugin->signCalls[0].data, kMessage) << "the raw message, which the plugin hashes";
    EXPECT_EQ(r.plugin->signCalls[0].key, signerKey().id) << "the key is named by its identity";
    EXPECT_EQ(r.plugin->events, (std::vector<std::string>{"pin:deposit", "sign"}));
}

TEST(PluginSigningKey, FallsBackToDigestInfoOnlyBeforeThePinWasPresented)
{
    {
        SCOPED_TRACE("NotImplemented: the plugin refused before the card, so the PIN was never presented");
        Rig r;
        r.plugin->respond = [](const SigningStubPlugin::SignCall& c) {
            return c.mechanism == SignMechanism::RSA_SHA256 ? outcome(SignResultOutcome::NotImplemented)
                                                            : signedByTheKey(c);
        };
        EXPECT_EQ(r.key.sign(kDigestInfo, "SHA256withRSA", kMessage), signatureOverDigestInfo());
        ASSERT_EQ(r.plugin->signCalls.size(), 2U);
        EXPECT_EQ(r.plugin->signCalls[1].mechanism, SignMechanism::RSA_PKCS);
        EXPECT_EQ(r.plugin->signCalls[1].data, kDigestInfo);
        EXPECT_EQ(r.plugin->count("pin:deposit"), 1);
    }
    {
        SCOPED_TRACE("PluginError: the card may have seen the PIN, so it is not presented again");
        Rig r;
        r.plugin->respond = [](const SigningStubPlugin::SignCall&) { return outcome(SignResultOutcome::PluginError); };
        EXPECT_EQ(kindOf([&] { (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage); }),
                  SignFailureKind::CardError);
        EXPECT_EQ(r.plugin->signCalls.size(), 1U);
    }
}

TEST(PluginSigningKey, NoFallbackAfterPinIncorrect)
{
    Rig r;
    r.plugin->respond = [](const SigningStubPlugin::SignCall&) { return outcome(SignResultOutcome::PinIncorrect); };

    EXPECT_EQ(kindOf([&] { (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage); }), SignFailureKind::PinFailed);
    EXPECT_EQ(r.plugin->signCalls.size(), 1U);
    EXPECT_EQ(r.plugin->count("pin:erase"), 1) << "a refused PIN is not left for the next operation";
}

TEST(PluginSigningKey, PerOperationKeyErasesPinOnEveryExit)
{
    for (const auto o : {SignResultOutcome::Ok, SignResultOutcome::PluginError}) {
        SCOPED_TRACE(static_cast<int>(o));
        Rig r(/*alwaysAuthenticate=*/true);
        r.plugin->respond = [o](const SigningStubPlugin::SignCall& c) {
            return o == SignResultOutcome::Ok ? signedByTheKey(c) : outcome(o);
        };
        try {
            (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage);
        } catch (const SignFailureException&) {
        }
        EXPECT_EQ(r.plugin->events, (std::vector<std::string>{"pin:deposit", "sign", "pin:erase"}));
        EXPECT_TRUE(r.plugin->depositedPin.empty());
    }
}

TEST(PluginSigningKey, OrdinaryKeyKeepsPinAfterOk)
{
    Rig r;
    r.plugin->respond = signedByTheKey;

    (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage);
    EXPECT_EQ(r.plugin->count("pin:erase"), 0);
    EXPECT_EQ(r.plugin->depositedPin, "1234");
}

TEST(PluginSigningKey, NeverRetriesAfterCancel)
{
    {
        SCOPED_TRACE("cancelled before the signature: nothing reaches the plugin");
        LibreSCRS::CancelSource source;
        source.requestCancel();
        Rig r(false, source.token());
        r.plugin->respond = signedByTheKey;
        EXPECT_EQ(kindOf([&] { (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage); }),
                  SignFailureKind::UserCancelled);
        EXPECT_TRUE(r.plugin->events.empty());
    }
    {
        SCOPED_TRACE("the plugin reports a cancel: no second attempt");
        Rig r;
        r.plugin->respond = [](const SigningStubPlugin::SignCall&) { return outcome(SignResultOutcome::Cancelled); };
        EXPECT_EQ(kindOf([&] { (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage); }),
                  SignFailureKind::UserCancelled);
        EXPECT_EQ(r.plugin->signCalls.size(), 1U);
        EXPECT_EQ(r.plugin->count("pin:erase"), 1);
    }
}

TEST(PluginSigningKey, NeverPresentsThePinAgainAfterASessionLoss)
{
    // The plugin's sign carries the VERIFY: after the card was reset under it,
    // sending the PIN again is exactly the sensitive APDU that must never be
    // re-sent. The loss goes to the caller -- as a card failure, since the
    // plugin's throw is contained at the plugin boundary.
    Rig r;
    r.plugin->respond = [](const SigningStubPlugin::SignCall&) -> SignResult {
        throw std::runtime_error("card reset"); // what a library raises for a reader failure
    };

    EXPECT_EQ(kindOf([&] { (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage); }), SignFailureKind::CardError);
    EXPECT_EQ(r.plugin->signCalls.size(), 1U);
    EXPECT_EQ(r.plugin->count("pin:deposit"), 1);
    EXPECT_EQ(r.plugin->count("pin:erase"), 1);
}

TEST(PluginSigningKey, PinBlockedMapsToCardBlocked)
{
    Rig r;
    r.plugin->respond = [](const SigningStubPlugin::SignCall&) { return outcome(SignResultOutcome::PinBlocked); };

    EXPECT_EQ(kindOf([&] { (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage); }), SignFailureKind::PinBlocked);
    EXPECT_EQ(r.plugin->signCalls.size(), 1U);
}

// A signature the plugin refused because the named key does not verify it is
// a failure of the card, and says what was found -- not which key signed.
TEST(PluginSigningKey, KeyMismatchOutcomeFromThePluginIsAnEngineError)
{
    Rig r;
    r.plugin->respond = [](const SigningStubPlugin::SignCall&) { return outcome(SignResultOutcome::KeyMismatch); };

    try {
        (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage);
        FAIL() << "no SignFailureException";
    } catch (const SignFailureException& e) {
        EXPECT_EQ(e.kind, SignFailureKind::CardError);
        EXPECT_STREQ(e.what(), "the signature does not verify with the named key's public key");
    }
    EXPECT_EQ(r.plugin->signCalls.size(), 1U) << "no second mechanism is tried after the PIN was presented";
    EXPECT_EQ(r.plugin->count("pin:erase"), 1);
}

// A plugin that is wrong about the card: it answers Ok with a valid signature
// of a key the signer's certificate does not carry. The key checks every
// signature against that certificate itself, so it never leaves -- and the PIN
// is not kept for a card that signed with something else.
TEST(PluginSigningKey, SignatureOfAnotherKeyIsRefused)
{
    using LibreSCRS::TestSupport::SoftKeyPlugin;
    struct Case
    {
        const char* name;
        std::vector<std::uint8_t> rawData; // empty: only the DigestInfo is signed
        bool notImplementedFirst;          // the plugin has no mechanism for the raw message
        std::size_t signCalls;
    };
    const Case cases[] = {
        {"the raw message", kMessage, false, 1},
        {"the DigestInfo, no raw message", {}, false, 1},
        {"the DigestInfo, after NotImplemented", kMessage, true, 2},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.name);
        auto plugin = std::make_shared<SoftKeyPlugin>();
        plugin->signsWithAnotherKey = true;
        if (c.notImplementedFirst) {
            plugin->respond = [inner = plugin->respond](const SigningStubPlugin::SignCall& call) {
                return call.mechanism == SignMechanism::RSA_SHA256 ? outcome(SignResultOutcome::NotImplemented)
                                                                   : inner(call);
            };
        }
        auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader");
        const auto certs = plugin->readCertificates(*session);
        ASSERT_EQ(certs.size(), 1U);
        ASSERT_FALSE(plugin->keyData().alwaysAuthenticate) << "an ordinary key, whose PIN an Ok would keep";
        PluginSigningKey key(plugin, session, certs.front(), plugin->keyData(), LibreSCRS::Secure::Buffer{kPin},
                             {certs.front().derBytes}, std::nullopt, {});

        try {
            (void)key.sign(kDigestInfo, "SHA256withRSA", c.rawData);
            ADD_FAILURE() << "a signature the signer's certificate does not verify was returned";
        } catch (const SignFailureException& e) {
            EXPECT_EQ(e.kind, SignFailureKind::CardError);
            EXPECT_NE(std::string_view{e.what()}.find("does not verify"), std::string_view::npos) << e.what();
        }
        EXPECT_EQ(plugin->signCalls.size(), c.signCalls) << "nothing is asked of the card again";
        ASSERT_FALSE(plugin->depositCalls.empty());
        EXPECT_TRUE(plugin->depositCalls.back().erase) << "the deposit is erased";
        EXPECT_TRUE(plugin->depositedPin.empty());
    }
}

// The same plugin signing with the key it describes is the control: the check
// passes what the certificate verifies, and the PIN is kept.
TEST(PluginSigningKey, SignatureOfTheCertificatesKeyIsReturned)
{
    using LibreSCRS::TestSupport::SoftKeyPlugin;
    auto plugin = std::make_shared<SoftKeyPlugin>();
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader");
    const auto certs = plugin->readCertificates(*session);
    ASSERT_EQ(certs.size(), 1U);
    PluginSigningKey key(plugin, session, certs.front(), plugin->keyData(), LibreSCRS::Secure::Buffer{kPin},
                         {certs.front().derBytes}, std::nullopt, {});

    EXPECT_FALSE(key.sign(kDigestInfo, "SHA256withRSA", kMessage).empty());
    EXPECT_EQ(plugin->count("pin:erase"), 0);
    EXPECT_EQ(plugin->depositedPin, "1234");
}

// A signer certificate whose key cannot be read has nothing to check a
// signature against: it is refused before anything is deposited or signed.
TEST(PluginSigningKey, CertificateWithUndecodableKeyIsRefusedAtConstruction)
{
    auto plugin = std::make_shared<SigningStubPlugin>();
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader");
    const auto make = [&](std::vector<std::uint8_t> der) {
        auto signer = candidate();
        signer.derBytes = std::move(der);
        PluginSigningKey key(plugin, session, signer, signerKey(), LibreSCRS::Secure::Buffer{kPin}, {}, std::nullopt,
                             {});
    };

    EXPECT_THROW(make({0x30, 0x03, 0x02, 0x01, 0x01}), std::invalid_argument) << "not a certificate";
    EXPECT_THROW(make({}), std::invalid_argument) << "no certificate";
    auto trailing = signerRsa().certDer;
    trailing.push_back(0x00);
    EXPECT_THROW(make(trailing), std::invalid_argument) << "bytes after the certificate";
    EXPECT_NO_THROW(make(signerRsa().certDer));
    EXPECT_TRUE(plugin->events.empty());
}

// What the key's protection says decides what is deposited -- one row each.

// A key a PIN protects: the PIN is deposited under the PIN the key names, and
// under no other name.
TEST(PluginSigningKey, PinKeyDepositsToItsPinId)
{
    KeyData keyData = signerKey();
    keyData.pin = PinId{0x92, LibreSCRS::Plugin::PinScope::Df, {0x3F, 0x00, 0x50, 0x15}};
    Rig r(keyData, kPin);
    r.plugin->respond = signedByTheKey;

    EXPECT_EQ(r.key.sign(kDigestInfo, "SHA256withRSA", kMessage), signatureOverMessage());
    ASSERT_EQ(r.plugin->depositCalls.size(), 1U);
    EXPECT_EQ(r.plugin->depositCalls[0].pin, *keyData.pin);
    EXPECT_FALSE(r.plugin->depositCalls[0].erase);
    EXPECT_EQ(r.plugin->depositedPin, "1234");
    EXPECT_EQ(r.plugin->events, (std::vector<std::string>{"pin:deposit", "sign"}))
        << "nothing goes through setCredentials";
}

// An empty deposit means "erase the deposit": the card would then sign on
// whatever the held session is already verified for.
TEST(PluginSigningKey, PinKeyRefusesAnEmptyPin)
{
    auto plugin = std::make_shared<SigningStubPlugin>();
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader");
    EXPECT_THROW(
        PluginSigningKey(plugin, session, candidate(), signerKey(), LibreSCRS::Secure::Buffer{}, {}, std::nullopt, {}),
        std::invalid_argument);

    // A key that says a PIN protects it without naming the PIN has nowhere
    // to deposit one.
    KeyData unnamed = signerKey();
    unnamed.pin.reset();
    EXPECT_THROW(
        PluginSigningKey(plugin, session, candidate(), unnamed, LibreSCRS::Secure::Buffer{kPin}, {}, std::nullopt, {}),
        std::invalid_argument);
    EXPECT_TRUE(plugin->events.empty());
}

// A key the card names no PIN for signs with nothing deposited: no deposit,
// no erase, and the PIN the key does not name is never read.
TEST(PluginSigningKey, NoPinKeySignsWithoutAnyDeposit)
{
    Rig r(keyWithoutPin(), std::string_view{});
    r.plugin->respond = signedByTheKey;

    EXPECT_EQ(r.key.sign(kDigestInfo, "SHA256withRSA", kMessage), signatureOverMessage());
    EXPECT_TRUE(r.plugin->depositCalls.empty());
    EXPECT_EQ(r.plugin->events, (std::vector<std::string>{"sign"}));
    ASSERT_EQ(r.plugin->signCalls.size(), 1U);
    EXPECT_EQ(r.plugin->signCalls[0].key, keyWithoutPin().id);
}

// A secret with nowhere to go is not taken in.
TEST(PluginSigningKey, NoPinKeyRefusesAPin)
{
    auto plugin = std::make_shared<SigningStubPlugin>();
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader");
    EXPECT_THROW(PluginSigningKey(plugin, session, candidate(), keyWithoutPin(), LibreSCRS::Secure::Buffer{kPin}, {},
                                  std::nullopt, {}),
                 std::invalid_argument);
    EXPECT_TRUE(plugin->events.empty());
}

// "PIN unknown" is never "no PIN": with or without a PIN in hand.
TEST(PluginSigningKey, UnknownProtectionIsRefused)
{
    auto plugin = std::make_shared<SigningStubPlugin>();
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader");
    KeyData unknown = signerKey();
    unknown.protection = KeyProtection::Unknown;
    unknown.pin.reset();
    EXPECT_THROW(
        PluginSigningKey(plugin, session, candidate(), unknown, LibreSCRS::Secure::Buffer{kPin}, {}, std::nullopt, {}),
        std::invalid_argument);
    EXPECT_THROW(
        PluginSigningKey(plugin, session, candidate(), unknown, LibreSCRS::Secure::Buffer{}, {}, std::nullopt, {}),
        std::invalid_argument);
    EXPECT_TRUE(plugin->events.empty());
}

// The certificate, the key and the request must name one key.
TEST(PluginSigningKey, KeyIdentityIsValidatedBeforeAnyCardCall)
{
    auto plugin = std::make_shared<SigningStubPlugin>();
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader");
    const LibreSCRS::Secure::Buffer pin{kPin};
    KeyId another;
    another.bytes.fill(0x46);
    const auto make = [&](const LibreSCRS::Plugin::CertificateData& cert, const KeyData& keyData,
                          const std::optional<KeyId>& requested) {
        PluginSigningKey key(plugin, session, cert, keyData, pin, {}, requested, {});
    };

    auto unpaired = candidate();
    unpaired.key.reset();
    EXPECT_THROW(make(unpaired, signerKey(), std::nullopt), std::invalid_argument) << "a certificate that names no key";
    KeyData otherKey = signerKey();
    otherKey.id = another;
    EXPECT_THROW(make(candidate(), otherKey, std::nullopt), std::invalid_argument)
        << "a key that is not the certificate's";
    EXPECT_THROW(make(candidate(), signerKey(), another), std::invalid_argument) << "a request that names another key";
    EXPECT_NO_THROW(make(candidate(), signerKey(), signerKey().id));
    EXPECT_NO_THROW(make(candidate(), signerKey(), std::nullopt));
    EXPECT_TRUE(plugin->events.empty());
}

// The names can agree while the certificate carries another key: what the
// certificate's own public key names must be the key given. It is refused at
// construction, before a PIN is deposited and before the card signs anything
// with a key the document would not name.
TEST(PluginSigningKey, CertificateCarryingAnotherKeyIsRefusedAtConstruction)
{
    auto plugin = std::make_shared<SigningStubPlugin>();
    plugin->respond = signedByTheKey;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Plugin Key Reader");
    const auto make = [&](const LibreSCRS::Plugin::CertificateData& cert, const KeyData& keyData) {
        PluginSigningKey key(plugin, session, cert, keyData, LibreSCRS::Secure::Buffer{kPin}, {cert.derBytes},
                             std::nullopt, {});
    };
    const auto otherRsa = LibreSCRS::TestSupport::makeRsaTestKey("Another Holder Key");
    const auto otherEc = LibreSCRS::TestSupport::makeEcTestKey("P-256");

    for (const auto* der : {&otherRsa.certDer, &otherEc.certDer}) {
        // The certificate of another key, labelled with the signer key's name.
        auto mislabelled = candidate();
        mislabelled.derBytes = *der;
        ASSERT_EQ(*mislabelled.key, signerKey().id) << "the names agree; only the certificate's key differs";
        EXPECT_THROW(make(mislabelled, signerKey()), std::invalid_argument);

        // The control: the same certificate with the key it carries constructs.
        const KeyData own = keyOfCertificate(*der);
        auto paired = mislabelled;
        paired.key = own.id;
        EXPECT_NO_THROW(make(paired, own));
    }
    EXPECT_NO_THROW(make(candidate(), signerKey()));
    EXPECT_TRUE(plugin->events.empty()) << "nothing was deposited and nothing was signed";
    EXPECT_TRUE(plugin->depositCalls.empty());
    EXPECT_TRUE(plugin->signCalls.empty());
}

// A plugin that does not take the deposit: nothing is signed, and the value
// is erased.
TEST(PluginSigningKey, ARefusedDepositNeverReachesTheSign)
{
    Rig r;
    r.plugin->takesDeposits = false;
    r.plugin->respond = signedByTheKey;

    EXPECT_EQ(kindOf([&] { (void)r.key.sign(kDigestInfo, "SHA256withRSA", kMessage); }), SignFailureKind::CardError);
    EXPECT_TRUE(r.plugin->signCalls.empty());
    EXPECT_EQ(r.plugin->events, (std::vector<std::string>{"pin:deposit", "pin:erase"}));
    EXPECT_TRUE(r.plugin->depositedPin.empty());
}

TEST(PluginSigningKey, EcdsaSignsTheHashAndUnknownAlgorithmsNeverReachTheCard)
{
    const auto ec = LibreSCRS::TestSupport::makeEcTestKey("P-384");
    const KeyData ecKeyData = keyOfCertificate(ec.certDer);
    auto signer = candidate();
    signer.derBytes = ec.certDer;
    signer.key = ecKeyData.id;
    Rig r(signer, ecKeyData, kPin);
    std::vector<std::uint8_t> made;
    r.plugin->respond = [&](const SigningStubPlugin::SignCall& c) {
        SignResult answer;
        answer.outcome = SignResultOutcome::Ok;
        answer.signature = made = LibreSCRS::TestSupport::ecdsaRawOf(ec.signDer(c.data), ec.fieldBytes);
        return answer;
    };
    const std::vector<std::uint8_t> hash384(48, 0x11);

    EXPECT_EQ(r.key.sign(hash384, "SHA384withECDSA", {}), made);
    ASSERT_EQ(r.plugin->signCalls.size(), 1U);
    EXPECT_EQ(r.plugin->signCalls[0].mechanism, SignMechanism::ECDSA_SHA384);
    EXPECT_EQ(r.plugin->signCalls[0].data, hash384);

    EXPECT_THROW((void)r.key.sign(hash384, "SHA256withRSA-PSS", {}), std::invalid_argument);
    EXPECT_THROW((void)r.key.sign(std::vector<std::uint8_t>(20, 0x11), "SHA1withECDSA", {}), std::invalid_argument);
    EXPECT_EQ(r.plugin->signCalls.size(), 1U);
}

// The deposit every host uses: erased when the scope ends unless the host
// keeps it for the session's lease, and erased even when the scope ends by
// an exception.
TEST(ScopedPinDeposit, ErasesThePinUnlessKeptForTheLease)
{
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Deposit Reader");
    {
        SigningStubPlugin plugin;
        {
            LibreSCRS::Plugin::ScopedPinDeposit deposit{plugin, *session, SigningStubPlugin::syntheticPin(),
                                                        LibreSCRS::Secure::String{kPin}};
        }
        EXPECT_EQ(plugin.events, (std::vector<std::string>{"pin:deposit", "pin:erase"}));
    }
    {
        SigningStubPlugin plugin;
        {
            LibreSCRS::Plugin::ScopedPinDeposit deposit{plugin, *session, SigningStubPlugin::syntheticPin(),
                                                        LibreSCRS::Secure::String{kPin}};
            deposit.keepForLease();
        }
        EXPECT_EQ(plugin.events, (std::vector<std::string>{"pin:deposit"}));
    }
    {
        SigningStubPlugin plugin;
        try {
            LibreSCRS::Plugin::ScopedPinDeposit deposit{plugin, *session, SigningStubPlugin::syntheticPin(),
                                                        LibreSCRS::Secure::String{kPin}};
            throw std::runtime_error("the operation failed");
        } catch (const std::runtime_error&) {
        }
        EXPECT_EQ(plugin.events, (std::vector<std::string>{"pin:deposit", "pin:erase"}));
    }
}

// The deposit names its PIN on the way in and on the way out, and a plugin
// that does not take it leaves no scope behind: the constructor throws after
// erasing.
TEST(ScopedPinDeposit, DepositsAndErasesUnderThePinItWasGiven)
{
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Deposit Reader 1");
    const PinId named{0x86, LibreSCRS::Plugin::PinScope::Application, {}};
    {
        SigningStubPlugin plugin;
        {
            LibreSCRS::Plugin::ScopedPinDeposit deposit{plugin, *session, named, LibreSCRS::Secure::String{kPin}};
        }
        ASSERT_EQ(plugin.depositCalls.size(), 2U);
        EXPECT_EQ(plugin.depositCalls[0].pin, named);
        EXPECT_FALSE(plugin.depositCalls[0].erase);
        EXPECT_EQ(plugin.depositCalls[1].pin, named);
        EXPECT_TRUE(plugin.depositCalls[1].erase);
    }
    {
        SigningStubPlugin plugin;
        plugin.takesDeposits = false;
        EXPECT_THROW((LibreSCRS::Plugin::ScopedPinDeposit{plugin, *session, named, LibreSCRS::Secure::String{kPin}}),
                     std::runtime_error);
        EXPECT_EQ(plugin.events, (std::vector<std::string>{"pin:deposit", "pin:erase"}));
    }
}

namespace {

// A plugin whose erase fails, as one whose session is already gone can.
class EraseRefusingPlugin final : public SigningStubPlugin
{
protected:
    bool doDepositPin(LibreSCRS::SmartCard::CardSession& session, const PinId& pin,
                      const LibreSCRS::Secure::String& value) override
    {
        (void)SigningStubPlugin::doDepositPin(session, pin, value);
        return !value.view().empty();
    }
};

class ScopedPinDepositLog : public ::testing::Test
{
protected:
    void TearDown() override
    {
        LibreSCRS::log::resetForTest();
    }
};

} // namespace

// An erase that fails is said, not swallowed: the PIN may still be in the
// plugin, and the destructor still lets nothing out.
TEST_F(ScopedPinDepositLog, AnEraseThatFailsIsLogged)
{
    std::vector<std::pair<LibreSCRS::log::Level, std::string>> lines;
    LibreSCRS::log::init(
        [&lines](LibreSCRS::log::Level level, std::string_view line) { lines.emplace_back(level, std::string(line)); },
        "test.deposit");
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Deposit Log Reader");
    EraseRefusingPlugin plugin;

    const auto scope = [&] {
        LibreSCRS::Plugin::ScopedPinDeposit deposit{plugin, *session, SigningStubPlugin::syntheticPin(),
                                                    LibreSCRS::Secure::String{kPin}};
    };
    EXPECT_NO_THROW(scope());

    EXPECT_EQ(plugin.events, (std::vector<std::string>{"pin:deposit", "pin:erase"}));
    ASSERT_EQ(lines.size(), 1U);
    EXPECT_EQ(lines[0].first, LibreSCRS::log::Level::Warn);
    EXPECT_NE(lines[0].second.find("erase"), std::string::npos) << lines[0].second;
}

// The report itself may fail -- the host's sink is code the deposit does not
// own -- and still nothing leaves the destructor.
TEST_F(ScopedPinDepositLog, ASinkThatThrowsDoesNotEscapeTheDestructor)
{
    LibreSCRS::log::init([](LibreSCRS::log::Level, std::string_view) { throw std::runtime_error("sink down"); },
                         "test.deposit");
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Deposit Log Reader 1");
    EraseRefusingPlugin plugin;

    const auto scope = [&] {
        LibreSCRS::Plugin::ScopedPinDeposit deposit{plugin, *session, SigningStubPlugin::syntheticPin(),
                                                    LibreSCRS::Secure::String{kPin}};
    };
    EXPECT_NO_THROW(scope());
    EXPECT_EQ(plugin.events, (std::vector<std::string>{"pin:deposit", "pin:erase"}));
}

// ---- The key of the real-card tests ----

// It reads the counter before every signature, not once: after a refusal the
// second signature of a case must not reach the card.
TEST(GuardedByCounter, TheCounterIsReadBeforeEverySignature)
{
    auto plugin = std::make_shared<SigningStubPlugin>();
    plugin->respond = signedByTheKey;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("Guarded Key Reader");
    std::optional<int> triesLeft = 3;
    int reads = 0;
    const auto key = libresign::test::guardedByCounter(
        [&] {
            ++reads;
            LibreSCRS::Plugin::PinStatusEntry entry;
            entry.kind = LibreSCRS::Plugin::PinKind::SignPin;
            entry.retriesLeft = triesLeft;
            return std::vector{entry};
        },
        std::make_unique<PluginSigningKey>(plugin, session, candidate(), signerKey(), LibreSCRS::Secure::Buffer{kPin},
                                           std::vector<std::vector<std::uint8_t>>{signerRsa().certDer}, std::nullopt,
                                           LibreSCRS::CancelToken{}));

    EXPECT_EQ(key->sign(kDigestInfo, "SHA256withRSA", kMessage), signatureOverMessage());
    EXPECT_EQ(reads, 1);
    ASSERT_EQ(plugin->count("pin:deposit"), 1);

    for (const std::optional<int> left : {std::optional<int>{2}, std::optional<int>{0}, std::optional<int>{}}) {
        triesLeft = left;
        EXPECT_EQ(kindOf([&] { (void)key->sign(kDigestInfo, "SHA256withRSA", kMessage); }), SignFailureKind::PinFailed);
        EXPECT_EQ(plugin->count("pin:deposit"), 1) << "no PIN may reach the plugin";
        EXPECT_EQ(plugin->count("sign"), 1);
    }
    EXPECT_EQ(reads, 4);
}
