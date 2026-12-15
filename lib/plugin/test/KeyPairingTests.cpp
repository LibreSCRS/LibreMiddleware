// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "key_pairing.h"

#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PluginTypes.h>

#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include "ec_test_key.h"
#include "rsa_test_key.h"
#include "test_certificate.h"

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

using namespace LibreSCRS::Plugin;
using namespace LibreSCRS::Plugin::Internal;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::TestSupport::selfSigned;

namespace {

using Bytes = std::vector<std::uint8_t>;

EvpPkeyPtr makeEc(const char* group)
{
    return std::move(LibreSCRS::TestSupport::makeEcTestKey(group).key);
}

// A key record of the card. With @p independent the card also holds that
// public key on its own, apart from any certificate; null means it does not.
KeyEvidence key(Bytes cardId, EVP_PKEY* independent /*nullable*/)
{
    KeyEvidence evidence;
    evidence.policy.cardId = std::move(cardId);
    if (independent != nullptr) {
        auto canonical = CanonicalPublicKey::fromSpki(LibreSCRS::TestSupport::spkiOf(selfSigned(independent)));
        if (!canonical)
            throw std::runtime_error("test key has no canonical form");
        evidence.independentKey = std::move(*canonical);
    }
    return evidence;
}

CertificateEvidence cert(Bytes cardId, EVP_PKEY* subjectKey, const char* commonName = "test")
{
    return CertificateEvidence{
        .label = commonName, .cardId = std::move(cardId), .der = selfSigned(subjectKey, commonName)};
}

KeyId idOf(EVP_PKEY* subjectKey)
{
    return CanonicalPublicKey::fromCertificate(selfSigned(subjectKey)).value().id;
}

// What holds for every table, whatever went in.
void expectInvariant(const PairingTable& table, std::span<const KeyEvidence> keys,
                     std::span<const CertificateEvidence> certificates)
{
    ASSERT_EQ(table.keys.size(), table.keySource.size());
    ASSERT_EQ(table.certificates.size(), certificates.size());

    std::set<KeyId> ids;
    for (std::size_t i = 0; i < table.keys.size(); ++i) {
        const KeyData& k = table.keys[i];
        KeyId digest;
        SHA256(k.publicKey.data(), k.publicKey.size(), digest.bytes.data());
        EXPECT_EQ(k.id, digest) << "key " << i;
        // The published key is the canonical form, and its description is of that form.
        const auto canonical = CanonicalPublicKey::fromSpki(k.publicKey);
        ASSERT_TRUE(canonical.has_value()) << "key " << i;
        EXPECT_EQ(k.publicKey, canonical->spki) << "key " << i;
        EXPECT_EQ(k.keyInfo, canonical->info) << "key " << i;
        EXPECT_TRUE(ids.insert(k.id).second) << "key " << i << " repeats a KeyId";
        ASSERT_LT(table.keySource[i], keys.size()) << "key " << i;
        EXPECT_EQ(k.cardId, keys[table.keySource[i]].policy.cardId) << "key " << i;
        if (i > 0) {
            EXPECT_LT(table.keySource[i - 1], table.keySource[i]) << "keys are not in input order";
        }
    }
    for (std::size_t i = 0; i < table.certificates.size(); ++i) {
        const CertificateData& c = table.certificates[i];
        EXPECT_EQ(c.key.has_value(), offersKey(c.pairing)) << "certificate " << i;
        if (c.key) {
            EXPECT_TRUE(ids.contains(*c.key)) << "certificate " << i << " names a key that is not described";
        }
        EXPECT_EQ(c.label, certificates[i].label) << "certificate " << i;
        EXPECT_EQ(c.derBytes, certificates[i].der) << "certificate " << i;
    }
}

PairingTable pair(const std::vector<KeyEvidence>& keys, const std::vector<CertificateEvidence>& certificates)
{
    PairingTable table = pairKeysAndCertificates(keys, certificates);
    expectInvariant(table, keys, certificates);
    // A fatal failure in the helper only left the helper: stop the test here,
    // before it reads a table of the wrong shape.
    if (::testing::Test::HasFatalFailure())
        throw std::runtime_error("the pairing table breaks its invariant");
    return table;
}

} // namespace

// The shape measured on a real card, built here from fresh keys: the
// authentication pair agrees, the signing certificate is over a key the card
// does not hold under that iD.
TEST(KeyPairing, MeasuredShapeAuthProvenSignMismatch)
{
    const auto authKey = makeEc("P-384");
    const auto signKeyOnCard = makeEc("P-384");
    const auto signKeyInCert = makeEc("P-384");
    const std::vector<KeyEvidence> keys = {key({0x38}, authKey.get()), key({0x34}, signKeyOnCard.get())};
    const std::vector<CertificateEvidence> certs = {cert({0x38}, authKey.get()), cert({0x34}, signKeyInCert.get())};

    const PairingTable table = pairKeysAndCertificates(keys, certs);
    ASSERT_NO_FATAL_FAILURE(expectInvariant(table, keys, certs));

    ASSERT_EQ(table.keys.size(), 2U);
    ASSERT_EQ(table.certificates.size(), 2U);
    EXPECT_EQ(table.certificates[0].pairing, Pairing::Proven);
    EXPECT_EQ(table.certificates[0].key, table.keys[0].id);
    EXPECT_EQ(table.certificates[1].pairing, Pairing::KeyMismatch);
    EXPECT_FALSE(table.certificates[1].key.has_value());
    EXPECT_NE(table.keys[0].id, table.keys[1].id); // the Sign key stays described, with no certificate
}

TEST(KeyPairing, ProvenBySameCardId)
{
    const auto k = makeEc("P-256");
    const PairingTable table = pair({key({0x01}, k.get())}, {cert({0x01}, k.get())});

    ASSERT_EQ(table.keys.size(), 1U);
    EXPECT_EQ(table.keys[0].id, idOf(k.get()));
    EXPECT_EQ(table.keySource[0], 0U);
    EXPECT_EQ(table.certificates[0].pairing, Pairing::Proven);
    EXPECT_EQ(table.certificates[0].key, table.keys[0].id);
}

// The certificate's iD finds no key at all; the key is found by what it is.
TEST(KeyPairing, ProvenWhenCardIdFindsNoCandidate)
{
    const auto k = makeEc("P-256");
    const PairingTable table = pair({key({0x01}, k.get())}, {cert({0x99}, k.get())});

    ASSERT_EQ(table.keys.size(), 1U);
    EXPECT_EQ(table.certificates[0].pairing, Pairing::Proven);
    EXPECT_EQ(table.certificates[0].key, table.keys[0].id);
}

// The certificate's iD names key A while the certificate is over key B, which
// the card holds under another iD: the pair is B, not a mismatch with A.
TEST(KeyPairing, ProvenWhenCardIdNamesAnotherKey)
{
    const auto a = makeEc("P-256");
    const auto b = makeEc("P-256");
    const PairingTable table = pair({key({0x01}, a.get()), key({0x02}, b.get())}, {cert({0x01}, b.get())});

    ASSERT_EQ(table.keys.size(), 2U);
    EXPECT_EQ(table.certificates[0].pairing, Pairing::Proven);
    EXPECT_EQ(table.certificates[0].key, idOf(b.get()));
    EXPECT_EQ(table.keys[1].id, idOf(b.get()));
}

TEST(KeyPairing, CardDeclaredWithoutIndependentKey)
{
    const auto k = std::move(LibreSCRS::TestSupport::makeRsaTestKey().key);
    const PairingTable table = pair({key({0x01}, nullptr)}, {cert({0x01}, k.get())});

    ASSERT_EQ(table.keys.size(), 1U);
    EXPECT_EQ(table.keys[0].id, idOf(k.get()));
    EXPECT_EQ(table.certificates[0].pairing, Pairing::CardDeclared);
    EXPECT_EQ(table.certificates[0].key, table.keys[0].id);
}

// A key record with no iD declares no pair: an empty iD names nothing.
TEST(KeyPairing, EmptyCardIdDeclaresNothing)
{
    const auto k = makeEc("P-256");
    const PairingTable table = pair({key({}, nullptr)}, {cert({}, k.get())});

    EXPECT_TRUE(table.keys.empty());
    EXPECT_EQ(table.certificates[0].pairing, Pairing::NoKey);
}

// An empty iD on one side only finds nothing either, whatever the other side says.
TEST(KeyPairing, EmptyCardIdOnOneSideDeclaresNothing)
{
    const auto k = makeEc("P-256");
    const PairingTable emptyKey = pair({key({}, nullptr)}, {cert({0x01}, k.get())});
    EXPECT_TRUE(emptyKey.keys.empty());
    EXPECT_EQ(emptyKey.certificates[0].pairing, Pairing::NoKey);

    const PairingTable emptyCertificate = pair({key({0x01}, nullptr)}, {cert({}, k.get())});
    EXPECT_TRUE(emptyCertificate.keys.empty());
    EXPECT_EQ(emptyCertificate.certificates[0].pairing, Pairing::NoKey);
}

// An independent key filled by hand, carrying the KeyId of the certificate's
// key over the bytes of another key, is not a key of the card: nothing is
// proven by it and nothing is published from it.
TEST(KeyPairing, ForgedIndependentKeyIdProvesNothing)
{
    const auto onCard = makeEc("P-256");
    const auto inCertificate = makeEc("P-256");
    KeyEvidence forged = key({0x01}, onCard.get());
    forged.independentKey->id = idOf(inCertificate.get());

    const PairingTable table = pair({forged}, {cert({0x01}, inCertificate.get())});

    EXPECT_TRUE(table.keys.empty());
    EXPECT_NE(table.certificates[0].pairing, Pairing::Proven);
    EXPECT_EQ(table.certificates[0].pairing, Pairing::NoKey);
    EXPECT_FALSE(table.certificates[0].key.has_value());

    // Bytes that are no key at all under a KeyId that is: the same.
    KeyEvidence junk = key({0x01}, onCard.get());
    junk.independentKey->id = idOf(inCertificate.get());
    junk.independentKey->spki = {0x30, 0x00};
    const PairingTable fromJunk = pair({junk}, {cert({0x01}, inCertificate.get())});
    EXPECT_TRUE(fromJunk.keys.empty());
    EXPECT_EQ(fromJunk.certificates[0].pairing, Pairing::NoKey);
}

// A certificate the card holds no key for (an issuer's certificate).
TEST(KeyPairing, NoKeyForCertificateWithoutAnyKey)
{
    const auto holder = makeEc("P-256");
    const auto issuer = makeEc("P-256");
    const PairingTable none = pair({}, {cert({0x01}, issuer.get())});
    EXPECT_TRUE(none.keys.empty());
    EXPECT_EQ(none.certificates[0].pairing, Pairing::NoKey);

    const PairingTable table =
        pair({key({0x01}, holder.get())}, {cert({0x01}, holder.get()), cert({0x02}, issuer.get())});
    EXPECT_EQ(table.certificates[0].pairing, Pairing::Proven);
    EXPECT_EQ(table.certificates[1].pairing, Pairing::NoKey);
    EXPECT_FALSE(table.certificates[1].key.has_value());
}

// A certificate whose public key does not decode has no key that can be
// named, even next to a key record under the same iD, with or without an
// independent public key.
TEST(KeyPairing, NoKeyForUndecodableCertificateKey)
{
    const auto k = makeEc("P-256");
    CertificateEvidence broken = cert({0x01}, k.get());
    const Bytes spki = LibreSCRS::TestSupport::spkiOf(broken.der);
    const auto at = std::search(broken.der.begin(), broken.der.end(), spki.begin(), spki.end());
    ASSERT_NE(at, broken.der.end());
    // The last byte of the point: the point leaves the curve.
    *(at + static_cast<std::ptrdiff_t>(spki.size()) - 1) ^= 0x01;
    ASSERT_FALSE(CanonicalPublicKey::fromCertificate(broken.der).has_value());
    const CertificateEvidence notACertificate{.label = "junk", .cardId = {0x01}, .der = {0x30, 0x00}};

    const PairingTable withIndependent = pair({key({0x01}, k.get())}, {broken, notACertificate});
    ASSERT_EQ(withIndependent.keys.size(), 1U); // the key itself stays described
    EXPECT_EQ(withIndependent.certificates[0].pairing, Pairing::NoKey);
    EXPECT_EQ(withIndependent.certificates[1].pairing, Pairing::NoKey);

    const PairingTable declared = pair({key({0x01}, nullptr)}, {broken, notACertificate});
    EXPECT_TRUE(declared.keys.empty());
    EXPECT_EQ(declared.certificates[0].pairing, Pairing::NoKey);
    EXPECT_EQ(declared.certificates[1].pairing, Pairing::NoKey);
}

// One public key under two key records names neither of them.
TEST(KeyPairing, TwoKeysSameSpkiDescribeNone)
{
    const auto k = makeEc("P-256");
    const auto other = makeEc("P-256");
    const PairingTable table = pair({key({0x01}, k.get()), key({0x02}, k.get()), key({0x03}, other.get())},
                                    {cert({0x01}, k.get()), cert({0x07}, k.get())});

    ASSERT_EQ(table.keys.size(), 1U); // only the key that is alone under its KeyId
    EXPECT_EQ(table.keys[0].id, idOf(other.get()));
    EXPECT_EQ(table.keySource[0], 2U);
    EXPECT_EQ(table.certificates[0].pairing, Pairing::NoKey);
    EXPECT_EQ(table.certificates[1].pairing, Pairing::NoKey);

    // The same when one of the two is only declared by its certificate.
    const PairingTable mixed = pair({key({0x01}, k.get()), key({0x02}, nullptr)}, {cert({0x02}, k.get())});
    EXPECT_TRUE(mixed.keys.empty());
    EXPECT_EQ(mixed.certificates[0].pairing, Pairing::NoKey);
}

// Two records of one key name no key, but each is still the card's own copy
// of a key under that iD: a certificate over another key does not match it.
TEST(KeyPairing, TwoKeysSameSpkiStillShowAMismatch)
{
    const auto a = makeEc("P-256");
    const auto b = makeEc("P-256");
    const PairingTable table = pair({key({0x01}, a.get()), key({0x01}, a.get())}, {cert({0x01}, b.get())});

    EXPECT_TRUE(table.keys.empty());
    EXPECT_EQ(table.certificates[0].pairing, Pairing::KeyMismatch);
    EXPECT_FALSE(table.certificates[0].key.has_value());
}

// A certificate whose key does not decode takes no part: the key is declared
// by the certificate that does.
TEST(KeyPairing, DeclaredKeyFromTheCertificateThatDecodes)
{
    const auto k = makeEc("P-256");
    const CertificateEvidence junk{.label = "junk", .cardId = {0x01}, .der = {0x30, 0x00}};
    const PairingTable table = pair({key({0x01}, nullptr)}, {junk, cert({0x01}, k.get())});

    ASSERT_EQ(table.keys.size(), 1U);
    EXPECT_EQ(table.keys[0].id, idOf(k.get()));
    EXPECT_EQ(table.certificates[0].pairing, Pairing::NoKey);
    EXPECT_FALSE(table.certificates[0].key.has_value());
    EXPECT_EQ(table.certificates[1].pairing, Pairing::CardDeclared);
    EXPECT_EQ(table.certificates[1].key, table.keys[0].id);
}

// Under one iD: a record with no public key of its own, which two different
// certificates leave undescribed, and a record with its own key, which is in
// neither certificate. Both certificates differ from the key the card holds.
TEST(KeyPairing, UndescribedDeclaredKeyBesideADifferingIndependentKey)
{
    const auto a = makeEc("P-256");
    const auto b = makeEc("P-256");
    const auto onCard = makeEc("P-256");
    const PairingTable table =
        pair({key({0x01}, nullptr), key({0x01}, onCard.get())}, {cert({0x01}, a.get()), cert({0x01}, b.get())});

    ASSERT_EQ(table.keys.size(), 1U); // only the record with its own key
    EXPECT_EQ(table.keys[0].id, idOf(onCard.get()));
    EXPECT_EQ(table.keySource[0], 1U);
    for (const auto& c : table.certificates) {
        EXPECT_EQ(c.pairing, Pairing::KeyMismatch);
        EXPECT_FALSE(c.key.has_value());
    }
}

TEST(KeyPairing, DeclaredKeyTwoCertificatesSameKeyBothDeclared)
{
    const auto k = makeEc("P-256");
    const PairingTable table =
        pair({key({0x01}, nullptr)}, {cert({0x01}, k.get(), "first"), cert({0x01}, k.get(), "second")});

    ASSERT_EQ(table.keys.size(), 1U);
    EXPECT_EQ(table.keys[0].id, idOf(k.get()));
    for (const auto& c : table.certificates) {
        EXPECT_EQ(c.pairing, Pairing::CardDeclared);
        EXPECT_EQ(c.key, table.keys[0].id);
    }
}

TEST(KeyPairing, DeclaredKeyTwoCertificatesDifferentKeysNoneOffered)
{
    const auto a = makeEc("P-256");
    const auto b = makeEc("P-256");
    const PairingTable table = pair({key({0x01}, nullptr)}, {cert({0x01}, a.get()), cert({0x01}, b.get())});

    EXPECT_TRUE(table.keys.empty());
    EXPECT_EQ(table.certificates[0].pairing, Pairing::NoKey);
    EXPECT_EQ(table.certificates[1].pairing, Pairing::NoKey);
}

// A key the card holds with no certificate at all is still described.
TEST(KeyPairing, KeyWithoutCertificateStaysDescribed)
{
    const auto k = makeEc("P-256");
    const PairingTable table = pair({key({0x01}, k.get())}, {});

    ASSERT_EQ(table.keys.size(), 1U);
    EXPECT_EQ(table.keys[0].id, idOf(k.get()));
    EXPECT_TRUE(table.certificates.empty());
}

TEST(KeyPairing, PolicyFieldsSurvive)
{
    const auto proven = makeEc("P-256");
    const auto declaredKey = makeEc("P-256");
    KeyEvidence first = key({0x0A, 0x0B}, proven.get());
    first.policy.label = "Signing key";
    first.policy.protection = KeyProtection::Pin;
    first.policy.pin = PinId{.reference = 0x92, .scope = PinScope::Df, .dfPath = {0x50, 0x16}};
    first.policy.alwaysAuthenticate = true;
    first.policy.canSign = true;
    first.policy.canSignPss = true;
    KeyEvidence second = key({0x0C}, nullptr);
    second.policy.label = "Agreement key";
    second.policy.protection = KeyProtection::None;
    second.policy.canDerive = true;
    second.policy.activationPending = true;

    const PairingTable table = pair({first, second}, {cert({0x0C}, declaredKey.get())});

    ASSERT_EQ(table.keys.size(), 2U);
    for (std::size_t i = 0; i < 2; ++i) {
        // Everything but the three fields the pairing fills is the policy, untouched.
        KeyData expected = (i == 0 ? first : second).policy;
        expected.id = table.keys[i].id;
        expected.publicKey = table.keys[i].publicKey;
        expected.keyInfo = table.keys[i].keyInfo;
        EXPECT_EQ(table.keys[i], expected) << "key " << i;
    }
    EXPECT_EQ(table.keys[0].pin, (PinId{.reference = 0x92, .scope = PinScope::Df, .dfPath = {0x50, 0x16}}));
    EXPECT_TRUE(table.keys[0].alwaysAuthenticate);
    EXPECT_EQ(table.keys[0].cardId, (Bytes{0x0A, 0x0B}));
    EXPECT_EQ(table.keys[0].label, "Signing key");
    EXPECT_EQ(table.keys[0].id, idOf(proven.get()));
    EXPECT_EQ(table.keys[1].id, idOf(declaredKey.get()));
    EXPECT_EQ(table.keys[1].label, "Agreement key");
}
