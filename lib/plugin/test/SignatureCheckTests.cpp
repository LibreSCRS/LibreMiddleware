// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <LibreSCRS/Plugin/SignatureCheck.h>

#include <LibreSCRS/Plugin/PluginTypes.h>

#include <LibreSCRS_internal/Crypto/DigestInfo.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include "ec_test_key.h"
#include "rsa_test_key.h"
#include "sign_mechanism_rules.h"
#include "test_certificate.h"

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

using namespace LibreSCRS::Plugin;
using LibreSCRS::Internal::Crypto::DigestInfoHash;
using LibreSCRS::Internal::Crypto::digestInfoOf;
using LibreSCRS::Internal::Crypto::EvpPkeyCtxPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::TestSupport::ecdsaRawOf;
using LibreSCRS::TestSupport::EcTestKey;
using LibreSCRS::TestSupport::makeEcTestKey;
using LibreSCRS::TestSupport::makeRsaTestKey;
using LibreSCRS::TestSupport::RsaTestKey;
using LibreSCRS::TestSupport::spkiOf;

namespace {

using Bytes = std::vector<std::uint8_t>;

// A false verdict is a result; an allocation failure must be able to leave.
static_assert(!noexcept(signatureVerifies({}, SignMechanism::RSA_PKCS, {}, {})));

const Bytes kMessage = {'a', ' ', 'm', 'e', 's', 's', 'a', 'g', 'e', ' ', 't', 'o', ' ', 's', 'i', 'g', 'n'};

Bytes hashOf(const EVP_MD* md, std::span<const std::uint8_t> message)
{
    Bytes hash(static_cast<std::size_t>(EVP_MD_get_size(md)));
    unsigned int length = 0;
    if (EVP_Digest(message.data(), message.size(), hash.data(), &length, md, nullptr) != 1 || length != hash.size())
        throw std::runtime_error("EVP_Digest failed");
    return hash;
}

// One key of either family, with the SubjectPublicKeyInfo the check is given.
struct Signer
{
    EcTestKey ec;   // set for an EC signer
    RsaTestKey rsa; // set for an RSA signer
    Bytes spki;

    [[nodiscard]] EVP_PKEY* key() const
    {
        return ec.key ? ec.key.get() : rsa.key.get();
    }
};

Signer makeSigner(bool ec, const char* group = "P-256")
{
    Signer s;
    if (ec) {
        s.ec = makeEcTestKey(group);
        s.spki = spkiOf(s.ec.certDer);
    } else {
        s.rsa = makeRsaTestKey();
        s.spki = spkiOf(s.rsa.certDer);
    }
    return s;
}

// The raw r || s a card answers an ECDSA mechanism with.
Bytes signEcdsaRaw(const Signer& signer, std::span<const std::uint8_t> hash)
{
    return ecdsaRawOf(signer.ec.signDer(hash), signer.ec.fieldBytes);
}

// RSASSA-PSS over @p hash, MGF1 over the same @p md, with a salt of @p saltLength.
Bytes signPss(const Signer& signer, const EVP_MD* md, std::span<const std::uint8_t> hash,
              int saltLength = RSA_PSS_SALTLEN_DIGEST)
{
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(signer.key(), nullptr));
    std::size_t length = 0;
    if (!ctx || EVP_PKEY_sign_init(ctx.get()) != 1 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PSS_PADDING) != 1 ||
        EVP_PKEY_CTX_set_signature_md(ctx.get(), md) != 1 || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), md) != 1 ||
        EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx.get(), saltLength) != 1 ||
        EVP_PKEY_sign(ctx.get(), nullptr, &length, hash.data(), hash.size()) != 1)
        throw std::runtime_error("EVP_PKEY_sign (PSS, size) failed");
    Bytes signature(length);
    if (EVP_PKEY_sign(ctx.get(), signature.data(), &length, hash.data(), hash.size()) != 1)
        throw std::runtime_error("EVP_PKEY_sign (PSS) failed");
    signature.resize(length);
    return signature;
}

struct Case
{
    SignMechanism mechanism;
    bool ec; // key family that owns the mechanism
    const EVP_MD* (*md)();
    bool messageInput; // data is the raw message (hash-on-card RSA)
};
constexpr std::array kCases = {
    Case{SignMechanism::RSA_PKCS, false, EVP_sha256, false},
    Case{SignMechanism::ECDSA_SHA256, true, EVP_sha256, false},
    Case{SignMechanism::ECDSA_SHA384, true, EVP_sha384, false},
    Case{SignMechanism::ECDSA_SHA512, true, EVP_sha512, false},
    Case{SignMechanism::RSA_SHA256, false, EVP_sha256, true},
    Case{SignMechanism::RSA_SHA1, false, EVP_sha1, true},
    Case{SignMechanism::RSA_SHA384, false, EVP_sha384, true},
    Case{SignMechanism::RSA_SHA512, false, EVP_sha512, true},
    Case{SignMechanism::RSA_PSS_SHA256, false, EVP_sha256, false},
    Case{SignMechanism::RSA_PSS_SHA384, false, EVP_sha384, false},
    Case{SignMechanism::RSA_PSS_SHA512, false, EVP_sha512, false},
};
// A new SignMechanism value must get a row here before the build passes.
static_assert(static_cast<int>(SignMechanism::RSA_PSS_SHA512) == 10 && kCases.size() == 11);

// What the caller hands to sign for @p c: the DigestInfo, the hash or the
// message, as the mechanism's contract says.
Bytes inputFor(const Case& c)
{
    if (c.messageInput)
        return kMessage;
    if (c.mechanism == SignMechanism::RSA_PKCS) {
        auto digestInfo = digestInfoOf(DigestInfoHash::Sha256, kMessage);
        if (digestInfo.empty())
            throw std::runtime_error("digestInfoOf failed");
        return digestInfo;
    }
    return hashOf(c.md(), kMessage);
}

// The signature a card returns for @p c over @p data, made here with OpenSSL.
Bytes signAs(const Signer& signer, const Case& c, std::span<const std::uint8_t> data)
{
    Bytes signature;
    if (c.ec)
        signature = signEcdsaRaw(signer, data);
    else if (c.messageInput)
        signature = signer.rsa.signPkcs1(c.md(), data); // OpenSSL hashes and builds the DigestInfo
    else if (c.mechanism == SignMechanism::RSA_PKCS)
        signature = signer.rsa.signPkcs1(nullptr, data); // the DigestInfo is only padded
    else
        signature = signPss(signer, c.md(), data);
    if (signature.empty())
        throw std::runtime_error("no signature");
    return signature;
}

} // namespace

TEST(SignatureCheck, EveryMechanismOwnKeyVerifiesForeignKeyDoesNot)
{
    for (const Case& c : kCases) {
        const Signer own = makeSigner(c.ec);
        const Signer foreign = makeSigner(c.ec);
        const auto data = inputFor(c);               // DigestInfo, hash or message per the contract
        const auto signature = signAs(own, c, data); // made with OpenSSL, card-shaped output
        EXPECT_TRUE(signatureVerifies(own.spki, c.mechanism, data, signature)) << int(c.mechanism);
        EXPECT_FALSE(signatureVerifies(foreign.spki, c.mechanism, data, signature)) << int(c.mechanism);
        auto bent = signature;
        bent.back() ^= 0x01;
        EXPECT_FALSE(signatureVerifies(own.spki, c.mechanism, data, bent)) << int(c.mechanism);
        auto otherData = data;
        otherData.front() ^= 0x01;
        EXPECT_FALSE(signatureVerifies(own.spki, c.mechanism, otherData, signature)) << int(c.mechanism);
    }
}

// The DigestInfo a caller hands to RSA_PKCS is the one OpenSSL signs when it
// hashes the message itself: the two RSA v1.5 inputs name one signature.
TEST(SignatureCheck, RsaDigestInfoAndRawMessageNameOneSignature)
{
    const Signer signer = makeSigner(false);
    const auto signature = signer.rsa.signPkcs1(EVP_sha384(), kMessage);
    ASSERT_FALSE(signature.empty());
    EXPECT_TRUE(signatureVerifies(signer.spki, SignMechanism::RSA_SHA384, kMessage, signature));
    EXPECT_TRUE(signatureVerifies(signer.spki, SignMechanism::RSA_PKCS, digestInfoOf(DigestInfoHash::Sha384, kMessage),
                                  signature));
    // The mechanism names the hash: the same signature is not SHA-256's.
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::RSA_SHA256, kMessage, signature));
}

// A signature is exactly as long as the modulus (RFC 8017 8.1.2 and 8.2.2,
// step 1). One whose leading byte is 00 names the same number without that
// byte, and with one more 00 in front: neither is the signature.
TEST(SignatureCheck, RsaWrongLengthIsRefused)
{
    const Signer signer = makeSigner(false);
    const auto expectOnlyFullLength = [&](SignMechanism mechanism, const Bytes& data, const Bytes& signature) {
        ASSERT_EQ(signature.size(), static_cast<std::size_t>(EVP_PKEY_get_size(signer.key())));
        ASSERT_EQ(signature.front(), 0x00);
        EXPECT_TRUE(signatureVerifies(signer.spki, mechanism, data, signature)) << int(mechanism);
        const Bytes stripped(signature.begin() + 1, signature.end());
        EXPECT_FALSE(signatureVerifies(signer.spki, mechanism, data, stripped)) << int(mechanism);
        Bytes padded{0x00};
        padded.insert(padded.end(), signature.begin(), signature.end());
        EXPECT_FALSE(signatureVerifies(signer.spki, mechanism, data, padded)) << int(mechanism);
    };
    // One signature in 256 starts with 00; 8192 tries miss it once in 10^13.
    constexpr int kAttempts = 8192;

    // PKCS#1 v1.5 is deterministic, so the message changes until the signature starts with 00.
    Bytes message = kMessage;
    message.resize(message.size() + 2);
    Bytes v15;
    for (int i = 0; i < kAttempts && v15.empty(); ++i) {
        message[message.size() - 2] = static_cast<std::uint8_t>(i >> 8);
        message[message.size() - 1] = static_cast<std::uint8_t>(i);
        auto candidate = signer.rsa.signPkcs1(EVP_sha256(), message);
        ASSERT_FALSE(candidate.empty());
        if (candidate.front() == 0x00)
            v15 = std::move(candidate);
    }
    ASSERT_FALSE(v15.empty()) << "no PKCS#1 v1.5 signature with a leading 00";
    expectOnlyFullLength(SignMechanism::RSA_SHA256, message, v15);
    expectOnlyFullLength(SignMechanism::RSA_PKCS, digestInfoOf(DigestInfoHash::Sha256, message), v15);

    // RSASSA-PSS draws a new salt every time.
    const auto hash = hashOf(EVP_sha256(), kMessage);
    Bytes pss;
    for (int i = 0; i < kAttempts && pss.empty(); ++i) {
        auto candidate = signPss(signer, EVP_sha256(), hash);
        if (candidate.front() == 0x00)
            pss = std::move(candidate);
    }
    ASSERT_FALSE(pss.empty()) << "no RSASSA-PSS signature with a leading 00";
    expectOnlyFullLength(SignMechanism::RSA_PSS_SHA256, hash, pss);
}

// The two RSA schemes do not stand in for each other, and a hash does not
// stand in for another: a PKCS#1 v1.5 signature is no RSASSA-PSS signature of
// the same digest, an RSASSA-PSS signature is no PKCS#1 v1.5 signature of the
// same message, and neither verifies under another key at any length.
TEST(SignatureCheck, RsaCrossCasesAreRefused)
{
    const Signer own = makeSigner(false);
    const Signer foreign = makeSigner(false);
    const auto hash = hashOf(EVP_sha256(), kMessage);
    const auto digestInfo = digestInfoOf(DigestInfoHash::Sha256, kMessage);
    const auto v15 = own.rsa.signPkcs1(EVP_sha256(), kMessage);
    const auto pss = signPss(own, EVP_sha256(), hash);
    ASSERT_TRUE(signatureVerifies(own.spki, SignMechanism::RSA_SHA256, kMessage, v15));
    ASSERT_TRUE(signatureVerifies(own.spki, SignMechanism::RSA_PSS_SHA256, hash, pss));

    // One scheme's signature under the other scheme's mechanism.
    EXPECT_FALSE(signatureVerifies(own.spki, SignMechanism::RSA_PSS_SHA256, hash, v15));
    EXPECT_FALSE(signatureVerifies(own.spki, SignMechanism::RSA_SHA256, kMessage, pss));
    EXPECT_FALSE(signatureVerifies(own.spki, SignMechanism::RSA_PKCS, digestInfo, pss));
    // A SHA-256 signature under the SHA-384 mechanism of its own scheme.
    EXPECT_FALSE(signatureVerifies(own.spki, SignMechanism::RSA_PSS_SHA384, hashOf(EVP_sha384(), kMessage), pss));
    EXPECT_FALSE(signatureVerifies(own.spki, SignMechanism::RSA_SHA384, kMessage, v15));

    // Another key, at the modulus length and at a wrong one.
    for (const auto* signature : {&v15, &pss}) {
        const bool isPss = signature == &pss;
        const auto mechanism = isPss ? SignMechanism::RSA_PSS_SHA256 : SignMechanism::RSA_SHA256;
        const Bytes& data = isPss ? hash : kMessage;
        EXPECT_FALSE(signatureVerifies(foreign.spki, mechanism, data, *signature)) << int(mechanism);
        const Bytes shorter(signature->begin() + 1, signature->end());
        EXPECT_FALSE(signatureVerifies(foreign.spki, mechanism, data, shorter)) << int(mechanism);
        EXPECT_FALSE(signatureVerifies(own.spki, mechanism, data, shorter)) << int(mechanism);
        Bytes longer{0x00};
        longer.insert(longer.end(), signature->begin(), signature->end());
        EXPECT_FALSE(signatureVerifies(foreign.spki, mechanism, data, longer)) << int(mechanism);
        EXPECT_FALSE(signatureVerifies(own.spki, mechanism, data, longer)) << int(mechanism);
    }
}

TEST(SignatureCheck, PssSaltMustEqualDigestLength)
{
    const Signer signer = makeSigner(false);
    const auto hash = hashOf(EVP_sha256(), kMessage);
    EXPECT_TRUE(signatureVerifies(signer.spki, SignMechanism::RSA_PSS_SHA256, hash,
                                  signPss(signer, EVP_sha256(), hash, RSA_PSS_SALTLEN_DIGEST)));
    EXPECT_FALSE(
        signatureVerifies(signer.spki, SignMechanism::RSA_PSS_SHA256, hash, signPss(signer, EVP_sha256(), hash, 0)));
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::RSA_PSS_SHA256, hash,
                                   signPss(signer, EVP_sha256(), hash, RSA_PSS_SALTLEN_MAX)));
}

TEST(SignatureCheck, PssWrongDigestLengthIsRefused)
{
    const Signer signer = makeSigner(false);
    const auto hash384 = hashOf(EVP_sha384(), kMessage);
    const auto signature384 = signPss(signer, EVP_sha384(), hash384);
    ASSERT_TRUE(signatureVerifies(signer.spki, SignMechanism::RSA_PSS_SHA384, hash384, signature384));
    // A valid SHA-384 signature and its hash, under the mechanisms of the other two hashes.
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::RSA_PSS_SHA256, hash384, signature384));
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::RSA_PSS_SHA512, hash384, signature384));
    // The right mechanism over an input that is not its digest.
    auto shorter = hash384;
    shorter.pop_back();
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::RSA_PSS_SHA384, shorter, signature384));
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::RSA_PSS_SHA384, {}, signature384));
}

TEST(SignatureCheck, EcdsaHashLongerThanFieldIsCutLeft)
{
    const Signer signer = makeSigner(true, "P-256");
    const auto hash = hashOf(EVP_sha512(), kMessage);
    ASSERT_EQ(hash.size(), 64U);
    const auto signature = signEcdsaRaw(signer, hash);
    ASSERT_EQ(signature.size(), 64U);
    EXPECT_TRUE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA512, hash, signature));
    // Only the leftmost bytes are signed, and they are all signed.
    auto otherTail = hash;
    otherTail.back() ^= 0x01;
    EXPECT_TRUE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA512, otherTail, signature));
    auto otherHead = hash;
    otherHead[31] ^= 0x01;
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA512, otherHead, signature));
}

// The signature is two halves of the field's width, whatever the hash: a field
// of 66 bytes under a hash of 64.
TEST(SignatureCheck, EcdsaWidthIsTheFieldsNotTheHashs)
{
    for (const char* group : {"P-384", "P-521"}) {
        const Signer signer = makeSigner(true, group);
        const auto hash = hashOf(EVP_sha512(), kMessage);
        const auto signature = signEcdsaRaw(signer, hash);
        ASSERT_EQ(signature.size(), 2 * signer.ec.fieldBytes) << group;
        EXPECT_TRUE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA512, hash, signature)) << group;
    }
}

TEST(SignatureCheck, EcdsaDerSignatureIsRefused)
{
    const Signer signer = makeSigner(true, "P-256");
    const auto hash = hashOf(EVP_sha256(), kMessage);
    const auto der = signer.ec.signDer(hash);
    ASSERT_TRUE(
        signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA256, hash, ecdsaRawOf(der, signer.ec.fieldBytes)));
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA256, hash, der));
    // A valid DER signature that is exactly as long as r || s is still read as r || s.
    const auto chosen = signer.ec.signatureWithRawWidthDer();
    ASSERT_EQ(chosen.der.size(), 2 * signer.ec.fieldBytes);
    ASSERT_TRUE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA256, chosen.hash,
                                  ecdsaRawOf(chosen.der, signer.ec.fieldBytes)));
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA256, chosen.hash, chosen.der));
}

TEST(SignatureCheck, EcdsaWrongLengthIsRefused)
{
    const Signer signer = makeSigner(true, "P-256");
    const auto hash = hashOf(EVP_sha256(), kMessage);
    const auto signature = signEcdsaRaw(signer, hash);
    ASSERT_TRUE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA256, hash, signature));
    auto shorter = signature;
    shorter.pop_back();
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA256, hash, shorter));
    // The same r and s one byte wider each: the same numbers, not the same signature.
    const std::size_t half = signer.ec.fieldBytes;
    Bytes wider;
    for (const auto part : {std::span(signature).first(half), std::span(signature).subspan(half)}) {
        wider.push_back(0x00);
        wider.insert(wider.end(), part.begin(), part.end());
    }
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA256, hash, wider));
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA256, hash, {}));
    // An input that is not a hash of one of the three lengths.
    auto notAHash = hash;
    notAHash.pop_back();
    EXPECT_FALSE(signatureVerifies(signer.spki, SignMechanism::ECDSA_SHA256, notAHash, signEcdsaRaw(signer, notAHash)));
}

TEST(SignatureCheck, MechanismOfTheOtherFamilyIsRefused)
{
    const Signer ec = makeSigner(true);
    const Signer rsa = makeSigner(false);
    const auto hash = hashOf(EVP_sha256(), kMessage);
    const auto digestInfo = digestInfoOf(DigestInfoHash::Sha256, kMessage);

    const auto ecSignature = signEcdsaRaw(ec, hash);
    ASSERT_TRUE(signatureVerifies(ec.spki, SignMechanism::ECDSA_SHA256, hash, ecSignature));
    const auto rsaSignature = rsa.rsa.signPkcs1(nullptr, digestInfo);
    ASSERT_TRUE(signatureVerifies(rsa.spki, SignMechanism::RSA_PKCS, digestInfo, rsaSignature));
    const auto pssSignature = signPss(rsa, EVP_sha256(), hash);
    ASSERT_TRUE(signatureVerifies(rsa.spki, SignMechanism::RSA_PSS_SHA256, hash, pssSignature));

    // An EC key under every RSA mechanism, with its own valid signature.
    EXPECT_FALSE(signatureVerifies(ec.spki, SignMechanism::RSA_PKCS, hash, ecSignature));
    EXPECT_FALSE(signatureVerifies(ec.spki, SignMechanism::RSA_SHA256, kMessage, ecSignature));
    EXPECT_FALSE(signatureVerifies(ec.spki, SignMechanism::RSA_PSS_SHA256, hash, ecSignature));
    // An RSA key under an ECDSA mechanism, with its own valid signatures.
    EXPECT_FALSE(signatureVerifies(rsa.spki, SignMechanism::ECDSA_SHA256, hash, rsaSignature));
    EXPECT_FALSE(signatureVerifies(rsa.spki, SignMechanism::ECDSA_SHA256, hash, pssSignature));
    // One RSA scheme is not the other.
    EXPECT_FALSE(signatureVerifies(rsa.spki, SignMechanism::RSA_PSS_SHA256, hash, rsaSignature));
    EXPECT_FALSE(signatureVerifies(rsa.spki, SignMechanism::RSA_PKCS, hash, pssSignature));
}

TEST(SignatureCheck, UnknownMechanismIsRefused)
{
    const auto unknown = static_cast<SignMechanism>(0x7F);
    const auto hash = hashOf(EVP_sha256(), kMessage);
    const auto digestInfo = digestInfoOf(DigestInfoHash::Sha256, kMessage);

    // A valid signature of each family: the unknown mechanism is no alias of a known one.
    const Signer rsa = makeSigner(false);
    const auto rsaSignature = rsa.rsa.signPkcs1(nullptr, digestInfo);
    ASSERT_TRUE(signatureVerifies(rsa.spki, SignMechanism::RSA_PKCS, digestInfo, rsaSignature));
    EXPECT_FALSE(signatureVerifies(rsa.spki, unknown, digestInfo, rsaSignature));
    EXPECT_FALSE(signatureVerifies(rsa.spki, unknown, kMessage, rsa.rsa.signPkcs1(EVP_sha256(), kMessage)));
    EXPECT_FALSE(signatureVerifies(rsa.spki, unknown, hash, signPss(rsa, EVP_sha256(), hash)));

    const Signer ec = makeSigner(true);
    const auto ecSignature = signEcdsaRaw(ec, hash);
    ASSERT_TRUE(signatureVerifies(ec.spki, SignMechanism::ECDSA_SHA256, hash, ecSignature));
    EXPECT_FALSE(signatureVerifies(ec.spki, unknown, hash, ecSignature));
    // The first value past the last known one.
    EXPECT_FALSE(signatureVerifies(ec.spki, static_cast<SignMechanism>(11), hash, ecSignature));
    EXPECT_FALSE(signatureVerifies(rsa.spki, static_cast<SignMechanism>(11), digestInfo, rsaSignature));
}

TEST(SignatureCheck, UndecodableKeyIsRefused)
{
    const Signer rsa = makeSigner(false);
    const auto digestInfo = digestInfoOf(DigestInfoHash::Sha256, kMessage);
    const auto signature = rsa.rsa.signPkcs1(nullptr, digestInfo);
    ASSERT_TRUE(signatureVerifies(rsa.spki, SignMechanism::RSA_PKCS, digestInfo, signature));

    EXPECT_FALSE(signatureVerifies({}, SignMechanism::RSA_PKCS, digestInfo, signature));
    const Bytes emptySequence = {0x30, 0x00};
    EXPECT_FALSE(signatureVerifies(emptySequence, SignMechanism::RSA_PKCS, digestInfo, signature));
    // The certificate is not the key, and neither is the key followed by more.
    EXPECT_FALSE(signatureVerifies(rsa.rsa.certDer, SignMechanism::RSA_PKCS, digestInfo, signature));
    auto trailing = rsa.spki;
    trailing.push_back(0x00);
    EXPECT_FALSE(signatureVerifies(trailing, SignMechanism::RSA_PKCS, digestInfo, signature));
    auto truncated = rsa.spki;
    truncated.pop_back();
    EXPECT_FALSE(signatureVerifies(truncated, SignMechanism::RSA_PKCS, digestInfo, signature));

    const Signer ec = makeSigner(true);
    const auto hash = hashOf(EVP_sha256(), kMessage);
    const auto ecSignature = signEcdsaRaw(ec, hash);
    ASSERT_TRUE(signatureVerifies(ec.spki, SignMechanism::ECDSA_SHA256, hash, ecSignature));
    EXPECT_FALSE(signatureVerifies({}, SignMechanism::ECDSA_SHA256, hash, ecSignature));
    EXPECT_FALSE(signatureVerifies(emptySequence, SignMechanism::ECDSA_SHA256, hash, ecSignature));
}

// The form an RSA card reply is brought to before it is checked, for both
// card plugins: exactly the modulus length of the key. A shorter reply is
// left-padded with zero bytes; an empty one, one longer than the modulus and a
// reply judged against a key that is not an RSA key with a size are refused.
TEST(SignatureCheck, RsaReplyIsBroughtToTheModulusLength)
{
    using LibreSCRS::Certificate::PublicKeyAlgorithm;
    using LibreSCRS::Certificate::PublicKeyInfo;
    using LibreSCRS::Plugin::Internal::rsaSignatureAtModulusLength;
    using LibreSCRS::Plugin::Internal::signatureWidthBytes;
    using Bytes = std::vector<std::uint8_t>;

    PublicKeyInfo rsa2048;
    rsa2048.algorithm = PublicKeyAlgorithm::RSA;
    rsa2048.bitLength = 2048;
    EXPECT_EQ(signatureWidthBytes(rsa2048, PublicKeyAlgorithm::RSA), 256U);
    EXPECT_EQ(signatureWidthBytes(rsa2048, PublicKeyAlgorithm::ECDSA), 0U);

    const Bytes exact(256, std::uint8_t{0xA5});
    const auto same = rsaSignatureAtModulusLength(exact, rsa2048);
    ASSERT_TRUE(same);
    EXPECT_EQ(*same, exact);

    const Bytes shorter(254, std::uint8_t{0xA5});
    const auto padded = rsaSignatureAtModulusLength(shorter, rsa2048);
    ASSERT_TRUE(padded);
    Bytes expected(256, std::uint8_t{0xA5});
    expected[0] = 0x00;
    expected[1] = 0x00;
    EXPECT_EQ(*padded, expected);

    EXPECT_FALSE(rsaSignatureAtModulusLength(Bytes(257, std::uint8_t{0xA5}), rsa2048)) << "longer than the modulus";
    EXPECT_FALSE(rsaSignatureAtModulusLength(Bytes{}, rsa2048)) << "an empty reply";

    // 2047 bits still fill 256 bytes.
    PublicKeyInfo rsa2047 = rsa2048;
    rsa2047.bitLength = 2047;
    EXPECT_EQ(signatureWidthBytes(rsa2047, PublicKeyAlgorithm::RSA), 256U);

    PublicKeyInfo ec = rsa2048;
    ec.algorithm = PublicKeyAlgorithm::ECDSA;
    ec.bitLength = 384;
    EXPECT_FALSE(rsaSignatureAtModulusLength(exact, ec)) << "not an RSA key";
    EXPECT_EQ(signatureWidthBytes(ec, PublicKeyAlgorithm::ECDSA), 48U);
    PublicKeyInfo unsized = rsa2048;
    unsized.bitLength = 0;
    EXPECT_FALSE(rsaSignatureAtModulusLength(exact, unsized)) << "a key without a size";
}
