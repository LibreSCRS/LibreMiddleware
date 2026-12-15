// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <LibreSCRS/Plugin/KeyData.h>

#include <LibreSCRS/Auth/ErrorKeys.h>
#include <LibreSCRS/Certificate/ObjectIdentifier.h>
#include <LibreSCRS/Certificate/ParsedCertificate.h>

#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include "ec_test_key.h"
#include "test_certificate.h"

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace LibreSCRS::Plugin;
using LibreSCRS::Certificate::ObjectIdentifier;
using LibreSCRS::Certificate::ParsedCertificate;
using LibreSCRS::Internal::Crypto::BnPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyCtxPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::TestSupport::selfSigned;
using LibreSCRS::TestSupport::spkiWithExplicitParams;
using LibreSCRS::TestSupport::withExplicitParams;

namespace {

using Bytes = std::vector<std::uint8_t>;

Bytes take(unsigned char* der, int length, const char* what)
{
    if (length <= 0 || der == nullptr)
        throw std::runtime_error(what);
    Bytes out(der, der + length);
    OPENSSL_free(der);
    return out;
}

EvpPkeyPtr copyOf(EVP_PKEY* key)
{
    EvpPkeyPtr copy(EVP_PKEY_dup(key));
    if (!copy)
        throw std::runtime_error("EVP_PKEY_dup failed");
    return copy;
}

BnPtr bnOf(EVP_PKEY* key, const char* name)
{
    BIGNUM* out = nullptr;
    if (EVP_PKEY_get_bn_param(key, name, &out) != 1)
        throw std::runtime_error(name);
    return BnPtr(out);
}

EvpPkeyPtr makeEc(const char* group)
{
    EvpPkeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", group));
    if (!key)
        throw std::runtime_error("EC keygen failed");
    return key;
}

KeyId sha256Of(std::span<const std::uint8_t> bytes)
{
    KeyId id;
    SHA256(bytes.data(), bytes.size(), id.bytes.data());
    return id;
}

Bytes spkiOf(EVP_PKEY* key)
{
    unsigned char* der = nullptr;
    const int length = i2d_PUBKEY(key, &der);
    return take(der, length, "i2d_PUBKEY failed");
}

// ECParameters alone, in the explicit form.
Bytes explicitParams(EVP_PKEY* key)
{
    unsigned char* der = nullptr;
    const int length = i2d_KeyParams(withExplicitParams(key).get(), &der);
    return take(der, length, "i2d_KeyParams failed");
}

Bytes pointOf(EVP_PKEY* key, const char* form)
{
    auto copy = copyOf(key);
    if (EVP_PKEY_set_utf8_string_param(copy.get(), OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, form) != 1)
        throw std::runtime_error("point form refused");
    Bytes point(200);
    std::size_t length = 0;
    if (EVP_PKEY_get_octet_string_param(copy.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size(), &length) != 1)
        throw std::runtime_error("no public point");
    point.resize(length);
    return point;
}

Bytes uncompressedPoint(EVP_PKEY* key)
{
    return pointOf(key, "uncompressed");
}

Bytes compressedPoint(EVP_PKEY* key)
{
    return pointOf(key, "compressed");
}

// PKCS#1 RSAPublicKey.
Bytes rsaPublicKeyDer(EVP_PKEY* key)
{
    unsigned char* der = nullptr;
    const int length = i2d_PublicKey(key, &der);
    return take(der, length, "i2d_PublicKey failed");
}

// SubjectPublicKeyInfo under id-RSASSA-PSS over the RSAPublicKey { n, e }.
Bytes pssSpkiOf(const BIGNUM* n, const BIGNUM* e)
{
    const LibreSCRS::Internal::Crypto::OsslParamBuilderPtr builder(OSSL_PARAM_BLD_new());
    if (!builder || OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_N, n) != 1 ||
        OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_E, e) != 1)
        throw std::runtime_error("OSSL_PARAM_BLD failed");
    const LibreSCRS::Internal::Crypto::OsslParamPtr params(OSSL_PARAM_BLD_to_param(builder.get()));
    const EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA-PSS", nullptr));
    EVP_PKEY* raw = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params.get()) != 1)
        throw std::runtime_error("RSA-PSS key from n, e failed");
    const EvpPkeyPtr key(raw);
    return spkiOf(key.get());
}

// DER OCTET STRING with the minimal length: short form to 127, else 81 xx.
Bytes octetString(std::span<const std::uint8_t> bytes)
{
    if (bytes.size() > 0xFF)
        throw std::length_error("length past 81 xx");
    Bytes out{0x04};
    if (bytes.size() >= 0x80)
        out.push_back(0x81);
    out.push_back(static_cast<std::uint8_t>(bytes.size()));
    out.insert(out.end(), bytes.begin(), bytes.end());
    return out;
}

// ECParameters as the OID of the key's curve.
Bytes namedCurveOid(EVP_PKEY* key)
{
    char name[80] = {};
    std::size_t length = 0;
    if (EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof name, &length) != 1)
        throw std::runtime_error("no group name");
    int nid = OBJ_txt2nid(name);
    if (nid == NID_undef)
        nid = EC_curve_nist2nid(name);
    unsigned char* der = nullptr;
    const int derLength = i2d_ASN1_OBJECT(OBJ_nid2obj(nid), &der);
    return take(der, derLength, "i2d_ASN1_OBJECT failed");
}

EvpPkeyPtr makeKey(const char* type)
{
    EvpPkeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, type));
    if (!key)
        throw std::runtime_error("keygen failed");
    return key;
}

EvpPkeyPtr makeRsa(const char* type = "RSA")
{
    EvpPkeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, type, static_cast<std::size_t>(2048)));
    if (!key)
        throw std::runtime_error("RSA keygen failed");
    return key;
}

void expectError(const CanonicalPublicKey::Result& result, CanonicalPublicKey::Error::Kind kind,
                 const std::string& what)
{
    ASSERT_FALSE(result) << what;
    EXPECT_EQ(result.error().kind, kind) << what;
    EXPECT_FALSE(result.error().userMessage.defaultText.empty()) << what;
    EXPECT_FALSE(result.error().userMessage.key.empty()) << what;
}

void expectMalformed(const CanonicalPublicKey::Result& result, const std::string& what)
{
    expectError(result, CanonicalPublicKey::Error::Kind::Malformed, what);
}

constexpr const char* kRsaEncryptionOid = "1.2.840.113549.1.1.1";

} // namespace

TEST(CanonicalPublicKey, EcSameKeyEveryEncodingSameId)
{
    for (const char* group : {"P-256", "P-384", "brainpoolP256r1"}) {
        const auto key = makeEc(group);
        const auto reference = CanonicalPublicKey::fromSpki(spkiOf(key.get()));
        ASSERT_TRUE(reference) << group;
        const auto params = namedCurveOid(key.get());
        const std::vector<CanonicalPublicKey::Result> same = {
            CanonicalPublicKey::fromSpki(spkiWithExplicitParams(key.get())),
            CanonicalPublicKey::fromCertificate(selfSigned(key.get())),
            CanonicalPublicKey::fromEcPoint(uncompressedPoint(key.get()), params),
            CanonicalPublicKey::fromEcPoint(compressedPoint(key.get()), params),
            CanonicalPublicKey::fromEcPoint(octetString(uncompressedPoint(key.get())), explicitParams(key.get())),
        };
        for (std::size_t i = 0; i < same.size(); ++i) {
            ASSERT_TRUE(same[i]) << group << " encoding " << i;
            EXPECT_EQ(same[i]->id, reference->id) << group << " encoding " << i;
            EXPECT_EQ(same[i]->spki, reference->spki) << group << " encoding " << i;
        }
        EXPECT_EQ(reference->id, sha256Of(reference->spki));
        // The named-curve form OpenSSL writes is already the canonical one.
        EXPECT_EQ(reference->spki, spkiOf(key.get())) << group;
        EXPECT_FALSE(reference->info.curveOid.empty()) << group;
    }
}

// The hybrid point form (06/07 before X and Y) is a third way to write the
// same point. Inside a SubjectPublicKeyInfo it gives the key the uncompressed
// form gives. As a bare point it is none of the shapes fromEcPoint takes.
TEST(CanonicalPublicKey, EcHybridPointInASpkiIsTheSameKey)
{
    for (const char* group : {"P-256", "P-384"}) {
        const auto key = makeEc(group);
        const auto reference = CanonicalPublicKey::fromSpki(spkiOf(key.get()));
        ASSERT_TRUE(reference) << group;
        const auto hybrid = pointOf(key.get(), "hybrid");
        ASSERT_FALSE(hybrid.empty());
        ASSERT_TRUE(hybrid[0] == 0x06 || hybrid[0] == 0x07) << group;
        auto hybridKey = copyOf(key.get());
        ASSERT_EQ(EVP_PKEY_set_utf8_string_param(hybridKey.get(), OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "hybrid"),
                  1);
        const auto hybridSpki = spkiOf(hybridKey.get());
        ASSERT_NE(hybridSpki, spkiOf(key.get())) << "the input must carry the hybrid point";

        const auto fromSpki = CanonicalPublicKey::fromSpki(hybridSpki);

        ASSERT_TRUE(fromSpki) << group;
        EXPECT_EQ(fromSpki->id, reference->id) << group;
        EXPECT_EQ(fromSpki->spki, reference->spki) << group;
        expectMalformed(CanonicalPublicKey::fromEcPoint(hybrid, namedCurveOid(key.get())), group);
    }
}

TEST(CanonicalPublicKey, EcCertificateWithExplicitParamsSameId)
{
    const auto key = makeEc("P-256");
    const auto reference = CanonicalPublicKey::fromSpki(spkiOf(key.get()));
    const auto fromCertificate = CanonicalPublicKey::fromCertificate(selfSigned(withExplicitParams(key.get()).get()));
    ASSERT_TRUE(reference);
    ASSERT_TRUE(fromCertificate);
    EXPECT_EQ(fromCertificate->id, reference->id);
    EXPECT_EQ(fromCertificate->spki, reference->spki);
}

TEST(CanonicalPublicKey, RsaSameKeyEveryEncodingSameId)
{
    const auto key = makeRsa();
    const auto reference = CanonicalPublicKey::fromSpki(spkiOf(key.get()));
    ASSERT_TRUE(reference);
    const auto n = bnOf(key.get(), OSSL_PKEY_PARAM_RSA_N);
    const auto e = bnOf(key.get(), OSSL_PKEY_PARAM_RSA_E);
    const auto pssSpki = pssSpkiOf(n.get(), e.get());
    ASSERT_NE(pssSpki, spkiOf(key.get()));

    // RSAPublicKey of a 2048-bit key: 30 82 01 0A | 02 82 01 01 00 <256> | 02 03 01 00 01.
    // One more 00 ahead of the modulus makes its INTEGER non-minimal.
    const auto rsaPublicKey = rsaPublicKeyDer(key.get());
    ASSERT_EQ(rsaPublicKey.size(), 270u);
    ASSERT_EQ((Bytes{rsaPublicKey.begin(), rsaPublicKey.begin() + 9}),
              (Bytes{0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01, 0x00}));
    Bytes padded = rsaPublicKey;
    padded[3] = 0x0B;
    padded[7] = 0x02;
    padded.insert(padded.begin() + 8, 0x00);

    const std::vector<CanonicalPublicKey::Result> same = {
        CanonicalPublicKey::fromSpki(pssSpki),
        CanonicalPublicKey::fromRsaPublicKey(rsaPublicKey),
        CanonicalPublicKey::fromRsaPublicKey(padded),
        CanonicalPublicKey::fromCertificate(selfSigned(key.get())),
    };
    for (std::size_t i = 0; i < same.size(); ++i) {
        ASSERT_TRUE(same[i]) << "encoding " << i;
        EXPECT_EQ(same[i]->id, reference->id) << "encoding " << i;
        EXPECT_EQ(same[i]->spki, reference->spki) << "encoding " << i;
    }
    EXPECT_EQ(reference->id, sha256Of(reference->spki));
    EXPECT_EQ(reference->spki, spkiOf(key.get()));
}

TEST(CanonicalPublicKey, Ed25519SpkiAndCertificateAgree)
{
    const auto key = makeKey("ED25519");
    const auto fromSpki = CanonicalPublicKey::fromSpki(spkiOf(key.get()));
    const auto fromCertificate = CanonicalPublicKey::fromCertificate(selfSigned(key.get()));
    ASSERT_TRUE(fromSpki);
    ASSERT_TRUE(fromCertificate);
    EXPECT_EQ(fromSpki->id, fromCertificate->id);
    EXPECT_EQ(fromSpki->spki, fromCertificate->spki);
    EXPECT_EQ(fromSpki->spki, spkiOf(key.get()));
    EXPECT_EQ(fromSpki->id, sha256Of(fromSpki->spki));
}

TEST(CanonicalPublicKey, DifferentKeysDifferentId)
{
    const auto rsaA = makeRsa();
    const auto rsaB = makeRsa();
    const auto idRsaA = CanonicalPublicKey::fromSpki(spkiOf(rsaA.get()));
    const auto idRsaB = CanonicalPublicKey::fromSpki(spkiOf(rsaB.get()));
    ASSERT_TRUE(idRsaA);
    ASSERT_TRUE(idRsaB);
    EXPECT_NE(idRsaA->id, idRsaB->id);

    const auto ecA = makeEc("P-256");
    const auto ecB = makeEc("P-256");
    const auto idEcA = CanonicalPublicKey::fromSpki(spkiOf(ecA.get()));
    const auto idEcB = CanonicalPublicKey::fromSpki(spkiOf(ecB.get()));
    ASSERT_TRUE(idEcA);
    ASSERT_TRUE(idEcB);
    EXPECT_NE(idEcA->id, idEcB->id);
    EXPECT_NE(idEcA->id, idRsaA->id);

    // 04 || X || (p - Y): the other point with the same X, also on the curve.
    const auto p = bnOf(ecA.get(), OSSL_PKEY_PARAM_EC_P);
    auto mirrored = uncompressedPoint(ecA.get());
    ASSERT_EQ(mirrored.size(), 65u);
    const BnPtr y(BN_bin2bn(mirrored.data() + 33, 32, nullptr));
    const BnPtr otherY(BN_new());
    ASSERT_EQ(BN_sub(otherY.get(), p.get(), y.get()), 1);
    ASSERT_EQ(BN_bn2binpad(otherY.get(), mirrored.data() + 33, 32), 32);
    const auto params = namedCurveOid(ecA.get());
    const auto idMirrored = CanonicalPublicKey::fromEcPoint(mirrored, params);
    ASSERT_TRUE(idMirrored);
    EXPECT_NE(idMirrored->id, idEcA->id);
    // The compressed form of the mirrored point differs only in its first byte.
    auto compressed = compressedPoint(ecA.get());
    compressed[0] ^= 0x01;
    const auto idCompressed = CanonicalPublicKey::fromEcPoint(compressed, params);
    ASSERT_TRUE(idCompressed);
    EXPECT_EQ(idCompressed->id, idMirrored->id);
}

TEST(CanonicalPublicKey, IsNotTheHashOfTheInputBytes)
{
    const auto key = makeEc("P-256");
    const auto explicitSpki = spkiWithExplicitParams(key.get());
    ASSERT_NE(explicitSpki, spkiOf(key.get()));
    const auto parsed = CanonicalPublicKey::fromSpki(explicitSpki);
    ASSERT_TRUE(parsed);
    EXPECT_NE(parsed->id, sha256Of(explicitSpki));
    EXPECT_EQ(parsed->id, sha256Of(spkiOf(key.get())));
}

TEST(CanonicalPublicKey, Malformed)
{
    const auto ec = makeEc("P-256");
    const auto rsa = makeRsa();
    const auto params = namedCurveOid(ec.get());
    const Bytes none;

    expectMalformed(CanonicalPublicKey::fromSpki(none), "empty SPKI");
    expectMalformed(CanonicalPublicKey::fromCertificate(none), "empty certificate");
    expectMalformed(CanonicalPublicKey::fromRsaPublicKey(none), "empty RSAPublicKey");
    expectMalformed(CanonicalPublicKey::fromEcPoint(none, params), "empty point");
    expectMalformed(CanonicalPublicKey::fromEcPoint(uncompressedPoint(ec.get()), none), "empty parameters");

    const std::vector<std::pair<std::string, Bytes>> spkis = {{"EC", spkiOf(ec.get())}, {"RSA", spkiOf(rsa.get())}};
    for (const auto& [name, spki] : spkis) {
        const Bytes truncated(spki.begin(), spki.end() - 1);
        auto trailing = spki;
        trailing.push_back(0x00);
        expectMalformed(CanonicalPublicKey::fromSpki(truncated), name + " SPKI truncated");
        expectMalformed(CanonicalPublicKey::fromSpki(trailing), name + " SPKI with a trailing byte");
    }

    const auto certificate = selfSigned(ec.get());
    auto certificateTrailing = certificate;
    certificateTrailing.push_back(0x00);
    expectMalformed(CanonicalPublicKey::fromCertificate(Bytes(certificate.begin(), certificate.end() - 1)),
                    "certificate truncated");
    expectMalformed(CanonicalPublicKey::fromCertificate(certificateTrailing), "certificate with a trailing byte");
    expectMalformed(CanonicalPublicKey::fromCertificate(spkiOf(ec.get())), "SPKI handed in as a certificate");

    const auto rsaPublicKey = rsaPublicKeyDer(rsa.get());
    auto rsaTrailing = rsaPublicKey;
    rsaTrailing.push_back(0x00);
    expectMalformed(CanonicalPublicKey::fromRsaPublicKey(Bytes(rsaPublicKey.begin(), rsaPublicKey.end() - 1)),
                    "RSAPublicKey truncated");
    expectMalformed(CanonicalPublicKey::fromRsaPublicKey(rsaTrailing), "RSAPublicKey with a trailing byte");

    auto paramsTrailing = params;
    paramsTrailing.push_back(0x00);
    expectMalformed(CanonicalPublicKey::fromEcPoint(uncompressedPoint(ec.get()), paramsTrailing),
                    "parameters with a trailing byte");

    // A changed Y is no longer on the curve, bare or inside a SPKI (whose last bytes are Y).
    auto offCurve = uncompressedPoint(ec.get());
    offCurve.back() ^= 0x01;
    expectMalformed(CanonicalPublicKey::fromEcPoint(offCurve, params), "point off the curve");
    auto offCurveSpki = spkiOf(ec.get());
    offCurveSpki.back() ^= 0x01;
    expectMalformed(CanonicalPublicKey::fromSpki(offCurveSpki), "SPKI with a point off the curve");
}

TEST(CanonicalPublicKey, UnsupportedAlgorithm)
{
    // SubjectPublicKeyInfo { { id-dsa }, BIT STRING { INTEGER 1 } }: what a
    // build without DSA still has to tell apart from a broken key.
    const Bytes dsaSpki = {0x30, 0x11, 0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE,
                           0x38, 0x04, 0x01, 0x03, 0x04, 0x00, 0x02, 0x01, 0x01};

    const EvpPkeyCtxPtr paramCtx(EVP_PKEY_CTX_new_from_name(nullptr, "DSA", nullptr));
    EVP_PKEY* rawParams = nullptr;
    if (paramCtx && EVP_PKEY_paramgen_init(paramCtx.get()) == 1 &&
        EVP_PKEY_CTX_set_dsa_paramgen_bits(paramCtx.get(), 2048) == 1 &&
        EVP_PKEY_paramgen(paramCtx.get(), &rawParams) == 1) {
        const EvpPkeyPtr dsaParams(rawParams);
        const EvpPkeyCtxPtr keyCtx(EVP_PKEY_CTX_new_from_pkey(nullptr, dsaParams.get(), nullptr));
        EVP_PKEY* rawKey = nullptr;
        ASSERT_TRUE(keyCtx);
        ASSERT_EQ(EVP_PKEY_keygen_init(keyCtx.get()), 1);
        ASSERT_EQ(EVP_PKEY_keygen(keyCtx.get(), &rawKey), 1);
        const EvpPkeyPtr dsa(rawKey);
        expectError(CanonicalPublicKey::fromSpki(spkiOf(dsa.get())),
                    CanonicalPublicKey::Error::Kind::UnsupportedAlgorithm, "generated DSA SPKI");
        expectError(CanonicalPublicKey::fromCertificate(selfSigned(dsa.get())),
                    CanonicalPublicKey::Error::Kind::UnsupportedAlgorithm, "certificate over a DSA key");
    }
    expectError(CanonicalPublicKey::fromSpki(dsaSpki), CanonicalPublicKey::Error::Kind::UnsupportedAlgorithm,
                "hand-built DSA SPKI");

    // An algorithm OID nobody knows (1.3.6.1.4.1.55555.1) over an empty key.
    const Bytes unknown = {0x30, 0x10, 0x30, 0x0B, 0x06, 0x09, 0x2B, 0x06, 0x01,
                           0x04, 0x01, 0x83, 0xB2, 0x03, 0x01, 0x03, 0x01, 0x00};
    expectError(CanonicalPublicKey::fromSpki(unknown), CanonicalPublicKey::Error::Kind::UnsupportedAlgorithm,
                "unknown algorithm OID");
}

// A named curve nobody knows is a well-formed key that is not supported, not
// a broken one.
TEST(CanonicalPublicKey, UnknownNamedCurveIsUnsupported)
{
    const auto key = makeEc("P-256");
    // prime256v1 is 1.2.840.10045.3.1.7; ...3.1.127 names nothing.
    const Bytes p256Oid = {0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
    ASSERT_EQ(namedCurveOid(key.get()), p256Oid);
    auto unknownOid = p256Oid;
    unknownOid.back() = 0x7F;

    auto spki = spkiOf(key.get());
    const auto at = std::search(spki.begin(), spki.end(), p256Oid.begin(), p256Oid.end());
    ASSERT_NE(at, spki.end());
    std::copy(unknownOid.begin(), unknownOid.end(), at);
    const auto fromSpki = CanonicalPublicKey::fromSpki(spki);
    expectError(fromSpki, CanonicalPublicKey::Error::Kind::UnsupportedAlgorithm, "SPKI on an unknown named curve");
    EXPECT_EQ(fromSpki.error().userMessage, LibreSCRS::Auth::ErrorKeys::publicKeyUnsupported());

    expectError(CanonicalPublicKey::fromEcPoint(uncompressedPoint(key.get()), unknownOid),
                CanonicalPublicKey::Error::Kind::UnsupportedAlgorithm, "point on an unknown named curve");

    // Still malformed: the unknown curve's OID with a byte after it, and a truncated SPKI.
    auto trailing = unknownOid;
    trailing.push_back(0x00);
    expectMalformed(CanonicalPublicKey::fromEcPoint(uncompressedPoint(key.get()), trailing),
                    "unknown curve OID with a trailing byte");
    spki.pop_back();
    const auto truncated = CanonicalPublicKey::fromSpki(spki);
    expectMalformed(truncated, "truncated SPKI on an unknown named curve");
    EXPECT_EQ(truncated.error().userMessage, LibreSCRS::Auth::ErrorKeys::publicKeyMalformed());
}

TEST(CanonicalPublicKey, InfoMatchesCertificateApi)
{
    const auto ec = makeEc("P-384");
    const auto rsa = makeRsa();
    const auto ed = makeKey("ED25519");
    for (EVP_PKEY* key : {ec.get(), rsa.get(), ed.get()}) {
        const auto der = selfSigned(key);
        const auto canonical = CanonicalPublicKey::fromCertificate(der);
        const auto certificate = ParsedCertificate::fromDer(der);
        ASSERT_TRUE(canonical);
        ASSERT_TRUE(certificate);
        EXPECT_EQ(canonical->info, certificate->publicKey());
        EXPECT_GT(canonical->info.bitLength, 0);
    }
}

// The description is of the canonical key, not of the encoding a certificate
// happens to carry.
TEST(CanonicalPublicKey, InfoIsOfTheCanonicalKey)
{
    {
        // The one place the two descriptions part, on purpose: a key under
        // id-RSASSA-PSS is the rsaEncryption key with the same modulus.
        const auto pss = makeRsa("RSA-PSS");
        const auto der = selfSigned(pss.get());
        const auto canonical = CanonicalPublicKey::fromCertificate(der);
        const auto certificate = ParsedCertificate::fromDer(der);
        ASSERT_TRUE(canonical);
        ASSERT_TRUE(certificate);
        EXPECT_EQ(canonical->info.algorithmOid, ObjectIdentifier(kRsaEncryptionOid));
        EXPECT_NE(certificate->publicKey().algorithmOid, ObjectIdentifier(kRsaEncryptionOid));
        EXPECT_EQ(canonical->info.algorithm, certificate->publicKey().algorithm);
        EXPECT_EQ(canonical->info.bitLength, certificate->publicKey().bitLength);
    }
    {
        // Explicit parameters of a known curve: the canonical key names the
        // curve. OpenSSL recognises the curve in the certificate as well, so
        // here the two descriptions agree.
        const auto ec = makeEc("P-256");
        const auto der = selfSigned(withExplicitParams(ec.get()).get());
        ASSERT_EQ(LibreSCRS::TestSupport::spkiOf(der), spkiWithExplicitParams(ec.get()));
        const auto canonical = CanonicalPublicKey::fromCertificate(der);
        const auto certificate = ParsedCertificate::fromDer(der);
        ASSERT_TRUE(canonical);
        ASSERT_TRUE(certificate);
        EXPECT_EQ(canonical->spki, spkiOf(ec.get()));
        EXPECT_FALSE(canonical->info.curveOid.empty());
        EXPECT_EQ(canonical->info, certificate->publicKey());
    }
}

// A curve nobody names -- the P-256 field and equation with another generator
// -- keeps its explicit parameters, and still has one form: the generator
// uncompressed, whatever form the input wrote it in.
TEST(CanonicalPublicKey, UnnamedCurveKeepsItsExplicitParameters)
{
    using GroupPtr = LibreSCRS::Internal::Crypto::EcGroupPtr;
    using PointPtr = LibreSCRS::Internal::Crypto::EcPublicPointPtr;
    const GroupPtr p256(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    ASSERT_TRUE(p256);
    const BnPtr p(BN_new());
    const BnPtr a(BN_new());
    const BnPtr b(BN_new());
    ASSERT_EQ(EC_GROUP_get_curve(p256.get(), p.get(), a.get(), b.get(), nullptr), 1);
    const GroupPtr unnamed(EC_GROUP_new_curve_GFp(p.get(), a.get(), b.get(), nullptr));
    ASSERT_TRUE(unnamed);
    const EC_POINT* g = EC_GROUP_get0_generator(p256.get());
    // 2G, worked out on P-256 and carried over as bytes: a point belongs to its group.
    const PointPtr doubled(EC_POINT_new(p256.get()));
    const PointPtr twoG(EC_POINT_new(unnamed.get()));
    ASSERT_TRUE(doubled);
    ASSERT_TRUE(twoG);
    ASSERT_EQ(EC_POINT_dbl(p256.get(), doubled.get(), g, nullptr), 1);
    Bytes doubledBytes(65);
    ASSERT_EQ(EC_POINT_point2oct(p256.get(), doubled.get(), POINT_CONVERSION_UNCOMPRESSED, doubledBytes.data(),
                                 doubledBytes.size(), nullptr),
              65u);
    ASSERT_EQ(EC_POINT_oct2point(unnamed.get(), twoG.get(), doubledBytes.data(), doubledBytes.size(), nullptr), 1);
    ASSERT_EQ(EC_GROUP_set_generator(unnamed.get(), twoG.get(), EC_GROUP_get0_order(p256.get()), BN_value_one()), 1);
    EC_GROUP_set_asn1_flag(unnamed.get(), OPENSSL_EC_EXPLICIT_CURVE);

    const auto parametersIn = [&](point_conversion_form_t form) {
        EC_GROUP_set_point_conversion_form(unnamed.get(), form);
        unsigned char* der = nullptr;
        const int length = i2d_ECPKParameters(unnamed.get(), &der);
        return take(der, length, "i2d_ECPKParameters failed");
    };
    const auto pointIn = [&](point_conversion_form_t form) {
        // The public point is the P-256 generator: on the curve, of the full order.
        Bytes out(65);
        out.resize(EC_POINT_point2oct(p256.get(), g, form, out.data(), out.size(), nullptr));
        return out;
    };
    const auto parameters = parametersIn(POINT_CONVERSION_UNCOMPRESSED);
    const auto parametersCompressed = parametersIn(POINT_CONVERSION_COMPRESSED);
    ASSERT_NE(parameters, parametersCompressed);

    const auto reference = CanonicalPublicKey::fromEcPoint(pointIn(POINT_CONVERSION_UNCOMPRESSED), parameters);
    ASSERT_TRUE(reference);
    EXPECT_EQ(reference->id, sha256Of(reference->spki));
    EXPECT_TRUE(reference->info.curveOid.empty());
    EXPECT_EQ(reference->info.bitLength, 256);
    EXPECT_GT(reference->spki.size(), 200u); // the parameters are in there, not an OID

    const std::vector<CanonicalPublicKey::Result> same = {
        CanonicalPublicKey::fromEcPoint(pointIn(POINT_CONVERSION_COMPRESSED), parameters),
        CanonicalPublicKey::fromEcPoint(pointIn(POINT_CONVERSION_UNCOMPRESSED), parametersCompressed),
        CanonicalPublicKey::fromEcPoint(octetString(pointIn(POINT_CONVERSION_COMPRESSED)), parametersCompressed),
        CanonicalPublicKey::fromSpki(reference->spki),
    };
    for (std::size_t i = 0; i < same.size(); ++i) {
        ASSERT_TRUE(same[i]) << "encoding " << i;
        EXPECT_EQ(same[i]->id, reference->id) << "encoding " << i;
        EXPECT_EQ(same[i]->spki, reference->spki) << "encoding " << i;
    }

    // The same point on the curve everybody names is another key.
    const auto named =
        CanonicalPublicKey::fromEcPoint(pointIn(POINT_CONVERSION_UNCOMPRESSED), namedCurveOid(makeEc("P-256").get()));
    ASSERT_TRUE(named);
    EXPECT_NE(named->id, reference->id);
}

TEST(CanonicalPublicKey, EcPointBareAndWrappedAgree)
{
    for (const char* group : {"P-256", "P-384", "P-521"}) { // P-521: the wrapper needs the long length form 81 85
        const auto key = makeEc(group);
        const auto params = namedCurveOid(key.get());
        const auto reference = CanonicalPublicKey::fromSpki(spkiOf(key.get()));
        ASSERT_TRUE(reference) << group;
        for (const auto& point : {uncompressedPoint(key.get()), compressedPoint(key.get())}) {
            const auto bare = CanonicalPublicKey::fromEcPoint(point, params);
            const auto wrapped = CanonicalPublicKey::fromEcPoint(octetString(point), params);
            ASSERT_TRUE(bare) << group;
            ASSERT_TRUE(wrapped) << group; // tag 04 is also the uncompressed prefix: the first byte decides nothing
            EXPECT_EQ(bare->id, reference->id) << group;
            EXPECT_EQ(wrapped->id, reference->id) << group;
        }
    }
    const auto p521 = makeEc("P-521");
    const auto wrapper = octetString(uncompressedPoint(p521.get()));
    EXPECT_EQ((Bytes{wrapper.begin(), wrapper.begin() + 3}), (Bytes{0x04, 0x81, 0x85}));
}

TEST(CanonicalPublicKey, BarePointThatLooksLikeAnOctetStringStaysBare)
{
    // A P-256 point is 65 bytes: 04 || X || Y. With X[0] == 0x3F the first two bytes read "OCTET STRING,
    // length 63" -- which is exactly the rest of the input. Length against the field width decides: bare.
    for (int attempt = 0; attempt < 20000; ++attempt) {
        const auto key = makeEc("P-256");
        const auto point = uncompressedPoint(key.get());
        if (point[1] != 0x3F)
            continue;
        const auto parsed = CanonicalPublicKey::fromEcPoint(point, namedCurveOid(key.get()));
        ASSERT_TRUE(parsed);
        EXPECT_EQ(parsed->id, CanonicalPublicKey::fromSpki(spkiOf(key.get()))->id);
        return;
    }
    FAIL() << "no P-256 key with X[0] == 0x3F in 20000 tries (expected one in 256)";
}

TEST(CanonicalPublicKey, EcPointWrapperMustBeExact)
{
    const auto key = makeEc("P-256");
    const auto params = namedCurveOid(key.get());
    const auto point = uncompressedPoint(key.get());
    const auto compressed = compressedPoint(key.get());
    ASSERT_EQ(point.size(), 65u);
    ASSERT_EQ(compressed.size(), 33u);
    const auto wrapped = octetString(point);
    ASSERT_TRUE(CanonicalPublicKey::fromEcPoint(wrapped, params));

    auto lengthShort = wrapped;
    lengthShort[1] -= 1;
    expectMalformed(CanonicalPublicKey::fromEcPoint(lengthShort, params), "length one less than the rest");

    auto lengthLong = wrapped;
    lengthLong[1] += 1;
    expectMalformed(CanonicalPublicKey::fromEcPoint(lengthLong, params), "length one more than the rest");

    auto trailing = wrapped;
    trailing.push_back(0x00);
    expectMalformed(CanonicalPublicKey::fromEcPoint(trailing, params), "byte after the wrapper");

    Bytes nonMinimal = {0x04, 0x81, 0x41};
    nonMinimal.insert(nonMinimal.end(), point.begin(), point.end());
    expectMalformed(CanonicalPublicKey::fromEcPoint(nonMinimal, params), "non-minimal length 81 41");

    Bytes twoByteLength = {0x04, 0x82, 0x00, 0x41};
    twoByteLength.insert(twoByteLength.end(), point.begin(), point.end());
    expectMalformed(CanonicalPublicKey::fromEcPoint(twoByteLength, params), "non-minimal length 82 00 41");

    Bytes indefinite = {0x04, 0x80};
    indefinite.insert(indefinite.end(), point.begin(), point.end());
    indefinite.insert(indefinite.end(), {0x00, 0x00});
    expectMalformed(CanonicalPublicKey::fromEcPoint(indefinite, params), "indefinite length");

    expectMalformed(CanonicalPublicKey::fromEcPoint(octetString(wrapped), params), "wrapper around a wrapper");

    const Bytes sixtyFour(point.begin() + 1, point.end());
    expectMalformed(CanonicalPublicKey::fromEcPoint(octetString(sixtyFour), params), "wrapper around 64 bytes");
    expectMalformed(CanonicalPublicKey::fromEcPoint(sixtyFour, params), "bare 64 bytes");

    // 1 + 2n bytes say "uncompressed"; the first byte says "compressed".
    auto wrongPrefix = point;
    wrongPrefix[0] = 0x02;
    expectMalformed(CanonicalPublicKey::fromEcPoint(wrongPrefix, params), "1 + 2n bytes starting with 02");
    // 1 + n bytes say "compressed"; the first byte says "uncompressed".
    auto wrongCompressedPrefix = compressed;
    wrongCompressedPrefix[0] = 0x04;
    expectMalformed(CanonicalPublicKey::fromEcPoint(wrongCompressedPrefix, params), "1 + n bytes starting with 04");
    // The hybrid forms 06 / 07 are not offered.
    auto hybrid = point;
    hybrid[0] = static_cast<std::uint8_t>(0x06 | (point.back() & 0x01));
    expectMalformed(CanonicalPublicKey::fromEcPoint(hybrid, params), "hybrid point");
}

TEST(CanonicalPublicKey, KeyDataComparesMemberWise)
{
    static_assert(noexcept(KeyData{} == KeyData{}));
    KeyData a;
    KeyData b;
    EXPECT_EQ(a, b);
    EXPECT_EQ(a.protection, KeyProtection::Unknown);
    EXPECT_FALSE(a.pin.has_value());
    EXPECT_FALSE(a.canSign || a.canDecipher || a.canDerive || a.canSignPss);
    b.cardId = {0x01};
    EXPECT_NE(a, b);
}
