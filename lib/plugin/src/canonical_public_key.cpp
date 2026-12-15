// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief @ref LibreSCRS::Plugin::CanonicalPublicKey: every factory decodes
///        its input into an open key, and one path encodes that key again.

#include <LibreSCRS/Plugin/KeyData.h>

#include <LibreSCRS/Auth/ErrorKeys.h>

#include <LibreSCRS_internal/Certificate/PublicKeyDescription.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace LibreSCRS::Plugin {

namespace {

using Internal::Crypto::BnPtr;
using Internal::Crypto::EcGroupPtr;
using Internal::Crypto::EcPublicPointPtr;
using Internal::Crypto::EvpPkeyCtxPtr;
using Internal::Crypto::EvpPkeyPtr;
using Internal::Crypto::OsslParamBuilderPtr;
using Internal::Crypto::OsslParamPtr;
using Internal::Crypto::X509Ptr;
using Internal::Crypto::X509PubkeyPtr;

using Bytes = std::span<const std::uint8_t>;
using Result = CanonicalPublicKey::Result;
using Kind = CanonicalPublicKey::Error::Kind;

/// Keeps the thread's OpenSSL error queue to the factory's own call: empty on
/// the way in, so a failure's detail never quotes an error somebody else
/// left, and empty on the way out, so a refused key does not show up later as
/// somebody else's error.
struct ErrorQueueGuard
{
    ErrorQueueGuard()
    {
        ERR_clear_error();
    }
    ErrorQueueGuard(const ErrorQueueGuard&) = delete;
    ErrorQueueGuard& operator=(const ErrorQueueGuard&) = delete;
    ~ErrorQueueGuard()
    {
        ERR_clear_error();
    }
};

/// The failure of @p factory. The detail is the factory, @p why and OpenSSL's
/// static reason text -- never the error data, which may quote the input.
Result failure(Kind kind, const char* factory, const char* why)
{
    std::string detail = std::string(factory) + ": " + why;
    if (const char* reason = ERR_reason_error_string(ERR_peek_last_error())) {
        detail += " (";
        detail += reason;
        detail += ")";
    }
    return std::unexpected(CanonicalPublicKey::Error{
        kind, kind == Kind::Malformed ? Auth::ErrorKeys::publicKeyMalformed() : Auth::ErrorKeys::publicKeyUnsupported(),
        std::move(detail)});
}

/// Whether a decoder that stopped at @p cursor read @p input to its last byte.
bool consumedAll(const unsigned char* cursor, Bytes input) noexcept
{
    return cursor == input.data() + input.size();
}

/// The SubjectPublicKeyInfo of @p key as OpenSSL writes it, with its digest
/// and description. @p key is already in the canonical form.
Result encoded(EVP_PKEY* key, const char* factory)
{
    unsigned char* der = nullptr;
    const int length = i2d_PUBKEY(key, &der);
    if (length <= 0 || der == nullptr)
        return failure(Kind::Malformed, factory, "the key does not encode");
    const std::unique_ptr<unsigned char, void (*)(unsigned char*)> owner(der,
                                                                         [](unsigned char* p) { OPENSSL_free(p); });

    CanonicalPublicKey out;
    out.spki.assign(der, der + length);
    unsigned int digestLength = 0;
    if (EVP_Digest(out.spki.data(), out.spki.size(), out.id.bytes.data(), &digestLength, EVP_sha256(), nullptr) != 1 ||
        digestLength != out.id.bytes.size())
        return failure(Kind::Malformed, factory, "SHA-256 failed");
    auto info = Certificate::detail::publicKeyInfoFromSpki(out.spki);
    if (!info)
        return failure(Kind::Malformed, factory, "the canonical encoding does not read back");
    out.info = std::move(*info);
    return out;
}

/// A new public key of @p type from @p params.
EvpPkeyPtr keyFromData(const char* type, OSSL_PARAM* params)
{
    const EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr));
    EVP_PKEY* key = nullptr;
    if (!ctx || params == nullptr || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_PUBLIC_KEY, params) != 1)
        return nullptr;
    return EvpPkeyPtr(key);
}

/// rsaEncryption over { n, e } and nothing else: the PSS restrictions a key
/// may carry are not part of which key it is.
Result canonicalRsa(EVP_PKEY* key, const char* factory)
{
    BIGNUM* rawN = nullptr;
    BIGNUM* rawE = nullptr;
    const bool haveN = EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &rawN) == 1;
    const BnPtr n(rawN);
    const bool haveE = EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &rawE) == 1;
    const BnPtr e(rawE);
    if (!haveN || !haveE || BN_is_zero(n.get()) || BN_is_negative(n.get()) || BN_is_zero(e.get()) ||
        BN_is_negative(e.get()))
        return failure(Kind::Malformed, factory, "no RSA modulus and exponent");

    const OsslParamBuilderPtr builder(OSSL_PARAM_BLD_new());
    if (!builder || OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_N, n.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_RSA_E, e.get()) != 1)
        return failure(Kind::Malformed, factory, "RSA parameters do not build");
    const OsslParamPtr params(OSSL_PARAM_BLD_to_param(builder.get()));
    const auto plain = keyFromData("RSA", params.get());
    if (!plain)
        return failure(Kind::Malformed, factory, "RSA key does not build");
    return encoded(plain.get(), factory);
}

/// A public EC key on @p group at @p point (any point form OpenSSL reads),
/// written the canonical way: by the name of the curve when @p group is a
/// known one -- whether it arrived named or as explicit parameters --
/// otherwise by the same explicit parameters, without the optional seed and
/// with an uncompressed generator. Null when the point is not on the curve,
/// and when the curve could not be looked up: taking the explicit form then
/// would give a known curve a second identity.
EvpPkeyPtr ecKeyOn(const EC_GROUP* group, Bytes point)
{
    int nid = EC_GROUP_get_curve_name(group);
    if (nid == NID_undef)
        nid = EC_GROUP_check_named_curve(group, 0, nullptr);
    if (nid < NID_undef)
        return nullptr;

    const OsslParamBuilderPtr builder(OSSL_PARAM_BLD_new());
    if (!builder ||
        OSSL_PARAM_BLD_push_octet_string(builder.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) != 1)
        return nullptr;
    if (nid > NID_undef) {
        const char* name = OBJ_nid2sn(nid);
        if (name == nullptr || OSSL_PARAM_BLD_push_utf8_string(builder.get(), OSSL_PKEY_PARAM_GROUP_NAME, name, 0) != 1)
            return nullptr;
        const OsslParamPtr params(OSSL_PARAM_BLD_to_param(builder.get()));
        return keyFromData("EC", params.get());
    }

    const EcGroupPtr plain(EC_GROUP_dup(group));
    if (!plain)
        return nullptr;
    (void)EC_GROUP_set_seed(plain.get(), nullptr, 0);
    EC_GROUP_set_point_conversion_form(plain.get(), POINT_CONVERSION_UNCOMPRESSED);
    EC_GROUP_set_asn1_flag(plain.get(), OPENSSL_EC_EXPLICIT_CURVE);
    const OsslParamPtr groupParams(EC_GROUP_to_params(plain.get(), nullptr, nullptr, nullptr));
    if (!groupParams || OSSL_PARAM_BLD_push_utf8_string(builder.get(), OSSL_PKEY_PARAM_EC_ENCODING,
                                                        OSSL_PKEY_EC_ENCODING_EXPLICIT, 0) != 1)
        return nullptr;
    const OsslParamPtr keyParams(OSSL_PARAM_BLD_to_param(builder.get()));
    if (!keyParams)
        return nullptr;
    const OsslParamPtr params(OSSL_PARAM_merge(groupParams.get(), keyParams.get()));
    return keyFromData("EC", params.get());
}

/// The curve by name or by the same explicit parameters, the point uncompressed.
Result canonicalEc(EVP_PKEY* key, const char* factory)
{
    OSSL_PARAM* rawParams = nullptr;
    if (EVP_PKEY_todata(key, EVP_PKEY_PUBLIC_KEY, &rawParams) != 1)
        return failure(Kind::Malformed, factory, "the EC key gives no parameters");
    const OsslParamPtr params(rawParams);
    const EcGroupPtr group(EC_GROUP_new_from_params(params.get(), nullptr, nullptr));
    const OSSL_PARAM* publicKey = OSSL_PARAM_locate_const(params.get(), OSSL_PKEY_PARAM_PUB_KEY);
    const void* pointData = nullptr;
    std::size_t pointLength = 0;
    if (!group || publicKey == nullptr || OSSL_PARAM_get_octet_string_ptr(publicKey, &pointData, &pointLength) != 1 ||
        pointData == nullptr || pointLength == 0)
        return failure(Kind::Malformed, factory, "the EC key gives no curve and point");

    // Whatever form the key keeps its point in, the canonical one is uncompressed.
    const EcPublicPointPtr point(EC_POINT_new(group.get()));
    if (!point || EC_POINT_oct2point(group.get(), point.get(), static_cast<const unsigned char*>(pointData),
                                     pointLength, nullptr) != 1)
        return failure(Kind::Malformed, factory, "the point is not on the curve");
    const std::size_t length =
        EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_UNCOMPRESSED, nullptr, 0, nullptr);
    std::vector<std::uint8_t> uncompressed(length);
    if (length == 0 || EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_UNCOMPRESSED, uncompressed.data(),
                                          uncompressed.size(), nullptr) != length)
        return failure(Kind::Malformed, factory, "the point does not encode");

    const auto plain = ecKeyOn(group.get(), uncompressed);
    if (!plain)
        return failure(Kind::Malformed, factory, "EC key does not build");
    const EvpPkeyCtxPtr check(EVP_PKEY_CTX_new_from_pkey(nullptr, plain.get(), nullptr));
    if (!check || EVP_PKEY_public_check(check.get()) != 1)
        return failure(Kind::Malformed, factory, "the public key fails its check");
    return encoded(plain.get(), factory);
}

/// The one way out: the canonical key for the open key @p key.
Result canonical(EVP_PKEY* key, const char* factory)
{
    switch (EVP_PKEY_get_base_id(key)) {
    case EVP_PKEY_RSA:
    case EVP_PKEY_RSA_PSS:
        return canonicalRsa(key, factory);
    case EVP_PKEY_EC:
        return canonicalEc(key, factory);
    case EVP_PKEY_ED25519:
    case EVP_PKEY_ED448:
    case EVP_PKEY_X25519:
    case EVP_PKEY_X448:
        return encoded(key, factory); // RFC 8410 has the one form
    default:
        return failure(Kind::UnsupportedAlgorithm, factory, "no canonical form for this algorithm");
    }
}

/// Whether a key under the algorithm @p nid has a canonical form here.
bool hasCanonicalForm(int nid) noexcept
{
    switch (nid) {
    case EVP_PKEY_RSA:
    case EVP_PKEY_RSA_PSS:
    case EVP_PKEY_EC:
    case EVP_PKEY_ED25519:
    case EVP_PKEY_ED448:
    case EVP_PKEY_X25519:
    case EVP_PKEY_X448:
        return true;
    default:
        return false;
    }
}

/// Whether @p curve names no curve OpenSSL has: well-formed, and not supported.
bool isUnknownCurve(const ASN1_OBJECT* curve)
{
    const int nid = OBJ_obj2nid(curve);
    if (nid == NID_undef)
        return true;
    const EcGroupPtr group(EC_GROUP_new_by_curve_name(nid));
    return !group;
}

/// From a decoded SubjectPublicKeyInfo. A key OpenSSL cannot open is malformed
/// when its algorithm is one handled here, and unsupported otherwise -- as is
/// an EC key on a named curve OpenSSL does not have.
Result fromPublicKeyInfo(X509_PUBKEY* publicKeyInfo, const char* factory)
{
    if (EVP_PKEY* key = X509_PUBKEY_get0(publicKeyInfo))
        return canonical(key, factory);
    ASN1_OBJECT* algorithm = nullptr;
    X509_ALGOR* identifier = nullptr;
    if (X509_PUBKEY_get0_param(&algorithm, nullptr, nullptr, &identifier, publicKeyInfo) == 1 && algorithm != nullptr) {
        const int nid = OBJ_obj2nid(algorithm);
        if (!hasCanonicalForm(nid))
            return failure(Kind::UnsupportedAlgorithm, factory, "no canonical form for this algorithm");
        int parameterType = V_ASN1_UNDEF;
        const void* parameter = nullptr;
        X509_ALGOR_get0(nullptr, &parameterType, &parameter, identifier);
        if (nid == EVP_PKEY_EC && parameterType == V_ASN1_OBJECT && parameter != nullptr &&
            isUnknownCurve(static_cast<const ASN1_OBJECT*>(parameter)))
            return failure(Kind::UnsupportedAlgorithm, factory, "the named curve is not supported");
    }
    return failure(Kind::Malformed, factory, "the public key does not decode");
}

/// Rule 1: a bare point is told by its length against the field width
/// @p fieldBytes together with its first byte, never by the first byte alone.
bool isBarePoint(Bytes input, std::size_t fieldBytes) noexcept
{
    if (input.size() == 1 + 2 * fieldBytes)
        return input[0] == 0x04;
    if (input.size() == 1 + fieldBytes)
        return input[0] == 0x02 || input[0] == 0x03;
    return false;
}

/// Rule 2: the content of @p input when it is exactly one DER OCTET STRING --
/// tag 04, a definite length in its minimal form, covering the rest of the
/// input to the byte. Written by hand: d2i_ASN1_OCTET_STRING also takes
/// lengths that are not minimal.
std::optional<Bytes> octetStringContent(Bytes input) noexcept
{
    if (input.size() < 2 || input[0] != 0x04)
        return std::nullopt;
    std::size_t header = 2;
    std::size_t length = input[1];
    if (input[1] == 0x81) {
        if (input.size() < 3 || input[2] < 0x80)
            return std::nullopt;
        header = 3;
        length = input[2];
    } else if (input[1] == 0x82) {
        if (input.size() < 4 || input[2] == 0x00)
            return std::nullopt;
        header = 4;
        length = (static_cast<std::size_t>(input[2]) << 8) | input[3];
    } else if (input[1] >= 0x80) {
        return std::nullopt; // indefinite, or longer than any point
    }
    if (length != input.size() - header)
        return std::nullopt;
    return input.subspan(header);
}

} // namespace

CanonicalPublicKey::Error::Error(Kind k, LocalizedText msg, std::optional<std::string> diag) noexcept
    : kind(k), userMessage(std::move(msg)), diagnosticDetail(std::move(diag))
{}

CanonicalPublicKey::Result CanonicalPublicKey::fromSpki(std::span<const std::uint8_t> spkiDer)
{
    static constexpr const char* kFactory = "fromSpki";
    const ErrorQueueGuard guard;
    if (spkiDer.empty())
        return failure(Kind::Malformed, kFactory, "empty input");
    const unsigned char* cursor = spkiDer.data();
    const X509PubkeyPtr publicKeyInfo(d2i_X509_PUBKEY(nullptr, &cursor, static_cast<long>(spkiDer.size())));
    if (!publicKeyInfo)
        return failure(Kind::Malformed, kFactory, "not a SubjectPublicKeyInfo");
    if (!consumedAll(cursor, spkiDer))
        return failure(Kind::Malformed, kFactory, "bytes after the SubjectPublicKeyInfo");
    return fromPublicKeyInfo(publicKeyInfo.get(), kFactory);
}

CanonicalPublicKey::Result CanonicalPublicKey::fromCertificate(std::span<const std::uint8_t> certificateDer)
{
    static constexpr const char* kFactory = "fromCertificate";
    const ErrorQueueGuard guard;
    if (certificateDer.empty())
        return failure(Kind::Malformed, kFactory, "empty input");
    const unsigned char* cursor = certificateDer.data();
    const X509Ptr certificate(d2i_X509(nullptr, &cursor, static_cast<long>(certificateDer.size())));
    if (!certificate)
        return failure(Kind::Malformed, kFactory, "not a certificate");
    if (!consumedAll(cursor, certificateDer))
        return failure(Kind::Malformed, kFactory, "bytes after the certificate");
    X509_PUBKEY* publicKeyInfo = X509_get_X509_PUBKEY(certificate.get());
    if (publicKeyInfo == nullptr)
        return failure(Kind::Malformed, kFactory, "the certificate has no public key");
    return fromPublicKeyInfo(publicKeyInfo, kFactory);
}

CanonicalPublicKey::Result CanonicalPublicKey::fromRsaPublicKey(std::span<const std::uint8_t> rsaPublicKeyDer)
{
    static constexpr const char* kFactory = "fromRsaPublicKey";
    const ErrorQueueGuard guard;
    if (rsaPublicKeyDer.empty())
        return failure(Kind::Malformed, kFactory, "empty input");
    const unsigned char* cursor = rsaPublicKeyDer.data();
    const EvpPkeyPtr key(d2i_PublicKey(EVP_PKEY_RSA, nullptr, &cursor, static_cast<long>(rsaPublicKeyDer.size())));
    if (!key)
        return failure(Kind::Malformed, kFactory, "not an RSAPublicKey");
    if (!consumedAll(cursor, rsaPublicKeyDer))
        return failure(Kind::Malformed, kFactory, "bytes after the RSAPublicKey");
    return canonical(key.get(), kFactory);
}

CanonicalPublicKey::Result CanonicalPublicKey::fromEcPoint(std::span<const std::uint8_t> point,
                                                           std::span<const std::uint8_t> ecParametersDer)
{
    static constexpr const char* kFactory = "fromEcPoint";
    const ErrorQueueGuard guard;
    if (point.empty() || ecParametersDer.empty())
        return failure(Kind::Malformed, kFactory, "empty input");

    // The parameters first: the field width is what tells the two point shapes apart.
    const unsigned char* cursor = ecParametersDer.data();
    const EcGroupPtr group(d2i_ECPKParameters(nullptr, &cursor, static_cast<long>(ecParametersDer.size())));
    if (!group) {
        // One whole OID naming a curve OpenSSL does not have is well-formed.
        const unsigned char* oidCursor = ecParametersDer.data();
        const Internal::Crypto::Asn1ObjectPtr curve(
            d2i_ASN1_OBJECT(nullptr, &oidCursor, static_cast<long>(ecParametersDer.size())));
        if (curve && consumedAll(oidCursor, ecParametersDer) && isUnknownCurve(curve.get()))
            return failure(Kind::UnsupportedAlgorithm, kFactory, "the named curve is not supported");
        return failure(Kind::Malformed, kFactory, "not ECParameters");
    }
    if (!consumedAll(cursor, ecParametersDer))
        return failure(Kind::Malformed, kFactory, "bytes after the ECParameters");
    const int fieldBits = EC_GROUP_get_degree(group.get());
    if (fieldBits <= 0)
        return failure(Kind::Malformed, kFactory, "the curve has no field width");
    const std::size_t fieldBytes = (static_cast<std::size_t>(fieldBits) + 7) / 8;

    Bytes bare = point;
    if (!isBarePoint(bare, fieldBytes)) {
        const auto content = octetStringContent(point);
        if (!content || !isBarePoint(*content, fieldBytes))
            return failure(Kind::Malformed, kFactory, "neither a bare point nor one OCTET STRING around it");
        bare = *content;
    }

    const auto key = ecKeyOn(group.get(), bare);
    if (!key)
        return failure(Kind::Malformed, kFactory, "the point is not on the curve");
    return canonical(key.get(), kFactory);
}

} // namespace LibreSCRS::Plugin
