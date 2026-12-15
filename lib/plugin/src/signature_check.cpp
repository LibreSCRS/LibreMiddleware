// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief @ref LibreSCRS::Plugin::signatureVerifies: one judge for every
///        signature a card returns, whichever plugin asked for it.

#include <LibreSCRS/Plugin/SignatureCheck.h>

#include "sign_mechanism_rules.h"

#include <LibreSCRS_internal/Crypto/DigestInfo.h>
#include <LibreSCRS_internal/Crypto/EcdsaSig.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <climits>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace LibreSCRS::Plugin {

namespace {

using LibreSCRS::Internal::Crypto::DigestInfoHash;
using LibreSCRS::Internal::Crypto::EvpPkeyCtxPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;

using Bytes = std::span<const std::uint8_t>;

/// A signature that does not verify is an answer, not an error: what OpenSSL
/// queues while reaching it is dropped, and the caller's own queue is kept.
struct ErrorQueueMark
{
    ErrorQueueMark()
    {
        ERR_set_mark();
    }
    ErrorQueueMark(const ErrorQueueMark&) = delete;
    ErrorQueueMark& operator=(const ErrorQueueMark&) = delete;
    ~ErrorQueueMark()
    {
        ERR_pop_to_mark();
    }
};

const EVP_MD* messageDigest(DigestInfoHash hash)
{
    switch (hash) {
    case DigestInfoHash::Sha1:
        return EVP_sha1();
    case DigestInfoHash::Sha256:
        return EVP_sha256();
    case DigestInfoHash::Sha384:
        return EVP_sha384();
    case DigestInfoHash::Sha512:
        return EVP_sha512();
    }
    return nullptr;
}

/// PKCS#1 v1.5 with no hash named: the block the signature opens to must be
/// @p digestInfo, byte for byte.
bool rsaPkcs1Verifies(EVP_PKEY* key, Bytes digestInfo, Bytes signature)
{
    if (digestInfo.empty())
        return false;
    const EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr));
    return ctx && EVP_PKEY_verify_init(ctx.get()) == 1 &&
           EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PADDING) == 1 &&
           EVP_PKEY_verify(ctx.get(), signature.data(), signature.size(), digestInfo.data(), digestInfo.size()) == 1;
}

/// RSASSA-PSS over @p digest of @p hash: MGF1 over the same hash, and a salt
/// exactly as long as the digest -- not whatever length the signature carries.
bool rsaPssVerifies(EVP_PKEY* key, DigestInfoHash hash, Bytes digest, Bytes signature)
{
    const EVP_MD* md = messageDigest(hash);
    if (md == nullptr)
        return false;
    const EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr));
    return ctx && EVP_PKEY_verify_init(ctx.get()) == 1 &&
           EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_PSS_PADDING) == 1 &&
           EVP_PKEY_CTX_set_signature_md(ctx.get(), md) == 1 && EVP_PKEY_CTX_set_rsa_mgf1_md(ctx.get(), md) == 1 &&
           EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx.get(), RSA_PSS_SALTLEN_DIGEST) == 1 &&
           EVP_PKEY_verify(ctx.get(), signature.data(), signature.size(), digest.data(), digest.size()) == 1;
}

/// ECDSA over @p hash with the raw signature @p rawRs.
bool ecdsaVerifies(EVP_PKEY* key, Bytes hash, Bytes rawRs)
{
    if (rawRs.size() % 2 != 0 || rawRs.size() / 2 > static_cast<std::size_t>(INT_MAX))
        return false;
    const int half = static_cast<int>(rawRs.size() / 2);
    // Leading zeros do not change r or s, so a signature at another width
    // would verify all the same; the halves must be the curve's width.
    if (half != (EVP_PKEY_get_bits(key) + 7) / 8)
        return false;
    const std::vector<std::uint8_t> der = LibreSCRS::Internal::Crypto::ecdsaRawToDer(rawRs);
    if (der.empty())
        return false;
    const EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr));
    // OpenSSL takes a hash longer than the group order by its leftmost bits.
    return ctx && EVP_PKEY_verify_init(ctx.get()) == 1 &&
           EVP_PKEY_verify(ctx.get(), der.data(), der.size(), hash.data(), hash.size()) == 1;
}

} // namespace

bool signatureVerifies(std::span<const std::uint8_t> publicKeySpki, SignMechanism mechanism,
                       std::span<const std::uint8_t> data, std::span<const std::uint8_t> signature)
{
    if (publicKeySpki.empty() || publicKeySpki.size() > static_cast<std::size_t>(LONG_MAX) || signature.empty())
        return false;
    const ErrorQueueMark mark;
    const unsigned char* p = publicKeySpki.data();
    const EvpPkeyPtr key(d2i_PUBKEY(nullptr, &p, static_cast<long>(publicKeySpki.size())));
    // The whole input is the key: bytes left over are not a key OpenSSL read.
    if (!key || p != publicKeySpki.data() + publicKeySpki.size())
        return false;
    const int family = EVP_PKEY_get_base_id(key.get());

    if (Internal::isEcdsaMechanism(mechanism))
        return family == EVP_PKEY_EC && Internal::isEcdsaDigestLength(data.size()) &&
               ecdsaVerifies(key.get(), data, signature);

    // Every other known mechanism is RSA's; an RSA mechanism under another
    // key is refused here, an unknown mechanism at the end.
    if (family != EVP_PKEY_RSA)
        return false;
    // A signature is exactly as long as the modulus (RFC 8017 8.1.2 and 8.2.2,
    // step 1); OpenSSL would take a shorter one as the same number.
    const int modulusBytes = EVP_PKEY_get_size(key.get());
    if (modulusBytes <= 0 || signature.size() != static_cast<std::size_t>(modulusBytes))
        return false;
    if (const auto pssHash = Internal::rsaPssHash(mechanism)) {
        const auto digestLength = Internal::rsaPssDigestLength(mechanism);
        return digestLength && data.size() == *digestLength && rsaPssVerifies(key.get(), *pssHash, data, signature);
    }
    if (const auto messageHash = Internal::rsaMessageHash(mechanism)) {
        // Empty when OpenSSL could not hash: nothing to compare against.
        const std::vector<std::uint8_t> digestInfo = LibreSCRS::Internal::Crypto::digestInfoOf(*messageHash, data);
        return rsaPkcs1Verifies(key.get(), digestInfo, signature);
    }
    if (mechanism == SignMechanism::RSA_PKCS)
        return rsaPkcs1Verifies(key.get(), data, signature);
    return false;
}

} // namespace LibreSCRS::Plugin
