// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware (card plugins)."
#endif

#pragma once

#include <LibreSCRS/Certificate/ParsedCertificate.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS_internal/Crypto/DigestInfo.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace LibreSCRS::Plugin::Internal {

/// The three ECDSA mechanisms: their input is the caller's hash.
[[nodiscard]] constexpr bool isEcdsaMechanism(SignMechanism mechanism) noexcept
{
    return mechanism == SignMechanism::ECDSA_SHA256 || mechanism == SignMechanism::ECDSA_SHA384 ||
           mechanism == SignMechanism::ECDSA_SHA512;
}

/// An ECDSA mechanism's input length: a SHA-256, -384 or -512 hash. Anything
/// else is not a hash and must not reach the card -- under PACE secure
/// messaging a card's plain refusal of a malformed input ends the session.
[[nodiscard]] constexpr bool isEcdsaDigestLength(std::size_t length) noexcept
{
    return length == 32 || length == 48 || length == 64;
}

/// The hash an RSA PKCS#1 v1.5 mechanism over a raw message names, or none for
/// a mechanism whose input is not a raw message. The PKCS#11 module answers
/// CKM_SHA{1,256,384,512}_RSA_PKCS with the DigestInfo over that hash and the
/// raw message both, and so do the plugins.
[[nodiscard]] constexpr std::optional<LibreSCRS::Internal::Crypto::DigestInfoHash>
rsaMessageHash(SignMechanism mechanism) noexcept
{
    using LibreSCRS::Internal::Crypto::DigestInfoHash;
    switch (mechanism) {
    case SignMechanism::RSA_SHA1:
        return DigestInfoHash::Sha1;
    case SignMechanism::RSA_SHA256:
        return DigestInfoHash::Sha256;
    case SignMechanism::RSA_SHA384:
        return DigestInfoHash::Sha384;
    case SignMechanism::RSA_SHA512:
        return DigestInfoHash::Sha512;
    case SignMechanism::RSA_PKCS:
    case SignMechanism::ECDSA_SHA256:
    case SignMechanism::ECDSA_SHA384:
    case SignMechanism::ECDSA_SHA512:
    case SignMechanism::RSA_PSS_SHA256:
    case SignMechanism::RSA_PSS_SHA384:
    case SignMechanism::RSA_PSS_SHA512:
        return std::nullopt;
    }
    return std::nullopt;
}

/// The hash an RSASSA-PSS mechanism names, or none for any other mechanism.
/// The caller's digest, MGF1 and the salt length are all that hash's.
[[nodiscard]] constexpr std::optional<LibreSCRS::Internal::Crypto::DigestInfoHash>
rsaPssHash(SignMechanism mechanism) noexcept
{
    using LibreSCRS::Internal::Crypto::DigestInfoHash;
    switch (mechanism) {
    case SignMechanism::RSA_PSS_SHA256:
        return DigestInfoHash::Sha256;
    case SignMechanism::RSA_PSS_SHA384:
        return DigestInfoHash::Sha384;
    case SignMechanism::RSA_PSS_SHA512:
        return DigestInfoHash::Sha512;
    case SignMechanism::RSA_PKCS:
    case SignMechanism::ECDSA_SHA256:
    case SignMechanism::ECDSA_SHA384:
    case SignMechanism::ECDSA_SHA512:
    case SignMechanism::RSA_SHA256:
    case SignMechanism::RSA_SHA1:
    case SignMechanism::RSA_SHA384:
    case SignMechanism::RSA_SHA512:
        return std::nullopt;
    }
    return std::nullopt;
}

/// An RSASSA-PSS mechanism's input length, the digest of the hash it names
/// (rsaPssHash, the one place a mechanism is paired with its hash); none for
/// any other mechanism. An input of another length is not that digest and
/// must not reach the card.
[[nodiscard]] constexpr std::optional<std::size_t> rsaPssDigestLength(SignMechanism mechanism) noexcept
{
    using LibreSCRS::Internal::Crypto::DigestInfoHash;
    const auto hash = rsaPssHash(mechanism);
    if (!hash)
        return std::nullopt;
    switch (*hash) {
    case DigestInfoHash::Sha256:
        return 32;
    case DigestInfoHash::Sha384:
        return 48;
    case DigestInfoHash::Sha512:
        return 64;
    case DigestInfoHash::Sha1:
        return std::nullopt; // no RSASSA-PSS mechanism here names SHA-1
    }
    return std::nullopt;
}

static_assert(isEcdsaDigestLength(32) && isEcdsaDigestLength(48) && isEcdsaDigestLength(64));
static_assert(!isEcdsaDigestLength(20) && !isEcdsaDigestLength(51) && !isEcdsaDigestLength(0));
static_assert(isEcdsaMechanism(SignMechanism::ECDSA_SHA384) && !isEcdsaMechanism(SignMechanism::RSA_SHA256) &&
              !isEcdsaMechanism(SignMechanism::RSA_PKCS));
static_assert(rsaMessageHash(SignMechanism::RSA_SHA384) == LibreSCRS::Internal::Crypto::DigestInfoHash::Sha384 &&
              !rsaMessageHash(SignMechanism::RSA_PKCS) && !rsaMessageHash(SignMechanism::ECDSA_SHA256));
// The mechanism travels as one byte, and the RSA mechanisms over a raw message
// were appended after RSA_SHA256: an enumerator inserted before them would
// renumber what an older plugin already receives.
static_assert(sizeof(SignMechanism) == 1);
static_assert(static_cast<int>(SignMechanism::RSA_SHA256) == 4 && static_cast<int>(SignMechanism::RSA_SHA1) == 5 &&
              static_cast<int>(SignMechanism::RSA_SHA384) == 6 && static_cast<int>(SignMechanism::RSA_SHA512) == 7);
// The RSASSA-PSS mechanisms were appended after RSA_SHA512, for the same
// reason. Their input is the caller's digest, so they name no raw-message
// hash and are no ECDSA mechanism: neither path may pick them up.
static_assert(static_cast<int>(SignMechanism::RSA_PSS_SHA256) == 8 &&
              static_cast<int>(SignMechanism::RSA_PSS_SHA384) == 9 &&
              static_cast<int>(SignMechanism::RSA_PSS_SHA512) == 10);
static_assert(rsaPssHash(SignMechanism::RSA_PSS_SHA256) == LibreSCRS::Internal::Crypto::DigestInfoHash::Sha256 &&
              rsaPssHash(SignMechanism::RSA_PSS_SHA384) == LibreSCRS::Internal::Crypto::DigestInfoHash::Sha384 &&
              rsaPssHash(SignMechanism::RSA_PSS_SHA512) == LibreSCRS::Internal::Crypto::DigestInfoHash::Sha512);
static_assert(!rsaPssHash(SignMechanism::RSA_PKCS) && !rsaPssHash(SignMechanism::RSA_SHA256) &&
              !rsaPssHash(SignMechanism::ECDSA_SHA256) && !rsaPssHash(static_cast<SignMechanism>(0x7F)));
static_assert(rsaPssDigestLength(SignMechanism::RSA_PSS_SHA256) == 32 &&
              rsaPssDigestLength(SignMechanism::RSA_PSS_SHA384) == 48 &&
              rsaPssDigestLength(SignMechanism::RSA_PSS_SHA512) == 64 &&
              !rsaPssDigestLength(SignMechanism::RSA_SHA256) && !rsaPssDigestLength(SignMechanism::RSA_PKCS) &&
              !rsaPssDigestLength(SignMechanism::ECDSA_SHA256) &&
              !rsaPssDigestLength(static_cast<SignMechanism>(0x7F)));
static_assert(!rsaMessageHash(SignMechanism::RSA_PSS_SHA256) && !rsaMessageHash(SignMechanism::RSA_PSS_SHA384) &&
              !rsaMessageHash(SignMechanism::RSA_PSS_SHA512));
static_assert(!isEcdsaMechanism(SignMechanism::RSA_PSS_SHA256) && !isEcdsaMechanism(SignMechanism::RSA_PSS_SHA384) &&
              !isEcdsaMechanism(SignMechanism::RSA_PSS_SHA512));

/// The width a signature of the key @p key describes leaves at, in bytes: an
/// RSA key's modulus, an EC key's field. 0 for a key of another family than
/// @p family, or one whose description has no size.
[[nodiscard]] constexpr std::size_t signatureWidthBytes(const LibreSCRS::Certificate::PublicKeyInfo& key,
                                                        LibreSCRS::Certificate::PublicKeyAlgorithm family) noexcept
{
    if (key.algorithm != family || key.bitLength <= 0)
        return 0;
    return (static_cast<std::size_t>(key.bitLength) + 7) / 8;
}

/// An RSA card reply as the signature of exactly the modulus length of the key
/// @p key describes -- the form @c CardPlugin::sign returns and
/// @c signatureVerifies takes. A shorter reply is the same integer written
/// without its leading zero bytes and is left-padded (RFC 8017 4.1, I2OSP).
/// Nothing for an empty reply, one longer than the modulus, or a key that is
/// not an RSA key with a size: that is no signature of this key.
///
/// The one place both card plugins bring an RSA reply to that form, with one
/// source for the width: the description of the key's canonical public key
/// (@c KeyData::keyInfo).
/// @throws std::bad_alloc
[[nodiscard]] inline std::optional<std::vector<std::uint8_t>>
rsaSignatureAtModulusLength(std::span<const std::uint8_t> reply, const LibreSCRS::Certificate::PublicKeyInfo& key)
{
    const std::size_t modulusBytes = signatureWidthBytes(key, LibreSCRS::Certificate::PublicKeyAlgorithm::RSA);
    if (reply.empty() || reply.size() > modulusBytes)
        return std::nullopt;
    std::vector<std::uint8_t> signature(modulusBytes - reply.size(), std::uint8_t{0});
    signature.insert(signature.end(), reply.begin(), reply.end());
    return signature;
}

} // namespace LibreSCRS::Plugin::Internal
