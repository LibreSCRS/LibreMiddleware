// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include <LibreSCRS/Certificate/ObjectIdentifier.h>
#include <LibreSCRS/Certificate/ParsedCertificate.h>

#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

// Header-only on purpose: every image that describes a key carries its own
// hidden copy, so nothing here is exported and nothing is imported.

namespace LibreSCRS::Certificate::detail {

/// What an open public key is: algorithm family, size, algorithm OID, curve.
/// One rule for a certificate's key and for a bare SubjectPublicKeyInfo. A
/// null @p key gives the empty description.
[[nodiscard]] inline LibreSCRS::Certificate::PublicKeyInfo publicKeyInfoOf(EVP_PKEY* key)
{
    PublicKeyInfo info;
    if (!key)
        return info;

    int nid = EVP_PKEY_get_base_id(key);
    info.bitLength = EVP_PKEY_get_bits(key);

    char oidBuf[128] = {};
    OBJ_obj2txt(oidBuf, sizeof(oidBuf), OBJ_nid2obj(nid), 1);
    info.algorithmOid = ObjectIdentifier(std::string(oidBuf));

    switch (nid) {
    case EVP_PKEY_RSA:
    case EVP_PKEY_RSA_PSS:
        info.algorithm = PublicKeyAlgorithm::RSA;
        break;
    case EVP_PKEY_EC: {
        info.algorithm = PublicKeyAlgorithm::ECDSA;
        char curveName[80] = {};
        std::size_t curveLen = 0;
        if (EVP_PKEY_get_utf8_string_param(key, "group", curveName, sizeof(curveName), &curveLen) == 1) {
            // OpenSSL returns the curve's short or long friendly name here
            // (e.g. "prime256v1" or "secp384r1"). Acceptable for display
            // and consistent with `openssl ec -text` output.
            info.curveOid = curveName;
        }
        break;
    }
    case EVP_PKEY_ED25519:
    case EVP_PKEY_ED448:
        info.algorithm = PublicKeyAlgorithm::EdDSA;
        break;
    default:
        info.algorithm = PublicKeyAlgorithm::Other;
        break;
    }
    return info;
}

/// The same from a DER SubjectPublicKeyInfo. std::nullopt when @p spkiDer does
/// not decode as one, or when anything follows it: the whole input is the key.
[[nodiscard]] inline std::optional<LibreSCRS::Certificate::PublicKeyInfo>
publicKeyInfoFromSpki(std::span<const std::uint8_t> spkiDer)
{
    if (spkiDer.empty())
        return std::nullopt;
    const unsigned char* cursor = spkiDer.data();
    const LibreSCRS::Internal::Crypto::EvpPkeyPtr key(d2i_PUBKEY(nullptr, &cursor, static_cast<long>(spkiDer.size())));
    if (!key || cursor != spkiDer.data() + spkiDer.size())
        return std::nullopt;
    return publicKeyInfoOf(key.get());
}

} // namespace LibreSCRS::Certificate::detail
