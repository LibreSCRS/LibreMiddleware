// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

// A self-signed certificate over a key made in the test, and the
// SubjectPublicKeyInfo read back out of a certificate.

#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace LibreSCRS::TestSupport {

/// DER of a certificate over @p key, signed by @p key, named @p commonName and
/// valid from @p notBefore to @p notAfter seconds from now (both may be
/// negative). The key goes in the way it is encoded at the moment: explicit
/// curve parameters stay explicit.
inline std::vector<std::uint8_t> selfSigned(EVP_PKEY* key, const char* commonName = "test", long notBefore = 0,
                                            long notAfter = 3600)
{
    LibreSCRS::Internal::Crypto::X509Ptr cert(X509_new());
    if (!cert)
        throw std::runtime_error("X509_new failed");
    X509_set_version(cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), notBefore);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), notAfter);
    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(commonName), -1, -1, 0);
    X509_set_issuer_name(cert.get(), name);
    // The Edwards curves sign the message itself and take no digest.
    const EVP_MD* digest = nullptr;
    switch (EVP_PKEY_get_base_id(key)) {
    case EVP_PKEY_ED25519:
    case EVP_PKEY_ED448:
        break;
    case EVP_PKEY_EC:
        digest = EVP_sha384();
        break;
    default:
        digest = EVP_sha256();
        break;
    }
    if (X509_set_pubkey(cert.get(), key) != 1 || X509_sign(cert.get(), key, digest) <= 0)
        throw std::runtime_error("certificate signing failed");
    unsigned char* der = nullptr;
    const int length = i2d_X509(cert.get(), &der);
    if (length <= 0)
        throw std::runtime_error("i2d_X509 failed");
    std::vector<std::uint8_t> out(der, der + length);
    OPENSSL_free(der);
    return out;
}

/// The SubjectPublicKeyInfo of the certificate in @p certDer, as it stands there.
inline std::vector<std::uint8_t> spkiOf(std::span<const std::uint8_t> certDer)
{
    const unsigned char* p = certDer.data();
    const LibreSCRS::Internal::Crypto::X509Ptr x(d2i_X509(nullptr, &p, static_cast<long>(certDer.size())));
    if (!x)
        throw std::runtime_error("d2i_X509 failed");
    unsigned char* der = nullptr;
    const int length = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(x.get()), &der);
    if (length <= 0)
        throw std::runtime_error("i2d_X509_PUBKEY failed");
    std::vector<std::uint8_t> out(der, der + length);
    OPENSSL_free(der);
    return out;
}

/// What a card file of a fixed size holds: @p object and, behind it, @p count
/// bytes of @p value -- the file's unwritten rest.
inline std::vector<std::uint8_t> withFilling(std::span<const std::uint8_t> object, std::size_t count,
                                             std::uint8_t value = 0x00)
{
    std::vector<std::uint8_t> out(object.begin(), object.end());
    out.insert(out.end(), count, value);
    return out;
}

} // namespace LibreSCRS::TestSupport
