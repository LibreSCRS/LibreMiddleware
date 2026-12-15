// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

/// @file
/// @brief @ref LibreSCRS::Plugin::signatureVerifies — whether a signature a
///        card returned is the named key's signature over what was signed.
///
/// @par Thread-safety
/// @ref LibreSCRS::Plugin::signatureVerifies is a pure function, safe to call
/// from any thread (thread-safe per API-POLICY §8).
///
/// @since 5.0

#include <LibreSCRS/Export.h>
#include <LibreSCRS/Plugin/PluginTypes.h>

#include <cstdint>
#include <span>

namespace LibreSCRS::Plugin {

/// @brief Whether @p signature is a valid signature of the key
///        @p publicKeySpki over @p data, by the contract of @p mechanism.
///
/// @p data and @p signature are exactly what @ref CardPlugin::sign takes and
/// returns for @p mechanism (@ref SignMechanism):
///
/// - @ref SignMechanism::RSA_PKCS : @p data is the caller's DigestInfo, the
///   signature PKCS#1 v1.5 over that DigestInfo.
/// - `RSA_SHA1`, `RSA_SHA256`, `RSA_SHA384`, `RSA_SHA512`: @p data is the raw
///   message, the signature PKCS#1 v1.5 over the DigestInfo of its hash.
/// - `RSA_PSS_SHA256`, `RSA_PSS_SHA384`, `RSA_PSS_SHA512`: @p data is the
///   digest, of exactly that hash's length; the signature is RSASSA-PSS with
///   MGF1 over the same hash and a salt as long as the digest.
/// - `ECDSA_SHA256`, `ECDSA_SHA384`, `ECDSA_SHA512`: @p data is a hash of 32,
///   48 or 64 bytes; the signature is the raw `r || s`, each half exactly
///   `ceil(fieldBits / 8)` bytes.
///
/// Everything that is not proven valid is @c false: a key that does not
/// decode, an unknown mechanism, a mechanism of the other key family, an
/// input or a signature of the wrong length, a DER-encoded ECDSA signature, an
/// RSASSA-PSS signature with a salt of another length. An ECDSA hash longer
/// than the key's field counts by its leftmost bits (FIPS 186-4 6.4). RSA: the
/// signature is exactly the modulus length; a plugin left-pads a shorter card
/// reply (I2OSP) before it calls this.
///
/// @c false is a verdict: the check ran, or the input could not have been
/// valid. A failure to run it is not a verdict, so the function is not
/// @c noexcept: @c std::bad_alloc leaves it.
///
/// @param publicKeySpki The key as a DER SubjectPublicKeyInfo, the whole
///        input: @ref KeyData::publicKey, @ref CanonicalPublicKey::spki. An
///        RSA key is one under @c rsaEncryption, as the canonical form writes
///        it.
/// @param mechanism The mechanism the signature was asked for with.
/// @param data What was handed to the card to sign, per the list above.
/// @param signature What came back, in the form @ref CardPlugin::sign
///        returns.
/// @return @c true only when the signature verifies under the key.
/// @throws std::bad_alloc when memory runs out.
///
/// @par Thread-safety
/// Pure function; safe to call from any thread.
/// @since 5.0
[[nodiscard]] LIBRESCRS_PUBLIC_API bool signatureVerifies(std::span<const std::uint8_t> publicKeySpki,
                                                          SignMechanism mechanism, std::span<const std::uint8_t> data,
                                                          std::span<const std::uint8_t> signature);

} // namespace LibreSCRS::Plugin
