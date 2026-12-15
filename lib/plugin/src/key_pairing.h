// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware."
#endif

#pragma once

/// @file
/// @brief The one rule that pairs the certificates of a card with its keys,
///        shared by every plugin that reads both from the card.
///
/// A pair is decided by public key. The card's own iD of an object only finds
/// candidates; it never makes two objects one key.
///
/// LIBRESCRS_INTERNAL: not part of public API.

#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/PluginTypes.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace LibreSCRS::Plugin::Internal {

/// @brief What a plugin read about ONE key record of the card.
struct KeyEvidence
{
    /// @brief Everything about the key but its identity: label, cardId,
    ///        protection, pin, the capability flags and the activation
    ///        fields. @c id, @c publicKey and @c keyInfo are left empty; the
    ///        pairing fills them.
    KeyData policy;

    /// @brief The public key the card holds for this record apart from any
    ///        certificate. Disengaged when the card has no such source.
    std::optional<CanonicalPublicKey> independentKey;
};

/// @brief What a plugin read about ONE certificate of the card.
struct CertificateEvidence
{
    std::string label;
    /// @brief The card's own iD of the certificate object.
    std::vector<std::uint8_t> cardId;
    /// @brief The certificate, DER.
    std::vector<std::uint8_t> der;
};

/// @brief Keys that can be named, and every certificate with its pairing.
struct PairingTable
{
    /// @brief The described keys, in the order of the input. No two carry the
    ///        same @ref KeyId.
    std::vector<KeyData> keys;
    /// @brief @c keys[i] was made from the key evidence at index
    ///        @c keySource[i].
    std::vector<std::size_t> keySource;
    /// @brief One entry per certificate of the input, in the same order.
    ///        @c key is engaged exactly when @ref offersKey of @c pairing.
    std::vector<CertificateData> certificates;
};

/// @brief Pairs certificates with keys by public key.
///
/// -# A certificate whose public key has no canonical form is
///    @ref Pairing::NoKey and takes no further part.
/// -# A key with an independent public key is described by it. An
///    independent key that is not what @ref CanonicalPublicKey::fromSpki makes
///    of its own @c spki is refused: the key is not described and proves no
///    mismatch.
/// -# A key without one is described by the certificates under its own iD,
///    when there is at least one and all of them carry the same key; otherwise
///    it is not described. An empty iD finds no candidate.
/// -# A @ref KeyId two or more described keys would carry describes none of
///    them.
/// -# A certificate is, in this order: @ref Pairing::Proven with the described
///    key that has an independent public key equal to the certificate's,
///    whatever the iDs say; @ref Pairing::CardDeclared with the described key
///    of step 3 under its iD; @ref Pairing::KeyMismatch when a key under its
///    iD has an independent public key that differs; @ref Pairing::NoKey.
/// -# A described key no certificate is paired with stays in the table.
///
/// Pure function of its input: no card, no state. Safe to call from any
/// thread. Warnings it logs name objects by their iD, never by bytes of a
/// certificate or of a key.
///
/// @throws std::bad_alloc on allocation failure; nothing else.
[[nodiscard]] PairingTable pairKeysAndCertificates(std::span<const KeyEvidence> keys,
                                                   std::span<const CertificateEvidence> certificates);

} // namespace LibreSCRS::Plugin::Internal
