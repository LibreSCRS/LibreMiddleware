// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "key_pairing.h"

#include <LibreSCRS/Logging.h>

#include <LibreSCRS_internal/Hex.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace LibreSCRS::Plugin::Internal {

namespace {

/// One key record on its way to the table.
struct Candidate
{
    std::optional<CanonicalPublicKey> canonical; ///< disengaged: the key is not described
    bool independent = false;                    ///< @c canonical is the card's own copy, not a certificate's
};

bool sameCardId(const std::vector<std::uint8_t>& a, const std::vector<std::uint8_t>& b) noexcept
{
    return !a.empty() && a == b;
}

/// An iD for a log line.
std::string idText(const std::vector<std::uint8_t>& cardId)
{
    return cardId.empty() ? std::string("(empty)") : LibreSCRS::Internal::hexEncode(cardId);
}

/// Whether @p key is what the factory makes of its own @c spki. The type is an
/// aggregate, so a caller can fill it by hand: a value whose @c id is not the
/// identity of its @c spki would pair with a certificate over another key.
bool isCanonical(const CanonicalPublicKey& key)
{
    const auto again = CanonicalPublicKey::fromSpki(key.spki);
    return again && again->id == key.id && again->spki == key.spki && again->info == key.info;
}

/// Step 3: the one key every decodable certificate under @p cardId carries.
std::optional<CanonicalPublicKey> declaredKey(const std::vector<std::uint8_t>& cardId,
                                              std::span<const CertificateEvidence> certificates,
                                              std::span<const std::optional<CanonicalPublicKey>> certificateKeys)
{
    const CanonicalPublicKey* found = nullptr;
    bool anyUnderThisId = false;
    for (std::size_t c = 0; c < certificates.size(); ++c) {
        if (!sameCardId(cardId, certificates[c].cardId))
            continue;
        anyUnderThisId = true;
        if (!certificateKeys[c])
            continue;
        if (found != nullptr && found->id != certificateKeys[c]->id) {
            log::warnf("key pairing: the certificates under iD {} carry different keys; the key is not described",
                       idText(cardId));
            return std::nullopt;
        }
        found = &*certificateKeys[c];
    }
    if (found == nullptr) {
        log::warnf("key pairing: the key under iD {} has no public key on the card and {}; the key is not described",
                   idText(cardId),
                   anyUnderThisId ? "no certificate under this iD decoded" : "no certificate under this iD");
        return std::nullopt;
    }
    return *found;
}

} // namespace

PairingTable pairKeysAndCertificates(std::span<const KeyEvidence> keys,
                                     std::span<const CertificateEvidence> certificates)
{
    // Step 1: the key of every certificate.
    std::vector<std::optional<CanonicalPublicKey>> certificateKeys(certificates.size());
    for (std::size_t c = 0; c < certificates.size(); ++c) {
        auto canonical = CanonicalPublicKey::fromCertificate(certificates[c].der);
        if (canonical) {
            certificateKeys[c] = std::move(*canonical);
        } else {
            log::warnf("key pairing: the certificate under iD {} has no usable public key ({})",
                       idText(certificates[c].cardId), canonical.error().diagnosticDetail.value_or("no detail"));
        }
    }

    // Steps 2 and 3: the key of every key record.
    std::vector<Candidate> candidates(keys.size());
    // What step 5 (c) reads: it outlives step 4, which drops a shared identity.
    std::vector<std::optional<KeyId>> independentIds(keys.size());
    for (std::size_t k = 0; k < keys.size(); ++k) {
        if (keys[k].independentKey) {
            if (isCanonical(*keys[k].independentKey)) {
                candidates[k] = {.canonical = keys[k].independentKey, .independent = true};
                independentIds[k] = keys[k].independentKey->id;
            } else {
                // Says nothing about the card: neither a key nor a mismatch follows from it.
                log::warnf("key pairing: the public key given for the key under iD {} is not in canonical form; "
                           "the key is not described",
                           idText(keys[k].policy.cardId));
            }
        } else {
            candidates[k].canonical = declaredKey(keys[k].policy.cardId, certificates, certificateKeys);
        }
    }

    // Step 4: an identity two records share names neither.
    std::vector<bool> shared(keys.size(), false);
    for (std::size_t a = 0; a < keys.size(); ++a) {
        for (std::size_t b = a + 1; b < keys.size(); ++b) {
            if (candidates[a].canonical && candidates[b].canonical &&
                candidates[a].canonical->id == candidates[b].canonical->id) {
                shared[a] = true;
                shared[b] = true;
            }
        }
    }
    for (std::size_t k = 0; k < keys.size(); ++k) {
        if (shared[k]) {
            log::warnf("key pairing: the key under iD {} is the same key as another key record; neither is described",
                       idText(keys[k].policy.cardId));
            candidates[k].canonical.reset();
        }
    }

    PairingTable table;
    for (std::size_t k = 0; k < keys.size(); ++k) {
        if (!candidates[k].canonical)
            continue;
        KeyData described = keys[k].policy;
        described.id = candidates[k].canonical->id;
        described.publicKey = candidates[k].canonical->spki;
        described.keyInfo = candidates[k].canonical->info;
        table.keys.push_back(std::move(described));
        table.keySource.push_back(k);
    }

    // Step 5: every certificate, in the order of the input.
    table.certificates.reserve(certificates.size());
    for (std::size_t c = 0; c < certificates.size(); ++c) {
        CertificateData out;
        out.label = certificates[c].label;
        out.derBytes = certificates[c].der;
        if (certificateKeys[c]) {
            const KeyId& certificateKey = certificateKeys[c]->id;
            const std::vector<std::uint8_t>& cardId = certificates[c].cardId;
            const auto describedAs = [&](bool independent, bool underThisCardId) {
                return std::ranges::any_of(table.keySource, [&](std::size_t k) {
                    return candidates[k].independent == independent && candidates[k].canonical->id == certificateKey &&
                           (!underThisCardId || sameCardId(cardId, keys[k].policy.cardId));
                });
            };
            if (describedAs(true, false)) {
                out.pairing = Pairing::Proven; // (a) found by the key itself, whatever the iDs say
            } else if (describedAs(false, true)) {
                out.pairing = Pairing::CardDeclared; // (b)
            } else if (std::ranges::any_of(std::views::iota(std::size_t{0}, keys.size()), [&](std::size_t k) {
                           return independentIds[k] && *independentIds[k] != certificateKey &&
                                  sameCardId(cardId, keys[k].policy.cardId);
                       })) {
                out.pairing = Pairing::KeyMismatch; // (c)
            }
            if (offersKey(out.pairing))
                out.key = certificateKey;
        }
        table.certificates.push_back(std::move(out));
    }
    return table;
}

} // namespace LibreSCRS::Plugin::Internal
