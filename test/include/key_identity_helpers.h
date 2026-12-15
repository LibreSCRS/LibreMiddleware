// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/SmartCard/CardSession.h>

#include <cstdint>
#include <span>
#include <stdexcept>

namespace LibreSCRS::TestSupport {

/// The identity of the key the certificate @p certDer certifies.
[[nodiscard]] inline LibreSCRS::Plugin::KeyId keyIdOf(std::span<const std::uint8_t> certDer)
{
    const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(certDer);
    if (!canonical)
        throw std::runtime_error("the test certificate has no canonical key");
    return canonical->id;
}

/// The key @p plugin's readKeys describes under @p id.
[[nodiscard]] inline LibreSCRS::Plugin::KeyData describedKey(const LibreSCRS::Plugin::CardPlugin& plugin,
                                                             LibreSCRS::SmartCard::CardSession& session,
                                                             const LibreSCRS::Plugin::KeyId& id)
{
    for (auto& key : plugin.readKeys(session)) {
        if (key.id == id)
            return key;
    }
    throw std::runtime_error("readKeys describes no such key");
}

} // namespace LibreSCRS::TestSupport
