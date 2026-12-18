// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware."
#endif

#pragma once

/// @file
/// @brief The one answer to an empty secret.
///
/// A plugin entry point that would send a secret to the card calls
/// @ref LibreSCRS::Plugin::Internal::refuseEmptySecret before any command
/// carrying the secret. Commands that carry a PIN are told apart by their data:
/// with one value left out, the same header is a different command, and a
/// card may accept it. An empty value therefore never becomes a command.
///
/// LIBRESCRS_INTERNAL: not part of public API.

#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>

#include <initializer_list>
#include <optional>

namespace LibreSCRS::Plugin::Internal {

/// @brief The refusal for a call that carries an empty secret, or nothing
///        when none of @p secrets is empty.
///
/// The refusal is @ref PINResultOutcome::InvalidPin without a retry count
/// and not blocked: the value is at fault, and no command carrying a
/// secret was sent.
///
/// @param secrets The secrets of the call that must not be empty; none of
///                the pointers may be null.
[[nodiscard]] inline std::optional<PINResult>
refuseEmptySecret(std::initializer_list<const LibreSCRS::Secure::String*> secrets) noexcept
{
    for (const LibreSCRS::Secure::String* secret : secrets) {
        if (secret->empty()) {
            PINResult refused;
            refused.outcome = PINResultOutcome::InvalidPin;
            return refused;
        }
    }
    return std::nullopt;
}

} // namespace LibreSCRS::Plugin::Internal
