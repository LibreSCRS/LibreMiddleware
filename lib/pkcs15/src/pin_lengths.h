// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware."
#endif

#pragma once

#include "pkcs15_types.h"

#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include <cstddef>

// The length rule a value is held to before any command presents it: a
// value outside it is refused, and no try of the card is spent on it.

namespace LibreSCRS::pkcs15 {

/// Whether the card can hold a value of @p length for this credential at
/// all: a longer one does not fit into the stored length.
[[nodiscard]] bool pinStorable(const ::pkcs15::PinInfo& pinInfo, std::size_t length) noexcept;

/// Whether @p length can be the card's PIN at all: no longer than the card
/// stores, and within the directory's length bounds.
[[nodiscard]] bool pinLengthFits(const ::pkcs15::PinInfo& pinInfo, std::size_t length) noexcept;

/// Whether a value of @p length is one the PIN can be set to, on a card whose
/// state is read from its own objects: within the lengths @p entry carries
/// -- the card's own, where the PIN's object gave them -- or the directory's
/// otherwise, and no longer than the card stores.
[[nodiscard]] bool fitsCardLengths(const LibreSCRS::Plugin::PinStatusEntry& entry, const ::pkcs15::PinInfo& pinInfo,
                                   std::size_t length) noexcept;

} // namespace LibreSCRS::pkcs15
