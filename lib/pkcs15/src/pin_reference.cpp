// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "pin_reference.h"

#include <algorithm>

namespace LibreSCRS::pkcs15 {

std::optional<std::uint8_t> presentedReference(std::uint8_t reference, bool inCurrentDf, bool inRoot) noexcept
{
    if (inCurrentDf)
        return reference;
    const auto global = static_cast<std::uint8_t>(reference & 0x7F);
    if (!inRoot || global == 0x00)
        return std::nullopt;
    return global;
}

std::optional<std::uint8_t> presentedReference(std::uint8_t reference, std::span<const std::uint8_t> pinDf,
                                               std::span<const std::uint8_t> currentDf) noexcept
{
    return presentedReference(reference, std::ranges::equal(pinDf, currentDf), pinDf.empty());
}

} // namespace LibreSCRS::pkcs15
