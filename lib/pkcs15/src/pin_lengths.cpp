// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "pin_lengths.h"

namespace LibreSCRS::pkcs15 {

bool pinStorable(const ::pkcs15::PinInfo& pinInfo, std::size_t length) noexcept
{
    return pinInfo.storedLength <= 0 || length <= static_cast<std::size_t>(pinInfo.storedLength);
}

bool pinLengthFits(const ::pkcs15::PinInfo& pinInfo, std::size_t length) noexcept
{
    if (pinInfo.minLength > 0 && length < static_cast<std::size_t>(pinInfo.minLength))
        return false;
    if (pinInfo.maxLength > 0 && length > static_cast<std::size_t>(pinInfo.maxLength))
        return false;
    return pinStorable(pinInfo, length);
}

bool fitsCardLengths(const LibreSCRS::Plugin::PinStatusEntry& entry, const ::pkcs15::PinInfo& pinInfo,
                     std::size_t length) noexcept
{
    const auto directorys = [](int bound) { return bound > 0 ? static_cast<std::size_t>(bound) : 0; };
    const std::size_t shortest = entry.minLength.value_or(directorys(pinInfo.minLength));
    const std::size_t longest = entry.maxLength.value_or(directorys(pinInfo.maxLength));
    if (shortest > 0 && length < shortest)
        return false;
    if (longest > 0 && length > longest)
        return false;
    return pinStorable(pinInfo, length);
}

} // namespace LibreSCRS::pkcs15
