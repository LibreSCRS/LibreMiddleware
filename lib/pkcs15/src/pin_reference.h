// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware."
#endif

#pragma once

#include <cstdint>
#include <optional>
#include <span>

namespace LibreSCRS::pkcs15 {

/// The reference to present a PIN under while a DF is current, or nothing
/// when the PIN cannot be reached from that DF.
///
/// ISO/IEC 7816-4 makes bit 8 of the P2 of VERIFY tell specific reference
/// data (set) from global reference data (clear), the latter being the
/// root's. As measured on the one card this is used for: the object a
/// specific reference names answers only while its own DF is current (6A88
/// from any other), and the global reference with the same number names that
/// very object of the root from any DF. ISO does not promise the second; a
/// card that keeps another object under the global number is not one this is
/// used on.
///
/// @param reference   The reference the PIN's directory record carries.
/// @param inCurrentDf Its object lives in the current DF: the reference as it is.
/// @param inRoot      Its object lives in the root: from another DF, the
///                    reference with bit 8 clear.
/// @return Nothing for a PIN of another DF than these two, and for a
///         reference that has nothing left with bit 8 clear.
[[nodiscard]] std::optional<std::uint8_t> presentedReference(std::uint8_t reference, bool inCurrentDf,
                                                             bool inRoot) noexcept;

/// The same, by the DFs themselves: the reference to present the PIN
/// @p reference whose object lives in @p pinDf while @p currentDf is current.
/// Both are absolute and without the leading 3F00 (empty: the root), in the
/// one form both plugins write a DF in.
[[nodiscard]] std::optional<std::uint8_t> presentedReference(std::uint8_t reference,
                                                             std::span<const std::uint8_t> pinDf,
                                                             std::span<const std::uint8_t> currentDf) noexcept;

} // namespace LibreSCRS::pkcs15
