// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware."
#endif

#pragma once

/// @file
/// @brief The object a card file holds, apart from the unwritten rest of the
///        file -- one rule for every plugin that reads objects out of files.
///
/// A card keeps a certificate or a public key in a file of a fixed size and
/// leaves what the object does not reach as zero bytes. A decoder that takes
/// the whole file then sees bytes after the object, and one that takes the
/// first object whatever follows would also drop a second object without a
/// word.
///
/// LIBRESCRS_INTERNAL: not part of public API.

#include <ber.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace LibreSCRS::Plugin::Internal {

/// @brief Where the content of the element that opens @p bytes starts and how
///        long it says it is.
struct ElementHeader
{
    std::size_t size = 0;   ///< tag byte plus length field
    std::size_t length = 0; ///< content length the field declares
};

/// @brief The header of the element @p bytes opens with: a one-byte tag and a
///        definite length whose long form has at most @p maxLengthBytes bytes.
///
/// The length is decoded by the tree's one BER length decoder
/// (@c tryParseLength); how long a length field a card path accepts is the
/// caller's ceiling, as that decoder asks. Nothing is said about the tag, nor
/// about whether @p bytes holds the content the length declares.
///
/// @return The header; nothing when there is no whole length field, it is
///         indefinite, or its long form is longer than the ceiling.
///
/// Thread-safety: a pure function.
[[nodiscard]] constexpr std::optional<ElementHeader> elementHeaderOf(std::span<const std::uint8_t> bytes,
                                                                     std::size_t maxLengthBytes) noexcept
{
    if (bytes.size() < 2)
        return std::nullopt;
    const auto length = LibreSCRS::SmartCard::Internal::tryParseLength(bytes.data(), bytes.size(), 1);
    // next - 2 is the number of bytes the long form spends after its first.
    if (!length.ok || length.next - 2 > maxLengthBytes)
        return std::nullopt;
    return ElementHeader{.size = length.next, .length = length.length};
}

/// @brief The first element of @p file, taken by the element's own length,
///        whatever follows it.
///
/// Only the element's header is read: a one-byte tag and a definite length of
/// at most three bytes. Whether the element is the object a caller wants is
/// that caller's decoder to say. A caller that takes it although something
/// follows drops what follows, and has to say so; @ref objectBeforeZeroFilling
/// tells whether anything does.
///
/// @return The element; nothing when the file does not open with one whole
///         such element, or opens with a zero byte (filling alone).
///
/// Thread-safety: a pure function.
[[nodiscard]] constexpr std::optional<std::span<const std::uint8_t>>
firstObjectOf(std::span<const std::uint8_t> file) noexcept
{
    if (file.size() < 2 || file[0] == 0x00 || (file[0] & 0x1F) == 0x1F)
        return std::nullopt;
    const auto header = elementHeaderOf(file, 3);
    if (!header || header->length > file.size() - header->size)
        return std::nullopt;
    return file.first(header->size + header->length);
}

/// @brief The one object @p file holds: its first element
///        (@ref firstObjectOf), when nothing but zero bytes follows it to the
///        end of the file.
///
/// @return The element without the filling; nothing when the file opens with
///         no whole element, or holds anything but zero bytes after it -- a
///         second object is never dropped here.
///
/// Thread-safety: a pure function.
[[nodiscard]] constexpr std::optional<std::span<const std::uint8_t>>
objectBeforeZeroFilling(std::span<const std::uint8_t> file) noexcept
{
    const auto object = firstObjectOf(file);
    if (!object)
        return std::nullopt;
    const auto filling = file.subspan(object->size());
    if (!std::ranges::all_of(filling, [](std::uint8_t byte) { return byte == 0x00; }))
        return std::nullopt;
    return object;
}

} // namespace LibreSCRS::Plugin::Internal
