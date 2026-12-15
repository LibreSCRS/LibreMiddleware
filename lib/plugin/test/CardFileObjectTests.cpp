// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The object a card file holds, apart from the unwritten rest of the file: a
// file of a fixed size is filled with zero bytes behind the object, and only
// that filling is ever dropped.

#include "card_file_object.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace {

using LibreSCRS::Plugin::Internal::firstObjectOf;
using LibreSCRS::Plugin::Internal::objectBeforeZeroFilling;
using Bytes = std::vector<std::uint8_t>;

// tag || length || @p contentLength bytes of 5A, the length in the form
// @p lengthBytes asks for (0: the short form).
Bytes element(std::uint8_t tag, std::size_t contentLength, int lengthBytes)
{
    Bytes out;
    out.reserve(5 + contentLength);
    out.push_back(tag);
    if (lengthBytes == 0) {
        out.push_back(static_cast<std::uint8_t>(contentLength));
    } else {
        out.push_back(static_cast<std::uint8_t>(0x80 | lengthBytes));
        for (int i = lengthBytes - 1; i >= 0; --i)
            out.push_back(static_cast<std::uint8_t>((contentLength >> (8 * i)) & 0xFF));
    }
    out.insert(out.end(), contentLength, 0x5A);
    return out;
}

Bytes followedBy(Bytes object, const Bytes& rest)
{
    object.insert(object.end(), rest.begin(), rest.end());
    return object;
}

bool isTheObject(std::optional<std::span<const std::uint8_t>> found, const Bytes& object)
{
    return found.has_value() && Bytes(found->begin(), found->end()) == object;
}

} // namespace

TEST(CardFileObject, AFileThatIsTheObjectIsTakenWhole)
{
    for (const auto& object : {element(0x30, 5, 0), element(0x30, 200, 1), element(0x30, 1500, 2),
                               element(0xA1, 70000, 3), element(0x30, 0, 0)}) {
        SCOPED_TRACE(object.size());
        EXPECT_TRUE(isTheObject(objectBeforeZeroFilling(object), object));
    }
}

TEST(CardFileObject, ZeroFillingBehindTheObjectIsDropped)
{
    const auto object = element(0x30, 1500, 2);
    for (const std::size_t filling : {std::size_t{1}, std::size_t{7}, std::size_t{1035}}) {
        SCOPED_TRACE(filling);
        EXPECT_TRUE(isTheObject(objectBeforeZeroFilling(followedBy(object, Bytes(filling, 0x00))), object));
    }
}

// Whatever else follows the object is not filling: a file that holds more
// than one thing is not answered with its first.
TEST(CardFileObject, AnythingButZeroFillingIsRefused)
{
    const auto object = element(0x30, 118, 0);
    EXPECT_FALSE(objectBeforeZeroFilling(followedBy(object, Bytes(20, 0xFF))).has_value());
    EXPECT_FALSE(objectBeforeZeroFilling(followedBy(object, object)).has_value()) << "a second object";
    EXPECT_FALSE(objectBeforeZeroFilling(followedBy(object, {0x00, 0x00, 0x00, 0x01})).has_value());
    EXPECT_FALSE(objectBeforeZeroFilling(followedBy(object, {0x01, 0x00, 0x00, 0x00})).has_value());
    EXPECT_FALSE(objectBeforeZeroFilling(followedBy(followedBy(object, Bytes(16, 0x00)), object)).has_value())
        << "a second object behind filling";
}

TEST(CardFileObject, AFileThatOpensWithNoWholeObjectIsRefused)
{
    EXPECT_FALSE(objectBeforeZeroFilling(Bytes{}).has_value());
    EXPECT_FALSE(objectBeforeZeroFilling(Bytes{0x30}).has_value());
    EXPECT_FALSE(objectBeforeZeroFilling(Bytes{0x30, 0x05, 0x01, 0x02}).has_value()) << "shorter than its length";
    EXPECT_FALSE(objectBeforeZeroFilling(Bytes{0x30, 0x82, 0x01}).has_value()) << "the length is cut";
    EXPECT_FALSE(objectBeforeZeroFilling(Bytes{0x30, 0x80, 0x00, 0x00}).has_value()) << "an indefinite length";
    EXPECT_FALSE(objectBeforeZeroFilling(Bytes{0x30, 0x84, 0x00, 0x00, 0x00, 0x01, 0x5A}).has_value())
        << "a length no card file reaches";
    EXPECT_FALSE(objectBeforeZeroFilling(Bytes{0x3F, 0x21, 0x01, 0x5A}).has_value()) << "a tag of several bytes";
    EXPECT_FALSE(objectBeforeZeroFilling(Bytes(64, 0x00)).has_value()) << "a file of filling alone";
}

// The first object alone, for a caller that takes it whatever follows and
// says so: the same header rule, without the look at the rest.
TEST(CardFileObject, TheFirstObjectIsFoundWhateverFollows)
{
    const auto object = element(0x30, 118, 0);
    EXPECT_TRUE(isTheObject(firstObjectOf(object), object));
    EXPECT_TRUE(isTheObject(firstObjectOf(followedBy(object, Bytes(7, 0x00))), object));
    EXPECT_TRUE(isTheObject(firstObjectOf(followedBy(object, Bytes(20, 0xFF))), object));
    EXPECT_TRUE(isTheObject(firstObjectOf(followedBy(object, object)), object));
    EXPECT_FALSE(firstObjectOf(Bytes{0x30, 0x05, 0x01, 0x02}).has_value());
    EXPECT_FALSE(firstObjectOf(Bytes(64, 0x00)).has_value());
    EXPECT_FALSE(firstObjectOf(Bytes{}).has_value());
}
