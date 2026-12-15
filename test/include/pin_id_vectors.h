// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief The PIN records every card plugin must name the same way: what the
///        card's authentication object directory says about a PIN, and the
///        @ref LibreSCRS::Plugin::PinId that follows from it.
///
/// One row per rule of the identity, plus the path that equals the
/// application's own DF. Each plugin feeds the rows through its own reading
/// of the directory, so two plugins cannot name one PIN differently. The
/// pairs of records that come to ONE id are listed apart: both plugins must
/// refuse to present a PIN under such an id.

#pragma once

#include <LibreSCRS/Plugin/KeyIdentity.h>

#include <cstdint>
#include <vector>

namespace LibreSCRS::TestSupport {

struct PinIdVector
{
    const char* name;
    /// The record's pinReference, the whole byte.
    std::uint8_t reference;
    /// The record's pinFlags carry "local".
    bool local;
    /// The path the record carries, as the card writes it (3F00 first, or
    /// 3FFF for "the current application"); empty when the record carries
    /// none.
    std::vector<std::uint8_t> recordPath;
    /// The path of the application the plugin works in, 3F00 first.
    std::vector<std::uint8_t> applicationPath;
    LibreSCRS::Plugin::PinId expected;
};

inline std::vector<PinIdVector> pinIdVectors()
{
    using LibreSCRS::Plugin::PinId;
    using LibreSCRS::Plugin::PinScope;
    const std::vector<std::uint8_t> application = {0x3F, 0x00, 0x50, 0x15};
    return {
        {"a PIN without the local flag is global, whatever path it carries",
         0x86,
         false,
         {0x3F, 0x00},
         application,
         PinId{0x86, PinScope::Global, {}}},
        {"a local PIN without a path belongs to the application",
         0x92,
         true,
         {},
         application,
         PinId{0x92, PinScope::Application, {}}},
        {"a local PIN whose path is the application's DF belongs to the application",
         0x92,
         true,
         {0x3F, 0x00, 0x50, 0x15},
         application,
         PinId{0x92, PinScope::Application, {}}},
        {"a local PIN in another DF is named with that DF, without the leading 3F00",
         0x92,
         true,
         {0x3F, 0x00, 0x0D, 0xF5},
         application,
         PinId{0x92, PinScope::Df, {0x0D, 0xF5}}},
        {"a local PIN whose path is the master file alone names no DF: it belongs to the application",
         0x92,
         true,
         {0x3F, 0x00},
         application,
         PinId{0x92, PinScope::Application, {}}},
        {"a local PIN at 3FFF, the current application, belongs to the application",
         0x92,
         true,
         {0x3F, 0xFF},
         application,
         PinId{0x92, PinScope::Application, {}}},
        {"a local PIN in a DF under 3FFF is named with that DF under the application's",
         0x92,
         true,
         {0x3F, 0xFF, 0x0D, 0xF5},
         application,
         PinId{0x92, PinScope::Df, {0x50, 0x15, 0x0D, 0xF5}}},
    };
}

/// Two PIN records of one card that come to the same @c PinId: the id then
/// names neither, so a key either of them protects has no PIN a plugin may
/// present. Only @c reference, @c local and @c recordPath of a row differ;
/// @c expected is the id both come to.
struct SharedPinIdVector
{
    const char* name;
    PinIdVector first;
    PinIdVector second;
};

inline std::vector<SharedPinIdVector> sharedPinIdVectors()
{
    using LibreSCRS::Plugin::PinId;
    using LibreSCRS::Plugin::PinScope;
    const std::vector<std::uint8_t> application = {0x3F, 0x00, 0x50, 0x15};
    const PinId applicationPin{0x92, PinScope::Application, {}};
    const PinId globalPin{0x86, PinScope::Global, {}};
    return {
        {"a local PIN at the master file and a local PIN of the application's DF, one reference",
         {"at the master file", 0x92, true, {0x3F, 0x00}, application, applicationPin},
         {"in the application's DF", 0x92, true, {0x3F, 0x00, 0x50, 0x15}, application, applicationPin}},
        {"two PINs without the local flag, one reference, in two DFs",
         {"at the master file", 0x86, false, {0x3F, 0x00}, application, globalPin},
         {"in another DF", 0x86, false, {0x3F, 0x00, 0x0D, 0xF5}, application, globalPin}},
    };
}

} // namespace LibreSCRS::TestSupport
