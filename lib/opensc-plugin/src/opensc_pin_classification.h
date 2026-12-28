// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif
#pragma once

#include "pin_family_quirks.h"
#include "pin_lifecycle_derivation.h"

#include <LibreSCRS/Plugin/KeyIdentity.h>

#include <libopensc/pkcs15.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

/// @file
/// @brief What names an OpenSC auth object, and its evidence for the
///        derivation engine -- the same rules the PKCS#15 card plugin
///        applies to its own AODF.

namespace LibreSCRS::OpenSc {

/// @brief @p path without a leading 3F00: paths are compared, and published,
///        from below the master file.
[[nodiscard]] inline std::span<const std::uint8_t> belowMasterFile(std::span<const std::uint8_t> path) noexcept
{
    if (path.size() >= 2 && path[0] == 0x3F && path[1] == 0x00)
        return path.subspan(2);
    return path;
}

/// @brief What names the PIN object @p pin of @p card.
///
/// The reference is the whole byte the record declares. The scope: a PIN
/// without the local flag is global; a local PIN that names no DF below the
/// master file, or names the application's own, belongs to the application; a
/// local PIN of another DF is named with that DF. OpenSC's decoder leaves a
/// local PIN whose record carries no path either pathless (with the
/// application's AID beside it) or with the application's path, so the two
/// are one case here. A path that starts with 3FFF ("the current
/// application") is read from the application's own path.
///
/// The application's path is @p card's own (@c file_app); a card without one
/// has nothing a path could equal, so only a pathless local PIN is the
/// application's there. Called by @ref pinTableOf alone: everything else
/// reads the id from that table, so the id a PIN is published with and the
/// id it is looked up by cannot differ.
[[nodiscard]] inline LibreSCRS::Plugin::PinId pinIdOf(const sc_pkcs15_card_t& card, const sc_pkcs15_object_t& pin)
{
    using LibreSCRS::Plugin::PinScope;
    LibreSCRS::Plugin::PinId id;
    const auto* info = static_cast<const sc_pkcs15_auth_info_t*>(pin.data);
    if (info == nullptr)
        return id;
    id.reference = static_cast<std::uint8_t>(info->attrs.pin.reference & 0xff);
    if ((info->attrs.pin.flags & SC_PKCS15_PIN_FLAG_LOCAL) == 0) {
        id.scope = PinScope::Global;
        return id;
    }
    const auto bytesOf = [](const sc_path_t& path) {
        return std::span<const std::uint8_t>{path.value, std::min<std::size_t>(path.len, sizeof path.value)};
    };
    // Empty without an application file: no DF below the master file equals it.
    const auto application =
        card.file_app != nullptr ? belowMasterFile(bytesOf(card.file_app->path)) : std::span<const std::uint8_t>{};
    const auto record = bytesOf(info->path);
    std::vector<std::uint8_t> absolute;
    std::span<const std::uint8_t> df = belowMasterFile(record);
    if (record.size() >= 2 && record[0] == 0x3F && record[1] == 0xFF) {
        absolute.assign(application.begin(), application.end());
        absolute.insert(absolute.end(), record.begin() + 2, record.end());
        df = absolute;
    }
    if (df.empty() || std::ranges::equal(df, application)) {
        id.scope = PinScope::Application;
        return id;
    }
    id.scope = PinScope::Df;
    id.dfPath.assign(df.begin(), df.end());
    return id;
}

/// @brief One PIN object of the card and what names it.
struct PinTableRow
{
    LibreSCRS::Plugin::PinId id;
    sc_pkcs15_object_t* object = nullptr;
};

/// @brief Every PIN object among @p pinObjs that carries its attributes, in
///        their order, each with its id. Reads only what OpenSC already
///        parsed -- no card I/O. The one place a PIN of this plugin gets its
///        id: the PIN list, the key table and every lookup by @c PinId read
///        it from here.
[[nodiscard]] inline std::vector<PinTableRow> pinTableOf(const sc_pkcs15_card_t& card,
                                                         sc_pkcs15_object_t* const* pinObjs, int pinCount)
{
    std::vector<PinTableRow> rows;
    if (pinObjs == nullptr || pinCount <= 0)
        return rows;
    rows.reserve(static_cast<std::size_t>(pinCount));
    for (int i = 0; i < pinCount; ++i) {
        sc_pkcs15_object_t* object = pinObjs[i];
        if (object == nullptr || object->data == nullptr)
            continue;
        rows.push_back({pinIdOf(card, *object), object});
    }
    return rows;
}

/// @brief The derivation evidence of one AODF PIN object as OpenSC parsed it.
///        OpenSC gives no PACE evidence, so @c paceEvidence stays false.
/// @param id      What names the object: its row of @ref pinTableOf.
/// @param family  The card's family, which says where its signature PIN is.
[[nodiscard]] inline LibreSCRS::Plugin::Internal::PinEvidence authEvidence(const sc_pkcs15_object_t& obj,
                                                                           const sc_pkcs15_auth_info_t& info,
                                                                           const LibreSCRS::Plugin::PinId& id,
                                                                           LibreSCRS::Plugin::Internal::FamilyId family)
{
    LibreSCRS::Plugin::Internal::PinEvidence ev;
    ev.id = id;
    // The label is the card's, byte for byte, and empty when it carries none:
    // it is for display, a PIN operation names the PIN by its id.
    ev.label = obj.label;
    ev.ownId.assign(info.auth_id.value, info.auth_id.value + info.auth_id.len);
    ev.protectingAuthId.assign(obj.auth_id.value, obj.auth_id.value + obj.auth_id.len);
    const unsigned int flags = info.attrs.pin.flags;
    ev.localScope = (flags & SC_PKCS15_PIN_FLAG_LOCAL) != 0;
    ev.inQscdDf = LibreSCRS::Plugin::Internal::inFamilySignatureDf(family, {info.path.value, info.path.len});
    ev.soPinFlag = (flags & SC_PKCS15_PIN_FLAG_SO_PIN) != 0;
    ev.unblockingPinFlag = (flags & SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN) != 0;
    ev.unblockDisabledFlag = (flags & SC_PKCS15_PIN_FLAG_UNBLOCK_DISABLED) != 0;
    ev.changeDisabledFlag = (flags & SC_PKCS15_PIN_FLAG_CHANGE_DISABLED) != 0;
    ev.initialized = (flags & SC_PKCS15_PIN_FLAG_INITIALIZED) != 0;
    // tries_left semantics: -1 = unknown; >= 0 = real count, 0 blocked.
    ev.blocked = (info.tries_left == 0);
    ev.needsChangeSignal = (info.logged_in & SC_PIN_STATE_NEEDS_CHANGE) != 0;
    return ev;
}

} // namespace LibreSCRS::OpenSc
