// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include "pkcs15_types.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace LibreSCRS::pkcs15 {

enum class ConditionKind : std::uint8_t { Always, Never, Resolved, Unresolved };

/// What one access-condition byte of an object means in terms of the PINs that were read.
struct ResolvedCondition
{
    ConditionKind kind = ConditionKind::Unresolved;
    struct Grant
    {
        std::size_t pin; ///< Index into the PINs the condition was resolved against.
        bool transportMode;
    };
    std::vector<Grant> pins;          ///< Holder PINs that satisfy it, with the mode in which they do.
    bool otherAuthentication = false; ///< A non-PIN authentication also satisfies it.
    /// A user authentication that satisfies it was named by no PIN that was read: `pins` is then not every
    /// holder PIN that satisfies the condition, and "nobody else does" must not be concluded from it.
    /// Always false unless `kind` is `Resolved` through the references of an authentication-state object.
    bool unreadReference = false;
};

/// Which holder PINs satisfy @p condition for an object living in @p objectDf. @p pins are the PIN objects read
/// (with their usage part where it was read); @p authStates the authentication-state objects found for it.
///
/// @p objectDf has the form of SdoObject::df (absolute, without the leading 3F00; empty is the MF). Sends nothing.
///
/// A grant names a mode the PIN could be in, not the mode it is in: a PIN grants its own identifier in normal
/// mode and, where its usage part was read and names one, its transport identifier in transport mode. Bit 7 of
/// @p condition admits only PINs living in @p objectDf itself; without it a PIN in any ancestor DF counts too.
///
/// One level of indirection is followed: an authentication-state object in @p objectDf defining the identifier,
/// accepted only as an OR without preconditions. Each of its user-authentication references adds the PINs that
/// grant that identifier directly, or sets `unreadReference` when none does; a key reference sets
/// `otherAuthentication`. References are never followed into another authentication-state object.
///
/// `pins` lists only PINs that were read, never every alternative: with `unreadReference` set, some other user
/// authentication satisfies the condition too. `Resolved` with no PIN means the card was understood and only a
/// non-PIN authentication satisfies the condition. Everything not understood is `Unresolved`, with no PIN and
/// no flag: a deferred or reserved value, an object of another operation or with a precondition, two objects
/// defining the same identifier, a reference of a shape this reading does not know, an OR that names nothing,
/// an identifier nobody read grants, and a key reference beside a user reference nobody read grants.
/// `Unresolved` is never a grant.
[[nodiscard]] ResolvedCondition resolveCondition(std::uint8_t condition, std::span<const std::uint8_t> objectDf,
                                                 std::span<const ::pkcs15::SdoObject> pins,
                                                 std::span<const ::pkcs15::SdoObject> authStates);

} // namespace LibreSCRS::pkcs15
