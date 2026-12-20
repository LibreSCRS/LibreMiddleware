// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware."
#endif

#pragma once

#include "pin_lifecycle_derivation.h"
#include "pkcs15_types.h"
#include "sdo_conditions.h"

#include <LibreSCRS/Plugin/KeyIdentity.h>

#include <cstddef>
#include <span>

namespace LibreSCRS::pkcs15 {

/// What the card says about @p target, from the objects read and the conditions resolved.
/// @p pins: every PIN object read, in the caller's order; @p ids: their published ids, same order.
/// @p change / @p unblock: the target's two conditions, already resolved (resolveCondition) against @p pins.
///
/// Sends nothing. The counters are the card's as read, and the PIN is blocked when no tries or no uses are left.
/// Without the target's usage part the mode of the PIN is not known: a caller that has only its control part
/// passes both conditions unresolved, and the facts then say no more than the counters and whether it is
/// blocked. A target outside @p pins yields facts that say nothing.
///
/// Change is proven possible when anybody may change, or the target satisfies the condition in the mode it is
/// in; proven impossible when nobody may, or the condition resolved without the target and without a user
/// authentication nobody read. Otherwise it is not proven either way.
///
/// The target is unblocked by another PIN when exactly one other PIN satisfies the unblock condition in its
/// normal mode, no user authentication nobody read satisfies it too, and that PIN can be presented right now:
/// its usage part was read and it is in normal mode, it is not read as inactive, it has tries left and uses
/// left, and the target has unblocks left. A counter the object does not carry does not limit, except the
/// tries of the unblocking PIN, which must have been read. The unblock then also sets a new value when that
/// PIN may change the target, and only resets otherwise. Recovery is the issuer's when nobody may unblock, or
/// when the condition resolved with no other PIN, with nothing unread and with a non-PIN authentication.
/// Everything else is unknown: never a guess from a condition that did not resolve.
[[nodiscard]] LibreSCRS::Plugin::Internal::PinCardFacts
pinCardFacts(std::size_t target, std::span<const ::pkcs15::SdoObject> pins,
             std::span<const LibreSCRS::Plugin::PinId> ids, const LibreSCRS::pkcs15::ResolvedCondition& change,
             const LibreSCRS::pkcs15::ResolvedCondition& unblock);

} // namespace LibreSCRS::pkcs15
