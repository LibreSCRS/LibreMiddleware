// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief Whether OpenSC runs a card under its secure messaging, for tests
///        that set that state on a card the vendored driver bound.
///
/// The vendored OpenSC is built with secure messaging, and the card holds
/// that state in a member only a translation unit compiled the same way
/// sees. One such unit (opensc_sm_mode.cpp) reads and writes it, so that the
/// tests do not compile the card with another layout than the library.

#pragma once

#include <libopensc/opensc.h>

namespace LibreSCRS::TestSupport {

/// Puts @p card under secure messaging, or takes it out: the mode alone,
/// with no channel behind it.
void setSecureMessaging(sc_card_t* card, bool on);

/// Whether @p card is under secure messaging.
bool underSecureMessaging(const sc_card_t* card);

} // namespace LibreSCRS::TestSupport
