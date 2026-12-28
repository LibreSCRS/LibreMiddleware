// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

// A real card's signing key, reached the way production reaches it: the card's
// plugin on a session for the reader. Only the tests that sign on a card link
// this, so the others carry no plugin registry and no card stack.

#include "native/signing_key.h"

#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace libresign::test {

struct TestConfig;

/// Reads the card's PINs, with their counters, without presenting one.
using PinCounter = std::function<std::vector<LibreSCRS::Plugin::PinStatusEntry>()>;

/// @p key, which presents a PIN with every signature, behind @p counter: it is
/// read before each one, and below 3 known tries left the signature fails with
/// SignFailureKind::PinFailed and @p key is not asked.
std::unique_ptr<SigningKey> guardedByCounter(PinCounter counter, std::unique_ptr<SigningKey> key);

/// The signing key of the card in @p config's reader, reached as production
/// reaches it: a session on the reader (with LIBRESCRS_TEST_CAN deposited for
/// PACE when set), the first plugin that claims the card and reads a signing
/// key from it, and that key -- the one labelled @p config.keyAlias, else the
/// first; LIBRESCRS_TEST_PIN_REF narrows it to the keys under one PIN, and a
/// card with several PINs is refused without either (pin_guard.h). The key is
/// @ref guardedByCounter, so a card that does not report its counter signs
/// nothing, and one whose driver loses the counter with an accepted PIN (the
/// first-generation eID) signs once per key opened. Null, with @p skipReason
/// filled, when there is no such key.
std::unique_ptr<SigningKey> openCardSigningKey(const TestConfig& config, std::string& skipReason);

} // namespace libresign::test
