// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/SmartCard/CardSession.h>

#include <chrono>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

/// @file
/// @brief Opening a session on a reader that may be busy, and the words for
///        what was read, once.
///
/// The hardware tests and the card mapping tool both read a real card through
/// a plugin and print what they got. One copy, so that the same state of a
/// card reads the same in a test log and in a generated map.

namespace LibreSCRS::Internal::Plugin {

/// A reader another client holds is asked again this many times, this far
/// apart, before it is given up on.
inline constexpr int kBusyRetries = 2;
inline constexpr std::chrono::milliseconds kBusyWait{500};

/// Opens @p reader; a reader another client holds is asked again, a fixed
/// number of times.
inline std::expected<SmartCard::CardSession, SmartCard::OpenError> openSession(const std::string& reader)
{
    using SmartCard::CardSession;
    using SmartCard::OpenError;
    auto session = CardSession::open(reader);
    for (int retry = 0; retry < kBusyRetries && !session && session.error().kind == OpenError::Kind::SessionRefused;
         ++retry) {
        std::this_thread::sleep_for(kBusyWait);
        session = CardSession::open(reader);
    }
    return session;
}

inline std::string_view text(LibreSCRS::Plugin::PinState s)
{
    using LibreSCRS::Plugin::PinState;
    switch (s) {
    case PinState::Unknown:
        return "Unknown";
    case PinState::Transport:
        return "Transport";
    case PinState::Operational:
        return "Operational";
    case PinState::NeedsChange:
        return "NeedsChange";
    case PinState::Blocked:
        return "Blocked";
    }
    return "?";
}

inline std::string_view text(SmartCard::OpenError::Kind k)
{
    using SmartCard::OpenError;
    switch (k) {
    case OpenError::Kind::ReaderUnavailable:
        return "the reader is not available";
    case OpenError::Kind::NoCardPresent:
        return "no card";
    case OpenError::Kind::ProtocolError:
        return "the card did not negotiate a protocol";
    case OpenError::Kind::SessionRefused:
        return "another client holds the card";
    }
    return "?";
}

/// A number the card did not give is "-", never a number.
template <typename Number>
std::string text(const std::optional<Number>& n)
{
    return n ? std::to_string(*n) : std::string{"-"};
}

} // namespace LibreSCRS::Internal::Plugin
