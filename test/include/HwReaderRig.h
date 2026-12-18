// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once

// What the tests that read a real card through the plugins share: the
// environment, the readers and how a session on one is opened, how the plugin
// of a card is found, how an identity and a PIN's state are printed, and how
// a judge's findings are reported. One copy for every such test binary.

#include <gtest/gtest.h>

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <pcsc_connection.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace LibreSCRS::TestSupport::HwReaderRig {

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::Plugin::UnblockStyle;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::OpenError;

inline std::optional<std::string> envOpt(std::string_view name)
{
    const char* v = std::getenv(std::string{name}.c_str());
    if (v == nullptr || v[0] == '\0')
        return std::nullopt;
    return std::string{v};
}

inline std::string hex(std::span<const std::uint8_t> bytes)
{
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const std::uint8_t b : bytes) {
        out.push_back(kDigits[b >> 4]);
        out.push_back(kDigits[b & 0x0F]);
    }
    return out;
}

inline std::string_view text(KeyProtection p)
{
    switch (p) {
    case KeyProtection::Unknown:
        return "Unknown";
    case KeyProtection::None:
        return "None";
    case KeyProtection::Pin:
        return "Pin";
    }
    return "?";
}

inline std::string_view text(PinScope s)
{
    switch (s) {
    case PinScope::Global:
        return "Global";
    case PinScope::Application:
        return "Application";
    case PinScope::Df:
        return "Df";
    }
    return "?";
}

inline std::string_view text(PinKind k)
{
    switch (k) {
    case PinKind::Unknown:
        return "Unknown";
    case PinKind::UserPin:
        return "UserPin";
    case PinKind::SignPin:
        return "SignPin";
    case PinKind::Puk:
        return "Puk";
    case PinKind::Can:
        return "Can";
    }
    return "?";
}

inline std::string_view text(PinState s)
{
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

inline std::string_view text(UnblockStyle s)
{
    switch (s) {
    case UnblockStyle::Unknown:
        return "Unknown";
    case UnblockStyle::ResetOnly:
        return "ResetOnly";
    case UnblockStyle::SetsNewPin:
        return "SetsNewPin";
    case UnblockStyle::UnblockAndChange:
        return "UnblockAndChange";
    }
    return "?";
}

inline std::string_view text(PinRecovery r)
{
    switch (r) {
    case PinRecovery::Unknown:
        return "Unknown";
    case PinRecovery::HolderViaPuk:
        return "HolderViaPuk";
    case PinRecovery::IssuerProcess:
        return "IssuerProcess";
    case PinRecovery::None:
        return "None";
    }
    return "?";
}

inline std::string_view text(OpenError::Kind k)
{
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

template <typename Number>
std::string text(const std::optional<Number>& n)
{
    return n ? std::to_string(*n) : std::string{"-"};
}

inline std::string text(const PinId& pin)
{
    std::string out =
        "ref=" + hex(std::array<std::uint8_t, 1>{pin.reference}) + " scope=" + std::string{text(pin.scope)};
    if (!pin.dfPath.empty())
        out += " path=" + hex(pin.dfPath);
    return out;
}

inline std::string text(const std::optional<PinId>& pin)
{
    return pin ? text(*pin) : std::string{"-"};
}

inline const PinStatusEntry* pinById(const std::vector<PinStatusEntry>& pins, const PinId& id)
{
    const auto it = std::ranges::find(pins, id, &PinStatusEntry::id);
    return it == pins.end() ? nullptr : &*it;
}

// The readers a test looks at: every reader, or the one LIBRESCRS_TEST_READER
// names exactly.
inline std::vector<std::string> readersUnderTest()
{
    auto readers = LibreSCRS::SmartCard::Internal::PCSCConnection::listReaders().value_or(std::vector<std::string>{});
    if (const auto only = envOpt("LIBRESCRS_TEST_READER"))
        std::erase_if(readers, [&](const std::string& name) { return name != *only; });
    return readers;
}

// A reader another client holds is asked again this many times, this far
// apart, before it is given up on.
inline constexpr int kBusyRetries = 2;
inline constexpr std::chrono::milliseconds kBusyWait{500};

// Opens @p reader; a reader another client holds is asked again, a fixed
// number of times.
inline std::expected<CardSession, OpenError> openSession(const std::string& reader)
{
    auto session = CardSession::open(reader);
    for (int retry = 0; retry < kBusyRetries && !session && session.error().kind == OpenError::Kind::SessionRefused;
         ++retry) {
        std::this_thread::sleep_for(kBusyWait);
        session = CardSession::open(reader);
    }
    return session;
}

// The plugin @p id among those that claim the card of @p session; empty when
// it does not serve the card.
inline std::shared_ptr<CardPlugin> pluginFor(const CardPluginService& registry, CardSession& session,
                                             std::string_view id)
{
    for (const auto& candidate : registry.findAllCandidates(session.atr(), session)) {
        if (std::string_view{candidate->pluginId()} == id)
            return candidate;
    }
    return nullptr;
}

// What a judge found wrong; empty when the reading holds.
using Findings = std::vector<std::string>;

inline void report(const Findings& findings)
{
    for (const auto& finding : findings)
        ADD_FAILURE() << finding;
}

inline bool mentions(const Findings& findings, std::string_view needle)
{
    return std::ranges::any_of(findings, [&](const std::string& f) { return f.find(needle) != std::string::npos; });
}

} // namespace LibreSCRS::TestSupport::HwReaderRig
