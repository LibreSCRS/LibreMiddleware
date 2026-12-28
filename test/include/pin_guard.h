// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
//
// PIN-guard pattern for real-card tests:
// - g_pinFailed shared across the test binary
// - SKIP_IF_PIN_FAILED first line of every real-card test
// - LOGIN_OR_ABORT wraps real-card C_Login; aborts the suite on PIN
//   failure so the retry counter cannot be exhausted by repeat tests.
// - chooseSigningCertificate names the key a case signs with, and refuses a
//   card whose keys are under several PINs unless the case says which.
// - DEPOSIT_PIN_OR_SKIP hands a plugin the PIN only for a card whose retry
//   counter is known to stand at 3 or more; a case that uses it needs no
//   earlier case to have checked the counter, so it is safe run on its own.

#pragma once

#include "pin_failed_latch.h"

#include <gtest/gtest.h>

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace LibreSCRS::Tests::E2E {

[[nodiscard]] inline std::string env(const char* name)
{
    const char* v = std::getenv(name);
    return v ? std::string{v} : std::string{};
}

#define REQUIRE_ENV(NAME)                                                                                              \
    do {                                                                                                               \
        if (::LibreSCRS::Tests::E2E::env(NAME).empty())                                                                \
            GTEST_SKIP() << "Missing env: " #NAME;                                                                     \
    } while (0)

/// @brief Marks the PIN-failed flag so subsequent tests skip rather than retry.
///        Aborts the test immediately. Three consecutive PIN failures permanently
///        block most cards — this guard prevents that scenario in the test suite.
inline void markPinFailedAndAbort(int line, const std::string& detail)
{
    g_pinFailed.store(true, std::memory_order_relaxed);
    FAIL() << "PIN failure at line " << line << ": " << detail
           << " — aborting suite to prevent retry-counter exhaustion.";
}

#define LOGIN_OR_ABORT(rv, slotID, mechName)                                                                           \
    do {                                                                                                               \
        if ((rv) != CKR_OK) {                                                                                          \
            ::LibreSCRS::Tests::E2E::markPinFailedAndAbort(__LINE__, std::string{"slot="} + std::to_string(slotID) +   \
                                                                         " mech=" + (mechName));                       \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

/// The tries a card's PIN must have left before a test presents it: a card
/// that has lost one already is not spent further by a test run.
inline constexpr int kPinTriesNeeded = 3;

/// The fewest tries left on any PIN a private-key operation could spend one
/// of, when that is known without presenting a PIN.
///
/// The plugin API does not say which PIN protects which key, so this is a
/// floor over every PIN the key could ask for -- each entry of @p pins that
/// is neither a PUK nor a CAN: the retry counter the plugin reports for it,
/// else @p operatorCount, the text of LIBRESCRS_TEST_PIN_TRIES_LEFT (what the
/// operator read off the card, without presenting a PIN, for the PIN the key
/// asks for). The operator's count is part of the floor whenever it is given.
/// Nothing when such a PIN has neither, when @p pins lists no such PIN and no
/// count is given, or when the count is given and is not a whole number.
[[nodiscard]] inline std::optional<int> knownPinTriesLeft(const std::vector<LibreSCRS::Plugin::PinStatusEntry>& pins,
                                                          const char* operatorCount)
{
    std::optional<int> operatorTries;
    if (operatorCount != nullptr && *operatorCount != '\0') {
        const std::string_view text{operatorCount};
        int value = 0;
        const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
        if (error != std::errc{} || end != text.data() + text.size() || value < 0)
            return std::nullopt;
        operatorTries = value;
    }
    std::optional<int> fewest = operatorTries;
    for (const auto& entry : pins) {
        if (entry.kind == LibreSCRS::Plugin::PinKind::Puk || entry.kind == LibreSCRS::Plugin::PinKind::Can)
            continue;
        const std::optional<int> tries = entry.retriesLeft ? entry.retriesLeft : operatorTries;
        if (!tries)
            return std::nullopt;
        fewest = fewest ? std::min(*fewest, *tries) : *tries;
    }
    return fewest;
}

/// The key @p certificate names among @p keys, when a PIN protects that key
/// and the key names the PIN -- the only key a real-card case deposits a PIN
/// for. nullptr otherwise.
[[nodiscard]] inline const LibreSCRS::Plugin::KeyData*
pinProtectedKeyOf(const std::vector<LibreSCRS::Plugin::KeyData>& keys,
                  const LibreSCRS::Plugin::CertificateData& certificate)
{
    if (!certificate.key)
        return nullptr;
    for (const auto& key : keys) {
        if (key.id == *certificate.key)
            return key.protection == LibreSCRS::Plugin::KeyProtection::Pin && key.pin ? &key : nullptr;
    }
    return nullptr;
}

/// What a real-card case signs with. At most one of @ref certificate and
/// @ref refusal is set; neither when the card offers nothing that fits.
struct SigningChoice
{
    const LibreSCRS::Plugin::CertificateData* certificate = nullptr;
    const LibreSCRS::Plugin::KeyData* key = nullptr; ///< the key @ref certificate names
    std::string refusal;                             ///< why the case must not go on with this card
};

/// The first of @p certificates whose key a PIN protects: only the one
/// labelled @p label when that is not empty, and only a key under the PIN
/// @p pinReference names (the text of LIBRESCRS_TEST_PIN_REF: the reference
/// byte in hexadecimal, "86" or "0x86") when that is given.
///
/// A case has one PIN to present. On a card with more than one, taking the
/// first key would present it for a PIN it may not be the value of and spend a
/// try. So such a card is refused until a label or a reference says which, and
/// every PIN counts: one that a key or @p pins names, whether or not a
/// certificate leads to it, because the certificate the case was meant for may
/// be the one that was not read. The same for a reference that cannot be read.
[[nodiscard]] inline SigningChoice
chooseSigningCertificate(const std::vector<LibreSCRS::Plugin::CertificateData>& certificates,
                         const std::vector<LibreSCRS::Plugin::KeyData>& keys,
                         const std::vector<LibreSCRS::Plugin::PinStatusEntry>& pins, std::string_view label,
                         const char* pinReference)
{
    const auto refused = [](std::string why) {
        SigningChoice choice;
        choice.refusal = std::move(why);
        return choice;
    };
    static constexpr const char* kSeveralPins =
        "the card has more than one PIN; name the one the test's PIN is the value of with LIBRESCRS_TEST_PIN_REF";

    std::optional<std::uint8_t> reference;
    if (pinReference != nullptr && *pinReference != '\0') {
        std::string_view text{pinReference};
        if (text.starts_with("0x"))
            text.remove_prefix(2);
        std::uint8_t value = 0;
        const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value, 16);
        if (error != std::errc{} || end != text.data() + text.size())
            return refused("LIBRESCRS_TEST_PIN_REF is not a reference byte in hexadecimal");
        reference = value;
    }
    if (!reference && label.empty()) {
        std::set<LibreSCRS::Plugin::PinId> named;
        for (const auto& key : keys) {
            if (key.pin)
                named.insert(*key.pin);
        }
        for (const auto& entry : pins) {
            if (entry.kind != LibreSCRS::Plugin::PinKind::Puk && entry.kind != LibreSCRS::Plugin::PinKind::Can)
                named.insert(entry.id);
        }
        if (named.size() > 1)
            return refused(kSeveralPins);
    }
    SigningChoice choice;
    for (const auto& certificate : certificates) {
        if (!label.empty() && certificate.label != label)
            continue;
        const auto* key = pinProtectedKeyOf(keys, certificate);
        if (key == nullptr || (reference && key->pin->reference != *reference))
            continue;
        if (choice.key == nullptr) {
            choice.certificate = &certificate;
            choice.key = key;
        } else if (*choice.key->pin != *key->pin) {
            return refused(kSeveralPins);
        }
    }
    return choice;
}

/// Deposits @p pin with @p plugin under @p depositFor -- the PIN the key of
/// the next private-key operation on @p session names -- only when
/// knownPinTriesLeft says at least kPinTriesNeeded. Otherwise nothing is
/// deposited, g_pinFailed is latched and the answer is false: no PIN reaches
/// a card whose counter nobody read. A plugin that does not take the deposit
/// answers false the same way.
[[nodiscard]] inline bool depositPinIfTriesKnown(LibreSCRS::Plugin::CardPlugin& plugin,
                                                 LibreSCRS::SmartCard::CardSession& session,
                                                 const std::vector<LibreSCRS::Plugin::PinStatusEntry>& pins,
                                                 const LibreSCRS::Plugin::PinId& depositFor, std::string_view pin,
                                                 const char* operatorCount)
{
    const auto triesLeft = knownPinTriesLeft(pins, operatorCount);
    if (!triesLeft || *triesLeft < kPinTriesNeeded) {
        g_pinFailed.store(true, std::memory_order_relaxed);
        return false;
    }
    if (!plugin.depositPin(session, depositFor, LibreSCRS::Secure::String{pin})) {
        g_pinFailed.store(true, std::memory_order_relaxed);
        return false;
    }
    return true;
}

/// The one way a real-card case hands its PIN to a plugin, under the PIN
/// @p depositFor the key it is about to use names. @p operatorCount
/// is the text of LIBRESCRS_TEST_PIN_TRIES_LEFT for a case that accepts the
/// operator's reading, nullptr for one that takes the plugin's counter only.
#define DEPOSIT_PIN_OR_SKIP(plugin, session, pins, depositFor, pin, operatorCount)                                     \
    do {                                                                                                               \
        if (!::LibreSCRS::Tests::E2E::depositPinIfTriesKnown((plugin), (session), (pins), (depositFor), (pin),         \
                                                             (operatorCount)))                                         \
            GTEST_SKIP() << "the PIN's tries left are not known to be at least 3 -- no counter from the plugin "       \
                            "for a PIN the key could ask for, and no usable operator's count where the case "          \
                            "accepts one; no PIN is sent";                                                             \
    } while (0)

} // namespace LibreSCRS::Tests::E2E
