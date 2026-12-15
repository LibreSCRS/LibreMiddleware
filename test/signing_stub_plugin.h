// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Secure/String.h>

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace LibreSCRS::TestSupport {

/// A PKI card plugin that never touches a card. It records what a host asks of
/// it -- every PIN deposit and every sign, in order -- and answers sign from
/// @ref respond (NotImplemented when unset). readKeys reports @ref keys: one
/// synthetic key a PIN protects, unless a test sets others. Tests that only
/// need a plugin object to hand to the signing service use it as it is.
class SigningStubPlugin : public LibreSCRS::Plugin::CardPlugin
{
public:
    struct SignCall
    {
        LibreSCRS::Plugin::KeyId key;
        LibreSCRS::Plugin::SignMechanism mechanism = LibreSCRS::Plugin::SignMechanism::RSA_PKCS;
        std::vector<std::uint8_t> data;
    };

    /// One call of depositPin: the PIN it named, and whether it erased.
    struct DepositCall
    {
        LibreSCRS::Plugin::PinId pin;
        bool erase = false;
    };

    /// The PIN the synthetic key names.
    [[nodiscard]] static LibreSCRS::Plugin::PinId syntheticPin()
    {
        return LibreSCRS::Plugin::PinId{0x01, LibreSCRS::Plugin::PinScope::Global, {}};
    }

    /// The stub's one key: an identity of 0x45 bytes, protected by
    /// @ref syntheticPin, offered for signing.
    [[nodiscard]] static LibreSCRS::Plugin::KeyData syntheticKey()
    {
        LibreSCRS::Plugin::KeyData key;
        key.id.bytes.fill(0x45);
        key.label = "Stub key";
        key.cardId = {0x45};
        key.protection = LibreSCRS::Plugin::KeyProtection::Pin;
        key.pin = syntheticPin();
        key.canSign = true;
        return key;
    }

    explicit SigningStubPlugin(
        LibreSCRS::Plugin::CardCapabilities capabilities = LibreSCRS::Plugin::CardCapabilities::PKI)
        : caps(capabilities)
    {
        setIdentity("stub-pki", /*priority=*/1000);
    }

    LibreSCRS::Plugin::CardCapabilities capabilities() const override
    {
        return caps;
    }

    std::span<const LibreSCRS::Plugin::Atr> supportedAtrs() const noexcept override
    {
        static constexpr std::array<LibreSCRS::Plugin::Atr, 0> kAtrs{};
        return kAtrs;
    }

    LibreSCRS::Plugin::ReadResult doReadCard(LibreSCRS::SmartCard::CardSession&, GroupCallback) const override
    {
        return LibreSCRS::Plugin::ReadResult::ok(LibreSCRS::Plugin::CardData{});
    }

    void setCredentials(LibreSCRS::SmartCard::CardSession&, std::string_view key,
                        const LibreSCRS::Secure::String& value) override
    {
        events.push_back("credential:" + std::string(key) + (value.view().empty() ? ":erase" : ":deposit"));
    }

    /// The answer to each sign; may throw, as a card's transport can.
    std::function<LibreSCRS::Plugin::SignResult(const SignCall&)> respond;
    /// What depositPin answers for a value it is asked to hold.
    bool takesDeposits = true;
    /// What readKeys reports.
    std::vector<LibreSCRS::Plugin::KeyData> keys{syntheticKey()};

    /// In order: "pin:deposit", "pin:erase", "sign"; a setCredentials call
    /// is "credential:<key>:deposit" or "credential:<key>:erase".
    mutable std::vector<std::string> events;
    mutable std::vector<SignCall> signCalls;
    /// Every depositPin call, in order.
    std::vector<DepositCall> depositCalls;
    /// The PIN value currently deposited; empty after an erase.
    std::string depositedPin;

    [[nodiscard]] int count(std::string_view event) const
    {
        int n = 0;
        for (const auto& e : events)
            n += (e == event) ? 1 : 0;
        return n;
    }

protected:
    LibreSCRS::Plugin::SignResult doSign(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::KeyId& key,
                                         std::span<const std::uint8_t> data,
                                         LibreSCRS::Plugin::SignMechanism mechanism) const override
    {
        events.emplace_back("sign");
        signCalls.push_back(SignCall{key, mechanism, std::vector<std::uint8_t>(data.begin(), data.end())});
        if (respond)
            return respond(signCalls.back());
        LibreSCRS::Plugin::SignResult r;
        r.outcome = LibreSCRS::Plugin::SignResultOutcome::NotImplemented;
        return r;
    }

    std::vector<LibreSCRS::Plugin::KeyData> doReadKeys(LibreSCRS::SmartCard::CardSession&) const override
    {
        return keys;
    }

    bool doDepositPin(LibreSCRS::SmartCard::CardSession&, const LibreSCRS::Plugin::PinId& pin,
                      const LibreSCRS::Secure::String& value) override
    {
        const bool erase = value.view().empty();
        events.emplace_back(erase ? "pin:erase" : "pin:deposit");
        depositCalls.push_back(DepositCall{pin, erase});
        if (!erase && !takesDeposits)
            return false;
        depositedPin = std::string(value.view());
        return true;
    }

private:
    LibreSCRS::Plugin::CardCapabilities caps;
};

} // namespace LibreSCRS::TestSupport
