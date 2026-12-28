// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief Unit tests for the @ref LibreSCRS::Plugin::CardPlugin credential-
///        lifecycle base defaults @ref
///        LibreSCRS::Plugin::CardPlugin::activateTransportPin, @ref
///        LibreSCRS::Plugin::CardPlugin::activateSigningKey, @ref
///        LibreSCRS::Plugin::CardPlugin::unblockPIN and @ref
///        LibreSCRS::Plugin::CardPlugin::depositPin, and for the defaults of
///        the two key reads @ref LibreSCRS::Plugin::CardPlugin::readKeys and
///        @ref LibreSCRS::Plugin::CardPlugin::readKeyUse.
///
/// A plugin that does not override the lifecycle virtuals must surface
/// @ref LibreSCRS::Plugin::PINResultOutcome::Unsupported, so a caller can
/// distinguish "plugin did not implement activation" from a genuine
/// card-side failure — the same safe-default contract already pinned for
/// @c changePIN.
///
/// The defaults receive a real detached @ref
/// LibreSCRS::SmartCard::CardSession via the LM-internal test factory (the
/// @c LIBRESCRS_INTERNAL_BUILD define + @c LibreSCRS_SmartCard_TestHelpers
/// archive are wired in the CMakeLists), rather than a synthesised null
/// reference: the Unsupported default never dereferences the session, but a
/// real reference keeps the test free of UB.

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <gtest/gtest.h>

#include <optional>
#include <span>
#include <vector>

namespace {
using namespace LibreSCRS::Plugin;

/// @brief Minimal concrete @ref CardPlugin overriding only the pure virtuals,
///        so the base credential-lifecycle defaults are exercised directly;
///        the PIN-lifecycle virtuals are inherited from the base.
class BareCardPlugin final : public CardPlugin
{
public:
    BareCardPlugin()
    {
        setIdentity("bare", 0);
    }

    CardCapabilities capabilities() const override
    {
        return CardCapabilities::PKI;
    }

    std::span<const Atr> supportedAtrs() const noexcept override
    {
        return {};
    }

protected:
    ReadResult doReadCard(LibreSCRS::SmartCard::CardSession& /*session*/, GroupCallback /*onGroup*/) const override
    {
        return ReadResult::ok({});
    }
};
} // namespace

TEST(PinLifecycleVirtuals, BaseActivateTransportPinIsUnsupported)
{
    BareCardPlugin plugin;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("test-reader");
    ASSERT_NE(session, nullptr);

    const LibreSCRS::Secure::String transportValue{"000000"};
    const LibreSCRS::Secure::String newPin{"123456"};
    auto r = plugin.activateTransportPin(*session, PinId{0x92, PinScope::Application, {}}, transportValue, newPin);
    EXPECT_EQ(r.outcome, PINResultOutcome::Unsupported);
}

TEST(PinLifecycleVirtuals, BaseActivateSigningKeyIsUnsupported)
{
    BareCardPlugin plugin;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("test-reader");
    ASSERT_NE(session, nullptr);

    const LibreSCRS::Secure::String signPin{"123456"};
    auto r = plugin.activateSigningKey(*session, KeyId{}, signPin);
    EXPECT_EQ(r.outcome, PINResultOutcome::Unsupported);
}

TEST(PinLifecycleVirtuals, BaseReadKeysIsEmpty)
{
    BareCardPlugin plugin;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("test-reader");
    ASSERT_NE(session, nullptr);

    std::vector<KeyData> keys{KeyData{}};
    keys = plugin.readKeys(*session);
    EXPECT_TRUE(keys.empty());
}

TEST(PinLifecycleVirtuals, BaseReadKeyUseIsEmpty)
{
    BareCardPlugin plugin;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("test-reader");
    ASSERT_NE(session, nullptr);

    std::optional<KeyUse> use{KeyUse{}};
    use = plugin.readKeyUse(*session, KeyId{});
    EXPECT_FALSE(use.has_value());
}

// An empty new PIN means "no new PIN"; the default refuses either form alike.
TEST(PinLifecycleVirtuals, BaseUnblockPinIsUnsupported)
{
    BareCardPlugin plugin;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("test-reader");
    ASSERT_NE(session, nullptr);

    const PinId pin{0x81, PinScope::Global, {}};
    const PinId puk{0x82, PinScope::Global, {}};
    const LibreSCRS::Secure::String pukValue{"12345678"};
    auto r = plugin.unblockPIN(*session, pin, puk, pukValue, LibreSCRS::Secure::String{});
    EXPECT_EQ(r.outcome, PINResultOutcome::Unsupported);

    const LibreSCRS::Secure::String newPin{"123456"};
    r = plugin.unblockPIN(*session, pin, puk, pukValue, newPin);
    EXPECT_EQ(r.outcome, PINResultOutcome::Unsupported);
}

// A plugin that keeps no PIN cannot take one, and has nothing to erase: the
// answer says whether its state is the one that was asked for.
TEST(PinLifecycleVirtuals, BaseDepositPinTakesNothingAndErasesNothing)
{
    BareCardPlugin plugin;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("test-reader");
    ASSERT_NE(session, nullptr);

    const PinId pin{0x81, PinScope::Global, {}};
    EXPECT_FALSE(plugin.depositPin(*session, pin, LibreSCRS::Secure::String{"1"}));
    EXPECT_TRUE(plugin.depositPin(*session, pin, LibreSCRS::Secure::String{}));
}

// A plugin without these entry points answers an empty value as it answers
// any other: it does not have the entry point. The refusal of an empty value
// belongs to the plugins that would otherwise send something.
TEST(PinLifecycleVirtuals, BaseEntryPointsAnswerAnEmptySecretAsUnsupported)
{
    BareCardPlugin plugin;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("test-reader");
    ASSERT_NE(session, nullptr);

    const PinId pin{0x81, PinScope::Global, {}};
    const PinId puk{0x82, PinScope::Global, {}};
    const LibreSCRS::Secure::String none{};
    const LibreSCRS::Secure::String value{"123456"};

    EXPECT_EQ(plugin.changePIN(*session, pin, none, value).outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(plugin.changePIN(*session, pin, value, none).outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(plugin.activateTransportPin(*session, pin, none, value).outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(plugin.activateTransportPin(*session, pin, value, none).outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(plugin.activateSigningKey(*session, KeyId{}, none).outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(plugin.unblockPIN(*session, pin, puk, none, value).outcome, PINResultOutcome::Unsupported);
}
