// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The shared pkcs15-plugin rig tested on its own: what its command-log
// helpers count as a read, and that a session it puts under secure messaging
// really is under it. Every test that asserts something "under secure
// messaging" leans on the second; without it such a test would pass on a
// plain session too.

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/SmProtocolRequest.h>

#include "Pkcs15PluginRig.h"

#include <apdu.h>

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <utility>
#include <variant>
#include <vector>

namespace {

using LibreSCRS::Auth::PreReadAuthMethod;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::SmartCard::PaceRequest;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::TestSupport::commandsOtherThanReads;
using LibreSCRS::TestSupport::isCardRead;
using LibreSCRS::TestSupport::loadPkcs15Plugin;
using LibreSCRS::TestSupport::makeUnknownRig;
using LibreSCRS::TestSupport::noSelectBetween;
using LibreSCRS::TestSupport::underSecureMessaging;

APDUCommand command(std::uint8_t ins, std::vector<std::uint8_t> data = {})
{
    APDUCommand cmd{};
    cmd.ins = ins;
    cmd.data = std::move(data);
    return cmd;
}

// SELECT, GET DATA, VERIFY without data, SELECT, CHANGE REFERENCE DATA.
std::vector<APDUCommand> selectGetDataVerifySelectChange()
{
    return {command(0xA4, {0x3F, 0x00}), command(0xCB), command(0x20), command(0xA4, {0x0D, 0xF5}),
            command(0x24, {0x31, 0x32})};
}

} // namespace

TEST(Pkcs15PluginRig, SelectReadBinaryAndGetDataAreReads)
{
    EXPECT_TRUE(isCardRead(command(0xA4)));
    EXPECT_TRUE(isCardRead(command(0xB0)));
    EXPECT_TRUE(isCardRead(command(0xCB)));
    // VERIFY is not a read, with or without data: the form without data
    // asks the card about a PIN.
    EXPECT_FALSE(isCardRead(command(0x20)));
    EXPECT_FALSE(isCardRead(command(0x20, {0x31})));
    EXPECT_FALSE(isCardRead(command(0x24)));
}

TEST(Pkcs15PluginRig, CommandsOtherThanReadsKeepsVerifyWithoutData)
{
    const auto log = selectGetDataVerifySelectChange();

    const auto rest = commandsOtherThanReads(log, 0);
    ASSERT_EQ(rest.size(), 2u);
    EXPECT_EQ(rest[0].ins, 0x20);
    EXPECT_TRUE(rest[0].data.empty());
    EXPECT_EQ(rest[1].ins, 0x24);
    EXPECT_EQ(rest[1].data, (std::vector<std::uint8_t>{0x31, 0x32}));

    // Counted from a mark on: what came before it is not looked at.
    const auto afterVerify = commandsOtherThanReads(log, 3);
    ASSERT_EQ(afterVerify.size(), 1u);
    EXPECT_EQ(afterVerify[0].ins, 0x24);
    EXPECT_TRUE(commandsOtherThanReads(log, log.size()).empty());
}

TEST(Pkcs15PluginRig, NoSelectBetweenSeesTheSelectInside)
{
    const auto log = selectGetDataVerifySelectChange();
    const std::size_t verify = 2;
    const std::size_t change = 4;

    EXPECT_FALSE(noSelectBetween(log, verify, change));
    // GET DATA to VERIFY: adjacent, nothing between them.
    EXPECT_TRUE(noSelectBetween(log, 1, verify));
    // The ends are the two commands asked about, not part of what is
    // between them: the SELECT at either end does not count.
    EXPECT_TRUE(noSelectBetween(log, 0, 2));
    EXPECT_TRUE(noSelectBetween(log, 2, 3));
}

TEST(Pkcs15PluginRig, TheRigReallyIsUnderSecureMessaging)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    // The control: the same rig as it comes, plain.
    auto plain = makeUnknownRig("Pkcs15 Rig Plain Reader 0");
    EXPECT_EQ(plugin->preReadAuth(*plain.session), PreReadAuthMethod::None);
    EXPECT_FALSE(plain.session->activatedProtocol().has_value());

    auto rig = underSecureMessaging(makeUnknownRig("Pkcs15 Rig Secure Messaging Reader 0"), *plugin);
    EXPECT_EQ(plugin->preReadAuth(*rig.session), PreReadAuthMethod::Can);

    const auto entries = plugin->getPINList(*rig.session);

    // The listing went through the installed channel and reached the card:
    // it read the profile and found the card's PIN.
    EXPECT_FALSE(rig.card->log.empty());
    EXPECT_EQ(entries.size(), 1u);
    // And that channel is still the one the session holds: the plugin asked
    // for secure messaging and was served by it, not by a channel built anew.
    const auto protocol = rig.session->activatedProtocol();
    ASSERT_TRUE(protocol.has_value());
    EXPECT_TRUE(std::holds_alternative<PaceRequest>(*protocol));
    EXPECT_TRUE(rig.session->hasLiveSecureChannel());
}
