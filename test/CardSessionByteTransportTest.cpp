// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief The byte-level transport of @ref LibreSCRS::SmartCard::CardSession:
///        @c transmit, @c transmitRaw, the transaction and reconnect calls, the
///        channel accessors and @c generation.
///
/// A detached session stands in for the card. Its connection counts the two
/// ways a command can reach the wire: the typed transmit (the plain path,
/// which completes a chained answer) and the raw single exchange. A fake
/// channel counts what the secure-messaging path carries.

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/SecureChannel/ChannelErrors.h>
#include <LibreSCRS/Plugin/SessionKey.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/detail/ChannelInjection.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>

#include <apdu.h>
#include <fake_channel.h>
#include <pcsc_connection.h>
#include <session_access.h>
#include <smartcard/session_connection.h>
#include <LibreSCRS_internal/SecureChannel/SessionChannel.h>
#include <LibreSCRS_internal/SecureChannel/detail/ChannelStateMutator.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <span>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

namespace {

using LibreSCRS::SecureChannel::ChannelActivationError;
using LibreSCRS::SecureChannel::ChannelState;
using LibreSCRS::SecureChannel::TestSupport::FakeChannel;
using LibreSCRS::SmartCard::ActiveChannelHolder;
using LibreSCRS::SmartCard::AppletAid;
using LibreSCRS::SmartCard::BacRequest;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::PaceRequest;
using LibreSCRS::SmartCard::SmProtocolRequest;
using LibreSCRS::SmartCard::detail::ChannelInjector;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::SmartCard::Testing::SessionAccess;
using Bytes = std::vector<std::uint8_t>;

const AppletAid kAid{0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01};
const AppletAid kOtherAid{0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35};
const Bytes kSelectMf{0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00};

// SELECT by AID with an Le: a case 4 command.
const Bytes kSelect{0x00, 0xA4, 0x04, 0x00, 0x02, 0x3F, 0x00, 0x00};

// Aborts the process if the body does not finish in time: a call that took
// the session mutex on the thread holding the holder would hang forever.
class Watchdog
{
public:
    explicit Watchdog(std::chrono::milliseconds deadline)
    {
        thread = std::thread([this, deadline] {
            const auto start = std::chrono::steady_clock::now();
            while (!done.load(std::memory_order_acquire)) {
                if (std::chrono::steady_clock::now() - start > deadline) {
                    std::fputs("byte transport test watchdog tripped: a call deadlocked on the session mutex\n",
                               stderr);
                    std::abort();
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
            }
        });
    }
    ~Watchdog()
    {
        done.store(true, std::memory_order_release);
        thread.join();
    }
    Watchdog(const Watchdog&) = delete;
    Watchdog& operator=(const Watchdog&) = delete;

private:
    std::atomic<bool> done{false};
    std::thread thread;
};

class CardSessionByteTransportTest : public ::testing::Test
{
protected:
    // The call was refused with @p kind, so nothing was sent.
    static void expectRefused(const std::expected<Bytes, LibreSCRS::SmartCard::TransportError>& r,
                              LibreSCRS::SmartCard::TransportError::Kind kind)
    {
        ASSERT_FALSE(r.has_value());
        EXPECT_EQ(r.error().kind, kind);
    }

    void SetUp() override
    {
        session = SessionAccess::detached("byte-transport-reader");
        auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*session);
        conn.setTransmitFilter([this](const APDUCommand& cmd) {
            plainCommands.push_back(cmd.toBytes());
            return plainAnswer;
        });
        conn.setDetachedRawResponder([this](std::span<const std::uint8_t> bytes) {
            rawCommands.emplace_back(bytes.begin(), bytes.end());
            return rawAnswer;
        });
    }

    FakeChannel* install(ChannelState state, bool carriesSm, std::optional<SmProtocolRequest> recorded = std::nullopt)
    {
        auto channel = std::make_unique<FakeChannel>(kAid, state, carriesSm);
        auto* observer = channel.get();
        ChannelInjector::installForTesting(*session, std::move(channel), std::move(recorded));
        return observer;
    }

    // Plain SELECTs of @p aid by DF name.
    [[nodiscard]] int plainSelectsOf(const AppletAid& aid) const
    {
        int count = 0;
        for (const auto& c : plainCommands) {
            if (c.size() >= 5 + aid.size() && c[1] == 0xA4 && c[2] == 0x04 && c[4] == aid.size() &&
                std::ranges::equal(aid.bytes(), std::span(c).subspan(5, aid.size()))) {
                ++count;
            }
        }
        return count;
    }

    void activatePlain(const AppletAid& aid)
    {
        auto holder = session->activateChannelFor(aid, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
    }

    std::shared_ptr<CardSession> session;
    std::vector<Bytes> plainCommands;
    std::vector<Bytes> rawCommands;
    APDUResponse plainAnswer{{0x01, 0x02}, 0x90, 0x00};
    APDUResponse rawAnswer{{0x0A}, 0x90, 0x00};
};

TEST_F(CardSessionByteTransportTest, ACommandGoesThroughTheLiveTunnel)
{
    auto* channel = install(ChannelState::Open, /*carriesSm=*/true);
    channel->transmitHandler = [](const APDUCommand&) { return APDUResponse{{0xC0, 0xDE}, 0x90, 0x00}; };

    const auto answer = session->transmit(kSelect);

    EXPECT_EQ(answer, (Bytes{0xC0, 0xDE, 0x90, 0x00}));
    EXPECT_EQ(channel->transmits(), 1);
    EXPECT_EQ(channel->lastWrappedCommand().toBytes(), kSelect) << "the channel wraps the very command given";
    EXPECT_TRUE(plainCommands.empty());
    EXPECT_TRUE(rawCommands.empty());
}

TEST_F(CardSessionByteTransportTest, ACommandGoesPlainWhenNoTunnelIsLive)
{
    const auto answer = session->transmit(kSelect);

    EXPECT_EQ(answer, (Bytes{0x01, 0x02, 0x90, 0x00}));
    ASSERT_EQ(plainCommands.size(), 1U);
    EXPECT_EQ(plainCommands.front(), kSelect);
    EXPECT_TRUE(rawCommands.empty());
}

TEST_F(CardSessionByteTransportTest, AnOpenPlainChannelCarriesTheCommand)
{
    auto* channel = install(ChannelState::Open, /*carriesSm=*/false);

    (void)session->transmit(kSelect);

    EXPECT_EQ(channel->transmits(), 1);
    EXPECT_TRUE(plainCommands.empty());
}

TEST_F(CardSessionByteTransportTest, AClosedTunnelRefusesWithoutSending)
{
    // An operation runs over the tunnel -- this thread holds the session's
    // holder -- and the tunnel dies under it: its commands meant to be
    // protected are refused, never sent plain, raw or not.
    const SmProtocolRequest pace = PaceRequest{};
    for (const auto state : {ChannelState::Failed, ChannelState::Closed}) {
        plainCommands.clear();
        auto* channel = install(ChannelState::Open, /*carriesSm=*/true, pace);
        auto holder = session->activateChannelWithSm(kAid, pace, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
        channel->setState(state);

        expectRefused(session->transmit(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
        expectRefused(session->transmitRaw(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
        EXPECT_EQ(channel->transmits(), 0);
        EXPECT_TRUE(plainCommands.empty()) << "no plain command reaches the card";
        EXPECT_TRUE(rawCommands.empty());
        EXPECT_EQ(session->channelState(), state) << "the operation's channel stays installed";
    }
}

// No holder: a dead tunnel still refuses every command, typed or raw, and
// stays installed -- the session never drops it on its own.
TEST_F(CardSessionByteTransportTest, ADeadTunnelRefusesEveryCommandOnEveryThread)
{
    for (const auto state : {ChannelState::Failed, ChannelState::Closed}) {
        plainCommands.clear();
        rawCommands.clear();
        install(state, /*carriesSm=*/true, SmProtocolRequest{PaceRequest{}});

        expectRefused(session->transmit(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
        expectRefused(session->transmit(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
        expectRefused(session->transmitRaw(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
        EXPECT_TRUE(plainCommands.empty());
        EXPECT_TRUE(rawCommands.empty());
        EXPECT_EQ(session->channelState(), state) << "the dead tunnel stays installed";
    }
}

// A host activated PACE, released the holder, and sends SELECT then VERIFY
// from a thread that holds none; the tunnel failed meanwhile. Neither goes
// out: the PIN never leaves in clear.
TEST_F(CardSessionByteTransportTest, ASelectThenVerifyOnADeadTunnelSendsNothing)
{
    const SmProtocolRequest pace = PaceRequest{};
    auto* channel = install(ChannelState::Open, /*carriesSm=*/true, pace);
    {
        auto holder = session->activateChannelWithSm(kAid, pace, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
    }
    channel->setState(ChannelState::Failed);
    const Bytes verifyPin{0x00, 0x20, 0x00, 0x81, 0x04, 0x31, 0x32, 0x33, 0x34};

    expectRefused(session->transmit(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
    expectRefused(session->transmit(verifyPin), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
    expectRefused(session->transmitRaw(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
    expectRefused(session->transmitRaw(verifyPin), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
    EXPECT_TRUE(plainCommands.empty()) << "a command went out in clear";
    EXPECT_TRUE(rawCommands.empty()) << "a command went out in clear";
}

// Only an explicit discard removes the dead tunnel; plain commands go out
// after it.
TEST_F(CardSessionByteTransportTest, ADiscardedDeadTunnelLetsPlainCommandsThrough)
{
    for (const auto state : {ChannelState::Failed, ChannelState::Closed}) {
        plainCommands.clear();
        install(state, /*carriesSm=*/true, SmProtocolRequest{PaceRequest{}});

        EXPECT_TRUE(session->discardFailedChannel());
        EXPECT_FALSE(session->channelState().has_value());
        EXPECT_FALSE(session->activatedProtocol().has_value());
        EXPECT_EQ(session->transmit(kSelect), (Bytes{0x01, 0x02, 0x90, 0x00}));
        EXPECT_EQ(plainCommands.size(), 1U);
        EXPECT_FALSE(session->discardFailedChannel()) << "nothing left to discard";
    }
}

// The discard takes nothing else: a live tunnel, an open plain channel, or a
// dead tunnel on the thread whose operation runs over it.
TEST_F(CardSessionByteTransportTest, ADiscardLeavesEveryOtherChannelInPlace)
{
    install(ChannelState::Open, /*carriesSm=*/true);
    EXPECT_FALSE(session->discardFailedChannel());
    EXPECT_EQ(session->channelState(), ChannelState::Open);

    install(ChannelState::Open, /*carriesSm=*/false);
    EXPECT_FALSE(session->discardFailedChannel());
    EXPECT_EQ(session->channelState(), ChannelState::Open);

    const SmProtocolRequest pace = PaceRequest{};
    auto* channel = install(ChannelState::Open, /*carriesSm=*/true, pace);
    auto holder = session->activateChannelWithSm(kAid, pace, LibreSCRS::CancelToken{});
    ASSERT_TRUE(holder.has_value());
    channel->setState(ChannelState::Failed);
    EXPECT_FALSE(session->discardFailedChannel()) << "the holder's operation keeps its channel";
    EXPECT_EQ(session->channelState(), ChannelState::Failed);
    expectRefused(session->transmit(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
    EXPECT_TRUE(plainCommands.empty());
}

TEST_F(CardSessionByteTransportTest, APlainActivationReplacesAFailedTunnel)
{
    install(ChannelState::Failed, /*carriesSm=*/true, SmProtocolRequest{PaceRequest{}});

    auto holder = session->activateChannelFor(kAid, LibreSCRS::CancelToken{});

    ASSERT_TRUE(holder.has_value()) << "the dead tunnel must not refuse the plain SELECT";
    ASSERT_EQ(plainCommands.size(), 1U);
    EXPECT_EQ(plainCommands.front()[1], 0xA4) << "the SELECT went out plain";
    EXPECT_EQ(session->channelState(), ChannelState::Open);
    EXPECT_FALSE(session->carriesSecureMessaging());
}

TEST_F(CardSessionByteTransportTest, ACommandCollectsAChainedAnswer)
{
    // The plain path completes a 61xx answer with GET RESPONSE, as the reader
    // layer does for every typed command.
    LibreSCRS::SmartCard::Internal::connectionOf(*session).clearTransmitFilter();
    int exchanges = 0;
    LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedRawResponder(
        [&](std::span<const std::uint8_t> bytes) {
            rawCommands.emplace_back(bytes.begin(), bytes.end());
            return ++exchanges == 1 ? APDUResponse{{0xAA}, 0x61, 0x01} : APDUResponse{{0xBB}, 0x90, 0x00};
        });

    const auto answer = session->transmit(kSelect);

    EXPECT_EQ(answer, (Bytes{0xAA, 0xBB, 0x90, 0x00}));
    ASSERT_EQ(rawCommands.size(), 2U);
    EXPECT_EQ(rawCommands[1], (Bytes{0x00, 0xC0, 0x00, 0x00, 0x01}));
}

TEST_F(CardSessionByteTransportTest, AFailingReaderIsTheError)
{
    // An unrigged detached connection has no card to reach: the reader error
    // is the result, it is not turned into a status word the card never sent.
    auto bare = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("bare-reader");

    const auto plain = bare->transmit(kSelect);
    ASSERT_FALSE(plain);
    EXPECT_EQ(plain.error().kind, LibreSCRS::SmartCard::TransportError::Kind::ReaderUnavailable);
    const auto raw = bare->transmitRaw(kSelect);
    ASSERT_FALSE(raw);
    EXPECT_EQ(raw.error().kind, LibreSCRS::SmartCard::TransportError::Kind::ReaderUnavailable);
}

TEST_F(CardSessionByteTransportTest, AnEncodingOutsideTheAcceptedFormIsRejectedUnsent)
{
    const std::vector<Bytes> refused{
        {0x00, 0xA4, 0x04},                         // shorter than a header
        {0x00, 0xA4, 0x04, 0x00, 0x05, 0x01},       // Lc 5, one data byte
        {0x00, 0xB0, 0x00, 0x00, 0x00, 0x00},       // 00 with one byte after it
        {0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, 0x00}, // extended Le 0000: valid, but not the shortest form
    };
    for (const auto& bytes : refused) {
        const auto r = session->transmit(bytes);
        ASSERT_FALSE(r);
        EXPECT_EQ(r.error().kind, LibreSCRS::SmartCard::TransportError::Kind::InvalidCommand);
    }
    EXPECT_TRUE(plainCommands.empty());
    EXPECT_TRUE(rawCommands.empty());
}

TEST_F(CardSessionByteTransportTest, ARawCommandUnderLiveSecureMessagingSendsNothing)
{
    auto* channel = install(ChannelState::Open, /*carriesSm=*/true);

    expectRefused(session->transmitRaw(kSelect), LibreSCRS::SmartCard::TransportError::Kind::SecureChannelActive);
    EXPECT_TRUE(rawCommands.empty());
    EXPECT_TRUE(plainCommands.empty());
    EXPECT_EQ(channel->transmits(), 0);

    // The tunnel was not touched: the next command still rides it.
    EXPECT_EQ(channel->state(), ChannelState::Open);
    (void)session->transmit(kSelect);
    EXPECT_EQ(channel->transmits(), 1);
}

TEST_F(CardSessionByteTransportTest, ARawCommandGoesOutWhenNoTunnelIsLive)
{
    // No channel and an open plain channel: the bytes go out unchanged, once.
    // A secure-messaging channel that already failed refuses them.
    const Bytes unusual{0x80, 0xCA, 0x9F, 0x7F, 0x00};
    const auto send = [&] {
        rawCommands.clear();
        const auto answer = session->transmitRaw(unusual);
        EXPECT_EQ(answer, (Bytes{0x0A, 0x90, 0x00}));
        ASSERT_EQ(rawCommands.size(), 1U);
        EXPECT_EQ(rawCommands.front(), unusual);
    };
    send();
    install(ChannelState::Open, /*carriesSm=*/false);
    send();
    install(ChannelState::Failed, /*carriesSm=*/true);
    rawCommands.clear();
    expectRefused(session->transmitRaw(unusual), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
    EXPECT_TRUE(rawCommands.empty());
    EXPECT_TRUE(plainCommands.empty());
}

TEST_F(CardSessionByteTransportTest, ARawCommandIsOneExchange)
{
    // A 61xx answer comes back as is: the caller does its own GET RESPONSE.
    rawAnswer = APDUResponse{{}, 0x61, 0x10};

    EXPECT_EQ(session->transmitRaw(kSelect), (Bytes{0x61, 0x10}));
    EXPECT_EQ(rawCommands.size(), 1U);
}

TEST_F(CardSessionByteTransportTest, GenerationMatchesTheSessionKey)
{
    const auto key = LibreSCRS::Plugin::makeSessionKey(*session);
    EXPECT_EQ(key.generation, session->generation());
    EXPECT_NE(session->generation(), 0U);

    auto other = SessionAccess::detached("byte-transport-reader");
    EXPECT_NE(other->generation(), session->generation()) << "a new session over the same reader is another";
}

TEST_F(CardSessionByteTransportTest, TheChannelStateIsTheInstalledChannels)
{
    EXPECT_FALSE(session->channelState().has_value());
    EXPECT_FALSE(session->carriesSecureMessaging());

    auto* tunnel = install(ChannelState::Open, /*carriesSm=*/true);
    EXPECT_EQ(session->channelState(), ChannelState::Open);
    EXPECT_TRUE(session->carriesSecureMessaging());

    tunnel->setState(ChannelState::Failed);
    EXPECT_EQ(session->channelState(), ChannelState::Failed);
    EXPECT_TRUE(session->carriesSecureMessaging()) << "a failed tunnel still carries secure messaging";
    EXPECT_FALSE(session->hasLiveSecureChannel());

    install(ChannelState::Open, /*carriesSm=*/false);
    EXPECT_EQ(session->channelState(), ChannelState::Open);
    EXPECT_FALSE(session->carriesSecureMessaging());
}

TEST_F(CardSessionByteTransportTest, TheSessionForgetsTheCurrentApplet)
{
    auto* channel = install(ChannelState::Open, /*carriesSm=*/true);
    ASSERT_EQ(channel->currentApplet(), kAid);

    session->forgetCurrentApplet();

    EXPECT_TRUE(channel->currentApplet().empty());
}

TEST_F(CardSessionByteTransportTest, AForgottenAppletIsSelectedAgainOnAPlainChannel)
{
    activatePlain(kAid);
    ASSERT_EQ(plainSelectsOf(kAid), 1) << "rig: the first activation selects the applet";
    ASSERT_FALSE(session->carriesSecureMessaging());

    session->forgetCurrentApplet();
    activatePlain(kAid);

    EXPECT_EQ(plainSelectsOf(kAid), 2);
}

TEST_F(CardSessionByteTransportTest, TheAnnexAdapterForgetsTheAppletOfAPlainChannel)
{
    {
        auto holder = session->activateChannelFor(kAid, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
        LibreSCRS::SecureChannel::SessionChannel channel(*session);
        LibreSCRS::SecureChannel::detail::ChannelStateMutator::setCurrentApplet(channel, AppletAid{});
    }
    ASSERT_EQ(plainSelectsOf(kAid), 1);

    activatePlain(kAid);

    EXPECT_EQ(plainSelectsOf(kAid), 2);
}

TEST_F(CardSessionByteTransportTest, AForgottenAppletIsSelectedAgainThroughATunnelBoundToIt)
{
    const SmProtocolRequest bac = BacRequest{};
    auto* tunnel = install(ChannelState::Open, /*carriesSm=*/true, bac);
    ASSERT_FALSE(tunnel->supportsCrossAppletReuse()) << "rig: a tunnel bound to one applet";

    session->forgetCurrentApplet();
    auto holder = session->activateChannelWithSm(kAid, bac, LibreSCRS::CancelToken{});

    ASSERT_TRUE(holder.has_value()) << "error " << static_cast<int>(holder.error());
    ASSERT_EQ(tunnel->transmits(), 1) << "one SELECT through the tunnel";
    const auto& select = tunnel->lastWrappedCommand();
    EXPECT_EQ(select.ins, 0xA4);
    EXPECT_EQ(select.p1, 0x04);
    EXPECT_EQ(AppletAid::fromBytes(select.data), kAid);
    EXPECT_EQ(tunnel->currentApplet(), kAid);
    EXPECT_TRUE(plainCommands.empty());
}

TEST_F(CardSessionByteTransportTest, AForgottenTunnelBoundToOneAppletServesNoOther)
{
    const SmProtocolRequest bac = BacRequest{};
    auto* tunnel = install(ChannelState::Open, /*carriesSm=*/true, bac);

    session->forgetCurrentApplet();
    auto holder = session->activateChannelWithSm(kOtherAid, bac, LibreSCRS::CancelToken{});

    ASSERT_FALSE(holder.has_value());
    EXPECT_EQ(holder.error(), ChannelActivationError::Internal);
    EXPECT_EQ(tunnel->transmits(), 0);
    EXPECT_TRUE(plainCommands.empty());
}

TEST_F(CardSessionByteTransportTest, ASelectSentPastAPlainChannelMakesTheNextActivationSelectAgain)
{
    activatePlain(kAid);
    ASSERT_EQ(plainSelectsOf(kAid), 1);

    // A probe selects another application through the session.
    Bytes selectOther{0x00, 0xA4, 0x04, 0x0C, static_cast<std::uint8_t>(kOtherAid.size())};
    selectOther.insert(selectOther.end(), kOtherAid.bytes().begin(), kOtherAid.bytes().end());
    (void)session->transmit(selectOther);
    activatePlain(kAid);
    EXPECT_EQ(plainSelectsOf(kAid), 2) << "after a SELECT by name";

    (void)session->transmit(kSelectMf);
    activatePlain(kAid);
    EXPECT_EQ(plainSelectsOf(kAid), 3) << "after a SELECT of the master file";

    (void)session->transmitRaw(kSelectMf);
    activatePlain(kAid);
    EXPECT_EQ(plainSelectsOf(kAid), 4) << "after a raw SELECT of the master file";
}

TEST_F(CardSessionByteTransportTest, ASelectSentThroughALiveTunnelMakesTheNextActivationSelectAgain)
{
    const SmProtocolRequest pace = PaceRequest{};
    auto channel = std::make_unique<FakeChannel>(kAid, ChannelState::Open, /*carriesSm=*/true,
                                                 /*crossAppletReuse=*/true);
    auto* tunnel = channel.get();
    ChannelInjector::installForTesting(*session, std::move(channel), pace);
    {
        auto holder = session->activateChannelWithSm(kAid, pace, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
    }
    ASSERT_EQ(tunnel->transmits(), 0) << "rig: the same applet reuses the tunnel as it stands";

    (void)session->transmit(kSelectMf);
    ASSERT_EQ(tunnel->transmits(), 1);
    auto holder = session->activateChannelWithSm(kAid, pace, LibreSCRS::CancelToken{});

    ASSERT_TRUE(holder.has_value());
    ASSERT_EQ(tunnel->transmits(), 2) << "the applet is selected again through the tunnel";
    EXPECT_EQ(AppletAid::fromBytes(tunnel->lastWrappedCommand().data), kAid);
}

TEST_F(CardSessionByteTransportTest, ACommandInsideTheApplicationKeepsTheChannelAsItStands)
{
    activatePlain(kAid);

    (void)session->transmit(Bytes{0x00, 0xA4, 0x02, 0x0C, 0x02, 0x01, 0x1E}); // an EF of the application
    (void)session->transmit(Bytes{0x00, 0xB0, 0x00, 0x00, 0x00});             // READ BINARY
    activatePlain(kAid);

    EXPECT_EQ(plainSelectsOf(kAid), 1);
}

// The command bytes of a SELECT with @p p1 / @p p2 and @p data, short Lc.
Bytes selectCommand(std::uint8_t cla, std::uint8_t p1, std::uint8_t p2, std::span<const std::uint8_t> data)
{
    Bytes cmd{cla, 0xA4, p1, p2};
    if (!data.empty()) {
        cmd.push_back(static_cast<std::uint8_t>(data.size()));
        cmd.insert(cmd.end(), data.begin(), data.end());
    }
    return cmd;
}

TEST_F(CardSessionByteTransportTest, OnlyASelectThatLeavesTheApplicationMakesTheNextActivationSelectAgain)
{
    const Bytes mf{0x3F, 0x00};
    const Bytes ef{0x01, 0x1E};
    const Bytes df{0xDF, 0x01};
    const Bytes path{0x2F, 0x00};
    const Bytes relativePath{0x50, 0x31};
    const auto ownName = kAid.bytes();
    // A right-truncated name may select another application; only the exact
    // recorded name keeps the record.
    const Bytes truncatedName(ownName.begin(), ownName.end() - 1);
    Bytes longerName(ownName.begin(), ownName.end());
    longerName.push_back(0x01);
    Bytes sameLengthName(ownName.begin(), ownName.end());
    sameLengthName.back() ^= 0x01;
    struct Row
    {
        const char* what;
        Bytes command;
        bool leaves;
    };
    const std::vector<Row> rows{
        {"P1=04 another application", selectCommand(0x00, 0x04, 0x0C, kOtherAid.bytes()), true},
        {"P1=04 own application, next occurrence", selectCommand(0x00, 0x04, 0x0E, kAid.bytes()), true},
        {"P1=04 own application, last occurrence", selectCommand(0x00, 0x04, 0x0D, kAid.bytes()), true},
        {"P1=04 own application, previous occurrence", selectCommand(0x00, 0x04, 0x0F, kAid.bytes()), true},
        {"P1=04 own name without its last byte", selectCommand(0x00, 0x04, 0x0C, truncatedName), true},
        {"P1=04 own name and one byte more", selectCommand(0x00, 0x04, 0x0C, longerName), true},
        {"P1=04 another name of the same length", selectCommand(0x00, 0x04, 0x0C, sameLengthName), true},
        {"P1=03 parent DF", selectCommand(0x00, 0x03, 0x0C, {}), true},
        {"P1=08 path from the master file", selectCommand(0x00, 0x08, 0x0C, path), true},
        {"P1=00 no data", selectCommand(0x00, 0x00, 0x0C, {}), true},
        {"P1=00 3F00", selectCommand(0x00, 0x00, 0x0C, mf), true},
        {"P1=00 an EF", selectCommand(0x00, 0x00, 0x0C, ef), false},
        {"P1=02 an EF", selectCommand(0x00, 0x02, 0x0C, ef), false},
        {"P1=01 a child DF", selectCommand(0x00, 0x01, 0x0C, df), false},
        {"P1=09 path from the current DF", selectCommand(0x00, 0x09, 0x0C, relativePath), false},
        {"P1=04 own application", selectCommand(0x00, 0x04, 0x0C, kAid.bytes()), false},
        {"proprietary class 80", selectCommand(0x80, 0x04, 0x0C, kOtherAid.bytes()), false},
        {"reader class FF", selectCommand(0xFF, 0x00, 0x0C, mf), false},
    };

    for (const auto& row : rows) {
        for (const bool raw : {false, true}) {
            activatePlain(kAid);
            (void)(raw ? session->transmitRaw(row.command) : session->transmit(row.command));
            const int before = plainSelectsOf(kAid);
            activatePlain(kAid);
            EXPECT_EQ(plainSelectsOf(kAid) - before, row.leaves ? 1 : 0)
                << row.what << (raw ? " through transmitRaw" : " through transmit");
        }
    }
}

TEST_F(CardSessionByteTransportTest, ASelectSentOnTheHoldersThreadMakesTheNextActivationSelectAgain)
{
    const Watchdog watchdog(std::chrono::seconds(10));
    {
        auto holder = session->activateChannelFor(kAid, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
        (void)session->transmit(kSelectMf);
    }
    ASSERT_EQ(plainSelectsOf(kAid), 1);
    activatePlain(kAid);
    EXPECT_EQ(plainSelectsOf(kAid), 2) << "after a SELECT of the master file through transmit";
}

TEST_F(CardSessionByteTransportTest, ARawSelectSentOnTheHoldersThreadMakesTheNextActivationSelectAgain)
{
    const Watchdog watchdog(std::chrono::seconds(10));
    {
        auto holder = session->activateChannelFor(kAid, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
        (void)session->transmitRaw(kSelectMf);
    }
    ASSERT_EQ(rawCommands.size(), 1U) << "rig: a plain channel lets the raw bytes through";
    ASSERT_EQ(plainSelectsOf(kAid), 1);
    activatePlain(kAid);
    EXPECT_EQ(plainSelectsOf(kAid), 2) << "after a SELECT of the master file through transmitRaw";
}

// The PKCS#15 card selects its own application inside every operation, on the
// thread that holds the holder: that SELECT must not cost the next activation
// another one.
TEST_F(CardSessionByteTransportTest, ASelectOfTheOwnApplicationOnTheHoldersThreadKeepsTheRecord)
{
    const Watchdog watchdog(std::chrono::seconds(10));
    {
        auto holder = session->activateChannelFor(kAid, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
        (void)session->transmit(selectCommand(0x00, 0x04, 0x0C, kAid.bytes()));
    }
    ASSERT_EQ(plainSelectsOf(kAid), 2) << "rig: the operation's own SELECT went out";
    activatePlain(kAid);
    EXPECT_EQ(plainSelectsOf(kAid), 2) << "through transmit";
}

TEST_F(CardSessionByteTransportTest, ARawSelectOfTheOwnApplicationOnTheHoldersThreadKeepsTheRecord)
{
    const Watchdog watchdog(std::chrono::seconds(10));
    {
        auto holder = session->activateChannelFor(kAid, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
        (void)session->transmitRaw(selectCommand(0x00, 0x04, 0x0C, kAid.bytes()));
    }
    ASSERT_EQ(rawCommands.size(), 1U) << "rig: a plain channel lets the raw bytes through";
    ASSERT_EQ(plainSelectsOf(kAid), 1);
    activatePlain(kAid);
    EXPECT_EQ(plainSelectsOf(kAid), 1) << "through transmitRaw";
}

TEST_F(CardSessionByteTransportTest, ARawSelectIsJudgedInEitherLengthForm)
{
    struct Row
    {
        const char* what;
        Bytes command;
        bool leaves;
    };
    const std::vector<Row> rows{
        {"extended Lc, 3F00", Bytes{0x00, 0xA4, 0x00, 0x0C, 0x00, 0x00, 0x02, 0x3F, 0x00}, true},
        {"extended Lc and Le, 3F00", Bytes{0x00, 0xA4, 0x00, 0x00, 0x00, 0x00, 0x02, 0x3F, 0x00, 0x00, 0x00}, true},
        {"extended Lc, an EF", Bytes{0x00, 0xA4, 0x02, 0x0C, 0x00, 0x00, 0x02, 0x01, 0x1E}, false},
        {"data field cannot be located", Bytes{0x00, 0xA4, 0x02, 0x0C, 0x05, 0x01, 0x1E}, true},
        {"proprietary class, data field cannot be located", Bytes{0x80, 0xA4, 0x00, 0x0C, 0x05, 0x01}, false},
    };
    for (const auto& row : rows) {
        activatePlain(kAid);
        rawCommands.clear();
        (void)session->transmitRaw(row.command);
        ASSERT_EQ(rawCommands.size(), 1U) << row.what;
        EXPECT_EQ(rawCommands.front(), row.command) << row.what << ": the bytes go unchanged";
        const int before = plainSelectsOf(kAid);
        activatePlain(kAid);
        EXPECT_EQ(plainSelectsOf(kAid) - before, row.leaves ? 1 : 0) << row.what;
    }
}

// An empty application takes the open tunnel where it stands: nothing is
// sent, and what the tunnel records of its application is left alone, for a
// tunnel that can switch applications and for one bound to a single one.
TEST_F(CardSessionByteTransportTest, NoApplicationTakesTheOpenTunnelAsItStands)
{
    for (const SmProtocolRequest& protocol : {SmProtocolRequest{PaceRequest{}}, SmProtocolRequest{BacRequest{}}}) {
        const bool bound = std::holds_alternative<BacRequest>(protocol);
        SCOPED_TRACE(bound ? "BAC" : "PACE");
        auto channel = std::make_unique<FakeChannel>(kAid, ChannelState::Open, /*carriesSm=*/true,
                                                     /*crossAppletReuse=*/!bound);
        auto* tunnel = channel.get();
        ChannelInjector::installForTesting(*session, std::move(channel), protocol);
        const auto takeAsItStands = [&] {
            auto holder = session->activateChannelWithSm(AppletAid{}, protocol, LibreSCRS::CancelToken{});
            ASSERT_TRUE(holder.has_value()) << "error " << static_cast<int>(holder.error());
            EXPECT_TRUE(holder->isActive());
            EXPECT_TRUE(session->isTransactionHeld());
        };

        takeAsItStands();
        EXPECT_EQ(tunnel->currentApplet(), kAid);
        session->forgetCurrentApplet();
        takeAsItStands();
        EXPECT_TRUE(tunnel->currentApplet().empty());

        EXPECT_FALSE(session->isTransactionHeld());
        EXPECT_EQ(tunnel->transmits(), 0);
        EXPECT_EQ(session->activatedProtocol(), std::optional{protocol});

        // The application is selected again when it is next asked for by name.
        {
            auto holder = session->activateChannelWithSm(kAid, protocol, LibreSCRS::CancelToken{});
            ASSERT_TRUE(holder.has_value()) << "error " << static_cast<int>(holder.error());
        }
        ASSERT_EQ(tunnel->transmits(), 1);
        EXPECT_EQ(AppletAid::fromBytes(tunnel->lastWrappedCommand().data), kAid);
        EXPECT_EQ(tunnel->currentApplet(), kAid);
    }
    EXPECT_TRUE(plainCommands.empty());
    EXPECT_TRUE(rawCommands.empty());
}

// Without an open tunnel of the protocol asked for there is nothing to take:
// no tunnel is started although its secret is there, nobody is asked for one,
// and a channel that is there stays.
TEST_F(CardSessionByteTransportTest, NoApplicationStartsNoTunnel)
{
    session->setPaceSecret(LibreSCRS::Auth::PaceSecretKind::Can, LibreSCRS::Secure::String{"123456"});
    LibreSCRS::SecureChannel::BacInput input;
    input.documentNumber = LibreSCRS::Secure::String{"L898902C3"};
    input.dateOfBirth = LibreSCRS::Secure::String{"740812"};
    input.dateOfExpiry = LibreSCRS::Secure::String{"120415"};
    session->setBacInput(std::move(input));
    int asked = 0;
    session->setCredentialProvider([&asked](const LibreSCRS::Auth::AuthRequirement&) {
        ++asked;
        return LibreSCRS::Auth::CredentialResult::cancelled();
    });
    const SmProtocolRequest pace = PaceRequest{LibreSCRS::Auth::PaceSecretKind::Can}, bac = BacRequest{};
    struct Row
    {
        const char* what;
        std::optional<ChannelState> state;
        bool carriesSm;
        std::optional<SmProtocolRequest> recorded;
        SmProtocolRequest asked;
    };
    const Row rows[] = {
        {"no channel, PACE", std::nullopt, false, std::nullopt, pace},
        {"no channel, BAC", std::nullopt, false, std::nullopt, bac},
        {"failed", ChannelState::Failed, true, pace, pace},
        {"closed", ChannelState::Closed, true, pace, pace},
        {"failed BAC", ChannelState::Failed, true, bac, bac},
        {"another protocol", ChannelState::Open, true, bac, pace},
        {"a plain channel", ChannelState::Open, false, std::nullopt, pace},
    };
    for (const auto& row : rows) {
        SCOPED_TRACE(row.what);
        session->clearActiveChannel();
        FakeChannel* channel = row.state ? install(*row.state, row.carriesSm, row.recorded) : nullptr;
        plainCommands.clear();
        rawCommands.clear();

        auto holder = session->activateChannelWithSm(AppletAid{}, row.asked, LibreSCRS::CancelToken{});

        ASSERT_FALSE(holder.has_value());
        EXPECT_EQ(holder.error(), ChannelActivationError::Internal);
        EXPECT_TRUE(plainCommands.empty());
        EXPECT_TRUE(rawCommands.empty());
        EXPECT_EQ(asked, 0);
        ASSERT_EQ(session->channelState(), row.state) << "the channel that was there is gone";
        if (channel != nullptr) {
            EXPECT_EQ(channel->transmits(), 0);
            EXPECT_EQ(channel->currentApplet(), kAid);
        }
    }
}

TEST_F(CardSessionByteTransportTest, ARefusedSelectThroughATunnelBoundToTheAppletHandsOutNoHolder)
{
    const SmProtocolRequest bac = BacRequest{};
    auto* tunnel = install(ChannelState::Open, /*carriesSm=*/true, bac);
    tunnel->transmitHandler = [](const APDUCommand&) { return APDUResponse{{}, 0x6A, 0x82}; };
    session->forgetCurrentApplet();

    {
        auto holder = session->activateChannelWithSm(kAid, bac, LibreSCRS::CancelToken{});
        ASSERT_FALSE(holder.has_value());
        EXPECT_EQ(holder.error(), ChannelActivationError::SelectAppletFailed);
    }
    EXPECT_EQ(tunnel->transmits(), 1);
    EXPECT_TRUE(tunnel->currentApplet().empty()) << "the card refused: the tunnel records no applet";

    tunnel->transmitHandler = nullptr;
    auto holder = session->activateChannelWithSm(kAid, bac, LibreSCRS::CancelToken{});
    ASSERT_TRUE(holder.has_value()) << "the bound applet may still be selected again";
    EXPECT_EQ(tunnel->currentApplet(), kAid);
}

// Pins the injection seam: ChannelInjector installs through the copy of
// replaceActiveChannel in the test archive, which is what clears the applet
// here. The library's own clears are defensive and have no state to observe.
TEST_F(CardSessionByteTransportTest, AReplacedTunnelIsNotServedByTheAppletOfTheOneBefore)
{
    const SmProtocolRequest bac = BacRequest{};
    install(ChannelState::Open, /*carriesSm=*/true, bac);
    session->forgetCurrentApplet();
    session->clearActiveChannel();
    auto next = std::make_unique<FakeChannel>(AppletAid{}, ChannelState::Open, /*carriesSm=*/true);
    auto* tunnel = next.get();
    ChannelInjector::installForTesting(*session, std::move(next), bac);

    auto holder = session->activateChannelWithSm(kAid, bac, LibreSCRS::CancelToken{});

    ASSERT_FALSE(holder.has_value());
    EXPECT_EQ(holder.error(), ChannelActivationError::Internal);
    EXPECT_EQ(tunnel->transmits(), 0);
}

TEST_F(CardSessionByteTransportTest, ATransactionIsHeldUntilItEnds)
{
    EXPECT_FALSE(session->isTransactionHeld());
    ASSERT_TRUE(session->beginTransaction());
    EXPECT_TRUE(session->isTransactionHeld());
    session->endTransaction();
    EXPECT_FALSE(session->isTransactionHeld());
    session->endTransaction(); // none held: nothing happens
    EXPECT_FALSE(session->isTransactionHeld());
}

// The record is not a count: it follows the last begin or end. The reader
// counts, so every end must reach it, the second one included.
TEST_F(CardSessionByteTransportTest, EveryEndReachesTheReaderWhateverTheRecordSays)
{
    int releases = 0;
    LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedTransactionReleaseObserver(
        [&releases] { ++releases; });
    ASSERT_TRUE(session->beginTransaction());
    ASSERT_TRUE(session->beginTransaction());
    session->endTransaction();
    EXPECT_FALSE(session->isTransactionHeld());
    session->endTransaction();
    EXPECT_EQ(releases, 2);
}

TEST_F(CardSessionByteTransportTest, ARefusedTransactionIsNotHeld)
{
    LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedTransactionFailure(
        0x8010000BL); // SCARD_E_SHARING_VIOLATION

    const auto r = session->beginTransaction();
    ASSERT_FALSE(r);
    EXPECT_EQ(r.error().kind, LibreSCRS::SmartCard::TransportError::Kind::SessionRefused);
    EXPECT_FALSE(session->isTransactionHeld());
}

// A reconnect never touches the channel: one that failed stays failed, and
// the next command is refused.
TEST_F(CardSessionByteTransportTest, AReconnectLeavesAFailedChannelFailed)
{
    install(ChannelState::Failed, /*carriesSm=*/true, SmProtocolRequest{PaceRequest{}});

    (void)session->reconnect();

    EXPECT_EQ(session->channelState(), ChannelState::Failed);
    expectRefused(session->transmit(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
    EXPECT_TRUE(plainCommands.empty());
}

// A plain channel that is not open refuses a typed command, but the raw
// bytes bypass no secure messaging there and go to the card.
TEST_F(CardSessionByteTransportTest, ARawCommandUnderAClosedPlainChannelGoesToTheCard)
{
    install(ChannelState::Closed, /*carriesSm=*/false);

    expectRefused(session->transmit(kSelect), LibreSCRS::SmartCard::TransportError::Kind::ChannelUnusable);
    EXPECT_TRUE(plainCommands.empty());
    const auto raw = session->transmitRaw(kSelect);
    ASSERT_TRUE(raw.has_value());
    EXPECT_EQ(rawCommands.size(), 1U);
}

TEST_F(CardSessionByteTransportTest, AReconnectWithoutACardIsTheError)
{
    const auto r = session->reconnect();
    ASSERT_FALSE(r);
    EXPECT_EQ(LibreSCRS::SmartCard::TransportError::Kind::ReaderUnavailable, r.error().kind);
}

TEST_F(CardSessionByteTransportTest, TheHolderThreadReachesTheChannelWithoutDeadlock)
{
    Watchdog watchdog(std::chrono::seconds(5));
    const SmProtocolRequest pace = PaceRequest{};
    auto* channel = install(ChannelState::Open, /*carriesSm=*/true, pace);
    auto holder = session->activateChannelWithSm(kAid, pace, LibreSCRS::CancelToken{});
    ASSERT_TRUE(holder.has_value());

    // This thread holds the session mutex through the holder: every call below
    // must read the session without taking it again.
    (void)session->transmit(kSelect);
    EXPECT_EQ(channel->transmits(), 1);
    expectRefused(session->transmitRaw(kSelect), LibreSCRS::SmartCard::TransportError::Kind::SecureChannelActive);
    EXPECT_EQ(session->channelState(), ChannelState::Open);
    EXPECT_TRUE(session->carriesSecureMessaging());
    EXPECT_TRUE(session->hasLiveSecureChannel());
    EXPECT_EQ(session->activatedProtocol(), pace);
    session->forgetCurrentApplet();
    EXPECT_TRUE(channel->currentApplet().empty());
}

TEST_F(CardSessionByteTransportTest, AnotherThreadWaitsForTheHolder)
{
    Watchdog watchdog(std::chrono::seconds(5));
    auto* channel = install(ChannelState::Open, /*carriesSm=*/true, SmProtocolRequest{PaceRequest{}});
    std::atomic<bool> sent{false};
    std::thread other;
    {
        auto holder = session->activateChannelWithSm(kAid, PaceRequest{}, LibreSCRS::CancelToken{});
        ASSERT_TRUE(holder.has_value());
        other = std::thread([&] {
            (void)session->transmit(kSelect);
            sent.store(true);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        EXPECT_FALSE(sent.load()) << "the other thread must not use the channel while the holder is held";
    }
    other.join();
    EXPECT_TRUE(sent.load());
    EXPECT_EQ(channel->transmits(), 1);
}

// Every command this library builds goes through the byte interface as the
// same bytes and as the same command: the parser is the exact inverse of
// APDUCommand::toBytes(), Le included.
TEST(ApduParseCommand, EveryEncodedCommandRoundTrips)
{
    using LibreSCRS::SmartCard::Internal::parseCommand;
    const std::vector<std::size_t> dataSizes{0, 1, 2, 254, 255, 256, 257, 1000};
    const std::vector<std::uint16_t> les{0, 1, 2, 0xFF, 0x100, 0x101, 0x1FF, 0x200, 0x1000, 0xFFFF};
    // Le 0 means "as much as there is": 256 in the short form, written as
    // 0100 in the extended one.
    const auto effectiveLe = [](const APDUCommand& c) { return c.le == 0 ? 256 : c.le; };
    int checked = 0;
    for (const auto size : dataSizes) {
        for (const bool hasLe : {false, true}) {
            for (const auto le : les) {
                if (!hasLe && le != 0) {
                    continue;
                }
                APDUCommand cmd{0x0C, 0xB0, 0x81, 0x7F, Bytes(size, 0x5A), le, hasLe};
                const auto bytes = cmd.toBytes();
                const auto parsed = parseCommand(bytes);
                ASSERT_TRUE(parsed.has_value()) << "size " << size << " le " << le << " hasLe " << hasLe;
                EXPECT_EQ(parsed->toBytes(), bytes);
                EXPECT_EQ(parsed->cla, cmd.cla);
                EXPECT_EQ(parsed->ins, cmd.ins);
                EXPECT_EQ(parsed->p1, cmd.p1);
                EXPECT_EQ(parsed->p2, cmd.p2);
                EXPECT_EQ(parsed->data, cmd.data);
                EXPECT_EQ(parsed->hasLe, cmd.hasLe);
                if (hasLe) {
                    EXPECT_EQ(effectiveLe(*parsed), effectiveLe(cmd)) << "size " << size << " le " << le;
                }
                ++checked;
            }
        }
    }
    EXPECT_GT(checked, 80);
}

// A data-less command expecting more than 256 bytes is case 2 extended:
// 00 marker, then the two Le bytes (ISO/IEC 7816-4, 5.1).
TEST(ApduParseCommand, ADataLessExtendedLeCarriesItsMarker)
{
    const APDUCommand read{0x00, 0xB0, 0x00, 0x00, {}, 0x0300, true};
    EXPECT_EQ(read.toBytes(), (Bytes{0x00, 0xB0, 0x00, 0x00, 0x00, 0x03, 0x00}));
}

// An Le of 256 is short: one Le byte 00, after data or alone (ISO/IEC 7816-4,
// 5.1) -- not a short Lc followed by two Le bytes.
TEST(ApduParseCommand, AnLeOf256IsShort)
{
    const APDUCommand withData{0x00, 0x2A, 0x9E, 0x9A, {0x01, 0x02}, 256, true};
    EXPECT_EQ(withData.toBytes(), (Bytes{0x00, 0x2A, 0x9E, 0x9A, 0x02, 0x01, 0x02, 0x00}));
    const APDUCommand alone{0x00, 0xB0, 0x00, 0x00, {}, 256, true};
    EXPECT_EQ(alone.toBytes(), (Bytes{0x00, 0xB0, 0x00, 0x00, 0x00}));
}

// After a short Lc there is one Le byte at most (ISO/IEC 7816-4, 5.1): short
// data followed by two Le bytes is no command.
TEST(ApduParseCommand, ShortDataWithATwoByteLeIsRefused)
{
    using LibreSCRS::SmartCard::Internal::parseCommand;
    EXPECT_FALSE(parseCommand(Bytes{0x00, 0x2A, 0x9E, 0x9A, 0x02, 0x01, 0x02, 0x01, 0x00}).has_value());
}

// A command the byte interface cannot take is a failed call: the adapter
// reports it as an error, and the channel adapter reports the same error --
// never an exception.
TEST_F(CardSessionByteTransportTest, AnUnencodableCommandIsAFailedCall)
{
    // More data than an extended Lc can count: the serialization cannot
    // carry it, so the session refuses the bytes.
    const APDUCommand huge{0x00, 0xD6, 0x00, 0x00, Bytes(70000, 0x11), 0, false};
    LibreSCRS::SmartCard::SessionConnection conn(*session);
    const auto refused = conn.transmit(huge);
    ASSERT_FALSE(refused);
    EXPECT_EQ(refused.error().kind, LibreSCRS::SmartCard::TransportError::Kind::InvalidCommand);
    LibreSCRS::SecureChannel::SessionChannel channel(*session);
    const auto viaChannel = channel.transmit(huge, LibreSCRS::CancelToken{});
    ASSERT_FALSE(viaChannel);
    EXPECT_EQ(viaChannel.error().kind, LibreSCRS::SmartCard::TransportError::Kind::InvalidCommand);
    EXPECT_TRUE(plainCommands.empty());
    EXPECT_TRUE(rawCommands.empty());
}

} // namespace
