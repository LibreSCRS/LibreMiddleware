// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <gtest/gtest.h>

#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include "opensc_reader_bridge.h"
#include <LibreSCRS/CancelToken.h>
#include <fake_channel.h>
#include <pcsc_connection.h>

using namespace LibreSCRS::OpenSc::Bridge;
using LibreSCRS::CancelSource;
using LibreSCRS::SecureChannel::ChannelState;
using LibreSCRS::SecureChannel::TestSupport::FakeChannel;
using LibreSCRS::SmartCard::AppletAid;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::SmartCard::Internal::CardTransaction;
using LibreSCRS::SmartCard::Internal::PCSCConnection;

// The reader ops are wired into reader.ops by initBridgeReader; we drive them
// directly. A DetachedTag connection performs no PC/SC I/O: beginTransaction/
// endTransaction are no-ops, isTransactionHeld reflects CardTransaction
// ownership, and transmitRaw returns an error — enough to prove the bridge's
// lock-nesting decision and exception-safety without hardware. The actual wire
// round-trip (sc_apdu_get_octets/set_resp <-> conn.transmitRaw) is exercised by
// the HW integration test (opensc_fallback_integration_test.cpp).

// This is the bridge's FALLBACK, not the shape a caller should reach it in:
// with no outer owner, every libopensc call becomes its own PC/SC transaction.
// runUnderChannel now takes one on the raw branch too, so production hits the
// DefersToHolderTransaction case below; this stays green because the fallback
// itself must keep working (a host that legitimately holds nothing).
TEST(OpenScBridgeLock, AcquiresOwnTransactionWhenNoneHeld)
{
    PCSCConnection conn(PCSCConnection::DetachedTag{}, "FakeReader0");
    OpenScBridge bridge;
    bridge.data.conn = &conn;
    bridge.readerName = "FakeReader0";

    sc_context_t* ctx = nullptr;
    ASSERT_EQ(sc_establish_context(&ctx, "librescrs-bridge-test"), 0);
    const std::vector<uint8_t> atr{0x3B, 0x00};
    initBridgeReader(ctx, bridge, atr);

    EXPECT_FALSE(conn.isTransactionHeld());
    ASSERT_EQ(bridge.reader.ops->lock(&bridge.reader), SC_SUCCESS);
    EXPECT_TRUE(bridge.data.ownsTransaction); // began its own
    ASSERT_EQ(bridge.reader.ops->unlock(&bridge.reader), SC_SUCCESS);
    EXPECT_FALSE(bridge.data.ownsTransaction);

    sc_release_context(ctx);
}

TEST(OpenScBridgeLock, DefersToHolderTransaction)
{
    PCSCConnection conn(PCSCConnection::DetachedTag{}, "FakeReader1");
    OpenScBridge bridge;
    bridge.data.conn = &conn;
    bridge.readerName = "FakeReader1";

    sc_context_t* ctx = nullptr;
    ASSERT_EQ(sc_establish_context(&ctx, "librescrs-bridge-test"), 0);
    const std::vector<uint8_t> atr{0x3B, 0x00};
    initBridgeReader(ctx, bridge, atr);

    auto holderTxn = CardTransaction::begin(conn); // the agent's ActiveChannelHolder analogue
    ASSERT_TRUE(holderTxn);
    EXPECT_TRUE(conn.isTransactionHeld());

    ASSERT_EQ(bridge.reader.ops->lock(&bridge.reader), SC_SUCCESS);
    EXPECT_FALSE(bridge.data.ownsTransaction); // deferred — no nested begin
    ASSERT_EQ(bridge.reader.ops->unlock(&bridge.reader), SC_SUCCESS);
    EXPECT_TRUE(conn.isTransactionHeld()); // holder's transaction intact

    sc_release_context(ctx);
}

TEST(OpenScBridgeTransmit, ConvertsTransmitFailureToScErrorWithoutThrowing)
{
    // A DetachedTag connection has no card handle: PCSCConnection::transmitRaw
    // returns an error (SCardTransmit on a null handle). The bridge transmit
    // op MUST turn it into an SC error code and never throw — a C++ exception
    // crossing the libopensc C frames would be undefined behaviour. This is
    // the exception-safety contract; the wire-level round trip is covered by the
    // HW test.
    PCSCConnection conn(PCSCConnection::DetachedTag{}, "FakeReader2");
    OpenScBridge bridge;
    bridge.data.conn = &conn;
    bridge.readerName = "FakeReader2";

    sc_context_t* ctx = nullptr;
    ASSERT_EQ(sc_establish_context(&ctx, "librescrs-bridge-test"), 0);
    const std::vector<uint8_t> atr{0x3B, 0x00};
    initBridgeReader(ctx, bridge, atr);

    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_2_SHORT;
    a.cla = 0x00;
    a.ins = 0xCA;
    a.p1 = 0x00;
    a.p2 = 0x00;
    a.le = 256;
    uint8_t respbuf[256] = {};
    a.resp = respbuf;
    a.resplen = sizeof(respbuf);

    int rc = SC_SUCCESS;
    EXPECT_NO_THROW({ rc = bridge.reader.ops->transmit(&bridge.reader, &a); });
    EXPECT_EQ(rc, SC_ERROR_TRANSMIT_FAILED);

    sc_release_context(ctx);
}

// The same op without a channel: one raw exchange on the connection. The
// connection answers a command the card's reset left unanswered with a
// card-reset error, and the bridge passes that on as OpenSC's own.
TEST(OpenScBridgeTransmit, ReportsACardResetOnTheRawBranch)
{
    using LibreSCRS::SmartCard::TransportError;
    PCSCConnection conn(PCSCConnection::DetachedTag{}, "FakeReaderReset");
    std::optional<TransportError::Kind> failure = TransportError::Kind::CardReset;
    conn.setDetachedRawResponder(
        [&failure](std::span<const std::uint8_t>) -> std::expected<APDUResponse, TransportError> {
            if (failure)
                return std::unexpected(TransportError{*failure, "scripted"});
            return APDUResponse{{}, 0x90, 0x00};
        });
    OpenScBridge bridge;
    bridge.data.conn = &conn;
    bridge.readerName = "FakeReaderReset";

    sc_context_t* ctx = nullptr;
    ASSERT_EQ(sc_establish_context(&ctx, "librescrs-bridge-test"), 0);
    const std::vector<uint8_t> atr{0x3B, 0x00};
    initBridgeReader(ctx, bridge, atr);

    const auto select = [&] {
        sc_apdu_t a{};
        a.cse = SC_APDU_CASE_1;
        a.cla = 0x00;
        a.ins = 0xA4;
        a.p1 = 0x04;
        a.p2 = 0x0C;
        return bridge.reader.ops->transmit(&bridge.reader, &a);
    };

    EXPECT_EQ(select(), SC_ERROR_CARD_RESET);
    // Any other failed exchange stays a failed transmit, and an answer an answer.
    failure = TransportError::Kind::ReaderUnavailable;
    EXPECT_EQ(select(), SC_ERROR_TRANSMIT_FAILED);
    failure.reset();
    EXPECT_EQ(select(), SC_SUCCESS);

    sc_release_context(ctx);
}

// ── Tunnel branch ──────────────────────────────────────────────────────────
// With BridgeData::channel installed, the transmit op forwards the sc_apdu
// through the live secure channel (field-by-field mapping, short cases and an
// extended Le)
// instead of the raw connection. The FakeChannel captures the mapped
// APDUCommand and the forwarded CancelToken, and scripts replies via
// transmitHandler. SW bytes pass through UNCHANGED; fatality is judged by
// a returned TransportError, never by SW pattern.

class OpenScBridgeTunnel : public ::testing::Test
{
protected:
    void SetUp() override
    {
        ASSERT_EQ(sc_establish_context(&ctx, "librescrs-bridge-test"), 0);
        bridge.data.conn = &conn;
        bridge.readerName = "FakeReaderTunnel";
        const std::vector<uint8_t> atr{0x3B, 0x00};
        initBridgeReader(ctx, bridge, atr);
        bridge.data.channel = &channel;
    }

    void TearDown() override
    {
        sc_release_context(ctx);
    }

    int transmit(sc_apdu_t* apdu)
    {
        return bridge.reader.ops->transmit(&bridge.reader, apdu);
    }

    PCSCConnection conn{PCSCConnection::DetachedTag{}, "FakeReaderTunnel"};
    OpenScBridge bridge;
    FakeChannel channel{AppletAid{0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01}, ChannelState::Open, /*carriesSm=*/true};
    sc_context_t* ctx = nullptr;
};

TEST_F(OpenScBridgeTunnel, MapsCase1WithoutLe)
{
    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_1;
    a.cla = 0x00;
    a.ins = 0xA4;
    a.p1 = 0x04;
    a.p2 = 0x0C;

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    const auto& cmd = channel.lastWrappedCommand();
    EXPECT_EQ(cmd.cla, 0x00);
    EXPECT_EQ(cmd.ins, 0xA4);
    EXPECT_EQ(cmd.p1, 0x04);
    EXPECT_EQ(cmd.p2, 0x0C);
    EXPECT_TRUE(cmd.data.empty());
    EXPECT_FALSE(cmd.hasLe);
    EXPECT_EQ(a.sw1, 0x90u);
    EXPECT_EQ(a.sw2, 0x00u);
}

TEST_F(OpenScBridgeTunnel, MapsCase2ShortWithLe)
{
    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_2_SHORT;
    a.cla = 0x00;
    a.ins = 0xB0;
    a.p1 = 0x00;
    a.p2 = 0x00;
    a.le = 4;
    uint8_t respbuf[4] = {};
    a.resp = respbuf;
    a.resplen = sizeof(respbuf);

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    const auto& cmd = channel.lastWrappedCommand();
    EXPECT_TRUE(cmd.data.empty());
    EXPECT_TRUE(cmd.hasLe);
    EXPECT_EQ(cmd.le, 4);
}

TEST_F(OpenScBridgeTunnel, MapsLe256ToZero)
{
    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_2_SHORT;
    a.cla = 0x00;
    a.ins = 0xB0;
    a.p1 = 0x00;
    a.p2 = 0x00;
    a.le = 256;
    uint8_t respbuf[256] = {};
    a.resp = respbuf;
    a.resplen = sizeof(respbuf);

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    const auto& cmd = channel.lastWrappedCommand();
    EXPECT_TRUE(cmd.hasLe);
    EXPECT_EQ(cmd.le, 0);
}

TEST_F(OpenScBridgeTunnel, MapsCase3ShortDataWithoutLe)
{
    const uint8_t path[] = {0x3F, 0x00};
    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_3_SHORT;
    a.cla = 0x00;
    a.ins = 0xA4;
    a.p1 = 0x00;
    a.p2 = 0x0C;
    a.data = path;
    a.datalen = sizeof(path);
    a.lc = sizeof(path);

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    const auto& cmd = channel.lastWrappedCommand();
    EXPECT_EQ(cmd.data, (std::vector<uint8_t>{0x3F, 0x00}));
    EXPECT_FALSE(cmd.hasLe);
}

TEST_F(OpenScBridgeTunnel, MapsCase4ShortDataAndLe)
{
    const uint8_t aid[] = {0xA0, 0x00, 0x00, 0x02, 0x47};
    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_4_SHORT;
    a.cla = 0x00;
    a.ins = 0xA4;
    a.p1 = 0x04;
    a.p2 = 0x00;
    a.data = aid;
    a.datalen = sizeof(aid);
    a.lc = sizeof(aid);
    a.le = 256;
    uint8_t respbuf[256] = {};
    a.resp = respbuf;
    a.resplen = sizeof(respbuf);

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    const auto& cmd = channel.lastWrappedCommand();
    EXPECT_EQ(cmd.data, (std::vector<uint8_t>{0xA0, 0x00, 0x00, 0x02, 0x47}));
    EXPECT_TRUE(cmd.hasLe);
    EXPECT_EQ(cmd.le, 0);
}

TEST_F(OpenScBridgeTunnel, RejectsExtendedDataWithoutTouchingChannel)
{
    const std::vector<uint8_t> data(300, 0x11);
    for (const unsigned cse : {SC_APDU_CASE_3_EXT, SC_APDU_CASE_4_EXT}) {
        sc_apdu_t a{};
        a.cse = static_cast<int>(cse);
        a.cla = 0x00;
        a.ins = 0xD6;
        a.data = data.data();
        a.datalen = data.size();
        a.lc = data.size();
        a.le = 256;

        EXPECT_EQ(transmit(&a), SC_ERROR_NOT_SUPPORTED);
    }
    EXPECT_EQ(channel.transmits(), 0);
}

TEST_F(OpenScBridgeTunnel, PassesSwThroughUnchanged)
{
    // 6988 (SM data object incorrect) is the measured SM-fatal SW: the card
    // driver above the bridge must see it EXACTLY as the card returned it.
    channel.transmitHandler = [](const auto&) {
        APDUResponse r;
        r.sw1 = 0x69;
        r.sw2 = 0x88;
        return r;
    };

    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_1;
    a.cla = 0x00;
    a.ins = 0xA4;
    a.p1 = 0x04;
    a.p2 = 0x0C;

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    EXPECT_EQ(a.sw1, 0x69u);
    EXPECT_EQ(a.sw2, 0x88u);
}

TEST_F(OpenScBridgeTunnel, PassesRealCard6F00ThroughWhileChannelOpen)
{
    // A REAL card 6F00 with the channel still Open is NOT a sentinel:
    // fatality is judged by channel state, never by SW pattern.
    channel.transmitHandler = [](const auto&) {
        APDUResponse r;
        r.sw1 = 0x6F;
        r.sw2 = 0x00;
        return r;
    };

    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_1;
    a.cla = 0x00;
    a.ins = 0x00;
    a.p1 = 0x00;
    a.p2 = 0x00;

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    EXPECT_EQ(a.sw1, 0x6Fu);
    EXPECT_EQ(a.sw2, 0x00u);
}

// A card answer 6F01 is the card's own: passed through like any other.
TEST_F(OpenScBridgeTunnel, ACardAnswer6F01IsPassedThrough)
{
    channel.transmitHandler = [](const auto&) {
        APDUResponse r;
        r.sw1 = 0x6F;
        r.sw2 = 0x01;
        return r;
    };

    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_1;
    a.cla = 0x00;
    a.ins = 0xA4;
    a.p1 = 0x04;
    a.p2 = 0x0C;

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    EXPECT_EQ(a.sw1, 0x6Fu);
    EXPECT_EQ(a.sw2, 0x01u);
}

// A card that was reset is reported as that: OpenSC then drops what it holds
// about the card -- the selected file, the verified PINs -- instead of taking
// the failure for a broken exchange and going on with a state the card lost.
TEST_F(OpenScBridgeTunnel, ACardResetIsReportedAsACardReset)
{
    channel.transmitFailure =
        LibreSCRS::SmartCard::TransportError{LibreSCRS::SmartCard::TransportError::Kind::CardReset, "scripted"};

    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_1;
    a.cla = 0x00;
    a.ins = 0xA4;
    a.p1 = 0x04;
    a.p2 = 0x0C;

    EXPECT_EQ(transmit(&a), SC_ERROR_CARD_RESET);
}

// Every other transport error, whatever its kind, is a failed transmit; the
// bridge reads no channel state and leaves cancellation to the caller's token.
TEST_F(OpenScBridgeTunnel, EveryOtherTransportErrorIsAFailedTransmit)
{
    using Kind = LibreSCRS::SmartCard::TransportError::Kind;
    for (const auto kind : {Kind::Cancelled, Kind::IntegrityFailure, Kind::ChannelUnusable, Kind::ReaderUnavailable,
                            Kind::NoCardPresent}) {
        channel.transmitFailure = LibreSCRS::SmartCard::TransportError{kind, "scripted"};

        sc_apdu_t a{};
        a.cse = SC_APDU_CASE_1;
        a.cla = 0x00;
        a.ins = 0xA4;
        a.p1 = 0x04;
        a.p2 = 0x0C;

        EXPECT_EQ(transmit(&a), SC_ERROR_TRANSMIT_FAILED) << static_cast<int>(kind);
    }
}

TEST_F(OpenScBridgeTunnel, AChannelThatIsNotOpenIsAFailedTransmit)
{
    for (const auto state : {ChannelState::Failed, ChannelState::Closed}) {
        channel.setState(state);

        sc_apdu_t a{};
        a.cse = SC_APDU_CASE_1;
        a.cla = 0x00;
        a.ins = 0xA4;
        a.p1 = 0x04;
        a.p2 = 0x0C;

        EXPECT_EQ(transmit(&a), SC_ERROR_TRANSMIT_FAILED);
    }
}

TEST_F(OpenScBridgeTunnel, ClampsResponseBodyToResplen)
{
    channel.transmitHandler = [](const auto&) {
        APDUResponse r;
        r.data = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        r.sw1 = 0x90;
        r.sw2 = 0x00;
        return r;
    };

    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_2_SHORT;
    a.cla = 0x00;
    a.ins = 0xB0;
    a.p1 = 0x00;
    a.p2 = 0x00;
    a.le = 4;
    uint8_t respbuf[4] = {};
    a.resp = respbuf;
    a.resplen = sizeof(respbuf);

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    EXPECT_EQ(a.resplen, 4u);
    EXPECT_EQ(respbuf[0], 0x01);
    EXPECT_EQ(respbuf[3], 0x04);
    EXPECT_EQ(a.sw1, 0x90u);
    EXPECT_EQ(a.sw2, 0x00u);
}

TEST_F(OpenScBridgeTunnel, HandlesNullResponseBuffer)
{
    channel.transmitHandler = [](const auto&) {
        APDUResponse r;
        r.data = {0xAA, 0xBB};
        r.sw1 = 0x90;
        r.sw2 = 0x00;
        return r;
    };

    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_3_SHORT;
    a.cla = 0x00;
    a.ins = 0xA4;
    const uint8_t path[] = {0x3F, 0x00};
    a.data = path;
    a.datalen = sizeof(path);
    a.lc = sizeof(path);

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    EXPECT_EQ(a.resplen, 0u);
    EXPECT_EQ(a.sw1, 0x90u);
}

TEST_F(OpenScBridgeTunnel, ExceptionFromChannelBecomesTransmitFailed)
{
    // Card removal mid-operation: the failure from transmitRaw reaches the bridge
    // as an exception out of the channel; the bridge must catch it at the C boundary.
    channel.transmitHandler = [](const auto&) -> APDUResponse { throw std::runtime_error("card removed"); };

    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_1;
    a.cla = 0x00;
    a.ins = 0xA4;
    a.p1 = 0x04;
    a.p2 = 0x0C;

    int rc = SC_SUCCESS;
    EXPECT_NO_THROW({ rc = transmit(&a); });
    EXPECT_EQ(rc, SC_ERROR_TRANSMIT_FAILED);
}

TEST_F(OpenScBridgeTunnel, ForwardsOperationTokenToChannel)
{
    CancelSource src;
    bridge.data.token = src.token();

    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_1;
    a.cla = 0x00;
    a.ins = 0xA4;
    a.p1 = 0x04;
    a.p2 = 0x0C;

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    // A default-constructed token is never cancellable — cancellability
    // proves the OPERATION token reached the channel, and the shared state
    // proves a later cancellation is visible through it.
    EXPECT_TRUE(channel.lastToken().isCancellable());
    EXPECT_FALSE(channel.lastToken().isCancelled());
    src.requestCancel();
    EXPECT_TRUE(channel.lastToken().isCancelled());
}

// An extended read goes to the channel with the length OpenSC asked for; how
// much of it the card is asked for is the channel's to decide. The longest Le
// of OpenSC does not fit the command's field and is cut by one.
TEST_F(OpenScBridgeTunnel, CarriesAnExtendedRead)
{
    channel.transmitHandler = [](const auto&) { return APDUResponse{std::vector<uint8_t>(927, 0x5A), 0x90, 0x00}; };
    for (const auto& [asked, carried] : {std::pair<size_t, unsigned>{3000, 3000}, {65535, 65535}, {65536, 65535}}) {
        SCOPED_TRACE(asked);
        std::vector<uint8_t> answer(asked);
        sc_apdu_t a{};
        a.cse = SC_APDU_CASE_2_EXT;
        a.ins = 0xB0;
        a.p1 = 0x01;
        a.p2 = 0x02;
        a.le = asked;
        a.resp = answer.data();
        a.resplen = answer.size();
        ASSERT_EQ(transmit(&a), SC_SUCCESS);
        const auto& cmd = channel.lastWrappedCommand();
        EXPECT_EQ(cmd.ins, 0xB0);
        EXPECT_EQ(cmd.p1, 0x01);
        EXPECT_EQ(cmd.p2, 0x02);
        EXPECT_TRUE(cmd.data.empty());
        EXPECT_TRUE(cmd.hasLe);
        EXPECT_EQ(cmd.le, carried);
        EXPECT_EQ(a.resplen, 927U);
        EXPECT_EQ(answer[926], 0x5A);
    }
}

// Under the channel nothing is repeated by the bridge: a refused read is the
// answer, and a failed one the failure. A second command could only go out on
// a channel the first one ended.
TEST_F(OpenScBridgeTunnel, ARefusedExtendedReadIsNotRepeated)
{
    receiveExtendedReads(bridge);
    std::vector<uint8_t> answer(1000);
    const auto read = [&](sc_apdu_t& a) {
        a = sc_apdu_t{};
        a.cse = SC_APDU_CASE_2_EXT;
        a.ins = 0xB0;
        a.le = answer.size();
        a.resp = answer.data();
        a.resplen = answer.size();
        return transmit(&a);
    };
    sc_apdu_t a{};
    channel.transmitHandler = [](const auto&) { return APDUResponse{{}, 0x67, 0x00}; };
    EXPECT_EQ(read(a), SC_SUCCESS);
    EXPECT_EQ(a.sw1, 0x67U);
    EXPECT_EQ(channel.transmits(), 1);
    channel.transmitFailure =
        LibreSCRS::SmartCard::TransportError{LibreSCRS::SmartCard::TransportError::Kind::IntegrityFailure, "scripted"};
    EXPECT_EQ(read(a), SC_ERROR_TRANSMIT_FAILED);
    EXPECT_EQ(channel.transmits(), 2);
    EXPECT_EQ(bridge.reader.max_recv_size, kExtendedRecvSize);
}

TEST_F(OpenScBridgeTunnel, LeavesReaderSizesUntouched)
{
    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_1;
    a.cla = 0x00;
    a.ins = 0xA4;
    a.p1 = 0x04;
    a.p2 = 0x0C;

    ASSERT_EQ(transmit(&a), SC_SUCCESS);
    EXPECT_EQ(bridge.reader.max_send_size, static_cast<size_t>(SC_READER_SHORT_APDU_MAX_SEND_SIZE));
    EXPECT_EQ(bridge.reader.max_recv_size, static_cast<size_t>(SC_READER_SHORT_APDU_MAX_RECV_SIZE));
}

// ── Reader sizes ───────────────────────────────────────────────────────────
// The reader starts at short-APDU sizes. A binding that may read with
// extended length raises what it receives and nothing else, and a binding
// that starts puts it back to short.

TEST(OpenScBridgeSizes, ExtendedReadsRaiseTheReceiveLimitOnly)
{
    OpenScBridge bridge;
    bridge.readerName = "FakeReaderSizes";
    sc_context_t* ctx = nullptr;
    ASSERT_EQ(sc_establish_context(&ctx, "librescrs-bridge-test"), 0);
    initBridgeReader(ctx, bridge, std::vector<uint8_t>{0x3B, 0x00});
    EXPECT_EQ(bridge.reader.max_send_size, static_cast<size_t>(SC_READER_SHORT_APDU_MAX_SEND_SIZE));
    EXPECT_EQ(bridge.reader.max_recv_size, static_cast<size_t>(SC_READER_SHORT_APDU_MAX_RECV_SIZE));

    receiveExtendedReads(bridge);
    EXPECT_EQ(bridge.reader.max_send_size, static_cast<size_t>(SC_READER_SHORT_APDU_MAX_SEND_SIZE));
    EXPECT_EQ(bridge.reader.max_recv_size, 65536U);
    EXPECT_EQ(kExtendedRecvSize, 65536U);

    useShortApdus(bridge);
    EXPECT_EQ(bridge.reader.max_send_size, static_cast<size_t>(SC_READER_SHORT_APDU_MAX_SEND_SIZE));
    EXPECT_EQ(bridge.reader.max_recv_size, static_cast<size_t>(SC_READER_SHORT_APDU_MAX_RECV_SIZE));
    sc_release_context(ctx);
}

// On the raw branch the bridge carries an extended READ BINARY in the form
// OpenSC encodes it, Le in two bytes, and the whole answer back.
TEST(OpenScBridgeTransmit, CarriesAnExtendedReadOnTheRawBranch)
{
    using LibreSCRS::SmartCard::TransportError;
    PCSCConnection conn(PCSCConnection::DetachedTag{}, "FakeReaderExtended");
    std::vector<uint8_t> sent;
    conn.setDetachedRawResponder(
        [&sent](std::span<const std::uint8_t> bytes) -> std::expected<APDUResponse, TransportError> {
            sent.assign(bytes.begin(), bytes.end());
            return APDUResponse{std::vector<uint8_t>(1000, 0x5A), 0x90, 0x00};
        });
    OpenScBridge bridge;
    bridge.data.conn = &conn;
    bridge.readerName = "FakeReaderExtended";
    sc_context_t* ctx = nullptr;
    ASSERT_EQ(sc_establish_context(&ctx, "librescrs-bridge-test"), 0);
    initBridgeReader(ctx, bridge, std::vector<uint8_t>{0x3B, 0x00});
    receiveExtendedReads(bridge);

    std::vector<uint8_t> answer(1000);
    sc_apdu_t a{};
    a.cse = SC_APDU_CASE_2_EXT;
    a.cla = 0x00;
    a.ins = 0xB0;
    a.le = answer.size();
    a.resp = answer.data();
    a.resplen = answer.size();
    ASSERT_EQ(bridge.reader.ops->transmit(&bridge.reader, &a), SC_SUCCESS);
    EXPECT_EQ(sent, (std::vector<uint8_t>{0x00, 0xB0, 0x00, 0x00, 0x00, 0x03, 0xE8}));
    EXPECT_EQ(a.resplen, answer.size());
    EXPECT_EQ(a.sw1, 0x90);
    EXPECT_EQ(answer, std::vector<uint8_t>(1000, 0x5A));
    sc_release_context(ctx);
}

// ── A refused extended read ────────────────────────────────────────────────
// A reader or a connection that does not take an extended Le refuses the
// first such read. The bridge repeats that one read short and, when data
// comes back, receives short until the next binding.

class OpenScBridgeRefusedRead : public ::testing::Test
{
protected:
    using TransportError = LibreSCRS::SmartCard::TransportError;
    using Kind = TransportError::Kind;
    using Answer = std::expected<APDUResponse, TransportError>;

    void SetUp() override
    {
        ASSERT_EQ(sc_establish_context(&ctx, "librescrs-bridge-test"), 0);
        bridge.data.conn = &conn;
        bridge.readerName = "FakeReaderRefusing";
        initBridgeReader(ctx, bridge, std::vector<uint8_t>{0x3B, 0x00});
        receiveExtendedReads(bridge);
        conn.setDetachedRawResponder([this](std::span<const std::uint8_t> bytes) -> Answer {
            sent.emplace_back(bytes.begin(), bytes.end());
            if (sent.size() > answers.size())
                throw std::runtime_error("more commands than scripted");
            return answers[sent.size() - 1];
        });
    }

    void TearDown() override
    {
        sc_release_context(ctx);
    }

    static Answer failure(Kind kind)
    {
        return std::unexpected(TransportError{kind, "scripted"});
    }

    static Answer statusWord(uint8_t sw1, uint8_t sw2, std::vector<uint8_t> data = {})
    {
        return APDUResponse{std::move(data), sw1, sw2};
    }

    /// One command with an Le of 1000 at offset 0102.
    int transmit(unsigned char ins = 0xB0)
    {
        apdu = sc_apdu_t{};
        apdu.cse = SC_APDU_CASE_2_EXT;
        apdu.ins = ins;
        apdu.p1 = 0x01;
        apdu.p2 = 0x02;
        apdu.le = buffer.size();
        apdu.resp = buffer.data();
        apdu.resplen = buffer.size();
        return bridge.reader.ops->transmit(&bridge.reader, &apdu);
    }

    PCSCConnection conn{PCSCConnection::DetachedTag{}, "FakeReaderRefusing"};
    OpenScBridge bridge;
    sc_context_t* ctx = nullptr;
    std::vector<Answer> answers;
    std::vector<std::vector<uint8_t>> sent;
    std::vector<uint8_t> buffer = std::vector<uint8_t>(1000);
    sc_apdu_t apdu{};

    const std::vector<uint8_t> kExtended{0x00, 0xB0, 0x01, 0x02, 0x00, 0x03, 0xE8};
    const std::vector<uint8_t> kShort{0x00, 0xB0, 0x01, 0x02, 0x00};
};

TEST_F(OpenScBridgeRefusedRead, IsRepeatedShortAndTheReaderStaysShort)
{
    for (const auto& refusal : {statusWord(0x67, 0x00), statusWord(0x6A, 0x86), statusWord(0x6A, 0x87),
                                statusWord(0x6B, 0x00), failure(Kind::ProtocolError)}) {
        receiveExtendedReads(bridge);
        sent.clear();
        answers = {refusal, statusWord(0x90, 0x00, std::vector<uint8_t>(256, 0x5A))};
        ASSERT_EQ(transmit(), SC_SUCCESS);
        EXPECT_EQ(sent, (std::vector<std::vector<uint8_t>>{kExtended, kShort}));
        EXPECT_EQ(apdu.sw1, 0x90U);
        EXPECT_EQ(apdu.resplen, 256U);
        EXPECT_EQ(buffer[255], 0x5A);
        EXPECT_EQ(bridge.reader.max_recv_size, 256U);
        EXPECT_EQ(bridge.reader.max_send_size, 255U);
    }
}

// The read repeated short is the last one sent, so its outcome is what OpenSC
// gets, whatever it is; without data the reader goes on receiving extended.
TEST_F(OpenScBridgeRefusedRead, WhenTheRepeatFailsTooItsOutcomeIsTheAnswer)
{
    for (const auto& refusal : {statusWord(0x67, 0x00), failure(Kind::ProtocolError)}) {
        sent.clear();
        answers = {refusal, statusWord(0x69, 0x82)};
        EXPECT_EQ(transmit(), SC_SUCCESS);
        EXPECT_EQ(apdu.sw1, 0x69U);
        EXPECT_EQ(apdu.sw2, 0x82U);
        EXPECT_EQ(apdu.resplen, 0U);
        EXPECT_EQ(sent.size(), 2U);

        sent.clear();
        answers = {refusal, failure(Kind::ReaderUnavailable)};
        EXPECT_EQ(transmit(), SC_ERROR_TRANSMIT_FAILED);
        EXPECT_EQ(sent.size(), 2U);

        sent.clear();
        answers = {refusal, failure(Kind::CardReset)};
        EXPECT_EQ(transmit(), SC_ERROR_CARD_RESET) << "a reset on the repeat was hidden";
        EXPECT_EQ(sent.size(), 2U);
        EXPECT_EQ(bridge.reader.max_recv_size, kExtendedRecvSize);
    }
}

// A reset, any other answer of the card, and a command that is no READ BINARY
// are not repeated.
TEST_F(OpenScBridgeRefusedRead, NothingElseIsRepeated)
{
    answers = {failure(Kind::CardReset)};
    EXPECT_EQ(transmit(), SC_ERROR_CARD_RESET);
    EXPECT_EQ(sent.size(), 1U);
    for (const auto& answer : {statusWord(0x62, 0x82), statusWord(0x69, 0x82), statusWord(0x6A, 0x82)}) {
        sent.clear();
        answers = {answer};
        EXPECT_EQ(transmit(), SC_SUCCESS);
        EXPECT_EQ(sent.size(), 1U);
    }
    sent.clear();
    answers = {statusWord(0x67, 0x00)};
    EXPECT_EQ(transmit(0xCA), SC_SUCCESS);
    EXPECT_EQ(sent.size(), 1U);
    EXPECT_EQ(bridge.reader.max_recv_size, kExtendedRecvSize);
}
