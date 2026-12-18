// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The CryptoTokenKit body of PCSCConnection against a scripted CryptoTokenKit:
// one exclusive session held per connection, what happens when it is lost,
// and that the PC/SC codes the rest of the library classifies come out the
// same. Runs on every platform: the facade is replaced at link time.

#include <gtest/gtest.h>

#include "ctk_fake.h"
#include "pcsc_connection.h"
#include "pcsc_raw_diagnostic.h"

#include <LibreSCRS/Logging.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using LibreSCRS::SmartCard::TransportError;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::CardTransaction;
using LibreSCRS::SmartCard::Internal::PCSCConnection;
using LibreSCRS::SmartCard::Internal::ReadLengthState;
using Kind = LibreSCRS::SmartCard::TransportError::Kind;
namespace Ctk = LibreSCRS::SmartCard::Internal::Ctk;
namespace Fake = LibreSCRS::SmartCard::Internal::Ctk::Fake;
using Bytes = std::vector<std::uint8_t>;

const std::string kReaderA = "Fake Reader A";
const std::string kReaderB = "Fake Reader B";
const Bytes kReadBinary{0x00, 0xB0, 0x00, 0x00, 0x04};

std::unique_ptr<PCSCConnection> connect(const std::string& reader)
{
    auto opened = LibreSCRS::SmartCard::Internal::openRawDiagnostic(reader);
    return opened ? std::move(*opened) : nullptr;
}

auto tryConnect(const std::string& reader)
{
    return LibreSCRS::SmartCard::Internal::openRawDiagnostic(reader);
}

// The error of @p r with its detail copied to @p message, or nothing when it succeeded.
template <typename T>
std::optional<Kind> kindOf(const std::expected<T, TransportError>& r, std::string* message = nullptr)
{
    if (r) {
        return std::nullopt;
    }
    if (message) {
        *message = r.error().detail;
    }
    return r.error().kind;
}

APDUCommand readBinaryCommand()
{
    return LibreSCRS::SmartCard::Internal::readBinary(0x0000, 0x10);
}

using Reply = std::expected<Bytes, Ctk::CtkStatus>;

// The command that learns the read length: READ BINARY, SFI 1, Le 2048.
const Bytes kLearn{0x00, 0xB0, 0x81, 0x00, 0x00, 0x08, 0x00};

// Opens a connection to a card that answers @p replies in order; 9000 once they
// run out.
std::unique_ptr<PCSCConnection> connectScripted(const std::string& reader, std::vector<Reply> replies)
{
    auto script = std::make_shared<std::vector<Reply>>(std::move(replies));
    Fake::slot(reader).responder = [script](std::span<const std::uint8_t>) -> Reply {
        if (script->empty())
            return Bytes{0x90, 0x00};
        auto next = std::move(script->front());
        script->erase(script->begin());
        return next;
    };
    return connect(reader);
}

// Commands the card received so far.
std::vector<Bytes> commandsReceived(const std::string& reader)
{
    return Fake::calls(reader).received;
}

class CtkConnection : public ::testing::Test
{
protected:
    void SetUp() override
    {
        Fake::reset();
        (void)Fake::slot(kReaderA);
    }
};

} // namespace

TEST_F(CtkConnection, OpenHoldsOneSessionUntilDestroyed)
{
    {
        auto conn = connect(kReaderA);
        for (int i = 0; i < 5; ++i)
            (void)conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));
        EXPECT_EQ(Fake::calls(kReaderA).ends, 0);
    }
    const auto c = Fake::calls(kReaderA);
    EXPECT_EQ(c.opens, 1);
    EXPECT_EQ(c.exchanges, 5);
    EXPECT_EQ(c.ends, 1);
    EXPECT_EQ(c.maxLiveSessions, 1);
    EXPECT_EQ(c.lastDeadline, std::chrono::seconds{10});
}

TEST_F(CtkConnection, TransactionsNeverTouchTheSession)
{
    auto conn = connect(kReaderA);
    {
        auto outer = CardTransaction::begin(*conn);
        ASSERT_TRUE(outer);
        {
            auto inner = CardTransaction::begin(*conn);
            ASSERT_TRUE(inner);
            (void)conn->transmit(readBinaryCommand());
        }
        (void)conn->transmit(readBinaryCommand());
    }
    {
        auto again = CardTransaction::begin(*conn);
        ASSERT_TRUE(again);
        (void)conn->transmit(readBinaryCommand());
    }
    const auto c = Fake::calls(kReaderA);
    EXPECT_EQ(c.opens, 1);
    EXPECT_EQ(c.ends, 0);
}

TEST_F(CtkConnection, LostSessionWithCardPresentReconnectsOnceAndRetries)
{
    // A plain command: the body passes it on as bytes, and the card's answer
    // reaches the caller unchanged.
    Fake::slot(kReaderA).responder = [](std::span<const std::uint8_t>) -> std::expected<Bytes, Ctk::CtkStatus> {
        return Bytes{0x69, 0x88};
    };
    auto conn = connect(kReaderA);
    (void)conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));
    Fake::loseSession(kReaderA);

    const auto response = conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));

    const auto c = Fake::calls(kReaderA);
    EXPECT_EQ(c.opens, 2);
    EXPECT_EQ(c.ends, 1);
    EXPECT_EQ(c.order, (std::vector<std::string>{"open", "end", "open"})) << "the dead session ends before a new one";
    ASSERT_EQ(c.received.size(), 3U) << "the first APDU, then the second one exactly twice";
    EXPECT_EQ(c.received[1], kReadBinary);
    EXPECT_EQ(c.received[2], kReadBinary);
    ASSERT_TRUE(response);
    EXPECT_EQ(response->statusWord(), 0x6988);
}

TEST_F(CtkConnection, LostSessionReconnectsButDoesNotResendASecureMessagingCommand)
{
    // A secure-messaging wrapped READ BINARY. The new session has no SM
    // session on the card and the send-sequence counter is spent, so the
    // command is not sent again: the connection reconnects and the caller
    // is told the card was reset.
    const Bytes wrapped{0x0C, 0xB0, 0x00, 0x00, 0x0D, 0x97, 0x01, 0x00, 0x8E, 0x08,
                        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00};
    Fake::slot(kReaderA).responder = [](std::span<const std::uint8_t>) -> std::expected<Bytes, Ctk::CtkStatus> {
        return Bytes{0x69, 0x88};
    };
    auto conn = connect(kReaderA);
    (void)conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));
    Fake::loseSession(kReaderA);

    EXPECT_EQ(kindOf(conn->transmitRaw(std::span<const std::uint8_t>(wrapped))), Kind::CardReset);

    const auto c = Fake::calls(kReaderA);
    EXPECT_EQ(c.order, (std::vector<std::string>{"open", "end", "open"})) << "the connection still recovers";
    ASSERT_EQ(c.received.size(), 2U) << "the first APDU, then the wrapped one once";
    EXPECT_EQ(c.received[1], wrapped);
}

// A caller that holds the transaction is in the middle of a sequence that builds on what the card had selected:
// the reset took that away, so the command is not sent again. The connection recovers, the caller is told, and
// what it sends next reaches the card. Once the transaction is released a plain command is resent as before.
TEST_F(CtkConnection, LostSessionUnderAHeldTransactionReconnectsAndDoesNotResend)
{
    Fake::slot(kReaderA).responder = [](std::span<const std::uint8_t>) -> std::expected<Bytes, Ctk::CtkStatus> {
        return Bytes{0x69, 0x88};
    };
    const Bytes getData{0x00, 0xCB, 0x3F, 0xFF, 0x00};
    auto conn = connect(kReaderA);
    {
        auto held = CardTransaction::begin(*conn);
        ASSERT_TRUE(held);
        ASSERT_TRUE(conn->isTransactionHeld());
        (void)conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));
        Fake::loseSession(kReaderA);

        EXPECT_EQ(kindOf(conn->transmitRaw(std::span<const std::uint8_t>(getData))), Kind::CardReset);

        auto c = Fake::calls(kReaderA);
        EXPECT_EQ(c.order, (std::vector<std::string>{"open", "end", "open"})) << "the connection still recovers";
        ASSERT_EQ(c.received.size(), 2U) << "the first APDU, then the lost one exactly once";
        EXPECT_EQ(c.received[1], getData);

        // The handle is usable: the caller's next command is answered.
        const auto next = conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));
        ASSERT_TRUE(next);
        EXPECT_EQ(next->statusWord(), 0x6988);
        EXPECT_EQ(Fake::calls(kReaderA).received.size(), 3U);
    }

    // No transaction held: the same loss is recovered from by sending the command once more.
    ASSERT_FALSE(conn->isTransactionHeld());
    Fake::loseSession(kReaderA);
    const auto resent = conn->transmitRaw(std::span<const std::uint8_t>(getData));
    ASSERT_TRUE(resent);
    const auto c = Fake::calls(kReaderA);
    ASSERT_EQ(c.received.size(), 5U) << "sent, lost, and sent again";
    EXPECT_EQ(c.received[3], getData);
    EXPECT_EQ(c.received[4], getData);
}

TEST_F(CtkConnection, LostSessionHeldElsewhereFailsWithinTheBound)
{
    auto conn = connect(kReaderA);
    Fake::loseSession(kReaderA);
    Fake::slot(kReaderA).refuseOpenWith = Ctk::CtkStatus::SessionRefused;

    EXPECT_EQ(kindOf(conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary))), Kind::SessionRefused);
    EXPECT_EQ(Fake::calls(kReaderA).opens, 2) << "one reopen attempt for the call, no loop";
    EXPECT_EQ(kindOf(conn->beginTransaction()), Kind::SessionRefused);
    const auto c = Fake::calls(kReaderA);
    EXPECT_EQ(c.opens, 3) << "one more for the transaction";
    EXPECT_EQ(c.lastDeadline, std::chrono::seconds{10});
    EXPECT_EQ(c.liveSessions, 0);
}

TEST_F(CtkConnection, LostSessionWithCardGoneIsRemoved)
{
    auto conn = connect(kReaderA);
    Fake::removeCard(kReaderA);

    EXPECT_EQ(kindOf(conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary))), Kind::NoCardPresent);
    EXPECT_EQ(Fake::calls(kReaderA).opens, 1);
}

TEST_F(CtkConnection, SwappedCardIsRemovedNotRetried)
{
    auto conn = connect(kReaderA);
    (void)conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));
    Fake::swapCard(kReaderA, Fake::slot(kReaderA).atr); // another card, the same ATR

    const Bytes second{0x00, 0xB0, 0x00, 0x10, 0x04};
    EXPECT_EQ(kindOf(conn->transmitRaw(std::span<const std::uint8_t>(second))), Kind::NoCardPresent);
    const auto c = Fake::calls(kReaderA);
    EXPECT_EQ(c.opens, 1);
    EXPECT_EQ(std::count(c.received.begin(), c.received.end(), second), 0) << "the new card never sees the command";
}

TEST_F(CtkConnection, SensitiveCommandIsNeverRetriedAfterSessionLoss)
{
    const std::vector<Bytes> pinCommands{
        {0x00, 0x20, 0x00, 0x01, 0x08, 0x31, 0x32, 0x33, 0x34, 0xFF, 0xFF, 0xFF, 0xFF},
        {0x00, 0x24, 0x00, 0x01, 0x04, 0xAA, 0xBB, 0xCC, 0xDD},
        {0x00, 0x2C, 0x00, 0x01, 0x04, 0xAA, 0xBB, 0xCC, 0xDD},
        {0x0C, 0x20, 0x00, 0x01, 0x04, 0x87, 0x02, 0x01, 0x00},
    };
    for (const auto& pin : pinCommands) {
        SCOPED_TRACE(static_cast<int>(pin[1]));
        Fake::reset();
        (void)Fake::slot(kReaderA);
        auto conn = connect(kReaderA);
        Fake::loseSession(kReaderA);

        EXPECT_EQ(kindOf(conn->transmitRaw(std::span<const std::uint8_t>(pin))), Kind::CardReset);
        const auto c = Fake::calls(kReaderA);
        EXPECT_EQ(std::count(c.received.begin(), c.received.end(), pin), 1) << "sent once, never resent";
        EXPECT_EQ(c.opens, 2) << "the session is begun again for the next call";
    }

    // Control: a plain command is resent once.
    Fake::reset();
    (void)Fake::slot(kReaderA);
    auto conn = connect(kReaderA);
    Fake::loseSession(kReaderA);
    (void)conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));
    const auto c = Fake::calls(kReaderA);
    EXPECT_EQ(std::count(c.received.begin(), c.received.end(), kReadBinary), 2);
}

TEST_F(CtkConnection, ReaderUnpluggedDuringHeldSessionIsRemoved)
{
    auto conn = connect(kReaderA);
    Fake::removeSlot(kReaderA);

    EXPECT_EQ(kindOf(conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary))), Kind::NoCardPresent);
    EXPECT_EQ(Fake::calls(kReaderA).opens, 1);
}

TEST_F(CtkConnection, ReconnectOnLiveSessionIsANoOp)
{
    auto conn = connect(kReaderA);
    EXPECT_TRUE(conn->reconnect());
    const auto c = Fake::calls(kReaderA);
    EXPECT_EQ(c.opens, 1);
    EXPECT_EQ(c.exchanges, 0) << "connecting sends nothing";
}

TEST_F(CtkConnection, ResetIsUnsupported)
{
    auto conn = connect(kReaderA);
    EXPECT_EQ(kindOf(conn->reconnectWithReset()), Kind::ReaderUnavailable);
}

TEST_F(CtkConnection, ErrorMapping)
{
    struct Case
    {
        const char* name;
        std::function<void()> arrange;
        Kind kind;
        const char* says;
    };
    const Case cases[] = {
        {"NoManager", [] { Fake::setManagerPresent(false); }, Kind::ReaderUnavailable, "com.apple.security.smartcard"},
        {"UnknownSlot", [] { Fake::removeSlot(kReaderA); }, Kind::ReaderUnavailable, "unknown reader"},
        {"NoCard", [] { Fake::slot(kReaderA).state = Ctk::SlotState::Empty; }, Kind::NoCardPresent, "no smartcard"},
        {"Mute", [] { Fake::slot(kReaderA).state = Ctk::SlotState::MuteCard; }, Kind::ProtocolError, "mute"},
        {"SessionRefused", [] { Fake::slot(kReaderA).refuseOpenWith = Ctk::CtkStatus::SessionRefused; },
         Kind::SessionRefused, "exclusive session refused"},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.name);
        Fake::reset();
        (void)Fake::slot(kReaderA);
        c.arrange();
        std::string message;
        EXPECT_EQ(kindOf(tryConnect(kReaderA), &message), c.kind);
        EXPECT_NE(message.find(c.says), std::string::npos) << message;
        // CardSession classifies an open failure from these words: only a
        // missing card reads as "no card", and none reads as a protocol error.
        if (std::string(c.name) != "NoCard") {
            EXPECT_EQ(message.find("no smartcard"), std::string::npos) << message;
        }
        EXPECT_EQ(message.find("comm"), std::string::npos) << message;
        EXPECT_EQ(message.find("protocol"), std::string::npos) << message;
    }

    // A failed exchange.
    Fake::reset();
    Fake::slot(kReaderA).responder = [](std::span<const std::uint8_t>) -> std::expected<Bytes, Ctk::CtkStatus> {
        return std::unexpected(Ctk::CtkStatus::CommError);
    };
    auto conn = connect(kReaderA);
    std::string message;
    EXPECT_EQ(kindOf(conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary)), &message), Kind::ProtocolError);
    EXPECT_NE(message.find("transmit failed"), std::string::npos) << message;
}

TEST_F(CtkConnection, RefusedSessionIsNotRetried)
{
    Fake::slot(kReaderA).refuseOpenWith = Ctk::CtkStatus::SessionRefused;
    EXPECT_EQ(kindOf(tryConnect(kReaderA)), Kind::SessionRefused);
    EXPECT_EQ(Fake::calls(kReaderA).opens, 1);
}

TEST_F(CtkConnection, T0WrongLengthAndGetResponseUseTheSharedLoop)
{
    Fake::slot(kReaderA).protocol = Ctk::CtkProtocol::T0;
    std::vector<Bytes> replies{{0x6C, 0x07}, {0x01, 0x02, 0x03, 0x90, 0x00}};
    Fake::slot(kReaderA).responder = [&replies](std::span<const std::uint8_t>) -> std::expected<Bytes, Ctk::CtkStatus> {
        auto r = replies.front();
        replies.erase(replies.begin());
        return r;
    };
    auto conn = connect(kReaderA);
    auto response = conn->transmit(readBinaryCommand());
    ASSERT_TRUE(response);
    auto c = Fake::calls(kReaderA);
    ASSERT_EQ(c.received.size(), 2U);
    EXPECT_EQ(c.received[1], (Bytes{0x00, 0xB0, 0x00, 0x00, 0x07}));
    EXPECT_EQ(response->data, (Bytes{0x01, 0x02, 0x03}));

    // 61xx: the rest of the answer is fetched with GET RESPONSE.
    replies = {{0x61, 0x02}, {0xAA, 0xBB, 0x90, 0x00}};
    response = conn->transmit(readBinaryCommand());
    ASSERT_TRUE(response);
    c = Fake::calls(kReaderA);
    ASSERT_EQ(c.received.size(), 4U);
    EXPECT_EQ(c.received[3], (Bytes{0x00, 0xC0, 0x00, 0x00, 0x02}));
    EXPECT_EQ(response->data, (Bytes{0xAA, 0xBB}));
}

TEST_F(CtkConnection, ProtocolComesFromTheSession)
{
    for (const auto protocol : {Ctk::CtkProtocol::T0, Ctk::CtkProtocol::T1}) {
        Fake::reset();
        Fake::slot(kReaderA).protocol = protocol;
        std::vector<Bytes> replies{{0x6C, 0x07}, {0x01, 0x90, 0x00}};
        Fake::slot(kReaderA).responder =
            [&replies](std::span<const std::uint8_t>) -> std::expected<Bytes, Ctk::CtkStatus> {
            auto r = replies.front();
            replies.erase(replies.begin());
            return r;
        };
        auto conn = connect(kReaderA);
        const auto response = conn->transmit(readBinaryCommand());
        ASSERT_TRUE(response);
        const auto c = Fake::calls(kReaderA);
        if (protocol == Ctk::CtkProtocol::T0) {
            EXPECT_EQ(c.received.size(), 2U) << "T=0: 6C is answered by a resend";
            EXPECT_TRUE(response->isSuccess());
        } else {
            EXPECT_EQ(c.received.size(), 1U) << "T=1: 6C reaches the caller";
            EXPECT_EQ(response->statusWord(), 0x6C07);
        }
    }
}

TEST_F(CtkConnection, DetachedConnectionMatchesThePcscBody)
{
    // Measured on the PC/SC body with a null handle (macOS PCSC.framework):
    // SCARD_E_INVALID_HANDLE with these messages; transactions do nothing.
    PCSCConnection conn(PCSCConnection::DetachedTag{}, "detached");
    std::string message;
    EXPECT_EQ(kindOf(conn.transmitRaw(std::span<const std::uint8_t>(kReadBinary)), &message), Kind::ReaderUnavailable);
    EXPECT_EQ(message, "SCardTransmit failed");
    EXPECT_EQ(kindOf(conn.getATR(), &message), Kind::ReaderUnavailable);
    EXPECT_EQ(message, "SCardStatus failed");
    EXPECT_EQ(kindOf(conn.reconnect(), &message), Kind::ReaderUnavailable);
    EXPECT_EQ(message, "SCardReconnect failed");
    EXPECT_EQ(kindOf(conn.reconnectWithReset(), &message), Kind::ReaderUnavailable);
    EXPECT_EQ(message, "SCardReconnect (reset) failed");
    EXPECT_FALSE(kindOf(conn.beginTransaction()));
    conn.endTransaction();
}

TEST_F(CtkConnection, ListReadersIsTheSlotNames)
{
    (void)Fake::slot(kReaderB);
    auto listed = PCSCConnection::listReaders();
    ASSERT_TRUE(listed);
    auto names = *listed;
    std::sort(names.begin(), names.end());
    EXPECT_EQ(names, (std::vector<std::string>{kReaderA, kReaderB}));
    Fake::setManagerPresent(false);
    const auto none = PCSCConnection::listReaders();
    ASSERT_TRUE(none);
    EXPECT_TRUE(none->empty());
}

TEST_F(CtkConnection, ReaderBIsNotDelayedByReaderA)
{
    (void)Fake::slot(kReaderB);
    // A's exchange stays inside the card until B has finished its work (at
    // most 10 s). B finishing while A is still inside is the verdict: anything
    // B shared with A would have made it wait for A instead.
    std::mutex mtx;
    std::condition_variable cv;
    bool aInside = false;
    bool bDone = false;
    Fake::slot(kReaderA).responder = [&](std::span<const std::uint8_t>) -> std::expected<Bytes, Ctk::CtkStatus> {
        std::unique_lock lock(mtx);
        aInside = true;
        cv.notify_all();
        cv.wait_for(lock, std::chrono::seconds{10}, [&] { return bDone; });
        return Bytes{0x90, 0x00};
    };
    std::atomic<bool> aReturned{false};
    std::thread busyA([&] {
        auto conn = connect(kReaderA);
        (void)conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));
        aReturned.store(true);
    });
    {
        std::unique_lock lock(mtx);
        ASSERT_TRUE(cv.wait_for(lock, std::chrono::seconds{10}, [&] { return aInside; }))
            << "reader A's exchange never started";
    }

    for (int i = 0; i < 40; ++i) {
        auto conn = connect(kReaderB);
        for (int k = 0; k < 5; ++k)
            (void)conn->transmitRaw(std::span<const std::uint8_t>(kReadBinary));
    }
    const bool aStillInside = !aReturned.load();
    {
        std::lock_guard lock(mtx);
        bDone = true;
    }
    cv.notify_all();
    busyA.join();

    EXPECT_TRUE(aStillInside) << "reader B's operations waited for reader A's exchange";
}

// What the connection learns about the card, and when ------------------------------

// DO 7F66: maximum command size 2047, maximum response size 960.
const Bytes kDeclares960{0x7F, 0x66, 0x08, 0x02, 0x02, 0x07, 0xFF, 0x02, 0x02, 0x03, 0xC0, 0x90, 0x00};

TEST_F(CtkConnection, ConnectingToAT1CardSendsNothingAndLeavesTheStateUntested)
{
    auto conn = connectScripted(kReaderA, {Bytes{0x6D, 0x00}});
    ASSERT_TRUE(conn);
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Untested);
    EXPECT_TRUE(Fake::calls(kReaderA).received.empty());
    EXPECT_EQ(Fake::calls(kReaderA).exchanges, 0);
}

TEST_F(CtkConnection, T0IsShortWithoutAnyCommand)
{
    Fake::slot(kReaderA).protocol = Ctk::CtkProtocol::T0;
    auto conn = connect(kReaderA);
    ASSERT_TRUE(conn);
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Short);
    EXPECT_TRUE(Fake::calls(kReaderA).received.empty());
}

TEST_F(CtkConnection, CardCapabilitiesBitInTheAtrIsNotRead)
{
    // Compact-TLV card capabilities 73 00 00 40 announce extended length, but
    // only a card that proves it counts: connecting with this ATR sends no
    // command and the state stays untested.
    Fake::slot(kReaderA).atr = {0x3B, 0x88, 0x80, 0x01, 0x73, 0x00, 0x00, 0x40, 0x00};
    auto conn = connectScripted(kReaderA, {});
    ASSERT_TRUE(conn);
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Untested);
    EXPECT_TRUE(Fake::calls(kReaderA).received.empty());
}

TEST_F(CtkConnection, LearningBeforeSecureMessagingReadsTheDeclaredResponseSize)
{
    auto conn = connectScripted(kReaderA, {kDeclares960});
    ASSERT_TRUE(conn);

    conn->learnReadLengthBeforeSm();

    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Declared);
    EXPECT_EQ(conn->readLengthPolicy()->declaredResponseMax(), 960U);
    const auto c = Fake::calls(kReaderA);
    ASSERT_EQ(c.received.size(), 1U) << "the learning command alone";
    EXPECT_EQ(c.received[0], kLearn);
    for (const auto& command : c.received)
        EXPECT_NE(command[1], 0xA4) << "no SELECT";
}

TEST_F(CtkConnection, LearningFromUntestedWithWrongLengthIsShortAndSentOnce)
{
    auto conn = connectScripted(kReaderA, {Bytes{0x67, 0x00}});
    ASSERT_TRUE(conn);
    conn->learnReadLengthBeforeSm();
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Short);
    EXPECT_EQ(Fake::calls(kReaderA).received.size(), 1U) << "no second command";
}

TEST_F(CtkConnection, LearningFromAcceptedKeepsAcceptedOnWrongLength)
{
    auto conn = connectScripted(kReaderA, {Bytes{0x67, 0x00}});
    ASSERT_TRUE(conn);
    conn->readLengthPolicy()->learn(ReadLengthState::Accepted);
    conn->learnReadLengthBeforeSm();
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Accepted);
    EXPECT_EQ(Fake::calls(kReaderA).received.size(), 1U);
}

TEST_F(CtkConnection, LearningLeavesTheStateWhenTheCardRefusesForAnotherReason)
{
    for (const auto start : {ReadLengthState::Untested, ReadLengthState::Accepted}) {
        for (const Bytes& sw : {Bytes{0x69, 0x82}, Bytes{0x6A, 0x82}}) {
            SCOPED_TRACE(static_cast<int>(start));
            Fake::reset();
            (void)Fake::slot(kReaderA);
            auto conn = connectScripted(kReaderA, {sw});
            ASSERT_TRUE(conn);
            conn->readLengthPolicy()->learn(start);
            conn->learnReadLengthBeforeSm();
            EXPECT_EQ(conn->readLengthPolicy()->state(), start);
            EXPECT_EQ(Fake::calls(kReaderA).received.size(), 1U);
        }
    }
}

TEST_F(CtkConnection, LearningThatFailsOnTheWireIsShortWithoutAnException)
{
    auto conn = connectScripted(kReaderA, {std::unexpected(Ctk::CtkStatus::CommError)});
    ASSERT_TRUE(conn);
    EXPECT_NO_THROW(conn->learnReadLengthBeforeSm());
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Short);
}

TEST_F(CtkConnection, LearningIsSkippedOnceTheStateIsDeclaredOrShort)
{
    for (const auto state : {ReadLengthState::Declared, ReadLengthState::Short}) {
        SCOPED_TRACE(static_cast<int>(state));
        Fake::reset();
        (void)Fake::slot(kReaderA);
        auto conn = connectScripted(kReaderA, {});
        ASSERT_TRUE(conn);
        conn->readLengthPolicy()->learn(state, state == ReadLengthState::Declared ? 960 : 0);
        conn->learnReadLengthBeforeSm();
        EXPECT_TRUE(Fake::calls(kReaderA).received.empty());
        EXPECT_EQ(conn->readLengthPolicy()->state(), state);
    }
}

// The Le a READ BINARY goes out with ----------------------------------------------

TEST_F(CtkConnection, DeclaredCardGetsTheDeclaredLeAndNeverMoreThanAsked)
{
    auto conn = connectScripted(kReaderA, {});
    conn->readLengthPolicy()->learn(ReadLengthState::Declared, 960);

    ASSERT_TRUE(conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 20000)));
    ASSERT_TRUE(conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 100)));

    const auto sent = commandsReceived(kReaderA);
    ASSERT_EQ(sent.size(), 2U);
    EXPECT_EQ(sent[0], (Bytes{0x00, 0xB0, 0x00, 0x00, 0x00, 0x03, 0xBE})) << "960 less the status word";
    EXPECT_EQ(sent[1], (Bytes{0x00, 0xB0, 0x00, 0x00, 0x64})) << "a smaller Le is not raised";
}

TEST_F(CtkConnection, UntestedCardIsTriedWithTheUndeclaredLeAndThenAccepted)
{
    auto conn = connectScripted(kReaderA, {Bytes{0x01, 0x02, 0x90, 0x00}});

    const auto response = conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 20000));

    ASSERT_TRUE(response);
    EXPECT_EQ(commandsReceived(kReaderA)[0], (Bytes{0x00, 0xB0, 0x00, 0x00, 0x00, 0x08, 0x00}));
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Accepted);
}

TEST_F(CtkConnection, EndOfFileAnswerFromAnUntestedCardAlsoMarksItAccepted)
{
    auto conn = connectScripted(kReaderA, {Bytes{0x01, 0x02, 0x62, 0x82}});

    const auto response = conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 20000));

    ASSERT_TRUE(response);
    EXPECT_EQ(response->data, (Bytes{0x01, 0x02}));
    EXPECT_EQ(response->statusWord(), 0x6282);
    EXPECT_EQ(commandsReceived(kReaderA)[0], (Bytes{0x00, 0xB0, 0x00, 0x00, 0x00, 0x08, 0x00}));
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Accepted);
}

TEST_F(CtkConnection, WrongLengthFromAnUntestedCardIsRepeatedShortAndRemembered)
{
    auto conn = connectScripted(kReaderA, {Bytes{0x67, 0x00}, Bytes{0xAA, 0x90, 0x00}});

    const auto response = conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0x0010, 20000));

    ASSERT_TRUE(response);
    EXPECT_EQ(response->data, (Bytes{0xAA})) << "the caller sees the second answer only";
    const auto sent = commandsReceived(kReaderA);
    ASSERT_EQ(sent.size(), 2U);
    EXPECT_EQ(sent[1], (Bytes{0x00, 0xB0, 0x00, 0x10, 0x00})) << "the same offset, Le 256";
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Short);
}

TEST_F(CtkConnection, TransportFailureOnAnAcceptedCardDropsToShortAndRepeats)
{
    auto conn = connectScripted(kReaderA, {std::unexpected(Ctk::CtkStatus::CommError), Bytes{0xAA, 0x90, 0x00}});
    conn->readLengthPolicy()->learn(ReadLengthState::Accepted);

    const auto response = conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 20000));

    ASSERT_TRUE(response);
    EXPECT_TRUE(response->isSuccess());
    EXPECT_EQ(commandsReceived(kReaderA).size(), 2U);
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Short);
}

TEST_F(CtkConnection, OtherStatusFromAnUntestedCardReachesTheCallerAndChangesNothing)
{
    auto conn = connectScripted(kReaderA, {Bytes{0x6A, 0x82}});

    const auto response = conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 20000));

    ASSERT_TRUE(response);
    EXPECT_EQ(response->statusWord(), 0x6A82);
    EXPECT_EQ(commandsReceived(kReaderA).size(), 1U);
    EXPECT_EQ(conn->readLengthPolicy()->state(), ReadLengthState::Untested);
}

TEST_F(CtkConnection, RawTransmitIsNotFitted)
{
    auto conn = connectScripted(kReaderA, {});
    conn->readLengthPolicy()->learn(ReadLengthState::Short);
    const Bytes wire{0x00, 0xB0, 0x00, 0x00, 0x00, 0x4E, 0x20};

    ASSERT_TRUE(conn->transmitRaw(std::span<const std::uint8_t>(wire)));

    EXPECT_EQ(commandsReceived(kReaderA)[0], wire);
}

TEST_F(CtkConnection, WrongLengthOnAnAcceptedOrDeclaredCardRepeatsShortWithoutDemoting)
{
    for (const auto state : {ReadLengthState::Accepted, ReadLengthState::Declared}) {
        SCOPED_TRACE(static_cast<int>(state));
        Fake::reset();
        (void)Fake::slot(kReaderA);
        auto conn = connectScripted(kReaderA, {Bytes{0x67, 0x00}, Bytes{0xAA, 0x90, 0x00}});
        conn->readLengthPolicy()->learn(state, state == ReadLengthState::Declared ? 960 : 0);

        const auto response = conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 20000));

        ASSERT_TRUE(response);
        EXPECT_EQ(response->data, (Bytes{0xAA}));
        const auto sent = commandsReceived(kReaderA);
        ASSERT_EQ(sent.size(), 2U);
        EXPECT_EQ(sent[1], (Bytes{0x00, 0xB0, 0x00, 0x00, 0x00}));
        EXPECT_EQ(conn->readLengthPolicy()->state(), state) << "this file, not the encoding";

        // The next command is long again.
        ASSERT_TRUE(conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 20000)));
        const auto later = commandsReceived(kReaderA);
        ASSERT_EQ(later.size(), 3U);
        const std::size_t le = state == ReadLengthState::Declared ? 958 : 2048;
        EXPECT_EQ(later[2], (Bytes{0x00, 0xB0, 0x00, 0x00, 0x00, static_cast<std::uint8_t>(le >> 8),
                                   static_cast<std::uint8_t>(le & 0xFF)}));
    }
}

// The trace shows the Le an extended command carries, not a short Lc read off
// its first length byte.
TEST_F(CtkConnection, TraceShowsTheRealLeOfAnExtendedCommand)
{
    std::vector<std::string> lines;
    ::setenv("LIBRESCRS_PCSC_TRACE", "1", 1);
    LibreSCRS::log::resetForTest();
    LibreSCRS::log::init([&lines](LibreSCRS::log::Level, std::string_view line) { lines.emplace_back(line); });
    auto conn = connect(kReaderA);
    conn->readLengthPolicy()->learn(ReadLengthState::Accepted);

    (void)conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 2048));
    (void)conn->transmit(LibreSCRS::SmartCard::Internal::readBinary(0, 0xFF));
    (void)conn->transmit(
        LibreSCRS::SmartCard::Internal::APDUCommand{0x00, 0xA4, 0x00, 0x00, {0xAA, 0xBB}, 0x0400, true});

    ::unsetenv("LIBRESCRS_PCSC_TRACE");
    LibreSCRS::log::resetForTest();
    const auto seen = [&lines](std::string_view needle) {
        return std::any_of(lines.begin(), lines.end(),
                           [needle](const std::string& l) { return l.find(needle) != std::string::npos; });
    };
    EXPECT_TRUE(seen("apdu=00B00000000800")) << "Le 0800 after the 00 marker";
    EXPECT_TRUE(seen("apdu=00B00000FFFF")) << "a short Le stays one byte";
    EXPECT_TRUE(seen("apdu=00A40000000002AABB0400")) << "an extended Lc is shown before the data";
}
