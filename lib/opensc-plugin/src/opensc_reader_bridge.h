// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware (opensc-plugin)."
#endif

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include <LibreSCRS/CancelToken.h>

#include <libopensc/opensc.h> // sc_reader_t, sc_context_t, sc_reader_driver

namespace LibreSCRS::SmartCard {
class CardConnection;
}

namespace LibreSCRS::SecureChannel {
class ISecureChannel;
}

namespace LibreSCRS::OpenSc::Bridge {

/// How the last command given to the bridge ended. OpenSC reports a refusal by
/// the card and a failure of its transport in the same code (6700 and a wrong
/// length), so who has to tell them apart reads it here.
struct LastExchange
{
    enum class Kind {
        None,     ///< No command was given since this was reset.
        Answered, ///< The card answered, with @ref statusWord.
        Failed,   ///< The command got no answer.
    };
    Kind kind = Kind::None;
    std::uint16_t statusWord = 0;
};

/// Per-reader private data (the libopensc @c reader->drv_data). Mirrors the
/// role of @c struct pcsc_private_data in reader-pcsc.c, but holds only a
/// non-owning pointer to the LM connection plus the bridge's transaction
/// bookkeeping. @c ownsTransaction records whether THIS bridge began the
/// PC/SC transaction (vs. the agent's holder already owning it), so unlock
/// never ends a transaction it does not own.
struct BridgeData
{
    LibreSCRS::SmartCard::CardConnection* conn = nullptr;
    bool ownsTransaction = false;
    /// Borrowed live secure channel. While non-null, the transmit op routes
    /// every sc_apdu through @c channel->transmit (the tunnel branch) instead
    /// of the raw connection: the channel SM-wraps and unwraps, so libopensc
    /// above still runs its own GET RESPONSE / retry logic against the
    /// UNWRAPPED SW it gets back. The plugin installs the pointer (together
    /// with @c token) for the duration of ONE libopensc call under an active
    /// channel holder and clears it afterwards; the bridge never owns or
    /// tears down the channel.
    LibreSCRS::SecureChannel::ISecureChannel* channel = nullptr;
    /// Operation cancel token forwarded to @c channel->transmit on the
    /// tunnel branch. Default-constructed (never-cancellable) until the
    /// plugin installs the running operation's token alongside @c channel.
    LibreSCRS::CancelToken token;
    LastExchange last;
};

/// Heap-allocated block that keeps the @c sc_reader, its private data, and
/// the reader-name storage at STABLE addresses. The owning @c OpenSCSession
/// is moved into the plugin's session map AFTER @c sc_connect_card has set
/// @c card->reader = &reader; a by-value member would change address on that
/// move and dangle @c card->reader. One @c std::unique_ptr<OpenScBridge>
/// moves the pointer, not the pointee — addresses stay put.
struct OpenScBridge
{
    BridgeData data;
    sc_reader reader{};
    std::string readerName; // backs reader.name (stable)
};

/// Points @c bridge.data.conn at @p conn for one probe or one operation and
/// clears it at the end. The bridge outlives both, but the card session the
/// connection reaches may move or be destroyed in between, so it holds no
/// connection while nothing runs.
class ConnectionBinding
{
public:
    ConnectionBinding(OpenScBridge& bridge, LibreSCRS::SmartCard::CardConnection& conn) noexcept : bridge(bridge)
    {
        bridge.data.conn = &conn;
    }
    ~ConnectionBinding()
    {
        bridge.data.conn = nullptr;
    }
    ConnectionBinding(const ConnectionBinding&) = delete;
    ConnectionBinding& operator=(const ConnectionBinding&) = delete;

private:
    OpenScBridge& bridge;
};

/// Initialise @c bridge.reader as a librescrs-bridge reader. The reader is
/// NOT appended to @c ctx->readers (its @c ctx is set directly and the
/// OpenScBridge owns its lifetime). @c bridge.readerName must already be
/// populated. After this returns, bind a connection (@ref ConnectionBinding)
/// and call @c sc_connect_card(&bridge.reader, &card).
void initBridgeReader(sc_context_t* ctx, OpenScBridge& bridge, std::span<const std::uint8_t> atr);

/// @ref BridgeData::last of the bridge reader @p card was connected on.
/// @pre @p card was connected on a reader of @ref initBridgeReader.
[[nodiscard]] LastExchange& lastExchangeOf(const sc_card_t& card) noexcept;

/// The longest answer the bridge reader takes once it receives extended
/// reads (@ref receiveExtendedReads).
inline constexpr std::size_t kExtendedRecvSize = 65536;

/// Puts @p bridge back to the short-APDU sizes @ref initBridgeReader gives it:
/// 255 bytes sent, 256 received.
void useShortApdus(OpenScBridge& bridge) noexcept;

/// Lets @p bridge receive answers of up to @ref kExtendedRecvSize bytes. What
/// it sends stays at 255 bytes: a longer send limit would change how every
/// command with more than 255 bytes of data is encoded, and reading is all
/// that needs the longer answer. Under a channel, the channel fits each read
/// to what the card announced. Without one, a READ BINARY refused for its
/// length is repeated once with a short Le, and when that gives data the
/// bridge is back at the short limit; OpenSC gets the outcome of the last read
/// sent, a card reset included.
void receiveExtendedReads(OpenScBridge& bridge) noexcept;

} // namespace LibreSCRS::OpenSc::Bridge
