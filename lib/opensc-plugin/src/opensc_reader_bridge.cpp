// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "opensc_reader_bridge.h"

#include <smartcard/secure_wipe.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <LibreSCRS_internal/LogNoexcept.h>
#include <LibreSCRS_internal/SecureChannel/ISecureChannel.h>
#include <apdu.h> // APDUCommand (lib/smartcard/src)
#include <smartcard/card_connection.h>

// libopensc's OWN APDU (de)serialisers — the exact helpers reader-pcsc.c's
// pcsc_transmit uses (reader-pcsc.c:332,349). Declared in libopensc/internal.h;
// forward-declared here (extern "C") so the bridge encodes/decodes byte-for-byte
// identically to the real PC/SC reader op, rather than re-deriving the APDU
// wire form (a divergence in Le/case encoding broke card-driver match_card).
extern "C" {
int sc_apdu_get_octets(sc_context_t* ctx, const sc_apdu_t* apdu, unsigned char** buf, size_t* len, unsigned int proto);
int sc_apdu_set_resp(sc_context_t* ctx, sc_apdu_t* apdu, const unsigned char* buf, size_t len);
}

namespace LibreSCRS::OpenSc::Bridge {

namespace {

using LibreSCRS::SecureChannel::ChannelState;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;

// What OpenSC is told when an exchange gave no answer. A card that was reset
// is named as that, so OpenSC drops what it holds about the card -- the
// selected file, the verified PINs -- and does not go on with a state the
// card no longer has; every other failure is a failed transmit.
int failedExchange(const LibreSCRS::SmartCard::TransportError& error) noexcept
{
    return error.kind == LibreSCRS::SmartCard::TransportError::Kind::CardReset ? SC_ERROR_CARD_RESET
                                                                               : SC_ERROR_TRANSMIT_FAILED;
}

// Tunnel branch: forward one sc_apdu through the live LM secure channel.
// The sc_apdu is mapped FIELD-BY-FIELD into an APDUCommand (short cases and
// an extended Le) — the channel does its own SM wire encoding, so the raw
// branch's sc_apdu_get_octets serialisation must not run here. The channel unwraps
// the response, so libopensc's GET RESPONSE (61xx) and 6Cxx retry logic
// above this op keep operating on the raw SW exactly as on the raw branch.
int tunnelTransmit(BridgeData& d, sc_apdu_t* apdu)
{
    APDUCommand cmd{};
    cmd.cla = apdu->cla;
    cmd.ins = apdu->ins;
    cmd.p1 = apdu->p1;
    cmd.p2 = apdu->p2;
    switch (apdu->cse) {
    case SC_APDU_CASE_1:
        cmd.hasLe = false;
        break;
    case SC_APDU_CASE_2_SHORT:
        cmd.hasLe = true;
        cmd.le = apdu->le == 256 ? 0 : static_cast<uint16_t>(apdu->le);
        break;
    case SC_APDU_CASE_2_EXT:
        // Only a READ BINARY comes here; the channel fits it to what the card
        // takes under protection.
        cmd.hasLe = true;
        cmd.le = static_cast<uint16_t>(std::min<size_t>(apdu->le, 0xFFFF));
        break;
    case SC_APDU_CASE_3_SHORT:
        cmd.data.assign(apdu->data, apdu->data + apdu->datalen);
        cmd.hasLe = false;
        break;
    case SC_APDU_CASE_4_SHORT:
        cmd.data.assign(apdu->data, apdu->data + apdu->datalen);
        cmd.hasLe = true;
        cmd.le = apdu->le == 256 ? 0 : static_cast<uint16_t>(apdu->le);
        break;
    default:
        // Extended data cannot occur: the send limit is always the short one.
        return SC_ERROR_NOT_SUPPORTED;
    }

    try {
        auto answer = d.channel->transmit(cmd, d.token);

        // SW passes through UNCHANGED, including 6987/6988 and a real card
        // 6F00. A transport error is a failed transmit for OpenSC, or a
        // card reset where it is one (failedExchange); cancellation is
        // detected by the caller through the operation token.
        if (!answer) {
            LibreSCRS::Internal::warnNoexcept("OpenSC bridge: transmit failed: {}", answer.error().detail);
            return failedExchange(answer.error());
        }
        const APDUResponse& resp = *answer;

        const size_t n = std::min(resp.data.size(), apdu->resplen);
        if (n > 0 && apdu->resp != nullptr)
            std::memcpy(apdu->resp, resp.data.data(), n);
        apdu->resplen = (apdu->resp != nullptr) ? n : 0;
        apdu->sw1 = resp.sw1;
        apdu->sw2 = resp.sw2;
        return SC_SUCCESS;
    } catch (...) {
        // Same contract as the raw branch: no C++ exception may cross the
        // libopensc C frames (e.g. card removal propagates from
        // transmitRaw through the channel implementation).
        return SC_ERROR_TRANSMIT_FAILED;
    }
}

// Wipes a byte buffer when the scope ends, whichever way it ends.
struct WipeOnExit
{
    std::vector<unsigned char>& bytes;
    ~WipeOnExit()
    {
        LibreSCRS::SmartCard::Internal::secureWipe(bytes.data(), bytes.size());
    }
};

// Raw branch: one exchange on the connection.
int rawExchange(sc_reader_t* reader, BridgeData& d, sc_apdu_t* apdu)
{
    // Mirror reader-pcsc.c:pcsc_transmit so the bridge is byte-identical to the
    // real PC/SC reader op — only the wire call differs (the single LM
    // connection instead of SCardTransmit). OpenSC encodes the APDU (case / Lc /
    // Le per reader->active_protocol), we do ONE raw exchange on the single LM
    // connection (deadlock-safe — touches no sessionMutex), then OpenSC parses
    // the [body SW1 SW2] response back. libopensc performs GET RESPONSE (61xx),
    // the 6Cxx wrong-length retry, and response-buffer sizing ABOVE this op
    // (apdu.c: sc_transmit / sc_get_response) — which is why this MUST use the
    // raw single-exchange primitive: the filtered conn.transmit() runs its own
    // GET RESPONSE and returns the full accumulated body, overrunning
    // apdu->resplen (SC_ERROR_WRONG_LENGTH) and hiding the raw SW the card
    // drivers reason about.
    unsigned char* sbuf = nullptr;
    size_t ssize = 0;
    int r = sc_apdu_get_octets(reader->ctx, apdu, &sbuf, &ssize, reader->active_protocol);
    if (r != SC_SUCCESS)
        return r;

    // The encoded command can carry a PIN (VERIFY, CHANGE REFERENCE DATA)
    // and the answer a decrypted block or a personal record: neither leaves
    // this function in freed heap memory.
    const auto releaseCommand = [&sbuf, ssize] {
        if (sbuf != nullptr) {
            LibreSCRS::SmartCard::Internal::secureWipe(sbuf, ssize);
            std::free(sbuf);
            sbuf = nullptr;
        }
    };
    try {
        auto answer = d.conn->transmitRaw(std::span<const std::uint8_t>(sbuf, ssize));
        releaseCommand();
        if (!answer)
            return failedExchange(answer.error());
        APDUResponse& resp = *answer;
        const WipeOnExit wipeResponse{resp.data};

        // Reassemble the raw response buffer [body... SW1 SW2] for sc_apdu_set_resp.
        std::vector<unsigned char> rbuf;
        const WipeOnExit wipeRaw{rbuf};
        rbuf.reserve(resp.data.size() + 2);
        rbuf.insert(rbuf.end(), resp.data.begin(), resp.data.end());
        rbuf.push_back(resp.sw1);
        rbuf.push_back(resp.sw2);
        return sc_apdu_set_resp(reader->ctx, apdu, rbuf.data(), rbuf.size());
    } catch (...) {
        releaseCommand();
        return SC_ERROR_TRANSMIT_FAILED;
    }
}

// Whether an extended READ BINARY that ended with @p r was refused for its
// length, by the card or by a reader that does not carry it. A reset is not:
// the card lost its state, and the caller has to know.
bool refusedForItsLength(int r, const sc_apdu_t& apdu) noexcept
{
    if (r != SC_SUCCESS)
        return r == SC_ERROR_TRANSMIT_FAILED;
    switch ((apdu.sw1 << 8) | apdu.sw2) {
    case 0x6700:
    case 0x6A86:
    case 0x6A87:
    case 0x6B00:
        return true;
    default:
        return false;
    }
}

// Raw branch: the exchange, and for a refused extended READ BINARY the same
// read once more with a short Le. When that gives data, the reader stays at
// the short limit until the next binding. The outcome is that of the last
// read sent.
int rawTransmit(sc_reader_t* reader, BridgeData& d, sc_apdu_t* apdu)
{
    const size_t room = apdu->resplen;
    const int r = rawExchange(reader, d, apdu);
    // The macro has no parentheses of its own.
    if (apdu->ins != 0xB0 || apdu->cse != (SC_APDU_CASE_2_EXT) || !refusedForItsLength(r, *apdu))
        return r;

    apdu->cse = SC_APDU_CASE_2_SHORT;
    apdu->le = SC_READER_SHORT_APDU_MAX_RECV_SIZE;
    apdu->resplen = room;
    const int again = rawExchange(reader, d, apdu);
    if (again == SC_SUCCESS && apdu->resplen > 0) {
        reader->max_recv_size = SC_READER_SHORT_APDU_MAX_RECV_SIZE;
        LibreSCRS::Internal::warnNoexcept("OpenSC bridge: extended read refused, reading short until the next binding");
    }
    return again;
}

// C-linkage reader-op callbacks. extern "C" makes them assignment-compatible
// with the sc_reader_operations C function-pointer fields (no language-linkage
// mismatch under -Wpedantic). All are noexcept at the C boundary: a C++
// exception must never cross the libopensc C frames, so transmit/lock catch
// everything and return an SC error code instead. The unique prefix + hidden
// plugin visibility keep them off any export surface.
extern "C" {

int librescrs_opensc_bridge_connect(sc_reader_t* /*reader*/)
{
    // The LM CardSession owns connect/disconnect; the card is already open and
    // reader->atr was pre-populated by initBridgeReader. Nothing to do.
    return SC_SUCCESS;
}

int librescrs_opensc_bridge_disconnect(sc_reader_t* /*reader*/)
{
    return SC_SUCCESS; // LM owns the real connection lifecycle.
}

int librescrs_opensc_bridge_transmit(sc_reader_t* reader, sc_apdu_t* apdu)
{
    auto* d = static_cast<BridgeData*>(reader->drv_data);
    if (d == nullptr)
        return SC_ERROR_TRANSMIT_FAILED;
    int r = SC_ERROR_TRANSMIT_FAILED;
    if (d->conn != nullptr)
        r = d->channel != nullptr ? tunnelTransmit(*d, apdu) : rawTransmit(reader, *d, apdu);
    d->last = r == SC_SUCCESS
                  ? LastExchange{LastExchange::Kind::Answered, static_cast<std::uint16_t>((apdu->sw1 << 8) | apdu->sw2)}
                  : LastExchange{LastExchange::Kind::Failed, 0};
    return r;
}

int librescrs_opensc_bridge_lock(sc_reader_t* reader)
{
    auto* d = static_cast<BridgeData*>(reader->drv_data);
    if (d == nullptr || d->conn == nullptr)
        return SC_ERROR_TRANSMIT_FAILED;
    try {
        // The agent's ActiveChannelHolder may already own the one PC/SC
        // transaction on this connection. beginTransaction() is NOT
        // refcounted, so begin our own only when none is held — a nested
        // SCardBeginTransaction would unbalance the holder's.
        if (!d->conn->isTransactionHeld()) {
            if (!d->conn->beginTransaction())
                return SC_ERROR_READER;
            d->ownsTransaction = true;
        }
        return SC_SUCCESS;
    } catch (...) {
        return SC_ERROR_READER;
    }
}

int librescrs_opensc_bridge_unlock(sc_reader_t* reader)
{
    auto* d = static_cast<BridgeData*>(reader->drv_data);
    if (d == nullptr || d->conn == nullptr)
        return SC_SUCCESS;
    if (d->ownsTransaction) {
        d->conn->endTransaction(); // noexcept
        d->ownsTransaction = false;
    }
    return SC_SUCCESS;
}

} // extern "C"

sc_reader_operations makeBridgeOps()
{
    sc_reader_operations ops{}; // every op NULL by default; all are NULL-guarded
                                // except the ones we set (see card.c / apdu.c).
    ops.connect = librescrs_opensc_bridge_connect;
    ops.disconnect = librescrs_opensc_bridge_disconnect;
    ops.transmit = librescrs_opensc_bridge_transmit;
    ops.lock = librescrs_opensc_bridge_lock;
    ops.unlock = librescrs_opensc_bridge_unlock;
    return ops;
}

sc_reader_operations g_bridgeOps = makeBridgeOps();
sc_reader_driver g_bridgeDriver = {"LibreSCRS single-session bridge", "librescrs-bridge", &g_bridgeOps, nullptr};

} // anonymous namespace

void initBridgeReader(sc_context_t* ctx, OpenScBridge& bridge, std::span<const std::uint8_t> atr)
{
    sc_reader_t& reader = bridge.reader;
    reader = sc_reader_t{};
    reader.ctx = ctx; // set directly — NOT appended to ctx->readers
    reader.driver = &g_bridgeDriver;
    reader.ops = &g_bridgeOps;
    reader.drv_data = &bridge.data;
    reader.name = bridge.readerName.data(); // stable: the OpenScBridge owns it
    reader.flags = SC_READER_CARD_PRESENT;
    reader.active_protocol = SC_PROTO_T1;
    reader.supported_protocols = SC_PROTO_T1 | SC_PROTO_T0;
    useShortApdus(bridge);

    const std::size_t n = std::min(atr.size(), sizeof(reader.atr.value));
    if (n > 0)
        std::memcpy(reader.atr.value, atr.data(), n);
    reader.atr.len = n;
}

LastExchange& lastExchangeOf(const sc_card_t& card) noexcept
{
    return static_cast<BridgeData*>(card.reader->drv_data)->last;
}

void useShortApdus(OpenScBridge& bridge) noexcept
{
    bridge.reader.max_send_size = SC_READER_SHORT_APDU_MAX_SEND_SIZE; // 255
    bridge.reader.max_recv_size = SC_READER_SHORT_APDU_MAX_RECV_SIZE; // 256
}

void receiveExtendedReads(OpenScBridge& bridge) noexcept
{
    bridge.reader.max_send_size = SC_READER_SHORT_APDU_MAX_SEND_SIZE;
    bridge.reader.max_recv_size = kExtendedRecvSize;
}

} // namespace LibreSCRS::OpenSc::Bridge
