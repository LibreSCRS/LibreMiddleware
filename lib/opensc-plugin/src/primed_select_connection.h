// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#include <LibreSCRS/Logging.h>
#include <apdu.h>
#include <smartcard/card_connection.h>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

namespace LibreSCRS::OpenSc {

/// A connection that passes everything to the one it is over, except the
/// repetition of a selection the card has just answered.
///
/// After @ref prime with the bytes of a selection the card answered with
/// 9000 and no data, the next exchange, when it is those same bytes sent raw
/// while a transaction is held, is answered 9000 without being sent:
/// selecting the application that is selected, with nothing sent in
/// between, changes nothing on the card. Any other exchange empties the
/// priming first and goes to the card, and so does every exchange without a
/// held transaction. The priming answers once, and only in the transaction it
/// was made in.
class PrimedSelectConnection final : public LibreSCRS::SmartCard::CardConnection
{
public:
    explicit PrimedSelectConnection(LibreSCRS::SmartCard::CardConnection& inner) noexcept : m_inner(inner) {}

    PrimedSelectConnection(const PrimedSelectConnection&) = delete;
    PrimedSelectConnection& operator=(const PrimedSelectConnection&) = delete;

    /// The selection the card has just answered with 9000 and no data, as it
    /// was sent.
    void prime(std::span<const std::uint8_t> command)
    {
        m_primed.assign(command.begin(), command.end());
    }

    std::expected<LibreSCRS::SmartCard::Internal::APDUResponse, LibreSCRS::SmartCard::TransportError>
    transmit(const LibreSCRS::SmartCard::Internal::APDUCommand& cmd) override
    {
        m_primed.clear();
        return m_inner.transmit(cmd);
    }

    std::expected<LibreSCRS::SmartCard::Internal::APDUResponse, LibreSCRS::SmartCard::TransportError>
    transmitRaw(std::span<const std::uint8_t> cmdBytes) override
    {
        const bool repeated =
            !m_primed.empty() && std::ranges::equal(cmdBytes, m_primed) && m_inner.isTransactionHeld();
        m_primed.clear();
        if (repeated) {
            LibreSCRS::log::tracef(LibreSCRS::log::TraceChannel::Pcsc,
                                   "[PCSC_TRACE] selection answered from the identical one just before it");
            LibreSCRS::SmartCard::Internal::APDUResponse answer;
            answer.sw1 = 0x90;
            answer.sw2 = 0x00;
            return answer;
        }
        return m_inner.transmitRaw(cmdBytes);
    }

    [[nodiscard]] LibreSCRS::SmartCard::Internal::ReadLengthPolicy* readLengthPolicy() noexcept override
    {
        return m_inner.readLengthPolicy();
    }

    // The priming belongs to the transaction it was made in: a transaction
    // that begins or ends, and a reconnection, empty it.
    [[nodiscard]] std::expected<void, LibreSCRS::SmartCard::TransportError> beginTransaction() override
    {
        m_primed.clear();
        return m_inner.beginTransaction();
    }

    void endTransaction() noexcept override
    {
        m_primed.clear();
        m_inner.endTransaction();
    }

    [[nodiscard]] bool isTransactionHeld() const noexcept override
    {
        return m_inner.isTransactionHeld();
    }

    [[nodiscard]] std::expected<std::vector<std::uint8_t>, LibreSCRS::SmartCard::TransportError> getATR() const override
    {
        return m_inner.getATR();
    }

    [[nodiscard]] std::expected<void, LibreSCRS::SmartCard::TransportError> reconnect() override
    {
        m_primed.clear();
        return m_inner.reconnect();
    }

private:
    LibreSCRS::SmartCard::CardConnection& m_inner;
    std::vector<std::uint8_t> m_primed;
};

} // namespace LibreSCRS::OpenSc
