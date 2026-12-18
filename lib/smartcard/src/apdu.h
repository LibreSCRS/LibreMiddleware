// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <smartcard/secure_wipe.h>

namespace LibreSCRS::SmartCard::Internal {

struct APDUCommand
{
    uint8_t cla, ins, p1, p2;
    std::vector<uint8_t> data; // Lc data (empty = no data field)
    uint16_t le = 0;           // Expected response length (0 = max, >255 = extended)
    bool hasLe = true;

    // PIN verbs (VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER) carry
    // PIN/PUK bytes in `data`, so every command wipes its payload before the
    // vector frees it — otherwise the SecureBuffer guarantee upheld by the
    // callers would be dropped at this layer. Cheap for the non-secret
    // majority (SELECT / READ commands carry a few bytes). A user-declared
    // destructor keeps the type an aggregate (designated initializers stay
    // valid) but suppresses the implicit move constructor: APDUCommand
    // "moves" degrade to copies, each of which is itself wiped on
    // destruction.
    ~APDUCommand()
    {
        if (!data.empty())
            secureWipe(data.data(), data.size());
    }

    std::vector<uint8_t> toBytes() const;
};

struct APDUResponse
{
    std::vector<uint8_t> data;
    uint8_t sw1, sw2;

    bool isSuccess() const;
    uint16_t statusWord() const;
};

// Builders for common ISO 7816-4 commands
// The command toBytes() encodes as exactly @p bytes, or nothing when no
// APDUCommand encodes to them (a malformed APDU, or an encoding toBytes()
// never produces, such as an extended Le of 65536). Every command LM builds
// round-trips, so a byte-level caller sends the same bytes as a typed one.
[[nodiscard]] std::optional<APDUCommand> parseCommand(std::span<const uint8_t> bytes);
// The command @p bytes carry in either ISO/IEC 7816-4 length form, short or
// extended, or nothing when they are malformed. Unlike parseCommand it does
// not require toBytes() to reproduce them, so it reads but never re-sends.
[[nodiscard]] std::optional<APDUCommand> decodeCommand(std::span<const uint8_t> bytes);

APDUCommand selectByAID(const std::vector<uint8_t>& aid, uint8_t p2 = 0x00);
APDUCommand selectByPath(uint8_t fileId1, uint8_t fileId2, uint8_t le = 4);
APDUCommand selectByFileId(uint8_t fileId1, uint8_t fileId2, uint8_t p2 = 0x00);
// Throws std::invalid_argument for an offset past 0x7FFF, which the even INS
// cannot address. A length of 0 asks for 256 bytes, one above 256 is extended.
APDUCommand readBinary(uint16_t offset, uint16_t length);

// PIN management commands (ISO 7816-4)
APDUCommand verifyPIN(uint8_t pinRef, std::span<const uint8_t> pin);
APDUCommand verifyPINStatus(uint8_t pinRef);
// GET DATA (ODD, INS CB) reading a credential SDO's DOCP counters.
APDUCommand getDataDocp(uint8_t orf);
// GET DATA (ODD, INS CB) reading a PIN SDO's usage parameters. The reference
// goes out as given, as it does in getDataDocp.
APDUCommand getDataDoup(std::uint8_t orf);
// p1 defaults to 0x00 (ordinary change); transport activation passes an explicit P1.
APDUCommand changeReferenceData(uint8_t pinRef, std::span<const uint8_t> oldPin, std::span<const uint8_t> newPin,
                                uint8_t p1 = 0x00);
// RESET RETRY COUNTER (unblock). data = puk || newPin (newPin empty for the reset-only P1 case).
APDUCommand resetRetryCounter(uint8_t p1, uint8_t pinRef, std::span<const uint8_t> puk,
                              std::span<const uint8_t> newPin = {});
// ACTIVATE (ISO 7816-9). Emits exactly the passed P1/P2 and optional object-reference data.
APDUCommand activate(uint8_t p1, uint8_t p2, std::span<const uint8_t> objectRef = {});
// Activation of a key object, by the identifier the object itself carries. Not the command above: this one has
// a class byte of its own, under which the instruction means an object and not a file. No Le.
// [HW-VERIFY]: not yet sent to a real card. Missing: a run of the consent-gated hardware step
// `activate-signature-pin-and-key` of `CardStateConsentHw`.
APDUCommand activateObject(std::array<std::uint8_t, 2> sdoId);

// Returns true if the status word indicates a SELECT format mismatch
// (wrong P2/Le), meaning retrying with alternative P2/Le is appropriate.
bool isSelectRetryable(uint16_t sw);

} // namespace LibreSCRS::SmartCard::Internal
