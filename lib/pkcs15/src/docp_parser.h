// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include "pkcs15_types.h"

#include <cstdint>
#include <optional>
#include <span>

namespace LibreSCRS::pkcs15 {

/// Parse the DOCP counters out of a GET DATA (ODD) response value
/// (`70 .. BF80xx .. 62 .. <tags>`, status word already stripped).
/// Tags: 9A max tries, 9B remaining tries, 9C max uses (2B signed),
/// 9D remaining uses (2B signed), 99 remaining resets. Missing tags stay
/// absent; a malformed buffer yields an all-absent result.
[[nodiscard]] ::pkcs15::CredentialCounters parseDocpCounters(std::span<const std::uint8_t> getDataResponse) noexcept;

/// Parse the control parameters of the one object @p orf out of a GET DATA
/// (ODD) response value, status word already stripped. Unlike
/// parseDocpCounters this either returns the object asked for, whole, or
/// nothing: the response must be exactly `70 { BF80<orf> { 62 { fields } } }`,
/// every field must parse up to the end of the template, the identifier (83)
/// must be two bytes ending in @p orf, the type field (82) must have the shape
/// of the type it names, no field this parser reads may have another length
/// than its own or appear twice. Fields it does not read are skipped.
///
/// Fills type, authId (PIN and authentication-state objects), sdoId, acl,
/// lifeCycle, counters, and operation / crts (authentication-state objects).
/// `df` and `usage` are the caller's. Whether the type is the one the caller
/// wanted is the caller's check: the parser is not told what was asked for.
[[nodiscard]] std::optional<::pkcs15::SdoObject> parseSdoControl(std::span<const std::uint8_t> response,
                                                                 std::uint8_t orf) noexcept;

/// Parse the usage parameters of the PIN object @p orf out of a GET DATA (ODD)
/// response value, exactly `70 { BF80<orf> { 7F41 { fields } } }`, under the
/// same all-or-nothing rule as parseSdoControl. Tags: 40 the identifier the
/// PIN grants while in transport mode (absent or 00: not in transport mode,
/// `transportAuthId` stays empty), 80 longest value, 81 shortest value.
/// A well-formed template that carries none of them is read: the result is
/// present with every member empty, which is not the same as `nullopt`.
[[nodiscard]] std::optional<::pkcs15::SdoObject::PinUsage> parseSdoPinUsage(std::span<const std::uint8_t> response,
                                                                            std::uint8_t orf) noexcept;

} // namespace LibreSCRS::pkcs15
