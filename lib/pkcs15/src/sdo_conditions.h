// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include "auth_state_search.h"
#include "pkcs15_types.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace LibreSCRS::pkcs15 {

enum class ConditionKind : std::uint8_t { Always, Never, Resolved, Unresolved };

/// What one access-condition byte of an object means in terms of the PINs that were read.
struct ResolvedCondition
{
    ConditionKind kind = ConditionKind::Unresolved;
    struct Grant
    {
        std::size_t pin; ///< Index into the PINs the condition was resolved against.
        bool transportMode;
    };
    std::vector<Grant> pins;          ///< Holder PINs that satisfy it, with the mode in which they do.
    bool otherAuthentication = false; ///< A non-PIN authentication also satisfies it.
    /// A user authentication that satisfies it was named by no PIN that was read, or the search for an object
    /// defining it did not cover the DF (@ref resolveFromSearch): `pins` is then not every holder PIN that
    /// satisfies the condition, and "nobody else does" must not be concluded from it. Always false unless `kind`
    /// is `Resolved`.
    bool unreadReference = false;
    /// The object defining the identifier the condition names was not seen, and no PIN that was read grants the
    /// identifier (@ref resolveFromSearch): the card did not say who satisfies the condition. False for a
    /// definition that was seen and not understood. Always false unless `kind` is `Unresolved`.
    bool undefinedIdentifier = false;
};

/// Whether a PIN living in @p pinDf is one @p condition of an object in @p objectDf can admit: in @p objectDf
/// itself or, without bit 7 of @p condition, in a DF above it. Says nothing of the identifier. DFs have the form
/// of SdoObject::df.
[[nodiscard]] bool conditionReaches(std::uint8_t condition, std::span<const std::uint8_t> objectDf,
                                    std::span<const std::uint8_t> pinDf);

/// Which holder PINs satisfy @p condition for an object living in @p objectDf. @p pins are the PIN objects read
/// (with their usage part where it was read); @p authStates the authentication-state objects found for it.
///
/// @p objectDf has the form of SdoObject::df (absolute, without the leading 3F00; empty is the MF). Sends nothing.
///
/// A grant names a mode the PIN could be in, not the mode it is in: a PIN grants its own identifier in normal
/// mode and, where its usage part was read and names one, its transport identifier in transport mode. Bit 7 of
/// @p condition admits only PINs living in @p objectDf itself; without it a PIN in any ancestor DF counts too.
///
/// One level of indirection is followed: an authentication-state object in @p objectDf defining the identifier,
/// accepted only as an OR without preconditions. Each of its user-authentication references adds the PINs that
/// grant that identifier directly, or sets `unreadReference` when none does; a key reference sets
/// `otherAuthentication`. References are never followed into another authentication-state object.
///
/// `pins` lists only PINs that were read, never every alternative: with `unreadReference` set, some other user
/// authentication satisfies the condition too. `Resolved` with no PIN means the card was understood and only a
/// non-PIN authentication satisfies the condition. Everything not understood is `Unresolved`, with no PIN and
/// no flag: a deferred or reserved value, an object of another operation or with a precondition, two objects
/// defining the same identifier, a reference of a shape this reading does not know, an OR that names nothing,
/// an identifier nobody read grants, and a key reference beside a user reference nobody read grants.
/// `Unresolved` is never a grant.
[[nodiscard]] ResolvedCondition resolveCondition(std::uint8_t condition, std::span<const std::uint8_t> objectDf,
                                                 std::span<const ::pkcs15::SdoObject> pins,
                                                 std::span<const ::pkcs15::SdoObject> authStates);

/// Whether @p orf can name a security data object: it goes into the query's tag as one byte, and only 01..7F fit.
[[nodiscard]] constexpr bool isObjectNumber(std::uint8_t orf) noexcept
{
    return orf >= 0x01 && orf <= 0x7F;
}

/// Where the rule of an object carries a condition: who may change a PIN's value, who may reset its tries, and
/// who may activate a key.
inline constexpr std::size_t kPinChangeCondition = 1;
inline constexpr std::size_t kPinUnblockCondition = 2;
inline constexpr std::size_t kKeyActivationCondition = 11;

/// Whether @p condition names an identifier an object may define: always, never and the values that are no
/// identifier need no object.
[[nodiscard]] constexpr bool namesIdentifier(std::uint8_t condition) noexcept
{
    const auto authId = static_cast<std::uint8_t>(condition & 0x7F);
    return condition != 0xFF && authId != 0x00 && authId < 0x7D;
}

/// The questions for the authentication-state objects the conditions of @p pins and @p keys name, in their order:
/// for each PIN the change and the unblock condition, for each key its activation condition, where the rule
/// carries it and it names an identifier. A question is the object's DF and the identifier. A PIN whose usage
/// part was not read brings none. Sends nothing; the same question may come more than once.
[[nodiscard]] std::vector<AuthStateQuestion> authStateQuestions(std::span<const ::pkcs15::SdoObject* const> pins,
                                                                std::span<const ::pkcs15::SdoObject* const> keys);

/// Whether @p object is the authentication-state object that defines @p authId.
[[nodiscard]] constexpr bool definesAuthState(const ::pkcs15::SdoObject& object, std::uint8_t authId) noexcept
{
    return object.type == ::pkcs15::kSdoTypeAuthState && object.authId == authId;
}

/// @ref resolveCondition for @p condition of an object in @p objectDf, after the search for the object that
/// defines the identifier it names came to @p outcome (nullptr: the question was not asked). A condition that
/// names no identifier needs no search. `Found` resolves with the object found, `Absent` with none; a search that
/// did not come to an end, or did not run, says nothing of the card and leaves the condition `Unresolved`: only a
/// search that asked everywhere may be read as "no object defines it". `OwnNumberOnly` resolves with none, as
/// far as the PINs grant directly, and a `Resolved` result then carries `unreadReference`: the rest of the DF was
/// not asked, so another authentication may satisfy the condition too. An `Unresolved` result carries
/// `undefinedIdentifier` when there is an outcome, whatever it is, in which the definition was not seen, and no PIN
/// read grants the identifier. Sends nothing.
[[nodiscard]] ResolvedCondition resolveFromSearch(std::uint8_t condition, std::span<const std::uint8_t> objectDf,
                                                  std::span<const ::pkcs15::SdoObject> pins,
                                                  const ::pkcs15::SdoSearchOutcome* outcome);

/// What the card said to a GET DATA for the control parameters of one object.
struct SdoAnswer
{
    std::optional<::pkcs15::SdoObject> object; ///< The object of the number asked for, whole; `df` is the caller's.
    /// Neither the object nor "no such object": the number may hold the object asked for, and the card did not
    /// say so. Says as little as a refusal by the card does.
    bool refused = false;
};

/// Reads the answer to a GET DATA for the control parameters of object @p orf: its status word @p sw and the
/// bytes @p response came with. Sends nothing.
///
/// 9000 with bytes that parse as the object of @p orf (@ref parseSdoControl) gives the object. 6A88 ("referenced
/// data not found") gives no object and is not a refusal: the number holds none. Any other status word, and 9000
/// with bytes that do not parse as the object of that number, give no object and a refusal. Whether the object is
/// of the type that was wanted is the caller's check.
[[nodiscard]] SdoAnswer sdoAnswer(std::uint16_t sw, std::span<const std::uint8_t> response, std::uint8_t orf);

/// Whether @p type (@ref ::pkcs15::SdoObject::type) is that of a private key or a key pair, of either
/// algorithm family.
[[nodiscard]] constexpr bool isSdoKeyType(std::uint16_t type) noexcept
{
    return type == 0x1051 || type == 0x1053 || type == 0x1059 || type == 0x105B;
}

} // namespace LibreSCRS::pkcs15
