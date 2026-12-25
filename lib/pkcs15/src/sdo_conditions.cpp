// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "sdo_conditions.h"
#include "docp_parser.h"

#include <algorithm>
#include <array>
#include <utility>

namespace LibreSCRS::pkcs15 {

namespace {

constexpr std::uint8_t kOperationOr = 0x0C;

// "Referenced data not found": the one answer that says a number holds no object.
constexpr std::uint16_t kSwNoSuchObject = 0x6A88;
constexpr std::uint16_t kSwSuccess = 0x9000;

using Grant = ResolvedCondition::Grant;

/// True when @p df is @p objectDf, or -- with @p ancestorsToo -- a DF above it. Paths are whole two-byte
/// file identifiers; one that is not cannot be placed in the tree and matches only itself.
bool inScope(std::span<const std::uint8_t> df, std::span<const std::uint8_t> objectDf, bool ancestorsToo)
{
    if (std::ranges::equal(df, objectDf))
        return true;
    if (!ancestorsToo || df.size() >= objectDf.size() || df.size() % 2 != 0 || objectDf.size() % 2 != 0)
        return false;
    return std::ranges::equal(df, objectDf.first(df.size()));
}

/// Adds every (PIN, mode) in scope that grants @p authId by itself. Returns whether it added any.
bool addDirectGrants(std::uint8_t authId, std::span<const std::uint8_t> objectDf, bool ancestorsToo,
                     std::span<const ::pkcs15::SdoObject> pins, std::vector<Grant>& out)
{
    bool any = false;
    for (std::size_t i = 0; i < pins.size(); ++i) {
        const auto& p = pins[i];
        if (p.type != ::pkcs15::kSdoTypePin || !inScope(p.df, objectDf, ancestorsToo))
            continue;
        if (p.authId == authId) {
            out.push_back({.pin = i, .transportMode = false});
            any = true;
        }
        // Without the usage part the transport identifier is not known, so that mode is not claimed.
        if (p.usage && p.usage->transportAuthId == authId) {
            out.push_back({.pin = i, .transportMode = true});
            any = true;
        }
    }
    return any;
}

/// The only rule accepted on a definition: nothing required first (indices 1 and 3 read 00) and nothing that
/// must be absent (index 2 reads FF; index 4 reads FF or is left out).
bool hasNoPrecondition(std::span<const std::uint8_t> acl)
{
    if (acl.size() < 4 || acl[1] != 0x00 || acl[3] != 0x00 || acl[2] != 0xFF)
        return false;
    return acl.size() == 4 || acl[4] == 0xFF;
}

/// A reference to a user authentication (a PIN or a password) by the identifier in its last byte.
bool isUserReference(const std::array<std::uint8_t, 4>& crt)
{
    return crt[0] == 0xA4 && (crt[1] == 0x08 || crt[1] == 0x04) && crt[2] == 0x00;
}

/// A reference to an authentication with a key: by its tag, or a key-based qualifier under the tag users share.
bool isKeyReference(const std::array<std::uint8_t, 4>& crt)
{
    if (crt[0] == 0xB8 || crt[0] == 0xB4 || crt[0] == 0xA6)
        return true;
    return crt[0] == 0xA4 && (crt[1] == 0x80 || crt[1] == 0x70 || crt[1] == 0x40);
}

} // namespace

bool conditionReaches(std::uint8_t condition, std::span<const std::uint8_t> objectDf,
                      std::span<const std::uint8_t> pinDf)
{
    return inScope(pinDf, objectDf, (condition & 0x80) == 0);
}

ResolvedCondition resolveCondition(std::uint8_t condition, std::span<const std::uint8_t> objectDf,
                                   std::span<const ::pkcs15::SdoObject> pins,
                                   std::span<const ::pkcs15::SdoObject> authStates)
{
    if (condition == 0x00)
        return {.kind = ConditionKind::Always, .pins = {}, .otherAuthentication = false, .unreadReference = false};
    if (condition == 0xFF)
        return {.kind = ConditionKind::Never, .pins = {}, .otherAuthentication = false, .unreadReference = false};

    const ResolvedCondition unresolved;
    const auto authId = static_cast<std::uint8_t>(condition & 0x7F);
    // 7E defers to rules this reading does not follow; 00, 7D and 7F are not identifiers.
    if (authId == 0x00 || authId == 0x7D || authId == 0x7E || authId == 0x7F)
        return unresolved;
    const bool ancestorsToo = (condition & 0x80) == 0;

    ResolvedCondition result;
    addDirectGrants(authId, objectDf, ancestorsToo, pins, result.pins);

    const ::pkcs15::SdoObject* definition = nullptr;
    for (const auto& s : authStates) {
        if (s.type != ::pkcs15::kSdoTypeAuthState || s.authId != authId || !std::ranges::equal(s.df, objectDf))
            continue;
        if (definition != nullptr)
            return unresolved; // two definitions of one identifier: neither is known to be the card's
        definition = &s;
    }

    if (definition != nullptr) {
        if (definition->operation != kOperationOr || !hasNoPrecondition(definition->acl))
            return unresolved;
        for (const auto& crt : definition->crts) {
            if (isUserReference(crt)) {
                // Depth one: an identifier no PIN grants is never looked up as another definition.
                if (!addDirectGrants(crt[3], objectDf, ancestorsToo, pins, result.pins))
                    result.unreadReference = true;
            } else if (isKeyReference(crt)) {
                result.otherAuthentication = true;
            } else {
                return unresolved; // a shape this reading does not know may be anything, a PIN included
            }
        }
    }

    // A key together with somebody who was not read: who besides the PINs listed satisfies the condition is
    // not known in two ways at once, and nothing is concluded from it.
    if (result.otherAuthentication && result.unreadReference)
        return unresolved;
    if (result.pins.empty() && !result.otherAuthentication)
        return unresolved;

    std::ranges::sort(result.pins, [](const Grant& a, const Grant& b) {
        return a.pin != b.pin ? a.pin < b.pin : a.transportMode < b.transportMode;
    });
    const auto repeated = std::ranges::unique(result.pins, [](const Grant& a, const Grant& b) {
        return a.pin == b.pin && a.transportMode == b.transportMode;
    });
    result.pins.erase(repeated.begin(), repeated.end());
    result.kind = ConditionKind::Resolved;
    return result;
}

std::vector<AuthStateQuestion> authStateQuestions(std::span<const ::pkcs15::SdoObject* const> pins,
                                                  std::span<const ::pkcs15::SdoObject* const> keys)
{
    std::vector<AuthStateQuestion> questions;
    const auto add = [&](const ::pkcs15::SdoObject& object, std::size_t index) {
        if (index < object.acl.size() && namesIdentifier(object.acl[index]))
            questions.emplace_back(object.df, static_cast<std::uint8_t>(object.acl[index] & 0x7F));
    };
    for (const auto* pin : pins) {
        if (pin == nullptr || !pin->usage)
            continue;
        for (const auto index : {kPinChangeCondition, kPinUnblockCondition})
            add(*pin, index);
    }
    for (const auto* key : keys) {
        if (key != nullptr)
            add(*key, kKeyActivationCondition);
    }
    return questions;
}

ResolvedCondition resolveFromSearch(std::uint8_t condition, std::span<const std::uint8_t> objectDf,
                                    std::span<const ::pkcs15::SdoObject> pins,
                                    const ::pkcs15::SdoSearchOutcome* outcome)
{
    if (!namesIdentifier(condition))
        return resolveCondition(condition, objectDf, pins, {});
    if (outcome == nullptr)
        return {};
    // The definition was not seen. Unless a PIN that was read grants the identifier, the card did not say who does.
    const auto withoutDefinition = [&] {
        auto resolved = resolveCondition(condition, objectDf, pins, {});
        resolved.undefinedIdentifier = resolved.kind == ConditionKind::Unresolved;
        return resolved;
    };
    switch (outcome->kind) {
    case ::pkcs15::SdoSearchOutcome::Kind::Found:
        if (outcome->object)
            return resolveCondition(condition, objectDf, pins, std::span{&*outcome->object, 1});
        break;
    case ::pkcs15::SdoSearchOutcome::Kind::Absent:
        return withoutDefinition();
    case ::pkcs15::SdoSearchOutcome::Kind::OwnNumberOnly: {
        // What the PINs grant directly still holds; that nobody else does is not known.
        auto resolved = withoutDefinition();
        if (resolved.kind == ConditionKind::Resolved)
            resolved.unreadReference = true;
        return resolved;
    }
    case ::pkcs15::SdoSearchOutcome::Kind::Unresolved: {
        ResolvedCondition unresolved;
        unresolved.undefinedIdentifier = withoutDefinition().undefinedIdentifier;
        return unresolved;
    }
    }
    return {};
}

SdoAnswer sdoAnswer(std::uint16_t sw, std::span<const std::uint8_t> response, std::uint8_t orf)
{
    if (sw != kSwSuccess)
        return SdoAnswer{.object = std::nullopt, .refused = sw != kSwNoSuchObject};
    auto object = parseSdoControl(response, orf);
    // An answer that does not read as the object of this number says as little as a refusal.
    const bool refused = !object;
    return SdoAnswer{.object = std::move(object), .refused = refused};
}

} // namespace LibreSCRS::pkcs15
