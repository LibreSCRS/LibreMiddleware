// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "pin_card_facts.h"

#include <algorithm>
#include <cstdint>
#include <optional>

namespace LibreSCRS::pkcs15 {

namespace {

using LibreSCRS::pkcs15::ConditionKind;
using LibreSCRS::pkcs15::ResolvedCondition;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::UnblockStyle;
using LibreSCRS::Plugin::Internal::PinCardFacts;
using ::pkcs15::SdoObject;

/// A PIN is in transport mode while its usage part names a transport identifier other than zero.
bool inTransportMode(const SdoObject::PinUsage& usage) noexcept
{
    return usage.transportAuthId.has_value() && *usage.transportAuthId != 0x00;
}

bool grants(const ResolvedCondition& condition, std::size_t pin, bool transportMode) noexcept
{
    return std::ranges::any_of(condition.pins, [&](const ResolvedCondition::Grant& g) {
        return g.pin == pin && g.transportMode == transportMode;
    });
}

std::optional<bool> changeProven(const ResolvedCondition& change, std::size_t target, bool transportMode) noexcept
{
    switch (change.kind) {
    case ConditionKind::Always:
        return true;
    case ConditionKind::Never:
        return false;
    case ConditionKind::Resolved:
        if (grants(change, target, transportMode))
            return true;
        // With a user authentication nobody read, the PINs that were read are not everybody.
        return change.unreadReference ? std::nullopt : std::optional{false};
    case ConditionKind::Unresolved:
        break;
    }
    return std::nullopt;
}

/// The one PIN other than @p target that was read and satisfies @p unblock in its normal mode; empty when there
/// is none, or more than one to choose from. An alternative nobody read takes nothing from the one that was.
std::optional<std::size_t> onlyOtherPin(const ResolvedCondition& unblock, std::size_t target) noexcept
{
    std::optional<std::size_t> other;
    for (const ResolvedCondition::Grant& g : unblock.pins) {
        if (g.pin == target || g.transportMode || other == g.pin)
            continue;
        if (other.has_value())
            return std::nullopt;
        other = g.pin;
    }
    return other;
}

bool hasOtherPin(const ResolvedCondition& unblock, std::size_t target) noexcept
{
    return std::ranges::any_of(unblock.pins, [&](const ResolvedCondition::Grant& g) { return g.pin != target; });
}

/// The PIN the directory names, for an unblock condition the card did not say who satisfies: another PIN than
/// @p target that was read, living where the condition can admit it.
std::optional<std::size_t> directoryPin(std::optional<std::size_t> named, std::size_t target,
                                        std::span<const SdoObject> pins) noexcept
{
    const SdoObject& object = pins[target];
    if (!named.has_value() || *named == target || *named >= pins.size() || object.acl.size() <= kPinUnblockCondition ||
        !conditionReaches(object.acl[kPinUnblockCondition], object.df, pins[*named].df))
        return std::nullopt;
    return named;
}

/// Whether the card said of neither condition of @p object who satisfies it, and both are the same byte: who
/// satisfies the one then satisfies the other.
bool sameUndefinedCondition(const SdoObject& object, const ResolvedCondition& change,
                            const ResolvedCondition& unblock) noexcept
{
    return change.undefinedIdentifier && unblock.undefinedIdentifier && object.acl.size() > kPinUnblockCondition &&
           object.acl[kPinChangeCondition] == object.acl[kPinUnblockCondition];
}

/// Whether @p unblocker can be presented right now to unblock @p target.
bool presentable(const SdoObject& unblocker, const SdoObject& target) noexcept
{
    if (!unblocker.usage.has_value() || inTransportMode(*unblocker.usage) || ::pkcs15::readAsInactive(unblocker))
        return false;
    const auto& counters = unblocker.counters;
    if (!counters.retriesLeft.has_value() || *counters.retriesLeft <= 0)
        return false;
    if (counters.usesLeft == 0)
        return false;
    return target.counters.unblocksLeft != 0;
}

} // namespace

PinCardFacts pinCardFacts(std::size_t target, std::span<const SdoObject> pins,
                          std::span<const LibreSCRS::Plugin::PinId> ids, const ResolvedCondition& change,
                          const ResolvedCondition& unblock, std::optional<std::size_t> namedByDirectory)
{
    PinCardFacts facts;
    if (target >= pins.size())
        return facts;
    const SdoObject& object = pins[target];

    facts.retriesLeft = object.counters.retriesLeft;
    facts.retriesMax = object.counters.retriesMax;
    facts.usesLeft = object.counters.usesLeft;
    facts.usesMax = object.counters.usesMax;
    facts.unblocksLeft = object.counters.unblocksLeft;
    facts.blocked = facts.retriesLeft == 0 || facts.usesLeft == 0;
    if (object.usage.has_value()) {
        facts.transport = inTransportMode(*object.usage);
        facts.minLength = object.usage->minLength;
        facts.maxLength = object.usage->maxLength;
    }

    facts.changeProven = changeProven(change, target, facts.transport);

    if (unblock.kind == ConditionKind::Never) {
        facts.recovery = PinRecovery::IssuerProcess;
        return facts;
    }
    if (unblock.kind != ConditionKind::Resolved && !unblock.undefinedIdentifier)
        return facts;

    const std::optional<std::size_t> other =
        unblock.undefinedIdentifier ? directoryPin(namedByDirectory, target, pins) : onlyOtherPin(unblock, target);
    if (!other.has_value()) {
        // No holder PIN at all, nothing unread, and an authentication that is not a PIN: the issuer's.
        if (!unblock.unreadReference && !hasOtherPin(unblock, target) && unblock.otherAuthentication)
            facts.recovery = PinRecovery::IssuerProcess;
        return facts;
    }
    if (*other >= pins.size() || *other >= ids.size() || !presentable(pins[*other], object))
        return facts;

    facts.unblockedBy = ids[*other];
    facts.recovery = PinRecovery::HolderViaPuk;
    const bool mayAlsoChange = change.kind == ConditionKind::Always ||
                               (change.kind == ConditionKind::Resolved && grants(change, *other, false)) ||
                               sameUndefinedCondition(object, change, unblock);
    facts.unblockStyle = mayAlsoChange ? UnblockStyle::UnblockAndChange : UnblockStyle::ResetOnly;
    return facts;
}

} // namespace LibreSCRS::pkcs15
