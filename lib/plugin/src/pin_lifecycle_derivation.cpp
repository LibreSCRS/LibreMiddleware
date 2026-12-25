// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// Credential-lifecycle derivation, in rule order: kind → state →
// capabilities → counters/probe safety.

#include "pin_lifecycle_derivation.h"

#include "pin_family_quirks.h"

#include <cstddef>
#include <optional>
#include <utility>

namespace LibreSCRS::Plugin::Internal {

namespace {

/// Resolves the protecting PUK for @p e per the chain-resolution contract
/// on PinEvidence: a present authIdChainTarget carries the protecting
/// object's FULL id bytes, and the chain target is the evidence entry
/// whose ownId equals them. Matching by identity — never "the first
/// unblocker" — keeps multi-unblocker profiles (one PUK per PIN) from
/// evaluating presentability against the wrong PUK.
/// Returns nullptr when no chain exists or the named entry is absent.
const PinEvidence* resolveChainPuk(const PinEvidence& e, const std::vector<PinEvidence>& allEvidence) noexcept
{
    if (!e.authIdChainTarget.has_value() || e.authIdChainTarget->empty())
        return nullptr;
    for (const PinEvidence& candidate : allEvidence) {
        if (&candidate != &e && candidate.ownId == *e.authIdChainTarget)
            return &candidate;
    }
    return nullptr;
}

std::optional<std::size_t> asLength(std::optional<int> length) noexcept
{
    if (!length.has_value() || *length < 0)
        return std::nullopt;
    return static_cast<std::size_t>(*length);
}

/// The entry of a PIN whose state the plugin reads from the card; @p out
/// carries id, label and kind. Two rules: change and leaving transport mode
/// lose the row's offer only on the card's proof, unblock and recovery gain
/// one only from the card's facts.
PinStatusEntry deriveFromCardState(const PinEvidence& e, PinStatusEntry out, const FamilyQuirks& quirks)
{
    const bool familyTransport = quirks.supportsTransportPin && out.kind == PinKind::SignPin;
    out.probeSafe = quirks.probeSafe;

    if (!e.card.has_value()) {
        // Not read. The directory's "initialized" alone is then no state:
        // whether the PIN is operational only its own object says.
        if (e.blocked) {
            out.state = PinState::Blocked;
        } else if (e.needsChangeSignal) {
            out.state = PinState::NeedsChange;
        } else if (!e.initialized && familyTransport) {
            out.state = PinState::Transport;
        }
        out.canChange = !e.changeDisabledFlag && (quirks.canChange(out.kind) || out.state == PinState::NeedsChange);
        out.activatable = familyTransport && out.state == PinState::Transport;
        // The counters that were read all the same are the card's; the most
        // tries it allows is otherwise the row's.
        out.retriesLeft = e.retriesLeft;
        out.retriesMax = e.retriesMax.has_value() ? e.retriesMax : quirks.retriesMax(out.kind);
        out.usesLeft = e.usesLeft;
        out.usesMax = e.usesMax;
        out.unblocksLeft = e.unblocksLeft;
        return out;
    }

    const PinCardFacts& card = *e.card;
    if (card.blocked) {
        out.state = PinState::Blocked;
    } else if (card.transport) {
        out.state = PinState::Transport;
    } else {
        out.state = PinState::Operational;
    }
    out.retriesLeft = card.retriesLeft;
    out.retriesMax = card.retriesMax;
    out.usesLeft = card.usesLeft;
    out.usesMax = card.usesMax;
    out.unblocksLeft = card.unblocksLeft;
    out.minLength = asLength(card.minLength);
    out.maxLength = asLength(card.maxLength);

    // Changing a transport PIN is leaving transport mode: the same commands,
    // so the same guard for the key that only the transport mode activates.
    const bool leavingStrandsAKey = card.strandsAKey && out.state == PinState::Transport;
    out.canChange =
        !e.changeDisabledFlag && !leavingStrandsAKey && card.changeProven.value_or(quirks.canChange(out.kind));
    out.activatable =
        out.state == PinState::Transport && !leavingStrandsAKey && card.changeProven.value_or(familyTransport);

    // Recovery by the holder is published only together with the offer:
    // without the command shape, or against the directory's veto, this
    // software cannot perform it.
    if (card.unblockedBy.has_value() && quirks.rrcAfterVerify && !e.unblockDisabledFlag) {
        out.unblockable = true;
        out.unblockedBy = card.unblockedBy;
        out.unblockStyle = card.unblockStyle;
        out.recovery = PinRecovery::HolderViaPuk;
    } else if (card.recovery != PinRecovery::HolderViaPuk) {
        out.recovery = card.recovery;
    }
    if (out.recovery == PinRecovery::IssuerProcess)
        out.blockedGuidance = issuerUnblockGuidance();
    return out;
}

} // namespace

void resolveAuthIdChains(std::vector<PinEvidence>& evidence)
{
    for (std::size_t i = 0; i < evidence.size(); ++i) {
        const auto& protecting = evidence[i].protectingAuthId;
        if (protecting.empty())
            continue;
        for (std::size_t j = 0; j < evidence.size(); ++j) {
            if (j == i || evidence[j].ownId != protecting)
                continue;
            evidence[i].authIdChainTarget = protecting;
            evidence[j].unblockingPinFlag = true;
            break;
        }
    }
}

std::optional<std::size_t> pinNamedByDirectory(std::size_t target, const std::vector<PinEvidence>& evidence) noexcept
{
    if (target >= evidence.size() || evidence[target].protectingAuthId.empty())
        return std::nullopt;
    std::optional<std::size_t> named;
    for (std::size_t i = 0; i < evidence.size(); ++i) {
        if (evidence[i].ownId != evidence[target].protectingAuthId)
            continue;
        if (named.has_value())
            return std::nullopt;
        named = i;
    }
    return named == target ? std::nullopt : named;
}

PinStatusEntry derivePinStatus(const PinEvidence& e, const std::vector<PinEvidence>& allEvidence,
                               const FamilyQuirks* quirks)
{
    PinStatusEntry out;
    out.id = e.id;
    out.label = e.label;

    // ---- kind (evidence rules) ----
    // Note: "is the chain target of another PIN" is folded into
    // unblockingPinFlag by the CALLER (each plugin resolves authId → object
    // when filling PinEvidence and sets the flag on the resolved target).
    // The quirk table currently carries no kind knowledge, so evidence
    // rules stand alone; a kind-override step slots in here if a family
    // ever needs one.
    if (e.paceEvidence && !e.soPinFlag && !e.unblockingPinFlag) {
        // A CAN is a PACE password: never an SO PIN, never an unblocking
        // authority. Excluding those keeps a PUK/SO-PIN that happens to carry
        // the change+unblock-disabled shape from being captured as a CAN — the
        // PUK signal below then classifies it correctly.
        out.kind = PinKind::Can;
    } else if (e.unblockingPinFlag) { // primary PUK signal (soPin corroborates only)
        out.kind = PinKind::Puk;
    } else if (e.localScope && e.inQscdDf) {
        out.kind = PinKind::SignPin;
    } else if (!e.soPinFlag && e.id.reference != 0) {
        out.kind = PinKind::UserPin;
    } // soPin-only, non-unblocker → stays Unknown

    // A PIN whose state the plugin reads from the card takes nothing below.
    if (quirks && e.cardConsulted)
        return deriveFromCardState(e, std::move(out), *quirks);

    // ---- state (precedence: Blocked > NeedsChange > Transport > Operational) --
    const bool familyTransport = quirks && quirks->supportsTransportPin && out.kind == PinKind::SignPin;
    if (e.blocked) {
        out.state = PinState::Blocked;
    } else if (e.needsChangeSignal) { // driver-reported must-change-before-use
        out.state = PinState::NeedsChange;
    } else if (!e.initialized && familyTransport) {
        out.state = PinState::Transport;
    } else if (e.initialized) {
        out.state = PinState::Operational;
    } // else stays Unknown

    // ---- capabilities ----
    // Change: a family row governs when present; without one the
    // evidence-only advertisement applies (the shape every plugin shipped
    // before this engine): any non-PUK, non-SO, non-CAN credential. A
    // driver-reported must-change state always offers the change action —
    // the card itself demands it. The card's change-disabled veto wins
    // over everything.
    const bool familyChange =
        quirks ? quirks->canChange(out.kind) : (!e.unblockingPinFlag && !e.soPinFlag && out.kind != PinKind::Can);
    out.canChange = !e.changeDisabledFlag && (familyChange || out.state == PinState::NeedsChange);
    out.activatable = familyTransport && out.state == PinState::Transport;

    // unblockable: chain + known variant + no veto + presentable PUK.
    const PinEvidence* puk = resolveChainPuk(e, allEvidence);
    const bool pukPresentable = puk && !puk->blocked;
    if (puk && quirks && quirks->rrcVariantKnown(out.kind) && !e.unblockDisabledFlag && pukPresentable) {
        out.unblockable = true;
        out.unblockedBy = puk->id;
        out.unblockStyle = quirks->unblockStyle(out.kind);
        out.recovery = PinRecovery::HolderViaPuk;
    } else if (quirks) {
        out.recovery = quirks->blockedRecovery(out.kind);
        out.blockedGuidance = quirks->blockedGuidance(out.kind);
    }

    // ---- counters & probe safety ----
    out.probeSafe = quirks && quirks->probeSafe;
    if (quirks) {
        out.retriesMax = quirks->retriesMax(out.kind);
    }
    return out;
}

UnblockApdu resolveUnblockApdu(const FamilyQuirks& quirks, std::string_view newPin) noexcept
{
    UnblockApdu out;
    out.p1 = newPin.empty() ? quirks.rrcP1WithoutNewValue : quirks.rrcP1WithNewValue;
    out.newPin = newPin;
    return out;
}

std::optional<PINResultOutcome> unblockRequestRefusal(const PinStatusEntry& entry, const PinId& puk,
                                                      bool hasNewPin) noexcept
{
    if (!entry.unblockedBy.has_value())
        return PINResultOutcome::Unsupported;
    if (puk != *entry.unblockedBy)
        return PINResultOutcome::PluginError;
    switch (entry.unblockStyle) {
    case UnblockStyle::ResetOnly:
        return hasNewPin ? std::optional{PINResultOutcome::PluginError} : std::nullopt;
    case UnblockStyle::SetsNewPin:
        return hasNewPin ? std::nullopt : std::optional{PINResultOutcome::PluginError};
    case UnblockStyle::UnblockAndChange:
        return std::nullopt;
    case UnblockStyle::Unknown:
        break;
    }
    // No known style: no command form is assumed for this PIN.
    return PINResultOutcome::Unsupported;
}

TransportChangeApdu resolveTransportChangeApdu(std::uint8_t transportChangeP1, std::string_view transport,
                                               std::string_view newPin) noexcept
{
    TransportChangeApdu out;
    out.p1 = transportChangeP1;
    out.newData = newPin;
    // P1=0x01 (prior-auth): the transport value is VERIFYed in a separate
    // call before this one, so the CHANGE's own data carries the new value
    // only — the old-data block is omitted, never padded. Every other value
    // (the 0x00 ISO-default one-shot form, and conservatively any other
    // family-supplied byte) sends transport||new in this one call.
    if (transportChangeP1 != 0x01)
        out.oldData = transport;
    return out;
}

} // namespace LibreSCRS::Plugin::Internal
