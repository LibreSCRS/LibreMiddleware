// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware."
#endif

#pragma once

/// @file
/// @brief Credential-lifecycle derivation engine: combines per-object card
///        evidence with the static family quirk table into a fully
///        populated @ref LibreSCRS::Plugin::PinStatusEntry.
///
/// Precedence is quirks → evidence → conservative defaults, and the result
/// can only narrow, never overclaim: a capability (unblock, change,
/// activation) is advertised only when the evidence supports it AND the
/// family row carries verified knowledge of the command form.
///
/// LIBRESCRS_INTERNAL: not part of public API.

#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace LibreSCRS::Plugin::Internal {

struct FamilyQuirks; // defined in pin_family_quirks.h

/// @brief What the card itself said about one PIN: its own object and the
///        access conditions of that object, as read. Built only from existing
///        public vocabulary.
struct PinCardFacts
{
    bool blocked = false; ///< No tries left, or no uses left.
    bool transport = false;
    std::optional<int> retriesLeft, retriesMax, usesLeft, usesMax, unblocksLeft, minLength, maxLength;
    /// @brief true: the card grants change to this PIN; false: it proves it
    ///        cannot; empty: the condition did not resolve.
    std::optional<bool> changeProven;
    PinRecovery recovery = PinRecovery::Unknown;
    UnblockStyle unblockStyle = UnblockStyle::Unknown;
    std::optional<PinId> unblockedBy; ///< Set exactly when a holder PIN can unblock it right now.
    bool strandsAKey = false;         ///< Leaving transport mode would remove a key's only activation.
};

/// @brief Evidence extracted from PKCS#15 AODF (or driver equivalents) for
///        ONE auth object.
///
/// Plugin-agnostic: both pkcs15-plugin and opensc-plugin fill it from
/// their own parsed structures.
///
/// @par Chain-resolution contract
/// The CALLER resolves the AODF authId protection chain while filling the
/// evidence set: when this object is unblocked/protected by another auth
/// object, the caller sets @ref authIdChainTarget to that object's FULL
/// id bytes AND sets @ref unblockingPinFlag on the resolved target's own
/// evidence entry. The derivation locates the chain target as the entry
/// whose @ref ownId equals the recorded bytes — never "the first
/// unblocker" — so profiles carrying several unblockers resolve each PIN
/// against its own PUK.
struct PinEvidence
{
    std::string label;
    /// @brief What names this PIN, as the plugin resolved it from the card's
    ///        declaration. Carried to @ref PinStatusEntry::id unchanged, and
    ///        to @ref PinStatusEntry::unblockedBy of every PIN this one
    ///        unblocks.
    PinId id;
    /// @brief This auth object's own AODF object id bytes
    ///        (CommonAuthObjectAttributes id; libopensc
    ///        @c sc_pkcs15_auth_info.auth_id). Lets the derivation match
    ///        another entry's @ref authIdChainTarget to THIS entry.
    ///        Empty when the card exposes no object id.
    std::vector<std::uint8_t> ownId;
    bool localScope = false; ///< AODF local flag.
    bool inQscdDf = false;   ///< Object path points into the signature DF.
    bool soPinFlag = false;
    bool unblockingPinFlag = false; ///< Set by the caller on a resolved chain target.
    bool unblockDisabledFlag = false;
    bool changeDisabledFlag = false;
    bool initialized = true;
    bool blocked = false;
    /// @brief The card uses PACE and this object has the CAN shape. Set by
    ///        the caller as (session-required-PACE OR family-uses-PACE) AND
    ///        the AODF change-disabled + unblock-disabled flags. Gates the CAN
    ///        kind, which additionally excludes SO/unblocking objects.
    bool paceEvidence = false;
    /// @brief The authId of the auth object that protects this one, as
    ///        the AODF names it; empty when none. Input to
    ///        @ref resolveAuthIdChains.
    std::vector<std::uint8_t> protectingAuthId;
    /// @brief FULL id bytes of the protecting auth object; see the
    ///        chain-resolution contract in the struct documentation.
    std::optional<std::vector<std::uint8_t>> authIdChainTarget;
    /// @brief Driver-reported "PIN must be changed before use" signal
    ///        (e.g. the libopensc SC_PIN_STATE_NEEDS_CHANGE pin-state bit).
    bool needsChangeSignal = false;
    /// @brief The plugin reads the state of this PIN from the card's own
    ///        objects. With a family row, the entry is then composed from
    ///        @ref card, and nothing is concluded from the directory's flags
    ///        that only those objects can tell. Without it, @ref card is not
    ///        read.
    bool cardConsulted = false;
    /// @brief What the card said; empty: this PIN's objects were not read.
    std::optional<PinCardFacts> card;
    /// @brief The counters of a PIN whose object was read far enough for
    ///        them and not far enough for @ref card: they are the card's and
    ///        are published, while everything else about the PIN stays
    ///        unknown. Read only with @ref cardConsulted and without
    ///        @ref card. A counter the card did not give stays empty.
    std::optional<int> retriesLeft, retriesMax, usesLeft, usesMax, unblocksLeft;
};

/// @brief The caller's half of the chain-resolution contract, for every
///        plugin alike: an entry whose @ref PinEvidence::protectingAuthId
///        names another entry's @ref PinEvidence::ownId records it as its
///        @ref PinEvidence::authIdChainTarget, and that entry is marked the
///        unblocking authority. A name that resolves to no other entry is
///        left unresolved.
void resolveAuthIdChains(std::vector<PinEvidence>& evidence);

/// @brief Which entry the directory names as the one that unblocks the PIN
///        at @p target of @p evidence: the one whose @ref PinEvidence::ownId
///        equals the target's @ref PinEvidence::protectingAuthId. Empty when
///        the target names none, when no entry or more than one carries that
///        id, and when the one that does is the target itself.
[[nodiscard]] std::optional<std::size_t> pinNamedByDirectory(std::size_t target,
                                                             const std::vector<PinEvidence>& evidence) noexcept;

/// @brief Derives kind/state/capabilities for one credential.
///
/// Precedence: quirks → evidence → conservative defaults. @p allEvidence
/// lets the PUK-presentability rule resolve the protecting PUK's own
/// state/budget (per the chain-resolution contract on @ref PinEvidence).
/// @p quirks may be nullptr (family unknown): nothing beyond
/// evidence-derived kind/state is advertised then.
///
/// With a family row and @ref PinEvidence::cardConsulted the entry follows
/// the card instead. Kind is derived as always. State, counters and lengths
/// are the card's. Change and leaving transport mode keep the row's offer
/// unless the card proves it wrong; unblock and recovery are offered only on
/// the facts of @ref PinEvidence::card, never from the row or the chain
/// alone: whether those facts may take the unblocking PIN the directory
/// names is decided where they are made. A PIN
/// whose objects were not read derives as without the flag, except that it
/// is not called operational and gets no unblock offer, recovery or guidance;
/// the counters its evidence carries are published.
[[nodiscard]] PinStatusEntry derivePinStatus(const PinEvidence& e, const std::vector<PinEvidence>& allEvidence,
                                             const FamilyQuirks* quirks);

/// @brief RESET RETRY COUNTER P1 and data for one unblock whose unblocking
///        PIN was presented by a command of its own.
///
/// Kept as a pure function so the decision is unit-testable without card
/// I/O or a production injection seam — the same "pure decision function
/// living beside the derivation engine" shape as @ref derivePinStatus
/// itself, mirroring the @ref classifyPinOutcome
/// (<LibreSCRS/Plugin/PinOutcome.h>) extraction precedent.
struct UnblockApdu
{
    /// @brief RESET RETRY COUNTER P1: the row's byte for the data the
    ///        command carries.
    std::uint8_t p1 = 0;
    /// @brief The command's data: the new PIN value, or empty for a command
    ///        without data. The unblocking PIN is never part of it.
    std::string_view newPin;
};

/// @brief Resolves the RESET RETRY COUNTER P1 and data of an unblock: with
///        a new PIN value the command carries that value alone, at
///        @ref FamilyQuirks::rrcP1WithNewValue; without one it carries
///        nothing, at @ref FamilyQuirks::rrcP1WithoutNewValue.
///
/// Pure function over its arguments (API-POLICY §8): no card I/O, no
/// state. The P1 follows what the command carries, not the unblock style:
/// whether a new value may be given at all is decided before, by
/// @ref unblockRequestRefusal. Meaningful only for a row whose
/// @ref FamilyQuirks::rrcAfterVerify is set.
///
/// @param quirks The family's quirk row.
/// @param newPin Caller-supplied new PIN value; empty when there is none.
/// @return The resolved P1 and data.
[[nodiscard]] UnblockApdu resolveUnblockApdu(const FamilyQuirks& quirks, std::string_view newPin) noexcept;

/// @brief Whether an unblock request fits the PIN it is for, decided from
///        that PIN's own entry before any command is sent.
///
/// The request is in order when @p puk is the PIN @p entry names as its
/// unblocking PIN and a new PIN value is present or absent as the entry's
/// unblock style says: @ref UnblockStyle::ResetOnly takes none,
/// @ref UnblockStyle::SetsNewPin needs one, @ref
/// UnblockStyle::UnblockAndChange takes either.
///
/// Pure function over its arguments (API-POLICY §8): no card I/O, no
/// state.
///
/// @param entry     The entry @ref derivePinStatus gave for the PIN to
///                  unblock.
/// @param puk       The unblocking PIN the request names.
/// @param hasNewPin Whether the request carries a new PIN value.
/// @return @c std::nullopt when the request is in order. Otherwise the
///         outcome to refuse it with: @ref PINResultOutcome::Unsupported
///         when the entry names no unblocking PIN or no known unblock
///         style (there is no unblock operation for this PIN), @ref
///         PINResultOutcome::PluginError when the request does not fit the
///         operation there is.
[[nodiscard]] std::optional<PINResultOutcome> unblockRequestRefusal(const PinStatusEntry& entry, const PinId& puk,
                                                                    bool hasNewPin) noexcept;

/// @brief Resolved CHANGE REFERENCE DATA P1 + on-wire data shape for one
///        transport-PIN activation attempt, and for the change of a PIN
///        whose own object the plugin read from the card.
///
/// Extracted from pkcs15-plugin's @c activateTransportPin override up
/// front, following the exact @ref resolveUnblockApdu precedent
/// (itself a review fix) rather than repeating that lesson: the
/// form -> (P1, data-shape) decision is a pure function living beside the
/// derivation engine, unit-testable without card I/O or a production
/// injection seam — the same shape as the @ref classifyPinOutcome
/// (<LibreSCRS/Plugin/PinOutcome.h>) extraction.
struct TransportChangeApdu
{
    /// @brief CHANGE REFERENCE DATA P1: the form byte the caller passed.
    std::uint8_t p1 = 0;
    /// @brief Old-data block: the transport value for the `0x00` one-shot
    ///        form, or empty for the `0x01` prior-auth form (the transport
    ///        value was already consumed by a preceding VERIFY, so the
    ///        CHANGE call's old-data block is omitted entirely — never
    ///        padded — for that form).
    std::string_view oldData;
    /// @brief New-PIN bytes to send — always the caller-supplied @c newPin,
    ///        unchanged, in both forms.
    std::string_view newData;
};

/// @brief Resolves the CHANGE REFERENCE DATA P1 and on-wire data shape for
///        @p transportChangeP1: `0x01` (prior-auth) ->
///        new-only (the transport value was already VERIFYed by the
///        caller); anything else (the `0x00` ISO-default one-shot form,
///        and conservatively any other family-supplied byte) ->
///        transport||new in one CHANGE REFERENCE DATA call.
///
/// Pure function over its arguments (API-POLICY §8): no card I/O, no
/// state. @p transportChangeP1 is the family row's own
/// @ref FamilyQuirks::transportChangeP1 byte, or `0x01` for a PIN whose own
/// object the plugin read whole in this call: a card whose state is read
/// from its objects takes the change after a VERIFY, and a PIN whose
/// object was not read whole there gets no command at all. No other
/// constant goes in here.
///
/// @param transportChangeP1 The family's CHANGE REFERENCE DATA P1 for
///                          transport-PIN activation.
/// @param transport         Transport PIN value; passed through unchanged
///                          when the resolved form requires it.
/// @param newPin            Holder's new PIN value; always present in the
///                          returned shape.
/// @return The resolved P1 and on-wire data shape.
[[nodiscard]] TransportChangeApdu resolveTransportChangeApdu(std::uint8_t transportChangeP1, std::string_view transport,
                                                             std::string_view newPin) noexcept;

} // namespace LibreSCRS::Plugin::Internal
