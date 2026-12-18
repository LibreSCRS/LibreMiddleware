// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

/// @file
/// @brief @ref LibreSCRS::Plugin::PinStatusEntry — per-PIN state record
///        returned by @ref LibreSCRS::Plugin::CardPlugin::getPINList.
///
/// @par Thread-safety
/// All types in this header are plain value aggregates; thread-compatible
/// per API-POLICY §8.
///
/// @since 4.0

#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Export.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace LibreSCRS::Plugin {

/// @brief Credential classification derived from card evidence.
/// @since 5.0 — append-only.
enum class PinKind : std::uint8_t {
    Unknown, ///< No safe classification evidence.
    UserPin, ///< General-authentication PIN.
    SignPin, ///< Signature/QSCD PIN (local to the signature DF).
    Puk,     ///< Unblocking key (PUK).
    Can,     ///< PACE Card Access Number pseudo-credential.
};

/// @brief Objective lifecycle state of a credential.
/// Precedence when several apply: Blocked > NeedsChange > Transport > Operational.
/// @ref PinState::Unknown includes a card that gave no answer on this read:
/// a plugin that reads the state from the card publishes it then, and may
/// publish another state on a later read.
/// @since 5.0 — append-only.
enum class PinState : std::uint8_t {
    Unknown,     ///< Not determinable safely.
    Transport,   ///< Transport value set at issuance; not yet personalized.
    Operational, ///< Initialized and usable.
    NeedsChange, ///< Card signals the PIN must be changed before use.
    Blocked,     ///< Retry counter exhausted.
};

/// @brief How a PUK-based unblock behaves on this credential.
/// Meaningful only when @ref PinStatusEntry::unblockable is true; MUST be
/// Unknown otherwise.
/// @since 5.0 — append-only.
enum class UnblockStyle : std::uint8_t {
    Unknown,          ///< Not unblockable, or style not known.
    ResetOnly,        ///< Counter reset; old PIN value retained.
    SetsNewPin,       ///< New PIN mandatory as part of the unblock.
    UnblockAndChange, ///< Holder chooses: reset-only or set a new value.
};

/// @brief Who can recover a blocked credential.
/// @since 5.0 — append-only.
enum class PinRecovery : std::uint8_t {
    Unknown,       ///< No evidence — clients show generic contact-issuer guidance.
    HolderViaPuk,  ///< Holder can unblock with the PUK through this software.
    IssuerProcess, ///< Only the issuer can recover (e.g. counter challenge/response).
    None,          ///< Terminal — card replacement only.
};

/// @brief Per-PIN state entry returned by @ref CardPlugin::getPINList.
///
/// Plugins MUST populate @ref unblockable accurately: when @ref state is
/// @ref PinState::Blocked and @ref unblockable is false, the host should
/// surface @ref blockedGuidance rather than offering a PUK-unblock action.
struct PinStatusEntry
{
    /// @brief What names this PIN: the reference the card declares for it and
    ///        the scope that reference is valid in.
    /// @since 5.0
    PinId id;
    /// @brief The PIN that unblocks this one. Engaged exactly when
    ///        @ref unblockable is true.
    /// @since 5.0
    std::optional<PinId> unblockedBy;
    /// @brief The keys this PIN protects: the @ref KeyData::id of every key
    ///        of @ref CardPlugin::readKeys whose @ref KeyData::pin is
    ///        @ref id, in the order @ref CardPlugin::readKeys lists them.
    /// @since 5.0
    std::vector<KeyId> protects;
    /// @brief The label the card carries for this PIN, byte for byte; empty
    ///        when the card gives none. For display: a PIN operation names
    ///        the PIN by @ref id, never by this text.
    std::string label;
    /// @brief Remaining PIN retry count; @c std::nullopt when unknown.
    std::optional<int> retriesLeft;
    /// @brief Enforced minimum length; @c std::nullopt when unknown.
    std::optional<std::size_t> minLength;
    /// @brief Enforced maximum length; @c std::nullopt when unknown.
    std::optional<std::size_t> maxLength;
    /// @brief True when the PIN value is user-changeable.
    ///
    /// Conservative default: `false`. A plugin that supports PIN change
    /// MUST set this explicitly so a plugin that forgets to populate the
    /// flag does not accidentally advertise a change capability it does
    /// not implement — a @ref CardPlugin::changePIN call would then reach
    /// the card layer and fail at protocol time rather than being
    /// short-circuited by the host UI.
    ///
    /// A plugin that reads the condition of the change from the card
    /// publishes `false` when the card shows that the holder cannot change
    /// this PIN. @ref CardPlugin::changePIN on such a PIN answers
    /// @ref PINResultOutcome::Unsupported before any command but reading
    /// reaches the card.
    bool canChange = false;

    /// @brief True when the plugin supports PUK-based unblock for this PIN.
    bool unblockable = false;
    /// @brief Optional message displayed when the PIN is blocked and unblock is unavailable.
    std::optional<LocalizedText> blockedGuidance;

    /// @brief Credential classification (conservative default Unknown).
    PinKind kind = PinKind::Unknown;
    /// @brief Objective lifecycle state.
    PinState state = PinState::Unknown;
    /// @brief Maximum retry count: the card's own where the card exposes
    ///        it, otherwise what is known of the card's family; @c nullopt
    ///        when unknown.
    std::optional<int> retriesMax;
    /// @brief Remaining usage budget of this credential itself (PUK usage
    ///        counter); @c nullopt when not exposed or not safely readable.
    std::optional<int> usesLeft;
    /// @brief Maximum usage budget of this credential (PUK max uses);
    ///        @c nullopt when not exposed.
    std::optional<int> usesMax;
    /// @brief Remaining times this PIN may be unblocked; @c nullopt unknown.
    std::optional<int> unblocksLeft;
    /// @brief Unblock behaviour; Unknown unless @ref unblockable.
    UnblockStyle unblockStyle = UnblockStyle::Unknown;
    /// @brief The holder can take this PIN out of transport mode with
    ///        @ref CardPlugin::activateTransportPin. A plugin that reads
    ///        the state from the card sets it for a PIN it read in
    ///        @ref PinState::Transport whose card declares that the holder
    ///        can replace the value. A plugin that does not read it sets it
    ///        for a PIN in @ref PinState::Transport of a family known to
    ///        issue transport values. `false` for every other PIN.
    bool activatable = false;
    /// @brief Who can recover this credential when blocked.
    PinRecovery recovery = PinRecovery::Unknown;
    /// @brief True when counter queries are known safe on this family.
    ///        Display-only semantics for hosts: explains absent counters;
    ///        MUST NOT be used by clients to trigger probes.
    bool probeSafe = false;

    /// @brief Defaulted member-wise equality.
    [[nodiscard]] bool operator==(const PinStatusEntry&) const noexcept = default;
};

} // namespace LibreSCRS::Plugin
