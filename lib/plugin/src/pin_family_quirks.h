// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware."
#endif

#pragma once

/// @file
/// @brief Static per-family credential quirk table consumed by the
///        credential-lifecycle derivation.
///
/// Encodes only conservatively verified family knowledge: a row never
/// advertises a capability (e.g. an unblock command form) that has not
/// been confirmed for that family. Everything genuinely unknown stays at
/// the conservative defaults (`false` / `Unknown` / `nullopt`) so a
/// consumer combining quirks with card evidence can only narrow, never
/// overclaim.
///
/// LIBRESCRS_INTERNAL: not part of public API.

#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace LibreSCRS::Plugin::Internal {

/// @brief Identity of a credential family with a static quirk row.
enum class FamilyId : std::uint8_t {
    Unknown,           ///< No family evidence — @ref findFamilyQuirks returns nullptr.
    CurrentLkCardEdge, ///< Current Serbian eID applet (CardEdge, single-PIN model).
    AppletSuiteGen1,   ///< applet-suite generation 1 (PKCS#15 with transport-born SIGN PIN).
    AppletSuiteGen2,   ///< applet-suite generation 2 (SRB-eID V2.00).
    Piv,               ///< NIST PIV.
    AetPosta,          ///< Postal CA card profile (issuer-tool key activation).
};

/// @brief Per-@ref PinKind static knowledge for one family.
///
/// Aggregate with conservative defaults: a default-constructed entry
/// advertises nothing.
struct FamilyKindQuirks
{
    /// @brief The family supports holder-performed PIN change for this kind.
    bool canChange = false;
    /// @brief The family's RESET RETRY COUNTER command form for this kind
    ///        is verified knowledge. Stays false until hardware-verified;
    ///        an unverified variant must never be advertised.
    bool rrcVariantKnown = false;
    /// @brief Verified unblock behaviour; Unknown when not verified.
    UnblockStyle unblockStyle = UnblockStyle::Unknown;
    /// @brief Static recovery authority when this kind is blocked; Unknown
    ///        where recovery is evidence-dependent (derivation decides).
    PinRecovery blockedRecovery = PinRecovery::Unknown;
    /// @brief Guidance shown when blocked and no holder recovery exists.
    std::optional<LocalizedText> blockedGuidance;
    /// @brief Family-known maximum retry count; nullopt when unknown.
    std::optional<int> retriesMax;
};

/// @brief Number of @ref PinKind members covered by @ref FamilyQuirks::kinds.
/// PinKind is append-only; kinds appended later fall back to conservative
/// defaults via the accessors.
inline constexpr std::size_t kPinKindCount = 5;
static_assert(static_cast<std::size_t>(PinKind::Can) == kPinKindCount - 1,
              "kPinKindCount must cover PinKind::Unknown..PinKind::Can");

/// @brief Static quirk row for one credential family.
///
/// Aggregate (no constructors, all-public data) so derivation tests can
/// construct synthetic rows — e.g. a row with a known RRC variant — that
/// the real table deliberately does not contain.
struct FamilyQuirks
{
    FamilyId id = FamilyId::Unknown;
    /// @brief Family issues transport-value PINs that need activation.
    bool supportsTransportPin = false;
    /// @brief Retry-counter queries are known safe (non-consuming) here.
    bool probeSafe = false;
    /// @brief The family's cards use PACE and expose a CAN (PACE password)
    ///        as an AODF auth object. Interface-independent — true on a
    ///        contact session too. OR-ed with the plugin's session PACE
    ///        signal to classify the CAN; the AODF disabled-flag shape gates
    ///        it so a fixed service PIN on a non-PACE card is never a CAN.
    bool usesPace = false;
    /// @brief The state of this family's PINs and keys is read from the card's
    ///        own objects. Read only by the plugin that reads them, as the
    ///        switch to that path; the derivation does not read it. The
    ///        reads are measured on a real card (`CardStateHw`).
    bool stateFromCard = false;
    /// @brief The family's RESET RETRY COUNTER follows a separate VERIFY of
    ///        the unblocking PIN, with the P1 bytes below. Gates the unblock
    ///        offer of a PIN whose state was read from the card.
    ///        [HW-VERIFY]: the form is the applet suite's documented command
    ///        and has not been sent to a real card. Missing: a run of the
    ///        consent-gated hardware steps `reset-signature-pin-counter` and
    ///        `unblock-user-pin` of `CardStateConsentHw`.
    bool rrcAfterVerify = false;
    /// @brief Per-kind knowledge, indexed by static_cast<std::size_t>(PinKind).
    std::array<FamilyKindQuirks, kPinKindCount> kinds{};
    /// @brief Family-level guidance shown while the signing key awaits
    ///        issuer-side activation (issuer-tool-only families).
    std::optional<LocalizedText> keyActivationGuidance;

    /// @brief RESET RETRY COUNTER P1 when the command carries a new value,
    ///        and when it carries nothing. The unblocking PIN is never in the
    ///        command: it is presented before it (@ref rrcAfterVerify). Zero
    ///        on a row without that form.
    std::uint8_t rrcP1WithNewValue = 0;
    std::uint8_t rrcP1WithoutNewValue = 0;
    /// @brief CHANGE REFERENCE DATA P1 used for transport-PIN activation.
    ///        [HW-VERIFY]: ISO default, not yet confirmed against real cards.
    std::uint8_t transportChangeP1 = 0;
    /// @brief ISO ACTIVATE command bytes for the signing key. [HW-VERIFY]:
    ///        ISO defaults, not yet confirmed against real cards. AUTH key
    ///        life-cycle at creation is [HW-VERIFY] — do not assert active.
    struct
    {
        std::uint8_t ins = 0;
        std::uint8_t p1 = 0;
        std::uint8_t p2 = 0;
    } keyActivate;
    /// @brief How the security state is cleared after a mutating card verb
    ///        (RESET RETRY COUNTER / CHANGE REFERENCE DATA / ACTIVATE).
    ///        [HW-VERIFY]: exact method not yet confirmed against real cards.
    enum class SecStateClear : std::uint8_t {
        ReselectApplet, ///< Re-select the applet to drop stale PIN-verified state.
    };
    SecStateClear secStateClear = SecStateClear::ReselectApplet;

    /// @name Per-kind accessors (conservative defaults for kinds beyond the table)
    /// @{
    [[nodiscard]] bool canChange(PinKind k) const noexcept;
    [[nodiscard]] bool rrcVariantKnown(PinKind k) const noexcept;
    [[nodiscard]] UnblockStyle unblockStyle(PinKind k) const noexcept;
    [[nodiscard]] PinRecovery blockedRecovery(PinKind k) const noexcept;
    /// @brief Returns a copy; not noexcept (copying may allocate).
    [[nodiscard]] std::optional<LocalizedText> blockedGuidance(PinKind k) const;
    [[nodiscard]] std::optional<int> retriesMax(PinKind k) const noexcept;
    /// @}
};

/// @brief Guidance for a blocked PIN that only the issuer can recover.
[[nodiscard]] LocalizedText issuerUnblockGuidance();

/// @brief Looks up the static quirk row for @p id.
/// @return Pointer to a static const row, or nullptr for
///         @ref FamilyId::Unknown / an id without a row. Also returns
///         nullptr on allocation failure while the table is first built
///         (callers already treat nullptr as "no family knowledge").
[[nodiscard]] const FamilyQuirks* findFamilyQuirks(FamilyId id) noexcept;

/// @brief True when @p path, from the master file, points into the DF that
///        holds the signature PIN and key of @p family's cards.
[[nodiscard]] bool inFamilySignatureDf(FamilyId family, std::span<const std::uint8_t> path) noexcept;

} // namespace LibreSCRS::Plugin::Internal
