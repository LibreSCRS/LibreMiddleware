// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

/// @file
/// @brief Identity of a card key and of a PIN: @ref LibreSCRS::Plugin::KeyId,
///        @ref LibreSCRS::Plugin::PinId, @ref LibreSCRS::Plugin::Pairing and
///        @ref LibreSCRS::Plugin::KeyProtection.
///
/// @par Thread-safety
/// All types in this header are plain value types; concurrent reads of one
/// object are safe, a write needs external synchronisation
/// (thread-compatible per API-POLICY §8). @ref LibreSCRS::Plugin::offersKey
/// is a pure function.
///
/// @since 5.0

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace LibreSCRS::Plugin {

/// @brief Size of a @ref KeyId in bytes (SHA-256 digest length).
/// @since 5.0
inline constexpr std::size_t kKeyIdSize = 32;

/// @brief The one identity of a card key: SHA-256 of its canonical
///        SubjectPublicKeyInfo encoding.
///
/// Two keys are the same key exactly when their @ref KeyId values are equal.
/// Labels, file identifiers and the card's own key iD are never an identity.
/// Ordered byte-wise, so the type can key an ordered container.
///
/// @par Thread-safety
/// Value type; thread-compatible.
/// @since 5.0
struct KeyId
{
    /// Digest bytes; all zero in a default-constructed value.
    std::array<std::uint8_t, kKeyIdSize> bytes{};

    /// Byte-wise comparison.
    [[nodiscard]] auto operator<=>(const KeyId&) const noexcept = default;
};

/// @brief Where a PIN reference is valid.
/// @since 5.0 — append-only.
enum class PinScope : std::uint8_t {
    Global,      ///< Valid on the whole card.
    Application, ///< Local PIN of the application the plugin works in (the application DF).
    Df,          ///< Local PIN of another DF; @ref PinId::dfPath names it.
};

/// @brief Identity of a PIN: the reference as the card declares it, plus its
///        scope.
///
/// The same reference byte under two scopes names two different PINs, so the
/// scope is part of the identity and of the ordering.
///
/// @par Canonical form
/// Every plugin publishes one form per PIN. @ref reference is the whole
/// reference byte from the card's authentication object, local bit included
/// (for example @c 0x92). The scope follows from that object:
/// -# the PIN is not flagged local → @ref PinScope::Global, @ref dfPath empty;
/// -# flagged local, and the object carries no path or carries the path of the
///    application DF → @ref PinScope::Application, @ref dfPath empty;
/// -# flagged local with the path of another DF → @ref PinScope::Df,
///    @ref dfPath is that path without the leading @c 3F00.
///
/// The application DF is the path of the PKCS#15 application from @c EF.DIR
/// when the plugin knows it, otherwise the default @c 3F00/5015.
///
/// A host does not build a @ref PinId from parts: it takes the one the plugin
/// published (@ref PinStatusEntry::id, @ref PinStatusEntry::unblockedBy,
/// @ref KeyData::pin) and hands it back unchanged.
///
/// @par Thread-safety
/// Value type; thread-compatible.
/// @since 5.0
struct PinId
{
    /// Reference byte exactly as the card declares it.
    std::uint8_t reference = 0;

    /// Scope in which @ref reference is valid.
    PinScope scope = PinScope::Global;

    /// Non-empty if and only if @ref scope is @ref PinScope::Df: the path of
    /// the DF as pairs of file-identifier bytes, without the leading @c 3F00.
    std::vector<std::uint8_t> dfPath;

    // GCC 16 at -O2 and above reports -Wstringop-overread from inside
    // libstdc++ when a PinId written out as a constant with an empty dfPath
    // is compared in code it inlines, e.g. erasing such a key from a std::map.
    // Nothing is read there: a false positive of the compiler's range
    // analysis. Clang does not report it.

    /// Member-wise comparison in declaration order.
    [[nodiscard]] auto operator<=>(const PinId&) const noexcept = default;
};

/// @brief Relation between a certificate and a key on the card.
///
/// A certificate and a key are paired by PUBLIC KEY. The card's own iD of
/// the two objects only finds candidates; it never decides. What the plugin
/// can say depends on whether the card holds a copy of the key's public key
/// that does not come from a certificate -- an independent source:
///
/// | The card has, for the key                                   | Independent source? |
/// |-------------------------------------------------------------|---------------------|
/// | a record in its PKCS#15 public key directory, naming a public key file or carrying the value | yes |
/// | a public key object a card emulator made from the certificate | no |
/// | a public key object whose path is the path of a certificate  | no |
/// | a public key value an emulator filled in, on a card that has no PKCS#15 structure of its own | no |
/// | nothing but the certificate                                   | no |
///
/// With an independent source the key is described by the card's own copy
/// and the plugin compares: a certificate that carries the same public key
/// is @ref Pairing::Proven, a certificate filed under the key's iD that
/// carries a different one is @ref Pairing::KeyMismatch. Without one there
/// is nothing to compare with: the key is described by the certificate the
/// card files under the key's iD, and the pair is
/// @ref Pairing::CardDeclared -- provided every certificate under that iD
/// carries the same key. A source that could not be read for a reason other
/// than "the card has no such file" is no verdict: nothing is concluded
/// from it and the read is tried again.
///
/// The OpenSC plugin applies the rule to the objects OpenSC gives it,
/// without naming a card driver. For OpenSC's own card emulators it comes
/// to: a card OpenSC reads as native PKCS#15 has an independent source when
/// its public key directory has the record; the @c PIV-II, @c idprime,
/// @c cac, @c coolkey and @c sc-hsm emulators build their public key
/// objects from the certificate or fill the value in themselves, so their
/// pairs are @ref Pairing::CardDeclared; an emulator that only points a
/// public key object at a key file of the card gives an independent source.
///
/// @ref Pairing::CardDeclared is not a weaker promise about signatures:
/// whichever way a key was described, a signature made with it is checked
/// with the public key it is described by before it leaves the plugin
/// (@ref SignResultOutcome::KeyMismatch).
///
/// @since 5.0 — append-only.
enum class Pairing : std::uint8_t {
    NoKey,        ///< No key that can be named.
    Proven,       ///< An independent public key from the card equals the certificate's public key.
    CardDeclared, ///< The card has no independent public key; the pair is the one the card declares.
    KeyMismatch,  ///< An independent public key exists and differs; for display only.
};

/// @brief The one predicate "the certificate's key is offered for operations",
///        shared by every layer.
/// @param p Pairing of a certificate.
/// @return @c true for @ref Pairing::Proven and @ref Pairing::CardDeclared.
/// @par Thread-safety
/// Pure function; safe to call from any thread.
/// @since 5.0
[[nodiscard]] constexpr bool offersKey(Pairing p) noexcept
{
    return p == Pairing::Proven || p == Pairing::CardDeclared;
}

/// @brief How a key is protected, as far as the card lets the plugin tell.
/// @since 5.0 — append-only.
enum class KeyProtection : std::uint8_t {
    /// The card names a PIN the plugin cannot resolve, says nothing
    /// reliable, or names a PIN object the card reports as not active. The
    /// third cause holds through the PKCS#15 plugin and through the OpenSC
    /// plugin alike, wherever the plugin reads the state of the PIN from the
    /// card. The key is described but never used.
    Unknown,
    /// The card names no PIN object for this key; the plugin runs the
    /// operation without a VERIFY. This states the absence of a PIN object,
    /// not a proof that the key is unprotected.
    None,
    /// The key is protected by the PIN the key record names.
    Pin,
};

} // namespace LibreSCRS::Plugin
