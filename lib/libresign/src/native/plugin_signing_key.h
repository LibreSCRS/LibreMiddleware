// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include "signing_key.h"

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/Buffer.h>
#include <LibreSCRS/Secure/String.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace LibreSCRS::Plugin {
class CardPlugin;
}

namespace LibreSCRS::SmartCard {
class CardSession;
}

namespace libresign {

/// @brief A SigningKey that signs through the card plugin on a session the
///        host already holds for the reader: no PKCS#11 module, no second
///        connection to the card.
///
/// The key is named by its identity (@c KeyData::id), and the PIN is presented
/// the way the agent's raw-crypto path presents it: it is deposited with the
/// plugin for the PIN the key names (@c CardPlugin::depositPin, under
/// @c KeyData::pin) just before the plugin's own sign, which verifies it and
/// signs in one card transaction, and it is erased again on every way out for
/// a key the card protects per operation (@c KeyData::alwaysAuthenticate). An
/// ordinary key keeps it deposited after a successful signature only. A key
/// the card names no PIN for (@c KeyProtection::None) signs with nothing
/// deposited. The PIN is never presented twice for one signature, and nothing
/// is retried after a cancel or after the session to the card was lost: the
/// error goes to the caller, and the next operation starts afresh.
///
/// Every signature the plugin returns is checked against the public key of
/// the signer's certificate before it leaves this key, under the mechanism
/// and over the input the plugin was given. One that does not verify is never
/// returned, and the PIN is erased as after any other failure.
///
/// A refused PIN is thrown as SignFailureException with
/// @ref SignFailureKind::PinFailed, a blocked one with
/// @ref SignFailureKind::PinBlocked, a cancel with
/// @ref SignFailureKind::UserCancelled, and any other failure of the plugin --
/// a signature that does not verify among them -- with
/// @ref SignFailureKind::CardError.
///
/// Not thread-safe: one signature at a time, as a document signature is made.
class PluginSigningKey final : public SigningKey
{
public:
    /// @param plugin         the plugin that claimed the card for @p session.
    /// @param session        the session the host holds for the reader.
    /// @param cert           the signer's certificate, as the plugin reported
    ///                       it; it must name its key (@c CertificateData::key)
    ///                       and carry that key: its public key's identity is
    ///                       @p keyData's.
    /// @param keyData        that key, as the plugin's readKeys reported it: its
    ///                       identity, the PIN it names and the card's PIN rule.
    /// @param pin            the signing PIN; copied. Non-empty for a key a PIN
    ///                       protects, empty for a key the card names no PIN
    ///                       for.
    /// @param candidateChain every certificate the card exposed (DER), in any
    ///                       order; the key keeps @p cert's certificate first
    ///                       and then only the certificates that verify as
    ///                       its issuers, so a sibling never rides along.
    /// @param requestedKey   the key the request names, when it names one; it
    ///                       must be @p keyData's.
    /// @param token          observed before each signature and by the plugin.
    /// @throws std::invalid_argument before any card call and before any
    ///         deposit: a certificate that names no key, or another key than
    ///         @p keyData; a certificate that does not decode, whose public
    ///         key has no canonical form, or whose public key is not the one
    ///         @p keyData names; a @p requestedKey that names another
    ///         key; a key a PIN protects with an empty @p pin (an empty PIN is
    ///         never deposited) or without the PIN's name; a key the card names no
    ///         PIN for with a non-empty @p pin (a secret with nowhere to go is
    ///         not taken in); a key whose protection is unknown.
    PluginSigningKey(std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin,
                     std::shared_ptr<LibreSCRS::SmartCard::CardSession> session,
                     LibreSCRS::Plugin::CertificateData cert, LibreSCRS::Plugin::KeyData keyData,
                     const LibreSCRS::Secure::Buffer& pin, std::vector<std::vector<std::uint8_t>> candidateChain,
                     const std::optional<LibreSCRS::Plugin::KeyId>& requestedKey, LibreSCRS::CancelToken token);

    PluginSigningKey(const PluginSigningKey&) = delete;
    PluginSigningKey& operator=(const PluginSigningKey&) = delete;

    /// @p algorithm names the mechanism: "SHA{1,256,384,512}withRSA" or
    /// "RS{256,384,512}" sign the raw message in @p rawData when the plugin
    /// signs that hash, and the DigestInfo in @p hash (RSA_PKCS) when it does
    /// not -- or when @p rawData is empty; "SHA{256,384,512}withECDSA" or
    /// "ES{256,384,512}" sign @p hash. Anything else throws
    /// std::invalid_argument before any card call.
    std::vector<std::uint8_t> sign(std::span<const std::uint8_t> hash, const std::string& algorithm,
                                   std::span<const std::uint8_t> rawData) override;
    std::vector<std::uint8_t> certificate() const override;
    std::vector<std::vector<std::uint8_t>> certificateChain() const override;
    void setResolvedChain(std::vector<std::vector<std::uint8_t>> chain, ChainTermination termination) override;
    [[nodiscard]] ChainTermination chainTermination() const override;

private:
    std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin;
    std::shared_ptr<LibreSCRS::SmartCard::CardSession> session;
    LibreSCRS::Plugin::CertificateData cert;
    LibreSCRS::Plugin::KeyData keyData;
    std::vector<std::uint8_t> signerSpki; ///< canonical public key of `cert`: what a signature must verify with
    LibreSCRS::Secure::String pin;
    std::vector<std::vector<std::uint8_t>> candidateChain;
    std::vector<std::vector<std::uint8_t>> resolvedChain;
    ChainTermination termination = ChainTermination::Unterminated;
    LibreSCRS::CancelToken token;
};

} // namespace libresign
