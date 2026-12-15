// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "native/plugin_signing_key.h"
#include "native/native_utils.h"

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/PinDeposit.h>
#include <LibreSCRS/Plugin/SignatureCheck.h>
#include <LibreSCRS/SmartCard/CardSession.h>

#include <algorithm>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace libresign {

namespace {

using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResultOutcome;

struct RequestedMechanism
{
    SignMechanism mechanism;      ///< what the plugin is asked first
    bool takesTheMessage = false; ///< `mechanism` signs the raw message, not @p hash
};

// The mechanism an algorithm name asks for; the RSA names ask for the one that
// signs the raw message, which falls back to RSA_PKCS over the DigestInfo.
std::optional<RequestedMechanism> requestedMechanismFor(std::string_view algorithm)
{
    static constexpr std::pair<std::string_view, SignMechanism> kRsa[] = {
        {"SHA1withRSA", SignMechanism::RSA_SHA1}, {"SHA256withRSA", SignMechanism::RSA_SHA256},
        {"RS256", SignMechanism::RSA_SHA256},     {"SHA384withRSA", SignMechanism::RSA_SHA384},
        {"RS384", SignMechanism::RSA_SHA384},     {"SHA512withRSA", SignMechanism::RSA_SHA512},
        {"RS512", SignMechanism::RSA_SHA512},
    };
    static constexpr std::pair<std::string_view, SignMechanism> kEcdsa[] = {
        {"SHA256withECDSA", SignMechanism::ECDSA_SHA256}, {"ES256", SignMechanism::ECDSA_SHA256},
        {"SHA384withECDSA", SignMechanism::ECDSA_SHA384}, {"ES384", SignMechanism::ECDSA_SHA384},
        {"SHA512withECDSA", SignMechanism::ECDSA_SHA512}, {"ES512", SignMechanism::ECDSA_SHA512},
    };
    for (const auto& [name, mechanism] : kRsa) {
        if (algorithm == name)
            return RequestedMechanism{mechanism, true};
    }
    for (const auto& [name, mechanism] : kEcdsa) {
        if (algorithm == name)
            return RequestedMechanism{mechanism, false};
    }
    return std::nullopt;
}

[[noreturn]] void throwFor(SignResultOutcome outcome)
{
    switch (outcome) {
    case SignResultOutcome::PinIncorrect:
        throw SignFailureException(SignFailureKind::PinFailed, "the card refused the PIN");
    case SignResultOutcome::PinBlocked:
        throw SignFailureException(SignFailureKind::PinBlocked, "the card reports the PIN blocked");
    case SignResultOutcome::Cancelled:
        throw SignFailureException(SignFailureKind::UserCancelled, "the signature was cancelled");
    case SignResultOutcome::KeyMismatch:
        throw SignFailureException(SignFailureKind::CardError,
                                   "the signature does not verify with the named key's public key");
    default:
        throw SignFailureException(SignFailureKind::CardError, "the card plugin did not sign (outcome " +
                                                                   std::to_string(static_cast<int>(outcome)) + ")");
    }
}

} // namespace

PluginSigningKey::PluginSigningKey(std::shared_ptr<const LibreSCRS::Plugin::CardPlugin> plugin,
                                   std::shared_ptr<LibreSCRS::SmartCard::CardSession> session,
                                   LibreSCRS::Plugin::CertificateData cert, LibreSCRS::Plugin::KeyData keyData,
                                   const LibreSCRS::Secure::Buffer& pin,
                                   std::vector<std::vector<std::uint8_t>> candidateChain,
                                   const std::optional<LibreSCRS::Plugin::KeyId>& requestedKey,
                                   LibreSCRS::CancelToken token)
    : plugin(std::move(plugin)), session(std::move(session)), cert(std::move(cert)), keyData(std::move(keyData)),
      candidateChain(std::move(candidateChain)), token(std::move(token))
{
    using LibreSCRS::Plugin::KeyProtection;
    if (!this->plugin || !this->session)
        throw std::invalid_argument("PluginSigningKey: no plugin or no session");
    if (!this->cert.key)
        throw std::invalid_argument("PluginSigningKey: the signer's certificate names no key");
    if (*this->cert.key != this->keyData.id)
        throw std::invalid_argument("PluginSigningKey: the signer's certificate names another key than the one given");
    if (requestedKey && *requestedKey != this->keyData.id)
        throw std::invalid_argument("PluginSigningKey: the request names another key than the signer's");
    // What every signature is checked against: without it nothing is signed.
    auto signerPublicKey = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(this->cert.derBytes);
    if (!signerPublicKey)
        throw std::invalid_argument("PluginSigningKey: the signer's certificate carries no key a signature can be "
                                    "checked against");
    // The names agreeing is not enough: the key the certificate carries must
    // be the key given, or the mismatch would be found only after the PIN was
    // presented and the card had signed with a key the document does not name.
    if (signerPublicKey->id != this->keyData.id)
        throw std::invalid_argument("PluginSigningKey: the signer's certificate carries another key than the one "
                                    "given");
    signerSpki = std::move(signerPublicKey->spki);
    switch (this->keyData.protection) {
    case KeyProtection::Pin:
        // An empty deposit erases the deposit: the card would then sign on
        // whatever the held session is already verified for.
        if (pin.size() == 0)
            throw std::invalid_argument("PluginSigningKey: an empty PIN is never deposited");
        if (!this->keyData.pin)
            throw std::invalid_argument("PluginSigningKey: the key does not name the PIN that protects it");
        break;
    case KeyProtection::None:
        // No PIN object to deposit for: a secret with nowhere to go is not
        // taken into the object.
        if (pin.size() != 0)
            throw std::invalid_argument("PluginSigningKey: a PIN was given for a key the card names no PIN for");
        break;
    case KeyProtection::Unknown:
    default:
        throw std::invalid_argument("PluginSigningKey: how the key is protected is unknown");
    }
    this->pin = LibreSCRS::Secure::String{std::string_view{reinterpret_cast<const char*>(pin.data()), pin.size()}};

    // The card lists its certificates in its own order, and a card with more
    // than one key carries the holder's other certificates too. The chain is
    // the signer first, then only what verifies as its issuer: a consumer that
    // reads element 0 as the signer (x5c, buildOrderedChain) or element i+1 as
    // element i's issuer (revocation evidence) must never meet a sibling.
    std::vector<std::vector<std::uint8_t>> material;
    material.reserve(this->candidateChain.size() + 1);
    material.push_back(this->cert.derBytes);
    for (auto& der : this->candidateChain) {
        if (!der.empty() && der != this->cert.derBytes)
            material.push_back(std::move(der));
    }
    this->candidateChain = native_utils::orderOnTokenChain(std::move(material));
}

std::vector<std::uint8_t> PluginSigningKey::sign(std::span<const std::uint8_t> hash, const std::string& algorithm,
                                                 std::span<const std::uint8_t> rawData)
{
    const auto requested = requestedMechanismFor(algorithm);
    if (!requested)
        throw std::invalid_argument("PluginSigningKey: no card plugin mechanism for \"" + algorithm + "\"");
    if (token.isCancelled())
        throw SignFailureException(SignFailureKind::UserCancelled, "the signature was cancelled");

    // Without the raw message an RSA name can only be signed over the DigestInfo.
    const bool messageFirst = requested->takesTheMessage && !rawData.empty();
    const SignMechanism first =
        requested->takesTheMessage && !messageFirst ? SignMechanism::RSA_PKCS : requested->mechanism;

    // depositPin is non-const while the plugin's crypto entry points are
    // const, so the routing holds the plugin as const; a per-session deposit
    // is kept in the plugin's session-keyed, mutex-guarded storage, which makes
    // the deposit a logically const call on a plugin object that is not const.
    // Only a key a PIN protects has a PIN to deposit for: for a key the card
    // names no PIN for nothing is deposited and keyData.pin is not read.
    std::optional<LibreSCRS::Plugin::ScopedPinDeposit> deposit;
    if (keyData.protection == LibreSCRS::Plugin::KeyProtection::Pin) {
        auto& depositTo = const_cast<LibreSCRS::Plugin::CardPlugin&>(*plugin);
        try {
            deposit.emplace(depositTo, *session, *keyData.pin, pin);
        } catch (const std::runtime_error&) {
            throw SignFailureException(SignFailureKind::CardError, "the card plugin did not take the PIN");
        }
    }

    // A transport failure or a lost session throws out of here, the PIN is
    // erased, and nothing is sent again: the plugin's sign carries the VERIFY.
    SignMechanism usedMechanism = first;
    std::span<const std::uint8_t> usedInput = messageFirst ? rawData : hash;
    auto result = plugin->sign(*session, keyData.id, usedInput, usedMechanism, token);
    // NotImplemented is the plugin's answer before it touches the card, so the
    // PIN has not been presented: the DigestInfo may be tried. Any other
    // failure may have presented it, and it is never presented twice.
    if (messageFirst && result.outcome == SignResultOutcome::NotImplemented) {
        usedMechanism = SignMechanism::RSA_PKCS;
        usedInput = hash;
        result = plugin->sign(*session, keyData.id, usedInput, usedMechanism, token);
    }

    if (result.outcome != SignResultOutcome::Ok)
        throwFor(result.outcome);
    // The plugin's word is not taken for it: the signature must verify with
    // the key of the certificate the document will name as its signer. Thrown
    // before the deposit is kept, so the PIN is erased on this way out too.
    if (!LibreSCRS::Plugin::signatureVerifies(signerSpki, usedMechanism, usedInput, result.signature))
        throw SignFailureException(SignFailureKind::CardError,
                                   "the signature does not verify with the signer certificate's key");
    if (deposit && !keyData.alwaysAuthenticate)
        deposit->keepForLease();
    return std::move(result.signature);
}

std::vector<std::uint8_t> PluginSigningKey::certificate() const
{
    return cert.derBytes;
}

std::vector<std::vector<std::uint8_t>> PluginSigningKey::certificateChain() const
{
    return resolvedChain.empty() ? candidateChain : resolvedChain;
}

void PluginSigningKey::setResolvedChain(std::vector<std::vector<std::uint8_t>> chain, ChainTermination termination)
{
    resolvedChain = std::move(chain);
    this->termination = resolvedChain.empty() ? ChainTermination::Unterminated : termination;
}

ChainTermination PluginSigningKey::chainTermination() const
{
    return termination;
}

} // namespace libresign
