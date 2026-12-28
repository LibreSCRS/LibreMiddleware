// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

/// @file
/// @brief Centralised @ref LibreSCRS::LocalizedText builders for the
///        small set of generic i18n keys that every plugin / signing service
///        falls back to when no card-specific user message is appropriate.
///
/// @par Design rationale
/// 4.0 drops the @c std::optional wrapper from
/// @ref LibreSCRS::Plugin::ReadResult::userMessage,
/// @ref LibreSCRS::Signing::SigningResult::userMessage, and
/// @ref LibreSCRS::SmartCard::OpenError::userMessage. To avoid spreading
/// twenty copies of the same i18n key + English fallback across plugin
/// sources, the small generic-key set lives here. Plugins (and the signing
/// service) that have no card-specific message reach for one of these
/// builders; specific keys (e.g. eMRTD-failed-PACE) live next to the call
/// site as before.
///
/// Per Stroustrup, *A Tour of C++* 3e §16 (utilities): a tightly-scoped
/// header for declarative constants is preferable to a per-call
/// `LocalizedText{...}` literal. The `inline` / `[[nodiscard]]` factories
/// give the optimiser room to elide the construction at the call site while
/// keeping the call-site readable.

#include <LibreSCRS/LocalizedText.h>

#include <string>

namespace LibreSCRS::Auth::ErrorKeys {

/// @brief Generic "card communication failed" message.
[[nodiscard]] inline LocalizedText genericComm()
{
    return LocalizedText{"librescrs.error.communication.generic", "Communication with the card failed."};
}

/// @brief Generic "card not supported" message.
[[nodiscard]] inline LocalizedText unsupportedCard()
{
    return LocalizedText{"librescrs.error.unsupported.generic", "This card is not supported."};
}

/// @brief Generic "authentication failed" message.
[[nodiscard]] inline LocalizedText authFailed()
{
    return LocalizedText{"librescrs.error.auth.generic", "Authentication failed."};
}

/// @brief Generic "operation cancelled" message — used by the NVI wrappers
///        (@ref LibreSCRS::Plugin::CardPlugin::readCard,
///        @ref LibreSCRS::Plugin::CardPlugin::sign) when the @c CancelToken
///        passed to the wrapper reports @c isCancelled() at entry.
[[nodiscard]] inline LocalizedText cancelled()
{
    return LocalizedText{"librescrs.error.cancelled", "The operation was cancelled."};
}

/// @brief Generic "card read completed" message used by the success
///        factory @ref LibreSCRS::Plugin::ReadResult::ok.
[[nodiscard]] inline LocalizedText readOk()
{
    return LocalizedText{"librescrs.read.ok", "Card read completed successfully."};
}

/// @brief Generic "signing completed" message used by the success factory
///        @ref LibreSCRS::Signing::SigningResult::okWithBytes.
[[nodiscard]] inline LocalizedText signOk()
{
    return LocalizedText{"librescrs.sign.ok", "Signing completed successfully."};
}

/// @brief Generic "signing engine error" message.
[[nodiscard]] inline LocalizedText signingEngineError()
{
    return LocalizedText{"librescrs.error.sign.engine", "Signing engine reported an error."};
}

/// @brief Signing failed because the configured Timestamp Authority (TSA)
///        endpoint could not be reached or rejected the request.
///
/// Distinct from @ref signingEngineError so the GUI can surface a
/// network/TSA-specific affordance (retry, switch TSA, fall back to a
/// signature level that doesn't require timestamping).
/// @since 4.1
[[nodiscard]] inline LocalizedText tsaUnreachable()
{
    return LocalizedText{"librescrs.error.sign.tsa_unreachable", "The timestamp authority server is unreachable."};
}

/// @brief Signing failed because the engine has no revocation data (CRL / OCSP)
///        that clears every certificate of the signer's chain: it could not be
///        fetched, or it says a certificate is revoked. How many are not
///        covered is in @ref LibreSCRS::Signing::SigningResult::diagnosticDetail.
///        For the time-stamping service see @ref tsaRevocationFetchFailed.
/// @since 4.1
[[nodiscard]] inline LocalizedText revocationFetchFailed()
{
    return LocalizedText{"librescrs.error.sign.revocation_fetch_failed",
                         "The document was not signed: the signing certificate could not be confirmed as valid. It may "
                         "be revoked, or its status is not available right now. Check the internet connection and try "
                         "again; if it keeps happening, contact the certificate's issuer."};
}

/// @brief Signing failed because the engine has no revocation data (CRL / OCSP)
///        that clears every certificate of the time-stamping service: it could
///        not be fetched, or it says a certificate is revoked. Another service
///        or a B-T signature is the way out. Which certificate, and why, is in
///        @ref LibreSCRS::Signing::SigningResult::diagnosticDetail.
/// @since 5.0
[[nodiscard]] inline LocalizedText tsaRevocationFetchFailed()
{
    return LocalizedText{"librescrs.error.sign.tsa_revocation_fetch_failed",
                         "The document was not signed: the certificate of the timestamp server (TSA) could not be "
                         "confirmed as valid. Choose level B-T or another TSA server."};
}

/// @brief A long-term signature was requested but the signing certificate's
///        chain is incomplete: no Trusted List that could be loaded completed
///        it and the card did not provide a verified full chain, so the
///        revocation evidence the level requires cannot be verified at all.
///        Either no configured list names the issuer, or the one that does
///        could not be fetched; a retry helps only in the second case.
///        Distinct from @ref revocationFetchFailed, where the issuer is known.
///        @since 5.0
[[nodiscard]] inline LocalizedText certificateChainIncomplete()
{
    return LocalizedText{"librescrs.error.sign.certificate_chain_incomplete",
                         "The document was not signed: the issuer of the signing certificate was not found in the "
                         "Trusted Lists that could be loaded. Check the internet connection and the Trusted Lists in "
                         "the settings, then try again, or choose level B-T."};
}

/// @brief Signing failed due to a low-level communication or APDU error
///        with the smart card. Distinct from @ref pinVerificationFailed
///        (wrong PIN) — this covers transport
///        faults, card-removed-mid-operation, and unexpected SW1/SW2
///        responses from the card.
/// @since 4.1
[[nodiscard]] inline LocalizedText cardError()
{
    return LocalizedText{"librescrs.error.sign.card_error", "Smart card communication error during signing."};
}

/// @brief Signing failed because the card rejected the supplied PIN.
/// @since 4.1
[[nodiscard]] inline LocalizedText pinVerificationFailed()
{
    return LocalizedText{"librescrs.error.sign.pin_verification_failed", "The PIN entered for signing is incorrect."};
}

/// @brief Signing failed because the request was malformed or rejected
///        by request validation (e.g. invalid output path, missing
///        required fields, unsupported signature level for the input).
/// @since 4.1
[[nodiscard]] inline LocalizedText invalidRequest()
{
    return LocalizedText{"librescrs.error.sign.invalid_request", "The signing request is invalid."};
}

/// @brief Signing failed because the document to be signed is invalid or
///        unreadable (wrong type, corrupt, unparseable, or empty). The user
///        should check or replace the input file. Distinct from
///        @ref invalidRequest (malformed request parameters) and
///        @ref signingEngineError (unclassified engine fault).
/// @since 5.0
[[nodiscard]] inline LocalizedText invalidDocument()
{
    return LocalizedText{"librescrs.error.sign.invalid_document",
                         "The document to be signed is invalid or unreadable."};
}

/// @brief Signing failed because the inputs violate the configured
///        signing policy (e.g. expired certificate at a level that
///        requires fresh revocation, profile-disallowed algorithm).
/// @since 4.1
[[nodiscard]] inline LocalizedText policyViolation()
{
    return LocalizedText{"librescrs.error.sign.policy_violation",
                         "The signing request does not satisfy the configured policy."};
}

/// @brief Generic "trust store unavailable" message.
[[nodiscard]] inline LocalizedText trustStoreUnavailable()
{
    return LocalizedText{"librescrs.error.sign.trustStore", "The trust store is unavailable."};
}

/// @brief Generic "user cancelled" message — distinct from
///        @ref cancelled, which is the asynchronous-token cancellation
///        used by the NVI wrappers; this one signals an explicit user
///        action (closed PIN dialog, declined consent prompt).
[[nodiscard]] inline LocalizedText userCancelled()
{
    return LocalizedText{"librescrs.error.user.cancelled", "Operation cancelled by the user."};
}

/// @brief Generic "credentials collected" success message used by the
///        @ref LibreSCRS::Auth::CredentialResult::ok factory's mandatory
///        userMessage slot. Hosts typically dismiss the prompt before
///        rendering this — the value carries no UX surface — but every
///        4.0 result type carries a non-empty LocalizedText.
[[nodiscard]] inline LocalizedText credentialsCollected()
{
    return LocalizedText{"librescrs.credentials.ok", "Credentials collected."};
}

/// @brief Generic "pre-read authentication failed" message — BAC/PACE/
///        any pre-card-read security handshake declined the supplied
///        credentials.
[[nodiscard]] inline LocalizedText preReadAuthFailed()
{
    return LocalizedText{"librescrs.error.preRead.authFailed",
                         "Card authentication failed before reading could begin."};
}

/// @brief Structural: the document exposes no PACE (EF.CardAccess absent or
///        empty). NOT a wrong-credential condition — consumers must not treat
///        it as one (no credential eviction / retry punishment).
/// @since 5.0
[[nodiscard]] inline LocalizedText paceUnsupported()
{
    return LocalizedText{"librescrs.error.preRead.paceUnsupported", "This document does not support PACE"};
}

/// @brief Structural / security: BAC established but the SM-verified
///        EF.CardAccess showed PACE, so activation was aborted (a detected
///        downgrade). NOT a wrong-credential condition — carried on a non-auth
///        failure so flows never evict or punish a credential for an attack
///        signal.
/// @since 5.0
[[nodiscard]] inline LocalizedText paceDowngradeDetected()
{
    return LocalizedText{"librescrs.error.preRead.paceDowngradeDetected",
                         "Secure-channel downgrade detected; the read was aborted"};
}

/// @brief Generic "DER certificate could not be parsed" message used by
///        @ref Certificate::ParsedCertificate::fromDer when the input
///        is structurally invalid (truncated TLV, unsupported sig algo,
///        bad date / name / public-key blob, etc.). Specific cause flows
///        through @ref ParsedCertificate::ParseError::diagnosticDetail.
/// @since 4.0
[[nodiscard]] inline LocalizedText derInvalid()
{
    return LocalizedText{"librescrs.error.cert.derInvalid", "Certificate data could not be parsed."};
}

/// @brief Generic "public key could not be read" message used by the
///        @ref Plugin::CanonicalPublicKey factories when the input does not
///        decode as the encoding the factory names (truncated or trailing
///        bytes, a point that is not on its curve, a wrapper that is not
///        exact). Specific cause flows through
///        @ref Plugin::CanonicalPublicKey::Error::diagnosticDetail.
/// @since 5.0
[[nodiscard]] inline LocalizedText publicKeyMalformed()
{
    return LocalizedText{"librescrs.error.key.malformed", "The public key could not be read."};
}

/// @brief Generic "public-key algorithm not supported" message used by the
///        @ref Plugin::CanonicalPublicKey factories when the input decodes
///        but its algorithm, or the named curve of an EC key, has no
///        canonical form here. Specific cause flows through
///        @ref Plugin::CanonicalPublicKey::Error::diagnosticDetail.
/// @since 5.0
[[nodiscard]] inline LocalizedText publicKeyUnsupported()
{
    return LocalizedText{"librescrs.error.key.unsupportedAlgorithm",
                         "The algorithm of the public key is not supported."};
}

/// @brief Generic "trust-store configuration rejected" message used by
///        @ref Trust::TrustStoreService::create when @ref TrustConfig
///        fails validation (nonexistent cache directory, malformed
///        source URL, conflicting flags). Specific cause flows through
///        @ref TrustStoreService::CreateError::diagnosticDetail.
/// @since 4.0
[[nodiscard]] inline LocalizedText trustConfigInvalid()
{
    return LocalizedText{"librescrs.error.trust.configInvalid", "Trust store configuration is invalid."};
}

/// @brief Generic "trust-store allocation failed" message used by
///        @ref Trust::TrustStoreService::create when the underlying
///        constructor throws @c std::bad_alloc. Mostly hypothetical on
///        production hardware but the contract is noexcept.
/// @since 4.0
[[nodiscard]] inline LocalizedText trustAllocationFailed()
{
    return LocalizedText{"librescrs.error.trust.allocationFailed", "Trust store could not be allocated."};
}

} // namespace LibreSCRS::Auth::ErrorKeys
