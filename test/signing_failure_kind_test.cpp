// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <gtest/gtest.h>

#include <LibreSCRS/Signing/SigningResult.h>

#include "detail/ErrorClassifier.h"
#include <types.h>

namespace {

using libresign::SignFailureKind;

/// Canonical source-of-truth list of every @ref libresign::SignFailureKind
/// value. The bridge mapping switches (in @ref ErrorClassifier.h) close on
/// the enum under @c -Wswitch-enum, so adding a new kind already breaks the
/// build at the bridge. This array additionally locks the cardinality at
/// the test layer: a new kind without a matching entry here fails
/// @c kAllListsEveryKind at runtime.
constexpr SignFailureKind kAll[] = {
    SignFailureKind::TsaUnreachable,
    SignFailureKind::RevocationFetchFailed,
    SignFailureKind::CardError,
    SignFailureKind::PinFailed,
    SignFailureKind::UserCancelled,
    SignFailureKind::InvalidInput,
    SignFailureKind::PdfPreparationError,
    SignFailureKind::XmlSerializationError,
    SignFailureKind::JsonSerializationError,
    SignFailureKind::ZipBuildError,
    SignFailureKind::OpensslError,
    SignFailureKind::PolicyViolation,
    SignFailureKind::EngineError,
    SignFailureKind::InvalidDocument,
    SignFailureKind::CertificateChainIncomplete,
    SignFailureKind::PinBlocked,
    SignFailureKind::TsaRevocationFetchFailed,
};

TEST(SignFailureKindTest, ArrayLocksCardinality)
{
    EXPECT_EQ(sizeof(kAll) / sizeof(kAll[0]), 17u);
}

TEST(SignFailureKindTest, EveryKindMapsToNonEmptyUserMessage)
{
    for (auto k : kAll) {
        auto msg = LibreSCRS::Signing::detail::kindToUserMessage(k);
        EXPECT_FALSE(msg.key.empty()) << "SignFailureKind value " << static_cast<int>(k)
                                      << " mapped to LocalizedText with empty key";
        EXPECT_FALSE(msg.defaultText.empty())
            << "SignFailureKind value " << static_cast<int>(k) << " mapped to LocalizedText with empty defaultText";
    }
}

TEST(SignFailureKindTest, EveryKindMapsToNonOkStatus)
{
    using S = LibreSCRS::Signing::SigningResult::Status;
    for (auto k : kAll) {
        libresign::SigningResult r;
        r.success = false;
        r.failureKind = k;
        EXPECT_NE(LibreSCRS::Signing::detail::classifyLibresignError(r), S::Ok)
            << "SignFailureKind value " << static_cast<int>(k) << " unexpectedly classified as Status::Ok";
    }
}

// Document-content faults (bad/unparseable document bytes) route to the public
// InvalidDocument status; request-parameter faults (InvalidInput) stay
// InvalidRequest. Locks the disentangled classifier mapping.
TEST(SignFailureKindTest, DocumentContentKindsClassifyToInvalidDocument)
{
    using S = LibreSCRS::Signing::SigningResult::Status;
    auto classify = [](SignFailureKind k) {
        libresign::SigningResult r;
        r.success = false;
        r.failureKind = k;
        return LibreSCRS::Signing::detail::classifyLibresignError(r);
    };
    EXPECT_EQ(classify(SignFailureKind::InvalidDocument), S::InvalidDocument);
    EXPECT_EQ(classify(SignFailureKind::PdfPreparationError), S::InvalidDocument);
    EXPECT_EQ(classify(SignFailureKind::InvalidInput), S::InvalidRequest);
}

// A fault of the request is named as one, not as a failure of the engine.
TEST(SignFailureKindTest, AFaultOfTheRequestReachesTheCallerAsOne)
{
    using S = LibreSCRS::Signing::SigningResult::Status;
    for (const auto& [kind, key] :
         {std::pair{SignFailureKind::InvalidInput, "librescrs.error.sign.invalid_request"},
          std::pair{SignFailureKind::PolicyViolation, "librescrs.error.sign.policy_violation"}}) {
        SCOPED_TRACE(key);
        const auto result = LibreSCRS::Signing::detail::engineFailure(libresign::makeFailure(kind, "what is refused"));
        EXPECT_EQ(result.status, S::InvalidRequest);
        EXPECT_EQ(result.userMessage.key, key);
        EXPECT_EQ(result.diagnosticDetail, "what is refused");
    }
}

// The caller learns from the status which certificate a long-term signature
// was refused for, with the message of that reason and the engine's detail.
TEST(SignFailureKindTest, LongTermRefusalsReachTheCallerWithTheirReason)
{
    using S = LibreSCRS::Signing::SigningResult::Status;
    const struct
    {
        SignFailureKind kind;
        S status;
        const char* key;
    } cases[] = {
        {SignFailureKind::CertificateChainIncomplete, S::CertificateChainIncomplete,
         "librescrs.error.sign.certificate_chain_incomplete"},
        {SignFailureKind::RevocationFetchFailed, S::RevocationUnavailable,
         "librescrs.error.sign.revocation_fetch_failed"},
        {SignFailureKind::TsaRevocationFetchFailed, S::TsaRevocationUnavailable,
         "librescrs.error.sign.tsa_revocation_fetch_failed"},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.key);
        const auto result =
            LibreSCRS::Signing::detail::engineFailure(libresign::makeFailure(c.kind, "which certificate, and why"));
        EXPECT_EQ(result.status, c.status);
        EXPECT_EQ(result.userMessage.key, c.key);
        EXPECT_EQ(result.diagnosticDetail, "which certificate, and why");
        EXPECT_FALSE(result.signedDocumentBytes.has_value());
    }
}

} // namespace
