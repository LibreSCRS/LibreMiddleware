// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// Every format the engine writes, at every baseline level, with an RSA and an
// EC key, through the service a host calls and judged by an independent ETSI
// validator. The signer's certificate comes from an authority named in a signed
// Trusted List; the list, the revocation evidence and the time-stamps are all
// served on the loopback.

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "dss_oracle/dss_validation_client.h"
#include "indirect_form.h"
#include "listed_service.h"
#include "pdf_revisions.h"
#include "signing_test_support.h"
#include "test_authority.h"

#include <cstdio>
#include <functional>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using namespace libresign;
using namespace libresign::test;
using ::testing::HasSubstr;
using ::testing::IsEmpty;

namespace {

struct Level
{
    SignatureLevel level;
    const char* suffix;
};

constexpr Level kLevels[] = {
    {SignatureLevel::B_B, "_BASELINE_B"},
    {SignatureLevel::B_T, "_BASELINE_T"},
    {SignatureLevel::B_LT, "_BASELINE_LT"},
    {SignatureLevel::B_LTA, "_BASELINE_LTA"},
};

std::string joined(const std::vector<std::string>& texts)
{
    std::string out;
    for (const auto& text : texts)
        out += (out.empty() ? "" : "; ") + text;
    return out;
}

/// One line per signature, for the record: what the validator said, not that
/// the test passed.
void printVerdict(const std::string& what, const ValidationResult& verdict)
{
    for (const auto& s : verdict.signatures) {
        std::string stamps;
        for (const auto& t : s.timestamps)
            stamps += (stamps.empty() ? "" : ", ") + t.indication + (t.subIndication.empty() ? "" : "/") +
                      t.subIndication +
                      (t.errors.empty() && t.warnings.empty()
                           ? ""
                           : " (" + joined(t.errors) + (t.errors.empty() ? "" : "; ") + joined(t.warnings) + ")");
        std::printf("[verdict] | %s | %s | %s | %s | %s | %s | %s |\n", what.c_str(), s.level.c_str(),
                    s.indication.c_str(), s.subIndication.c_str(), joined(s.errors).c_str(), joined(s.warnings).c_str(),
                    stamps.c_str());
    }
    std::fflush(stdout);
}

} // namespace

class SigningMatrix : public ::testing::Test
{
protected:
    void SetUp() override
    {
        if (!SigningTestEnvironment::available()) {
            ASSERT_FALSE(dssOracleIsMandatory())
                << "LIBRESCRS_REQUIRE_DSS_ORACLE=1 but the ETSI validator is unavailable";
            GTEST_SKIP() << "ETSI validator unavailable";
        }
        ASSERT_TRUE(service.loaded) << "the test Trusted Lists did not load";
        ASSERT_TRUE(SigningTestEnvironment::trustOnly({MockTsaServer::trustAnchor()}));
    }

    static ValidationResult judge(const Shape& shape, const SigningResult& result, int timeoutSeconds = 60)
    {
        return SigningTestEnvironment::validator()->validate(
            result.signedDocument, shape.oracleFormat,
            shape.packaging == SignaturePackaging::Detached ? "DETACHED" : "ENVELOPED", documentFor(shape),
            timeoutSeconds, fileNameFor(shape));
    }

    /// What holds for every document: as many signatures as were made, each at
    /// exactly the level asked for, and a long-term one stands on what the
    /// document carries.
    static void expectSound(const Shape& shape, const Level& level, const ValidationResult& verdict,
                            std::size_t signatures = 1)
    {
        ASSERT_THAT(verdict.error, IsEmpty());
        ASSERT_EQ(verdict.signatures.size(), signatures);
        for (const auto& signature : verdict.signatures)
            expectSound(shape, level, signature);
    }

    static void expectSound(const Shape& shape, const Level& level, const ValidationSignatureInfo& signature)
    {
        EXPECT_EQ(signature.level, std::string(shape.levelPrefix) + level.suffix);
        EXPECT_THAT(signature.warnings, IsEmpty());
        const std::size_t stamps =
            level.level == SignatureLevel::B_B ? 0 : (level.level == SignatureLevel::B_LTA ? 2 : 1);
        EXPECT_EQ(signature.timestamps.size(), stamps);
        if (level.level >= SignatureLevel::B_LT) {
            EXPECT_EQ(signature.indication, "TOTAL_PASSED") << signature.subIndication;
            for (const auto& stamp : signature.timestamps)
                EXPECT_EQ(stamp.indication, "PASSED") << stamp.subIndication << " " << joined(stamp.errors);
        } else {
            // Below B-LT a signature carries no revocation evidence, for the
            // signer or the time-stamp, and the validator looks none up.
            EXPECT_EQ(signature.indication, "INDETERMINATE");
            EXPECT_EQ(signature.subIndication, "CERTIFICATE_CHAIN_GENERAL_FAILURE");
            for (const auto& stamp : signature.timestamps)
                EXPECT_EQ(stamp.subIndication, "CERTIFICATE_CHAIN_GENERAL_FAILURE") << joined(stamp.errors);
        }
    }

    ListedService service;
};

class SigningMatrixCase : public SigningMatrix,
                          public ::testing::WithParamInterface<std::tuple<Shape, TestAuthority::KeyType>>
{};

TEST_P(SigningMatrixCase, IsJudgedAtEveryLevel)
{
    const auto& [shape, keyType] = GetParam();
    const std::string keyName = keyType == TestAuthority::KeyType::Rsa ? "RSA" : "EC";
    TestAuthority authority({.key = keyType});
    for (const auto& level : kLevels) {
        SCOPED_TRACE(std::string(shape.name) + level.suffix + " " + keyName);
        const auto result = service.sign(shape, level.level, authority);
        ASSERT_TRUE(result.success) << result.errorMessage;
        const auto verdict = judge(shape, result);
        printVerdict(std::string(shape.name) + " | " + (level.suffix + 10) + " | " + keyName, verdict);
        expectSound(shape, level, verdict);
    }
}

class LargeCrl : public SigningMatrix, public ::testing::WithParamInterface<Shape>
{};

// A national CRL runs to 30 MB, and without an OCSP answer it is all the
// evidence there is.
TEST_P(LargeCrl, IsCarriedAndJudged)
{
    const auto& shape = GetParam();
    TestAuthority authority({.ocspStatus = std::nullopt, .tsaOcspStatus = std::nullopt, .crlBytes = 30U * 1024 * 1024});
    for (const auto& level : {kLevels[2], kLevels[3]}) {
        SCOPED_TRACE(std::string(shape.name) + level.suffix);
        const auto result = service.sign(shape, level.level, authority);
        ASSERT_TRUE(result.success) << result.errorMessage;
        EXPECT_GT(result.signedDocument.size(),
                  shape.format == SignatureFormat::AsicE ? 0U : authority.revocationList().size());
        std::printf("[size] %s%s: %zu bytes, CRL %zu\n", shape.name, level.suffix, result.signedDocument.size(),
                    authority.revocationList().size());
        const auto verdict = judge(shape, result, 240);
        printVerdict(std::string(shape.name) + " 30 MB CRL | " + (level.suffix + 10) + " | EC", verdict);
        expectSound(shape, level, verdict);
    }
}

// One packaging a format: the evidence is written the same way in both.
INSTANTIATE_TEST_SUITE_P(All, LargeCrl,
                         ::testing::Values(kPades, kCadesDetached, kXadesDetached, kJadesDetached, kAsicE), shapeName);

class SecondSignature : public SigningMatrix
{
protected:
    /// Sign @p shape twice at B-LT and have both signatures judged.
    void signTwice(const Shape& shape, const TestAuthority::Options& options, const std::string& what)
    {
        TestAuthority authority(options);
        const auto& level = kLevels[2];
        const auto first = service.sign(shape, level.level, authority);
        ASSERT_TRUE(first.success) << first.errorMessage;
        const auto second = service.sign(shape, level.level, authority, first.signedDocument);
        ASSERT_TRUE(second.success) << second.errorMessage;
        const auto verdict = judge(shape, second, 240);
        printVerdict(what + " | LT | EC", verdict);
        expectSound(shape, level, verdict, 2);
    }
};

TEST_F(SecondSignature, OnAPdfLeavesBothLongTerm)
{
    signTwice(kPades, {}, "Pades twice");
}

// A page and the catalog were changed by a program that writes object streams.
TEST_F(SigningMatrix, APdfRevisedWithObjectStreamsIsLongTerm)
{
    TestAuthority authority({});
    const PdfRevisions::Objects changed{{1, "<< /Type /Catalog /Pages 2 0 R /Lang (sr) >>"},
                                        {3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 300] >>"}};
    const std::pair<const char*, std::vector<std::uint8_t>> documents[] = {
        {"object stream", PdfRevisions().withTable(onePageObjects()).withStream(changed).bytes()},
        {"hybrid", PdfRevisions().withTable(onePageObjects()).withTable({}, {}, changed).bytes()},
        {"page of generation 1",
         PdfRevisions()
             .withTable(onePageObjects())
             .withTable({}, {3})
             .withTable({{2, "<< /Type /Pages /Kids [3 1 R] /Count 1 >>"}, {3, changed.at(3)}}, {}, {}, {{3, 1}})
             .bytes()},
    };
    for (const auto& [name, document] : documents) {
        for (const auto& level : {kLevels[2], kLevels[3]}) {
            SCOPED_TRACE(std::string(name) + level.suffix);
            const auto result = service.sign(kPades, level.level, authority, document);
            ASSERT_TRUE(result.success) << result.errorMessage;
            const auto verdict = judge(kPades, result);
            printVerdict(std::string("Pades revised, ") + name + " | " + (level.suffix + 10) + " | EC", verdict);
            expectSound(kPades, level, verdict);
        }
    }
}

// The form with the first signature is an object of its own, as most programs
// write it.
TEST_F(SecondSignature, OnAPdfWithAnIndirectFormLeavesBoth)
{
    TestAuthority authority({});
    for (const auto& indirect : kIndirect) {
        for (const auto& level : {kLevels[2], kLevels[3]}) {
            SCOPED_TRACE(std::string(indirect.name) + level.suffix);
            const auto first = service.sign(kPades, level.level, authority);
            ASSERT_TRUE(first.success) << first.errorMessage;
            const auto second =
                service.sign(kPades, level.level, authority, withIndirectForm(first.signedDocument, indirect));
            ASSERT_TRUE(second.success) << second.errorMessage;
            const auto verdict = judge(kPades, second);
            printVerdict(std::string("Pades twice, indirect ") + indirect.name + " | " + (level.suffix + 10) + " | EC",
                         verdict);
            EXPECT_THAT(verdict.error, IsEmpty());
            EXPECT_EQ(verdict.signatures.size(), 2U);
            for (const auto& signature : verdict.signatures) {
                EXPECT_EQ(signature.level, std::string(kPades.levelPrefix) + level.suffix);
                EXPECT_EQ(signature.indication, "TOTAL_PASSED") << signature.subIndication;
                EXPECT_THAT(signature.warnings, IsEmpty());
                // A document time-stamp covers every signature before it.
                EXPECT_GE(signature.timestamps.size(), level.level == SignatureLevel::B_LTA ? 2U : 1U);
                for (const auto& stamp : signature.timestamps)
                    EXPECT_EQ(stamp.indication, "PASSED") << stamp.subIndication << " " << joined(stamp.errors);
            }
        }
    }
}

TEST_F(SecondSignature, OnAJadesDocumentWithALargeCrlLeavesBothLongTerm)
{
    signTwice(kJadesEnveloped,
              {.ocspStatus = std::nullopt, .tsaOcspStatus = std::nullopt, .crlBytes = 30U * 1024 * 1024},
              "JadesEnveloped twice 30 MB CRL");
}

class LongTermRefusal : public SigningMatrix, public ::testing::WithParamInterface<Shape>
{
protected:
    void expectRefused(TestAuthority& authority, SignFailureKind kind, const std::string& why)
    {
        for (const auto& level : {kLevels[2], kLevels[3]}) {
            SCOPED_TRACE(level.suffix);
            const auto result = service.sign(GetParam(), level.level, authority);
            EXPECT_FALSE(result.success);
            EXPECT_THAT(result.signedDocument, IsEmpty());
            EXPECT_EQ(result.failureKind, kind) << result.errorMessage;
            EXPECT_THAT(result.errorMessage, HasSubstr(why));
        }
    }

    /// The refusal names the time-stamping service, its certificate and the
    /// reason, and there is no signature.
    void expectTimestampRefused(const TestAuthority::Options& options, const std::string& reason)
    {
        TestAuthority authority(options);
        expectRefused(authority, SignFailureKind::TsaRevocationFetchFailed,
                      "the time-stamping service, not for the signer: 'CN=LibreSCRS Mock Time-Stamp Authority' " +
                          reason);
        // The levels that promise no evidence are made as before.
        for (const auto& level : {kLevels[0], kLevels[1]})
            EXPECT_TRUE(service.sign(GetParam(), level.level, authority).success) << level.suffix;
    }

    static constexpr const char* kNotCovered = "requires verified revocation evidence for every chain certificate";
};

// Refused on the first answer: the CRL, which may be older, is not asked.
TEST_P(LongTermRefusal, WhenTheResponderCallsTheCertificateRevoked)
{
    TestAuthority authority({.ocspStatus = V_OCSP_CERTSTATUS_REVOKED});
    expectRefused(authority, SignFailureKind::RevocationFetchFailed, kNotCovered);
    EXPECT_EQ(authority.ocspRequests(), 2);
    EXPECT_EQ(authority.crlRequests(), 0);
}

TEST_P(LongTermRefusal, WhenTheCrlListsTheCertificate)
{
    TestAuthority authority({.ocspStatus = std::nullopt, .crlRevokes = true});
    expectRefused(authority, SignFailureKind::RevocationFetchFailed, kNotCovered);
    EXPECT_EQ(authority.crlRequests(), 2);
}

TEST_P(LongTermRefusal, WhenNeitherTheResponderNorTheCrlAnswers)
{
    TestAuthority authority({.ocspStatus = std::nullopt, .crlAnswers = false});
    expectRefused(authority, SignFailureKind::RevocationFetchFailed, kNotCovered);
    EXPECT_EQ(authority.ocspRequests(), 2);
    EXPECT_EQ(authority.crlRequests(), 2);
}

TEST_P(LongTermRefusal, WhenNoListNamesTheIssuer)
{
    TestAuthority authority({.listed = false});
    expectRefused(authority, SignFailureKind::CertificateChainIncomplete, "issuing CA was not found");
    EXPECT_EQ(authority.ocspRequests() + authority.crlRequests(), 0);
}

TEST_P(LongTermRefusal, WhenNothingIsKnownOfTheTimestampingCertificate)
{
    expectTimestampRefused({.tsaOcspStatus = std::nullopt, .crlAnswers = false}, "(none could be obtained)");
}

TEST_P(LongTermRefusal, WhenTheResponderCallsTheTimestampingCertificateRevoked)
{
    expectTimestampRefused({.tsaOcspStatus = V_OCSP_CERTSTATUS_REVOKED}, "(it is revoked)");
}

// The CRL that clears the signer lists the time-stamping certificate.
TEST_P(LongTermRefusal, WhenTheSharedCrlListsTheTimestampingCertificate)
{
    expectTimestampRefused({.ocspStatus = std::nullopt, .tsaOcspStatus = std::nullopt, .crlRevokesTsa = true},
                           "(it is revoked)");
}

// An archive time-stamp from another unit needs evidence for that one.
TEST_P(LongTermRefusal, WhenTheArchiveTimestampHasNoEvidence)
{
    for (const auto& [status, reason] : {std::pair{std::optional<int>{}, "(none could be obtained)"},
                                         std::pair{std::optional(V_OCSP_CERTSTATUS_REVOKED), "(it is revoked)"}}) {
        SCOPED_TRACE(reason);
        TestAuthority authority({.otherArchiveUnit = true, .archiveOcspStatus = status, .crlAnswers = false});
        const auto result = service.sign(GetParam(), SignatureLevel::B_LTA, authority);
        EXPECT_FALSE(result.success);
        EXPECT_THAT(result.signedDocument, IsEmpty());
        EXPECT_EQ(result.failureKind, SignFailureKind::TsaRevocationFetchFailed) << result.errorMessage;
        EXPECT_THAT(result.errorMessage, HasSubstr("the time-stamping service, not for the signer: 'CN=LibreSCRS Mock "
                                                   "Archive Time-Stamp Unit' " +
                                                   std::string(reason)));
    }
}

TEST_P(LongTermRefusal, NotWhenTheArchiveTimestampIsFromAnotherUnit)
{
    const auto& shape = GetParam();
    TestAuthority authority({.otherArchiveUnit = true, .crlAnswers = false});
    const auto result = service.sign(shape, SignatureLevel::B_LTA, authority);
    ASSERT_TRUE(result.success) << result.errorMessage;
    const auto verdict = judge(shape, result);
    printVerdict(std::string(shape.name) + " other archive unit | LTA | EC", verdict);
    ASSERT_THAT(verdict.error, IsEmpty());
    ASSERT_EQ(verdict.signatures.size(), 1U);
    const auto& signature = verdict.signatures[0];
    EXPECT_EQ(signature.level, std::string(shape.levelPrefix) + "_BASELINE_LTA");
    EXPECT_EQ(signature.indication, "TOTAL_PASSED") << signature.subIndication;
    EXPECT_THAT(signature.warnings, IsEmpty());
    // Evidence for the last archive time-stamp is what the next one would add,
    // so the document has none for that unit and the validator looks none up.
    ASSERT_EQ(signature.timestamps.size(), 2U);
    EXPECT_EQ(signature.timestamps[0].indication, "PASSED");
    EXPECT_EQ(signature.timestamps[1].indication, "INDETERMINATE");
    EXPECT_EQ(signature.timestamps[1].subIndication, "CERTIFICATE_CHAIN_GENERAL_FAILURE");
}

INSTANTIATE_TEST_SUITE_P(All, LongTermRefusal, ::testing::ValuesIn(kShapes), shapeName);

// The validator must be able to say no, or its yes above means nothing.
class SpoiledSignature : public SigningMatrix
{
protected:
    ValidationResult judgeSpoiled(const Shape& shape, const std::function<void(std::string&)>& spoil)
    {
        TestAuthority authority({});
        auto result = service.sign(shape, SignatureLevel::B_LT, authority);
        EXPECT_TRUE(result.success) << result.errorMessage;
        std::string document(result.signedDocument.begin(), result.signedDocument.end());
        spoil(document);
        result.signedDocument.assign(document.begin(), document.end());
        auto verdict = judge(shape, result);
        printVerdict(std::string(shape.name) + " spoiled | LT | EC", verdict);
        return verdict;
    }

    static void replaceAll(std::string& text, const std::string& what, const std::string& with)
    {
        ASSERT_NE(text.find(what), std::string::npos);
        for (auto at = text.find(what); at != std::string::npos; at = text.find(what, at + with.size()))
            text.replace(at, what.size(), with);
    }
};

TEST_F(SpoiledSignature, AnAlteredDocumentFails)
{
    const auto verdict = judgeSpoiled(kPades, [](std::string& pdf) { replaceAll(pdf, "/Count 1", "/Count 2"); });
    ASSERT_EQ(verdict.signatures.size(), 1U);
    EXPECT_EQ(verdict.signatures[0].indication, "TOTAL_FAILED");
}

TEST_F(SpoiledSignature, OneWithoutItsEvidenceIsNotLongTerm)
{
    const auto verdict = judgeSpoiled(kPades, [](std::string& pdf) { replaceAll(pdf, "/OCSP", "/Gone"); });
    ASSERT_EQ(verdict.signatures.size(), 1U);
    EXPECT_EQ(verdict.signatures[0].level, "PAdES_BASELINE_T");
    EXPECT_EQ(verdict.signatures[0].indication, "INDETERMINATE");
}

TEST_F(SpoiledSignature, OneFromAnUntrustedAuthorityDoesNotPass)
{
    ASSERT_TRUE(SigningTestEnvironment::trustOnly({}));
    const auto verdict = judgeSpoiled(kPades, [](std::string&) {});
    ASSERT_EQ(verdict.signatures.size(), 1U);
    EXPECT_EQ(verdict.signatures[0].indication, "INDETERMINATE");
    EXPECT_EQ(verdict.signatures[0].subIndication, "NO_CERTIFICATE_CHAIN_FOUND");
}

INSTANTIATE_TEST_SUITE_P(All, SigningMatrixCase,
                         ::testing::Combine(::testing::ValuesIn(kShapes),
                                            ::testing::Values(TestAuthority::KeyType::Rsa, TestAuthority::KeyType::Ec)),
                         [](const ::testing::TestParamInfo<SigningMatrixCase::ParamType>& info) {
                             return std::string(std::get<0>(info.param).name) +
                                    (std::get<1>(info.param) == TestAuthority::KeyType::Rsa ? "Rsa" : "Ec");
                         });

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    ::testing::AddGlobalTestEnvironment(new SigningTestEnvironment);
    return RUN_ALL_TESTS();
}
