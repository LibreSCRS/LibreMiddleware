// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <gtest/gtest.h>

#include "rs_signed_object.h"
#include "rs_trust_store.h"
#include "synthetic_annex.h"

#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <random>

using namespace LibreSCRS::RsEId::Core;
namespace Fx = LibreSCRS::RsEId::Core::TestData;

namespace {

// Anchors the store holds, read through the verifier's own seam.
int anchorCount(const TrustStore& trust)
{
    return sk_X509_OBJECT_num(X509_STORE_get0_objects(trust.native()));
}

/// Writes `der` into a fresh directory and removes it again on destruction.
class TempAnchorDir
{
public:
    explicit TempAnchorDir(const std::vector<std::uint8_t>& der)
    {
        std::random_device rd;
        path = std::filesystem::temp_directory_path() /
               ("librescrs-anchor-" + std::to_string(rd()) + "-" + std::to_string(rd()));
        std::filesystem::create_directories(path);
        std::ofstream ofs(path / "anchor.cer", std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(der.data()), static_cast<std::streamsize>(der.size()));
    }

    ~TempAnchorDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }

    TempAnchorDir(const TempAnchorDir&) = delete;
    TempAnchorDir& operator=(const TempAnchorDir&) = delete;

    [[nodiscard]] std::string str() const
    {
        return path.string();
    }

private:
    std::filesystem::path path;
};

std::vector<std::uint8_t> someContent()
{
    return std::vector<std::uint8_t>(32, 0x5A);
}

std::vector<std::uint8_t> bytesOf(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

} // namespace

// Both ways of adding an anchor judge alike: the chain builds although the signer's
// validity has ended, and the signer is simply not ours.
TEST(RsTrustStore, ByteWiseAnchorIgnoresValidityWindow)
{
    const auto fixture = Fx::makeSignedObject(someContent(), /*expiredSigner=*/true);
    ASSERT_FALSE(fixture.signerCertDer.empty());

    TrustStore trust;
    trust.addCertificate(fixture.signerCertDer);
    ASSERT_EQ(anchorCount(trust), 1);

    const auto report = verifySignedObject(fixture.cms, std::span<const SlotInput>{}, trust);
    EXPECT_EQ(report.signer, VerificationResult::Unknown);
}

TEST(RsTrustStore, FolderAnchorIgnoresValidityWindow)
{
    const auto fixture = Fx::makeSignedObject(someContent(), /*expiredSigner=*/true);
    const TempAnchorDir dir(fixture.signerCertDer);

    TrustStore trust;
    trust.loadFromFolder(dir.str());
    ASSERT_EQ(anchorCount(trust), 1);

    const auto report = verifySignedObject(fixture.cms, std::span<const SlotInput>{}, trust);
    EXPECT_EQ(report.signer, VerificationResult::Unknown);
}

// Every signer of card data the bundle ships is accepted with the bundle alone,
// whatever today's date: cards they signed stay in use for years after them.
TEST(RsTrustStore, EveryBundledDocumentSignerIsAccepted)
{
    const std::filesystem::path bundle = BUNDLED_CERTIFICATES_DIR;
    TrustStore trust;
    std::vector<std::filesystem::path> signers;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(bundle)) {
        if (entry.path().extension() != ".cer")
            continue;
        trust.addCertificate(bytesOf(entry.path()));
        if (entry.path().parent_path().filename() == "rs-mup-format")
            signers.push_back(entry.path());
    }
    ASSERT_EQ(signers.size(), 4U);
    for (const auto& path : signers) {
        SCOPED_TRACE(path.filename().string());
        const auto der = bytesOf(path);
        const std::uint8_t* p = der.data();
        const std::unique_ptr<X509, decltype(&X509_free)> cert(d2i_X509(nullptr, &p, static_cast<long>(der.size())),
                                                               &X509_free);
        ASSERT_NE(cert, nullptr);
        EXPECT_EQ(verifySignerTrust(trust, cert.get()), VerificationResult::Valid);
    }
}

TEST(RsTrustStore, MissingFolderIsNotAnError)
{
    TrustStore trust;
    trust.loadFromFolder("/nonexistent/librescrs/anchors");
    EXPECT_EQ(anchorCount(trust), 0);
}

TEST(RsTrustStore, EmptyCertificateIsIgnored)
{
    TrustStore trust;
    trust.addCertificate({});
    EXPECT_EQ(anchorCount(trust), 0);
}
