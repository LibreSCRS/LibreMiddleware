// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// Unit tests for native-backend internal utilities that the wider public
// API does not exercise directly: the derEncodeLength implementation
// (four octets at most), sha256Base64, and spot-checks on base64
// primitives. These test the internal headers
// (lib/libresign/src/native/) via relative include because they are not
// part of the public LibreSign include surface.

#include "../lib/libresign/src/native/der_utils.h"
#include "../lib/libresign/src/native/native_utils.h"
#include "../lib/libresign/src/native/revocation_client.h"

#include <miniz.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::Internal::Crypto::X509Ptr;

using libresign::derEncodeLength;
using libresign::native_utils::base64Decode;
using libresign::native_utils::base64Encode;
using libresign::native_utils::buildOrderedChain;
using libresign::native_utils::revocationFailClosed;
using libresign::native_utils::sha256;
using libresign::native_utils::sha256Base64;

// ---------------------------------------------------------------------------
// buildOrderedChain — completes the card's signer chain up to a Trusted-List
// CA so a long-term signature can embed the full path. Cards typically carry
// only the leaf; the issuing CA comes from the TL candidate set.
// ---------------------------------------------------------------------------

namespace {
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::Internal::Crypto::X509Ptr;

EvpPkeyPtr makeEcKey()
{
    return EvpPkeyPtr(EVP_EC_gen("P-256"));
}

// Build a v3 cert CN=subjectCn issued by CN=issuerCn, public key @p subjectKey,
// signed with @p issuerKey (pass the subject's own key + subjectCn==issuerCn for
// a self-signed CA). Returns canonical DER.
std::vector<uint8_t> makeCertDer(const std::string& subjectCn, const std::string& issuerCn, EVP_PKEY* subjectKey,
                                 EVP_PKEY* issuerKey)
{
    X509Ptr x(X509_new());
    X509_set_version(x.get(), 2); // X.509 v3
    ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 60L * 60 * 24 * 365);
    X509_set_pubkey(x.get(), subjectKey);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(x.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(subjectCn.c_str()), -1, -1, 0);
    X509_NAME_add_entry_by_txt(X509_get_issuer_name(x.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(issuerCn.c_str()), -1, -1, 0);
    X509_sign(x.get(), issuerKey, EVP_sha256());

    int len = i2d_X509(x.get(), nullptr);
    std::vector<uint8_t> der(static_cast<size_t>(len));
    unsigned char* p = der.data();
    i2d_X509(x.get(), &p);
    return der;
}
} // namespace

TEST(BuildOrderedChain, CompletesLeafWithCandidateIssuer)
{
    auto caKey = makeEcKey();
    auto leafKey = makeEcKey();
    ASSERT_TRUE(caKey && leafKey);
    auto caDer = makeCertDer("Test CA", "Test CA", caKey.get(), caKey.get());  // self-signed CA
    auto leafDer = makeCertDer("Leaf", "Test CA", leafKey.get(), caKey.get()); // issued by CA

    auto chain = buildOrderedChain({leafDer}, {caDer});

    ASSERT_EQ(chain.size(), 2u);
    EXPECT_EQ(chain[0], leafDer);
    EXPECT_EQ(chain[1], caDer);
}

TEST(BuildOrderedChain, ReturnsEmptyWhenIssuerNotAmongCandidates)
{
    auto caKey = makeEcKey();
    auto leafKey = makeEcKey();
    auto otherKey = makeEcKey();
    ASSERT_TRUE(caKey && leafKey && otherKey);
    auto leafDer = makeCertDer("Leaf", "Test CA", leafKey.get(), caKey.get());
    auto unrelatedDer = makeCertDer("Other CA", "Other CA", otherKey.get(), otherKey.get());

    auto chain = buildOrderedChain({leafDer}, {unrelatedDer});

    EXPECT_TRUE(chain.empty());
}

// A subject-DN match alone is not enough: a candidate whose name matches the
// leaf's issuer but whose key did NOT sign the leaf must be rejected.
TEST(BuildOrderedChain, RejectsNameCollisionThatDidNotSignTheLeaf)
{
    auto realCaKey = makeEcKey();
    auto impostorKey = makeEcKey();
    auto leafKey = makeEcKey();
    ASSERT_TRUE(realCaKey && impostorKey && leafKey);
    auto leafDer = makeCertDer("Leaf", "Test CA", leafKey.get(), realCaKey.get());
    // Same subject DN ("Test CA") but a different key — never signed the leaf.
    auto impostorDer = makeCertDer("Test CA", "Test CA", impostorKey.get(), impostorKey.get());

    auto chain = buildOrderedChain({leafDer}, {impostorDer});

    EXPECT_TRUE(chain.empty());
}

// HW/integration: when LIBRESCRS_HW_LEAF_DER + LIBRESCRS_HW_CA_DER point at
// real DER files (a card's signer leaf and a Trusted-List CA), confirm
// buildOrderedChain completes the leaf-only card chain up to that CA. Skips
// when unset — exercises the real card + TL data path without a fixture.
TEST(BuildOrderedChain, HwCompletesRealCardLeafToTrustedListCa)
{
    const char* leafEnv = std::getenv("LIBRESCRS_HW_LEAF_DER");
    const char* caEnv = std::getenv("LIBRESCRS_HW_CA_DER");
    if (!leafEnv || !caEnv)
        GTEST_SKIP() << "set LIBRESCRS_HW_LEAF_DER + LIBRESCRS_HW_CA_DER to real DER files";

    auto readFile = [](const char* p) {
        std::ifstream f(p, std::ios::binary);
        return std::vector<uint8_t>(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    };
    auto leaf = readFile(leafEnv);
    auto ca = readFile(caEnv);
    ASSERT_FALSE(leaf.empty());
    ASSERT_FALSE(ca.empty());

    auto chain = buildOrderedChain({leaf}, {ca});

    ASSERT_EQ(chain.size(), 2u);
    EXPECT_EQ(chain[0], leaf);
    EXPECT_EQ(chain[1], ca);
}

TEST(BuildOrderedChain, WalksTokenIntermediateToCandidateRoot)
{
    auto rootKey = makeEcKey();
    auto intKey = makeEcKey();
    auto leafKey = makeEcKey();
    ASSERT_TRUE(rootKey && intKey && leafKey);
    auto rootDer = makeCertDer("Root", "Root", rootKey.get(), rootKey.get());
    auto intDer = makeCertDer("Int", "Root", intKey.get(), rootKey.get());
    auto leafDer = makeCertDer("Leaf", "Int", leafKey.get(), intKey.get());

    // Card carries leaf + intermediate; the root is the only TL candidate.
    auto chain = buildOrderedChain({leafDer, intDer}, {rootDer});

    ASSERT_EQ(chain.size(), 3u);
    EXPECT_EQ(chain[0], leafDer);
    EXPECT_EQ(chain[1], intDer);
    EXPECT_EQ(chain[2], rootDer);
}

// A self-signed root supplied only as token path-material (NOT a Trusted-List
// candidate) must NOT terminate the chain successfully — that would bypass the
// TL-anchor gate and let any self-signed root complete a long-term chain.
TEST(BuildOrderedChain, RejectsSelfSignedRootThatIsNotATrustedListAnchor)
{
    auto rootKey = makeEcKey();
    auto leafKey = makeEcKey();
    ASSERT_TRUE(rootKey && leafKey);
    auto rootDer = makeCertDer("Rogue Root", "Rogue Root", rootKey.get(), rootKey.get()); // self-signed
    auto leafDer = makeCertDer("Leaf", "Rogue Root", leafKey.get(), rootKey.get());       // issued by root

    // Card carries leaf + its self-signed root, but the candidate set is empty
    // (no TL configured this root). Must fail closed.
    auto chain = buildOrderedChain({leafDer, rootDer}, {});
    EXPECT_TRUE(chain.empty());

    // Same, but with an unrelated candidate present — still fail closed.
    auto otherKey = makeEcKey();
    ASSERT_TRUE(otherKey);
    auto unrelatedDer = makeCertDer("Other CA", "Other CA", otherKey.get(), otherKey.get());
    auto chain2 = buildOrderedChain({leafDer, rootDer}, {unrelatedDer});
    EXPECT_TRUE(chain2.empty());
}

// When both a token-supplied intermediate and a Trusted-List anchor satisfy the
// leaf's issuer (same subject DN + same signing key — a cross-issued CA), the
// TL anchor must win and the walk must complete via it, regardless of the
// intermediate's position in the token chain.
TEST(BuildOrderedChain, PrefersTrustedListAnchorOverTokenPathMaterial)
{
    auto caKey = makeEcKey();
    auto leafKey = makeEcKey();
    ASSERT_TRUE(caKey && leafKey);
    // The CA cert appears twice with identical subject DN and key: once as a
    // self-signed anchor (the TL candidate) and once as a token-supplied copy.
    auto anchorDer = makeCertDer("Shared CA", "Shared CA", caKey.get(), caKey.get());
    auto tokenCaDer = makeCertDer("Shared CA", "Shared CA", caKey.get(), caKey.get());
    auto leafDer = makeCertDer("Leaf", "Shared CA", leafKey.get(), caKey.get());

    // Token carries leaf + a copy of the CA; the anchor is the TL candidate.
    auto chain = buildOrderedChain({leafDer, tokenCaDer}, {anchorDer});

    ASSERT_EQ(chain.size(), 2u);
    EXPECT_EQ(chain[0], leafDer);
    // Must terminate via the TL anchor, not the token-supplied copy.
    EXPECT_EQ(chain[1], anchorDer);
}

// ---------------------------------------------------------------------------
// revocationFailClosed — the pure B-LT/B-LTA revocation-completeness gate that
// the format modules apply right after collectRevocationData. A non-empty
// RevocationData::certsWithoutRevocation must produce a RevocationFetchFailed
// failure; a fully-covered chain must produce nothing (the module proceeds).
// ---------------------------------------------------------------------------
// orderOnTokenChain — the on-token fallback ordering: from the signer at
// element 0, append only certs that VERIFY as issuers; unrelated same-holder
// siblings (the multi-cert-card hazard) can never enter, so no downstream
// consumer ever verifies revocation evidence against a sibling's key.
// ---------------------------------------------------------------------------

TEST(OrderOnTokenChain, DropsUnrelatedSiblingCert)
{
    auto signerKey = makeEcKey();
    auto siblingKey = makeEcKey();
    auto caKey = makeEcKey();
    // The signer and an encipherment sibling of the same holder, both issued
    // by an off-token CA — the sibling is NOT the signer's issuer.
    auto signerDer = makeCertDer("Holder Sign", "Off Token CA", signerKey.get(), caKey.get());
    auto siblingDer = makeCertDer("Holder Enc", "Off Token CA", siblingKey.get(), caKey.get());

    auto chain = libresign::native_utils::orderOnTokenChain({signerDer, siblingDer});

    ASSERT_EQ(chain.size(), 1u) << "a sibling must never ride along as a pseudo-issuer";
    EXPECT_EQ(chain[0], signerDer);
}

TEST(OrderOnTokenChain, OrdersLeafIntermediateRoot)
{
    auto rootKey = makeEcKey();
    auto intKey = makeEcKey();
    auto leafKey = makeEcKey();
    auto rootDer = makeCertDer("Root CA", "Root CA", rootKey.get(), rootKey.get());
    auto intDer = makeCertDer("Intermediate CA", "Root CA", intKey.get(), rootKey.get());
    auto leafDer = makeCertDer("Leaf", "Intermediate CA", leafKey.get(), intKey.get());

    // Deliberately scrambled path material after the signer.
    auto chain = libresign::native_utils::orderOnTokenChain({leafDer, rootDer, intDer});

    ASSERT_EQ(chain.size(), 3u);
    EXPECT_EQ(chain[0], leafDer);
    EXPECT_EQ(chain[1], intDer);
    EXPECT_EQ(chain[2], rootDer);
}

TEST(OrderOnTokenChain, RejectsNameCollidingImpostorIssuer)
{
    auto caKey = makeEcKey();
    auto impostorKey = makeEcKey();
    auto leafKey = makeEcKey();
    // The impostor carries the issuing CA's NAME but a different key — a
    // subject-DN match alone would accept it; the signature check must not.
    auto leafDer = makeCertDer("Leaf", "Real CA", leafKey.get(), caKey.get());
    auto impostorDer = makeCertDer("Real CA", "Real CA", impostorKey.get(), impostorKey.get());

    auto chain = libresign::native_utils::orderOnTokenChain({leafDer, impostorDer});

    ASSERT_EQ(chain.size(), 1u) << "a name-colliding non-signer must never resolve as the issuer";
}

TEST(OrderOnTokenChain, CrossSignedPairTerminates)
{
    // A signs B and B signs A (neither self-signed): the used-set must
    // terminate the walk instead of looping.
    auto keyA = makeEcKey();
    auto keyB = makeEcKey();
    auto certA = makeCertDer("CA A", "CA B", keyA.get(), keyB.get());
    auto certB = makeCertDer("CA B", "CA A", keyB.get(), keyA.get());

    auto chain = libresign::native_utils::orderOnTokenChain({certA, certB});

    ASSERT_EQ(chain.size(), 2u);
    EXPECT_EQ(chain[0], certA);
    EXPECT_EQ(chain[1], certB);
}

TEST(OrderOnTokenChain, BareSignerAndEmptyInputAreLegalReturns)
{
    auto key = makeEcKey();
    auto leafDer = makeCertDer("Leaf", "Absent CA", key.get(), key.get());

    auto bare = libresign::native_utils::orderOnTokenChain({leafDer});
    ASSERT_EQ(bare.size(), 1u);
    EXPECT_EQ(bare[0], leafDer);

    EXPECT_TRUE(libresign::native_utils::orderOnTokenChain({}).empty());
}

// ---------------------------------------------------------------------------

TEST(RevocationFailClosed, NulloptWhenEveryChainCertIsCovered)
{
    libresign::RevocationData rev; // certsWithoutRevocation is empty
    EXPECT_FALSE(revocationFailClosed(rev).has_value());
}

TEST(RevocationFailClosed, FailsClosedWhenAnyChainCertLacksRevocation)
{
    libresign::RevocationData rev;
    rev.certsWithoutRevocation = {0, 2};

    auto result = revocationFailClosed(rev);

    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->success);
    ASSERT_TRUE(result->failureKind.has_value());
    EXPECT_EQ(*result->failureKind, libresign::SignFailureKind::RevocationFetchFailed);
}

// Which certificate, and whether it is revoked or only nothing was learnt of
// it. By its place: the signer's subject is a person's name.
TEST(RevocationFailClosed, SaysWhichCertificateAndWhy)
{
    libresign::RevocationData rev;
    rev.certsWithoutRevocation = {0, 2};
    rev.revokedCerts = {0};

    const auto result = revocationFailClosed(rev);

    ASSERT_TRUE(result.has_value());
    EXPECT_NE(result->errorMessage.find("the signing certificate (it is revoked), "
                                        "certificate 2 above it (none could be obtained)"),
              std::string::npos)
        << result->errorMessage;
}

TEST(RevocationFailClosed, UnverifiableTailFailsClosedAsChainIncomplete)
{
    libresign::RevocationData rev;
    rev.unverifiableTail = true;

    auto result = revocationFailClosed(rev);

    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->success);
    ASSERT_TRUE(result->failureKind.has_value());
    EXPECT_EQ(*result->failureKind, libresign::SignFailureKind::CertificateChainIncomplete)
        << "an unprovable tail is a chain problem, not a fetch problem";
}

TEST(RevocationFailClosed, ChainIncompleteWinsOverGapCount)
{
    // Both conditions at once: the missing terminal is the actionable root
    // cause (no retry can help), so the chain-incomplete kind wins and the
    // gap count rides along in the diagnostic detail.
    libresign::RevocationData rev;
    rev.unverifiableTail = true;
    rev.certsWithoutRevocation = {0};

    auto result = revocationFailClosed(rev);

    ASSERT_TRUE(result.has_value());
    ASSERT_TRUE(result->failureKind.has_value());
    EXPECT_EQ(*result->failureKind, libresign::SignFailureKind::CertificateChainIncomplete);
    EXPECT_NE(result->errorMessage.find("1 chain certificate(s)"), std::string::npos)
        << "the gap count must survive in the diagnostic detail";
}

// ---------------------------------------------------------------------------
// derEncodeLength — throws std::length_error past four octets
// ---------------------------------------------------------------------------

TEST(DerEncodeLength, ShortFormZero)
{
    auto out = derEncodeLength(0);
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0], 0x00);
}

TEST(DerEncodeLength, ShortFormBoundary127)
{
    auto out = derEncodeLength(127);
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0], 0x7F);
}

TEST(DerEncodeLength, LongForm1Byte)
{
    auto out = derEncodeLength(128);
    ASSERT_EQ(out.size(), 2u);
    EXPECT_EQ(out[0], 0x81);
    EXPECT_EQ(out[1], 0x80);
}

TEST(DerEncodeLength, LongForm2Bytes)
{
    auto out = derEncodeLength(256);
    ASSERT_EQ(out.size(), 3u);
    EXPECT_EQ(out[0], 0x82);
    EXPECT_EQ(out[1], 0x01);
    EXPECT_EQ(out[2], 0x00);
}

TEST(DerEncodeLength, LongForm3Bytes)
{
    auto out = derEncodeLength(65536);
    ASSERT_EQ(out.size(), 4u);
    EXPECT_EQ(out[0], 0x83);
    EXPECT_EQ(out[1], 0x01);
    EXPECT_EQ(out[2], 0x00);
    EXPECT_EQ(out[3], 0x00);
}

TEST(DerEncodeLength, MaxBoundary3Bytes)
{
    // 16 MiB - 1 = 0xFFFFFF must still fit in 3-byte long form
    auto out = derEncodeLength(0xFFFFFF);
    ASSERT_EQ(out.size(), 4u);
    EXPECT_EQ(out[0], 0x83);
}

TEST(DerEncodeLength, LongForm4Bytes)
{
    EXPECT_EQ(derEncodeLength(0x1000000), (std::vector<uint8_t>{0x84, 0x01, 0x00, 0x00, 0x00}));
}

TEST(DerEncodeLength, ThrowsOnLargeValues)
{
    EXPECT_THROW(derEncodeLength(1ULL << 32), std::length_error);
}

// ---------------------------------------------------------------------------
// sha256Base64 — equivalent to base64Encode(sha256(data))
// ---------------------------------------------------------------------------

TEST(Sha256Base64, EmptyInputParity)
{
    std::vector<uint8_t> empty;
    EXPECT_EQ(sha256Base64(empty), base64Encode(sha256(empty)));
}

TEST(Sha256Base64, KnownVectorAbc)
{
    // "abc" SHA-256 digest (NIST test vector), hex:
    //   ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad
    // Verify by independently building the same digest + base64-encoding it.
    std::vector<uint8_t> abc{'a', 'b', 'c'};
    const std::vector<uint8_t> expectedDigest{0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                              0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                              0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    EXPECT_EQ(sha256(abc), expectedDigest);
    EXPECT_EQ(sha256Base64(abc), base64Encode(expectedDigest));
}

TEST(Sha256Base64, ParityWithSha256PlusBase64)
{
    // 100-byte pseudo-random buffer — sha256Base64 must equal the composition.
    std::vector<uint8_t> data;
    for (int i = 0; i < 100; ++i)
        data.push_back(static_cast<uint8_t>((i * 37 + 11) & 0xFF));
    EXPECT_EQ(sha256Base64(data), base64Encode(sha256(data)));
}

// ---------------------------------------------------------------------------
// base64Decode — consolidated from duplicated anonymous-namespace copies
// ---------------------------------------------------------------------------

TEST(Base64Decode, RoundTrip)
{
    // Encode then decode: must reproduce original bytes.
    std::vector<uint8_t> original{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD};
    auto encoded = base64Encode(original);
    auto decoded = base64Decode(encoded);
    EXPECT_EQ(decoded, original);
}

TEST(Base64Decode, EmptyInput)
{
    auto result = base64Decode("");
    EXPECT_TRUE(result.empty());
}

TEST(Base64Decode, WhitespaceInput)
{
    auto result = base64Decode("   \n\t  ");
    EXPECT_TRUE(result.empty());
}

TEST(Base64Decode, KnownVector)
{
    // "Hello" base64 = "SGVsbG8="
    auto result = base64Decode("SGVsbG8=");
    std::vector<uint8_t> expected{'H', 'e', 'l', 'l', 'o'};
    EXPECT_EQ(result, expected);
}

TEST(Base64Decode, WhitespaceInMiddle)
{
    // Same as above but with embedded whitespace (as seen in XML certs)
    auto result = base64Decode("SGVs\n  bG8=");
    std::vector<uint8_t> expected{'H', 'e', 'l', 'l', 'o'};
    EXPECT_EQ(result, expected);
}

TEST(Base64Decode, NoPadding)
{
    // "Hello" base64 without padding: "SGVsbG8" — should still decode
    auto result = base64Decode("SGVsbG8");
    std::vector<uint8_t> expected{'H', 'e', 'l', 'l', 'o'};
    EXPECT_EQ(result, expected);
}

// ---------------------------------------------------------------------------
// derSequence / derOctetString — each wraps content with
// the DER tag + length from derEncodeLength, so correctness boils down to
// the tag byte + preserving content.
// ---------------------------------------------------------------------------

TEST(DerWrappers, SequenceEmpty)
{
    std::vector<uint8_t> empty;
    auto out = libresign::derSequence(empty);
    ASSERT_EQ(out.size(), 2u);
    EXPECT_EQ(out[0], 0x30); // SEQUENCE tag
    EXPECT_EQ(out[1], 0x00); // length 0
}

TEST(DerWrappers, OctetStringShortForm)
{
    std::vector<uint8_t> content{0xDE, 0xAD, 0xBE, 0xEF};
    auto out = libresign::derOctetString(content);
    ASSERT_EQ(out.size(), 6u);
    EXPECT_EQ(out[0], 0x04); // OCTET STRING tag
    EXPECT_EQ(out[1], 0x04); // short-form length
    EXPECT_EQ(out[2], 0xDE);
    EXPECT_EQ(out[5], 0xEF);
}

TEST(DerWrappers, SequenceLongForm)
{
    // 200-byte content forces the long-form length (0x81 0xC8)
    std::vector<uint8_t> content(200, 0x55);
    auto out = libresign::derSequence(content);
    ASSERT_EQ(out.size(), 203u);
    EXPECT_EQ(out[0], 0x30);
    EXPECT_EQ(out[1], 0x81);
    EXPECT_EQ(out[2], 0xC8);
    EXPECT_EQ(out[3], 0x55);
}

// ---------------------------------------------------------------------------
// digestInfoPrefixForAlgo — maps OpenSSL MD name strings
// to PKCS#1 DigestInfo prefixes (RFC 8017 §9.2).
// ---------------------------------------------------------------------------

TEST(DigestInfoPrefix, Sha256)
{
    auto p = libresign::native_utils::digestInfoPrefixForAlgo("SHA2-256");
    ASSERT_EQ(p.size(), 19u);
    EXPECT_EQ(p[0], 0x30);
    // Last three bytes: 0x04 0x20 (OCTET STRING length 32 for SHA-256 hash)
    EXPECT_EQ(p[17], 0x04);
    EXPECT_EQ(p[18], 0x20);
}

TEST(DigestInfoPrefix, Sha384)
{
    auto p = libresign::native_utils::digestInfoPrefixForAlgo("SHA2-384");
    ASSERT_FALSE(p.empty());
    EXPECT_EQ(p[0], 0x30);
}

TEST(DigestInfoPrefix, Sha512)
{
    auto p = libresign::native_utils::digestInfoPrefixForAlgo("SHA2-512");
    ASSERT_FALSE(p.empty());
    EXPECT_EQ(p[0], 0x30);
}

TEST(DigestInfoPrefix, UnknownReturnsEmpty)
{
    // Unknown algorithm names return an empty span so callers can fail
    // closed rather than sign with a wrong prefix.
    auto p = libresign::native_utils::digestInfoPrefixForAlgo("MD5");
    EXPECT_TRUE(p.empty());
    auto p2 = libresign::native_utils::digestInfoPrefixForAlgo("");
    EXPECT_TRUE(p2.empty());
}

// ---------------------------------------------------------------------------
// flateDecode — zlib decompression for PDF FlateDecode streams
// ---------------------------------------------------------------------------

using libresign::native_utils::flateDecode;
using libresign::native_utils::reversePngPredictor;

TEST(FlateDecode, RoundTrip)
{
    // Compress known data with mz_compress, then decompress with flateDecode.
    const std::string input = "Hello, FlateDecode! This is a test of zlib round-trip compression.";
    std::vector<uint8_t> src(input.begin(), input.end());

    // Compress
    mz_ulong compBound = mz_compressBound(static_cast<mz_ulong>(src.size()));
    std::vector<uint8_t> compressed(compBound);
    mz_ulong compLen = compBound;
    int rc = mz_compress(compressed.data(), &compLen, src.data(), static_cast<mz_ulong>(src.size()));
    ASSERT_EQ(rc, MZ_OK);
    compressed.resize(compLen);

    // Decompress
    auto result = flateDecode(compressed);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, src);
}

TEST(FlateDecode, RoundTripWithSizeHint)
{
    // Provide an exact size hint to avoid reallocation loops.
    const std::string input = "Size-hinted decompression test data payload.";
    std::vector<uint8_t> src(input.begin(), input.end());

    mz_ulong compBound = mz_compressBound(static_cast<mz_ulong>(src.size()));
    std::vector<uint8_t> compressed(compBound);
    mz_ulong compLen = compBound;
    int rc = mz_compress(compressed.data(), &compLen, src.data(), static_cast<mz_ulong>(src.size()));
    ASSERT_EQ(rc, MZ_OK);
    compressed.resize(compLen);

    auto result = flateDecode(compressed, src.size());
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, src);
}

TEST(FlateDecode, LargeData)
{
    // 64 KiB of repetitive data — compresses well, tests buffer growth.
    std::vector<uint8_t> src(65536);
    for (size_t i = 0; i < src.size(); ++i)
        src[i] = static_cast<uint8_t>(i % 251);

    mz_ulong compBound = mz_compressBound(static_cast<mz_ulong>(src.size()));
    std::vector<uint8_t> compressed(compBound);
    mz_ulong compLen = compBound;
    int rc = mz_compress(compressed.data(), &compLen, src.data(), static_cast<mz_ulong>(src.size()));
    ASSERT_EQ(rc, MZ_OK);
    compressed.resize(compLen);

    auto result = flateDecode(compressed);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(*result, src);
}

TEST(FlateDecode, CorruptDataReturnsNullopt)
{
    std::vector<uint8_t> garbage{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
    auto result = flateDecode(garbage);
    EXPECT_FALSE(result.has_value());
}

TEST(FlateDecode, EmptyInputReturnsNullopt)
{
    std::vector<uint8_t> empty;
    auto result = flateDecode(std::span<const uint8_t>(empty));
    EXPECT_FALSE(result.has_value());
}

// ---------------------------------------------------------------------------
// reversePngPredictor — PNG row filter reversal for PDF xref streams
// ---------------------------------------------------------------------------

TEST(ReversePngPredictor, UpFilter)
{
    // 3 columns, 2 rows with Up filter (0x02).
    // Row 0: filter=02, data=[0A, 0B, 0C] → output [0A, 0B, 0C] (prev row is zeros)
    // Row 1: filter=02, data=[01, 02, 03] → output [0A+01, 0B+02, 0C+03] = [0B, 0D, 0F]
    std::vector<uint8_t> data{0x02, 0x0A, 0x0B, 0x0C, 0x02, 0x01, 0x02, 0x03};
    auto result = reversePngPredictor(data, 3);
    ASSERT_TRUE(result.has_value());
    std::vector<uint8_t> expected{0x0A, 0x0B, 0x0C, 0x0B, 0x0D, 0x0F};
    EXPECT_EQ(*result, expected);
}

TEST(ReversePngPredictor, NoneFilter)
{
    // Filter 0x00: data passes through unchanged.
    std::vector<uint8_t> data{0x00, 0x10, 0x20, 0x30, 0x00, 0x40, 0x50, 0x60};
    auto result = reversePngPredictor(data, 3);
    ASSERT_TRUE(result.has_value());
    std::vector<uint8_t> expected{0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    EXPECT_EQ(*result, expected);
}

TEST(ReversePngPredictor, SubFilter)
{
    // Filter 0x01 (Sub): each byte adds the previous byte in the same row.
    // Row: filter=01, data=[05, 03, 04]
    // out[0] = 05 (no left neighbor), out[1] = 03+05 = 08, out[2] = 04+08 = 0C
    std::vector<uint8_t> data{0x01, 0x05, 0x03, 0x04};
    auto result = reversePngPredictor(data, 3);
    ASSERT_TRUE(result.has_value());
    std::vector<uint8_t> expected{0x05, 0x08, 0x0C};
    EXPECT_EQ(*result, expected);
}

TEST(ReversePngPredictor, InvalidSizeReturnsNullopt)
{
    // 3 columns means rowBytes=4, but data has 5 bytes (not divisible by 4).
    std::vector<uint8_t> data{0x02, 0x0A, 0x0B, 0x0C, 0xFF};
    auto result = reversePngPredictor(data, 3);
    EXPECT_FALSE(result.has_value());
}

TEST(ReversePngPredictor, ZeroColumnsReturnsNullopt)
{
    std::vector<uint8_t> data{0x00, 0x01};
    auto result = reversePngPredictor(data, 0);
    EXPECT_FALSE(result.has_value());
}

TEST(ReversePngPredictor, NegativeColumnsReturnsNullopt)
{
    std::vector<uint8_t> data{0x00, 0x01};
    auto result = reversePngPredictor(data, -1);
    EXPECT_FALSE(result.has_value());
}

TEST(ReversePngPredictor, EmptyDataReturnsNullopt)
{
    std::vector<uint8_t> empty;
    auto result = reversePngPredictor(empty, 3);
    EXPECT_FALSE(result.has_value());
}

TEST(ReversePngPredictor, UnsupportedFilterReturnsNullopt)
{
    // Filter byte 0x05 is undefined — returns nullopt.
    std::vector<uint8_t> data{0x05, 0x0A, 0x0B, 0x0C};
    auto result = reversePngPredictor(data, 3);
    EXPECT_FALSE(result.has_value());
}

TEST(ReversePngPredictor, AverageFilter)
{
    // Filter 3 (Average): out[c] = raw[c] + floor((left + above) / 2)
    // 3 columns, 2 rows
    // Row 0: [03, 0A, 0B, 0C] — left=0 above=0 → raw values literal
    //   c=0: 0A + (0+0)/2 = 0A, c=1: 0B + (0A+0)/2 = 10, c=2: 0C + (10+0)/2 = 14
    // Row 1: [03, 01, 02, 03] — above from row 0
    //   c=0: 01 + (0+0A)/2 = 06, c=1: 02 + (06+10)/2 = 0D, c=2: 03 + (0D+14)/2 = 13
    std::vector<uint8_t> data = {0x03, 0x0A, 0x0B, 0x0C, 0x03, 0x01, 0x02, 0x03};
    auto result = reversePngPredictor(data, 3);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->at(0), 0x0A);
    EXPECT_EQ(result->at(1), 0x10);
    EXPECT_EQ(result->at(2), 0x14);
    EXPECT_EQ(result->at(3), 0x06);
    EXPECT_EQ(result->at(4), 0x0D);
    EXPECT_EQ(result->at(5), 0x13);
}

TEST(ReversePngPredictor, PaethFilter)
{
    // Filter 4 (Paeth): paeth predictor with left, above, upper-left
    // 2 columns, 1 row (no previous row, so above=0, upper-left=0)
    // Row 0: [04, 0A, 05] — left=0,above=0,ul=0 for c=0 → 0A; left=0A,above=0,ul=0 for c=1 → 0F
    std::vector<uint8_t> data = {0x04, 0x0A, 0x05};
    auto result = reversePngPredictor(data, 2);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->at(0), 0x0A);
    EXPECT_EQ(result->at(1), 0x0F); // 0x05 + paeth(0x0A, 0, 0) = 0x05 + 0x0A
}
