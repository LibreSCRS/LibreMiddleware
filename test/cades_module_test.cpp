// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <gtest/gtest.h>

#include "native/cades_module.h"
#include "native/der_utils.h"
#include "native/native_utils.h"
#include "signing_keys.h"
#include "signing_test_support/mock_tsa_server.h"
#include "signing_test_support/signing_test_support.h"
#include "signing_service.h"

#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs7.h>
#include <openssl/ts.h>
#include <openssl/x509.h>

#include <algorithm>
#include <ctime>
#include <memory>
#include <string>
#include <utility>
#include <vector>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtrCms.h>

using LibreSCRS::Internal::Crypto::Asn1IntegerPtr;
using LibreSCRS::Internal::Crypto::Asn1ObjectPtr;
using LibreSCRS::Internal::Crypto::BioPtr;
using LibreSCRS::Internal::Crypto::CmsPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::Internal::Crypto::X509AttributePtr;
using LibreSCRS::Internal::Crypto::X509CrlPtr;
using LibreSCRS::Internal::Crypto::X509Ptr;

using namespace libresign;
using libresign::native_utils::derEncode;
using libresign::native_utils::sha256;

namespace {

// ats-hash-index-v3 and archive-time-stamp-v3 (ETSI EN 319 122-1 §5.5.2 and
// §5.5.3): the first an unsigned attribute of the token the second carries.
constexpr const char* kAtsHashIndexOid = "0.4.0.19122.1.5";
constexpr const char* kArchiveTimeStampOid = "0.4.0.1733.2.4";

/// Parse a DER CMS or fail the calling test.
LibreSCRS::Internal::Crypto::CmsPtr parseCmsOrDie(const std::vector<uint8_t>& der)
{
    const unsigned char* p = der.data();
    return LibreSCRS::Internal::Crypto::CmsPtr(d2i_CMS_ContentInfo(nullptr, &p, static_cast<long>(der.size())));
}

/// @p der with @p chainDer[1..] embedded by the module's chain step, re-encoded.
std::vector<uint8_t> withCertificateChain(const std::vector<uint8_t>& der,
                                          const std::vector<std::vector<uint8_t>>& chainDer)
{
    auto cms = parseCmsOrDie(der);
    if (!cms)
        return {};
    libresign::addCertificateChainTo(cms.get(), chainDer);
    unsigned char* out = nullptr;
    const int len = i2d_CMS_ContentInfo(cms.get(), &out);
    if (len <= 0)
        return {};
    std::vector<uint8_t> encoded(out, out + len);
    OPENSSL_free(out);
    return encoded;
}

/// The SignerInfo built over @p certDer, or nullptr when none matches.
/// SignerInfos are an ASN.1 SET OF, which OpenSSL sorts by encoded octets at
/// i2d time — so a positional index is meaningless across a DER round-trip and
/// the signer has to be found by its certificate.
CMS_SignerInfo* signerInfoForCert(CMS_ContentInfo* cms, const std::vector<uint8_t>& certDer)
{
    const unsigned char* p = certDer.data();
    LibreSCRS::Internal::Crypto::X509Ptr cert(d2i_X509(nullptr, &p, static_cast<long>(certDer.size())));
    if (!cert)
        return nullptr;
    STACK_OF(CMS_SignerInfo)* sis = CMS_get0_SignerInfos(cms);
    for (int i = 0; i < sk_CMS_SignerInfo_num(sis); ++i) {
        CMS_SignerInfo* si = sk_CMS_SignerInfo_value(sis, i);
        if (CMS_SignerInfo_cert_cmp(si, cert.get()) == 0)
            return si;
    }
    return nullptr;
}

/// True when the SignedData certificate set carries @p certDer.
bool cmsCarriesCert(CMS_ContentInfo* cms, const std::vector<uint8_t>& certDer)
{
    const unsigned char* p = certDer.data();
    LibreSCRS::Internal::Crypto::X509Ptr want(d2i_X509(nullptr, &p, static_cast<long>(certDer.size())));
    if (!want)
        return false;
    STACK_OF(X509)* certs = CMS_get1_certs(cms);
    if (!certs)
        return false;
    bool found = false;
    for (int i = 0; i < sk_X509_num(certs) && !found; ++i)
        found = X509_cmp(sk_X509_value(certs, i), want.get()) == 0;
    sk_X509_pop_free(certs, X509_free);
    return found;
}

int cmsCertCount(CMS_ContentInfo* cms)
{
    STACK_OF(X509)* certs = CMS_get1_certs(cms);
    if (!certs)
        return 0;
    const int n = sk_X509_num(certs);
    sk_X509_pop_free(certs, X509_free);
    return n;
}

/// A software key pair and its self-signed certificate.
///
/// An archive timestamp is computed over the DOCUMENT — the signature octets,
/// the certificates, the CRLs and the unsigned attributes — and never over the
/// signing key, so a software signer reproduces the exact document a card-backed
/// signer hands to the archive-timestamp step — which is what lets that step be
/// exercised on a host with no card.
struct SoftwareIdentity
{
    LibreSCRS::Internal::Crypto::EvpPkeyPtr key;
    LibreSCRS::Internal::Crypto::X509Ptr cert;

    explicit operator bool() const
    {
        return key != nullptr && cert != nullptr;
    }
};

/// Self-signed P-256 identity named @p cn, valid from an hour ago for a year.
SoftwareIdentity makeSoftwareIdentity(const std::string& cn, long serial)
{
    LibreSCRS::Internal::Crypto::EvpPkeyPtr key(EVP_EC_gen("P-256"));
    if (!key)
        return {};
    LibreSCRS::Internal::Crypto::X509Ptr x(X509_new());
    if (!x)
        return {};
    X509_set_version(x.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x.get()), serial);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 60L * 60 * 24 * 365);
    X509_set_pubkey(x.get(), key.get());
    X509_NAME_add_entry_by_txt(X509_get_subject_name(x.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
    X509_NAME_add_entry_by_txt(X509_get_issuer_name(x.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
    if (!X509_sign(x.get(), key.get(), EVP_sha256()))
        return {};
    return SoftwareIdentity{std::move(key), std::move(x)};
}

/// Self-signed throwaway CA, DER. Stands in for path material that the token
/// does not carry, so the certificate-set union can be exercised with a
/// certificate that is provably not already in the set.
std::vector<uint8_t> makeSelfSignedCaDer(const std::string& cn)
{
    auto ca = makeSoftwareIdentity(cn, 42);
    if (!ca)
        return {};
    return libresign::native_utils::derEncode(i2d_X509, ca.cert.get());
}

/// Every certificate of the SignedData set, DER, in the stack's own order.
/// On a freshly parsed document that IS the order the DER carries.
std::vector<std::vector<uint8_t>> cmsCertDers(CMS_ContentInfo* cms)
{
    std::vector<std::vector<uint8_t>> out;
    STACK_OF(X509)* certs = CMS_get1_certs(cms);
    if (!certs)
        return out;
    for (int i = 0; i < sk_X509_num(certs); ++i)
        out.push_back(libresign::native_utils::derEncode(i2d_X509, sk_X509_value(certs, i)));
    sk_X509_pop_free(certs, X509_free);
    return out;
}

/// Raw value octets of the first unsigned attribute carrying @p oid; empty when
/// absent.
std::vector<uint8_t> unsignedAttrValue(CMS_SignerInfo* si, const char* oid)
{
    LibreSCRS::Internal::Crypto::Asn1ObjectPtr want(OBJ_txt2obj(oid, 1));
    if (!want)
        return {};
    const int count = CMS_unsigned_get_attr_count(si);
    for (int i = 0; i < count; ++i) {
        X509_ATTRIBUTE* attr = CMS_unsigned_get_attr(si, i);
        if (!attr || OBJ_cmp(X509_ATTRIBUTE_get0_object(attr), want.get()) != 0)
            continue;
        auto* value = static_cast<ASN1_STRING*>(X509_ATTRIBUTE_get0_data(attr, 0, V_ASN1_SEQUENCE, nullptr));
        if (!value)
            return {};
        const unsigned char* data = ASN1_STRING_get0_data(value);
        const int len = ASN1_STRING_length(value);
        if (!data || len <= 0)
            return {};
        return std::vector<uint8_t>(data, data + len);
    }
    return {};
}

/// The message imprint an RFC 3161 TimeStampToken was minted over — i.e. the
/// hash the TSA was actually asked to stamp. Read straight out of the token's
/// TSTInfo so the assertion does not depend on the mock's bookkeeping.
std::vector<uint8_t> tokenMessageImprint(const std::vector<uint8_t>& tokenDer)
{
    const unsigned char* p = tokenDer.data();
    std::unique_ptr<PKCS7, decltype(&PKCS7_free)> token(d2i_PKCS7(nullptr, &p, static_cast<long>(tokenDer.size())),
                                                        PKCS7_free);
    if (!token)
        return {};
    std::unique_ptr<TS_TST_INFO, decltype(&TS_TST_INFO_free)> info(PKCS7_to_TS_TST_INFO(token.get()), TS_TST_INFO_free);
    if (!info)
        return {};
    TS_MSG_IMPRINT* imprint = TS_TST_INFO_get_msg_imprint(info.get());
    if (!imprint)
        return {};
    ASN1_OCTET_STRING* msg = TS_MSG_IMPRINT_get_msg(imprint);
    if (!msg || ASN1_STRING_length(msg) <= 0)
        return {};
    const unsigned char* data = ASN1_STRING_get0_data(msg);
    return std::vector<uint8_t>(data, data + ASN1_STRING_length(msg));
}

/// The fields of the one SignerInfo of @p cms, which has no unsigned
/// attributes: the document ends with them.
std::vector<uint8_t> signerInfoFields(const std::vector<uint8_t>& cms)
{
    const unsigned char* at = cms.data();
    const unsigned char* const end = at + cms.size();
    long length = 0;
    int tag = 0;
    int cls = 0;
    const auto enter = [&] { ASN1_get_object(&at, &length, &tag, &cls, end - at); };
    const auto skip = [&] {
        enter();
        at += length;
    };
    enter(); // ContentInfo
    skip();  // contentType
    enter(); // [0]
    enter(); // SignedData
    const unsigned char* last = at;
    while (at != end) {
        last = at;
        skip();
    }
    at = last;
    enter(); // signerInfos
    enter(); // SignerInfo
    return {at, end};
}

/// A signed, empty v2 CRL issued by @p issuer and carrying @p crlNumber. Two
/// CRLs from different issuers encode differently, which the SignedData crls
/// SET OF needs before its order is observable at all.
LibreSCRS::Internal::Crypto::X509CrlPtr makeCrl(const SoftwareIdentity& issuer, long crlNumber)
{
    LibreSCRS::Internal::Crypto::X509CrlPtr crl(X509_CRL_new());
    if (!crl)
        return nullptr;
    X509_CRL_set_version(crl.get(), 1); // v2
    if (!X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(issuer.cert.get())))
        return nullptr;

    const std::time_t now = std::time(nullptr);
    std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> thisUpdate(ASN1_TIME_set(nullptr, now), ASN1_TIME_free);
    std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> nextUpdate(ASN1_TIME_adj(nullptr, now, 30, 0),
                                                                     ASN1_TIME_free);
    if (!thisUpdate || !nextUpdate)
        return nullptr;
    X509_CRL_set1_lastUpdate(crl.get(), thisUpdate.get());
    X509_CRL_set1_nextUpdate(crl.get(), nextUpdate.get());

    LibreSCRS::Internal::Crypto::Asn1IntegerPtr number(ASN1_INTEGER_new());
    if (!number)
        return nullptr;
    ASN1_INTEGER_set(number.get(), crlNumber);
    if (!X509_CRL_add1_ext_i2d(crl.get(), NID_crl_number, number.get(), 0, 0))
        return nullptr;

    if (!X509_CRL_sign(crl.get(), issuer.key.get(), EVP_sha256()))
        return nullptr;
    return crl;
}

} // namespace

class CAdESModuleTest : public ::testing::Test
{
protected:
    /// Sign @p data at B-B with the valid signer; reports the signer's
    /// certificate through @p certDer.
    std::vector<uint8_t> signFirst(const std::vector<uint8_t>& data, std::vector<uint8_t>& certDer)
    {
        CAdESModule cades;
        libresign::test::SoftSigningKey token(libresign::test::validSignerKey());
        certDer = token.certificate();
        auto result = cades.sign(data, token, SignatureLevel::B_B, {});
        EXPECT_TRUE(result.success) << result.errorMessage;
        return result.signedDocument;
    }
};

// The other half of the PAdES assertion in pades_module_test.cpp. EN 319 122-1
// REQUIRES signing-time in a CAdES baseline signature, so the parameter that
// lets PAdES drop it must not drop it here. Flipping the CAdES call site to
// Omit fails this test — which is how the parameter is shown to carry weight
// in both directions rather than in only the one that was broken.
TEST_F(CAdESModuleTest, SignBB_CadesCmsCarriesSigningTime)
{
    libresign::test::SoftSigningKey token(libresign::test::validSignerKey());
    CAdESModule cades;

    // Through sign(), not signBB(), deliberately: the assertion has to pin the
    // profile this call site CHOSE, not merely that the parameter is wired.
    // Calling signBB with an explicit Include would still pass with the call
    // site flipped to Omit, which is the mutation this test exists to catch.
    std::vector<uint8_t> data = {'H', 'e', 'l', 'l', 'o'};
    auto result = cades.sign(data, token, SignatureLevel::B_B, {});
    ASSERT_TRUE(result.success) << result.errorMessage;
    const auto& cms = result.signedDocument;
    ASSERT_FALSE(cms.empty());

    const unsigned char* p = cms.data();
    CmsPtr info(d2i_CMS_ContentInfo(nullptr, &p, static_cast<long>(cms.size())));
    ASSERT_NE(info.get(), nullptr);

    STACK_OF(CMS_SignerInfo)* signers = CMS_get0_SignerInfos(info.get());
    ASSERT_NE(signers, nullptr);
    ASSERT_EQ(sk_CMS_SignerInfo_num(signers), 1);

    CMS_SignerInfo* si = sk_CMS_SignerInfo_value(signers, 0);
    EXPECT_GE(CMS_signed_get_attr_by_NID(si, NID_pkcs9_signingTime, -1), 0)
        << "EN 319 122-1 requires the signing-time signed attribute in a CAdES baseline signature";
}

TEST_F(CAdESModuleTest, SignBB_ProducesValidCMS)
{
    libresign::test::SoftSigningKey token(libresign::test::validSignerKey());
    CAdESModule cades;

    std::vector<uint8_t> data = {'H', 'e', 'l', 'l', 'o'};
    auto cms = cades.signBB(data, token, SigningTimeAttribute::Include);

    ASSERT_FALSE(cms.empty());

    // Verify it starts with SEQUENCE tag (valid ASN.1)
    ASSERT_EQ(cms[0], 0x30);

    // Parse and verify structure
    const unsigned char* p = cms.data();
    CMS_ContentInfo* info = d2i_CMS_ContentInfo(nullptr, &p, static_cast<long>(cms.size()));
    ASSERT_NE(info, nullptr);

    // Verify it has signer infos
    STACK_OF(CMS_SignerInfo)* signers = CMS_get0_SignerInfos(info);
    ASSERT_NE(signers, nullptr);
    ASSERT_GE(sk_CMS_SignerInfo_num(signers), 1);

    // Verify the signer info has signed attributes
    CMS_SignerInfo* si = sk_CMS_SignerInfo_value(signers, 0);
    int attrCount = CMS_signed_get_attr_count(si);
    EXPECT_GE(attrCount, 3); // content-type, message-digest, signing-certificate-v2 (+ signing-time)

    // Verify signing-certificate-v2 attribute is present
    // OID: 1.2.840.113549.1.9.16.2.47
    ASN1_OBJECT* sigCertV2Oid = OBJ_txt2obj("1.2.840.113549.1.9.16.2.47", 1);
    ASSERT_NE(sigCertV2Oid, nullptr);
    int idx = CMS_signed_get_attr_by_OBJ(si, sigCertV2Oid, -1);
    EXPECT_GE(idx, 0) << "signing-certificate-v2 attribute not found";
    ASN1_OBJECT_free(sigCertV2Oid);

    // Verify signature value is non-empty
    ASN1_OCTET_STRING* sig = CMS_SignerInfo_get0_signature(si);
    ASSERT_NE(sig, nullptr);
    EXPECT_GT(ASN1_STRING_length(sig), 0);

    CMS_ContentInfo_free(info);
}

// A card's EC key signs CAdES through the same OpenSSL provider an RSA key
// does. The CMS must verify against the signer's certificate, not merely parse.
TEST(CAdESModuleEcKey, SignBB_VerifiesAgainstTheSignersCertificate)
{
    libresign::test::SoftSigningKey token(libresign::test::ecSignerKey());
    CAdESModule cades;

    const std::vector<uint8_t> data = {'H', 'e', 'l', 'l', 'o'};
    std::vector<uint8_t> cms;
    ASSERT_NO_THROW(cms = cades.signBB(data, token, SigningTimeAttribute::Include));
    EXPECT_EQ(token.signCalls, 1);

    const unsigned char* p = cms.data();
    CmsPtr info(d2i_CMS_ContentInfo(nullptr, &p, static_cast<long>(cms.size())));
    ASSERT_NE(info, nullptr);
    BioPtr content(BIO_new_mem_buf(data.data(), static_cast<int>(data.size())));
    EXPECT_EQ(CMS_verify(info.get(), nullptr, nullptr, content.get(), nullptr,
                         CMS_BINARY | CMS_DETACHED | CMS_NO_SIGNER_CERT_VERIFY),
              1)
        << libresign::native_utils::opensslError();
}

TEST_F(CAdESModuleTest, SignBB_IsDetached)
{
    libresign::test::SoftSigningKey token(libresign::test::validSignerKey());
    CAdESModule cades;

    std::vector<uint8_t> data = {'T', 'e', 's', 't'};
    auto cms = cades.signBB(data, token, SigningTimeAttribute::Include);
    ASSERT_FALSE(cms.empty());

    const unsigned char* p = cms.data();
    CMS_ContentInfo* info = d2i_CMS_ContentInfo(nullptr, &p, static_cast<long>(cms.size()));
    ASSERT_NE(info, nullptr);

    // Detached means no encapsulated content
    EXPECT_TRUE(CMS_is_detached(info));

    CMS_ContentInfo_free(info);
}

TEST_F(CAdESModuleTest, Sign_BB_Convenience)
{
    libresign::test::SoftSigningKey token(libresign::test::validSignerKey());
    CAdESModule cades;

    std::vector<uint8_t> data = {'T', 'e', 's', 't'};
    TSAConfig tsa; // empty -- not used for B-B
    auto result = cades.sign(data, token, SignatureLevel::B_B, tsa);

    ASSERT_TRUE(result.success) << result.errorMessage;
    ASSERT_FALSE(result.signedDocument.empty());
}

TEST_F(CAdESModuleTest, SignBB_DifferentDataProducesDifferentSignature)
{
    libresign::test::SoftSigningKey token(libresign::test::validSignerKey());
    CAdESModule cades;

    std::vector<uint8_t> data1 = {'A', 'B', 'C'};
    std::vector<uint8_t> data2 = {'X', 'Y', 'Z'};

    auto cms1 = cades.signBB(data1, token, SigningTimeAttribute::Include);
    auto cms2 = cades.signBB(data2, token, SigningTimeAttribute::Include);

    ASSERT_FALSE(cms1.empty());
    ASSERT_FALSE(cms2.empty());
    EXPECT_NE(cms1, cms2);
}

// The chain step embeds the signer's path material. It must UNION into the
// SignedData certificate set — replacing the set would drop what it already
// holds, and appending blindly would duplicate the signer's leaf. Driven
// directly (rather than through a B-LT signature) because the long-term gate
// fails closed on this token's single self-signed leaf before the chain is
// ever embedded.
TEST_F(CAdESModuleTest, AddCertificateChainUnionsIntoTheExistingCertificateSet)
{
    const std::vector<uint8_t> data = {'C', 'h', 'a', 'i', 'n'};

    std::vector<uint8_t> signerCert;
    auto signedOnce = signFirst(data, signerCert);
    ASSERT_FALSE(signedOnce.empty());

    const auto extraCa = makeSelfSignedCaDer("LibreSCRS CAdES Union Test CA");
    ASSERT_FALSE(extraCa.empty());

    // chainDer[0] is by contract the leaf the SignerInfo already carries;
    // chainDer[1..] is the path material to embed.
    auto widened = withCertificateChain(signedOnce, {signerCert, extraCa});

    auto cms = parseCmsOrDie(widened);
    ASSERT_NE(cms.get(), nullptr);
    EXPECT_TRUE(cmsCarriesCert(cms.get(), signerCert)) << "the signer's certificate must remain";
    EXPECT_TRUE(cmsCarriesCert(cms.get(), extraCa)) << "supplied path material must be embedded";
    EXPECT_EQ(cmsCertCount(cms.get()), 2) << "union of {the signer leaf} and {one CA}, with no duplicates";
}

// ---- Archive timestamp (ETSI EN 319 122-1 §5.5) ----

// The hash index and the message imprint, rebuilt from the emitted document the
// way a verifier must.
TEST_F(CAdESModuleTest, ArchiveTimestampCoversTheEmittedDocument)
{
    libresign::test::MockTsaServer tsaServer;
    const std::vector<uint8_t> data = {'A', 'r', 'c', 'h', 'i', 'v', 'e'};

    std::vector<uint8_t> signerCert;
    const auto bb = signFirst(data, signerCert);
    ASSERT_FALSE(bb.empty());
    const auto ca = makeSoftwareIdentity("LibreSCRS CAdES Archive Chain CA", 102);
    ASSERT_TRUE(ca);
    const auto withChain = withCertificateChain(bb, {signerCert, derEncode(i2d_X509, ca.cert.get())});
    ASSERT_FALSE(withChain.empty());

    RevocationData evidence;
    const auto crl = makeCrl(ca, 7);
    ASSERT_TRUE(crl);
    evidence.crls = {derEncode(i2d_X509_CRL, crl.get())};
    evidence.ocspResponses = {{0x30, 0x03, 0x0A, 0x01, 0x06}}; // OCSPResponse { unauthorized }

    TSAConfig tsa;
    tsa.url = tsaServer.url();
    tsa.trust.anchors = {libresign::test::MockTsaServer::trustAnchor()};
    const auto stamped = addArchiveTimestampForTest(withChain, data, evidence, tsa);
    EXPECT_EQ(tsaServer.servedCount(), 1);

    const auto emitted = parseCmsOrDie(stamped);
    ASSERT_NE(emitted, nullptr);
    CMS_SignerInfo* si = signerInfoForCert(emitted.get(), signerCert);
    ASSERT_NE(si, nullptr);
    EXPECT_TRUE(unsignedAttrValue(si, kAtsHashIndexOid).empty()) << "the index belongs to the token";
    const auto token = unsignedAttrValue(si, kArchiveTimeStampOid);
    ASSERT_FALSE(token.empty());
    const auto tokenCms = parseCmsOrDie(token);
    ASSERT_NE(tokenCms, nullptr);
    const auto index =
        unsignedAttrValue(sk_CMS_SignerInfo_value(CMS_get0_SignerInfos(tokenCms.get()), 0), kAtsHashIndexOid);

    // SEQUENCE { sha256, certificates, crls, no unsigned attributes yet }
    const auto hashesOf = [](std::vector<std::vector<uint8_t>> ders) {
        std::vector<uint8_t> inner;
        for (const auto& der : ders) {
            const auto octets = libresign::derOctetString(sha256(der));
            inner.insert(inner.end(), octets.begin(), octets.end());
        }
        return libresign::derSequence(inner);
    };
    // [1] { id-ri-ocsp-response, response }
    std::vector<uint8_t> ocspChoice = {0xA1, 0x0F, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02};
    ocspChoice.insert(ocspChoice.end(), evidence.ocspResponses[0].begin(), evidence.ocspResponses[0].end());
    std::vector<uint8_t> content = {0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00};
    for (const auto& part :
         {hashesOf(cmsCertDers(emitted.get())), hashesOf({evidence.crls[0], ocspChoice}), libresign::derSequence({})})
        content.insert(content.end(), part.begin(), part.end());
    EXPECT_EQ(index, libresign::derSequence(content));
    EXPECT_NE(std::ranges::search(stamped, ocspChoice).size(), 0U) << "SignedData.crls lacks the OCSP response";
    EXPECT_NE(std::ranges::search(stamped, evidence.crls[0]).size(), 0U) << "SignedData.crls lacks the CRL";

    // eContentType id-data, hash of the document, SignerInfo, index
    std::vector<uint8_t> imprint = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01};
    for (const auto& part : {sha256(data), signerInfoFields(bb), index})
        imprint.insert(imprint.end(), part.begin(), part.end());
    EXPECT_EQ(tokenMessageImprint(token), sha256(imprint));
}

TEST(CAdESModuleStandalone, RejectsEmptyInput)
{
    CAdESModule cades;
    std::vector<uint8_t> empty;
    // Token is never touched — sign() returns early on empty input.
    libresign::test::SoftSigningKey dummyToken(libresign::test::validSignerKey());
    auto result = cades.sign(empty, dummyToken, SignatureLevel::B_B, {});
    ASSERT_FALSE(result.success);
    EXPECT_NE(result.errorMessage.find("empty"), std::string::npos);
}
