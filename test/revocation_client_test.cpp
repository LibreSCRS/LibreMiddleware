// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <gtest/gtest.h>

#include "ec_test_key.h"
#include "loopback_http_server.h"
#include "mock_tsa_server.h"
#include "native/cades_module.h"
#include "native/pades_module.h"
#include "native/revocation_client.h"
#include "native/trusted_list_parser.h" // isSafeFetchUrl — shared SSRF gate
#include "native/xades_module.h"
#include "signing_keys.h"
#include "signing_test_support.h"

#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtrCms.h>

#include <openssl/ocsp.h>

using LibreSCRS::Internal::Crypto::Asn1IntegerPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::Internal::Crypto::X509CrlPtr;
using LibreSCRS::Internal::Crypto::X509Ptr;

using namespace libresign;

TEST(RevocationClient, ExtractCrlUrlsFromNullCert)
{
    auto urls = RevocationClient::extractCrlUrls(nullptr);
    ASSERT_TRUE(urls.empty());
}

TEST(RevocationClient, ExtractOcspUrlsFromNullCert)
{
    auto urls = RevocationClient::extractOcspUrls(nullptr);
    ASSERT_TRUE(urls.empty());
}

TEST(RevocationClient, FetchCrlFromInvalidUrlReturnsEmpty)
{
    RevocationClient client;
    // null cert/issuer is rejected before any network call — exercises the
    // signature-verification guard.
    auto crl = client.fetchCrl("http://localhost:1/nonexistent", nullptr, nullptr, 3);
    ASSERT_TRUE(crl.empty());
}

TEST(RevocationClient, FetchOcspFromInvalidUrlReturnsEmpty)
{
    RevocationClient client;
    // null cert/issuer is rejected before any network call.
    std::vector<X509*> emptyChain;
    auto resp = client.fetchOcsp(nullptr, nullptr, emptyChain, "http://localhost:1/nonexistent", 3);
    ASSERT_TRUE(resp.empty());
}

// ---- collectForChain tail semantics ----------------------------------------
//
// The last element is exempt from evidence collection ONLY when the chain's
// termination is proven: asserted AnchorTerminated by the Trusted-List
// completer, or a self-verifying self-signed root reached through at least
// one issuer hop. Everything else — bare signer, sibling tail, empty chain —
// is an UNVERIFIABLE TAIL: no issuer key exists against which any CRL/OCSP
// for it could be verified, and the long-term caller must fail closed as
// chain-incomplete. The historic behavior (skip the last element always,
// report nothing for a single-cert chain) silently produced B-LT/B-LTA
// signatures with ZERO revocation evidence on no-Trusted-List setups; these
// pins exist so that fail-open cannot be reintroduced as a "simplification".

namespace {

// Build a minimal signed cert CN=subjectCn issued by CN=issuerCn (pass the
// subject's own key + equal CNs for a self-signed root). Mirrors the
// native_utils_test helper.
LibreSCRS::Internal::Crypto::X509Ptr makeCert(const std::string& subjectCn, const std::string& issuerCn,
                                              EVP_PKEY* subjectKey, EVP_PKEY* issuerKey)
{
    LibreSCRS::Internal::Crypto::X509Ptr x(X509_new());
    X509_set_version(x.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 60L * 60 * 24 * 365);
    X509_set_pubkey(x.get(), subjectKey);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(x.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(subjectCn.c_str()), -1, -1, 0);
    X509_NAME_add_entry_by_txt(X509_get_issuer_name(x.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(issuerCn.c_str()), -1, -1, 0);
    X509_sign(x.get(), issuerKey, EVP_sha256());
    return x;
}

struct EvpFree
{
    void operator()(EVP_PKEY* p) const
    {
        EVP_PKEY_free(p);
    }
};
using KeyPtr = std::unique_ptr<EVP_PKEY, EvpFree>;

KeyPtr makeKey()
{
    return KeyPtr(EVP_EC_gen("P-256"));
}

} // namespace

// An anchor-terminated chain keeps the historic exemption: the completer
// proved the tail, so only the certs with known issuers need evidence — and a
// bare pair without endpoints reports exactly the leaf gap.
TEST(RevocationClient, CollectForChainAnchorTerminatedExemptsTailAndReportsLeafGap)
{
    X509Ptr leaf(X509_new());
    X509Ptr issuer(X509_new());
    ASSERT_TRUE(leaf && issuer);

    std::vector<X509*> chain{leaf.get(), issuer.get()};
    auto data = RevocationClient{}.collectForChain(chain, ChainTermination::AnchorTerminated);

    EXPECT_EQ(data.certsWithoutRevocation, (std::vector<std::size_t>{0}));
    EXPECT_FALSE(data.unverifiableTail);
    EXPECT_TRUE(data.crls.empty());
    EXPECT_TRUE(data.ocspResponses.empty());
}

// Without the anchor assertion, a tail that is not a self-verifying
// self-signed root is unverifiable — reported as such alongside the leaf gap.
TEST(RevocationClient, CollectForChainUnterminatedTailIsUnverifiable)
{
    X509Ptr leaf(X509_new());
    X509Ptr issuer(X509_new());
    ASSERT_TRUE(leaf && issuer);

    std::vector<X509*> chain{leaf.get(), issuer.get()};
    auto data = RevocationClient{}.collectForChain(chain, ChainTermination::Unterminated);

    EXPECT_EQ(data.certsWithoutRevocation, (std::vector<std::size_t>{0}));
    EXPECT_TRUE(data.unverifiableTail);
}

// A single-cert unterminated chain — the typical no-Trusted-List card that
// carries only its signer — FAILS CLOSED as an unverifiable tail. This
// deliberately REVERSES the historic pin ("single cert ⇒ no gap"): that shape
// let a long-term signature pass with no revocation evidence at all.
TEST(RevocationClient, CollectForChainSingleCertFailsClosedAsUnverifiableTail)
{
    X509Ptr only(X509_new());
    ASSERT_TRUE(only);

    std::vector<X509*> chain{only.get()};
    auto data = RevocationClient{}.collectForChain(chain, ChainTermination::Unterminated);

    EXPECT_TRUE(data.certsWithoutRevocation.empty()) << "no cert with a known issuer exists to record a gap for";
    EXPECT_TRUE(data.unverifiableTail) << "a bare signer has no verifiable tail and must fail closed";
}

// A SELF-SIGNED signer alone must not self-exempt: no evidence for it could
// ever be signature-verified, and exempting it would recreate the silent
// single-cert pass through the side door.
TEST(RevocationClient, CollectForChainSelfSignedSignerAloneStillFailsClosed)
{
    auto key = makeKey();
    ASSERT_TRUE(key);
    auto selfSigned = makeCert("Self Signer", "Self Signer", key.get(), key.get());
    ASSERT_TRUE(selfSigned);

    std::vector<X509*> chain{selfSigned.get()};
    auto data = RevocationClient{}.collectForChain(chain, ChainTermination::Unterminated);

    EXPECT_TRUE(data.unverifiableTail);
}

// A self-verifying self-signed ROOT reached through an issuer hop is a proven
// terminal: exempt, with the leaf still processed (and gapped — no endpoints).
TEST(RevocationClient, CollectForChainSelfSignedRootExemptsTail)
{
    auto rootKey = makeKey();
    auto leafKey = makeKey();
    ASSERT_TRUE(rootKey && leafKey);
    auto root = makeCert("Test Root CA", "Test Root CA", rootKey.get(), rootKey.get());
    auto leaf = makeCert("Test Leaf", "Test Root CA", leafKey.get(), rootKey.get());
    ASSERT_TRUE(root && leaf);

    std::vector<X509*> chain{leaf.get(), root.get()};
    auto data = RevocationClient{}.collectForChain(chain, ChainTermination::Unterminated);

    EXPECT_EQ(data.certsWithoutRevocation, (std::vector<std::size_t>{0}));
    EXPECT_FALSE(data.unverifiableTail) << "a verified self-signed root is a proven terminal";
}

// An empty chain has no verifiable tail by definition — never a silent pass
// (the on-token query can transiently return nothing).
TEST(RevocationClient, CollectForChainEmptyChainFailsClosed)
{
    std::vector<X509*> chain;
    auto data = RevocationClient{}.collectForChain(chain, ChainTermination::Unterminated);

    EXPECT_TRUE(data.certsWithoutRevocation.empty());
    EXPECT_TRUE(data.unverifiableTail);
}

// ---- CRL freshness (crlWindowValid) ----

namespace {
struct Asn1TimeFree
{
    void operator()(ASN1_TIME* t) const
    {
        ASN1_STRING_free(reinterpret_cast<ASN1_STRING*>(t));
    }
};
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Asn1TimeFree>;

constexpr std::time_t kFixedNow = 1700000000; // deterministic reference instant
constexpr long kSkew = 300;
} // namespace

TEST(RevocationClient, CrlWindowValidAcceptsCurrentWindow)
{
    Asn1TimePtr thisU(ASN1_TIME_set(nullptr, kFixedNow - 3600));
    Asn1TimePtr nextU(ASN1_TIME_set(nullptr, kFixedNow + 3600));
    ASSERT_TRUE(thisU && nextU);
    EXPECT_TRUE(RevocationClient::crlWindowValid(thisU.get(), nextU.get(), kFixedNow, kSkew));
}

TEST(RevocationClient, CrlWindowValidRejectsElapsedNextUpdate)
{
    Asn1TimePtr thisU(ASN1_TIME_set(nullptr, kFixedNow - 7200));
    Asn1TimePtr nextU(ASN1_TIME_set(nullptr, kFixedNow - 3600)); // stale
    ASSERT_TRUE(thisU && nextU);
    EXPECT_FALSE(RevocationClient::crlWindowValid(thisU.get(), nextU.get(), kFixedNow, kSkew));
}

TEST(RevocationClient, CrlWindowValidRejectsFutureThisUpdate)
{
    Asn1TimePtr thisU(ASN1_TIME_set(nullptr, kFixedNow + 7200)); // not yet valid
    Asn1TimePtr nextU(ASN1_TIME_set(nullptr, kFixedNow + 10800));
    ASSERT_TRUE(thisU && nextU);
    EXPECT_FALSE(RevocationClient::crlWindowValid(thisU.get(), nextU.get(), kFixedNow, kSkew));
}

TEST(RevocationClient, CrlWindowValidAcceptsAbsentNextUpdate)
{
    Asn1TimePtr thisU(ASN1_TIME_set(nullptr, kFixedNow - 3600));
    ASSERT_TRUE(thisU);
    EXPECT_TRUE(RevocationClient::crlWindowValid(thisU.get(), nullptr, kFixedNow, kSkew));
}

TEST(RevocationClient, CrlWindowValidRejectsAbsentThisUpdate)
{
    Asn1TimePtr nextU(ASN1_TIME_set(nullptr, kFixedNow + 3600));
    ASSERT_TRUE(nextU);
    EXPECT_FALSE(RevocationClient::crlWindowValid(nullptr, nextU.get(), kFixedNow, kSkew));
}

// X509_cmp_time returns 0 on a parse error. A non-null but unparseable time
// field must fail CLOSED (reject) — not silently pass the window — to match
// the OCSP path (OCSP_check_validity fails closed on unparseable times).
TEST(RevocationClient, CrlWindowValidRejectsUnparseableThisUpdate)
{
    Asn1TimePtr bad(ASN1_TIME_new()); // empty/unset → X509_cmp_time errors (0)
    Asn1TimePtr nextU(ASN1_TIME_set(nullptr, kFixedNow + 3600));
    ASSERT_TRUE(bad && nextU);
    EXPECT_FALSE(RevocationClient::crlWindowValid(bad.get(), nextU.get(), kFixedNow, kSkew));
}

TEST(RevocationClient, CrlWindowValidRejectsUnparseableNextUpdate)
{
    Asn1TimePtr thisU(ASN1_TIME_set(nullptr, kFixedNow - 3600));
    Asn1TimePtr bad(ASN1_TIME_new()); // empty/unset → X509_cmp_time errors (0)
    ASSERT_TRUE(thisU && bad);
    EXPECT_FALSE(RevocationClient::crlWindowValid(thisU.get(), bad.get(), kFixedNow, kSkew));
}

// ---- SSRF guard on CRL CDP / OCSP AIA URLs ----

// The cloud-metadata service (169.254.169.254, AWS/GCP/Azure) is the canonical
// SSRF target. A CRL Distribution Point or OCSP/AIA URL pointing at it — or any
// loopback/link-local/RFC1918/ULA/multicast literal — must be rejected by the
// shared scheme-agnostic host gate, for both http and https.
TEST(RevocationClient, SsrfGuardRejectsCloudMetadataAndPrivateLiterals)
{
    using libresign::TrustedListParser;
    // Cloud metadata link-local 169.254.0.0/16 — rejected over http and https.
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://169.254.169.254/latest/meta-data/", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("https://169.254.169.254/crl", true));
    // Loopback, RFC1918, ULA, multicast literals.
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://127.0.0.1/crl", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://10.0.0.5/crl", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://192.168.1.1/crl", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://172.16.0.1/crl", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://[::1]/crl", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://[fe80::1]/crl", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://[fd00::1]/crl", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://[ff02::1]/crl", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://224.0.0.1/crl", true));
    // Plain http is allowed for the revocation path (allowPlainHttp=true) when
    // the host is public; https-only mode (the TSL path) rejects http entirely.
    EXPECT_TRUE(TrustedListParser::isSafeFetchUrl("http://crl.example.com/ca.crl", true));
    EXPECT_FALSE(TrustedListParser::isSafeFetchUrl("http://crl.example.com/ca.crl", false));
    EXPECT_TRUE(TrustedListParser::isSafeFetchUrl("https://crl.example.com/ca.crl", false));

    // End-to-end: fetchCrl / fetchOcsp short-circuit (return empty) on an
    // unsafe URL before any network I/O, falling through to fail-closed.
    RevocationClient client;
    X509Ptr cert(X509_new());
    X509Ptr issuer(X509_new());
    ASSERT_TRUE(cert && issuer);
    EXPECT_TRUE(client.fetchCrl("http://169.254.169.254/crl", cert.get(), issuer.get(), 1).empty());
    std::vector<X509*> chain{cert.get(), issuer.get()};
    EXPECT_TRUE(client.fetchOcsp(cert.get(), issuer.get(), chain, "http://169.254.169.254/ocsp", 1).empty());
}

// ---- CRL-revoked fail-closed (crlRevokesCert) ----

namespace {
// Build a CA cert + key, then a leaf issued by it; return all three. Serial of
// the leaf is fixed so the test can revoke exactly that serial.
struct CaAndLeaf
{
    EvpPkeyPtr caKey;
    X509Ptr ca;
    EvpPkeyPtr leafKey;
    X509Ptr leaf;
    long leafSerial = 0x4242;
};

CaAndLeaf makeCaAndLeaf()
{
    CaAndLeaf out;
    out.caKey.reset(EVP_EC_gen("P-256"));
    out.leafKey.reset(EVP_EC_gen("P-256"));

    out.ca.reset(X509_new());
    X509_set_version(out.ca.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(out.ca.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(out.ca.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(out.ca.get()), 365L * 24 * 3600);
    X509_set_pubkey(out.ca.get(), out.caKey.get());
    X509_NAME_add_entry_by_txt(X509_get_subject_name(out.ca.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("Test CA"), -1, -1, 0);
    X509_set_issuer_name(out.ca.get(), X509_get_subject_name(out.ca.get()));
    X509_sign(out.ca.get(), out.caKey.get(), EVP_sha256());

    out.leaf.reset(X509_new());
    X509_set_version(out.leaf.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(out.leaf.get()), out.leafSerial);
    X509_gmtime_adj(X509_getm_notBefore(out.leaf.get()), -3600);
    X509_gmtime_adj(X509_getm_notAfter(out.leaf.get()), 365L * 24 * 3600);
    X509_set_pubkey(out.leaf.get(), out.leafKey.get());
    X509_NAME_add_entry_by_txt(X509_get_subject_name(out.leaf.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("Leaf"), -1, -1, 0);
    X509_set_issuer_name(out.leaf.get(), X509_get_subject_name(out.ca.get()));
    X509_sign(out.leaf.get(), out.caKey.get(), EVP_sha256());
    return out;
}

// Build a CRL signed by ca/caKey; optionally revoke `revokedSerial`.
X509CrlPtr makeCrl(X509* ca, EVP_PKEY* caKey, const long* revokedSerial)
{
    X509CrlPtr crl(X509_CRL_new());
    X509_CRL_set_version(crl.get(), 1);
    X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(ca));

    Asn1TimePtr last(ASN1_TIME_set(nullptr, std::time(nullptr) - 3600));
    Asn1TimePtr next(ASN1_TIME_set(nullptr, std::time(nullptr) + 3600));
    X509_CRL_set1_lastUpdate(crl.get(), last.get());
    X509_CRL_set1_nextUpdate(crl.get(), next.get());

    if (revokedSerial) {
        X509_REVOKED* rev = X509_REVOKED_new();
        Asn1IntegerPtr serial(ASN1_INTEGER_new());
        ASN1_INTEGER_set(serial.get(), *revokedSerial);
        X509_REVOKED_set_serialNumber(rev, serial.get());
        Asn1TimePtr when(ASN1_TIME_set(nullptr, std::time(nullptr) - 1800));
        X509_REVOKED_set_revocationDate(rev, when.get());
        X509_CRL_add0_revoked(crl.get(), rev); // takes ownership of rev
    }

    X509_CRL_sort(crl.get());
    X509_CRL_sign(crl.get(), caKey, EVP_sha256());
    return crl;
}
} // namespace

// crlRevokesCert mirrors the OCSP V_OCSP_CERTSTATUS_GOOD gate: a CRL that lists
// the cert's serial as revoked must report true (fetchCrl then fails closed),
// and a CRL that does not list it must report false (evidence is usable).
TEST(RevocationClient, CrlRevokesCertDetectsRevokedSerial)
{
    auto env = makeCaAndLeaf();
    ASSERT_TRUE(env.ca && env.leaf && env.caKey);

    // CRL revoking the leaf's serial → revoked.
    auto revokingCrl = makeCrl(env.ca.get(), env.caKey.get(), &env.leafSerial);
    EXPECT_TRUE(RevocationClient::crlRevokesCert(revokingCrl.get(), env.leaf.get()));

    // CRL revoking a different serial → not revoked.
    long otherSerial = 0x9999;
    auto otherCrl = makeCrl(env.ca.get(), env.caKey.get(), &otherSerial);
    EXPECT_FALSE(RevocationClient::crlRevokesCert(otherCrl.get(), env.leaf.get()));

    // Empty CRL (no entries) → not revoked.
    auto emptyCrl = makeCrl(env.ca.get(), env.caKey.get(), nullptr);
    EXPECT_FALSE(RevocationClient::crlRevokesCert(emptyCrl.get(), env.leaf.get()));

    // Null arguments → not revoked (no crash).
    EXPECT_FALSE(RevocationClient::crlRevokesCert(nullptr, env.leaf.get()));
    EXPECT_FALSE(RevocationClient::crlRevokesCert(revokingCrl.get(), nullptr));
}

namespace {
// Fetch the CRL of a fresh leaf from a public name, behind a server that first
// redirects to each of @p redirects. The server stands in as the HTTP proxy, so
// the address checks see the public names. @return the CRL size and the number
// of requests made.
std::pair<std::size_t, int> fetchCrlThroughRedirects(std::vector<std::string> redirects)
{
    auto env = makeCaAndLeaf();
    auto crl = makeCrl(env.ca.get(), env.caKey.get(), nullptr);
    std::vector<uint8_t> der(static_cast<std::size_t>(i2d_X509_CRL(crl.get(), nullptr)));
    unsigned char* out = der.data();
    i2d_X509_CRL(crl.get(), &out);

    test::LoopbackHttpServer server("application/pkix-crl", [&der](std::span<const uint8_t>) { return der; });
    server.redirectFirst(std::move(redirects));
    ::setenv("http_proxy", server.url("").c_str(), 1);
    ::setenv("no_proxy", "", 1);
    const auto fetched = RevocationClient{}.fetchCrl("http://ca.example/a.crl", env.leaf.get(), env.ca.get(), 5);
    ::unsetenv("http_proxy");
    ::unsetenv("no_proxy");
    return {fetched.size(), server.servedCount()};
}
} // namespace

// An authority may move its CRL and leave a redirect at the address its
// certificates name.
TEST(RevocationClient, FetchCrlFollowsARedirect)
{
    const auto [size, requests] = fetchCrlThroughRedirects({"http://crl.example/a.crl"});
    EXPECT_GT(size, 0U);
    EXPECT_EQ(requests, 2);
}

TEST(RevocationClient, FetchCrlRefusesARedirectToAPrivateAddressAndAnEndlessOne)
{
    EXPECT_EQ(fetchCrlThroughRedirects({"http://127.0.0.1/a.crl"}), (std::pair<std::size_t, int>{0, 1}));
    EXPECT_EQ(fetchCrlThroughRedirects(std::vector<std::string>(10, "http://crl.example/a.crl")),
              (std::pair<std::size_t, int>{0, 4}));
}

namespace {
// A signing key whose certificate names a CRL and an OCSP responder, and the
// authority behind both. The CRL is 8 MB, past what a PDF signature's own
// space takes.
class NationalAuthority
{
public:
    // @p ocspStatus: what the responder says of the certificate; without one
    // it does not answer.
    explicit NationalAuthority(std::optional<int> ocspStatus)
    {
        auto env = makeCaAndLeaf();
        addExtension(env.leaf.get(), NID_crl_distribution_points, "URI:http://ca.example/a.crl");
        addExtension(env.leaf.get(), NID_info_access, "OCSP;URI:http://ocsp.example/");
        X509_sign(env.leaf.get(), env.caKey.get(), EVP_sha256());

        auto list = makeCrl(env.ca.get(), env.caKey.get(), nullptr);
        std::unique_ptr<ASN1_IA5STRING, decltype(&ASN1_IA5STRING_free)> filler(ASN1_IA5STRING_new(),
                                                                               &ASN1_IA5STRING_free);
        ASN1_STRING_set(filler.get(), std::string(8 * 1024 * 1024, 'x').data(), 8 * 1024 * 1024);
        X509_CRL_add1_ext_i2d(list.get(), NID_netscape_comment, filler.get(), 0, 0);
        X509_CRL_sign(list.get(), env.caKey.get(), EVP_sha256());
        crl = der(i2d_X509_CRL, list.get());

        if (ocspStatus)
            ocsp = ocspAnswer(env, *ocspStatus);
        chain = {der(i2d_X509, env.leaf.get()), der(i2d_X509, env.ca.get())};
        softKey = {std::move(env.leafKey), chain.front(), 32};
        key.setResolvedChain(chain, ChainTermination::AnchorTerminated);

        ::setenv("http_proxy", server.url("").c_str(), 1);
        ::setenv("no_proxy", "127.0.0.1", 1); // the timestamp authority
        tsa.url = tsaServer.url();
        tsa.trust.anchors = {test::MockTsaServer::trustAnchor()};
    }

    ~NationalAuthority()
    {
        ::unsetenv("http_proxy");
        ::unsetenv("no_proxy");
    }

    std::vector<std::vector<uint8_t>> chain;
    std::atomic<int> crlRequests{0};
    LibreSCRS::TestSupport::EcTestKey softKey;
    test::SoftSigningKey key{softKey};
    TSAConfig tsa;

private:
    template <typename T, typename F>
    static std::vector<uint8_t> der(F encode, T* object)
    {
        std::vector<uint8_t> bytes(static_cast<std::size_t>(encode(object, nullptr)));
        unsigned char* out = bytes.data();
        encode(object, &out);
        return bytes;
    }

    static void addExtension(X509* cert, int nid, const char* value)
    {
        X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, nullptr, nid, value);
        X509_add_ext(cert, extension, -1);
        X509_EXTENSION_free(extension);
    }

    static std::vector<uint8_t> ocspAnswer(const CaAndLeaf& env, int status)
    {
        LibreSCRS::Internal::Crypto::OcspBasicPtr basic(OCSP_BASICRESP_new());
        OCSP_CERTID* id = OCSP_cert_to_id(EVP_sha256(), env.leaf.get(), env.ca.get());
        Asn1TimePtr now(X509_gmtime_adj(nullptr, 0));
        OCSP_basic_add1_status(basic.get(), id, status, 0, status == V_OCSP_CERTSTATUS_REVOKED ? now.get() : nullptr,
                               now.get(), nullptr);
        OCSP_CERTID_free(id);
        OCSP_basic_sign(basic.get(), env.ca.get(), env.caKey.get(), EVP_sha256(), nullptr, 0);
        LibreSCRS::Internal::Crypto::OcspRespPtr response(
            OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic.get()));
        return der(i2d_OCSP_RESPONSE, response.get());
    }

    std::vector<uint8_t> crl;
    std::vector<uint8_t> ocsp; // empty: the responder does not answer
    test::MockTsaServer tsaServer;
    // An OCSP request is posted, a CRL is fetched with no body.
    test::LoopbackHttpServer server{"application/octet-stream", [this](std::span<const uint8_t> body) {
                                        if (!body.empty())
                                            return ocsp;
                                        ++crlRequests;
                                        return crl;
                                    }};
};

X509* parseDer(const std::vector<uint8_t>& bytes)
{
    const unsigned char* in = bytes.data();
    return d2i_X509(nullptr, &in, static_cast<long>(bytes.size()));
}
} // namespace

// A CRL can run to tens of megabytes and every signature carries it, so it is
// fetched only when OCSP gives no evidence.
TEST(RevocationClient, CrlIsFetchedOnlyWhenOcspGivesNoEvidence)
{
    for (const bool ocspAnswers : {true, false}) {
        NationalAuthority authority(ocspAnswers ? std::optional<int>(V_OCSP_CERTSTATUS_GOOD) : std::nullopt);
        X509Ptr leaf(parseDer(authority.chain[0]));
        X509Ptr ca(parseDer(authority.chain[1]));
        const auto data =
            RevocationClient{}.collectForChain({leaf.get(), ca.get()}, ChainTermination::AnchorTerminated);
        EXPECT_TRUE(data.certsWithoutRevocation.empty());
        EXPECT_EQ(data.ocspResponses.size(), ocspAnswers ? 1U : 0U);
        EXPECT_EQ(data.crls.size(), ocspAnswers ? 0U : 1U);
        EXPECT_EQ(authority.crlRequests.load(), ocspAnswers ? 0 : 1);
    }
}

// A CRL is issued now and then, so one that does not list the certificate says
// nothing against a responder that calls it revoked.
TEST(RevocationClient, CrlDoesNotOverruleARevokedOcspStatus)
{
    NationalAuthority authority(V_OCSP_CERTSTATUS_REVOKED);
    X509Ptr leaf(parseDer(authority.chain[0]));
    X509Ptr ca(parseDer(authority.chain[1]));
    const auto data = RevocationClient{}.collectForChain({leaf.get(), ca.get()}, ChainTermination::AnchorTerminated);
    EXPECT_EQ(data.certsWithoutRevocation.size(), 1U);
    EXPECT_TRUE(data.crls.empty());
}

// RevocationValues ::= SEQUENCE { ..., ocspVals [1] SEQUENCE OF BasicOCSPResponse }
TEST(RevocationClient, CmsLongTermSignatureCarriesABasicOcspResponse)
{
    NationalAuthority authority(V_OCSP_CERTSTATUS_GOOD);
    const auto result = CAdESModule{}.sign({'a'}, authority.key, SignatureLevel::B_LT, authority.tsa);
    ASSERT_TRUE(result.success) << result.errorMessage;
    const unsigned char* in = result.signedDocument.data();
    CMS_ContentInfo* cms = d2i_CMS_ContentInfo(nullptr, &in, static_cast<long>(result.signedDocument.size()));
    ASSERT_NE(cms, nullptr);
    CMS_SignerInfo* signer = sk_CMS_SignerInfo_value(CMS_get0_SignerInfos(cms), 0);
    ASN1_OBJECT* oid = OBJ_txt2obj("1.2.840.113549.1.9.16.2.24", 1);
    X509_ATTRIBUTE* values = CMS_unsigned_get_attr(signer, CMS_unsigned_get_attr_by_OBJ(signer, oid, -1));
    ASN1_OBJECT_free(oid);
    ASSERT_NE(values, nullptr);
    const ASN1_STRING* sequence = X509_ATTRIBUTE_get0_type(values, 0)->value.sequence;
    const unsigned char* at = ASN1_STRING_get0_data(sequence);
    // RevocationValues, [1], SEQUENCE OF: step into each.
    for (const int tag : {V_ASN1_SEQUENCE, 1, V_ASN1_SEQUENCE}) {
        long length = 0;
        int found = 0;
        int cls = 0;
        ASN1_get_object(&at, &length, &found, &cls, ASN1_STRING_length(sequence));
        EXPECT_EQ(found, tag);
    }
    LibreSCRS::Internal::Crypto::OcspBasicPtr basic(
        d2i_OCSP_BASICRESP(nullptr, &at, ASN1_STRING_get0_data(sequence) + ASN1_STRING_length(sequence) - at));
    EXPECT_NE(basic, nullptr);
    CMS_ContentInfo_free(cms);
}

// The evidence goes into the document security store, once. A CRL inside the
// signature as well would not fit the space reserved for it.
TEST(RevocationClient, PdfLongTermSignatureTakesALargeCrl)
{
    const auto text = test::buildTestPdf();
    const std::vector<uint8_t> pdf(text.begin(), text.end());
    for (const auto level : {SignatureLevel::B_LT, SignatureLevel::B_LTA}) {
        NationalAuthority authority(std::nullopt);
        const auto result = PAdESModule{}.sign(pdf, authority.key, level, authority.tsa, {});
        ASSERT_TRUE(result.success) << result.errorMessage;
        EXPECT_NE(std::string(result.signedDocument.begin(), result.signedDocument.end()).find("/CRLs"),
                  std::string::npos);
        EXPECT_LT(result.signedDocument.size(), 9U * 1024 * 1024);
        if (level == SignatureLevel::B_LT) {
            EXPECT_TRUE(test::padesSignatureVerifies(result.signedDocument, authority.chain[0]));
        }
    }
}

// The second signer reads the first one's CRL back as one text node.
TEST(RevocationClient, XmlSignatureWithALargeCrlTakesASecondSigner)
{
    const auto text = test::buildTestXml();
    const std::vector<uint8_t> xml(text.begin(), text.end());
    for (const auto packaging : {SignaturePackaging::Enveloped, SignaturePackaging::Detached}) {
        NationalAuthority authority(std::nullopt);
        const auto first =
            XAdESModule{}.sign(xml, "a.xml", authority.key, SignatureLevel::B_LT, packaging, authority.tsa);
        ASSERT_TRUE(first.success) << first.errorMessage;
        test::SoftSigningKey second(test::validSignerKey());
        const auto both =
            XAdESModule{}.appendSigner(first.signedDocument, xml, "a.xml", second, SignatureLevel::B_B, authority.tsa);
        ASSERT_TRUE(both.success) << both.errorMessage;
        const std::string signedXml(both.signedDocument.begin(), both.signedDocument.end());
        EXPECT_NE(signedXml.find("\"Signature-1\""), std::string::npos);
        EXPECT_NE(signedXml.find("\"Signature-2\""), std::string::npos);
        EXPECT_GT(signedXml.size(), 11U * 1000 * 1000);
    }
}

// Reading a long text node lifts libxml2's entity and nesting limits too, so a
// document that needs it may not declare entities or nest deeper than 256.
TEST(RevocationClient, XmlWithALongTextNodeMayNotCarryADoctypeOrNestDeep)
{
    const auto sign = [](const std::string& xml) {
        test::SoftSigningKey key(test::validSignerKey());
        return XAdESModule{}.sign({xml.begin(), xml.end()}, "a.xml", key, SignatureLevel::B_B,
                                  SignaturePackaging::Enveloped, {});
    };
    const auto signs = [&sign](const std::string& xml) { return sign(xml).success; };
    const std::string doctype = "<!DOCTYPE a [<!ENTITY e \"x\">]>";
    // The reference splits the text; libxml2 before 2.13 can take a longer text
    // in one piece without applying the limit.
    const std::string text = std::string(6 * 1000 * 1000, 'x') + "&amp;" + std::string(6 * 1000 * 1000, 'y');
    const std::string longNode = "<a>" + text + "</a>";
    const auto whole = sign(longNode);
    ASSERT_TRUE(whole.success) << whole.errorMessage;
    EXPECT_TRUE(std::string(whole.signedDocument.begin(), whole.signedDocument.end()).find(text) != std::string::npos)
        << "the signed document lost a part of its text";
    EXPECT_FALSE(signs(doctype + longNode));
    EXPECT_TRUE(signs(doctype + "<a>x</a>"));
    const auto nested = [&longNode](int depth) {
        std::string xml = longNode;
        for (int i = 0; i < depth; ++i)
            xml = "<b>" + xml + "</b>";
        return xml;
    };
    EXPECT_TRUE(signs(nested(100)));
    EXPECT_FALSE(signs(nested(300)));
}

// A Trusted List names a subordinate CA as often as a root. An OCSP response
// signed by such an anchor verifies when the chain is anchor-terminated, and
// does not when the chain's tail is merely the last certificate the card had.
TEST(RevocationClient, OcspSignedByASubordinateTrustedListAnchorVerifies)
{
    auto rootKey = makeKey();
    auto subKey = makeKey();
    auto leafKey = makeKey();
    auto sub = makeCert("Sub CA", "Root CA", subKey.get(), rootKey.get()); // not self-signed
    auto leaf = makeCert("Leaf", "Sub CA", leafKey.get(), subKey.get());

    LibreSCRS::Internal::Crypto::OcspBasicPtr basic(OCSP_BASICRESP_new());
    ASSERT_TRUE(basic);
    OCSP_CERTID* id = OCSP_cert_to_id(EVP_sha256(), leaf.get(), sub.get());
    ASSERT_NE(id, nullptr);
    ASN1_TIME* now = X509_gmtime_adj(nullptr, 0);
    ASSERT_NE(OCSP_basic_add1_status(basic.get(), id, V_OCSP_CERTSTATUS_GOOD, 0, nullptr, now, nullptr), nullptr);
    ASSERT_EQ(OCSP_basic_sign(basic.get(), sub.get(), subKey.get(), EVP_sha256(), nullptr, 0), 1);
    OCSP_CERTID_free(id);
    ASN1_TIME_free(now);

    const std::vector<X509*> chain{leaf.get(), sub.get()};
    EXPECT_TRUE(libresign::RevocationClient::ocspResponseVerifies(basic.get(), chain, /*anchorTerminated=*/true));
    EXPECT_FALSE(libresign::RevocationClient::ocspResponseVerifies(basic.get(), chain, /*anchorTerminated=*/false))
        << "an unproven tail is not trusted as an anchor";
}
