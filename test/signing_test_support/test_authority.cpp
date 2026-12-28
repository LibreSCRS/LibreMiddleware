// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "test_authority.h"

#include "native/native_utils.h"

#include <LibreSCRS_internal/Crypto/OpenSslPtrCms.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <span>
#include <utility>

namespace libresign::test {

using LibreSCRS::Internal::Crypto::Asn1IntegerPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::Internal::Crypto::OcspBasicPtr;
using LibreSCRS::Internal::Crypto::OcspRespPtr;
using LibreSCRS::Internal::Crypto::X509CrlPtr;
using LibreSCRS::Internal::Crypto::X509Ptr;

using native_utils::derEncode;

namespace {

constexpr long kSignerSerial = 0x4242;
constexpr long kHour = 3600;

std::string trustFixture(const char* name)
{
    return std::string(CMAKE_SOURCE_DIR) + "/test/fixtures/trust/" + name;
}

using TimePtr = std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)>;

TimePtr secondsFromNow(long seconds)
{
    TimePtr time(X509_gmtime_adj(nullptr, seconds), &ASN1_TIME_free);
    if (!time)
        throw std::runtime_error("X509_gmtime_adj failed");
    return time;
}

/// An unsigned certificate for @p key, named @p commonName.
X509Ptr draftCertificate(EVP_PKEY* key, const char* commonName, X509* issuerCert, long serial)
{
    X509Ptr cert(X509_new());
    if (!cert)
        throw std::runtime_error("X509_new failed");
    X509_set_version(cert.get(), X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), -24 * kHour);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 365 * 24 * kHour);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(cert.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(commonName), -1, -1, 0);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(issuerCert ? issuerCert : cert.get()));
    if (X509_set_pubkey(cert.get(), key) != 1)
        throw std::runtime_error("X509_set_pubkey failed");
    return cert;
}

Identity unlistedAuthority()
{
    Identity ca;
    ca.key.reset(EVP_RSA_gen(2048));
    ca.cert = draftCertificate(ca.key.get(), "LibreSCRS Unlisted Test CA", nullptr, 1);
    addExtension(ca.cert.get(), ca.cert.get(), NID_basic_constraints, "critical,CA:TRUE");
    addExtension(ca.cert.get(), ca.cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
    addExtension(ca.cert.get(), ca.cert.get(), NID_subject_key_identifier, "hash");
    if (X509_sign(ca.cert.get(), ca.key.get(), EVP_sha256()) == 0)
        throw std::runtime_error("X509_sign failed");
    return ca;
}

void revoke(X509_CRL* crl, long serial, ASN1_TIME* when)
{
    X509_REVOKED* entry = X509_REVOKED_new();
    const Asn1IntegerPtr number(ASN1_INTEGER_new());
    if (!entry || !number || ASN1_INTEGER_set(number.get(), serial) != 1 ||
        X509_REVOKED_set_serialNumber(entry, number.get()) != 1 || X509_REVOKED_set_revocationDate(entry, when) != 1 ||
        X509_CRL_add0_revoked(crl, entry) != 1)
        throw std::runtime_error("cannot add a CRL entry");
}

std::vector<std::uint8_t> makeCrl(const Identity& issuer, const std::vector<long>& revoked, std::size_t size)
{
    X509CrlPtr crl(X509_CRL_new());
    if (!crl)
        throw std::runtime_error("X509_CRL_new failed");
    X509_CRL_set_version(crl.get(), X509_CRL_VERSION_2);
    X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(issuer.cert.get()));
    X509_CRL_set1_lastUpdate(crl.get(), secondsFromNow(-kHour).get());
    X509_CRL_set1_nextUpdate(crl.get(), secondsFromNow(24 * kHour).get());
    const auto when = secondsFromNow(-2 * kHour);
    for (const long serial : revoked)
        revoke(crl.get(), serial, when.get());
    // SEQUENCE { INTEGER of seven bytes, UTCTime }: 26 bytes an entry.
    constexpr std::size_t kEntryBytes = 26;
    for (std::size_t i = 0; i < size / kEntryBytes; ++i)
        revoke(crl.get(), (0x10L << 48) + static_cast<long>(i), when.get());
    X509_CRL_sort(crl.get());
    if (X509_CRL_sign(crl.get(), issuer.key.get(), EVP_sha256()) == 0)
        throw std::runtime_error("X509_CRL_sign failed");
    return derEncode(i2d_X509_CRL, crl.get());
}

long serialOf(const std::vector<std::uint8_t>& der)
{
    return ASN1_INTEGER_get(X509_get0_serialNumber(native_utils::parseCert(der).get()));
}

std::optional<std::string> environment(const char* name)
{
    const char* value = std::getenv(name);
    return value ? std::optional<std::string>(value) : std::nullopt;
}

void restoreEnvironment(const char* name, const std::optional<std::string>& value)
{
    if (value)
        ::setenv(name, value->c_str(), 1);
    else
        ::unsetenv(name);
}

} // namespace

const Identity& testListAuthority()
{
    static const Identity authority = [] {
        Identity a;
        if (std::FILE* f = std::fopen(trustFixture("test-tl-signing-key.pem").c_str(), "r")) {
            a.key.reset(PEM_read_PrivateKey(f, nullptr, nullptr, nullptr));
            std::fclose(f);
        }
        if (std::FILE* f = std::fopen(trustFixture("test-tl-signing-cert.pem").c_str(), "r")) {
            a.cert.reset(PEM_read_X509(f, nullptr, nullptr, nullptr));
            std::fclose(f);
        }
        if (!a.key || !a.cert)
            throw std::runtime_error("cannot read the test Trusted-List key and certificate");
        return a;
    }();
    return authority;
}

void addExtension(X509* cert, X509* issuer, int nid, const char* value)
{
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    if (!extension)
        throw std::runtime_error(std::string("X509V3_EXT_conf_nid failed for ") + value);
    const int rc = X509_add_ext(cert, extension, -1);
    X509_EXTENSION_free(extension);
    if (rc != 1)
        throw std::runtime_error("X509_add_ext failed");
}

void addEndpoints(X509* cert, X509* issuer)
{
    addExtension(cert, issuer, NID_crl_distribution_points, "URI:http://ca.example/a.crl");
    addExtension(cert, issuer, NID_info_access, "OCSP;URI:http://ocsp.example/,caIssuers;URI:http://ca.example/a.cer");
}

TestAuthority::TestAuthority(const Options& options)
    : options(options), tsa(MockTsaServer::Authority::Anchored, options.otherArchiveUnit)
{
    if (options.listed) {
        issuer = &testListAuthority();
    } else {
        ownIssuer = unlistedAuthority();
        issuer = &ownIssuer;
    }

    EvpPkeyPtr key(options.key == KeyType::Rsa ? EVP_RSA_gen(2048) : EVP_EC_gen("P-384"));
    if (!key)
        throw std::runtime_error("key generation failed");
    leaf = draftCertificate(key.get(), "LibreSCRS Test Citizen", issuer->cert.get(), kSignerSerial);
    addExtension(leaf.get(), issuer->cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    addExtension(leaf.get(), issuer->cert.get(), NID_key_usage, "critical,nonRepudiation");
    addExtension(leaf.get(), issuer->cert.get(), NID_subject_key_identifier, "hash");
    addExtension(leaf.get(), issuer->cert.get(), NID_authority_key_identifier, "keyid:always");
    addEndpoints(leaf.get(), issuer->cert.get());
    if (X509_sign(leaf.get(), issuer->key.get(), EVP_sha256()) == 0)
        throw std::runtime_error("X509_sign failed");

    certificates = {derEncode(i2d_X509, leaf.get()), derEncode(i2d_X509, issuer->cert.get())};
    std::vector<long> revoked;
    if (options.crlRevokes)
        revoked.push_back(kSignerSerial);
    if (options.crlRevokesTsa)
        revoked.push_back(serialOf(MockTsaServer::anchoredCertificate()));
    crl = makeCrl(*issuer, revoked, options.crlBytes);

    if (options.key == KeyType::Rsa) {
        rsaKey.emplace(LibreSCRS::TestSupport::RsaTestKey{std::move(key), certificates.front()});
        signingKey.emplace(*rsaKey);
    } else {
        ecKey.emplace(LibreSCRS::TestSupport::EcTestKey{std::move(key), certificates.front(), 48});
        signingKey.emplace(*ecKey);
    }

    // An OCSP request is posted; a CRL is fetched with no body.
    server.emplace("application/octet-stream", [this](std::span<const std::uint8_t> body) {
        if (body.empty()) {
            ++crlServed;
            return this->options.crlAnswers ? crl : std::vector<std::uint8_t>{};
        }
        ++ocspAsked;
        return ocspAnswer(body);
    });
    previousProxy = environment("http_proxy");
    previousNoProxy = environment("no_proxy");
    ::setenv("http_proxy", server->url("").c_str(), 1);
    ::setenv("no_proxy", "127.0.0.1", 1); // the time-stamping and the Trusted Lists
}

TestAuthority::~TestAuthority()
{
    restoreEnvironment("http_proxy", previousProxy);
    restoreEnvironment("no_proxy", previousNoProxy);
}

std::vector<std::uint8_t> TestAuthority::ocspAnswer(std::span<const std::uint8_t> request) const
{
    const unsigned char* in = request.data();
    const std::unique_ptr<OCSP_REQUEST, decltype(&OCSP_REQUEST_free)> asked(
        d2i_OCSP_REQUEST(nullptr, &in, static_cast<long>(request.size())), &OCSP_REQUEST_free);
    OCSP_ONEREQ* one = asked ? OCSP_request_onereq_get0(asked.get(), 0) : nullptr;
    if (!one)
        return {};
    OCSP_CERTID* id = OCSP_onereq_get0_id(one);
    ASN1_INTEGER* serial = nullptr;
    OCSP_id_get0_info(nullptr, nullptr, nullptr, &serial, id);
    const bool aboutSigner = ASN1_INTEGER_get(serial) == kSignerSerial;
    const Identity& by = aboutSigner ? *issuer : testListAuthority();
    const bool aboutArchiveUnit = ASN1_INTEGER_get(serial) == serialOf(MockTsaServer::secondUnitCertificate());
    const auto& answer = aboutSigner        ? options.ocspStatus
                         : aboutArchiveUnit ? options.archiveOcspStatus
                                            : options.tsaOcspStatus;
    if (!answer)
        return {}; // no reply
    const int status = *answer;

    const OcspBasicPtr basic(OCSP_BASICRESP_new());
    const auto now = secondsFromNow(0);
    const auto next = secondsFromNow(24 * kHour);
    const auto when = secondsFromNow(-2 * kHour);
    OCSP_basic_add1_status(basic.get(), id, status, OCSP_REVOKED_STATUS_UNSPECIFIED,
                           status == V_OCSP_CERTSTATUS_REVOKED ? when.get() : nullptr, now.get(), next.get());
    OCSP_basic_sign(basic.get(), by.cert.get(), by.key.get(), EVP_sha256(), nullptr, 0);
    const OcspRespPtr response(OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic.get()));
    return derEncode(i2d_OCSP_RESPONSE, response.get());
}

} // namespace libresign::test
