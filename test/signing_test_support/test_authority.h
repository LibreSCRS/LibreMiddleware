// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#include "loopback_http_server.h"
#include "mock_tsa_server.h"
#include "signing_keys.h"

#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include <openssl/ocsp.h>
#include <openssl/x509.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace libresign::test {

/// A key and the certificate over it.
struct Identity
{
    LibreSCRS::Internal::Crypto::EvpPkeyPtr key;
    LibreSCRS::Internal::Crypto::X509Ptr cert;
};

/// The certification authority of `test/fixtures/trust`: it signs the test
/// Trusted Lists and is the CA service `synthetic-tl.xml` names, so what it
/// issues chains to a list.
const Identity& testListAuthority();

/// Add the X.509v3 extension @p nid, in OpenSSL's configuration syntax.
void addExtension(X509* cert, X509* issuer, int nid, const char* value);

/// Name in @p cert where its status and its issuer's certificate are served.
/// The hosts are public names that do not exist; see @ref TestAuthority.
void addEndpoints(X509* cert, X509* issuer);

/// @brief A signer's certificate, the authority that issued it, and that
///        authority's OCSP responder, CRL and time-stamping.
///
/// The certificate names its endpoints on public hosts, and the loopback
/// server behind them stands in as the process's HTTP proxy: the engine's
/// refusal of private addresses stays in force, and nothing leaves the
/// machine. One instance at a time, since the proxy is process-wide.
class TestAuthority
{
public:
    enum class KeyType { Rsa, Ec };

    struct Options
    {
        KeyType key = KeyType::Ec;
        /// What the responder says of the signer's certificate, a
        /// V_OCSP_CERTSTATUS_*; without one it does not answer, and the CRL
        /// is what is left.
        std::optional<int> ocspStatus = V_OCSP_CERTSTATUS_GOOD;
        /// The same for the time-stamping certificate.
        std::optional<int> tsaOcspStatus = V_OCSP_CERTSTATUS_GOOD;
        /// The archive time-stamp is from another unit of the authority, with
        /// a certificate of its own.
        bool otherArchiveUnit = false;
        /// The same for the certificate of that unit.
        std::optional<int> archiveOcspStatus = V_OCSP_CERTSTATUS_GOOD;
        /// The CRL is served. It is one list, for all the certificates.
        bool crlAnswers = true;
        /// The CRL lists the signer's certificate.
        bool crlRevokes = false;
        /// The CRL lists the time-stamping certificate.
        bool crlRevokesTsa = false;
        /// Fill the CRL with other certificates' entries up to this size.
        std::size_t crlBytes = 0;
        /// Issued by @ref testListAuthority; otherwise by one no list names.
        bool listed = true;
    };

    explicit TestAuthority(const Options& options);
    ~TestAuthority();

    TestAuthority(const TestAuthority&) = delete;
    TestAuthority& operator=(const TestAuthority&) = delete;

    /// The signer's certificate, then its issuer's.
    [[nodiscard]] const std::vector<std::vector<std::uint8_t>>& chain() const
    {
        return certificates;
    }

    /// The signer's key. Like a card, it reports its own certificate alone.
    [[nodiscard]] SoftSigningKey& key()
    {
        return *signingKey;
    }

    /// The authority's time-stamping, anchored in @ref testListAuthority.
    [[nodiscard]] std::string tsaUrl() const
    {
        return tsa.url();
    }

    [[nodiscard]] int crlRequests() const
    {
        return crlServed.load();
    }

    [[nodiscard]] int ocspRequests() const
    {
        return ocspAsked.load();
    }

    /// The CRL, DER.
    [[nodiscard]] const std::vector<std::uint8_t>& revocationList() const
    {
        return crl;
    }

private:
    std::vector<std::uint8_t> ocspAnswer(std::span<const std::uint8_t> request) const;

    Options options;
    Identity ownIssuer; // when not listed
    const Identity* issuer = nullptr;
    LibreSCRS::Internal::Crypto::X509Ptr leaf;
    std::optional<LibreSCRS::TestSupport::RsaTestKey> rsaKey;
    std::optional<LibreSCRS::TestSupport::EcTestKey> ecKey;
    std::optional<SoftSigningKey> signingKey;
    std::vector<std::vector<std::uint8_t>> certificates;
    std::vector<std::uint8_t> crl;
    std::atomic<int> crlServed{0};
    std::atomic<int> ocspAsked{0};
    MockTsaServer tsa;
    std::optional<std::string> previousProxy;
    std::optional<std::string> previousNoProxy;
    // Constructed last: its thread reads everything above.
    std::optional<LoopbackHttpServer> server;
};

} // namespace libresign::test
