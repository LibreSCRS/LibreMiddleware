// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>
#include <LibreSCRS_internal/Hex.h>
#include "types.h" // SigningResult / SignFailureKind for revocationFailClosed

// Forward declarations for helper functions
typedef struct x509_st X509;

// Forward declarations for libxml2 — kept at global scope to match
// libxml2's own typedef placement so callers that include libxml2
// headers see the same type identity.
struct _xmlNode;

namespace libresign {
class SigningKey;
struct TSAConfig;
struct RevocationData;
class RevocationClient;
} // namespace libresign

// Error handling convention for native signing modules:
// - throw std::runtime_error: programming errors, corrupt data, broken invariants.
// - Return error struct (TSAResult, SigningResult with success=false): expected
//   operational failures — network timeouts, invalid input, card not present.
// - Top-level NativeSigningService::sign() catches all exceptions and wraps
//   them with makeFailure: a SignFailureException keeps its kind, anything
//   else becomes an engine error.

namespace libresign::native_utils {

// Re-exported into this namespace for existing callers. The aliases themselves
// are the project-wide internal set, not a second one written here.
using LibreSCRS::Internal::Crypto::X509Deleter;
using LibreSCRS::Internal::Crypto::X509Ptr;

/// @brief Returns the text content of @p node as a std::string,
///        rejecting embedded NUL bytes.
///
/// libxml2's xmlNodeGetContent returns a C-style (NUL-terminated)
/// xmlChar*, so any embedded NUL in the original XML CDATA / text
/// segment is silently truncated when wrapped into std::string via the
/// `const char*` constructor — and downstream digest / signature math
/// would then run over a payload different from what the verifier
/// thought it was checking. Use the explicit-length API instead and
/// throw `std::runtime_error` if an embedded NUL is detected.
///
/// @throws std::runtime_error if the content carries an embedded NUL.
std::string xmlContentToString(::_xmlNode* node);

/// @brief Returns the named attribute's value as a std::string, with
///        the same embedded-NUL rejection contract as
///        xmlContentToString.
///
/// @throws std::runtime_error if the attribute value carries an
///         embedded NUL.
std::string xmlAttrToString(::_xmlNode* node, const char* attrName);

/// @brief Uppercase hex digit table — `data[i]` is the ASCII character for
///        the nibble value @p i (0..15). The table itself is the shared one;
///        this name stays because call sites in this engine use it directly.
inline constexpr std::string_view kHexChars = LibreSCRS::Internal::kHexUpper;

// OpenSSL error string
std::string opensslError();

// SHA-256 hash
std::vector<uint8_t> sha256(const uint8_t* data, size_t len);
std::vector<uint8_t> sha256(const std::vector<uint8_t>& data);
std::vector<uint8_t> sha256(const std::string& data);

// SHA-384 hash
std::vector<uint8_t> sha384(const uint8_t* data, size_t len);
std::vector<uint8_t> sha384(const std::string& data);

// SHA-512 hash
std::vector<uint8_t> sha512(const uint8_t* data, size_t len);
std::vector<uint8_t> sha512(const std::string& data);

// Parse DER-encoded X509 certificate
X509Ptr parseCert(const std::vector<uint8_t>& der);

/// @brief DER-encode the ESS `IssuerSerial` SEQUENCE naming @p cert's issuer
///        and serial number (RFC 5035 sec. 4):
///        `IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber INTEGER }`
///        with `issuer` a single `[4] directoryName` GeneralName.
///
/// Two conformance profiles need the identical octets: the CAdES
/// `signing-certificate-v2` attribute wraps it inside `ESSCertIDv2`
/// (ETSI EN 319 122-1), and the XAdES `xades:IssuerSerialV2` element carries
/// its base64 (ETSI EN 319 132-1, `CertIDTypeV2`). Emitting it from one place
/// keeps the two from drifting.
std::vector<uint8_t> buildIssuerSerialDer(X509* cert);

// Ensure libxml2 is initialized (thread-safe, idempotent)
void ensureXmlInitialized();

// Base64 encoding (standard RFC 4648 section 4)
std::string base64Encode(const std::vector<uint8_t>& data);
std::string base64Encode(const uint8_t* data, size_t len);

// Base64 decoding (standard RFC 4648 section 4, whitespace-tolerant)
std::vector<uint8_t> base64Decode(const std::string& input);

// SHA-256 hash as base64-encoded string
std::string sha256Base64(const std::vector<uint8_t>& data);

// Base64url encoding (RFC 4648 §5): standard base64 alphabet with `+` → `-`
// and `/` → `_`, trailing `=` padding stripped. JWS / JAdES (RFC 7515) uses
// this form for the protected header, payload, and signature fields.
std::string base64urlEncode(const std::vector<uint8_t>& data);
std::string base64urlEncode(std::string_view str);

// Base64url decoding (RFC 4648 §5): inverse of base64urlEncode. Restores
// the standard base64 alphabet and re-pads to a 4-byte multiple before
// delegating to base64Decode.
std::vector<uint8_t> base64urlDecode(const std::string& input);

// Hex-encode a byte span as an ASCII string, uppercase unless @p lowercase.
std::string hexEncode(std::span<const uint8_t> data, bool lowercase = false);

// Percent-encode a byte span per RFC 3986 §2.1. Bytes outside the
// unreserved set (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`) are emitted as
// `%HH` (uppercase). When @p preserveSlash is true, `/` is also emitted
// verbatim — required for URI paths where `/` is a path separator
// (ASiC `URI` attributes with embedded directories). When false, every
// byte outside the unreserved set is percent-encoded (XAdES URI filename
// references, single-segment URIs).
std::string percentEncode(std::string_view in, bool preserveSlash = false);

// Decomposed UTC time parts (from system_clock::now())
struct UtcTimeParts
{
    int year;
    unsigned month, day;
    int hour, min, sec;
};
UtcTimeParts utcNow();

// ISO 8601 UTC timestamp
std::string iso8601Now();

// MIME type from file extension
std::string mimeTypeFromFileName(const std::string& fileName);

// Collect revocation data (CRLs + OCSP) for the key's certificate chain. One
// @p client serves a whole signature.
libresign::RevocationData collectRevocationData(libresign::SigningKey& key, libresign::RevocationClient& client);

// Collect revocation data for the path of a time-stamp token
// (TSAResult::signerChain), less what the signature has already, @p carried.
//
// Throws SignFailureException (TsaRevocationFetchFailed) when a certificate with
// a known issuer is revoked or nothing could be obtained for it: a validator
// would grade the signature below its long-term level, or reject its
// time-stamp. The message names the certificate and the reason, and says that
// it is the time-stamping service's.
//
// Nothing is asked of a certificate without a known issuer, because no answer
// about it could be verified. That is the anchor at the end of the path. When
// the anchor is the signing certificate itself, it stands alone (then that is
// logged), or before an issuer the token carries without its root: the signing
// certificate's own status is required there, the issuer's is not, since trust
// does not rest on it.
libresign::RevocationData collectTimestampRevocationData(const std::vector<std::vector<uint8_t>>& stampChain,
                                                         const libresign::RevocationData& carried,
                                                         libresign::RevocationClient& client);

// The same requirement for an archive time-stamp, whose path is
// @p archiveChain; nothing is asked again when it is the path of the signature
// time-stamp, @p stampChain. The evidence is not returned: the signature does
// not carry it for its last time-stamp, the next one would add it.
void requireArchiveTimestampRevocation(const std::vector<std::vector<uint8_t>>& archiveChain,
                                       const std::vector<std::vector<uint8_t>>& stampChain,
                                       libresign::RevocationClient& client);

// The certificates of @p stampChain found neither in its @p token nor among
// @p carried, those the signature has already.
std::vector<std::vector<uint8_t>> timestampCertificatesToAdd(const std::vector<std::vector<uint8_t>>& stampChain,
                                                             const std::vector<uint8_t>& token,
                                                             const std::vector<std::vector<uint8_t>>& carried);

// Append the CRLs and OCSP responses of @p more to @p data.
void addRevocationData(libresign::RevocationData& data, libresign::RevocationData more);

// Fail-closed gate for long-term (B-LT/B-LTA) signatures: returns a
// RevocationFetchFailed failure result when @p rev reports any non-root chain
// certificate without verified revocation evidence
// (RevocationData::certsWithoutRevocation non-empty); std::nullopt when every
// required certificate is covered and the caller may embed @p rev. Splitting
// the policy out of the format modules keeps it card-free and unit-tested.
std::optional<libresign::SigningResult> revocationFailClosed(const libresign::RevocationData& rev);

// Order a token's certificate objects into an issuer-verified chain (DER,
// leaf-first) for the on-token fallback. @p certs[0] is the signer; every
// further element is candidate path material. Starting from the signer,
// repeatedly append the cert whose subject DN matches the current cert's
// issuer DN AND whose key verifies its signature (the same predicate the
// Trusted-List walk applies; a used-set plus a depth cap terminates
// cross-signed pairs), stopping at a self-verifying self-signed root.
// Unrelated same-holder siblings (e.g. an encipherment cert) can never
// enter. A partial chain — down to the bare signer — is a legal return: the
// revocation gate proves or fails the tail. Proves NOTHING about the
// termination (the result is always ChainTermination::Unterminated
// territory).
std::vector<std::vector<uint8_t>> orderOnTokenChain(std::vector<std::vector<uint8_t>> certs);

// Build an ordered, completed certificate chain (DER, leaf-first) for a
// long-term signature. Starting from the card's signer cert (@p tokenChain[0]),
// walk issuers found among the remaining token certs and the supplied
// @p candidateCas (sourced from the Trusted List), appending each cert that
// cryptographically signed the current one, and stop at the first issuer that
// is a supplied candidate (a TL trust anchor) or is self-signed. Returns the
// ordered chain on success; returns EMPTY when the leaf's issuer cannot be
// resolved — the caller fails closed for B-LT/B-LTA. A subject-DN match is NOT
// trusted unless the candidate's key actually verifies the issued certificate.
std::vector<std::vector<uint8_t>> buildOrderedChain(const std::vector<std::vector<uint8_t>>& tokenChain,
                                                    const std::vector<std::vector<uint8_t>>& candidateCas);

// Return the DigestInfo prefix for the given digest name, or empty span if unknown.
// Accepts OpenSSL-style names: SHA256, SHA-256, SHA2-256, etc. (case-insensitive).
std::span<const uint8_t> digestInfoPrefixForAlgo(const std::string& mdName);

// Return the SigningKey algorithm string for the given key type + digest.
// keyType is EVP_PKEY_RSA or EVP_PKEY_EC; mdName uses OpenSSL-style names.
std::string tokenAlgorithm(int keyType, const std::string& mdName);

// Sign a hash with a signing key, prepending DigestInfo for RSA.
// When @p rawData is non-empty, it is forwarded to SigningKey::sign as
// the "original data" hint so certain IAS-ECC hash-on-card SSCDs
// (German nPA family) can use the combined CKM_SHA*_RSA_PKCS mechanism
// instead of the legacy pre-built DigestInfo path that those cards
// reject with SW 6A80 / wrong-data-format. Returns the raw signature
// bytes.
std::vector<uint8_t> signHashWithKey(libresign::SigningKey& key, X509* cert, const std::vector<uint8_t>& hash,
                                     const std::string& hashAlgo = "SHA256", std::span<const uint8_t> rawData = {});

// Decompress FlateDecode (zlib) data. Returns nullopt on malformed input.
// Throws std::runtime_error if the inflated output would exceed
// @p maxOutputBytes — a streaming check that fail-fasts decompression
// bombs (small compressed payload, huge expansion) before the allocator
// is exhausted. The default 64 MiB cap matches the largest legitimate
// PDF object stream any sane consumer should ever encounter; callers
// embedded in narrower contexts should pass a tighter bound.
std::optional<std::vector<uint8_t>> flateDecode(std::span<const uint8_t> compressed, size_t sizeHint = 0,
                                                std::size_t maxOutputBytes = 64ULL * 1024 * 1024);

/// Reverse PNG row filters (predictor 10-15). columns = bytes per row (excluding filter byte).
std::optional<std::vector<uint8_t>> reversePngPredictor(std::span<const uint8_t> data, int columns);

// DER-encode any OpenSSL object using its i2d function
template <typename T, typename Fn>
std::vector<uint8_t> derEncode(Fn i2dFn, const T* obj)
{
    unsigned char* der = nullptr;
    int len = i2dFn(obj, &der);
    if (len <= 0 || !der)
        return {};
    std::vector<uint8_t> result(der, der + len);
    OPENSSL_free(der);
    return result;
}

} // namespace libresign::native_utils
