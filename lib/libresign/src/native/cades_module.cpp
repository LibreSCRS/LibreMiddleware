// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "native/cades_module.h"
#include "native/signing_key.h"
#include "native/signing_provider.h"
#include "native/tsa_client.h"
#include "der_utils.h"
#include "native/revocation_client.h"
#include "native_utils.h"

#include <ber.h>

#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <algorithm>
#include <climits>
#include <cstring>
#include <exception>
#include <memory>
#include <iterator>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtrCms.h>

using LibreSCRS::Internal::Crypto::Asn1ObjectPtr;
using LibreSCRS::Internal::Crypto::Asn1StringPtr;
using LibreSCRS::Internal::Crypto::BioPtr;
using LibreSCRS::Internal::Crypto::CmsPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::Internal::Crypto::X509AttributePtr;
using LibreSCRS::Internal::Crypto::X509Ptr;

namespace libresign {

namespace {

using namespace libresign::native_utils;

using LibreSCRS::Internal::Crypto::BioPtr;
using LibreSCRS::Internal::Crypto::CmsPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::Internal::Crypto::X509StackOwningPtr;

// Encode CMS to DER
std::vector<uint8_t> encodeCms(CMS_ContentInfo* cms)
{
    auto result = derEncode(i2d_CMS_ContentInfo, cms);
    if (result.empty())
        throw std::runtime_error("i2d_CMS_ContentInfo() failed: " + opensslError());
    return result;
}

// Parse DER-encoded CMS
CmsPtr parseCms(const std::vector<uint8_t>& der)
{
    if (der.size() > static_cast<size_t>(LONG_MAX))
        throw std::runtime_error("CMS DER too large");
    const unsigned char* p = der.data();
    CmsPtr cms(d2i_CMS_ContentInfo(nullptr, &p, static_cast<long>(der.size())));
    if (!cms)
        throw std::runtime_error("d2i_CMS_ContentInfo() failed: " + opensslError());
    return cms;
}

// ---- ASN.1 ESSCertIDv2 / SigningCertificateV2 construction ----
//
// ETSI EN 319 122-1 requires signing-certificate-v2 (RFC 5035).
//
// SigningCertificateV2 ::= SEQUENCE {
//     certs  SEQUENCE OF ESSCertIDv2
// }
// ESSCertIDv2 ::= SEQUENCE {
//     hashAlgorithm  AlgorithmIdentifier DEFAULT sha256,
//     certHash        OCTET STRING,
//     issuerSerial    IssuerSerial OPTIONAL
// }
// IssuerSerial ::= SEQUENCE {
//     issuer         GeneralNames,
//     serialNumber   CertificateSerialNumber
// }
//
// When hashAlgorithm is SHA-256 (the default), it SHOULD be omitted
// per RFC 5035 sec. 3 to keep the encoding compact.

std::vector<uint8_t> buildSigningCertV2Attr(X509* cert)
{
    // 1. Hash the entire DER-encoded certificate with SHA-256
    auto certDer = derEncode(i2d_X509, cert);
    if (certDer.empty())
        throw std::runtime_error("i2d_X509() failed: " + opensslError());

    auto certHash = sha256(certDer);

    // 2. Build IssuerSerial — shared with the XAdES xades:IssuerSerialV2
    //    element, which carries the base64 of these same octets.
    auto issuerSerial = buildIssuerSerialDer(cert);

    // 3. Build ESSCertIDv2
    //    For SHA-256 default: omit hashAlgorithm field
    //    certHash = OCTET STRING
    auto certHashOctet = derOctetString(certHash);

    std::vector<uint8_t> essCertIdV2Content;
    essCertIdV2Content.insert(essCertIdV2Content.end(), certHashOctet.begin(), certHashOctet.end());
    essCertIdV2Content.insert(essCertIdV2Content.end(), issuerSerial.begin(), issuerSerial.end());

    auto essCertIdV2 = derWrap(0x30, essCertIdV2Content);

    // 4. Build SEQUENCE OF ESSCertIDv2 (just one entry)
    auto certsSeq = derWrap(0x30, essCertIdV2);

    // 5. Build SigningCertificateV2 = SEQUENCE { certs }
    auto signingCertV2 = derWrap(0x30, certsSeq);

    return signingCertV2;
}

// ---- reading and rewriting the DER of a SignedData ----

struct Tlv
{
    std::span<const uint8_t> whole;
    std::span<const uint8_t> content;
};

// The element at the start of @p rest, which moves past it.
Tlv takeTlv(std::span<const uint8_t>& rest)
{
    namespace ber = LibreSCRS::SmartCard::Internal;
    const auto tag = ber::tryParseTag(rest.data(), rest.size(), 0);
    const auto length = tag.ok ? ber::tryParseLength(rest.data(), rest.size(), tag.next) : ber::LengthResult{};
    if (!length.ok || length.length > rest.size() - length.next)
        throw std::runtime_error("malformed DER in a SignedData");
    const Tlv tlv{rest.first(length.next + length.length), rest.subspan(length.next, length.length)};
    rest = rest.subspan(tlv.whole.size());
    return tlv;
}

void append(std::vector<uint8_t>& out, std::span<const uint8_t> bytes)
{
    out.insert(out.end(), bytes.begin(), bytes.end());
}

// The fields of a SignedData, RFC 5652 sec. 5.1, as slices of its encoding.
struct SignedDataFields
{
    std::span<const uint8_t> contentType; // of the ContentInfo
    std::span<const uint8_t> version;
    std::vector<std::span<const uint8_t>> middle; // digestAlgorithms to certificates
    Tlv signerInfos;
};

SignedDataFields signedDataFields(std::span<const uint8_t> cms)
{
    SignedDataFields fields;
    auto contentInfo = takeTlv(cms).content;
    fields.contentType = takeTlv(contentInfo).whole;
    auto explicitContent = takeTlv(contentInfo).content;
    auto signedData = takeTlv(explicitContent).content;
    fields.version = takeTlv(signedData).whole;
    while (!signedData.empty()) {
        const auto field = takeTlv(signedData);
        if (signedData.empty())
            fields.signerInfos = field;
        else
            fields.middle.push_back(field.whole);
    }
    return fields;
}

constexpr uint8_t kCrlsTag = 0xA1; // SignedData.crls [1]; also RevocationInfoChoice.other [1]

// The members of SignedData.crls for @p revData, RFC 5652 sec. 10.2.1: a CRL
// as it is, an OCSP response as `other` with id-ri-ocsp-response (RFC 5940).
// A CAdES baseline signature carries its evidence there and nowhere else: the
// revocation-values attribute is not allowed in one (ETSI EN 319 122-1
// sec. 6.3).
std::vector<std::vector<uint8_t>> revocationInfoChoices(const RevocationData& revData)
{
    // 1.3.6.1.5.5.7.16.2
    static constexpr uint8_t kOcspResponseOid[] = {0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x10, 0x02};
    auto choices = revData.crls;
    for (const auto& ocsp : revData.ocspResponses) {
        std::vector<uint8_t> other(std::begin(kOcspResponseOid), std::end(kOcspResponseOid));
        append(other, ocsp);
        choices.push_back(derWrap(kCrlsTag, other));
    }
    // A DER SET OF. The bytes are compared here and not by the vector's own
    // operator<=>, on which GCC 13 raises a false -Wstringop-overread.
    std::ranges::sort(choices, [](const auto& a, const auto& b) {
        return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
    });
    return choices;
}

// @p cms with @p choices as its SignedData.crls. OpenSSL has no call that adds
// an OCSP response there, so the field is written into the encoding.
std::vector<uint8_t> withRevocationInfo(std::vector<uint8_t> cms, const std::vector<std::vector<uint8_t>>& choices)
{
    if (choices.empty())
        return cms;
    const auto fields = signedDataFields(cms);

    std::vector<uint8_t> crls;
    bool other = false;
    for (const auto& choice : choices) {
        other = other || choice.front() == kCrlsTag;
        append(crls, choice);
    }

    std::vector<uint8_t> signedData;
    static constexpr uint8_t kVersion5[] = {0x02, 0x01, 0x05}; // RFC 5652 sec. 5.1, once `other` is present
    append(signedData, other ? std::span<const uint8_t>(kVersion5) : fields.version);
    for (const auto& field : fields.middle)
        append(signedData, field);
    append(signedData, derWrap(kCrlsTag, crls));
    append(signedData, fields.signerInfos.whole);

    std::vector<uint8_t> contentInfo(fields.contentType.begin(), fields.contentType.end());
    append(contentInfo, derWrap(0xA0, derSequence(signedData)));
    return derSequence(contentInfo);
}

// Get the CMS_SignerInfo at @p index (0-based) from a CMS structure.
//
// Positional lookup is only meaningful on a CMS that was just parsed: the
// SignedData signerInfos field is an ASN.1 SET OF, and DER requires SET OF
// members to be written in sorted-encoding order, so OpenSSL reorders them
// inside i2d_CMS_ContentInfo. An index is therefore valid against the DER a
// caller holds right now, and NOT across an encode. Callers that need to keep
// hold of one signer while the document changes must carry the
// CMS_SignerInfo* itself — see applyLevelUpgrades().
CMS_SignerInfo* signerInfoAt(CMS_ContentInfo* cms, int index)
{
    STACK_OF(CMS_SignerInfo)* signerInfos = CMS_get0_SignerInfos(cms);
    const int count = signerInfos ? sk_CMS_SignerInfo_num(signerInfos) : 0;
    if (count == 0)
        throw std::runtime_error("CMS has no SignerInfos");
    if (index < 0 || index >= count)
        throw std::runtime_error("CMS has no SignerInfo at index " + std::to_string(index));
    return sk_CMS_SignerInfo_value(signerInfos, index);
}

// An absent TSA URL is a caller error, not a document error: check it before
// touching the CMS bytes so it surfaces as InvalidInput even when the document
// is also malformed.
void requireTsaUrl(const TSAConfig& tsa, const char* levelName)
{
    if (tsa.url.empty())
        throw SignFailureException(SignFailureKind::InvalidInput,
                                   std::string("TSA URL is required for ") + levelName + " level");
}

// Attach the ESS signing-certificate-v2 signed attribute (ETSI EN 319 122-1
// §5.2.2) to @p si built over @p cert. Throws std::runtime_error on OpenSSL
// failure.
void attachSigningCertificateV2(CMS_SignerInfo* si, X509* cert)
{
    auto sigCertV2Der = buildSigningCertV2Attr(cert);

    Asn1ObjectPtr sigCertV2Oid(OBJ_txt2obj("1.2.840.113549.1.9.16.2.47", 1));
    if (!sigCertV2Oid)
        throw std::runtime_error("OBJ_txt2obj failed for signing-certificate-v2 OID");

    X509AttributePtr sigCertAttr(X509_ATTRIBUTE_create_by_OBJ(
        nullptr, sigCertV2Oid.get(), V_ASN1_SEQUENCE, sigCertV2Der.data(), static_cast<int>(sigCertV2Der.size())));
    if (!sigCertAttr)
        throw std::runtime_error("X509_ATTRIBUTE_create_by_OBJ() failed: " + opensslError());

    if (!CMS_signed_add1_attr(si, sigCertAttr.get()))
        throw std::runtime_error("CMS_signed_add1_attr() failed: " + opensslError());
}

// Add an unsigned attribute to a CMS_SignerInfo
void addUnsignedAttr(CMS_SignerInfo* si, const char* oid, const std::vector<uint8_t>& value)
{
    Asn1ObjectPtr obj(OBJ_txt2obj(oid, 1));
    if (!obj)
        throw std::runtime_error(std::string("OBJ_txt2obj failed for OID: ") + oid);

    Asn1StringPtr str(ASN1_STRING_new());
    if (!str)
        throw std::runtime_error("ASN1_STRING_new() failed");
    ASN1_STRING_set(str.get(), value.data(), static_cast<int>(value.size()));

    // CMS_unsigned_add1_attr_by_OBJ adds a copy, we free our originals
    X509AttributePtr attr(X509_ATTRIBUTE_create_by_OBJ(nullptr, obj.get(), V_ASN1_SEQUENCE,
                                                       const_cast<unsigned char*>(ASN1_STRING_get0_data(str.get())),
                                                       ASN1_STRING_length(str.get())));

    if (!attr)
        throw std::runtime_error("X509_ATTRIBUTE_create_by_OBJ() failed: " + opensslError());

    if (!CMS_unsigned_add1_attr(si, attr.get()))
        throw std::runtime_error("CMS_unsigned_add1_attr() failed: " + opensslError());
}

} // namespace

// ---- signBB ----

std::vector<uint8_t> CAdESModule::signBB(const std::vector<uint8_t>& data, SigningKey& key,
                                         SigningTimeAttribute signingTime)
{
    // 1. Get signer certificate from key
    auto certDer = key.certificate();
    if (certDer.empty())
        throw std::runtime_error("the signing key carries no certificate");

    X509Ptr signerCert = parseCert(certDer);

    // 2. Create an EVP_PKEY backed by the signing key.
    //    This key has the cert's public key but delegates sign() to the card.
    //    OpenSSL CMS API uses it transparently — no workarounds needed.
    //    The lease keeps the provider loaded until pkey, declared after it,
    //    is gone; keyFailure, declared before it too, receives what the key
    //    throws while OpenSSL signs.
    SigningProviderLease provider;
    std::exception_ptr keyFailure;
    EvpPkeyPtr pkey(createSigningEvpKey(provider, key, signerCert.get(), keyFailure).release());

    // 3. Create CMS SignedData with the PKCS#11-backed key.
    //    OpenSSL handles content-type, message-digest, and signing-time
    //    signed attributes automatically. We add signing-certificate-v2 manually.
    BioPtr dataBio(BIO_new_mem_buf(data.data(), static_cast<int>(data.size())));
    if (!dataBio)
        throw std::runtime_error("BIO_new_mem_buf() failed");

    // CMS_NO_SIGNING_TIME is what keeps CMS_SignerInfo_sign (reached through
    // CMS_final below) from minting a signing-time attribute of its own:
    // OpenSSL adds one whenever the attribute is absent and the flag is not
    // set. PAdES needs it gone; CAdES needs it there.
    unsigned int flags = CMS_PARTIAL | CMS_BINARY | CMS_DETACHED | CMS_NOSMIMECAP;
    if (signingTime == SigningTimeAttribute::Omit)
        flags |= CMS_NO_SIGNING_TIME;

    // Create empty CMS (no signer yet)
    CmsPtr cms(CMS_sign(nullptr, nullptr, nullptr, dataBio.get(), flags));
    if (!cms)
        throw std::runtime_error("CMS_sign() failed: " + opensslError());

    // Add signer with explicit digest. CMS_add1_signer compares the
    // certificate's key with pkey by EVP_PKEY_eq, and the provider's keymgmt
    // exports the public key of that same certificate, so the comparison
    // always holds: it says nothing about the key on the card. Whether the
    // card signed with the certificate's key is checked on the signature
    // itself, in the SigningKey that produces it.
    CMS_SignerInfo* si = CMS_add1_signer(cms.get(), signerCert.get(), pkey.get(), EVP_sha256(), flags);
    if (!si)
        throw std::runtime_error("CMS_add1_signer() failed: " + opensslError());

    // 4. Add signing-certificate-v2 signed attribute (ETSI EN 319 122-1 §5.2.2)
    attachSigningCertificateV2(si, signerCert.get());

    // 5. Finalize — OpenSSL computes message-digest, adds signing-time
    //    (unless CMS_NO_SIGNING_TIME asked it not to),
    //    hashes signed attributes, and calls our PKCS#11-backed EVP_PKEY
    //    to produce the signature. All transparently.
    BioPtr dataBio2(BIO_new_mem_buf(data.data(), static_cast<int>(data.size())));
    if (!CMS_final(cms.get(), dataBio2.get(), nullptr, CMS_BINARY | CMS_DETACHED)) {
        // The key's own failure -- a refused PIN, a blocked card -- is all
        // OpenSSL could report as a failed signature.
        if (keyFailure)
            std::rethrow_exception(keyFailure);
        throw std::runtime_error("CMS_final() failed: " + opensslError());
    }

    // 6. Encode final CMS to DER
    return encodeCms(cms.get());
}

// ---- addTimestamp ----

namespace {

// Attach the RFC 3161 signature timestamp (ETSI EN 319 122-1 §5.3.1) to
// @p si. Operates on the live SignerInfo so the caller can target one signer
// of several — see signerInfoAt() on why an index cannot do that. @p stampChain,
// when given, receives TSAResult::signerChain.
void addTimestampTo(CMS_SignerInfo* si, const TSAConfig& tsa, std::vector<std::vector<uint8_t>>* stampChain)
{
    // Get the signature value to timestamp
    ASN1_OCTET_STRING* sigValue = CMS_SignerInfo_get0_signature(si);
    if (!sigValue)
        throw std::runtime_error("Cannot get signature value from SignerInfo");

    const unsigned char* sigData = ASN1_STRING_get0_data(sigValue);
    int sigLen = ASN1_STRING_length(sigValue);
    if (!sigData || sigLen <= 0)
        throw std::runtime_error("Signature value is empty");

    // Hash the signature value with SHA-256
    auto sigHash = sha256(sigData, static_cast<size_t>(sigLen));

    // Request timestamp from TSA
    TSAClient tsaClient;
    auto tsaResult = tsaClient.timestamp(sigHash, toTsaRequest(tsa));
    if (!tsaResult.success)
        throw SignFailureException(SignFailureKind::TsaUnreachable, "TSA timestamp failed: " + tsaResult.errorMessage);

    // Add as unsigned attribute: id-smime-aa-signatureTimeStamp (1.2.840.113549.1.9.16.2.14)
    addUnsignedAttr(si, "1.2.840.113549.1.9.16.2.14", tsaResult.token);
    if (stampChain)
        *stampChain = std::move(tsaResult.signerChain);
}

} // namespace

// UNION, never replace: the set is shared by every signer, so evicting an
// entry would strip path material a prior signer's verifier still needs.
// CMS_add1_cert is idempotent on a certificate already in the set, so
// overlapping chains between signers collapse instead of duplicating.
void addCertificateChainTo(CMS_ContentInfo* cms, const std::vector<std::vector<uint8_t>>& chainDer)
{
    // chainDer[0] is a leaf already carried: the signer's, which CMS_add1_signer
    // placed in the SignedData certificates set, or a time-stamping one, in its
    // own token. Embed the remaining path (issuing CA up to the trust anchor)
    // so a B-LT signature carries the certificates a verifier needs to build
    // the path without external fetching.
    for (std::size_t i = 1; i < chainDer.size(); ++i) {
        X509Ptr cert = parseCert(chainDer[i]);
        if (cert && CMS_add1_cert(cms, cert.get()) != 1)
            throw std::runtime_error("CMS_add1_cert() failed: " + opensslError());
    }
}

// ---- byte-oriented wrapper ----
//
// Single-signer entry point kept for the PAdES path, which embeds a CMS built
// one signature at a time. It parses, resolves signer 0 — unambiguous on a
// single-signer CMS — delegates to the core above, and re-encodes.

std::vector<uint8_t> CAdESModule::addTimestamp(const std::vector<uint8_t>& cmsBytes, const TSAConfig& tsa,
                                               std::vector<std::vector<uint8_t>>* stampChain)
{
    requireTsaUrl(tsa, "B-T");
    CmsPtr cms = parseCms(cmsBytes);
    addTimestampTo(signerInfoAt(cms.get(), 0), tsa, stampChain);
    return encodeCms(cms.get());
}

// ---- archive timestamp ----

// Build a DER-encoded SEQUENCE OF OCTET STRING from a vector of hashes.
std::vector<uint8_t> buildSequenceOfOctetStrings(const std::vector<std::vector<uint8_t>>& hashes)
{
    std::vector<uint8_t> inner;
    for (auto& hash : hashes) {
        auto os = ::libresign::derOctetString(hash);
        inner.insert(inner.end(), os.begin(), os.end());
    }
    return ::libresign::derSequence(inner);
}

// Build the ATSHashIndexV3 ASN.1 structure per ETSI EN 319 122-1 section 5.5.2:
// ATSHashIndexV3 ::= SEQUENCE {
//     hashIndAlgorithm              AlgorithmIdentifier,
//     certificatesHashIndex         SEQUENCE OF OCTET STRING,
//     crlsHashIndex                 SEQUENCE OF OCTET STRING,
//     unsignedAttrValuesHashIndex   SEQUENCE OF OCTET STRING
// }
std::vector<uint8_t> buildAtsHashIndex(const std::vector<std::vector<uint8_t>>& certHashes,
                                       const std::vector<std::vector<uint8_t>>& crlHashes,
                                       const std::vector<std::vector<uint8_t>>& attrHashes)
{
    // SHA-256 AlgorithmIdentifier DER: SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL }
    static const uint8_t sha256AlgId[] = {0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                          0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00};

    auto certSeq = buildSequenceOfOctetStrings(certHashes);
    auto crlSeq = buildSequenceOfOctetStrings(crlHashes);
    auto attrSeq = buildSequenceOfOctetStrings(attrHashes);

    // Build outer SEQUENCE content
    std::vector<uint8_t> content;
    content.insert(content.end(), std::begin(sha256AlgId), std::end(sha256AlgId));
    content.insert(content.end(), certSeq.begin(), certSeq.end());
    content.insert(content.end(), crlSeq.begin(), crlSeq.end());
    content.insert(content.end(), attrSeq.begin(), attrSeq.end());

    return ::libresign::derSequence(content);
}

namespace {

// The fields of the only SignerInfo of @p cms from version to signature, as
// they stand in its encoding: everything but the unsigned attributes.
std::vector<uint8_t> signerInfoToSignature(const std::vector<uint8_t>& cms)
{
    auto signerInfos = signedDataFields(cms).signerInfos.content;
    const auto fields = takeTlv(signerInfos).content;
    auto rest = fields;
    constexpr int kFields = 6; // version, sid, digestAlgorithm, signedAttrs, signatureAlgorithm, signature
    for (int i = 0; i < kFields; ++i)
        takeTlv(rest);
    const auto taken = fields.first(fields.size() - rest.size());
    return {taken.begin(), taken.end()};
}

// Attach an archive-time-stamp-v3 (ETSI EN 319 122-1 sec. 5.5.3) to @p si over
// @p data, the signed document, and @p choices, the members of
// SignedData.crls.
//
// The token covers the certificates, the revocation data and the unsigned
// attributes through a hash index it carries itself, as its own unsigned
// attribute; a verifier looks each hash up, so the order of the index is free.
// The index names what is in the SignedData at this moment: adding to those
// fields later is allowed, taking from them is not.
//
// Returns TSAResult::signerChain of the token.
std::vector<std::vector<uint8_t>> addArchiveTimestampTo(CMS_ContentInfo* cms, CMS_SignerInfo* si,
                                                        const std::vector<uint8_t>& data,
                                                        const std::vector<std::vector<uint8_t>>& choices,
                                                        const TSAConfig& tsa)
{
    // signerInfoToSignature() reads the encoding, where a SignerInfo is found
    // by position alone.
    STACK_OF(CMS_SignerInfo)* signers = CMS_get0_SignerInfos(cms);
    if (!signers || sk_CMS_SignerInfo_num(signers) != 1 || sk_CMS_SignerInfo_value(signers, 0) != si)
        throw std::runtime_error("An archive timestamp requires a single-signer SignedData whose SignerInfo is the "
                                 "upgrade target");

    // 1. The hash index: certificates, revocation data, unsigned attributes.
    std::vector<std::vector<uint8_t>> certHashes;
    const X509StackOwningPtr certs(CMS_get1_certs(cms));
    for (int i = 0; certs && i < sk_X509_num(certs.get()); ++i)
        certHashes.push_back(sha256(derEncode(i2d_X509, sk_X509_value(certs.get(), i))));

    std::vector<std::vector<uint8_t>> crlHashes;
    for (const auto& choice : choices)
        crlHashes.push_back(sha256(choice));

    // One hash for every value of every attribute, over type and value.
    std::vector<std::vector<uint8_t>> attrHashes;
    for (int i = 0; i < CMS_unsigned_get_attr_count(si); ++i) {
        X509_ATTRIBUTE* attr = CMS_unsigned_get_attr(si, i);
        const auto type = derEncode(i2d_ASN1_OBJECT, X509_ATTRIBUTE_get0_object(attr));
        for (int v = 0; v < X509_ATTRIBUTE_count(attr); ++v) {
            auto typeAndValue = type;
            append(typeAndValue, derEncode(i2d_ASN1_TYPE, X509_ATTRIBUTE_get0_type(attr, v)));
            attrHashes.push_back(sha256(typeAndValue));
        }
    }
    const auto atsHashIndex = buildAtsHashIndex(certHashes, crlHashes, attrHashes);

    // 2. The message imprint: eContentType, the hash of the signed data, the
    //    SignerInfo without its unsigned attributes, the hash index.
    auto imprintInput = derEncode(i2d_ASN1_OBJECT, const_cast<ASN1_OBJECT*>(CMS_get0_eContentType(cms)));
    append(imprintInput, sha256(data));
    append(imprintInput, signerInfoToSignature(encodeCms(cms)));
    append(imprintInput, atsHashIndex);

    TSAClient tsaClient;
    auto tsaResult = tsaClient.timestamp(sha256(imprintInput), toTsaRequest(tsa));
    if (!tsaResult.success)
        throw SignFailureException(SignFailureKind::TsaUnreachable,
                                   "Archive TSA timestamp failed: " + tsaResult.errorMessage);

    // 3. ats-hash-index-v3 (0.4.0.19122.1.5) goes into the token, and the
    //    token into the signature: archive-time-stamp-v3, 0.4.0.1733.2.4.
    CmsPtr token = parseCms(tsaResult.token);
    addUnsignedAttr(signerInfoAt(token.get(), 0), "0.4.0.19122.1.5", atsHashIndex);
    addUnsignedAttr(si, "0.4.0.1733.2.4", encodeCms(token.get()));
    return std::move(tsaResult.signerChain);
}

// ---- the level-upgrade ladder ----
//
// The ONE definition of what each SignatureLevel adds on top of B-B.
//
// Everything runs against the live @p cms / @p si: a signer is identified by
// pointer, never by position. The SignedData signerInfos field is an ASN.1
// SET OF, so i2d_CMS_ContentInfo writes its members in sorted-encoding order
// rather than insertion order — a position obtained before an encode does not
// survive it, and shifts again whenever a step changes a SignerInfo's encoding
// (adding a timestamp is exactly such a change). Encoding once, at the end,
// keeps @p si valid for the whole ladder.
//
// @p choices receives what the encoded document is to carry in
// SignedData.crls, see withRevocationInfo().
//
// Returns a failure result for the fail-closed policy stops, std::nullopt when
// the document reached @p level. Throws SignFailureException on TSA faults, and
// when revocation evidence is missing for a time-stamp.
std::optional<SigningResult> applyLevelUpgrades(CMS_ContentInfo* cms, CMS_SignerInfo* si,
                                                const std::vector<uint8_t>& data, SigningKey& key, SignatureLevel level,
                                                const TSAConfig& tsa, std::vector<std::vector<uint8_t>>& choices)
{
    // The B-T signature timestamp and B-LTA archive timestamp drive an RFC 3161
    // round-trip through TSAClient. A missing TSA URL or a failed round-trip
    // throws a typed SignFailureException (InvalidInput / TsaUnreachable) which
    // both callers map to the precise kind, so a failing TSA surfaces the same
    // way as on the XAdES / JAdES / PAdES paths. Every other throw from these
    // helpers (malformed SignerInfo, CMS encode, OpenSSL faults) is a plain
    // std::exception and falls through to EngineError.
    std::vector<std::vector<uint8_t>> stampChain;
    RevocationClient client(tsa);
    if (level >= SignatureLevel::B_T) {
        requireTsaUrl(tsa, "B-T");
        addTimestampTo(si, tsa, &stampChain);
    }

    if (level >= SignatureLevel::B_LT) {
        auto revData = collectRevocationData(key, client);
        if (auto failure = revocationFailClosed(revData))
            return failure;
        addRevocationData(revData, collectTimestampRevocationData(stampChain, revData, client));
        addCertificateChainTo(cms, key.certificateChain());
        addCertificateChainTo(cms, stampChain);
        choices = revocationInfoChoices(revData);
    }

    if (level >= SignatureLevel::B_LTA) {
        requireTsaUrl(tsa, "B-LTA");
        requireArchiveTimestampRevocation(addArchiveTimestampTo(cms, si, data, choices, tsa), stampChain, client);
    }

    return std::nullopt;
}

} // namespace

std::vector<uint8_t> addArchiveTimestampForTest(const std::vector<uint8_t>& cmsBytes, const std::vector<uint8_t>& data,
                                                const RevocationData& revData, const TSAConfig& tsa)
{
    requireTsaUrl(tsa, "B-LTA");
    CmsPtr cms = parseCms(cmsBytes);
    const auto choices = revocationInfoChoices(revData);
    addArchiveTimestampTo(cms.get(), signerInfoAt(cms.get(), 0), data, choices, tsa);
    return withRevocationInfo(encodeCms(cms.get()), choices);
}

// ---- sign (convenience) ----

SigningResult CAdESModule::sign(const std::vector<uint8_t>& data, SigningKey& key, SignatureLevel level,
                                const TSAConfig& tsa)
{
    if (data.empty())
        return makeFailure(SignFailureKind::InvalidDocument, "Input data is empty");

    try {
        auto cmsBytes = signBB(data, key, SigningTimeAttribute::Include);
        if (cmsBytes.empty())
            return makeFailure(SignFailureKind::OpensslError, "CAdES B-B signing produced empty output");

        // signBB emits exactly one SignerInfo, so index 0 names it
        // unambiguously. From here the ladder works on the live pointer.
        CmsPtr cms = parseCms(cmsBytes);
        std::vector<std::vector<uint8_t>> choices;
        if (auto failure = applyLevelUpgrades(cms.get(), signerInfoAt(cms.get(), 0), data, key, level, tsa, choices))
            return *failure;

        return makeSuccess(withRevocationInfo(encodeCms(cms.get()), choices));
    } catch (const SignFailureException& e) {
        // Typed failure (TSA unreachable / missing URL) — preserve its precise
        // kind. MUST precede the std::exception arm: SignFailureException
        // derives from std::runtime_error, so the generic arm would otherwise
        // collapse it back to EngineError.
        return makeFailure(e.kind, e.what());
    } catch (const std::exception& e) {
        return makeFailure(SignFailureKind::EngineError, std::string("CAdES error: ") + e.what());
    }
}

} // namespace libresign
