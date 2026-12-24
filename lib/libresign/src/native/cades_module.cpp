// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "native/cades_module.h"
#include "native/signing_key.h"
#include "native/signing_provider.h"
#include "native/tsa_client.h"
#include "der_utils.h"
#include "native_utils.h"

#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <climits>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtrCms.h>

using LibreSCRS::Internal::Crypto::Asn1ObjectPtr;
using LibreSCRS::Internal::Crypto::Asn1StringPtr;
using LibreSCRS::Internal::Crypto::BioPtr;
using LibreSCRS::Internal::Crypto::CmsPtr;
using LibreSCRS::Internal::Crypto::EvpPkeyPtr;
using LibreSCRS::Internal::Crypto::OcspBasicPtr;
using LibreSCRS::Internal::Crypto::OcspRespPtr;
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

// Build RevocationValues ASN.1 structure (OID 1.2.840.113549.1.9.16.2.24)
//
// RevocationValues ::= SEQUENCE {
//     crlVals   [0] SEQUENCE OF CertificateList OPTIONAL,
//     ocspVals  [1] SEQUENCE OF BasicOCSPResponse OPTIONAL
// }
std::vector<uint8_t> buildRevocationValues(const RevocationData& revData)
{
    std::vector<uint8_t> content;

    // crlVals [0] SEQUENCE OF CertificateList
    if (!revData.crls.empty()) {
        std::vector<uint8_t> crlSeqContent;
        for (const auto& crl : revData.crls)
            crlSeqContent.insert(crlSeqContent.end(), crl.begin(), crl.end());

        // SEQUENCE wrapper
        auto crlSeq = derWrap(0x30, crlSeqContent);

        // [0] EXPLICIT wrapper
        auto crlTagged = derWrap(0xA0, crlSeq);
        content.insert(content.end(), crlTagged.begin(), crlTagged.end());
    }

    // ocspVals [1] SEQUENCE OF BasicOCSPResponse
    if (!revData.ocspResponses.empty()) {
        std::vector<uint8_t> ocspSeqContent;
        for (const auto& ocsp : revData.ocspResponses) {
            const unsigned char* in = ocsp.data();
            OcspRespPtr response(d2i_OCSP_RESPONSE(nullptr, &in, static_cast<long>(ocsp.size())));
            OcspBasicPtr basic(response ? OCSP_response_get1_basic(response.get()) : nullptr);
            if (!basic)
                throw std::runtime_error("OCSP response carries no BasicOCSPResponse");
            const auto der = derEncode(i2d_OCSP_BASICRESP, basic.get());
            ocspSeqContent.insert(ocspSeqContent.end(), der.begin(), der.end());
        }

        // SEQUENCE wrapper
        auto ocspSeq = derWrap(0x30, ocspSeqContent);

        // [1] EXPLICIT wrapper
        auto ocspTagged = derWrap(0xA1, ocspSeq);
        content.insert(content.end(), ocspTagged.begin(), ocspTagged.end());
    }

    // Outer SEQUENCE
    return derSequence(content);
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
// of several — see signerInfoAt() on why an index cannot do that.
void addTimestampTo(CMS_SignerInfo* si, const TSAConfig& tsa)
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
}

// Attach the revocation values (ETSI EN 319 122-1 §5.4.2) to @p si.
void addRevocationDataTo(CMS_SignerInfo* si, const RevocationData& revData)
{
    if (revData.crls.empty() && revData.ocspResponses.empty())
        return; // nothing to add

    // Build RevocationValues ASN.1 and add as unsigned attribute
    // OID: id-smime-aa-ets-revValues (1.2.840.113549.1.9.16.2.24)
    auto revValues = buildRevocationValues(revData);
    addUnsignedAttr(si, "1.2.840.113549.1.9.16.2.24", revValues);
}

} // namespace

// UNION, never replace: the set is shared by every signer, so evicting an
// entry would strip path material a prior signer's verifier still needs.
// CMS_add1_cert is idempotent on a certificate already in the set, so
// overlapping chains between signers collapse instead of duplicating.
void addCertificateChainTo(CMS_ContentInfo* cms, const std::vector<std::vector<uint8_t>>& chainDer)
{
    // chainDer[0] is the signer leaf — CMS_add1_signer already placed it in the
    // SignedData certificates set. Embed the remaining path (issuing CA up to
    // the trust anchor) so a B-LT signature carries the certificates a verifier
    // needs to build the path without external fetching.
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

std::vector<uint8_t> CAdESModule::addTimestamp(const std::vector<uint8_t>& cmsBytes, const TSAConfig& tsa)
{
    requireTsaUrl(tsa, "B-T");
    CmsPtr cms = parseCms(cmsBytes);
    addTimestampTo(signerInfoAt(cms.get(), 0), tsa);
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

// Build the ATSHashIndex ASN.1 structure per ETSI EN 319 122-1 section 5.5.2:
// ATSHashIndex ::= SEQUENCE {
//     hashIndAlgorithm     AlgorithmIdentifier,
//     certificatesHashIndex  SEQUENCE OF OCTET STRING,
//     crlsHashIndex          SEQUENCE OF OCTET STRING,
//     unsignedAttrsHashIndex SEQUENCE OF OCTET STRING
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

// Attach the ats-hash-index-v3 and archive-timestamp unsigned attributes
// (ETSI EN 319 122-1 §5.5.2 / §5.5.4) to @p si.
//
// Note the asymmetry with the two cores above: the archive timestamp's message
// imprint is computed over the WHOLE SignedData — certificates and CRLs
// included — not just over @p si. That is why an archive timestamp cannot be
// minted for a signer appended to an existing document: adding a signer adds
// its certificate to the set the imprint covers, so the prior signers' archive
// timestamps would no longer describe the document they were computed over.
//
// The imprint is hashed over a re-parsed copy of @p cms rather than over the
// live structure. SignedData's certificates and crls fields, and a SignerInfo's
// unsignedAttrs, are ASN.1 SET OFs: DER writes SET OF members in sorted-encoding
// order, so i2d_CMS_ContentInfo sorts them on the way out and leaves the
// in-memory stacks in insertion order. Hashing the live stacks would describe an
// order the emitted document does not carry as soon as anything was added out of
// sorted order — which is exactly what the level ladder does when it embeds a
// certificate chain next to the signer's leaf — and the resulting imprint is
// then unreproducible for every verifier, which only ever sees the emitted DER.
// Encoding and re-parsing once here makes OpenSSL's own encoder the authority on
// that order; nothing below alters the certificates or the CRLs, so the copy's
// order is the order the final encode writes.
void addArchiveTimestampTo(CMS_ContentInfo* cms, CMS_SignerInfo* si, const TSAConfig& tsa)
{
    // Resolving the copy's signer by position is sound only on a single-signer
    // SignedData — and that is the only shape an archive timestamp is ever
    // minted for: signBB emits exactly one SignerInfo. State the invariant
    // instead of silently stamping an imprint that describes a different
    // signer's attributes.
    STACK_OF(CMS_SignerInfo)* signers = CMS_get0_SignerInfos(cms);
    if (!signers || sk_CMS_SignerInfo_num(signers) != 1 || sk_CMS_SignerInfo_value(signers, 0) != si)
        throw std::runtime_error("An archive timestamp requires a single-signer SignedData whose SignerInfo is the "
                                 "upgrade target");

    CmsPtr emitted = parseCms(encodeCms(cms));
    CMS_SignerInfo* emittedSi = signerInfoAt(emitted.get(), 0);

    // ETSI EN 319 122-1 section 5.5.2: build ats-hash-index-v3 by hashing
    // individual SignedData components (certificates, CRLs, unsigned attrs).

    // 1. Hash each certificate DER individually
    std::vector<std::vector<uint8_t>> certHashes;
    // get1: the caller owns the stack AND a reference to every certificate in
    // it, so this is the OWNING pointer -- the borrowed one would leak each
    // certificate, and nothing would say so.
    const X509StackOwningPtr certs(CMS_get1_certs(emitted.get()));
    if (certs) {
        for (int i = 0; i < sk_X509_num(certs.get()); ++i) {
            X509* cert = sk_X509_value(certs.get(), i);
            auto der = derEncode(i2d_X509, cert);
            if (!der.empty())
                certHashes.push_back(sha256(der));
        }
    }

    // 2. Hash each CRL DER individually
    std::vector<std::vector<uint8_t>> crlHashes;
    STACK_OF(X509_CRL)* crls = CMS_get1_crls(emitted.get());
    if (crls) {
        for (int i = 0; i < sk_X509_CRL_num(crls); ++i) {
            X509_CRL* crl = sk_X509_CRL_value(crls, i);
            auto der = derEncode(i2d_X509_CRL, crl);
            if (!der.empty())
                crlHashes.push_back(sha256(der));
        }
        sk_X509_CRL_pop_free(crls, X509_CRL_free);
    }

    // 3. Hash each unsigned attribute DER, excluding archive timestamps
    std::vector<std::vector<uint8_t>> attrHashes;
    // OID for id-aa-ets-archiveTimestampV3: 1.2.840.113549.1.9.16.2.48
    Asn1ObjectPtr archiveTstOid(OBJ_txt2obj("1.2.840.113549.1.9.16.2.48", 1));
    int attrCount = CMS_unsigned_get_attr_count(emittedSi);
    for (int i = 0; i < attrCount; ++i) {
        X509_ATTRIBUTE* attr = CMS_unsigned_get_attr(emittedSi, i);
        ASN1_OBJECT* attrObj = X509_ATTRIBUTE_get0_object(attr);
        // Skip existing archive timestamps
        if (OBJ_cmp(attrObj, archiveTstOid.get()) == 0)
            continue;
        auto der = derEncode(i2d_X509_ATTRIBUTE, attr);
        if (!der.empty())
            attrHashes.push_back(sha256(der));
    }

    // 4. Build ATSHashIndex attribute
    auto atsHashIndex = buildAtsHashIndex(certHashes, crlHashes, attrHashes);

    // 5. Build the archive timestamp message imprint per ETSI EN 319 122-1 §5.5.4:
    //    hash( signature_value || eContentType || eContent || certificates || crls || ats-hash-index-v3 )
    std::vector<uint8_t> archiveInput;

    // 5a. SignerInfo.signature value (raw octets)
    ASN1_OCTET_STRING* sigValue = CMS_SignerInfo_get0_signature(emittedSi);
    if (!sigValue)
        throw std::runtime_error("Cannot get signature value from SignerInfo");
    const unsigned char* sigData = ASN1_STRING_get0_data(sigValue);
    int sigLen = ASN1_STRING_length(sigValue);
    if (!sigData || sigLen <= 0)
        throw std::runtime_error("Signature value is empty");
    archiveInput.insert(archiveInput.end(), sigData, sigData + sigLen);

    // 5b. eContentType OID DER
    const ASN1_OBJECT* eContentType = CMS_get0_eContentType(emitted.get());
    if (eContentType) {
        auto eContentTypeDer = derEncode(i2d_ASN1_OBJECT, const_cast<ASN1_OBJECT*>(eContentType));
        if (!eContentTypeDer.empty())
            archiveInput.insert(archiveInput.end(), eContentTypeDer.begin(), eContentTypeDer.end());
    }

    // 5c. eContent (the signed data octets) — for detached signatures this
    //     is absent from the CMS structure, so we skip it when not present.
    ASN1_OCTET_STRING** eContentRef = CMS_get0_content(emitted.get());
    if (eContentRef && *eContentRef) {
        const unsigned char* eData = ASN1_STRING_get0_data(*eContentRef);
        int eLen = ASN1_STRING_length(*eContentRef);
        if (eData && eLen > 0)
            archiveInput.insert(archiveInput.end(), eData, eData + eLen);
    }

    // 5d. Certificate values (DER-encoded, in the order the document carries)
    // get1 again: owning, for the same reason as above.
    const X509StackOwningPtr certsForHash(CMS_get1_certs(emitted.get()));
    if (certsForHash) {
        for (int i = 0; i < sk_X509_num(certsForHash.get()); ++i) {
            X509* cert = sk_X509_value(certsForHash.get(), i);
            auto der = derEncode(i2d_X509, cert);
            if (!der.empty())
                archiveInput.insert(archiveInput.end(), der.begin(), der.end());
        }
    }

    // 5e. CRL values (DER-encoded, in the order the document carries)
    STACK_OF(X509_CRL)* crlsForHash = CMS_get1_crls(emitted.get());
    if (crlsForHash) {
        for (int i = 0; i < sk_X509_CRL_num(crlsForHash); ++i) {
            X509_CRL* crl = sk_X509_CRL_value(crlsForHash, i);
            auto der = derEncode(i2d_X509_CRL, crl);
            if (!der.empty())
                archiveInput.insert(archiveInput.end(), der.begin(), der.end());
        }
        sk_X509_CRL_pop_free(crlsForHash, X509_CRL_free);
    }

    // 5f. ats-hash-index-v3 DER
    archiveInput.insert(archiveInput.end(), atsHashIndex.begin(), atsHashIndex.end());

    auto archiveHash = sha256(archiveInput);
    TSAClient tsaClient;
    auto tsaResult = tsaClient.timestamp(archiveHash, toTsaRequest(tsa));
    if (!tsaResult.success)
        throw SignFailureException(SignFailureKind::TsaUnreachable,
                                   "Archive TSA timestamp failed: " + tsaResult.errorMessage);

    // 6. Add both attributes: ats-hash-index-v3 and archive timestamp
    // id-aa-ATSHashIndex: 0.4.0.1733.2.5
    addUnsignedAttr(si, "0.4.0.1733.2.5", atsHashIndex);
    // id-aa-ets-archiveTimestampV3: 1.2.840.113549.1.9.16.2.48
    addUnsignedAttr(si, "1.2.840.113549.1.9.16.2.48", tsaResult.token);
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
// Returns a failure result for the fail-closed policy stops, std::nullopt when
// the document reached @p level. Throws SignFailureException on TSA faults.
std::optional<SigningResult> applyLevelUpgrades(CMS_ContentInfo* cms, CMS_SignerInfo* si, SigningKey& key,
                                                SignatureLevel level, const TSAConfig& tsa)
{
    // The B-T signature timestamp and B-LTA archive timestamp drive an RFC 3161
    // round-trip through TSAClient. A missing TSA URL or a failed round-trip
    // throws a typed SignFailureException (InvalidInput / TsaUnreachable) which
    // both callers map to the precise kind, so a failing TSA surfaces the same
    // way as on the XAdES / JAdES / PAdES paths. Every other throw from these
    // helpers (malformed SignerInfo, CMS encode, OpenSSL faults) is a plain
    // std::exception and falls through to EngineError.
    if (level >= SignatureLevel::B_T) {
        requireTsaUrl(tsa, "B-T");
        addTimestampTo(si, tsa);
    }

    if (level >= SignatureLevel::B_LT) {
        auto revData = collectRevocationData(key, tsa);
        if (auto failure = revocationFailClosed(revData))
            return failure;
        addCertificateChainTo(cms, key.certificateChain());
        addRevocationDataTo(si, revData);
    }

    if (level >= SignatureLevel::B_LTA) {
        requireTsaUrl(tsa, "B-LTA");
        addArchiveTimestampTo(cms, si, tsa);
    }

    return std::nullopt;
}

} // namespace

std::vector<uint8_t> addArchiveTimestampForTest(const std::vector<uint8_t>& cmsBytes, const TSAConfig& tsa)
{
    requireTsaUrl(tsa, "B-LTA");
    CmsPtr cms = parseCms(cmsBytes);
    addArchiveTimestampTo(cms.get(), signerInfoAt(cms.get(), 0), tsa);
    return encodeCms(cms.get());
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
        if (auto failure = applyLevelUpgrades(cms.get(), signerInfoAt(cms.get(), 0), key, level, tsa))
            return *failure;

        return makeSuccess(encodeCms(cms.get()));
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
