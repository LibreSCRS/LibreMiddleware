// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "native/jades_module.h"
#include "native/depth_guard.h"
#include "native/signing_key.h"
#include "native/revocation_client.h"
#include "native/tsa_client.h"
#include "native_utils.h"

#include <json.hpp>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <cstring>
#include <ctime>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

using LibreSCRS::Internal::Crypto::X509Ptr;

namespace libresign {

namespace {

using namespace libresign::native_utils;
// Resolve base64urlEncode/base64urlDecode to the shared native_utils
// implementations without prefixing every call site.
using libresign::native_utils::base64urlDecode;
using libresign::native_utils::base64urlEncode;

// ---- Detect a JAdES JWS JSON General Serialization input ----
//
// Returns a parsed nlohmann::json if @p data is well-formed JSON with the
// minimum JWS JSON General Serialization shape — top-level object carrying
// a non-empty "signatures" array whose entries have "protected" and
// "signature" string fields (RFC 7515 §7.2.1). nullopt otherwise. This is
// the gate used to switch to parallel-sequential multi-sign mode.
//
// DoS hardening, against a document that is not to be trusted. Parsing stops at
// the first limit passed:
//
// - the size, before anything is parsed. A national CRL is 30 MB, and base64
//   inside base64url makes 56 MB of it in every B-LT signature. The limit
//   admits a document with two of those, so a third signer can be added;
// - the number of JSON values, because one takes tens of bytes in memory for the
//   two or three it takes in the text. A signature of this engine has under
//   twenty. One of another program may hold its evidence as plain JSON, a few
//   values for each certificate, CRL and OCSP response, so hundreds; the limit
//   leaves room for tens of such signers;
// - the nesting depth. The deepest values JAdES defines are about ten levels
//   down.
inline constexpr size_t kMaxJwsInputBytes = 128ULL * 1024 * 1024; // 128 MiB
inline constexpr size_t kMaxJsonValues = 10'000;
inline constexpr int kMaxJsonDepth = 64;

struct JsonLimitPassed
{};

std::optional<nlohmann::json> tryParseJwsGeneral(const std::vector<uint8_t>& data)
{
    if (data.empty() || data.front() != '{' || data.size() > kMaxJwsInputBytes)
        return std::nullopt;
    nlohmann::json j;
    size_t values = 0;
    // Returning false would only drop the value and read on to the end.
    const auto check = [&values](int depth, nlohmann::json::parse_event_t event, nlohmann::json& /*parsed*/) {
        using Event = nlohmann::json::parse_event_t;
        if (event == Event::object_start || event == Event::array_start || event == Event::value)
            ++values;
        if (values > kMaxJsonValues || depth > kMaxJsonDepth)
            throw JsonLimitPassed{};
        return true;
    };
    try {
        j = nlohmann::json::parse(data.begin(), data.end(), check);
    } catch (const nlohmann::json::exception&) {
        return std::nullopt;
    } catch (const JsonLimitPassed&) {
        return std::nullopt;
    }
    if (!j.is_object() || !j.contains("signatures") || !j["signatures"].is_array() || j["signatures"].empty())
        return std::nullopt;
    for (const auto& s : j["signatures"]) {
        if (!s.is_object() || !s.contains("protected") || !s["protected"].is_string() || !s.contains("signature") ||
            !s["signature"].is_string())
            return std::nullopt;
    }
    return j;
}

// ---- Determine JWS algorithm from certificate key ----
//
// JWS (RFC 7518 §3.4) defines exactly three ECDSA "alg" values:
//   ES256 → NIST P-256 (secp256r1 / prime256v1)
//   ES384 → NIST P-384 (secp384r1)
//   ES512 → NIST P-521 (secp521r1)
//
// No standard "alg" exists for Brainpool, sect*, or other curves. Signing
// with a non-NIST curve would require inventing a custom alg value that
// conforming JAdES validators (DSS, ETSI test bench, Adobe) will reject —
// so we throw on unknown curves rather than producing a non-interoperable
// signature. CAdES/PAdES/XAdES paths are unaffected (they go through
// OpenSSL CMS / XMLDSig abstractions that handle any curve OpenSSL knows).
std::string jwsAlgorithm(X509* cert)
{
    EVP_PKEY* pkey = X509_get0_pubkey(cert);
    if (!pkey)
        throw std::runtime_error("Cannot extract public key from certificate");

    int keyType = EVP_PKEY_base_id(pkey);
    if (keyType == EVP_PKEY_RSA)
        return "RS256";
    if (keyType == EVP_PKEY_EC) {
        // Determine curve — explicit match for ES256/384/512. Do NOT
        // fall through to "ES256" on unknown curve: a P-384 or P-521 key
        // signed with alg=ES256 produces a raw signature of the wrong
        // length and an invalid JWS. Throw so the caller sees the
        // misconfiguration instead of shipping a broken signature.
        size_t groupLen = 0;
        char groupName[64] = {};
        if (!EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, groupName, sizeof(groupName), &groupLen))
            throw std::runtime_error("JAdES: failed to read EC curve name from public key");

        // OpenSSL's OSSL_PKEY_PARAM_GROUP_NAME returns `P-256` for the SECG
        // friendly name or `prime256v1`/`secp256r1` for the canonical names
        // (see obj_mac.h). `prime384v1` and `prime521v1` aliases do NOT
        // exist in OpenSSL — those curves are only `P-384`/`secp384r1` and
        // `P-521`/`secp521r1` respectively. Tested against OpenSSL 3.5.
        std::string curve(groupName, groupLen);
        if (curve == "P-256" || curve == "secp256r1" || curve == "prime256v1")
            return "ES256";
        if (curve == "P-384" || curve == "secp384r1")
            return "ES384";
        if (curve == "P-521" || curve == "secp521r1")
            return "ES512";
        throw std::runtime_error("JAdES: unsupported EC curve '" + curve + "' (expected P-256, P-384, or P-521)");
    }
    throw std::runtime_error("Unsupported key type for JAdES signing");
}

// ---- Build x5c array: base64 DER certs (standard base64, NOT base64url) ----

nlohmann::json buildX5c(SigningKey& key)
{
    auto chain = key.certificateChain();
    nlohmann::json x5c = nlohmann::json::array();
    for (const auto& certDer : chain)
        x5c.push_back(base64Encode(certDer));
    return x5c;
}

// ---- JWS JSON Serialization ----

struct JwsComponents
{
    std::string protectedHeader;      // base64url-encoded
    std::string payload;              // base64url-encoded (or empty for detached)
    std::string signature;            // base64url-encoded
    nlohmann::json unprotectedHeader; // optional, for etsiU
};

std::string serializeJws(const JwsComponents& jws)
{
    nlohmann::json j;
    // Per RFC 7797 §4.2 and RFC 7515 §7.2, the JWS JSON Serialization
    // "payload" field MUST be omitted (not present-but-empty) when the
    // signed content is detached. Strict JAdES validators (DSS, ETSI
    // test bench) reject empty-string payloads on detached signatures.
    if (!jws.payload.empty())
        j["payload"] = jws.payload;

    nlohmann::json sig;
    sig["protected"] = jws.protectedHeader;
    sig["signature"] = jws.signature;

    if (!jws.unprotectedHeader.empty())
        sig["header"] = jws.unprotectedHeader;

    j["signatures"] = nlohmann::json::array({sig});
    return j.dump();
}

// ---- Core B-B JWS construction (one signer over @p payload) ----
//
// Factored from JAdESModule::sign() so that the multi-signer entry point
// (appendSigner — DETACHED branch) can build a fresh JWS entry over the
// same detached payload without recursing through the prior-JWS detection
// in sign(). Returns `JwsComponents` populated with the new signer's
// protected header (base64url), payload (base64url for ENVELOPED, empty
// for DETACHED), and signature (base64url). Throws std::runtime_error on
// PKCS#11 / certificate / curve failures; callers wrap in try/catch and
// convert to SigningResult.
JwsComponents buildJwsBB(const std::vector<uint8_t>& payload, bool isDetached, SigningKey& key)
{
    auto certDer = key.certificate();
    if (certDer.empty())
        throw std::runtime_error("the signing key carries no certificate");

    X509Ptr cert = parseCert(certDer);
    std::string alg = jwsAlgorithm(cert.get());

    nlohmann::json header;
    header["alg"] = alg;
    header["x5c"] = buildX5c(key);
    // ETSI TS 119 182-1 §5.2.2 — the signing-certificate reference MUST
    // be present in the protected header (either x5t#S256 or sigX5ts) for
    // a JAdES baseline signature. DSS classifies signatures without it
    // as JSON_NOT_ETSI even when x5c carries the same cert; emit the
    // base64url-encoded SHA-256 of the signer cert DER alongside x5c so
    // strict validators promote the signature to JAdES_BASELINE_B.
    auto signerCertHash = sha256(certDer);
    header["x5t#S256"] = base64urlEncode(signerCertHash);

    // ETSI TS 119 182-1 (v1.2.1 2024-07) replaces the previous sigT
    // claimed-signing-time header with the RFC 7519 iat (Issued At)
    // numeric date claim. DSS 6.4 dropped sigT support after
    // 2025-05-15 — emitting sigT classifies the signature as
    // JSON_NOT_ETSI. iat is a registered JWS Claim Name, so it does
    // not need to appear in the crit array.
    header["iat"] = static_cast<int64_t>(std::time(nullptr));

    if (isDetached) {
        header["b64"] = false;
        header["crit"] = nlohmann::json::array({"b64"});
    }

    std::string headerJson = header.dump();
    std::string protectedB64 = base64urlEncode(headerJson);

    // RFC 7797: detached b64=false MUST omit the payload field in serialization;
    // ENVELOPED encodes the payload as base64url.
    std::string payloadB64 = isDetached ? std::string{} : base64urlEncode(payload);

    // Signing input per RFC 7797:
    //   ENVELOPED (b64=true):  base64urlEncode(header) + "." + base64urlEncode(payload)
    //   DETACHED  (b64=false): base64urlEncode(header) + "." + raw_payload_octets
    std::string signingInput;
    if (isDetached) {
        signingInput = protectedB64 + ".";
        signingInput.append(reinterpret_cast<const char*>(payload.data()), payload.size());
    } else {
        signingInput = protectedB64 + "." + payloadB64;
    }

    // Hash with the algorithm matching the JWS "alg" (RFC 7518 §3.4).
    std::vector<uint8_t> inputHash;
    std::string hashAlgo;
    if (alg == "ES384") {
        inputHash = sha384(signingInput);
        hashAlgo = "SHA384";
    } else if (alg == "ES512") {
        inputHash = sha512(signingInput);
        hashAlgo = "SHA512";
    } else {
        inputHash = sha256(signingInput);
        hashAlgo = "SHA256";
    }

    // Pass raw to-be-signed bytes so hash-on-card SSCDs can use the combined
    // CKM_SHA*_RSA_PKCS mechanism; legacy cards fall through to the pre-built
    // DigestInfo path inside the key's sign.
    const std::span<const uint8_t> signingInputSpan{reinterpret_cast<const uint8_t*>(signingInput.data()),
                                                    signingInput.size()};
    auto signatureBytes = signHashWithKey(key, cert.get(), inputHash, hashAlgo, signingInputSpan);
    if (signatureBytes.empty())
        throw std::runtime_error("the signing key returned an empty signature");

    JwsComponents jws;
    jws.protectedHeader = protectedB64;
    jws.payload = payloadB64;
    jws.signature = base64urlEncode(signatureBytes);
    return jws;
}

// The rVals object (ETSI TS 119 182-1) for @p revData; empty without any.
nlohmann::json revocationValues(const RevocationData& revData)
{
    const auto encapsulated = [](const std::vector<std::vector<uint8_t>>& ders) {
        nlohmann::json values = nlohmann::json::array();
        for (const auto& der : ders)
            values.push_back({{"val", base64Encode(der)}});
        return values;
    };
    nlohmann::json rVals = nlohmann::json::object();
    if (!revData.crls.empty())
        rVals["crlVals"] = encapsulated(revData.crls);
    if (!revData.ocspResponses.empty())
        rVals["ocspVals"] = encapsulated(revData.ocspResponses);
    return rVals;
}

// ---- etsiU level upgrades (ETSI TS 119 182-1 §5.3) ----
//
// The ONE definition of what each SignatureLevel adds on top of B-B, shared by
// sign() and appendSigner() so the two entry points cannot drift apart.
//
// Every component lands in @p entry's own unprotected header, which
// serializeJws / appendSigner emit as that signature's `header` member.
// Per-signature placement is what TS 119 182-1 requires: a document-level
// etsiU would be attributed to every signer, including prior ones whose
// PKCS#11 sessions the caller no longer holds.
//
// Returns a failure result for the fail-closed policy stops, std::nullopt when
// @p entry reached @p level.
//
// A component is written as the base64url string of its JSON, and always the
// same way: the array may not mix the two forms, and the archive time-stamp
// covers a component as written, with no JSON canonicalization for a validator
// to disagree on. @p payload is the detached content; without it the entry's
// own payload is what was signed.
std::optional<SigningResult> applyEtsiU(JwsComponents& entry, std::span<const uint8_t> payload, SigningKey& key,
                                        SignatureLevel level, const TSAConfig& tsa)
{
    const auto addComponent = [&entry](const char* name, nlohmann::json value) {
        entry.unprotectedHeader["etsiU"].push_back(base64urlEncode(nlohmann::json{{name, std::move(value)}}.dump()));
    };
    const auto stampContainer = [](const std::vector<uint8_t>& token) {
        return nlohmann::json{{"tstTokens", nlohmann::json::array({{{"val", base64Encode(token)}}})}};
    };
    std::vector<std::vector<uint8_t>> stampChain;
    std::vector<uint8_t> stampToken;
    RevocationClient client(tsa);

    // B-T: add signature timestamp
    if (level >= SignatureLevel::B_T) {
        if (tsa.url.empty())
            return makeFailure(SignFailureKind::InvalidInput, "TSA URL is required for B-T level or above");

        // Per ETSI TS 119 182-1 §5.1.10, the sigTst message imprint is
        // computed over the base64url-encoded JWS signature value as
        // ASCII octets — NOT the raw decoded signature bytes. We
        // already have `entry.signature` set to base64urlEncode(signatureBytes)
        // above; hash those octets.
        auto sigHash = sha256(reinterpret_cast<const uint8_t*>(entry.signature.data()), entry.signature.size());

        TSAClient tsaClient;
        auto tsaResult = tsaClient.timestamp(sigHash, toTsaRequest(tsa));
        if (!tsaResult.success)
            return makeFailure(SignFailureKind::TsaUnreachable, "TSA timestamp failed: " + tsaResult.errorMessage);

        addComponent("sigTst", stampContainer(tsaResult.token));
        stampChain = std::move(tsaResult.signerChain);
        stampToken = std::move(tsaResult.token);
    }

    // B-LT: add revocation data
    if (level >= SignatureLevel::B_LT) {
        const auto revData = collectRevocationData(key, client);
        if (auto failure = revocationFailClosed(revData))
            return failure;

        // What the time-stamp needs beyond the signature's own evidence has its
        // own component, immediately after the time-stamp (ETSI TS 119 182-1
        // clause 5.3.6.1).
        nlohmann::json stampData;
        for (const auto& cert : timestampCertificatesToAdd(stampChain, stampToken, key.certificateChain()))
            stampData["xVals"].push_back({{"x509Cert", {{"val", base64Encode(cert)}}}});
        if (auto rVals = revocationValues(collectTimestampRevocationData(stampChain, revData, client)); !rVals.empty())
            stampData["rVals"] = std::move(rVals);
        if (!stampData.empty())
            addComponent("tstVD", std::move(stampData));
        if (auto rVals = revocationValues(revData); !rVals.empty())
            addComponent("rVals", std::move(rVals));
    }

    // B-LTA: add archive timestamp per ETSI TS 119 182-1 §5.3.6. The imprint
    // covers payload "." protected "." signature "." and then every etsiU
    // component as it is written; the payload is raw with b64=false, base64url
    // otherwise.
    if (level >= SignatureLevel::B_LTA) {
        std::string archiveInput = entry.payload;
        if (archiveInput.empty())
            archiveInput.append(reinterpret_cast<const char*>(payload.data()), payload.size());
        archiveInput += "." + entry.protectedHeader + "." + entry.signature + ".";
        for (const auto& component : entry.unprotectedHeader["etsiU"])
            archiveInput += component.get_ref<const std::string&>();

        TSAClient tsaClient;
        auto tsaResult = tsaClient.timestamp(sha256(archiveInput), toTsaRequest(tsa));
        if (!tsaResult.success)
            return makeFailure(SignFailureKind::TsaUnreachable,
                               "Archive TSA timestamp failed: " + tsaResult.errorMessage);
        requireArchiveTimestampRevocation(tsaResult.signerChain, stampChain, client);
        addComponent("arcTst", stampContainer(tsaResult.token));
    }

    return std::nullopt;
}

} // namespace

// ---- JAdESModule::sign ----

SigningResult JAdESModule::sign(const std::vector<uint8_t>& data, const std::string& fileName, SigningKey& key,
                                SignatureLevel level, SignaturePackaging packaging, const TSAConfig& tsa)
{
    if (data.empty())
        return makeFailure(SignFailureKind::InvalidDocument, "Input data is empty");

    try {
        // ---- Multi-sign branch (ETSI TS 119 182-1 / RFC 7515 §3.2) ----
        //
        // Inputs already shaped as a JWS JSON General Serialization are treated
        // as parallel-sequential signature requests: extract the prior payload,
        // mint a fresh signature over THAT payload, and append it to the
        // existing "signatures" array so the resulting JSON carries every
        // signer.
        //
        // Two prior-shape sub-cases:
        //
        //   (a) payload present + non-empty  → ENVELOPED prior signature.
        //       Recover the original from the payload field, recurse to
        //       sign that same bytes, lift the new signatures[0] entry
        //       into the prior document.
        //
        //   (b) payload absent (RFC 7797 §4.2 detached form) or empty
        //       → DETACHED prior signature. The original document is not
        //       inside the JWS so we cannot recover it from `data` alone
        //       — error explicitly rather than fall through to fresh-sign
        //       (which would silently produce a single-signer JWS over the
        //       prior JSON bytes, erasing the prior signer's meaning).
        //
        // Recursion depth: bounded at 1 via a thread_local counter. The
        // inner sign() call is invoked with the decoded payload, which in
        // theory could itself be a JWS-shaped JSON (a previously-signed
        // document re-signed as if it were source content). Without the
        // cap, an attacker could craft an N-level nested JWS that triggers
        // N PKCS#11 sign operations + N TSA round-trips on a single
        // user-PIN consent — a wedge for HSM signing quota abuse or paid
        // TSA over-billing.
        static thread_local int multiSignDepth = 0;
        if (auto prior = tryParseJwsGeneral(data); prior.has_value()) {
            if (multiSignDepth >= 1) {
                return makeFailure(SignFailureKind::PolicyViolation,
                                   "JAdES multi-sign: recursive depth exceeded (prior payload is itself a JWS — "
                                   "refusing to recurse to bound HSM sign quota and TSA round-trips)");
            }
            const bool hasPayload = prior->contains("payload") && (*prior)["payload"].is_string() &&
                                    !(*prior)["payload"].get<std::string>().empty();
            if (!hasPayload) {
                return makeFailure(SignFailureKind::InvalidDocument,
                                   "JAdES DETACHED multi-sign cannot recover the original document from the prior "
                                   "JWS (RFC 7797 §4.2 detached form omits the payload field). Sign the original "
                                   "document separately as a fresh single-signer JWS.");
            }
            std::string priorPayloadB64 = (*prior)["payload"].get<std::string>();
            std::vector<uint8_t> priorPayload = base64urlDecode(priorPayloadB64);
            if (priorPayload.empty())
                return makeFailure(SignFailureKind::InvalidDocument,
                                   "JAdES multi-sign: failed to decode prior payload (invalid base64url)");

            DepthGuard guard(multiSignDepth);
            // Recurse with the recovered payload as ENVELOPED. The inner call
            // emits a self-contained single-signer JWS over the same payload;
            // lift its sole signatures[0] entry into the prior document.
            SigningResult inner = sign(priorPayload, fileName, key, level, SignaturePackaging::Enveloped, tsa);
            if (!inner.success)
                return inner;
            nlohmann::json newJws;
            try {
                newJws = nlohmann::json::parse(inner.signedDocument.begin(), inner.signedDocument.end());
            } catch (const nlohmann::json::exception& e) {
                return makeFailure(SignFailureKind::JsonSerializationError,
                                   std::string("JAdES multi-sign: inner sign output is not valid JSON: ") + e.what());
            }
            if (!newJws.contains("signatures") || !newJws["signatures"].is_array() || newJws["signatures"].empty())
                return makeFailure(SignFailureKind::JsonSerializationError,
                                   "JAdES multi-sign: inner sign output lacks signatures[]");
            (*prior)["signatures"].push_back(newJws["signatures"][0]);
            std::string out = prior->dump();
            return makeSuccess(std::vector<uint8_t>(out.begin(), out.end()));
        }

        // 1. B-B JWS construction (cert load, algorithm, protected header,
        //    signing input, PKCS#11 sign). Factored into buildJwsBB so the
        //    DETACHED appendSigner branch can reuse the exact same primitive
        //    without recursing through the prior-JWS detection above.
        bool isDetached = (packaging == SignaturePackaging::Detached);
        JwsComponents jws = buildJwsBB(data, isDetached, key);

        // 2. Level upgrades, into this signature's own unprotected header.
        if (auto failure = applyEtsiU(jws, data, key, level, tsa))
            return *failure;

        // 3. Final serialization
        std::string result = serializeJws(jws);
        return makeSuccess(std::vector<uint8_t>(result.begin(), result.end()));

    } catch (const SignFailureException& e) {
        // A typed failure -- the key's verdict on the PIN among them -- keeps
        // its kind; the generic arm below would make it an engine error.
        return makeFailure(e.kind, e.what());
    } catch (const std::exception& e) {
        return makeFailure(SignFailureKind::EngineError, std::string("JAdES error: ") + e.what());
    }
}

// ---- JAdESModule::appendSigner ----

SigningResult JAdESModule::appendSigner(std::span<const uint8_t> prior, std::span<const uint8_t> originalDoc,
                                        const std::string& fileName, SigningKey& key, SignatureLevel level,
                                        const TSAConfig& tsa)
{
    (void)fileName; // JAdES does not carry a per-signer file name
    if (prior.empty())
        return makeFailure(SignFailureKind::InvalidDocument, "JAdES appendSigner: empty prior");

    // sigTst and rVals are per-signature etsiU components (ETSI TS 119 182-1
    // §5.3) and are applied to the appended entry's own unprotected header
    // below, leaving every prior entry untouched. arcTst is different: an
    // archive timestamp seals a document state, and appending a signature
    // entry changes that state for every signer already present, whose own
    // arcTst cannot be recomputed without their PKCS#11 sessions. Refuse
    // B-LTA rather than emit a document whose prior archive timestamps no
    // longer describe it — the same ceiling the CAdES append path applies.
    if (level > SignatureLevel::B_LT)
        return makeFailure(SignFailureKind::PolicyViolation,
                           "JAdES appendSigner: B-LTA is not supported for an appended signer — an archive "
                           "timestamp seals the document state, which appending a signature entry changes; "
                           "use B-LT or lower");

    try {
        // Parse prior JWS JSON General. Reuse tryParseJwsGeneral so we get
        // the same DoS guards (size cap + depth cap) and structural checks
        // ("signatures" array with "protected"+"signature" string members)
        // that the sign() multi-sign branch applies.
        std::vector<uint8_t> priorBytes(prior.begin(), prior.end());
        auto parsed = tryParseJwsGeneral(priorBytes);
        if (!parsed.has_value())
            return makeFailure(SignFailureKind::InvalidDocument,
                               "JAdES appendSigner: prior is not a well-formed JWS JSON General serialization");
        nlohmann::json priorJws = std::move(*parsed);

        // ENVELOPED prior carries the payload field (RFC 7515 §7.2.1);
        // DETACHED prior omits it (RFC 7797 §4.2).
        const bool isDetached = !priorJws.contains("payload");

        // Determine the bytes the new signer must sign — the SAME payload
        // every prior signer signed.
        std::vector<uint8_t> payload;
        if (isDetached) {
            if (originalDoc.empty())
                return makeFailure(
                    SignFailureKind::InvalidInput,
                    "JAdES DETACHED appendSigner requires originalDocument (RFC 7797 §4.2 omits payload)");
            payload.assign(originalDoc.begin(), originalDoc.end());
        } else {
            if (!priorJws["payload"].is_string())
                return makeFailure(SignFailureKind::InvalidDocument,
                                   "JAdES appendSigner: prior payload field is not a string");
            std::string priorPayloadB64 = priorJws["payload"].get<std::string>();
            payload = base64urlDecode(priorPayloadB64);
            if (payload.empty())
                return makeFailure(SignFailureKind::InvalidDocument,
                                   "JAdES appendSigner: failed to decode prior payload (invalid base64url)");
            // Optional integrity check: if the caller supplied originalDoc
            // for an ENVELOPED prior, assert it matches the decoded payload
            // byte-for-byte. Mismatch is a tampering / wrong-document hint
            // and the API contract says we reject with InvalidDocument.
            if (!originalDoc.empty()) {
                if (payload.size() != originalDoc.size() ||
                    std::memcmp(payload.data(), originalDoc.data(), payload.size()) != 0) {
                    return makeFailure(
                        SignFailureKind::InvalidDocument,
                        "JAdES appendSigner: originalDocument does not match the prior signers' payload");
                }
            }
        }

        // Build the new signer's B-B JWS components over the same payload.
        // buildJwsBB is the same primitive sign() uses for a fresh single-
        // signer JWS so the new entry is byte-compatible with the prior
        // entries (same alg selection, same x5c shape, same crit set).
        JwsComponents newJws = buildJwsBB(payload, isDetached, key);

        // Level upgrades for the NEW signer only, through the same ladder
        // sign() uses. Components land in newJws.unprotectedHeader, which
        // becomes this entry's `header` member below — the prior entries are
        // never read or rewritten.
        if (auto failure = applyEtsiU(newJws, payload, key, level, tsa))
            return *failure;

        // Append the new signature entry to signatures[]. Each entry is the
        // JWS JSON General per-signature object: {"protected", "signature",
        // optional "header"}. The top-level payload field stays as-is —
        // present for ENVELOPED, absent for DETACHED — so the output keeps
        // the prior packaging.
        nlohmann::json newEntry;
        newEntry["protected"] = newJws.protectedHeader;
        newEntry["signature"] = newJws.signature;
        if (!newJws.unprotectedHeader.empty())
            newEntry["header"] = newJws.unprotectedHeader;

        priorJws["signatures"].push_back(std::move(newEntry));

        std::string out = priorJws.dump();
        return makeSuccess(std::vector<uint8_t>(out.begin(), out.end()));

    } catch (const SignFailureException& e) {
        // A typed failure -- the key's verdict on the PIN among them -- keeps
        // its kind; the generic arm below would make it an engine error.
        return makeFailure(e.kind, e.what());
    } catch (const std::exception& e) {
        return makeFailure(SignFailureKind::EngineError, std::string("JAdES appendSigner error: ") + e.what());
    }
}

} // namespace libresign
