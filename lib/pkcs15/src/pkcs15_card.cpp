// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <smartcard/or_throw.h>
#include "docp_parser.h"

#include <LibreSCRS_internal/Hex.h>
#include <LibreSCRS_internal/Trace.h>
#include "pkcs15_card.h"
#include "pkcs15_parser.h"
#include "pkcs15_types.h"
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS_internal/SecureChannel/ISecureChannel.h>
#include <apdu.h>
#include <ber.h>
#include <ef_dir.h>
#include <smartcard/secure_buffer.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

#include "probe_trace.h"

namespace pkcs15 {

namespace {

// ISO 7816-4 READ BINARY short form: P1 bits 0–6 = offset high byte → max offset 32767.
constexpr size_t MAX_FILE_SIZE = 32767;

// AET SafeSign QSCD applet: a locked card answers SELECT AID with this prompt
// in the response body; an unlocked card answers with empty data. Detection
// keys strictly on this string, so the branch is inert for every other card.
constexpr std::string_view kAetAttestationPrompt = "authenticate yourself";

// Fixed software-attestation the AET SafeSign QSCD applet requires once per
// session before it will serve any file. PUT DATA (00 DA 01 00) body:
// "I am A.E.T. Europe B.V. SafeSign or BlueX approved software."
constexpr std::array<std::uint8_t, 60> kAetSoftwareAttestation = {
    0x49, 0x20, 0x61, 0x6D, 0x20, 0x41, 0x2E, 0x45, 0x2E, 0x54, 0x2E, 0x20, 0x45, 0x75, 0x72,
    0x6F, 0x70, 0x65, 0x20, 0x42, 0x2E, 0x56, 0x2E, 0x20, 0x53, 0x61, 0x66, 0x65, 0x53, 0x69,
    0x67, 0x6E, 0x20, 0x6F, 0x72, 0x20, 0x42, 0x6C, 0x75, 0x65, 0x58, 0x20, 0x61, 0x70, 0x70,
    0x72, 0x6F, 0x76, 0x65, 0x64, 0x20, 0x73, 0x6F, 0x66, 0x74, 0x77, 0x61, 0x72, 0x65, 0x2E,
};

// If a SELECT AID response carries the AET lock prompt, reply with the
// attestation PUT DATA so the applet unlocks for the rest of the session.
// No-op for any card that does not return that exact prompt. The prompt only
// appears while locked, so this fires at most once per session — a re-send
// would draw 6D00, which this guard prevents.
void maybeSendAetAttestation(LibreSCRS::SecureChannel::ISecureChannel& channel,
                             std::span<const std::uint8_t> selectResponse)
{
    if (selectResponse.empty()) // unlocked applet answers with empty data — nothing to do
        return;
    const std::string_view body(reinterpret_cast<const char*>(selectResponse.data()), selectResponse.size());
    if (body.find(kAetAttestationPrompt) == std::string_view::npos)
        return;

    LibreSCRS::SmartCard::Internal::APDUCommand cmd;
    cmd.cla = 0x00;
    cmd.ins = 0xDA; // PUT DATA
    cmd.p1 = 0x01;
    cmd.p2 = 0x00;
    cmd.data.assign(kAetSoftwareAttestation.begin(), kAetSoftwareAttestation.end());
    cmd.hasLe = false;

    const auto resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(cmd, LibreSCRS::CancelToken{}));
    if (!resp.isSuccess())
        std::clog << "pkcs15: AET attestation rejected SW=" << std::hex << resp.statusWord() << std::dec << '\n';
}

std::vector<uint8_t> computeHash(const EVP_MD* md, const std::vector<uint8_t>& data)
{
    std::vector<uint8_t> hash(static_cast<size_t>(EVP_MD_size(md)));
    unsigned int hLen = 0;
    auto ctx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || !EVP_DigestInit_ex(ctx.get(), md, nullptr) || !EVP_DigestUpdate(ctx.get(), data.data(), data.size()) ||
        !EVP_DigestFinal_ex(ctx.get(), hash.data(), &hLen))
        throw std::runtime_error("PKCS15: hash computation failed");
    hash.resize(hLen);
    return hash;
}

// MGF1 per RFC 8017 section B.2.1
std::vector<uint8_t> mgf1(const EVP_MD* md, const std::vector<uint8_t>& seed, size_t maskLen)
{
    std::vector<uint8_t> mask;
    mask.reserve(maskLen);
    for (uint32_t counter = 0; mask.size() < maskLen; ++counter) {
        std::vector<uint8_t> input = seed;
        input.push_back(static_cast<uint8_t>((counter >> 24) & 0xFF));
        input.push_back(static_cast<uint8_t>((counter >> 16) & 0xFF));
        input.push_back(static_cast<uint8_t>((counter >> 8) & 0xFF));
        input.push_back(static_cast<uint8_t>(counter & 0xFF));
        auto h = computeHash(md, input);
        mask.insert(mask.end(), h.begin(), h.end());
    }
    mask.resize(maskLen);
    return mask;
}

// PKCS#1 v1.5 padding: 00 01 FF...FF 00 || DigestInfo
// Some cards with RSA_RAW algo expect the full padded block, not just DigestInfo.
std::vector<uint8_t> applyPkcs1v15Padding(const std::vector<uint8_t>& digestInfo, uint16_t keySizeBits)
{
    size_t emLen = keySizeBits / 8;
    if (digestInfo.size() + 11 > emLen)
        throw std::runtime_error("PKCS15: key too short for PKCS#1 v1.5 padding");
    std::vector<uint8_t> em(emLen, 0xFF);
    em[0] = 0x00;
    em[1] = 0x01;
    em[emLen - digestInfo.size() - 1] = 0x00;
    std::copy(digestInfo.begin(), digestInfo.end(), em.end() - digestInfo.size());
    return em;
}

// EMSA-PSS-ENCODE per RFC 8017 section 9.1.1
// hash = Hash(M), already computed. sLen = salt length = hash length (standard).
std::vector<uint8_t> applyPssPadding(const std::vector<uint8_t>& hash, const EVP_MD* md, uint16_t keySizeBits)
{
    size_t hLen = static_cast<size_t>(EVP_MD_size(md));
    size_t emLen = keySizeBits / 8;
    // Salt length = hash length per RFC 8017 section 9.1 Note 1 (standard PSS)
    size_t sLen = hLen;

    if (emLen < hLen + sLen + 2)
        throw std::runtime_error("PKCS15: key too short for PSS padding");

    // Generate random salt
    std::vector<uint8_t> salt(sLen);
    if (RAND_bytes(salt.data(), static_cast<int>(sLen)) != 1)
        throw std::runtime_error("PKCS15: RAND_bytes failed");

    // M' = 00 00 00 00 00 00 00 00 || hash || salt
    std::vector<uint8_t> mPrime(8, 0x00);
    mPrime.insert(mPrime.end(), hash.begin(), hash.end());
    mPrime.insert(mPrime.end(), salt.begin(), salt.end());

    auto H = computeHash(md, mPrime);

    // DB = PS || 0x01 || salt  (PS = zero padding)
    size_t dbLen = emLen - hLen - 1;
    std::vector<uint8_t> DB(dbLen, 0x00);
    DB[dbLen - sLen - 1] = 0x01;
    std::copy(salt.begin(), salt.end(), DB.begin() + static_cast<ptrdiff_t>(dbLen - sLen));

    // dbMask = MGF1(H, dbLen)
    auto dbMask = mgf1(md, H, dbLen);

    // maskedDB = DB XOR dbMask
    for (size_t i = 0; i < dbLen; ++i)
        DB[i] ^= dbMask[i];

    // Clear leftmost bits: 8*emLen - emBits (for keySizeBits that are byte-aligned, this is 0)
    size_t emBits = keySizeBits - 1; // RSA modulus is keySizeBits, emBits = emLen*8 - 1 for MSB
    size_t zeroBits = 8 * emLen - emBits;
    if (zeroBits > 0 && zeroBits < 8)
        DB[0] &= static_cast<uint8_t>(0xFF >> zeroBits);

    // EM = maskedDB || H || 0xbc
    std::vector<uint8_t> em;
    em.reserve(emLen);
    em.insert(em.end(), DB.begin(), DB.end());
    em.insert(em.end(), H.begin(), H.end());
    em.push_back(0xBC);

    return em;
}

} // namespace

PKCS15Card::PKCS15Card(LibreSCRS::SecureChannel::ISecureChannel& channel) : channel(channel) {}

bool PKCS15Card::probe()
{
    // Strategy A: try AID SELECT first (fast path)
    std::vector<uint8_t> aid(kPkcs15Aid.begin(), kPkcs15Aid.end());
    auto resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::selectByAID(aid, 0x0C), LibreSCRS::CancelToken{}));
    if (resp.isSuccess()) {
        pkcs15Path.clear(); // AID works, no path needed
        fileSelectP2 = 0x0C;
        return true;
    }

    // Fallback: try AID with P2=0x00 (some cards need FCI)
    resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::selectByAID(aid), LibreSCRS::CancelToken{}));
    if (resp.isSuccess()) {
        pkcs15Path.clear();
        fileSelectP2 = 0x00;
        return true;
    }

    // Strategy A fallback: read EF.DIR to discover PKCS#15 path
    return probeViaEfDir();
}

bool PKCS15Card::selectApplet()
{
    if (pkcs15Path.empty()) {
        // AID-based selection worked during probe.
        std::vector<uint8_t> aid(kPkcs15Aid.begin(), kPkcs15Aid.end());
        auto resp = LibreSCRS::SmartCard::Internal::orThrow(
            channel.transmit(LibreSCRS::SmartCard::Internal::selectByAID(aid, 0x0C), LibreSCRS::CancelToken{}));
        if (resp.isSuccess()) {
            maybeSendAetAttestation(channel, resp.data);
            return true;
        }
        resp = LibreSCRS::SmartCard::Internal::orThrow(
            channel.transmit(LibreSCRS::SmartCard::Internal::selectByAID(aid), LibreSCRS::CancelToken{}));
        if (resp.isSuccess()) {
            maybeSendAetAttestation(channel, resp.data);
            return true;
        }
        return false;
    }

    // Path-based selection (discovered from EF.DIR during probe).
    return selectByPath(pkcs15Path);
}

bool PKCS15Card::probeViaEfDir()
{
    // SELECT MF (3F00) — try default P2, then P2=0x0C
    auto resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::selectByFileId(0x3F, 0x00), LibreSCRS::CancelToken{}));
    if (!resp.isSuccess()) {
        resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(
            LibreSCRS::SmartCard::Internal::selectByFileId(0x3F, 0x00, 0x0C), LibreSCRS::CancelToken{}));
        if (!resp.isSuccess())
            return false;
        fileSelectP2 = 0x0C;
    }

    // SELECT EF.DIR (2F00) — use discovered P2
    resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(
        LibreSCRS::SmartCard::Internal::selectByFileId(0x2F, 0x00, fileSelectP2), LibreSCRS::CancelToken{}));
    if (!resp.isSuccess()) {
        uint8_t altP2 = (fileSelectP2 == 0x0C) ? 0x00 : 0x0C;
        resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(
            LibreSCRS::SmartCard::Internal::selectByFileId(0x2F, 0x00, altP2), LibreSCRS::CancelToken{}));
        if (!resp.isSuccess())
            return false;
        fileSelectP2 = altP2;
    }

    // READ EF.DIR
    auto efDir = readSelectedFile();
    if (efDir.empty())
        return false;

    // Kandidat se bira po PROVERI, ne po redosledu: EF.DIR ume da nosi vise
    // zapisa sa istim AID-om (npr. "MF" na 3F00 i "PKCS15" na 3F00/5015), a
    // prvi ne mora biti tacan. Prihvatamo prvi kandidat pod kojim se EF.ODF
    // stvarno moze selektovati.
    const std::vector<uint8_t> pkcs15Aid(kPkcs15Aid.begin(), kPkcs15Aid.end());
    for (const auto& entry : LibreSCRS::SmartCard::Internal::parseEfDir(efDir)) {
        if (entry.aid != pkcs15Aid || entry.path.empty() || entry.path.size() % 2 != 0) {
            continue;
        }
        if (!selectByPath(entry.path)) {
            continue;
        }
        const uint8_t odfFid[] = {0x50, 0x31};
        if (!selectByPath(odfFid)) {
            continue; // nije prava aplikacija — probaj sledeci zapis
        }
        pkcs15Path = entry.path;
        return true;
    }
    return false;
}

TokenInfo PKCS15Card::readTokenInfo()
{

    if (!selectApplet())
        throw std::runtime_error("Failed to select PKCS#15 applet");

    const uint8_t tokenInfoFid[] = {0x50, 0x32};
    if (!selectByPath(tokenInfoFid))
        throw std::runtime_error("Failed to select EF.TokenInfo");
    auto tokenData = readSelectedFile();
    return parseTokenInfo(tokenData);
}

PKCS15Profile PKCS15Card::readProfile()
{
    const bool trace = LibreSCRS::Internal::signTraceOn();
    {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "READPROFILE-ENTRY this=%p", static_cast<const void*>(this));
        LibreSCRS::Internal::probeTrace(buf);
    }
    if (trace)
        LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15::readProfile] entry this=%p\n",
                                         static_cast<const void*>(this));

    if (!selectApplet()) {
        if (trace)
            LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                             "[PKCS15::readProfile] selectApplet FAILED\n");
        throw std::runtime_error("Failed to select PKCS#15 applet");
    }
    if (trace)
        LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15::readProfile] selectApplet OK\n");

    // Read ODF (EF.ODF = 5031)
    const uint8_t odfFid[] = {0x50, 0x31};
    if (!selectByPath(odfFid)) {
        if (trace)
            LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                             "[PKCS15::readProfile] selectByPath(EF.ODF 5031) FAILED\n");
        throw std::runtime_error("Failed to select EF.ODF");
    }
    auto odfData = readSelectedFile();
    if (trace)
        LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15::readProfile] EF.ODF %zuB\n",
                                         odfData.size());
    auto odf = parseODF(odfData);
    if (trace)
        LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                         "[PKCS15::readProfile] parseODF: certsPath=%zuB keysPath=%zuB aodfPath=%zuB\n",
                                         odf.certificatesPath.size(), odf.privateKeysPath.size(),
                                         odf.authObjectsPath.size());

    // Re-select applet before reading TokenInfo
    if (!selectApplet())
        throw std::runtime_error("PKCS15: failed to select applet");

    // Read TokenInfo (EF.TokenInfo = 5032)
    const uint8_t tokenInfoFid[] = {0x50, 0x32};
    if (!selectByPath(tokenInfoFid))
        throw std::runtime_error("Failed to select EF.TokenInfo");
    auto tokenData = readSelectedFile();
    if (trace)
        LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                         "[PKCS15::readProfile] EF.TokenInfo %zuB\n", tokenData.size());
    auto tokenInfo = parseTokenInfo(tokenData);

    PKCS15Profile profile;
    profile.odf = odf;
    profile.tokenInfo = tokenInfo;

    // Read CDF if present
    if (!odf.certificatesPath.empty()) {
        if (!selectApplet())
            throw std::runtime_error("PKCS15: failed to select applet");
        if (selectByPath(odf.certificatesPath)) {
            auto cdfData = readSelectedFile();
            if (trace)
                LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15::readProfile] CDF %zuB\n",
                                                 cdfData.size());
            profile.certificates = parseCDF(cdfData);
        } else if (trace) {
            LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                             "[PKCS15::readProfile] selectByPath(CDF) FAILED\n");
        }
    }

    // Read PrKDF if present
    if (!odf.privateKeysPath.empty()) {
        if (!selectApplet())
            throw std::runtime_error("PKCS15: failed to select applet");
        if (selectByPath(odf.privateKeysPath)) {
            auto prkdfData = readSelectedFile();
            if (trace)
                LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                                 "[PKCS15::readProfile] PrKDF %zuB\n", prkdfData.size());
            profile.privateKeys = parsePrKDF(prkdfData);
        } else if (trace) {
            LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                             "[PKCS15::readProfile] selectByPath(PrKDF) FAILED\n");
        }
    }

    // Read PuKDF if present. The public half is what supplies CKA_EC_PARAMS /
    // CKA_EC_POINT (and an RSA modulus) without a second card read later, and
    // it is the only source of them that does not require parsing a
    // certificate. parseODF has always resolved this path; nothing followed it.
    if (!odf.publicKeysPath.empty()) {
        if (!selectApplet())
            throw std::runtime_error("PKCS15: failed to select applet");
        if (selectByPath(odf.publicKeysPath)) {
            auto pukdfData = readSelectedFile();
            if (trace)
                LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                                 "[PKCS15::readProfile] PuKDF %zuB\n", pukdfData.size());
            profile.publicKeys = parsePuKDF(pukdfData);
        } else if (trace) {
            LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                             "[PKCS15::readProfile] selectByPath(PuKDF) FAILED\n");
        }
    }

    // Read DODF if present. Data containers are where MS-minidriver cards
    // publish cardid and mscp\cmapfile (the latter carries the key size
    // independently of any certificate). parseODF has always resolved this
    // path too; nothing followed it.
    if (!odf.dataObjectsPath.empty()) {
        if (!selectApplet())
            throw std::runtime_error("PKCS15: failed to select applet");
        if (selectByPath(odf.dataObjectsPath)) {
            auto dodfData = readSelectedFile();
            if (trace)
                LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                                 "[PKCS15::readProfile] DODF %zuB\n", dodfData.size());
            profile.dataObjects = parseDODF(dodfData);
        } else if (trace) {
            LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                             "[PKCS15::readProfile] selectByPath(DODF) FAILED\n");
        }
    }

    // Read AODF if present
    if (!odf.authObjectsPath.empty()) {
        if (!selectApplet())
            throw std::runtime_error("PKCS15: failed to select applet");
        if (selectByPath(odf.authObjectsPath)) {
            auto aodfData = readSelectedFile();
            if (trace)
                LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                                 "[PKCS15::readProfile] AODF %zuB\n", aodfData.size());
            profile.pins = parseAODF(aodfData);
            applyLocalBitFallbackRule(profile.pins);
        } else if (trace) {
            LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                             "[PKCS15::readProfile] selectByPath(AODF) FAILED\n");
        }
    }

    if (trace)
        LibreSCRS::Internal::tracePrintf(
            LibreSCRS::log::TraceChannel::Sign, "[PKCS15::readProfile] DONE pins=%zu keys=%zu pubkeys=%zu certs=%zu\n",
            profile.pins.size(), profile.privateKeys.size(), profile.publicKeys.size(), profile.certificates.size());

    return profile;
}

std::vector<uint8_t> PKCS15Card::readCertificate(const CertificateInfo& cert)
{
    lastCertificateStatus = 0x9000;
    // A record that names no file names no certificate: nothing is asked.
    if (cert.path.empty() || cert.path.size() % 2 != 0)
        return {};

    if (!selectApplet()) {
        lastCertificateStatus = 0;
        return {};
    }

    if (!selectByPath(cert.path)) {
        lastCertificateStatus = lastFileStatus;
        return {};
    }

    auto bytes = readSelectedFile();
    if (bytes.empty())
        lastCertificateStatus = lastFileStatus;
    return bytes;
}

std::vector<uint8_t> PKCS15Card::readPublicKey(const PublicKeyInfo& key)
{
    lastPublicKeyStatus = 0x9000;
    if (!key.value.empty())
        return key.value;
    if (key.path.empty())
        return {};

    if (!selectApplet()) {
        lastPublicKeyStatus = 0;
        return {};
    }

    if (!selectByPath(key.path)) {
        lastPublicKeyStatus = lastFileStatus;
        return {};
    }

    auto bytes = readSelectedFile();
    if (bytes.empty())
        lastPublicKeyStatus = lastFileStatus;
    return bytes;
}

int PKCS15Card::getPINTriesLeft(const PinInfo& pin)
{
    if (!selectApplet())
        throw std::runtime_error("PKCS15: failed to select applet");

    // Navigate to PIN's DF if path is given
    if (!pin.path.empty())
        selectByPath(pin.path);

    // The status form of VERIFY: 63Cx counts the tries left, 6983 is a
    // blocked PIN (no tries left), 9000 an already-verified one (count
    // unknown).
    const auto verdict = verifyLadder(pin, nullptr);
    if (!verdict || verdict->success)
        return -1;
    return verdict->blocked ? 0 : verdict->retriesLeft;
}

CredentialCounters PKCS15Card::readCounters(const PinInfo& pin)
{
    CredentialCounters counters;
    if (!selectApplet())
        return counters;
    if (!pin.path.empty())
        selectByPath(pin.path); // honors the Signature PIN's 0DF5
    const std::uint8_t orf = static_cast<std::uint8_t>(pin.pinReference & 0x1F);
    auto resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::getDataDocp(orf), LibreSCRS::CancelToken{}));
    if (!resp.isSuccess())
        return counters; // 6982 / 6A88 / etc → absent
    return LibreSCRS::pkcs15::parseDocpCounters(resp.data);
}

namespace {

// A private key or a key pair, of either algorithm family.
constexpr bool isSdoKeyType(std::uint16_t type) noexcept
{
    return type == 0x1051 || type == 0x1053 || type == 0x1059 || type == 0x105B;
}

// An object number goes into the query's tag as one byte: only 01..7F fit.
constexpr bool isObjectNumber(std::uint8_t orf) noexcept
{
    return orf >= 0x01 && orf <= 0x7F;
}

// "Referenced data not found": the one answer that says a number holds no object.
constexpr std::uint16_t kSwNoSuchObject = 0x6A88;

// The search for an authentication-state object looks at its own number and then at this range.
constexpr std::uint8_t kAuthStateRangeFirst = 0x01;
constexpr std::uint8_t kAuthStateRangeLast = 0x1F;

} // namespace

bool PKCS15Card::selectObjectDf(std::span<const std::uint8_t> objectDf)
{
    if (!selectApplet())
        return false;
    std::vector<std::uint8_t> path = {0x3F, 0x00};
    path.insert(path.end(), objectDf.begin(), objectDf.end());
    return selectByPath(path);
}

namespace {

// Empties the current DF a run of object reads keeps when the exchange it stands around fails: what the card
// has current after that is not known.
struct ForgetDfOnFailure
{
    PKCS15Card::CurrentDf* current;
    int failuresBefore = std::uncaught_exceptions();

    ~ForgetDfOnFailure()
    {
        if (current != nullptr && std::uncaught_exceptions() > failuresBefore)
            current->reset();
    }
};

} // namespace

bool PKCS15Card::enterObjectDf(std::span<const std::uint8_t> objectDf, CurrentDf* current)
{
    if (current == nullptr)
        return selectObjectDf(objectDf);
    if (current->has_value() && std::ranges::equal(**current, objectDf))
        return true;

    // Not known from here until every SELECT below has succeeded, also when one of them fails or throws.
    const auto known = std::exchange(*current, std::nullopt);
    bool entered = false;
    if (!known) {
        entered = selectObjectDf(objectDf);
    } else {
        // The application was selected by this run. Below the DF that is current only the rest of the path is
        // selected; a first identifier of 3FFF there would be taken for "the application" and left out.
        const bool below = known->size() + 2 <= objectDf.size() &&
                           std::ranges::equal(*known, objectDf.first(known->size())) &&
                           !(objectDf[known->size()] == 0x3F && objectDf[known->size() + 1] == 0xFF);
        if (below) {
            entered = selectByPath(objectDf.subspan(known->size()));
        } else {
            std::vector<std::uint8_t> path = {0x3F, 0x00};
            path.insert(path.end(), objectDf.begin(), objectDf.end());
            entered = selectByPath(path);
        }
    }
    if (entered)
        current->emplace(objectDf.begin(), objectDf.end());
    return entered;
}

std::optional<SdoObject> PKCS15Card::readSdoControl(std::uint8_t orf, bool* refused)
{
    const auto resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::getDataDocp(orf), LibreSCRS::CancelToken{}));
    if (refused != nullptr)
        *refused = !resp.isSuccess() && resp.statusWord() != kSwNoSuchObject;
    if (!resp.isSuccess())
        return std::nullopt;
    auto object = LibreSCRS::pkcs15::parseSdoControl(resp.data, orf);
    // An answer that does not read as the object of this number says as little as a refusal.
    if (refused != nullptr && !object)
        *refused = true;
    return object;
}

std::optional<SdoObject> PKCS15Card::readPinObjectControl(const PinInfo& pin, std::span<const std::uint8_t> objectDf,
                                                          CurrentDf* current)
{
    const ForgetDfOnFailure forget{current};
    // The top bit marks reference data specific to a DF and is not part of the number; the two bits below it
    // are not part of a PIN reference at all.
    if ((pin.pinReference & 0x60) != 0)
        return std::nullopt;
    const auto orf = static_cast<std::uint8_t>(pin.pinReference & 0x7F);
    if (!isObjectNumber(orf) || !enterObjectDf(objectDf, current))
        return std::nullopt;

    auto object = readSdoControl(orf);
    if (!object || object->type != kSdoTypePin)
        return std::nullopt;
    object->df.assign(objectDf.begin(), objectDf.end());
    return object;
}

std::optional<SdoObject> PKCS15Card::readPinObject(const PinInfo& pin, std::span<const std::uint8_t> objectDf,
                                                   CurrentDf* current)
{
    const ForgetDfOnFailure forget{current};
    auto object = readPinObjectControl(pin, objectDf, current);
    if (!object)
        return std::nullopt;
    const auto orf = static_cast<std::uint8_t>(pin.pinReference & 0x7F);

    const auto resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::getDataDoup(orf), LibreSCRS::CancelToken{}));
    if (resp.isSuccess())
        object->usage = LibreSCRS::pkcs15::parseSdoPinUsage(resp.data, orf);
    return object;
}

std::optional<SdoObject> PKCS15Card::readKeyObjectHere(std::uint8_t keyReference)
{
    auto object = readSdoControl(keyReference);
    if (!object || !isSdoKeyType(object->type))
        return std::nullopt;
    return object;
}

std::optional<SdoObject> PKCS15Card::readKeyObject(std::uint8_t keyReference, std::span<const std::uint8_t> objectDf,
                                                   CurrentDf* current)
{
    const ForgetDfOnFailure forget{current};
    // The reference is the object's number as it is: no bit of it is masked away.
    if (!isObjectNumber(keyReference) || !enterObjectDf(objectDf, current))
        return std::nullopt;

    auto object = readKeyObjectHere(keyReference);
    if (!object)
        return std::nullopt;
    object->df.assign(objectDf.begin(), objectDf.end());
    return object;
}

std::vector<SdoSearchOutcome> PKCS15Card::authStatesFor(std::span<const AuthStateQuestion> questions,
                                                        const HeldNumbers& heldIn, SdoSearchMemory& memory,
                                                        const SearchClock& now, CurrentDf* current)
{
    using Kind = SdoSearchOutcome::Kind;
    const ForgetDfOnFailure forget{current};
    std::vector<SdoSearchOutcome> answers(questions.size());

    // The searches of one DF: the identifiers still open, and the numbers asked.
    struct DfSearch
    {
        std::vector<std::uint8_t> df;
        std::vector<std::uint8_t> open;           // not found yet, in the order they were first named
        std::vector<std::uint8_t> ownNumberAsked; // those of `open` whose own number was asked
        std::vector<std::uint8_t> asked;          // every number asked in this DF
        std::map<std::uint8_t, SdoObject> found;  // by the identifier defined
        bool askedThrough = false;                // the whole range was asked
        bool refused = false;                     // a number was refused otherwise than as empty
        bool entered = false;                     // the DF selected
    };
    std::vector<DfSearch> searches; // in the order the DFs were first named

    for (std::size_t i = 0; i < questions.size(); ++i) {
        const auto& [df, authId] = questions[i];
        if (const auto known = memory.authStates.find(questions[i]); known != memory.authStates.end()) {
            answers[i] = known->second;
            continue;
        }
        if (!isObjectNumber(authId))
            continue;
        auto search = std::ranges::find(searches, df, &DfSearch::df);
        if (search == searches.end()) {
            search = searches.emplace(searches.end());
            search->df = df;
        }
        if (std::ranges::find(search->open, authId) == search->open.end())
            search->open.push_back(authId);
    }
    if (searches.empty() || memory.spent >= kAuthStateSearchBudget)
        return answers;

    const auto spentBefore = memory.spent;
    const auto started = now();
    // Charges the time taken so far when it goes out of scope, also when the exchange it stood around threw.
    struct ChargeOnExit
    {
        SdoSearchMemory& memory;
        const SearchClock& now;
        std::chrono::milliseconds spentBefore;
        std::chrono::steady_clock::time_point started;
        ~ChargeOnExit()
        {
            try {
                const auto taken = std::chrono::duration_cast<std::chrono::milliseconds>(now() - started);
                memory.spent = spentBefore + std::max(taken, std::chrono::milliseconds{0});
            } catch (...) { // a clock that fails must not replace the failure being reported
            }
        }
    };
    const auto charging = [&] { return ChargeOnExit{memory, now, spentBefore, started}; };
    const auto timeIsUp = [&] { return memory.spent >= kAuthStateSearchBudget; };

    const auto enter = [&](DfSearch& search) {
        const auto charge = charging();
        search.entered = enterObjectDf(search.df, current);
        return search.entered;
    };
    // Asks for one number of the DF that is current, and closes the question its object answers.
    const auto ask = [&](DfSearch& search, std::uint8_t number) {
        std::optional<SdoObject> object;
        bool refused = false;
        {
            const auto charge = charging();
            object = readSdoControl(number, &refused);
        }
        search.asked.push_back(number);
        // A refusal that is not "no such object" may hide any of the objects looked for in this DF.
        search.refused = search.refused || refused;
        if (!object || object->type != kSdoTypeAuthState || !object->authId)
            return;
        const std::uint8_t defined = *object->authId;
        const auto answered = std::ranges::find(search.open, defined);
        if (answered == search.open.end())
            return;
        object->df = search.df;
        search.found.emplace(defined, std::move(*object));
        search.open.erase(answered);
        std::erase(search.ownNumberAsked, defined);
    };

    // Each question's own number first: where it holds the object, one query settles the question.
    for (auto& search : searches) {
        if (timeIsUp())
            break;
        if (!enter(search))
            continue;
        const auto wanted = search.open; // `ask` takes from the original
        for (const auto authId : wanted) {
            if (timeIsUp() || search.refused)
                break;
            if (std::ranges::find(search.open, authId) == search.open.end())
                continue; // an earlier answer of this DF settled it
            if (std::ranges::find(search.asked, authId) == search.asked.end())
                ask(search, authId);
            if (std::ranges::find(search.open, authId) != search.open.end())
                search.ownNumberAsked.push_back(authId);
        }
    }

    // Then one pass through each DF that still has an open question, the DF with most of them first.
    std::vector<DfSearch*> passes;
    for (auto& search : searches) {
        if (search.entered && !search.refused && !search.open.empty())
            passes.push_back(&search);
    }
    std::ranges::stable_sort(passes,
                             [](const DfSearch* a, const DfSearch* b) { return a->open.size() > b->open.size(); });
    for (DfSearch* search : passes) {
        if (timeIsUp())
            break;
        if (!enter(*search))
            continue;
        const auto held = heldIn ? heldIn(search->df) : std::vector<std::uint8_t>{};
        bool cut = false;
        for (std::uint8_t number = kAuthStateRangeFirst; number <= kAuthStateRangeLast && !search->open.empty();
             ++number) {
            if (std::ranges::find(held, number) != held.end() ||
                std::ranges::find(search->asked, number) != search->asked.end())
                continue;
            // "None" only once every number was asked; the budget ending the pass before that leaves it open.
            if (timeIsUp()) {
                cut = true;
                break;
            }
            ask(*search, number);
            if (search->refused) {
                cut = true;
                break;
            }
        }
        search->askedThrough = !cut;
    }

    // What every search came to. A question nothing was asked for is left out of the memory.
    for (const auto& search : searches) {
        for (const auto& [authId, object] : search.found)
            memory.authStates.emplace(AuthStateQuestion{search.df, authId},
                                      SdoSearchOutcome{.kind = Kind::Found, .object = object});
        if (!search.entered)
            continue;
        for (const auto authId : search.open) {
            if (search.askedThrough && !search.refused)
                memory.authStates.emplace(AuthStateQuestion{search.df, authId},
                                          SdoSearchOutcome{.kind = Kind::Absent, .object = std::nullopt});
            else if (search.refused || std::ranges::find(search.ownNumberAsked, authId) != search.ownNumberAsked.end())
                memory.authStates.emplace(AuthStateQuestion{search.df, authId},
                                          SdoSearchOutcome{.kind = Kind::Unresolved, .object = std::nullopt});
        }
    }
    for (std::size_t i = 0; i < questions.size(); ++i) {
        if (const auto known = memory.authStates.find(questions[i]); known != memory.authStates.end())
            answers[i] = known->second;
    }
    return answers;
}

namespace {

// Shared SW classification for the ISO PIN verbs (VERIFY / CHANGE REFERENCE
// DATA / RESET RETRY COUNTER): 9000 → success; 63Cx → wrong value with x
// retries left; 6983 → blocked. Any other SW yields std::nullopt so each
// verb applies its own fallback / default mapping (every unclassified SW is
// a plugin-level condition, never a PIN-guess signal: retriesLeft stays
// absent so the caller's classifier lands on PluginError, not InvalidPin).
std::optional<PinResult> classifyPinSw(const LibreSCRS::SmartCard::Internal::APDUResponse& resp)
{
    if (resp.isSuccess())
        return PinResult{true, -1, false};
    if (resp.sw1 == 0x63 && (resp.sw2 & 0xF0) == 0xC0)
        return PinResult{false, resp.sw2 & 0x0F, false};
    if (resp.statusWord() == 0x6983)
        return PinResult{false, 0, true};
    return std::nullopt;
}

} // namespace

void PKCS15Card::selectPinDf(const PinInfo& pin)
{
    if (!selectApplet())
        throw std::runtime_error("PKCS15: failed to select applet");

    if (!pin.path.empty())
        selectByPath(pin.path);
}

PinResult PKCS15Card::verifyPIN(const PinInfo& pin, std::string_view pinValue)
{
    selectPinDf(pin);

    auto pinData = encodePIN(pinValue, pin);

    if (LibreSCRS::Internal::signTraceOn())
        LibreSCRS::Internal::tracePrintf(
            LibreSCRS::log::TraceChannel::Sign,
            "[PKCS15] verifyPIN ref=0x%02X label=\"%s\" path=%zuB rawLen=%zu encLen=%zu stored=%d padChar=0x%02X\n",
            pin.pinReference, pin.label.c_str(), pin.path.size(), pinValue.size(), pinData.size(), pin.storedLength,
            static_cast<unsigned>(pin.padChar) & 0xFF);

    return verifyLadder(pin, &pinData).value_or(PinResult{false, -1, false});
}

PinResult PKCS15Card::changePIN(const PinInfo& pin, std::string_view oldPin, std::string_view newPin)
{
    // Ordinary CHANGE REFERENCE DATA (P1=0x00): identical select/transmit/
    // classify/alt-ref-fallback body as the explicit-P1 activation form, so
    // delegate instead of duplicating it. Both sides belong to this same
    // credential and run through encodePIN there.
    return changeReferenceData(pin, oldPin, newPin, 0x00);
}

LibreSCRS::SmartCard::Internal::APDUResponse
PKCS15Card::sendChangeReferenceData(uint8_t reference, const LibreSCRS::SmartCard::Internal::SecureBuffer& oldData,
                                    const LibreSCRS::SmartCard::Internal::SecureBuffer& newData, uint8_t p1)
{
    return LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::changeReferenceData(reference, oldData, newData, p1),
                         LibreSCRS::CancelToken{}));
}

PinResult PKCS15Card::changeReferenceData(const PinInfo& pin, std::string_view oldValue, std::string_view newValue,
                                          uint8_t p1)
{
    selectPinDf(pin);

    // Same credential on both sides (transport activation, not a
    // cross-credential PUK/newPin pair): encodePIN applies to whichever
    // side is actually present. An empty oldValue (the P1=0x01 prior-auth
    // form) is sent as a genuinely empty block — NOT padded via encodePIN,
    // which would fabricate a bogus padChar-filled "old" block instead of
    // the true "old absent" shape the ISO command needs.
    auto newData = encodePIN(newValue, pin);
    LibreSCRS::SmartCard::Internal::SecureBuffer oldData;
    if (!oldValue.empty())
        oldData = encodePIN(oldValue, pin);

    auto resp = sendChangeReferenceData(pin.pinReference, oldData, newData, p1);
    if (auto mapped = classifyPinSw(resp))
        return *mapped;

    // Fallback: strip local bit — ONLY on reference-not-found errors
    const uint8_t altRef = pin.pinReference & 0x7F;
    if (pin.localBitFallback && (resp.statusWord() == 0x6A86 || resp.statusWord() == 0x6A88)) {
        resp = sendChangeReferenceData(altRef, oldData, newData, p1);
        if (auto mapped = classifyPinSw(resp))
            return *mapped;
    }

    return {false, -1, false};
}

PinResult PKCS15Card::changeAfterVerify(const PinInfo& pin, std::span<const std::uint8_t> objectDf,
                                        std::string_view current, std::string_view next)
{
    // A VERIFY without a value asks for the state and presents nothing; a change to no value is none.
    if (current.empty() || next.empty())
        throw std::invalid_argument("PKCS15: a PIN is changed from a value to a value");
    // Both values the way the PIN's record declares them, before anything is sent: a record that cannot be
    // followed ends the call here.
    const auto currentData = encodeDeclaredPIN(current, pin);
    const auto nextData = encodeDeclaredPIN(next, pin);
    if (!selectObjectDf(objectDf))
        return {false, -1, false};

    // From here to the end nothing is selected: a SELECT may take away what the PIN grants. The reference is
    // the one the PIN's object was read under, so a card that does not know it is not asked under another.
    const auto verdict = classifyPinSw(sendVerify(pin.pinReference, &currentData));
    if (!verdict || !verdict->success)
        return verdict.value_or(PinResult{false, -1, false});

    // The card accepted the PIN, so nothing it answers now is a verdict on it: no tries are read from it.
    const auto resp = sendChangeReferenceData(pin.pinReference, {}, nextData, 0x01);
    return {resp.isSuccess(), -1, false};
}

PinResult PKCS15Card::unblockAfterVerify(const PinInfo& target, std::span<const std::uint8_t> targetDf,
                                         const PinInfo& unblockingPin, std::string_view unblockingValue,
                                         std::string_view newValue, std::uint8_t p1)
{
    // A VERIFY without a value asks for the state and presents nothing.
    if (unblockingValue.empty())
        throw std::invalid_argument("PKCS15: a PIN is unblocked by presenting a value");
    // Each value the way its own PIN's record declares it, before anything is sent: a record that cannot be
    // followed ends the call here. No new value is no data, not a padded block.
    const auto unblockingData = encodeDeclaredPIN(unblockingValue, unblockingPin);
    LibreSCRS::SmartCard::Internal::SecureBuffer newData;
    if (!newValue.empty())
        newData = encodeDeclaredPIN(newValue, target);
    if (!selectObjectDf(targetDf))
        return {false, -1, false};

    // From here to the end nothing is selected: a SELECT may take away what the presentation grants. Each
    // reference is the one its PIN's object was read under, so a card that does not know it is not asked under
    // another.
    const auto verdict = classifyPinSw(sendVerify(unblockingPin.pinReference, &unblockingData));
    if (!verdict || !verdict->success)
        return verdict.value_or(PinResult{false, -1, false});

    // The card accepted the unblocking PIN, so nothing it answers now is a verdict on it: no tries are read
    // from it. The unblocking PIN is not in the command.
    const auto resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::resetRetryCounter(p1, target.pinReference, {}, newData),
                         LibreSCRS::CancelToken{}));
    return {resp.isSuccess(), -1, false};
}

PinResult PKCS15Card::activate(const PinInfo& signPin, uint8_t p1, uint8_t p2)
{
    if (!selectApplet())
        throw std::runtime_error("PKCS15: failed to select applet");

    if (!signPin.path.empty())
        selectByPath(signPin.path);

    auto resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::activate(p1, p2), LibreSCRS::CancelToken{}));
    // 6985 (conditions of use not satisfied) is the idempotent
    // already-active case for ACTIVATE on this key model — a retry or a
    // card that reaches this call post-bring-up finds the key already
    // operational. Every other non-9000 SW (6A88 reference not found,
    // 6A81 function not supported, etc.) is a genuine failure; retriesLeft
    // stays absent (ACTIVATE has no retry-counter shape of its own) so the
    // caller's classifier never misreads it as a PIN-guess signal.
    if (resp.isSuccess() || resp.statusWord() == 0x6985)
        return {true, -1, false};
    return {false, -1, false};
}

std::optional<PinResult> PKCS15Card::activateKeyObject(std::uint8_t keyReference, std::span<const std::uint8_t> keyDf,
                                                       const PinInfo& pin, std::string_view pinValue)
{
    // A VERIFY without a value asks for the state and presents nothing.
    if (pinValue.empty())
        throw std::invalid_argument("PKCS15: a key is activated by presenting a value");
    // The value the way the PIN's record declares it, before anything is sent: a record that cannot be followed
    // ends the call here.
    const auto pinData = encodeDeclaredPIN(pinValue, pin);
    if (!isObjectNumber(keyReference) || !selectObjectDf(keyDf))
        return std::nullopt;

    // From here to the end nothing is selected: a SELECT may take away what the PIN grants.
    //
    // Only a key read as deactivated, right here, is activated: the card may take the command for an object in
    // another state without asking for any right.
    const auto before = readKeyObjectHere(keyReference);
    if (!before || before->lifeCycle != kSdoLifeCycleDeactivated)
        return std::nullopt;

    // The reference is the one the PIN's record carries, so a card that does not know it is not asked under
    // another.
    const auto verdict = classifyPinSw(sendVerify(pin.pinReference, &pinData));
    if (!verdict || !verdict->success)
        return verdict;

    // The card accepted the PIN, so nothing it answers now is a verdict on it: no tries are read from it. The
    // identifier is the object's own, as it was read.
    const auto resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(LibreSCRS::SmartCard::Internal::activateObject(before->sdoId), LibreSCRS::CancelToken{}));
    if (!resp.isSuccess())
        return PinResult{false, -1, false};

    // That the card took the command does not say the key is active: its object does.
    const auto after = readKeyObjectHere(keyReference);
    return PinResult{after && after->lifeCycle == kSdoLifeCycleActive, -1, false};
}

LibreSCRS::SmartCard::Internal::SecureBuffer PKCS15Card::encodePIN(std::string_view pin, const PinInfo& pinInfo)
{
    // A PIN longer than the card stores is not this card's PIN: cutting it
    // would present a different value and spend a try on it.
    if (pinInfo.storedLength > 0 && pin.size() > static_cast<std::size_t>(pinInfo.storedLength))
        throw std::invalid_argument("PKCS15: the PIN is longer than the card stores");
    LibreSCRS::SmartCard::Internal::SecureBuffer pinData(pin);
    if (pinInfo.storedLength > 0 && static_cast<int>(pinData.size()) < pinInfo.storedLength)
        pinData.resize(pinInfo.storedLength, pinInfo.padChar);
    return pinData;
}

LibreSCRS::SmartCard::Internal::SecureBuffer PKCS15Card::encodeDeclaredPIN(std::string_view pin, const PinInfo& pinInfo)
{
    LibreSCRS::SmartCard::Internal::SecureBuffer pinData(pin);
    if (!pinInfo.needsPadding)
        return pinData;
    if (!pinInfo.hasPadChar || pinInfo.storedLength <= 0)
        throw std::invalid_argument("PKCS15: the PIN needs padding and its record does not say with what, or to where");
    const auto stored = static_cast<std::size_t>(pinInfo.storedLength);
    if (pinData.size() > stored)
        throw std::invalid_argument("PKCS15: the PIN is longer than the card stores");
    pinData.resize(stored, pinInfo.padChar);
    return pinData;
}

void PKCS15Card::recordPinRefusal(const LibreSCRS::SmartCard::Internal::APDUResponse& resp)
{
    // An answer that is no verdict on the PIN (wrong reference, file not
    // found) leaves an earlier VERIFY's refusal in place: sign() may VERIFY
    // again on another path after the card already refused the PIN.
    const auto mapped = classifyPinSw(resp);
    if (!mapped)
        return;
    if (mapped->success)
        lastPinRefusal.reset();
    else
        lastPinRefusal = *mapped;
}

LibreSCRS::SmartCard::Internal::APDUResponse
PKCS15Card::sendVerify(uint8_t reference, const LibreSCRS::SmartCard::Internal::SecureBuffer* pinData)
{
    auto resp = LibreSCRS::SmartCard::Internal::orThrow(
        channel.transmit(pinData != nullptr ? LibreSCRS::SmartCard::Internal::verifyPIN(reference, *pinData)
                                            : LibreSCRS::SmartCard::Internal::verifyPINStatus(reference),
                         LibreSCRS::CancelToken{}));
    LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15] verifyPIN ref=0x%02X %s SW=%04X",
                                     reference, pinData != nullptr ? "verify" : "status", resp.statusWord());
    if (pinData != nullptr)
        recordPinRefusal(resp);
    return resp;
}

std::optional<PinResult> PKCS15Card::verifyLadder(const PinInfo& pin,
                                                  const LibreSCRS::SmartCard::Internal::SecureBuffer* pinData)
{
    // A verdict on the PIN (accepted, wrong 63Cx, blocked 6983) ends the
    // ladder: a wrong PIN tried on another reference would burn another
    // try, and a blocked one is not "no reference worked".
    if (auto verdict = classifyPinSw(sendVerify(pin.pinReference, pinData)))
        return verdict;
    // The card did not recognise the reference (6A86/6A88/...): try it
    // without the local bit, when the profile allows that.
    if (pin.localBitFallback) {
        if (auto verdict = classifyPinSw(sendVerify(static_cast<uint8_t>(pin.pinReference & 0x7F), pinData)))
            return verdict;
    }
    return std::nullopt;
}

int PKCS15Card::verifyPinInline(const PinInfo& pinInfo, const LibreSCRS::SmartCard::Internal::SecureBuffer& pinData)
{
    const auto verdict = verifyLadder(pinInfo, &pinData);
    if (!verdict)
        return -1;
    return verdict->success ? 1 : 0;
}

PKCS15Card::KeyRefInfo PKCS15Card::resolveKeyRef(const PrivateKeyInfo& key)
{
    if (key.keyReference != 0)
        return {0x84, {key.keyReference}};
    if (!key.path.empty())
        return {0x81, {0x00, key.path.back()}};
    return {0x84, {0x00}};
}

std::vector<uint8_t> PKCS15Card::tryMsePsoOid(std::span<const uint8_t> algoOid, const KeyRefInfo& keyRef,
                                              const std::vector<uint8_t>& psoData, uint16_t expectedSigLen,
                                              uint16_t& lastSW)
{
    std::vector<uint8_t> mseData;
    mseData.reserve(2 + algoOid.size() + 2 + keyRef.keyRefData.size());
    mseData.push_back(0x80);
    mseData.push_back(static_cast<uint8_t>(algoOid.size()));
    mseData.insert(mseData.end(), algoOid.begin(), algoOid.end());
    mseData.push_back(keyRef.keyTag);
    mseData.push_back(static_cast<uint8_t>(keyRef.keyRefData.size()));
    mseData.insert(mseData.end(), keyRef.keyRefData.begin(), keyRef.keyRefData.end());
    if (LibreSCRS::Internal::signTraceOn())
        LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                         "[PKCS15] MSE SET OID: oid=%s keyTag=0x%02X keyRef=%s psoDataLen=%zu",
                                         LibreSCRS::Internal::hexEncode(algoOid).c_str(), keyRef.keyTag,
                                         LibreSCRS::Internal::hexEncode(keyRef.keyRefData).c_str(), psoData.size());
    LibreSCRS::SmartCard::Internal::APDUCommand mseSet{
        .cla = 0x00, .ins = 0x22, .p1 = 0x41, .p2 = 0xB6, .data = std::move(mseData), .le = 0, .hasLe = false};
    auto resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(mseSet, LibreSCRS::CancelToken{}));
    LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15] MSE SET OID SW=%04X\n",
                                     resp.statusWord());
    if (!resp.isSuccess()) {
        lastSW = resp.statusWord();
        return {};
    }
    uint16_t psoLe = (expectedSigLen <= 256) ? 0 : expectedSigLen;
    LibreSCRS::SmartCard::Internal::APDUCommand pso{
        .cla = 0x00, .ins = 0x2A, .p1 = 0x9E, .p2 = 0x9A, .data = psoData, .le = psoLe, .hasLe = true};
    resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(pso, LibreSCRS::CancelToken{}));
    lastSW = resp.statusWord();
    LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                     "[PKCS15] PSO COMPUTE (OID) SW=%04X sigLen=%zu\n", resp.statusWord(),
                                     resp.data.size());
    return resp.isSuccess() ? resp.data : std::vector<uint8_t>{};
}

std::vector<uint8_t> PKCS15Card::tryMsePso(uint8_t sigAlgo, const KeyRefInfo& keyRef,
                                           const std::vector<uint8_t>& psoData, uint16_t expectedSigLen,
                                           uint16_t& lastSW)
{
    std::vector<uint8_t> mseData = {0x80, 0x01, sigAlgo, keyRef.keyTag, static_cast<uint8_t>(keyRef.keyRefData.size())};
    mseData.insert(mseData.end(), keyRef.keyRefData.begin(), keyRef.keyRefData.end());
    if (LibreSCRS::Internal::signTraceOn())
        LibreSCRS::Internal::tracePrintf(
            LibreSCRS::log::TraceChannel::Sign, "[PKCS15] MSE SET: algo=0x%02X keyTag=0x%02X keyRef=%s psoDataLen=%zu",
            sigAlgo, keyRef.keyTag, LibreSCRS::Internal::hexEncode(keyRef.keyRefData).c_str(), psoData.size());
    LibreSCRS::SmartCard::Internal::APDUCommand mseSet{
        .cla = 0x00, .ins = 0x22, .p1 = 0x41, .p2 = 0xB6, .data = std::move(mseData), .le = 0, .hasLe = false};
    auto resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(mseSet, LibreSCRS::CancelToken{}));
    LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15] MSE SET SW=%04X\n",
                                     resp.statusWord());
    if (!resp.isSuccess()) {
        lastSW = resp.statusWord();
        return {};
    }
    // Le=0x00 in short APDU means "expect up to 256 bytes" — avoids triggering
    // extended APDU encoding (2-byte Le) which some cards don't support.
    uint16_t psoLe = (expectedSigLen <= 256) ? 0 : expectedSigLen;
    LibreSCRS::SmartCard::Internal::APDUCommand pso{
        .cla = 0x00, .ins = 0x2A, .p1 = 0x9E, .p2 = 0x9A, .data = psoData, .le = psoLe, .hasLe = true};
    resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(pso, LibreSCRS::CancelToken{}));
    lastSW = resp.statusWord();
    LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15] PSO COMPUTE SW=%04X sigLen=%zu\n",
                                     resp.statusWord(), resp.data.size());
    return resp.isSuccess() ? resp.data : std::vector<uint8_t>{};
}

std::vector<uint8_t> PKCS15Card::sign(const PrivateKeyInfo& key, std::string_view pin, const PinInfo& pinInfo,
                                      const std::vector<uint8_t>& digestInfo, const std::vector<uint8_t>& rawData,
                                      SignScheme scheme, const EcdsaRawCheck& accepts)
{
    lastPinRefusal.reset();
    lastSignatureRefused = false;
    // Before the applet is selected: no PIN is presented for a signature
    // that nothing would check.
    if (!accepts)
        throw std::invalid_argument("PKCS15: sign needs a signature check");
    auto pinData = encodePIN(pin, pinInfo);
    auto keyRef = resolveKeyRef(key);
    uint16_t sigLen = key.keySizeBits > 0 ? (key.keySizeBits / 8) : 256;
    if (LibreSCRS::Internal::signTraceOn()) {
        LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                         "[PKCS15] sign(): keyRef=%d keyPath=%s keySizeBits=%d scheme=%d",
                                         key.keyReference, LibreSCRS::Internal::hexEncode(key.path).c_str(),
                                         key.keySizeBits, static_cast<int>(scheme));
        LibreSCRS::Internal::tracePrintf(
            LibreSCRS::log::TraceChannel::Sign,
            "[PKCS15] resolved: tag=0x%02X ref=%s pinRef=0x%02X pinPath=%s pinStoredLen=%d", keyRef.keyTag,
            LibreSCRS::Internal::hexEncode(keyRef.keyRefData).c_str(), pinInfo.pinReference,
            LibreSCRS::Internal::hexEncode(pinInfo.path).c_str(), pinInfo.storedLength);
    }

    struct AlgoAttempt
    {
        uint8_t sigAlgo;
        std::vector<uint8_t> psoData;
    };
    std::vector<AlgoAttempt> attempts;

    if (scheme == SignScheme::RsaPkcs1) {
        attempts.push_back({sig_algo::RSA_RAW, digestInfo});
        attempts.push_back({sig_algo::RSA_PKCS1_V15, digestInfo});
        // Some cards (e.g. SafeSign) accept algo 0x02 but expect full padded block
        if (sigLen > digestInfo.size() + 11) {
            auto padded = applyPkcs1v15Padding(digestInfo, key.keySizeBits);
            attempts.push_back({sig_algo::RSA_PKCS1_V15, padded});
            // True-RAW path: pre-pad on host, card does only the RSA private
            // operation. Required by certain IAS-ECC hash-on-card SSCDs
            // (e.g. SCE 8.0-C2V0) that lock down all hash-on-card algos but
            // still expose raw RSA for SSCD use.
            attempts.push_back({sig_algo::RSA_RAW, std::move(padded)});
        }
        auto rawHash = extractRawHash(digestInfo);
        // Some cards expect only raw hash with algo 0x02, not DigestInfo
        if (!rawHash.empty())
            attempts.push_back({sig_algo::RSA_PKCS1_V15, rawHash});
        // IAS-ECC SHA-256 PKCS#1 algo (certain IAS-ECC hash-on-card SSCDs). Try
        // this BEFORE the legacy 0x28 because some IAS-ECC cards quietly
        // accept 0x28 as a custom mechanism that re-hashes the input
        // (producing a structurally valid but semantically wrong signature
        // that fails downstream verification). The tryAllAttempts loop
        // returns on first non-empty signature, so ordering matters.
        if (rawHash.size() == 32)
            attempts.push_back({sig_algo::RSA_SHA256_PKCS1_IASECC, rawHash});
        uint8_t ha = 0;
        if (rawHash.size() == 20)
            ha = sig_algo::RSA_SHA1_PKCS1;
        else if (rawHash.size() == 32)
            ha = sig_algo::RSA_SHA256_PKCS1;
        else if (rawHash.size() == 48)
            ha = sig_algo::RSA_SHA384_PKCS1;
        else if (rawHash.size() == 64)
            ha = sig_algo::RSA_SHA512_PKCS1;
        if (ha != 0)
            attempts.push_back({ha, rawHash});
    } else if (scheme == SignScheme::RsaSha1Pkcs1) {
        // Hash-specific algo: card hashes internally, send raw data.
        // Fallback: pre-hashed for cards that expect hash input.
        auto h = computeHash(EVP_sha1(), rawData);
        attempts.push_back({sig_algo::RSA_RAW, digestInfo});
        attempts.push_back({sig_algo::RSA_PKCS1_V15, digestInfo});
        attempts.push_back({sig_algo::RSA_SHA1_PKCS1, rawData});
        attempts.push_back({sig_algo::RSA_SHA1_PKCS1, h});
    } else if (scheme == SignScheme::RsaSha256Pkcs1) {
        auto h = computeHash(EVP_sha256(), rawData);
        attempts.push_back({sig_algo::RSA_RAW, digestInfo});
        attempts.push_back({sig_algo::RSA_PKCS1_V15, digestInfo});
        attempts.push_back({sig_algo::RSA_SHA256_PKCS1, rawData});
        attempts.push_back({sig_algo::RSA_SHA256_PKCS1_IASECC, h});
        // Last: a card that hashes on card signs SHA-256 of h here, a
        // structurally valid signature over the wrong value -- which the
        // signature check below refuses.
        attempts.push_back({sig_algo::RSA_SHA256_PKCS1, h});
    } else if (scheme == SignScheme::RsaSha384Pkcs1) {
        auto h = computeHash(EVP_sha384(), rawData);
        attempts.push_back({sig_algo::RSA_RAW, digestInfo});
        attempts.push_back({sig_algo::RSA_PKCS1_V15, digestInfo});
        attempts.push_back({sig_algo::RSA_SHA384_PKCS1, rawData});
        attempts.push_back({sig_algo::RSA_SHA384_PKCS1, h});
    } else if (scheme == SignScheme::RsaSha512Pkcs1) {
        auto h = computeHash(EVP_sha512(), rawData);
        attempts.push_back({sig_algo::RSA_RAW, digestInfo});
        attempts.push_back({sig_algo::RSA_PKCS1_V15, digestInfo});
        attempts.push_back({sig_algo::RSA_SHA512_PKCS1, rawData});
        attempts.push_back({sig_algo::RSA_SHA512_PKCS1, h});
    } else if (scheme == SignScheme::RsaPssSha256) {
        auto h = computeHash(EVP_sha256(), rawData);
        attempts.push_back({sig_algo::RSASSA_PSS_SHA256, h});
        attempts.push_back(
            {sig_algo::RSA_RAW, applyPssPadding(h, EVP_sha256(), key.keySizeBits > 0 ? key.keySizeBits : 2048)});
    } else if (scheme == SignScheme::RsaPssSha384) {
        auto h = computeHash(EVP_sha384(), rawData);
        attempts.push_back({sig_algo::RSASSA_PSS_SHA384, h});
        attempts.push_back(
            {sig_algo::RSA_RAW, applyPssPadding(h, EVP_sha384(), key.keySizeBits > 0 ? key.keySizeBits : 2048)});
    } else if (scheme == SignScheme::RsaPssSha512) {
        auto h = computeHash(EVP_sha512(), rawData);
        attempts.push_back({sig_algo::RSASSA_PSS_SHA512, h});
        attempts.push_back(
            {sig_algo::RSA_RAW, applyPssPadding(h, EVP_sha512(), key.keySizeBits > 0 ? key.keySizeBits : 2048)});
    } else if (scheme == SignScheme::EcdsaRaw) {
        // ECDSA: send pre-hashed data directly to PSO:CDS, no DigestInfo wrapping.
        attempts.push_back({sig_algo::ECDSA_PLAIN, digestInfo});
    } else {
        throw std::runtime_error("PKCS15: unsupported sign scheme");
    }

    uint16_t lastPsoSW = 0;

    // Alternative key reference: try tag 0x81 (file ref) if primary is 0x84, or vice versa.
    // Some cards only accept one tag format — we try both before giving up.
    KeyRefInfo altKeyRef = {0x81, {0x00, key.keyReference}};
    if (keyRef.keyTag == 0x81)
        altKeyRef = {0x84, {key.keyReference != 0 ? key.keyReference : uint8_t(0x00)}};

    // BSI TR-03110 / ISO 7816-8 algorithm OIDs for certain IAS-ECC
    // hash-on-card SSCDs (e.g. SCE 8.0-C2V0) that reject the legacy 1-byte
    // algo reference. Each entry is paired with the canonical PSO input shape
    // the OID implies (raw hash for hash-specific OIDs, DigestInfo /
    // padded-block for the generic RSA OID).
    struct OidAttempt
    {
        std::span<const uint8_t> oid;
        std::vector<uint8_t> psoData;
    };
    auto rawHashForOid = extractRawHash(digestInfo);
    std::vector<OidAttempt> oidAttempts;
    if (scheme == SignScheme::RsaPkcs1 || scheme == SignScheme::RsaSha256Pkcs1) {
        // sigS_PKCS1_V15_SHA_256 = 0.4.0.127.0.7.2.2.2.1.3
        static constexpr uint8_t kSigPkcs1Sha256[] = {0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x01, 0x03};
        if (rawHashForOid.size() == 32)
            oidAttempts.push_back({kSigPkcs1Sha256, rawHashForOid});
    }
    if (scheme == SignScheme::RsaPkcs1 || scheme == SignScheme::RsaSha1Pkcs1) {
        // sigS_PKCS1_V15_SHA_1 = 0.4.0.127.0.7.2.2.2.1.1
        static constexpr uint8_t kSigPkcs1Sha1[] = {0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x01, 0x01};
        if (rawHashForOid.size() == 20)
            oidAttempts.push_back({kSigPkcs1Sha1, rawHashForOid});
    }
    if (scheme == SignScheme::RsaPkcs1 || scheme == SignScheme::RsaSha384Pkcs1) {
        // sigS_PKCS1_V15_SHA_384 = 0.4.0.127.0.7.2.2.2.1.4
        static constexpr uint8_t kSigPkcs1Sha384[] = {0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x01, 0x04};
        if (rawHashForOid.size() == 48)
            oidAttempts.push_back({kSigPkcs1Sha384, rawHashForOid});
    }
    if (scheme == SignScheme::RsaPkcs1 || scheme == SignScheme::RsaSha512Pkcs1) {
        // sigS_PKCS1_V15_SHA_512 = 0.4.0.127.0.7.2.2.2.1.5
        static constexpr uint8_t kSigPkcs1Sha512[] = {0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x01, 0x05};
        if (rawHashForOid.size() == 64)
            oidAttempts.push_back({kSigPkcs1Sha512, rawHashForOid});
    }
    if (scheme == SignScheme::RsaPssSha256) {
        // sigS_PSS_SHA_256 = 0.4.0.127.0.7.2.2.2.2.3
        static constexpr uint8_t kSigPssSha256[] = {0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x03};
        auto h = computeHash(EVP_sha256(), rawData);
        oidAttempts.push_back({kSigPssSha256, std::move(h)});
    }
    if (scheme == SignScheme::RsaPssSha384) {
        static constexpr uint8_t kSigPssSha384[] = {0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x04};
        auto h = computeHash(EVP_sha384(), rawData);
        oidAttempts.push_back({kSigPssSha384, std::move(h)});
    }
    if (scheme == SignScheme::RsaPssSha512) {
        static constexpr uint8_t kSigPssSha512[] = {0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x02, 0x05};
        auto h = computeHash(EVP_sha512(), rawData);
        oidAttempts.push_back({kSigPssSha512, std::move(h)});
    }

    // Every signature the card returns goes to the caller's judge before it
    // is accepted: a card can "accept" an attempt it does not understand -- a
    // hash-specific algorithm handed a hash hashes it again -- and answer a
    // well-formed signature over the wrong value. A signature the judge
    // refuses is not returned; the next attempt is tried.
    // Whether the card answered a signature that the judge refused. It
    // becomes signatureRefused() only where the ladder ends without a
    // signature: a judge or a reader that throws has given no verdict.
    bool refused = false;
    const auto accepted = [&](const std::vector<uint8_t>& sig) {
        if (sig.empty())
            return false;
        if (accepts(sig))
            return true;
        refused = true;
        return false;
    };

    auto tryAllAttempts = [&]() -> std::vector<uint8_t> {
        // OID-style attempts first — BSI TR-03110 cards reject legacy 1-byte
        // algo references with SW 6A80 / wrong-padded-block on PSO. When
        // none of the OID attempts succeed (the typical case on legacy
        // cards that don't speak the OID dialect), fall through to the
        // single-byte form.
        for (const auto& a : oidAttempts) {
            auto sig = tryMsePsoOid(a.oid, keyRef, a.psoData, sigLen, lastPsoSW);
            if (accepted(sig))
                return sig;
        }
        for (const auto& a : oidAttempts) {
            auto sig = tryMsePsoOid(a.oid, altKeyRef, a.psoData, sigLen, lastPsoSW);
            if (accepted(sig))
                return sig;
        }
        for (const auto& a : attempts) {
            auto sig = tryMsePso(a.sigAlgo, keyRef, a.psoData, sigLen, lastPsoSW);
            if (accepted(sig))
                return sig;
        }
        for (const auto& a : attempts) {
            auto sig = tryMsePso(a.sigAlgo, altKeyRef, a.psoData, sigLen, lastPsoSW);
            if (accepted(sig))
                return sig;
        }
        return {};
    };

    // Strategy 1: AID-based — verify PIN inline, then sign
    LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15] Strategy 1: AID-based\n");
    if (!selectApplet())
        throw std::runtime_error("PKCS15: failed to select applet");
    int pinStatus = verifyPinInline(pinInfo, pinData);
    if (pinStatus == 0)
        throw std::runtime_error("PKCS15: PIN refused");
    if (pinStatus == 1) {
        auto result = tryAllAttempts();
        if (!result.empty())
            return result;
        LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                         "[PKCS15] Strategy 1: all attempts failed, lastSW=%04X\n", lastPsoSW);
    }

    // Strategy 2: path-based — navigate to PIN's DF, verify, then navigate to
    // the key's DF (NOT AID SELECT which resets security state on some cards,
    // and NOT the metadata PKCS#15 DF which would miss SSCD-bound keys whose
    // file lives outside DF_PKCS15_FID — observed on certain IAS-ECC
    // hash-on-card SSCDs where the sign key path resolves under a sibling
    // DF). When the key has no explicit path (or only a 2-byte FID) we
    // fall back to the metadata DF so SR eID and other "key under
    // DF_PKCS15_FID" cards keep working.
    if (!pinInfo.path.empty()) {
        LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign, "[PKCS15] Strategy 2: path-based\n");
        selectByPath(pinInfo.path);
        pinStatus = verifyPinInline(pinInfo, pinData);
        if (pinStatus == 0)
            throw std::runtime_error("PKCS15: PIN refused");
        if (pinStatus == 1) {
            // Prefer the key's DF (drop the trailing 2-byte EF when the
            // path ends with the key file itself). When key.path is
            // empty or only encodes a bare 2-byte FID, fall back to the
            // PKCS#15 metadata DF to preserve pre-4.1 behaviour for
            // cards whose key file lives directly under it.
            std::vector<std::uint8_t> targetPath;
            if (key.path.size() >= 4 && (key.path.size() % 2) == 0) {
                targetPath.assign(key.path.begin(), key.path.end() - 2);
            } else {
                targetPath.assign(DF_PKCS15_FID.begin(), DF_PKCS15_FID.end());
            }
            selectByPath(targetPath);
            auto result = tryAllAttempts();
            if (!result.empty())
                return result;
            LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                             "[PKCS15] Strategy 2: all attempts failed, lastSW=%04X\n", lastPsoSW);
        }
    }

    lastSignatureRefused = refused;
    throw std::runtime_error("PKCS15: all signing attempts failed");
}

std::vector<uint8_t> PKCS15Card::extractRawHash(const std::vector<uint8_t>& digestInfo)
{
    // DER DigestInfo: SEQUENCE { SEQUENCE { OID, NULL }, OCTET STRING hash }
    // Extract the raw hash from a DER-encoded DigestInfo structure.
    if (digestInfo.size() < 11 || digestInfo[0] != 0x30)
        return {};

    // The shared BER length decode, with this parser's ceiling: a DigestInfo
    // never needs more than two length octets (`next - pos` up to 3). A length
    // that does not decode means there is no raw hash to offer.
    auto readLen = [&](size_t& pos) -> std::optional<size_t> {
        const auto parsed = LibreSCRS::SmartCard::Internal::tryParseLength(digestInfo.data(), digestInfo.size(), pos);
        if (!parsed.ok || parsed.next - pos > 3)
            return std::nullopt;
        pos = parsed.next;
        return parsed.length;
    };

    size_t pos = 1; // skip outer SEQUENCE tag
    if (!readLen(pos))
        return {};

    // Inner SEQUENCE (AlgorithmIdentifier)
    if (pos >= digestInfo.size() || digestInfo[pos] != 0x30)
        return {};
    pos++; // skip tag
    const auto innerLen = readLen(pos);
    if (!innerLen || *innerLen > digestInfo.size() - pos)
        return {};
    pos += *innerLen; // skip AlgorithmIdentifier content

    // OCTET STRING containing hash
    if (pos >= digestInfo.size() || digestInfo[pos] != 0x04)
        return {};
    pos++; // skip tag
    const auto hashLenParsed = readLen(pos);
    if (!hashLenParsed)
        return {};
    const size_t hashLen = *hashLenParsed;

    if (pos + hashLen > digestInfo.size())
        return {};

    return {digestInfo.begin() + static_cast<ptrdiff_t>(pos),
            digestInfo.begin() + static_cast<ptrdiff_t>(pos + hashLen)};
}

bool PKCS15Card::selectByPath(std::span<const uint8_t> path, uint8_t selectP2)
{
    const bool trace = LibreSCRS::Internal::signTraceOn();
    lastFileStatus = 0x9000;
    if (path.empty() || path.size() % 2 != 0) {
        lastFileStatus = 0;
        return false;
    }

    uint8_t p2 = (selectP2 != 0x00) ? selectP2 : fileSelectP2;

    // Skip 3FFF prefix — in PKCS#15 this means "current application DF",
    // and we already selected the applet via AID
    size_t startIdx = 0;
    if (path.size() >= 2 && path[0] == 0x3F && path[1] == 0xFF) {
        startIdx = 2;
    }

    for (size_t i = startIdx; i + 1 < path.size(); i += 2) {
        auto resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(
            LibreSCRS::SmartCard::Internal::selectByFileId(path[i], path[i + 1], p2), LibreSCRS::CancelToken{}));
        if (trace)
            LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                             "[PKCS15::selectByPath] FID=%02X%02X P2=%02X SW=%04X\n", path[i],
                                             path[i + 1], p2, resp.statusWord());
        if (resp.isSuccess())
            continue;

        // Try alternative P2 on retryable errors
        if (resp.statusWord() == 0x6700 || resp.statusWord() == 0x6A86) {
            uint8_t altP2 = (p2 == 0x0C) ? 0x00 : 0x0C;
            resp = LibreSCRS::SmartCard::Internal::orThrow(channel.transmit(
                LibreSCRS::SmartCard::Internal::selectByFileId(path[i], path[i + 1], altP2), LibreSCRS::CancelToken{}));
            if (trace)
                LibreSCRS::Internal::tracePrintf(LibreSCRS::log::TraceChannel::Sign,
                                                 "[PKCS15::selectByPath] FID=%02X%02X retry altP2=%02X SW=%04X\n",
                                                 path[i], path[i + 1], altP2, resp.statusWord());
            if (resp.isSuccess()) {
                fileSelectP2 = altP2;
                p2 = altP2;
                continue;
            }
        }
        lastFileStatus = resp.statusWord();
        return false;
    }
    return true;
}

std::vector<uint8_t> PKCS15Card::readSelectedFile()
{
    std::vector<uint8_t> result;
    size_t offset = 0;
    lastFileStatus = 0x9000;

    while (true) {
        auto resp = LibreSCRS::SmartCard::Internal::orThrow(
            channel.transmit(LibreSCRS::SmartCard::Internal::readBinary(static_cast<uint16_t>(offset),
                                                                        static_cast<uint16_t>(MAX_FILE_SIZE - offset)),
                             LibreSCRS::CancelToken{}));

        // 6282 = standard EOF; 6A86 = some tokens signal EOF this way
        bool isEof = resp.statusWord() == 0x6282 || (resp.statusWord() == 0x6A86 && !result.empty());

        if (resp.data.empty() || (!resp.isSuccess() && !isEof)) {
            if (!resp.isSuccess() && !isEof)
                lastFileStatus = resp.statusWord();
            break;
        }

        result.insert(result.end(), resp.data.begin(), resp.data.end());
        offset += resp.data.size();

        if (offset >= MAX_FILE_SIZE)
            break;
        if (isEof)
            break;
    }

    return result;
}

} // namespace pkcs15
