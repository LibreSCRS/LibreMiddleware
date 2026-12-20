// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace pkcs15 {

struct TokenInfo
{
    std::string label;
    std::string serialNumber;
    std::string manufacturer;
};

struct CertificateInfo
{
    std::string label;
    std::vector<uint8_t> id;
    bool authority = false;
    std::vector<uint8_t> path;
};

enum class KeyType : uint8_t { Rsa = 0, Ec = 1 };

struct PrivateKeyInfo
{
    std::string label;
    std::vector<uint8_t> id;
    std::vector<uint8_t> authId; // from CommonObjectAttributes — references PinInfo.id
    uint16_t keySizeBits = 0;
    std::vector<uint8_t> path;
    uint8_t accessFlags = 0;
    uint8_t keyReference = 0; // from CommonKeyAttributes; non-zero, it takes precedence over path (keyHandle)
    bool canSign = false;     // digitalSignature (bit 0) or nonRepudiation (bit 1) in usage flags
    // KeyUsageFlags derive: bit 8, the MSB of the flags' second byte. The
    // unused-bits count (at most 7) never covers that bit; bits past
    // nonRepudiation (9) -- some cards set an undefined bit 15 -- are ignored.
    bool canDerive = false;
    KeyType keyType = KeyType::Rsa;
    // CommonObjectAttributes userConsent: how many times the holder must
    // consent before this key is used. Non-zero means the card wants the PIN
    // presented per operation, which PKCS#11 spells CKA_ALWAYS_AUTHENTICATE.
    // 0 = absent, the common case; never defaulted to 1. The whole INTEGER is
    // kept -- 256 is encoded 01 00, and its last octet alone reads as absent --
    // and a value wider than this field saturates, so any non-zero encoding
    // stays non-zero. A present but zero-length INTEGER saturates too, and of
    // several INTEGERs the largest is kept.
    uint32_t userConsent = 0;
};

/// True when the card wants the PIN presented again for every operation with
/// @p key: PKCS#15 userConsent present and non-zero, which PKCS#11 publishes as
/// CKA_ALWAYS_AUTHENTICATE. The one rule both the card plugin and the PKCS#11
/// slot read, so the two cannot disagree about a key.
[[nodiscard]] inline bool requiresPerOperationAuth(const PrivateKeyInfo& key) noexcept
{
    return key.userConsent != 0;
}

/// The value the card command selects @p key by, for messages that have to
/// tell the card's keys apart. Same precedence as the command's own key
/// selection (PKCS15Card::resolveKeyRef): the keyReference when the PrKDF
/// carries one, otherwise the last two bytes of the key's path, otherwise 1.
/// Two keys in one DF differ in their reference, never in their path.
/// Internal: no caller names a key by it -- a key is named by its KeyId.
[[nodiscard]] inline uint16_t keyHandle(const PrivateKeyInfo& key) noexcept
{
    if (key.keyReference != 0)
        return key.keyReference;
    if (key.path.size() >= 2)
        return static_cast<uint16_t>((key.path[key.path.size() - 2] << 8) | key.path[key.path.size() - 1]);
    return 1;
}

/// One EF.PuKDF record. Deliberately its own type rather than a reuse of
/// PrivateKeyInfo: a public key has no authId and no userConsent (nothing
/// protects it), and carrying members that are structurally always empty
/// invites code to branch on them.
struct PublicKeyInfo
{
    std::string label;
    std::vector<uint8_t> id; // pairs with PrivateKeyInfo::id and CertificateInfo::id
    uint16_t keySizeBits = 0;
    std::vector<uint8_t> path; // where the key's file lives; empty when the record carries the key
    uint8_t keyReference = 0;
    KeyType keyType = KeyType::Rsa;
    // EC only: the DER re-encoding of the ECParameters element in the
    // record's keyInfo (one whole element) -- the curve a bare ECPoint needs.
    // Empty when the record has no keyInfo or names its parameters by
    // reference.
    std::vector<uint8_t> ecParameters;
    // The key written into the record itself (ObjectValue direct [0]): the DER
    // re-encoding of the one element the [0] wraps. Empty when the key is in a
    // file, or the [0] does not wrap exactly one element.
    std::vector<uint8_t> value;
};

/// One EF.DODF record. The parser lifts identity and location only -- what a
/// data container means (an MS-minidriver cmapfile, a vendor blob) is the
/// consumer's decision, so the applicationOID stays raw bytes.
struct DataObjectInfo
{
    std::string label;                   // CommonObjectAttributes label
    std::string applicationName;         // CommonDataObjectAttributes applicationName
    std::vector<uint8_t> applicationOid; // CommonDataObjectAttributes applicationOID, raw
    std::vector<uint8_t> path;           // where the container's content lives
};

enum class PinType { Bcd = 0, Ascii = 1, Utf8 = 2, HalfNibbleBcd = 3, Iso9564 = 4 };

struct PinInfo
{
    std::string label;
    std::vector<uint8_t> id; // from CommonAuthObjectAttributes — this PIN's PKCS#15 object ID
    uint8_t pinReference = 0;
    PinType pinType = PinType::Utf8;
    int minLength = 0;
    int storedLength = 0;
    int maxLength = 0;
    bool hasMaxLength = false;
    uint8_t padChar = 0x00;
    std::string lastPinChange;
    std::vector<uint8_t> path;
    bool local = false;
    bool initialized = false;
    bool unblockDisabled = false;
    bool unblockingPin = false;
    bool soPin = false;          // pinFlags soPin bit
    bool changeDisabled = false; // pinFlags change-disabled bit
    // pinFlags needs-padding bit: the card takes this PIN's value filled up to storedLength with padChar.
    // False also when the flags are too short to carry the bit.
    bool needsPadding = false;
    bool hasPadChar = false; // the record carries a padChar; without one, padChar holds no card data
    // Protecting object's id from CommonObjectAttributes (the auth object
    // this PIN is protected/unblocked by — mirrors PrivateKeyInfo.authId).
    // Empty when the entry carries no authId.
    std::vector<uint8_t> authId;
    // Whether a card that does not know pinReference may be asked for it
    // with the local bit (0x80) cleared: only when that is a different
    // reference no other PIN of the profile carries. Set by
    // applyLocalBitFallbackRule; false for a PinInfo built any other way.
    bool localBitFallback = false;
};

// Sets PinInfo::localBitFallback on every PIN of one profile: the reference
// with the local bit cleared may stand in for a PIN's reference only when it
// differs from it and is not another PIN's own reference -- asking for it
// would otherwise present this PIN to that one.
inline void applyLocalBitFallbackRule(std::vector<PinInfo>& pins)
{
    for (auto& pin : pins) {
        const uint8_t alt = pin.pinReference & 0x7F;
        pin.localBitFallback = alt != pin.pinReference;
        for (const auto& other : pins) {
            if (&other != &pin && other.pinReference == alt)
                pin.localBitFallback = false;
        }
    }
}

struct ObjectDirectory
{
    std::vector<uint8_t> privateKeysPath;
    std::vector<uint8_t> publicKeysPath;
    std::vector<uint8_t> trustedPublicKeysPath;
    std::vector<uint8_t> secretKeysPath;
    std::vector<uint8_t> certificatesPath;
    std::vector<uint8_t> trustedCertificatesPath;
    std::vector<uint8_t> usefulCertificatesPath;
    std::vector<uint8_t> dataObjectsPath;
    std::vector<uint8_t> authObjectsPath;
};

struct PKCS15Profile
{
    TokenInfo tokenInfo;
    ObjectDirectory odf;
    std::vector<CertificateInfo> certificates;
    std::vector<PrivateKeyInfo> privateKeys;
    std::vector<PublicKeyInfo> publicKeys;
    std::vector<DataObjectInfo> dataObjects;
    std::vector<PinInfo> pins;
};

struct PinResult
{
    bool success = false;
    int retriesLeft = -1;
    bool blocked = false;
};

/// Per-credential counters read from a card. Every field is absent unless
/// the card exposed it. `uses*` is the credential's own usage budget
/// (e.g. a PUK good for N unblocks); `unblocksLeft` is the remaining
/// resets of the retry counter.
struct CredentialCounters
{
    std::optional<int> retriesLeft;
    std::optional<int> retriesMax;
    std::optional<int> usesLeft;
    std::optional<int> usesMax;
    std::optional<int> unblocksLeft;
};

/// One security data object as the card returned it. Fields the object does not carry stay empty.
struct SdoObject
{
    std::vector<std::uint8_t> df;       ///< Absolute DF path it was read in, without the leading 3F00.
    std::uint16_t type = 0;             ///< First two bytes of the object's type field.
    std::optional<std::uint8_t> authId; ///< What authenticating grants (PIN), or defines (auth state).
    std::array<std::uint8_t, 2> sdoId{};
    std::vector<std::uint8_t> acl;
    std::optional<std::uint8_t> lifeCycle;
    CredentialCounters counters;                   ///< Absent tags stay empty.
    std::uint8_t operation = 0;                    ///< Authentication-state objects only.
    std::vector<std::array<std::uint8_t, 4>> crts; ///< Authentication-state objects only.
    struct PinUsage
    {
        std::optional<std::uint8_t> transportAuthId; ///< Granted instead of authId while in transport mode.
        std::optional<int> minLength, maxLength;
    };
    std::optional<PinUsage> usage; ///< PIN only; empty: the usage part was not read.
};

/// The first two bytes of the type field (@ref SdoObject::type) of a PIN object and of an
/// authentication-state object.
inline constexpr std::uint16_t kSdoTypePin = 0x1041;
inline constexpr std::uint16_t kSdoTypeAuthState = 0x1043;

/// The life-cycle states (@ref SdoObject::lifeCycle) that are told apart: still being initialised;
/// deactivated, which for a key means waiting to be activated; active; terminated.
inline constexpr std::uint8_t kSdoLifeCycleInitialising = 0x03;
inline constexpr std::uint8_t kSdoLifeCycleDeactivated = 0x04;
inline constexpr std::uint8_t kSdoLifeCycleActive = 0x05;
inline constexpr std::uint8_t kSdoLifeCycleTerminated = 0x0F;

/// Whether @p object was read in a life-cycle state in which the card holds it and it cannot be used:
/// still being initialised, deactivated, terminated. An object that shows no life cycle is not.
[[nodiscard]] constexpr bool readAsInactive(const SdoObject& object) noexcept
{
    return object.lifeCycle == kSdoLifeCycleInitialising || object.lifeCycle == kSdoLifeCycleDeactivated ||
           object.lifeCycle == kSdoLifeCycleTerminated;
}

/// What looking for the authentication-state object that defines one identifier in one DF came to.
struct SdoSearchOutcome
{
    enum class Kind : std::uint8_t {
        Found,      ///< `object` is the one.
        Absent,     ///< Every number a search asks for was asked, and none holds it.
        Unresolved, ///< Not known: the search was cut short, or did not run. Never a sign that there is none.
        /// Only the question's own number was asked, and it did not hold the object; nothing is known of the
        /// rest of the DF. A search that goes on through the DF never comes to this.
        OwnNumberOnly
    };
    Kind kind = Kind::Unresolved;
    std::optional<SdoObject> object; ///< Set exactly when `kind` is `Found`.
};
/// What one session has learned about where authentication-state objects live. Copied in and out of the
/// session's state by value; holds no card state, only personalisation data and the time already spent.
///
/// An entry is what a search that ran came to, and is not asked for again: `Found` and `Absent` because the
/// card's personalisation does not change, `Unresolved` because the search that the time budget cut is not
/// repeated. A search that did not run leaves no entry. When two copies are joined an entry already there is
/// kept, so an `Unresolved` one is never replaced by a guess.
struct SdoSearchMemory
{
    std::map<std::pair<std::vector<std::uint8_t>, std::uint8_t>, SdoSearchOutcome> authStates;
    std::chrono::milliseconds spent{0};
};

/// True when the card's refusal of a PIN leaves it blocked: 6983, or a wrong
/// PIN answered 63C0 -- no tries left, so every later VERIFY is refused. The
/// one reading of a refusal for every PKCS#15 path that reports a blocked PIN.
[[nodiscard]] constexpr bool refusalBlocksPin(const PinResult& result) noexcept
{
    return !result.success && (result.blocked || result.retriesLeft == 0);
}

// Signing scheme — abstracts PKCS#11 mechanism types for the card layer.
enum class SignScheme : uint8_t {
    RsaPkcs1,
    RsaSha1Pkcs1,
    RsaSha256Pkcs1,
    RsaSha384Pkcs1,
    RsaSha512Pkcs1,
    RsaPssSha256,
    RsaPssSha384,
    RsaPssSha512,
    EcdsaRaw,
};

// ISO 7816-8 / BSI TR-03110 algorithm references for MSE SET.
// Signature algorithms (used in Digital Signature Template, P2=0xB6)
namespace sig_algo {
constexpr uint8_t RSA_PKCS1_V15 = 0x02;    // RSA PKCS#1 v1.5 (de facto standard)
constexpr uint8_t RSA_RAW = 0x08;          // RSA PKCS#1 v1.5 plain (terminal encodes)
constexpr uint8_t RSA_SHA1_PKCS1 = 0x0A;   // RSA PKCS#1 v1.5 with SHA-1
constexpr uint8_t RSA_SHA256_PKCS1 = 0x28; // RSA PKCS#1 v1.5 with SHA-256 (non-IAS-ECC vendors)
constexpr uint8_t RSA_SHA384_PKCS1 = 0x29; // RSA PKCS#1 v1.5 with SHA-384 (non-IAS-ECC vendors)
constexpr uint8_t RSA_SHA512_PKCS1 = 0x2A; // RSA PKCS#1 v1.5 with SHA-512 (non-IAS-ECC vendors)
// IAS-ECC convention (certain hash-on-card SSCDs such as SCE 8.0-C2V0,
// German nPA, and several other QSCDs) combines a base RSA algorithm
// with a hash flag:
//   RSA_PKCS=0x02 | SHA1=0x10 -> 0x12   (same as RSA_SHA1_PKCS1 by coincidence)
//   RSA_PKCS=0x02 | SHA2=0x40 -> 0x42   (the SHA-256 PKCS#1 algo on IAS-ECC)
// Sign emits both legacy (0x28) and IAS-ECC (0x42) attempts so a single
// code path serves both card families.
constexpr uint8_t RSA_SHA256_PKCS1_IASECC = 0x42;
constexpr uint8_t RSASSA_PSS_SHA256 = 0x2B; // RSASSA-PSS with SHA-256
constexpr uint8_t RSASSA_PSS_SHA384 = 0x2C; // RSASSA-PSS with SHA-384
constexpr uint8_t RSASSA_PSS_SHA512 = 0x2D; // RSASSA-PSS with SHA-512
constexpr uint8_t ECDSA_PLAIN = 0x04;       // ECDSA plain (no internal hashing)
} // namespace sig_algo

// PKCS#15 application AID (A0 00 00 00 63 "PKCS-15")
inline constexpr std::array<uint8_t, 12> kPkcs15Aid = {0xA0, 0x00, 0x00, 0x00, 0x63, 0x50,
                                                       0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35};

// PKCS#15 DF file ID
inline constexpr std::array<uint8_t, 2> DF_PKCS15_FID = {0x50, 0x15};

// Vendor AODF defaults used by the deferred-profile path when an applet
// refuses PKCS#15 directory reads pre-login: the slot must guess a
// PinInfo to drive the VERIFY apdu, then read the real AODF once
// authentication succeeds. The reference numbers below match the most
// common vendor convention ("User PIN" / "SO PIN" sections of the
// PKCS#15 token AODF) and have proven stable across hardware variants.
inline constexpr uint8_t kSafeSignDefaultUserPinRef = 0x03; // User PIN reference.
inline constexpr uint8_t kSafeSignDefaultSoPinRef = 0x01;   // SO PIN reference.

} // namespace pkcs15
