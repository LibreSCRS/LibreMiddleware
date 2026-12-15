// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// Key and certificate pairing against a real card, without any PIN.
//
// Reads what the pkcs15 and opensc plugins publish about a card's keys,
// certificates and PINs and judges the pairing. Nothing here presents a PIN
// value to the card: the test deposits no PIN and runs no private-key or
// PIN-management operation. The one secret it may present is the card access
// number, and only when a plugin asks for it. Listing the PINs may make a
// plugin ask the card for a retry counter with an empty status command; that
// form must not cost a try, and the test measures it instead of assuming it —
// the counters read before the first call and after the last one must be
// equal.
//
// Only the pairing verdict, the key fingerprint, the protection state and the
// PIN identity are printed; never a certificate, a subject or a label.
//
// The mode comes from LIBRESCRS_HW_PAIRING; unset or unknown, every hardware
// test SKIPs, so a card that happens to sit in a reader cannot turn a run red:
//   * auth-proven-sign-mismatch  (suite PairingHw) — the test card whose
//     second certificate carries another key than its key file;
//   * every-end-entity-offered   (suite PairingRegressionHw) — any card that
//     signs today: no certificate may lose its key.
// Optional: LIBRESCRS_TEST_READER (exact reader name; default: every reader),
// LIBRESCRS_TEST_CAN (used only when the plugin asks for the access number).
//
// The two judges are plain functions over what was read, so the suite
// PairingJudge runs them on made-up readings without a card.

#include <gtest/gtest.h>

#include "ec_test_key.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/CredentialResult.h>
#include <LibreSCRS/Certificate/ParsedCertificate.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <pcsc_connection.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::CertificateData;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::Pairing;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::SmartCard::CardSession;

namespace {

constexpr std::string_view kModeVariable = "LIBRESCRS_HW_PAIRING";
constexpr std::string_view kModeMismatch = "auth-proven-sign-mismatch";
constexpr std::string_view kModeRegression = "every-end-entity-offered";

// The plugins whose pairing is under test, in no particular order; the order
// that matters is the registry's, read per card.
constexpr std::array<std::string_view, 2> kPluginIds = {"pkcs15", "opensc"};

std::optional<std::string> envOpt(std::string_view name)
{
    const char* v = std::getenv(std::string{name}.c_str());
    if (v == nullptr || v[0] == '\0')
        return std::nullopt;
    return std::string{v};
}

std::string hex(std::span<const std::uint8_t> bytes)
{
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const std::uint8_t b : bytes) {
        out.push_back(kDigits[b >> 4]);
        out.push_back(kDigits[b & 0x0F]);
    }
    return out;
}

std::string_view text(Pairing p)
{
    switch (p) {
    case Pairing::NoKey:
        return "NoKey";
    case Pairing::Proven:
        return "Proven";
    case Pairing::CardDeclared:
        return "CardDeclared";
    case Pairing::KeyMismatch:
        return "KeyMismatch";
    }
    return "?";
}

std::string_view text(KeyProtection p)
{
    switch (p) {
    case KeyProtection::Unknown:
        return "Unknown";
    case KeyProtection::None:
        return "None";
    case KeyProtection::Pin:
        return "Pin";
    }
    return "?";
}

std::string_view text(PinScope s)
{
    switch (s) {
    case PinScope::Global:
        return "Global";
    case PinScope::Application:
        return "Application";
    case PinScope::Df:
        return "Df";
    }
    return "?";
}

std::string text(const PinId& pin)
{
    std::string out =
        "ref=" + hex(std::array<std::uint8_t, 1>{pin.reference}) + " scope=" + std::string{text(pin.scope)};
    if (!pin.dfPath.empty())
        out += " path=" + hex(pin.dfPath);
    return out;
}

std::string text(const std::optional<PinId>& pin)
{
    return pin ? text(*pin) : std::string{"-"};
}

const KeyData* keyById(const std::vector<KeyData>& keys, const KeyId& id)
{
    const auto it = std::ranges::find(keys, id, &KeyData::id);
    return it == keys.end() ? nullptr : &*it;
}

const PinStatusEntry* pinById(const std::vector<PinStatusEntry>& pins, const PinId& id)
{
    const auto it = std::ranges::find(pins, id, &PinStatusEntry::id);
    return it == pins.end() ? nullptr : &*it;
}

// One plugin's claim on one card.
struct Claim
{
    std::string reader;
    std::string pluginId;
    // First of the plugins under test (pkcs15, opensc) in the registry's
    // order for this card. Other plugins may still come before both.
    bool front = false;
};

// Everything the test reads from one claim. The PIN list brackets the other
// calls so that its counters can be compared.
struct Reading
{
    std::vector<PinStatusEntry> pinsBefore;
    std::vector<KeyData> keys;
    std::vector<CertificateData> certificates;
    std::vector<PinStatusEntry> pinsAfter;
};

Reading read(const CardPlugin& plugin, CardSession& session)
{
    Reading r;
    r.pinsBefore = plugin.getPINList(session);
    r.keys = plugin.readKeys(session);
    r.certificates = plugin.readCertificates(session);
    r.pinsAfter = plugin.getPINList(session);
    return r;
}

// A certificate that is not a CA: BasicConstraints absent, or cA false. One
// that does not parse counts as end-entity, so that it is reported, not passed.
bool isEndEntity(const CertificateData& c)
{
    const auto parsed = LibreSCRS::Certificate::ParsedCertificate::fromDer(c.derBytes);
    if (!parsed)
        return true;
    const auto constraints = parsed->basicConstraints();
    return !constraints || !constraints->isCa;
}

void print(const Claim& claim, const Reading& r)
{
    std::cout << "[pairing] reader=\"" << claim.reader << "\" plugin=" << claim.pluginId
              << (claim.front ? " (first of the two)" : "") << " keys=" << r.keys.size()
              << " certificates=" << r.certificates.size() << " pins=" << r.pinsAfter.size() << "\n";
    for (std::size_t i = 0; i < r.certificates.size(); ++i) {
        const auto& c = r.certificates[i];
        const KeyData* key = c.key ? keyById(r.keys, *c.key) : nullptr;
        std::cout << "[pairing]   certificate[" << i << "] pairing=" << text(c.pairing)
                  << " endEntity=" << isEndEntity(c) << " key=" << (c.key ? hex(c.key->bytes) : std::string{"-"})
                  << " protection=" << (key != nullptr ? text(key->protection) : std::string_view{"-"})
                  << " pin=" << (key != nullptr ? text(key->pin) : std::string{"-"}) << "\n";
    }
    for (std::size_t i = 0; i < r.keys.size(); ++i) {
        const auto& k = r.keys[i];
        std::cout << "[pairing]   key[" << i << "] id=" << hex(k.id.bytes) << " protection=" << text(k.protection)
                  << " pin=" << text(k.pin) << " sign=" << k.canSign << " decipher=" << k.canDecipher
                  << " derive=" << k.canDerive << " alwaysAuthenticate=" << k.alwaysAuthenticate << "\n";
    }
    for (const auto& p : r.pinsAfter) {
        std::cout << "[pairing]   pin " << text(p.id) << " protects=" << p.protects.size()
                  << " retriesLeft=" << (p.retriesLeft ? std::to_string(*p.retriesLeft) : std::string{"-"}) << "\n";
    }
}

// What a judge found wrong; empty when the reading holds.
using Findings = std::vector<std::string>;

void report(const Findings& findings)
{
    for (const auto& finding : findings)
        ADD_FAILURE() << finding;
}

// The security claim of this file, measured: whatever the plugin sent to learn
// the counters cost no try. A counter the plugin does not see on both reads
// cannot be compared and is printed instead.
Findings judgeCounters(const Reading& r)
{
    Findings out;
    if (r.pinsBefore.size() != r.pinsAfter.size())
        out.push_back("the PIN list changed between two reads");
    const auto compare = [&](const PinId& id, const char* what, const std::optional<int>& before,
                             const std::optional<int>& after) {
        if (before && after && *before != *after) {
            out.push_back("reading the card cost " + std::string{what} + " of PIN " + text(id) + ": " +
                          std::to_string(*before) + " -> " + std::to_string(*after));
        }
    };
    for (const auto& before : r.pinsBefore) {
        const PinStatusEntry* after = pinById(r.pinsAfter, before.id);
        if (after == nullptr) {
            out.push_back("PIN " + text(before.id) + " vanished from the second read");
            continue;
        }
        if (!before.retriesLeft || !after->retriesLeft)
            std::cout << "[pairing]   pin " << text(before.id) << " retry counter not visible on both reads\n";
        compare(before.id, "a try", before.retriesLeft, after->retriesLeft);
        compare(before.id, "an unblock", before.unblocksLeft, after->unblocksLeft);
        compare(before.id, "a use", before.usesLeft, after->usesLeft);
    }
    return out;
}

// The card of this mode holds two keys. The first certificate's public key is
// the one the card's own public-key file gives for its key: proven. The second
// certificate carries a key the card's key file contradicts: it is shown, but
// names no key, and the key it sat on stays described without a certificate.
// @p generic: the reading is the pkcs15 plugin's, which has the card's
// public-key file and therefore declares nothing on this card.
Findings judgeAuthProvenSignMismatch(const Reading& r, bool generic)
{
    Findings out;
    if (r.keys.size() != 2) {
        out.push_back("expected 2 keys, read " + std::to_string(r.keys.size()));
        return out;
    }
    const auto count = [&](Pairing p) { return std::ranges::count(r.certificates, p, &CertificateData::pairing); };
    if (count(Pairing::Proven) != 1)
        out.push_back("expected exactly one Proven certificate, read " + std::to_string(count(Pairing::Proven)));
    if (count(Pairing::KeyMismatch) != 1) {
        out.push_back("expected exactly one KeyMismatch certificate, read " +
                      std::to_string(count(Pairing::KeyMismatch)));
    }
    if (generic && count(Pairing::CardDeclared) != 0)
        out.push_back("a certificate is CardDeclared on a card that has a public-key file");

    const auto provenCert = std::ranges::find(r.certificates, Pairing::Proven, &CertificateData::pairing);
    if (provenCert == r.certificates.end())
        return out;
    const KeyData* provenKey = provenCert->key ? keyById(r.keys, *provenCert->key) : nullptr;
    if (provenKey == nullptr) {
        out.push_back("the proven certificate names no key of the key list");
        return out;
    }
    if (provenKey->protection != KeyProtection::Pin)
        out.push_back("the proven key's protection is " + std::string{text(provenKey->protection)} + ", not Pin");
    if (!provenKey->pin || provenKey->pin->scope != PinScope::Global)
        out.push_back("the proven key's PIN is " + text(provenKey->pin) + ", not a global PIN");

    const KeyData& other = r.keys[0].id == provenKey->id ? r.keys[1] : r.keys[0];
    if (other.id == provenKey->id) {
        out.push_back("the two keys carry one identity");
        return out;
    }
    for (const auto& c : r.certificates) {
        if (c.key && *c.key == other.id)
            out.push_back("a certificate names the key it does not carry");
    }
    if (!other.alwaysAuthenticate)
        out.push_back("the second key does not ask for its PIN per operation");
    if (!other.pin || other.pin->scope != PinScope::Df || other.pin->dfPath != std::vector<std::uint8_t>{0x0D, 0xF5}) {
        out.push_back("the second key's PIN is " + text(other.pin) + ", not a PIN of DF 0DF5");
        return out;
    }
    const PinStatusEntry* otherPin = pinById(r.pinsAfter, *other.pin);
    if (otherPin == nullptr)
        out.push_back("the PIN list does not hold the second key's PIN");
    else if (otherPin->protects != std::vector<KeyId>{other.id})
        out.push_back("the second key's PIN does not protect exactly that key");
    return out;
}

// A card that signs today keeps every key it had. No certificate is judged to
// carry another key than its own; none loses its key without a word — a
// certificate left without a key although the key list holds its public key,
// or an end-entity certificate left without a key at all; and every offered
// key says how it is protected and what it does. @p offered: how many
// certificates offer a key.
Findings judgeEveryEndEntityOffered(const Reading& r, std::size_t& offered)
{
    Findings out;
    offered = 0;
    for (std::size_t i = 0; i < r.certificates.size(); ++i) {
        const auto& c = r.certificates[i];
        const std::string where = "certificate[" + std::to_string(i) + "] ";
        if (c.pairing == Pairing::KeyMismatch) {
            out.push_back(where + "is KeyMismatch: a certificate of a working card lost its key");
            continue;
        }
        if (c.pairing == Pairing::NoKey) {
            const auto own = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(c.derBytes);
            if (own && keyById(r.keys, own->id) != nullptr)
                out.push_back(where + "is NoKey although the key list holds its public key");
            else if (isEndEntity(c))
                out.push_back(where + "is an end-entity certificate with NoKey");
            continue;
        }
        ++offered;
        const KeyData* key = c.key ? keyById(r.keys, *c.key) : nullptr;
        if (key == nullptr) {
            out.push_back(where + "offers a key the key list does not hold");
            continue;
        }
        if (key->protection == KeyProtection::Unknown)
            out.push_back(where + "offers a key of Unknown protection, which would be refused");
        if (!key->canSign && !key->canDecipher && !key->canDerive)
            out.push_back(where + "offers a key that does nothing");
    }
    return out;
}

// Shared setup and the walk over the cards. SKIPs unless the mode variable
// names this suite's mode.
class PairingHwBase : public ::testing::Test
{
protected:
    [[nodiscard]] virtual std::string_view mode() const = 0;

    void SetUp() override
    {
        const auto requested = envOpt(kModeVariable);
        if (!requested)
            GTEST_SKIP() << kModeVariable << " not set";
        if (*requested != mode())
            GTEST_SKIP() << kModeVariable << " does not name the mode " << mode();

        readers = LibreSCRS::SmartCard::Internal::PCSCConnection::listReaders().value_or(std::vector<std::string>{});
        if (const auto only = envOpt("LIBRESCRS_TEST_READER"))
            std::erase_if(readers, [&](const std::string& name) { return name != *only; });
        if (readers.empty())
            GTEST_SKIP() << "no readers";
    }

    // Runs @p judge(claim, reading) for every (reader, plugin under test)
    // pair, one pair at a time: the session is opened, probed, read and
    // judged, and it and the plugin are gone before the next pair's session
    // is opened. Two sessions on one card would share its selection and its
    // logical channels, and a plugin instance reused for a second session
    // could answer from what it kept for the first. Returns how many claims
    // were judged.
    template <typename Judge>
    std::size_t forEachClaim(Judge&& judge)
    {
        std::size_t judged = 0;
        const auto can = envOpt("LIBRESCRS_TEST_CAN");
        for (const auto& reader : readers) {
            bool opened = false;
            for (const auto id : kPluginIds) {
                // Declared first: the registry outlives its plugin and the
                // session the plugin worked on.
                const CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
                if (registry.size() == 0) {
                    ADD_FAILURE() << "no plugins loaded from " << PLUGIN_DIR;
                    return judged;
                }
                auto open = CardSession::open(reader);
                if (!open) {
                    // The first open failing is a reader without a card. A
                    // later one is the previous pair not letting go.
                    if (opened) {
                        ADD_FAILURE() << "reader \"" << reader << "\": the session for plugin " << id
                                      << " did not open after an earlier session on the same card did; "
                                      << "that plugin was not judged";
                    }
                    break;
                }
                opened = true;
                CardSession session{std::move(*open)};
                const auto candidates = registry.findAllCandidates(session.atr(), session);

                std::shared_ptr<CardPlugin> plugin;
                bool front = true;
                for (const auto& candidate : candidates) {
                    const std::string_view candidateId = candidate->pluginId();
                    if (candidateId == id) {
                        plugin = candidate;
                        break;
                    }
                    if (std::ranges::find(kPluginIds, candidateId) != kPluginIds.end())
                        front = false; // the other plugin under test comes first
                }
                if (!plugin)
                    continue; // this plugin does not serve the card

                if (plugin->preReadAuth(session) == LibreSCRS::Auth::PreReadAuthMethod::Can) {
                    if (!can) {
                        std::cout << "[pairing] reader=\"" << reader << "\" plugin=" << id
                                  << " asks for the access number and LIBRESCRS_TEST_CAN is not set: not judged\n";
                        continue;
                    }
                    session.setCredentialProvider([can](const LibreSCRS::Auth::AuthRequirement&) {
                        std::vector<LibreSCRS::Auth::CredentialEntry> values;
                        values.push_back({"can", LibreSCRS::Secure::String{*can}});
                        return LibreSCRS::Auth::CredentialResult::ok(std::move(values));
                    });
                }

                const Claim claim{reader, std::string{id}, front};
                const Reading r = read(*plugin, session);
                print(claim, r);
                SCOPED_TRACE("reader=" + reader + " plugin=" + claim.pluginId);
                judge(claim, r);
                report(judgeCounters(r));
                ++judged;
            }
        }
        return judged;
    }

    std::vector<std::string> readers;
};

class PairingHw : public PairingHwBase
{
protected:
    [[nodiscard]] std::string_view mode() const override
    {
        return kModeMismatch;
    }
};

class PairingRegressionHw : public PairingHwBase
{
protected:
    [[nodiscard]] std::string_view mode() const override
    {
        return kModeRegression;
    }
};

// ---- made-up readings for the judges ----

PinId globalPin()
{
    return PinId{0x01, PinScope::Global, {}};
}

// A fresh key, described as a PIN-protected signing key, and a self-signed
// certificate over it (no BasicConstraints: an end-entity certificate) with
// the pairing @p pairing.
struct Pair
{
    KeyData key;
    CertificateData certificate;
};

Pair makePair(Pairing pairing)
{
    const auto made = LibreSCRS::TestSupport::makeEcTestKey("P-256");
    const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(made.certDer);
    if (!canonical)
        throw std::runtime_error("the test certificate has no canonical public key");
    Pair p;
    p.key.id = canonical->id;
    p.key.protection = KeyProtection::Pin;
    p.key.pin = globalPin();
    p.key.canSign = true;
    p.certificate.derBytes = made.certDer;
    p.certificate.pairing = pairing;
    if (offersKey(pairing))
        p.certificate.key = canonical->id;
    return p;
}

Reading readingOf(std::initializer_list<Pair> pairs)
{
    Reading r;
    for (const auto& p : pairs) {
        r.keys.push_back(p.key);
        r.certificates.push_back(p.certificate);
    }
    return r;
}

bool mentions(const Findings& findings, std::string_view needle)
{
    return std::ranges::any_of(findings, [&](const std::string& f) { return f.find(needle) != std::string::npos; });
}

// The mismatch card as the generic plugin is to describe it.
Reading mismatchCard()
{
    Pair auth = makePair(Pairing::Proven);
    Pair sign = makePair(Pairing::KeyMismatch);
    sign.key.alwaysAuthenticate = true;
    sign.key.pin = PinId{0x01, PinScope::Df, {0x0D, 0xF5}};
    Reading r = readingOf({auth, sign});
    PinStatusEntry authPin;
    authPin.id = *auth.key.pin;
    authPin.protects = {auth.key.id};
    PinStatusEntry signPin;
    signPin.id = *sign.key.pin;
    signPin.protects = {sign.key.id};
    r.pinsBefore = r.pinsAfter = {authPin, signPin};
    return r;
}

} // namespace

TEST_F(PairingHw, AuthProvenSignMismatch)
{
    // The mode is a contract gate on the generic plugin; the other plugin is
    // judged by the same claims when it serves the card too.
    bool generic = false;
    const std::size_t judged = forEachClaim([&](const Claim& claim, const Reading& r) {
        const bool isGeneric = claim.pluginId == "pkcs15";
        generic = generic || isGeneric;
        report(judgeAuthProvenSignMismatch(r, isGeneric));
    });
    if (judged == 0 && !HasFailure())
        GTEST_SKIP() << "no reader holds a card that the pkcs15 or the opensc plugin serves";
    EXPECT_TRUE(generic) << "the pkcs15 plugin does not serve the card of this mode";
}

TEST_F(PairingRegressionHw, EveryEndEntityOffered)
{
    const std::size_t judged = forEachClaim([&](const Claim& claim, const Reading& r) {
        std::size_t offered = 0;
        report(judgeEveryEndEntityOffered(r, offered));
        // The first of the two plugins must still offer something to sign or
        // decipher with; otherwise every claim above held vacuously.
        if (claim.front) {
            EXPECT_GT(offered, 0U) << "the first plugin offers no key on a card that worked";
        }
    });
    if (judged == 0 && !HasFailure())
        GTEST_SKIP() << "no reader holds a card that the pkcs15 or the opensc plugin serves";
}

TEST(PairingJudge, EveryCertificateOfferedHolds)
{
    std::size_t offered = 0;
    const auto findings =
        judgeEveryEndEntityOffered(readingOf({makePair(Pairing::Proven), makePair(Pairing::CardDeclared)}), offered);
    EXPECT_TRUE(findings.empty()) << findings.front();
    EXPECT_EQ(offered, 2U);
}

TEST(PairingJudge, KeyMismatchIsFound)
{
    std::size_t offered = 0;
    const auto findings =
        judgeEveryEndEntityOffered(readingOf({makePair(Pairing::Proven), makePair(Pairing::KeyMismatch)}), offered);
    ASSERT_EQ(findings.size(), 1U);
    EXPECT_TRUE(mentions(findings, "certificate[1] is KeyMismatch"));
    EXPECT_EQ(offered, 1U);
}

TEST(PairingJudge, CertificateWithoutKeyWhoseKeyIsListedIsFound)
{
    // The key is in the key list, the certificate over it names none.
    std::size_t offered = 0;
    const auto findings =
        judgeEveryEndEntityOffered(readingOf({makePair(Pairing::Proven), makePair(Pairing::NoKey)}), offered);
    ASSERT_EQ(findings.size(), 1U);
    EXPECT_TRUE(mentions(findings, "certificate[1] is NoKey although the key list holds its public key"));
    EXPECT_EQ(offered, 1U);
}

TEST(PairingJudge, EndEntityCertificateWithoutKeyIsFound)
{
    // The key is not described at all: the certificate and its key both went.
    Reading r = readingOf({makePair(Pairing::Proven), makePair(Pairing::NoKey)});
    r.keys.pop_back();
    std::size_t offered = 0;
    const auto findings = judgeEveryEndEntityOffered(r, offered);
    ASSERT_EQ(findings.size(), 1U);
    EXPECT_TRUE(mentions(findings, "certificate[1] is an end-entity certificate with NoKey"));
}

TEST(PairingJudge, OfferedKeyOfUnknownProtectionOrWithoutUseIsFound)
{
    Pair unknown = makePair(Pairing::Proven);
    unknown.key.protection = KeyProtection::Unknown;
    Pair idle = makePair(Pairing::CardDeclared);
    idle.key.canSign = false;
    Pair gone = makePair(Pairing::Proven);
    Reading r = readingOf({unknown, idle, gone});
    r.keys.pop_back();
    std::size_t offered = 0;
    const auto findings = judgeEveryEndEntityOffered(r, offered);
    ASSERT_EQ(findings.size(), 3U);
    EXPECT_TRUE(mentions(findings, "certificate[0] offers a key of Unknown protection"));
    EXPECT_TRUE(mentions(findings, "certificate[1] offers a key that does nothing"));
    EXPECT_TRUE(mentions(findings, "certificate[2] offers a key the key list does not hold"));
}

TEST(PairingJudge, MismatchCardHolds)
{
    const auto findings = judgeAuthProvenSignMismatch(mismatchCard(), true);
    EXPECT_TRUE(findings.empty()) << findings.front();
}

TEST(PairingJudge, MismatchCardWithBothCertificatesOfferedIsFound)
{
    // What the card looked like before keys were paired by public key.
    Reading r = mismatchCard();
    r.certificates[1].pairing = Pairing::Proven;
    r.certificates[1].key = r.keys[1].id;
    const auto findings = judgeAuthProvenSignMismatch(r, true);
    EXPECT_TRUE(mentions(findings, "expected exactly one Proven certificate, read 2"));
    EXPECT_TRUE(mentions(findings, "expected exactly one KeyMismatch certificate, read 0"));
}

TEST(PairingJudge, MismatchCardSecondKeyClaimsAreFound)
{
    Reading r = mismatchCard();
    r.keys[1].alwaysAuthenticate = false;
    r.keys[1].pin = globalPin();
    const auto findings = judgeAuthProvenSignMismatch(r, true);
    EXPECT_TRUE(mentions(findings, "does not ask for its PIN per operation"));
    EXPECT_TRUE(mentions(findings, "not a PIN of DF 0DF5"));

    Reading stray = mismatchCard();
    stray.pinsAfter[1].protects.push_back(stray.keys[0].id);
    EXPECT_TRUE(mentions(judgeAuthProvenSignMismatch(stray, true), "does not protect exactly that key"));
}

TEST(PairingJudge, CardDeclaredIsRefusedOnlyForTheGenericPlugin)
{
    Reading r = mismatchCard();
    Pair declared = makePair(Pairing::CardDeclared);
    r.certificates.push_back(declared.certificate);
    EXPECT_TRUE(mentions(judgeAuthProvenSignMismatch(r, true), "CardDeclared"));
    EXPECT_TRUE(judgeAuthProvenSignMismatch(r, false).empty());
}

TEST(PairingJudge, CounterThatMovedIsFound)
{
    Reading r = mismatchCard();
    r.pinsBefore[0].retriesLeft = 3;
    r.pinsAfter[0].retriesLeft = 3;
    r.pinsBefore[1].retriesLeft = 3;
    r.pinsAfter[1].retriesLeft = 2;
    const auto findings = judgeCounters(r);
    ASSERT_EQ(findings.size(), 1U);
    EXPECT_TRUE(mentions(findings, "cost a try"));
    EXPECT_TRUE(mentions(findings, "3 -> 2"));

    r.pinsAfter.pop_back();
    EXPECT_TRUE(mentions(judgeCounters(r), "vanished from the second read"));
}
