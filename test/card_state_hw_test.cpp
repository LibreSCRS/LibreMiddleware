// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// PIN and key state of a real card, read without presenting anything.
//
// Lists the PINs and the keys through the pkcs15 and opensc plugins of this
// build tree, twice each, and prints what the records say: identities, states
// and counters. Each plugin reads a card exactly once; "once" counts the
// reads, not the questions a plugin asks to decide whether it serves the card
// or needs a secret first, which every session opened here repeats. The test presents no secret at all: it reads no
// PIN, no unblocking code and no access number from the environment, deposits nothing and calls no entry that changes
// the card. A plugin that asks for the access number is left unread. That reading costs nothing is measured, not
// assumed: the counters of the first listing and of the second must be equal. And after the whole test: when both
// plugins are done with a card, a fresh session lists its PINs once more through the pkcs15 plugin, and those counters
// must equal the ones of that plugin's first listing. This closing listing is a read like the others and presents
// nothing either.
//
// Nothing of the holder is printed: no label, no certificate, no serial
// number, no key fingerprint. A key is named by its place in the list and by
// the PIN it is under.
//
// The time each call took is printed as a measurement; nothing is claimed
// about it.
//
// The mode comes from LIBRESCRS_HW_CARD_STATE; unset or unknown, every
// hardware test SKIPs, so a card that happens to sit in a reader cannot turn
// a run red:
//   * transport-pin-and-deactivated-key — the test card whose signature PIN
//     still holds its transport value and whose signature key waits for its
//     activation. What the pkcs15 plugin publishes is judged; that it reads
//     the state from the card at all also shows that its own profile read
//     recognises the card. What the opensc plugin publishes is printed only.
//   * records-only — any card: the records of both plugins are printed and
//     nothing is claimed about their values.
//   * both-plugins-agree — a card that both plugins serve and read without a
//     secret: the records of both are printed, and for every PIN both publish
//     and every key both name, the state they read from the card must be the
//     same. SKIPs when the opensc plugin does not serve the card. Which
//     OpenSC driver takes the card is OpenSC's decision and follows its
//     configuration (OPENSC_CONF), which this test neither sets nor reads.
//   * opensc-parity — a card on which the opensc plugin reads the state from
//     the card's own objects and runs the steps itself: for every PIN both
//     plugins publish, the state, the counters, the lengths and the offers
//     must be the same, and for every key both name, whether it waits for its
//     activation and can be activated. Every difference is a failure; the
//     kind, and the access number only the pkcs15 plugin lists, are not
//     compared. SKIPs as both-plugins-agree does.
// Optional: LIBRESCRS_TEST_READER (exact reader name; default: every reader).
//
// The judges are plain functions over what was read, so the suite
// CardStateJudge runs them on made-up readings without a card.

#include <gtest/gtest.h>

#include "HwReaderRig.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <pcsc_connection.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <filesystem>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::Plugin::UnblockStyle;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::OpenError;

namespace {

using LibreSCRS::TestSupport::HwReaderRig::envOpt;
using LibreSCRS::TestSupport::HwReaderRig::Findings;
using LibreSCRS::TestSupport::HwReaderRig::hex;
using LibreSCRS::TestSupport::HwReaderRig::kBusyRetries;
using LibreSCRS::TestSupport::HwReaderRig::mentions;
using LibreSCRS::TestSupport::HwReaderRig::openSession;
using LibreSCRS::TestSupport::HwReaderRig::pinById;
using LibreSCRS::TestSupport::HwReaderRig::pluginFor;
using LibreSCRS::TestSupport::HwReaderRig::readersUnderTest;
using LibreSCRS::TestSupport::HwReaderRig::report;
using LibreSCRS::TestSupport::HwReaderRig::text;

constexpr std::string_view kModeVariable = "LIBRESCRS_HW_CARD_STATE";
constexpr std::string_view kModeTransport = "transport-pin-and-deactivated-key";
constexpr std::string_view kModeRecords = "records-only";
constexpr std::string_view kModeAgree = "both-plugins-agree";
constexpr std::string_view kModeParity = "opensc-parity";

// The plugins read, in this order. The first is the one the transport mode
// judges.
constexpr std::string_view kJudgedPlugin = "pkcs15";
constexpr std::string_view kOtherPlugin = "opensc";
constexpr std::array<std::string_view, 2> kPluginIds = {kJudgedPlugin, kOtherPlugin};

// One plugin's claim on one card.
struct Claim
{
    std::string reader;
    std::string pluginId;
};

// Everything the test reads from one claim, in the order it was read, with
// how long each call took.
struct Reading
{
    std::vector<PinStatusEntry> pinsFirst;
    std::vector<KeyData> keysFirst;
    std::vector<PinStatusEntry> pinsSecond;
    std::vector<KeyData> keysSecond;
    std::chrono::milliseconds firstListing{0};
    std::chrono::milliseconds firstKeys{0};
    std::chrono::milliseconds secondListing{0};
    std::chrono::milliseconds secondKeys{0};
};

template <typename Call>
auto timed(std::chrono::milliseconds& took, Call&& call)
{
    const auto start = std::chrono::steady_clock::now();
    auto result = std::forward<Call>(call)();
    took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
    return result;
}

Reading read(const CardPlugin& plugin, CardSession& session)
{
    Reading r;
    r.pinsFirst = timed(r.firstListing, [&] { return plugin.getPINList(session); });
    r.keysFirst = timed(r.firstKeys, [&] { return plugin.readKeys(session); });
    r.pinsSecond = timed(r.secondListing, [&] { return plugin.getPINList(session); });
    r.keysSecond = timed(r.secondKeys, [&] { return plugin.readKeys(session); });
    return r;
}

void print(const Claim& claim, const Reading& r)
{
    std::cout << "[card-state] reader=\"" << claim.reader << "\" plugin=" << claim.pluginId
              << " pins=" << r.pinsFirst.size() << " keys=" << r.keysFirst.size() << "\n";
    std::cout << "[card-state]   timing firstListingMs=" << r.firstListing.count()
              << " firstReadKeysMs=" << r.firstKeys.count() << " secondListingMs=" << r.secondListing.count()
              << " secondReadKeysMs=" << r.secondKeys.count() << "\n";
    std::cout << "[card-state]   secondReading pinsSame=" << (r.pinsFirst == r.pinsSecond)
              << " keysSame=" << (r.keysFirst == r.keysSecond) << "\n";
    for (const auto& p : r.pinsFirst) {
        std::cout << "[card-state]   pin " << text(p.id) << " kind=" << text(p.kind) << " state=" << text(p.state)
                  << " retriesLeft=" << text(p.retriesLeft) << " retriesMax=" << text(p.retriesMax)
                  << " usesLeft=" << text(p.usesLeft) << " usesMax=" << text(p.usesMax)
                  << " unblocksLeft=" << text(p.unblocksLeft) << " canChange=" << p.canChange
                  << " activatable=" << p.activatable << " unblockable=" << p.unblockable
                  << " unblockedBy=" << text(p.unblockedBy) << " unblockStyle=" << text(p.unblockStyle)
                  << " recovery=" << text(p.recovery) << " minLength=" << text(p.minLength)
                  << " maxLength=" << text(p.maxLength) << " probeSafe=" << p.probeSafe
                  << " protects=" << p.protects.size() << "\n";
    }
    for (std::size_t i = 0; i < r.keysFirst.size(); ++i) {
        const auto& k = r.keysFirst[i];
        std::cout << "[card-state]   key[" << i << "] pin=" << text(k.pin) << " protection=" << text(k.protection)
                  << " activationPending=" << k.activationPending << " activatable=" << k.activatable
                  << " sign=" << k.canSign << " decipher=" << k.canDecipher << " derive=" << k.canDerive
                  << " alwaysAuthenticate=" << k.alwaysAuthenticate << "\n";
    }
}

// What the records of a card whose state the plugin read from the card say
// about its unblock conditions. Who can recover a PIN is published there from a
// condition the card resolved or, where the card does not define it, from the
// PIN its directory names; the record does not tell the two apart. Unknown is
// either neither or one that names nobody this software can present. The change
// condition leaves no such trace: unresolved, the record carries the family's
// answer instead, and the two cannot be told apart from outside the plugin.
void printConditions(const Reading& r)
{
    std::cout << "[card-state]   conditions: a resolved change condition is not visible in a record\n";
    for (const auto& p : r.pinsFirst) {
        std::cout << "[card-state]   pin " << text(p.id) << " unblockCondition="
                  << (p.recovery != PinRecovery::Unknown ? "resolved-or-directory" : "not-shown") << "\n";
    }
}

// What comparing the counters of two listings came to: what is wrong, and
// what could not be compared.
struct CounterVerdict
{
    Findings findings;
    std::vector<std::string> notes;
};

// The security claim of this file, measured: reading the card cost no try,
// no use and no unblock between the listing @p first and the later one
// @p later, which messages call @p laterName. A counter seen in both must be
// the same in both. One seen in a single listing cannot be compared: that it
// appeared or went is not a try spent, so it is a note, not a finding.
CounterVerdict judgeCounters(const std::vector<PinStatusEntry>& first, const std::vector<PinStatusEntry>& later,
                             std::string_view laterName)
{
    CounterVerdict out;
    const std::string name{laterName};
    if (first.size() != later.size())
        out.findings.push_back("the PIN list changed between the first listing and " + name);
    const auto compare = [&](const PinId& id, const char* what, const std::optional<int>& before,
                             const std::optional<int>& after) {
        if (before == after)
            return;
        if (before && after) {
            out.findings.push_back("reading the card moved " + std::string{what} + " of PIN " + text(id) +
                                   " between the first listing and " + name + ": " + std::to_string(*before) + " -> " +
                                   std::to_string(*after));
        } else {
            out.notes.push_back("pin " + text(id) + " " + what + " is in one of the first listing and " + name +
                                " only: " + text(before) + " -> " + text(after));
        }
    };
    for (const auto& before : first) {
        const PinStatusEntry* after = pinById(later, before.id);
        if (after == nullptr) {
            out.findings.push_back("PIN " + text(before.id) + " vanished from " + name);
            continue;
        }
        compare(before.id, "retriesLeft", before.retriesLeft, after->retriesLeft);
        compare(before.id, "usesLeft", before.usesLeft, after->usesLeft);
        compare(before.id, "unblocksLeft", before.unblocksLeft, after->unblocksLeft);
    }
    return out;
}

constexpr std::string_view kSecondListing = "the second listing";
constexpr std::string_view kClosingListing = "the closing listing";

// Prints the notes of @p verdict and reports its findings.
void report(const CounterVerdict& verdict)
{
    for (const auto& note : verdict.notes)
        std::cout << "[card-state]   " << note << "\n";
    report(verdict.findings);
}

// The three PINs of the card of the transport mode.
PinId signaturePin()
{
    return PinId{0x92, PinScope::Df, {0x0D, 0xF5}};
}

PinId userPin()
{
    return PinId{0x86, PinScope::Global, {}};
}

PinId unblockingPin()
{
    return PinId{0x93, PinScope::Global, {}};
}

// The card of this mode as the pkcs15 plugin is to describe it. Its signature
// PIN still holds the transport value: three tries of three, twenty unblocks,
// the holder may leave the transport mode and change the value, and the
// unblocking PIN resets its tries without setting a value. Its user PIN is in
// use and may be changed; the unblocking PIN its directory names recovers it,
// with a new value or without. Its unblocking PIN is in use, five tries of
// five and thirty uses of thirty, is not the holder's to change and is
// recovered by the issuer only. The key under the signature PIN waits for its
// activation, which the plugin can run; no other key waits.
Findings judgeTransportPinAndDeactivatedKey(const Reading& r)
{
    Findings out;
    const auto expect = [&](bool holds, const PinId& id, std::string_view what) {
        if (!holds)
            out.push_back("PIN " + text(id) + ": " + std::string{what});
    };
    const auto counter = [&](const PinId& id, const char* what, const std::optional<int>& read, int expected) {
        if (read != expected) {
            out.push_back("PIN " + text(id) + ": " + what + " is " + text(read) + ", not " + std::to_string(expected));
        }
    };
    const auto state = [&](const PinStatusEntry& p, PinState expected) {
        if (p.state != expected) {
            out.push_back("PIN " + text(p.id) + ": state is " + std::string{text(p.state)} + ", not " +
                          std::string{text(expected)});
        }
    };
    const auto recovery = [&](const PinStatusEntry& p, PinRecovery expected) {
        if (p.recovery != expected) {
            out.push_back("PIN " + text(p.id) + ": recovery is " + std::string{text(p.recovery)} + ", not " +
                          std::string{text(expected)});
        }
    };

    if (const PinStatusEntry* p = pinById(r.pinsFirst, signaturePin()); p == nullptr) {
        out.push_back("the PIN list does not hold the signature PIN " + text(signaturePin()));
    } else {
        state(*p, PinState::Transport);
        counter(p->id, "retriesLeft", p->retriesLeft, 3);
        counter(p->id, "retriesMax", p->retriesMax, 3);
        counter(p->id, "unblocksLeft", p->unblocksLeft, 20);
        expect(p->activatable, p->id, "is not activatable");
        expect(p->canChange, p->id, "cannot be changed");
        expect(p->unblockable, p->id, "is not unblockable");
        if (p->unblockedBy != std::optional{unblockingPin()})
            out.push_back("PIN " + text(p->id) + ": unblockedBy is " + text(p->unblockedBy) + ", not the global 93");
        if (p->unblockStyle != UnblockStyle::ResetOnly) {
            out.push_back("PIN " + text(p->id) + ": unblockStyle is " + std::string{text(p->unblockStyle)} +
                          ", not ResetOnly");
        }
        recovery(*p, PinRecovery::HolderViaPuk);
    }

    if (const PinStatusEntry* p = pinById(r.pinsFirst, userPin()); p == nullptr) {
        out.push_back("the PIN list does not hold the user PIN " + text(userPin()));
    } else {
        state(*p, PinState::Operational);
        counter(p->id, "retriesLeft", p->retriesLeft, 3);
        counter(p->id, "retriesMax", p->retriesMax, 3);
        expect(p->canChange, p->id, "cannot be changed");
        expect(p->unblockable, p->id, "is not unblockable");
        expect(p->unblockedBy == std::optional{unblockingPin()}, p->id, "is not unblocked by the global 93");
        expect(p->unblockStyle == UnblockStyle::UnblockAndChange, p->id, "takes no new value in its unblock");
        recovery(*p, PinRecovery::HolderViaPuk);
    }

    if (const PinStatusEntry* p = pinById(r.pinsFirst, unblockingPin()); p == nullptr) {
        out.push_back("the PIN list does not hold the unblocking PIN " + text(unblockingPin()));
    } else {
        state(*p, PinState::Operational);
        counter(p->id, "retriesLeft", p->retriesLeft, 5);
        counter(p->id, "retriesMax", p->retriesMax, 5);
        counter(p->id, "usesLeft", p->usesLeft, 30);
        counter(p->id, "usesMax", p->usesMax, 30);
        expect(!p->canChange, p->id, "can be changed");
        recovery(*p, PinRecovery::IssuerProcess);
    }

    std::size_t underSignaturePin = 0;
    std::size_t others = 0;
    for (std::size_t i = 0; i < r.keysFirst.size(); ++i) {
        const auto& k = r.keysFirst[i];
        const std::string where = "key[" + std::to_string(i) + "] ";
        if (k.pin == std::optional{signaturePin()}) {
            ++underSignaturePin;
            if (!k.activationPending)
                out.push_back(where + "is under the signature PIN and does not wait for its activation");
            if (!k.activatable)
                out.push_back(where + "is under the signature PIN and is not activatable");
        } else {
            ++others;
            if (k.activationPending)
                out.push_back(where + "is not under the signature PIN and waits for an activation");
        }
    }
    if (underSignaturePin != 1) {
        out.push_back("expected exactly one key under the signature PIN, read " + std::to_string(underSignaturePin));
    }
    if (others == 0)
        out.push_back("no key outside the signature PIN was read");
    return out;
}

// What comparing the records of the two plugins about one card came to.
struct Agreement
{
    Findings findings;
    std::size_t pins = 0; ///< PINs both plugins publish.
    std::size_t keys = 0; ///< Keys both plugins name.
};

bool offersNoOperation(const KeyData& k)
{
    return !k.canSign && !k.canDecipher && !k.canDerive && !k.canSignPss;
}

// What the pkcs15 plugin (@p judged) and the opensc plugin (@p other) read
// from one card must be the same: for a PIN both publish, its state and its
// tries; for a key both name, whether it waits for its activation, whether
// any operation is offered with it at all, and whether its protection is
// known. A state one of them did not read is not the state the other read.
// Everything else in a record is the plugin's own: what it offers to do, the
// counters only one of them publishes, the kind, the lengths. A PIN or a key
// one plugin leaves out is not compared; the counts say how much was. A key
// is named by its place in the list of @p judged, never by its identity.
Agreement judgeAgreement(const Reading& judged, const Reading& other)
{
    Agreement out;
    const auto through = [](const std::string& a, const std::string& b) {
        return a + " through " + std::string{kJudgedPlugin} + " and " + b + " through " + std::string{kOtherPlugin};
    };
    for (const auto& a : judged.pinsFirst) {
        const PinStatusEntry* b = pinById(other.pinsFirst, a.id);
        if (b == nullptr)
            continue;
        ++out.pins;
        const std::string pin = "PIN " + text(a.id) + ": ";
        if (a.state != b->state) {
            out.findings.push_back(pin + "state is " +
                                   through(std::string{text(a.state)}, std::string{text(b->state)}));
        }
        if (a.retriesLeft != b->retriesLeft)
            out.findings.push_back(pin + "retriesLeft is " + through(text(a.retriesLeft), text(b->retriesLeft)));
        if (a.retriesMax != b->retriesMax)
            out.findings.push_back(pin + "retriesMax is " + through(text(a.retriesMax), text(b->retriesMax)));
    }
    for (std::size_t i = 0; i < judged.keysFirst.size(); ++i) {
        const auto& a = judged.keysFirst[i];
        const auto found = std::ranges::find(other.keysFirst, a.id, &KeyData::id);
        if (found == other.keysFirst.end())
            continue;
        const auto& b = *found;
        ++out.keys;
        const std::string key = "key[" + std::to_string(i) + "] ";
        if (a.activationPending != b.activationPending) {
            out.findings.push_back(key + "activationPending is " +
                                   through(std::to_string(a.activationPending), std::to_string(b.activationPending)));
        }
        if (offersNoOperation(a) != offersNoOperation(b))
            out.findings.push_back(key + "is offered an operation by one plugin only");
        if ((a.protection == KeyProtection::Unknown) != (b.protection == KeyProtection::Unknown))
            out.findings.push_back(key + "has an unknown protection through one plugin only");
    }
    return out;
}

// What the pkcs15 plugin (@p judged) and the opensc plugin (@p other) publish
// for one card on the row where the opensc plugin reads state from the
// card's own objects and runs the steps itself: for every PIN both publish,
// every field the two derive from the card the same way -- the state, the
// counters, the lengths and the offers --, and for every key both name
// whether it waits for its activation and can be activated. The kind is the
// plugin's own; a PIN only one of them publishes, the access number of the
// pkcs15 plugin among them, is not compared.
Findings judgeParity(const Reading& judged, const Reading& other)
{
    Findings out;
    const auto through = [](const std::string& a, const std::string& b) {
        return a + " through " + std::string{kJudgedPlugin} + " and " + b + " through " + std::string{kOtherPlugin};
    };
    const auto flag = [](bool value) { return std::string{value ? "1" : "0"}; };
    for (const auto& a : judged.pinsFirst) {
        const PinStatusEntry* b = pinById(other.pinsFirst, a.id);
        if (b == nullptr)
            continue;
        const std::string pin = "PIN " + text(a.id) + ": ";
        const auto differs = [&](std::string_view field, const std::string& mine, const std::string& theirs) {
            if (mine != theirs)
                out.push_back(pin + std::string{field} + " is " + through(mine, theirs));
        };
        differs("state", std::string{text(a.state)}, std::string{text(b->state)});
        differs("retriesLeft", text(a.retriesLeft), text(b->retriesLeft));
        differs("retriesMax", text(a.retriesMax), text(b->retriesMax));
        differs("usesLeft", text(a.usesLeft), text(b->usesLeft));
        differs("usesMax", text(a.usesMax), text(b->usesMax));
        differs("unblocksLeft", text(a.unblocksLeft), text(b->unblocksLeft));
        differs("minLength", text(a.minLength), text(b->minLength));
        differs("maxLength", text(a.maxLength), text(b->maxLength));
        differs("canChange", flag(a.canChange), flag(b->canChange));
        differs("activatable", flag(a.activatable), flag(b->activatable));
        differs("unblockable", flag(a.unblockable), flag(b->unblockable));
        differs("unblockedBy", text(a.unblockedBy), text(b->unblockedBy));
        differs("unblockStyle", std::string{text(a.unblockStyle)}, std::string{text(b->unblockStyle)});
        differs("recovery", std::string{text(a.recovery)}, std::string{text(b->recovery)});
    }
    // A key is matched by its identity; the n-th key under one identity in
    // one list with the n-th under it in the other.
    for (std::size_t i = 0; i < judged.keysFirst.size(); ++i) {
        const auto& a = judged.keysFirst[i];
        const auto nth = std::count_if(judged.keysFirst.begin(), judged.keysFirst.begin() + static_cast<long>(i),
                                       [&a](const KeyData& k) { return k.id == a.id; });
        const KeyData* b = nullptr;
        long seen = 0;
        for (const auto& k : other.keysFirst) {
            if (k.id == a.id && seen++ == nth) {
                b = &k;
                break;
            }
        }
        if (b == nullptr)
            continue;
        const std::string key = "key[" + std::to_string(i) + "] ";
        if (a.activationPending != b->activationPending)
            out.push_back(key + "activationPending is " +
                          through(flag(a.activationPending), flag(b->activationPending)));
        if (a.activatable != b->activatable)
            out.push_back(key + "activatable is " + through(flag(a.activatable), flag(b->activatable)));
    }
    return out;
}

// What the walk over the cards came to.
struct Walk
{
    std::size_t read = 0;          ///< Claims read.
    bool judgedPlugin = false;     ///< The pkcs15 plugin read at least one card.
    std::vector<std::string> busy; ///< Readers given up on, each with the plugin that was not read.
    /// Readers whose card the pkcs15 plugin serves and did not read, because
    /// it asks for a secret first.
    std::vector<std::string> asksSecret;
    bool closingMissed = false; ///< A closing listing was not read: its reader stayed busy.
};

// Shared setup and the walk over the cards. SKIPs unless the mode variable
// names the test's mode.
class CardStateHw : public ::testing::Test
{
protected:
    // SKIPs unless the variable names @p mode and a reader exists; the
    // caller returns when IsSkipped().
    void requireMode(std::string_view mode)
    {
        const auto requested = envOpt(kModeVariable);
        if (!requested)
            GTEST_SKIP() << kModeVariable << " not set";
        if (*requested != mode)
            GTEST_SKIP() << kModeVariable << " does not name the mode " << mode;

        readers = readersUnderTest();
        if (readers.empty())
            GTEST_SKIP() << "no readers";
    }

    // The closing listing of @p reader: a fresh session, the pkcs15 plugin,
    // the PINs listed once, and their counters compared with @p first, that
    // plugin's first listing of the card. A reader that stays busy is added
    // to @p walk; any other way of not getting the listing is a failure,
    // since the card was read a moment ago.
    static void closingListing(const std::string& reader, const std::vector<PinStatusEntry>& first, Walk& walk)
    {
        SCOPED_TRACE("reader=" + reader + " closing listing");
        const CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
        auto opened = openSession(reader);
        if (!opened) {
            std::cout << "[card-state] reader=\"" << reader
                      << "\" closing listing not read: " << text(opened.error().kind) << "\n";
            if (opened.error().kind == OpenError::Kind::SessionRefused) {
                walk.closingMissed = true;
                walk.busy.push_back("reader \"" + reader + "\" (closing listing)");
            } else {
                ADD_FAILURE() << "the closing listing was not read: " << text(opened.error().kind);
            }
            return;
        }
        CardSession session{std::move(*opened)};
        const auto plugin = pluginFor(registry, session, kJudgedPlugin);
        if (!plugin || plugin->preReadAuth(session) != LibreSCRS::Auth::PreReadAuthMethod::None) {
            ADD_FAILURE() << "the " << kJudgedPlugin << " plugin read this card and no longer does";
            return;
        }
        std::chrono::milliseconds took{0};
        const auto closing = timed(took, [&] { return plugin->getPINList(session); });
        std::cout << "[card-state] reader=\"" << reader << "\" plugin=" << kJudgedPlugin
                  << " closing listing pins=" << closing.size() << " closingListingMs=" << took.count()
                  << " pinsSame=" << (first == closing) << "\n";
        report(judgeCounters(first, closing, kClosingListing));
    }

    // Runs @p judge(claim, reading) for every (reader, plugin) pair, one pair
    // at a time and each plugin exactly once per card: the session is opened,
    // read and judged, and it and the plugin are gone before the next pair's
    // session is opened. Two sessions on one card would share its selection,
    // and a plugin instance reused for a second session could answer from
    // what it kept for the first. The counters are judged for every pair,
    // and once more per card in the closing listing.
    template <typename Judge>
    Walk forEachClaim(Judge&& judge)
    {
        Walk walk;
        for (const auto& reader : readers) {
            // The pkcs15 plugin's first listing of this reader's card.
            std::optional<std::vector<PinStatusEntry>> judgedFirst;
            for (const auto id : kPluginIds) {
                // Declared first: the registry outlives its plugin and the
                // session the plugin worked on.
                const CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
                if (registry.size() == 0) {
                    ADD_FAILURE() << "no plugins loaded from " << PLUGIN_DIR;
                    return walk;
                }
                auto opened = openSession(reader);
                if (!opened) {
                    std::cout << "[card-state] reader=\"" << reader << "\" plugin=" << id
                              << " not read: " << text(opened.error().kind) << "\n";
                    if (opened.error().kind != OpenError::Kind::SessionRefused)
                        break; // nothing to read in this reader
                    walk.busy.push_back("reader \"" + reader + "\" (plugin " + std::string{id} + ")");
                    continue;
                }
                CardSession session{std::move(*opened)};

                const auto plugin = pluginFor(registry, session, id);
                if (!plugin)
                    continue; // this plugin does not serve the card

                if (plugin->preReadAuth(session) != LibreSCRS::Auth::PreReadAuthMethod::None) {
                    std::cout << "[card-state] reader=\"" << reader << "\" plugin=" << id
                              << " asks for a secret before reading and this test presents none: not read\n";
                    if (id == kJudgedPlugin)
                        walk.asksSecret.push_back("reader \"" + reader + "\"");
                    continue;
                }

                const Claim claim{reader, std::string{id}};
                const Reading r = read(*plugin, session);
                print(claim, r);
                SCOPED_TRACE("reader=" + reader + " plugin=" + claim.pluginId);
                judge(claim, r);
                report(judgeCounters(r.pinsFirst, r.pinsSecond, kSecondListing));
                ++walk.read;
                if (id == kJudgedPlugin) {
                    walk.judgedPlugin = true;
                    judgedFirst = r.pinsFirst;
                }
            }
            if (judgedFirst)
                closingListing(reader, *judgedFirst, walk);
        }
        return walk;
    }

    // The readers of @p walk that stayed busy, for a SKIP's reason.
    static std::string busyReason(const Walk& walk)
    {
        std::string out = "another client held the card after " + std::to_string(kBusyRetries) + " retries:";
        for (const auto& reader : walk.busy)
            out += " " + reader;
        return out;
    }

    // The readers of @p walk whose card the pkcs15 plugin left unread.
    static std::string asksSecretReason(const Walk& walk)
    {
        std::string out = "the pkcs15 plugin asks for a secret before reading, and this test presents none:";
        for (const auto& reader : walk.asksSecret)
            out += " " + reader;
        return out;
    }

    std::vector<std::string> readers;
};

// ---- made-up readings for the judges ----

PinStatusEntry entry(PinId id, PinKind kind, PinState state, int retries)
{
    PinStatusEntry p;
    p.id = std::move(id);
    p.kind = kind;
    p.state = state;
    p.retriesLeft = retries;
    p.retriesMax = retries;
    return p;
}

// The card of the transport mode as the pkcs15 plugin is to describe it.
Reading transportCard()
{
    PinStatusEntry sign = entry(signaturePin(), PinKind::SignPin, PinState::Transport, 3);
    sign.unblocksLeft = 20;
    sign.activatable = true;
    sign.canChange = true;
    sign.unblockable = true;
    sign.unblockedBy = unblockingPin();
    sign.unblockStyle = UnblockStyle::ResetOnly;
    sign.recovery = PinRecovery::HolderViaPuk;

    PinStatusEntry user = entry(userPin(), PinKind::UserPin, PinState::Operational, 3);
    user.canChange = true;
    user.unblockable = true;
    user.unblockedBy = unblockingPin();
    user.unblockStyle = UnblockStyle::UnblockAndChange;
    user.recovery = PinRecovery::HolderViaPuk;

    PinStatusEntry puk = entry(unblockingPin(), PinKind::Puk, PinState::Operational, 5);
    puk.usesLeft = 30;
    puk.usesMax = 30;
    puk.recovery = PinRecovery::IssuerProcess;

    KeyData userKey;
    userKey.pin = userPin();
    KeyData signKey;
    signKey.pin = signaturePin();
    signKey.activationPending = true;
    signKey.activatable = true;

    Reading r;
    r.pinsFirst = r.pinsSecond = {sign, user, puk};
    r.keysFirst = r.keysSecond = {userKey, signKey};
    return r;
}

// The one finding the judge has for @p r; that it is the only one is claimed
// here.
std::string onlyFinding(const Reading& r)
{
    const auto findings = judgeTransportPinAndDeactivatedKey(r);
    std::string all;
    for (const auto& f : findings)
        all += f + " | ";
    EXPECT_EQ(findings.size(), 1U) << all;
    return all;
}

// The transport card as the two plugins describe it, each key under an
// identity of its own. The OpenSC plugin reads the state and the tries and
// stops there: it offers no step out of the transport mode and no activation,
// publishes no use or unblock counter and no recovery, names the signature
// PIN as a user PIN and leaves the access number out. None of that is state.
struct TwoDescriptions
{
    Reading judged;
    Reading other;
};

TwoDescriptions transportCardThroughBothPlugins()
{
    TwoDescriptions out{transportCard(), transportCard()};
    for (Reading* r : {&out.judged, &out.other}) {
        for (std::size_t i = 0; i < r->keysFirst.size(); ++i)
            r->keysFirst[i].id.bytes[0] = static_cast<std::uint8_t>(i + 1);
        r->keysSecond = r->keysFirst;
    }
    out.judged.pinsFirst.push_back(entry(PinId{0x02, PinScope::Global, {}}, PinKind::Can, PinState::Operational, 10));

    PinStatusEntry& sign = out.other.pinsFirst[0];
    sign.kind = PinKind::UserPin;
    sign.unblocksLeft.reset();
    sign.activatable = false;
    sign.canChange = false;
    sign.unblockable = false;
    sign.unblockedBy.reset();
    sign.unblockStyle = UnblockStyle::Unknown;
    sign.recovery = PinRecovery::Unknown;
    sign.maxLength = 10;
    PinStatusEntry& puk = out.other.pinsFirst[2];
    puk.usesLeft.reset();
    puk.usesMax.reset();
    puk.recovery = PinRecovery::Unknown;
    out.other.keysFirst[1].activatable = false;
    return out;
}

// The one finding the agreement judge has; that it is the only one is claimed
// here.
std::string onlyDisagreement(const TwoDescriptions& d)
{
    const auto agreement = judgeAgreement(d.judged, d.other);
    std::string all;
    for (const auto& f : agreement.findings)
        all += f + " | ";
    EXPECT_EQ(agreement.findings.size(), 1U) << all;
    return all;
}

} // namespace

TEST_F(CardStateHw, TransportPinAndDeactivatedKey)
{
    requireMode(kModeTransport);
    if (IsSkipped())
        return;
    const Walk walk = forEachClaim([&](const Claim& claim, const Reading& r) {
        if (claim.pluginId != kJudgedPlugin)
            return; // printed only
        printConditions(r);
        report(judgeTransportPinAndDeactivatedKey(r));
    });
    if (HasFailure())
        return;
    // The card of this mode is read without any secret: a plugin that asks
    // for one did not see the card it is judged on.
    ASSERT_TRUE(walk.asksSecret.empty()) << asksSecretReason(walk);
    // A busy reader took the judged reading or its closing listing away.
    if (!walk.busy.empty() && (!walk.judgedPlugin || walk.closingMissed))
        GTEST_SKIP() << busyReason(walk);
    if (walk.read == 0)
        GTEST_SKIP() << "no reader holds a card that the pkcs15 or the opensc plugin serves";
    EXPECT_TRUE(walk.judgedPlugin) << "the pkcs15 plugin does not serve the card of this mode";
}

TEST_F(CardStateHw, RecordsOnly)
{
    requireMode(kModeRecords);
    if (IsSkipped())
        return;
    const Walk walk = forEachClaim([](const Claim&, const Reading&) {});
    if (HasFailure())
        return;
    if (!walk.asksSecret.empty())
        GTEST_SKIP() << asksSecretReason(walk);
    if (!walk.busy.empty() && (walk.read == 0 || walk.closingMissed))
        GTEST_SKIP() << busyReason(walk);
    if (walk.read == 0)
        GTEST_SKIP() << "no reader holds a card that the pkcs15 or the opensc plugin serves";
}

TEST_F(CardStateHw, BothPluginsAgree)
{
    requireMode(kModeAgree);
    if (IsSkipped())
        return;
    // Per reader: what each plugin read from its card.
    struct Pair
    {
        std::optional<Reading> judged;
        std::optional<Reading> other;
    };
    std::map<std::string, Pair> cards;
    const Walk walk = forEachClaim([&](const Claim& claim, const Reading& r) {
        (claim.pluginId == kJudgedPlugin ? cards[claim.reader].judged : cards[claim.reader].other) = r;
    });
    if (HasFailure())
        return;
    if (!walk.asksSecret.empty())
        GTEST_SKIP() << asksSecretReason(walk);
    // A busy reader took one of the two readings away, or the closing listing.
    if (!walk.busy.empty())
        GTEST_SKIP() << busyReason(walk);
    if (walk.read == 0)
        GTEST_SKIP() << "no reader holds a card that the pkcs15 or the opensc plugin serves";

    std::size_t compared = 0;
    for (const auto& [reader, pair] : cards) {
        if (!pair.judged || !pair.other)
            continue;
        ++compared;
        SCOPED_TRACE("reader=" + reader + " both plugins");
        const Agreement agreement = judgeAgreement(*pair.judged, *pair.other);
        std::cout << "[card-state] reader=\"" << reader << "\" agreement pinsCompared=" << agreement.pins
                  << " keysCompared=" << agreement.keys << " disagreements=" << agreement.findings.size() << "\n";
        report(agreement.findings);
        // An agreement about nothing is not one.
        EXPECT_GT(agreement.pins, 0U) << "the two plugins publish no PIN in common";
        EXPECT_GT(agreement.keys, 0U) << "the two plugins name no key in common";
    }
    if (compared != 0)
        return;
    if (!walk.judgedPlugin)
        GTEST_SKIP() << "the pkcs15 plugin did not claim the card";
    GTEST_SKIP() << "the OpenSC plugin did not claim the card";
}

TEST_F(CardStateHw, OpenscParity)
{
    requireMode(kModeParity);
    if (IsSkipped())
        return;
    struct Pair
    {
        std::optional<Reading> judged;
        std::optional<Reading> other;
    };
    std::map<std::string, Pair> cards;
    const Walk walk = forEachClaim([&](const Claim& claim, const Reading& r) {
        (claim.pluginId == kJudgedPlugin ? cards[claim.reader].judged : cards[claim.reader].other) = r;
    });
    if (HasFailure())
        return;
    if (!walk.asksSecret.empty())
        GTEST_SKIP() << asksSecretReason(walk);
    if (!walk.busy.empty())
        GTEST_SKIP() << busyReason(walk);
    if (walk.read == 0)
        GTEST_SKIP() << "no reader holds a card that the pkcs15 or the opensc plugin serves";

    std::size_t compared = 0;
    for (const auto& [reader, pair] : cards) {
        if (!pair.judged || !pair.other)
            continue;
        ++compared;
        SCOPED_TRACE("reader=" + reader + " parity");
        const Findings findings = judgeParity(*pair.judged, *pair.other);
        std::cout << "[card-state] reader=\"" << reader << "\" parity differences=" << findings.size() << "\n";
        report(findings);
        // A parity about nothing is not one.
        EXPECT_GT(judgeAgreement(*pair.judged, *pair.other).pins, 0U) << "the two plugins publish no PIN in common";
    }
    if (compared != 0)
        return;
    if (!walk.judgedPlugin)
        GTEST_SKIP() << "the pkcs15 plugin did not claim the card";
    GTEST_SKIP() << "the OpenSC plugin did not claim the card";
}

TEST(CardStateJudge, TransportCardHolds)
{
    const Reading r = transportCard();
    const auto findings = judgeTransportPinAndDeactivatedKey(r);
    EXPECT_TRUE(findings.empty()) << findings.front();
    EXPECT_TRUE(judgeCounters(r.pinsFirst, r.pinsSecond, kSecondListing).findings.empty());
}

TEST(CardStateJudge, SignaturePinClaimsAreFound)
{
    const auto with = [](auto&& change) {
        Reading r = transportCard();
        change(r.pinsFirst[0]);
        return onlyFinding(r);
    };
    EXPECT_NE(with([](PinStatusEntry& p) { p.state = PinState::Operational; }).find("state is Operational"),
              std::string::npos);
    EXPECT_NE(with([](PinStatusEntry& p) { p.retriesLeft = 2; }).find("retriesLeft is 2, not 3"), std::string::npos);
    EXPECT_NE(with([](PinStatusEntry& p) { p.retriesMax.reset(); }).find("retriesMax is -, not 3"), std::string::npos);
    EXPECT_NE(with([](PinStatusEntry& p) { p.unblocksLeft = 19; }).find("unblocksLeft is 19, not 20"),
              std::string::npos);
    EXPECT_NE(with([](PinStatusEntry& p) { p.activatable = false; }).find("is not activatable"), std::string::npos);
    EXPECT_NE(with([](PinStatusEntry& p) { p.canChange = false; }).find("cannot be changed"), std::string::npos);
    EXPECT_NE(with([](PinStatusEntry& p) { p.unblockable = false; }).find("is not unblockable"), std::string::npos);
    EXPECT_NE(with([](PinStatusEntry& p) { p.unblockedBy = userPin(); }).find("unblockedBy is"), std::string::npos);
    EXPECT_NE(with([](PinStatusEntry& p) { p.unblockStyle = UnblockStyle::SetsNewPin; }).find("not ResetOnly"),
              std::string::npos);
    EXPECT_NE(with([](PinStatusEntry& p) { p.recovery = PinRecovery::Unknown; }).find("not HolderViaPuk"),
              std::string::npos);
}

TEST(CardStateJudge, UserAndUnblockingPinClaimsAreFound)
{
    const auto with = [](std::size_t pin, auto&& change) {
        Reading r = transportCard();
        change(r.pinsFirst[pin]);
        return onlyFinding(r);
    };
    EXPECT_NE(with(1, [](PinStatusEntry& p) { p.state = PinState::Transport; }).find("not Operational"),
              std::string::npos);
    EXPECT_NE(with(1, [](PinStatusEntry& p) { p.retriesLeft = 1; }).find("retriesLeft is 1, not 3"), std::string::npos);
    EXPECT_NE(with(1, [](PinStatusEntry& p) { p.canChange = false; }).find("cannot be changed"), std::string::npos);
    EXPECT_NE(with(1, [](PinStatusEntry& p) { p.unblockable = false; }).find("is not unblockable"), std::string::npos);
    EXPECT_NE(with(1, [](PinStatusEntry& p) { p.unblockedBy.reset(); }).find("not unblocked by"), std::string::npos);
    EXPECT_NE(with(1, [](PinStatusEntry& p) { p.unblockStyle = UnblockStyle::ResetOnly; }).find("no new value"),
              std::string::npos);
    EXPECT_NE(with(1, [](PinStatusEntry& p) { p.recovery = PinRecovery::Unknown; }).find("not HolderViaPuk"),
              std::string::npos);

    EXPECT_NE(with(2, [](PinStatusEntry& p) { p.state = PinState::Blocked; }).find("not Operational"),
              std::string::npos);
    EXPECT_NE(with(2, [](PinStatusEntry& p) { p.retriesMax = 3; }).find("retriesMax is 3, not 5"), std::string::npos);
    EXPECT_NE(with(2, [](PinStatusEntry& p) { p.usesLeft = 29; }).find("usesLeft is 29, not 30"), std::string::npos);
    EXPECT_NE(with(2, [](PinStatusEntry& p) { p.usesMax.reset(); }).find("usesMax is -, not 30"), std::string::npos);
    EXPECT_NE(with(2, [](PinStatusEntry& p) { p.canChange = true; }).find("can be changed"), std::string::npos);
    EXPECT_NE(with(2, [](PinStatusEntry& p) { p.recovery = PinRecovery::Unknown; }).find("not IssuerProcess"),
              std::string::npos);

    Reading gone = transportCard();
    gone.pinsFirst.erase(gone.pinsFirst.begin());
    EXPECT_NE(onlyFinding(gone).find("does not hold the signature PIN"), std::string::npos);
}

TEST(CardStateJudge, KeyClaimsAreFound)
{
    Reading idle = transportCard();
    idle.keysFirst[1].activationPending = false;
    EXPECT_NE(onlyFinding(idle).find("does not wait for its activation"), std::string::npos);

    Reading stuck = transportCard();
    stuck.keysFirst[1].activatable = false;
    EXPECT_NE(onlyFinding(stuck).find("is not activatable"), std::string::npos);

    Reading other = transportCard();
    other.keysFirst[0].activationPending = true;
    EXPECT_NE(onlyFinding(other).find("waits for an activation"), std::string::npos);

    Reading none = transportCard();
    none.keysFirst.pop_back();
    EXPECT_NE(onlyFinding(none).find("exactly one key under the signature PIN, read 0"), std::string::npos);

    Reading alone = transportCard();
    alone.keysFirst.erase(alone.keysFirst.begin());
    EXPECT_NE(onlyFinding(alone).find("no key outside the signature PIN"), std::string::npos);
}

TEST(CardStateJudge, CounterThatMovedIsFound)
{
    Reading r = transportCard();
    r.pinsSecond[0].retriesLeft = 2;
    r.pinsSecond[0].unblocksLeft = 19;
    r.pinsSecond[2].usesLeft = 29;
    const auto verdict = judgeCounters(r.pinsFirst, r.pinsSecond, kSecondListing);
    ASSERT_EQ(verdict.findings.size(), 3U);
    EXPECT_TRUE(mentions(verdict.findings, "moved retriesLeft"));
    EXPECT_TRUE(mentions(verdict.findings, "the second listing: 3 -> 2"));
    EXPECT_TRUE(mentions(verdict.findings, "moved unblocksLeft"));
    EXPECT_TRUE(mentions(verdict.findings, "moved usesLeft"));
    EXPECT_TRUE(verdict.notes.empty());

    Reading shorter = transportCard();
    shorter.pinsSecond.pop_back();
    EXPECT_TRUE(mentions(judgeCounters(shorter.pinsFirst, shorter.pinsSecond, kSecondListing).findings,
                         "vanished from the second listing"));
}

TEST(CardStateJudge, CounterInOneListingOnlyIsANoteNotAFinding)
{
    // Appearing, and going: neither is a value that moved.
    Reading r = transportCard();
    r.pinsFirst[1].retriesLeft.reset();
    r.pinsSecond[0].unblocksLeft.reset();
    r.pinsSecond[2].usesLeft.reset();
    const auto verdict = judgeCounters(r.pinsFirst, r.pinsSecond, kSecondListing);
    EXPECT_TRUE(verdict.findings.empty()) << verdict.findings.front();
    ASSERT_EQ(verdict.notes.size(), 3U);
    EXPECT_TRUE(
        mentions(verdict.notes, "retriesLeft is in one of the first listing and the second listing only: - -> 3"));
    EXPECT_TRUE(mentions(verdict.notes, "unblocksLeft is in one of"));
    EXPECT_TRUE(mentions(verdict.notes, "usesLeft is in one of"));
}

TEST(CardStateJudge, ClosingListingIsHeldToTheFirst)
{
    // What the closing listing is compared with is the first listing, by the
    // same rules, and the messages name it.
    const Reading r = transportCard();
    EXPECT_TRUE(judgeCounters(r.pinsFirst, r.pinsFirst, kClosingListing).findings.empty());

    auto closing = r.pinsFirst;
    closing[0].retriesLeft = 2;
    closing[1].retriesLeft.reset();
    const auto verdict = judgeCounters(r.pinsFirst, closing, kClosingListing);
    ASSERT_EQ(verdict.findings.size(), 1U);
    EXPECT_TRUE(mentions(verdict.findings, "between the first listing and the closing listing: 3 -> 2"));
    ASSERT_EQ(verdict.notes.size(), 1U);
    EXPECT_TRUE(mentions(verdict.notes, "the closing listing only: 3 -> -"));

    closing.pop_back();
    EXPECT_TRUE(
        mentions(judgeCounters(r.pinsFirst, closing, kClosingListing).findings, "vanished from the closing listing"));
}

TEST(CardStateJudge, PluginsThatAgreeHaveNoFinding)
{
    // What differs between the two descriptions here is an offer, a counter
    // one plugin does not publish, the kind, a length, and the access number
    // only one of them lists. The state, the tries and the keys are the same.
    const TwoDescriptions d = transportCardThroughBothPlugins();
    const auto agreement = judgeAgreement(d.judged, d.other);
    EXPECT_TRUE(agreement.findings.empty()) << agreement.findings.front();
    EXPECT_EQ(agreement.pins, 3U);
    EXPECT_EQ(agreement.keys, 2U);
}

TEST(CardStateJudge, ADifferentStateIsFound)
{
    TwoDescriptions d = transportCardThroughBothPlugins();
    d.other.pinsFirst[0].state = PinState::Operational;
    EXPECT_NE(onlyDisagreement(d).find("state is Transport through pkcs15 and Operational through opensc"),
              std::string::npos);

    // A state one plugin did not read is not the state the other read.
    TwoDescriptions unread = transportCardThroughBothPlugins();
    unread.other.pinsFirst[1].state = PinState::Unknown;
    EXPECT_NE(onlyDisagreement(unread).find("state is Operational through pkcs15 and Unknown through opensc"),
              std::string::npos);
}

TEST(CardStateJudge, ADifferentRetryCounterIsFound)
{
    TwoDescriptions left = transportCardThroughBothPlugins();
    left.other.pinsFirst[0].retriesLeft = 2;
    EXPECT_NE(onlyDisagreement(left).find("retriesLeft is 3 through pkcs15 and 2 through opensc"), std::string::npos);

    TwoDescriptions max = transportCardThroughBothPlugins();
    max.other.pinsFirst[2].retriesMax = 3;
    EXPECT_NE(onlyDisagreement(max).find("retriesMax is 5 through pkcs15 and 3 through opensc"), std::string::npos);

    TwoDescriptions absent = transportCardThroughBothPlugins();
    absent.other.pinsFirst[1].retriesLeft.reset();
    EXPECT_NE(onlyDisagreement(absent).find("retriesLeft is 3 through pkcs15 and - through opensc"), std::string::npos);
}

TEST(CardStateJudge, ADifferentKeyStateIsFound)
{
    TwoDescriptions pending = transportCardThroughBothPlugins();
    pending.other.keysFirst[1].activationPending = false;
    EXPECT_NE(onlyDisagreement(pending).find("key[1] activationPending is 1 through pkcs15 and 0 through opensc"),
              std::string::npos);

    // A key one plugin offers an operation with and the other none.
    TwoDescriptions offered = transportCardThroughBothPlugins();
    offered.judged.keysFirst[0].canSign = true;
    EXPECT_NE(onlyDisagreement(offered).find("key[0] is offered an operation by one plugin only"), std::string::npos);

    // Which operation is the plugin's own; that there is one is not.
    TwoDescriptions both = transportCardThroughBothPlugins();
    both.judged.keysFirst[0].canSign = true;
    both.other.keysFirst[0].canDerive = true;
    EXPECT_TRUE(judgeAgreement(both.judged, both.other).findings.empty());

    TwoDescriptions unprotected = transportCardThroughBothPlugins();
    unprotected.other.keysFirst[0].protection = KeyProtection::Pin;
    EXPECT_NE(onlyDisagreement(unprotected).find("key[0] has an unknown protection through one plugin only"),
              std::string::npos);
}

TEST(CardStateJudge, WhatOnePluginLeavesOutIsNotCompared)
{
    // A PIN or a key that one plugin does not publish is no disagreement, and
    // it is not counted as compared either: a caller that needs a comparison
    // reads the counts.
    TwoDescriptions d = transportCardThroughBothPlugins();
    d.other.pinsFirst.erase(d.other.pinsFirst.begin());
    d.other.keysFirst.pop_back();
    const auto agreement = judgeAgreement(d.judged, d.other);
    EXPECT_TRUE(agreement.findings.empty()) << agreement.findings.front();
    EXPECT_EQ(agreement.pins, 2U);
    EXPECT_EQ(agreement.keys, 1U);

    const auto nothing = judgeAgreement(d.judged, Reading{});
    EXPECT_TRUE(nothing.findings.empty());
    EXPECT_EQ(nothing.pins, 0U);
    EXPECT_EQ(nothing.keys, 0U);
}

// The parity judge, without a card: two equal readings agree, and each field
// it compares, changed alone, is one finding that names it.
TEST(CardStateParityJudge, EachFieldItComparesIsOneFinding)
{
    const TwoDescriptions same{transportCard(), transportCard()};
    EXPECT_TRUE(judgeParity(same.judged, same.other).empty());

    struct Change
    {
        std::string_view field;
        std::function<void(PinStatusEntry&)> apply;
    };
    const std::vector<Change> pinChanges{
        {"state", [](PinStatusEntry& p) { p.state = PinState::Operational; }},
        {"retriesLeft", [](PinStatusEntry& p) { p.retriesLeft = 2; }},
        {"retriesMax", [](PinStatusEntry& p) { p.retriesMax = 5; }},
        {"usesLeft", [](PinStatusEntry& p) { p.usesLeft = 7; }},
        {"usesMax", [](PinStatusEntry& p) { p.usesMax = 7; }},
        {"unblocksLeft", [](PinStatusEntry& p) { p.unblocksLeft = 19; }},
        {"minLength", [](PinStatusEntry& p) { p.minLength = 4; }},
        {"maxLength", [](PinStatusEntry& p) { p.maxLength = 12; }},
        {"canChange", [](PinStatusEntry& p) { p.canChange = !p.canChange; }},
        {"activatable", [](PinStatusEntry& p) { p.activatable = !p.activatable; }},
        {"unblockable", [](PinStatusEntry& p) { p.unblockable = !p.unblockable; }},
        {"unblockedBy", [](PinStatusEntry& p) { p.unblockedBy = userPin(); }},
        {"unblockStyle", [](PinStatusEntry& p) { p.unblockStyle = UnblockStyle::SetsNewPin; }},
        {"recovery", [](PinStatusEntry& p) { p.recovery = PinRecovery::IssuerProcess; }},
    };
    for (const auto& change : pinChanges) {
        SCOPED_TRACE(std::string{change.field});
        Reading other = transportCard();
        change.apply(other.pinsFirst[0]);
        const auto findings = judgeParity(transportCard(), other);
        ASSERT_EQ(findings.size(), 1U);
        EXPECT_TRUE(mentions(findings, change.field)) << findings.front();
    }

    const std::vector<std::pair<std::string_view, std::function<void(KeyData&)>>> keyChanges{
        {"activationPending", [](KeyData& k) { k.activationPending = !k.activationPending; }},
        {"activatable", [](KeyData& k) { k.activatable = !k.activatable; }},
    };
    for (const auto& [field, apply] : keyChanges) {
        SCOPED_TRACE(std::string{field});
        Reading other = transportCard();
        apply(other.keysFirst[1]);
        const auto findings = judgeParity(transportCard(), other);
        ASSERT_EQ(findings.size(), 1U);
        EXPECT_TRUE(mentions(findings, field)) << findings.front();
    }
}

// The kind is each plugin's own, and the access number only the pkcs15
// plugin publishes is no disagreement.
TEST(CardStateParityJudge, TheKindAndTheAccessNumberAreNotCompared)
{
    Reading other = transportCard();
    other.pinsFirst[0].kind = PinKind::UserPin;
    EXPECT_TRUE(judgeParity(transportCard(), other).empty());

    Reading judged = transportCard();
    judged.pinsFirst.push_back(entry(PinId{0x02, PinScope::Global, {}}, PinKind::Can, PinState::Operational, 10));
    EXPECT_TRUE(judgeParity(judged, transportCard()).empty());
}
