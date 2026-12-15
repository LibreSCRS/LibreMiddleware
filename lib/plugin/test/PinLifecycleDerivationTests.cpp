// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "pin_lifecycle_derivation.h"
#include "pin_family_quirks.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

using namespace LibreSCRS::Plugin;
using namespace LibreSCRS::Plugin::Internal;

// The evidence names its PIN by a PinId, like the entry derived from it: a
// reference of its own beside the id must not come back. The guard sees the
// member where it is.
template <typename T>
concept HasReference = requires(T t) { t.reference; };
static_assert(!HasReference<PinEvidence>);
static_assert(HasReference<PinId>);

namespace {

// AppletSuiteGen1 card AODF facts (hardware-scanned 2026-07-18).
PinEvidence appletSuiteGen1UserPin()
{
    PinEvidence e;
    e.label = "User PIN";
    e.id.reference = 0x86;
    e.ownId = {0x06};
    e.initialized = true;
    // Protected/unblocked by the PUK object (full authId bytes).
    e.authIdChainTarget = std::vector<std::uint8_t>{0x03};
    return e;
}
PinEvidence appletSuiteGen1Puk()
{
    PinEvidence e;
    e.label = "Global PUK";
    e.id.reference = 0x93;
    e.ownId = {0x03}; // chain target of the User PIN
    e.soPinFlag = true;
    e.unblockDisabledFlag = true;
    e.unblockingPinFlag = true;
    e.initialized = true;
    return e;
}
PinEvidence appletSuiteGen1SignPin()
{
    PinEvidence e;
    e.label = "Signature PIN";
    e.id.reference = 0x92;
    e.localScope = true;
    e.inQscdDf = true;
    e.initialized = true;
    return e;
}
PinEvidence appletSuiteGen1Can()
{
    PinEvidence e;
    e.label = "PACE CAN";
    e.id.reference = 0x02;
    e.changeDisabledFlag = true;
    e.unblockDisabledFlag = true;
    e.paceEvidence = true;
    return e;
}
std::vector<PinEvidence> appletSuiteGen1All()
{
    return {appletSuiteGen1UserPin(), appletSuiteGen1Puk(), appletSuiteGen1SignPin(), appletSuiteGen1Can()};
}

} // namespace

TEST(PinLifecycleDerivation, AppletSuiteGen1KindClassification)
{
    const auto all = appletSuiteGen1All();
    const auto* q = findFamilyQuirks(FamilyId::AppletSuiteGen1);
    EXPECT_EQ(derivePinStatus(appletSuiteGen1UserPin(), all, q).kind, PinKind::UserPin);
    EXPECT_EQ(derivePinStatus(appletSuiteGen1Puk(), all, q).kind, PinKind::Puk);
    EXPECT_EQ(derivePinStatus(appletSuiteGen1SignPin(), all, q).kind, PinKind::SignPin);
    EXPECT_EQ(derivePinStatus(appletSuiteGen1Can(), all, q).kind, PinKind::Can);
}

TEST(PinLifecycleDerivation, SoPinAloneIsNotAPuk)
{
    // An SO PIN that is not an unblocker and no chain target stays Unknown.
    PinEvidence e;
    e.label = "SO PIN";
    e.id.reference = 0x01;
    e.soPinFlag = true;
    EXPECT_EQ(derivePinStatus(e, {e}, nullptr).kind, PinKind::Unknown);
}

TEST(PinLifecycleDerivation, BareLowReferenceIsNotACan)
{
    PinEvidence e;
    e.label = "CHV1";
    e.id.reference = 0x02; // low ref, but no PACE evidence
    EXPECT_NE(derivePinStatus(e, {e}, nullptr).kind, PinKind::Can);
}

TEST(PinLifecycleDerivation, PaceEvidenceDoesNotOverrideAPukOrSoPin)
{
    // The CAN rule must not capture a PUK/SO-PIN that happens to carry the
    // change+unblock-disabled shape — a real PUK can be a fixed, non-changeable,
    // non-unblockable value. An unblocking authority stays Puk...
    PinEvidence puk = appletSuiteGen1Puk();
    puk.changeDisabledFlag = true; // now BOTH disabled flags present
    puk.paceEvidence = true;       // as the plugin would set on a usesPace family
    EXPECT_EQ(derivePinStatus(puk, {puk}, nullptr).kind, PinKind::Puk)
        << "an unblocking object with the PACE shape must stay Puk, not Can";

    // ...and a soPin-only object is never a CAN either (stays Unknown, the
    // conservative soPin-only default).
    PinEvidence so;
    so.label = "SO PIN";
    so.id.reference = 0x01;
    so.soPinFlag = true;
    so.changeDisabledFlag = true;
    so.unblockDisabledFlag = true;
    so.paceEvidence = true;
    EXPECT_NE(derivePinStatus(so, {so}, nullptr).kind, PinKind::Can);
}

TEST(PinLifecycleDerivation, UnblockableRequiresChainKnownVariantAndPresentablePuk)
{
    auto all = appletSuiteGen1All();
    // The real table deliberately advertises no verified unblock command
    // form yet, so build a synthetic family row that does — the quirks
    // aggregate is test-constructible for exactly this.
    FamilyQuirks synthetic;
    synthetic.id = FamilyId::AppletSuiteGen1;
    auto& userKind = synthetic.kinds[static_cast<std::size_t>(PinKind::UserPin)];
    userKind.rrcVariantKnown = true;
    userKind.unblockStyle = UnblockStyle::UnblockAndChange;
    const auto* q = &synthetic;

    auto user = derivePinStatus(appletSuiteGen1UserPin(), all, q);
    EXPECT_TRUE(user.unblockable);
    EXPECT_EQ(user.recovery, PinRecovery::HolderViaPuk);

    // Same card, but the PUK itself is blocked → degrade.
    all[1].blocked = true;
    auto degraded = derivePinStatus(appletSuiteGen1UserPin(), all, q);
    EXPECT_FALSE(degraded.unblockable);
    EXPECT_NE(degraded.recovery, PinRecovery::HolderViaPuk);
}

TEST(PinLifecycleDerivation, TwoUnblockerProfileResolvesTheAddressedPuk)
{
    // Two PINs, each chained to its OWN unblocker (multi-byte AODF ids):
    // the PUK-presentability rule must evaluate the PUK the chain names,
    // never merely the first unblocker in enumeration order.
    PinEvidence pinA;
    pinA.label = "PIN A";
    pinA.id.reference = 0x01;
    pinA.ownId = {0x40, 0x01};
    pinA.authIdChainTarget = std::vector<std::uint8_t>{0x40, 0x11};

    PinEvidence pukA;
    pukA.label = "PUK A";
    pukA.id.reference = 0x11;
    pukA.ownId = {0x40, 0x11};
    pukA.unblockingPinFlag = true;

    PinEvidence pinB;
    pinB.label = "PIN B";
    pinB.id.reference = 0x02;
    pinB.ownId = {0x40, 0x02};
    pinB.authIdChainTarget = std::vector<std::uint8_t>{0x40, 0x12};

    PinEvidence pukB;
    pukB.label = "PUK B";
    pukB.id.reference = 0x12;
    pukB.ownId = {0x40, 0x12};
    pukB.unblockingPinFlag = true;
    pukB.blocked = true; // NOT presentable

    const std::vector<PinEvidence> all{pinA, pukA, pinB, pukB};

    FamilyQuirks synthetic;
    synthetic.id = FamilyId::Piv;
    auto& userKind = synthetic.kinds[static_cast<std::size_t>(PinKind::UserPin)];
    userKind.rrcVariantKnown = true;
    userKind.unblockStyle = UnblockStyle::SetsNewPin;

    // PIN A's own PUK is presentable → unblock advertised.
    const auto a = derivePinStatus(pinA, all, &synthetic);
    EXPECT_TRUE(a.unblockable);
    EXPECT_EQ(a.recovery, PinRecovery::HolderViaPuk);

    // PIN B's own PUK is blocked → degrade, even though ANOTHER
    // unblocker (PUK A) is still presentable.
    const auto b = derivePinStatus(pinB, all, &synthetic);
    EXPECT_FALSE(b.unblockable);
    EXPECT_NE(b.recovery, PinRecovery::HolderViaPuk);
}

TEST(PinLifecycleDerivation, ChainTargetAbsentFromEvidenceIsNotUnblockable)
{
    // A chain naming an id that no evidence entry carries must never
    // resolve to some other unblocker.
    PinEvidence pin;
    pin.label = "PIN";
    pin.id.reference = 0x01;
    pin.ownId = {0x01};
    pin.authIdChainTarget = std::vector<std::uint8_t>{0x99};

    PinEvidence stranger;
    stranger.label = "PUK";
    stranger.id.reference = 0x11;
    stranger.ownId = {0x03};
    stranger.unblockingPinFlag = true;

    FamilyQuirks synthetic;
    synthetic.id = FamilyId::Piv;
    synthetic.kinds[static_cast<std::size_t>(PinKind::UserPin)].rrcVariantKnown = true;

    const auto s = derivePinStatus(pin, {pin, stranger}, &synthetic);
    EXPECT_FALSE(s.unblockable);
    EXPECT_NE(s.recovery, PinRecovery::HolderViaPuk);
}

TEST(PinLifecycleDerivation, UnblockDisabledFlagVetoes)
{
    auto all = appletSuiteGen1All();
    auto user = appletSuiteGen1UserPin();
    user.unblockDisabledFlag = true;
    EXPECT_FALSE(derivePinStatus(user, all, findFamilyQuirks(FamilyId::AppletSuiteGen1)).unblockable);
}

TEST(PinLifecycleDerivation, NoQuirksMeansNoUnblockAdvertised)
{
    // Chain evidence present but family unknown (no RRC variant known):
    // never advertise what we cannot execute.
    const auto all = appletSuiteGen1All();
    auto user = derivePinStatus(appletSuiteGen1UserPin(), all, nullptr);
    EXPECT_FALSE(user.unblockable);
    EXPECT_EQ(user.recovery, PinRecovery::Unknown);
}

TEST(PinLifecycleDerivation, StatePrecedenceBlockedOverTransport)
{
    PinEvidence e = appletSuiteGen1SignPin();
    e.initialized = false; // transport-born
    e.blocked = true;      // and exhausted
    const auto* q = findFamilyQuirks(FamilyId::AppletSuiteGen1);
    auto s = derivePinStatus(e, appletSuiteGen1All(), q);
    EXPECT_EQ(s.state, PinState::Blocked);
    EXPECT_FALSE(s.activatable); // not while blocked
}

// Post-unblock classification: the derivation
// needs no new code for this — it already classifies purely from the
// `initialized` evidence bit (plus the family's supportsTransportPin +
// SignPin kind), and that bit is exactly what a fresh getPINList / AODF
// re-read reports after an unblock completes. An unblock that only resets
// the retry counter (resetOnly / UnblockAndChange-without-a-new-value)
// leaves the transport value in place -> the card still reports
// initialized=false next read -> Transport, activatable=true (still needs
// activateTransportPin). An unblock that also sets a new value (setsNewPin /
// UnblockAndChange-with-a-new-value) personalizes the credential -> the card
// reports initialized=true -> Operational, activatable=false. No unblock
// return path needs to special-case this: the NEXT getPINList call re-derives
// it from card evidence alone.
TEST(PinLifecycleDerivation, PostUnblockTransportVsOperationalClassification)
{
    const auto* q = findFamilyQuirks(FamilyId::AppletSuiteGen1); // supportsTransportPin=true
    ASSERT_NE(q, nullptr);

    // resetOnly-shaped unblock: counter reset only, value still transport.
    PinEvidence stillTransport = appletSuiteGen1SignPin();
    stillTransport.initialized = false;
    stillTransport.blocked = false;
    const auto transportEntry = derivePinStatus(stillTransport, appletSuiteGen1All(), q);
    EXPECT_EQ(transportEntry.state, PinState::Transport);
    EXPECT_TRUE(transportEntry.activatable);

    // setsNewPin-shaped unblock: a new value was set, credential personalized.
    PinEvidence nowOperational = appletSuiteGen1SignPin();
    nowOperational.initialized = true;
    nowOperational.blocked = false;
    const auto operationalEntry = derivePinStatus(nowOperational, appletSuiteGen1All(), q);
    EXPECT_EQ(operationalEntry.state, PinState::Operational);
    EXPECT_FALSE(operationalEntry.activatable);
}

TEST(PinLifecycleDerivation, NeedsChangeSignalPropagatesAndBlockedWins)
{
    const auto all = appletSuiteGen1All();
    const auto* q = findFamilyQuirks(FamilyId::AppletSuiteGen1);

    auto user = appletSuiteGen1UserPin();
    user.needsChangeSignal = true;
    EXPECT_EQ(derivePinStatus(user, all, q).state, PinState::NeedsChange);

    // Precedence: Blocked > NeedsChange.
    user.blocked = true;
    EXPECT_EQ(derivePinStatus(user, all, q).state, PinState::Blocked);
}

TEST(PinLifecycleDerivation, ConservativeDefaultsForUnseenCard)
{
    PinEvidence e;
    e.label = "PIN";
    auto s = derivePinStatus(e, {e}, nullptr);
    EXPECT_EQ(s.kind, PinKind::Unknown);
    EXPECT_EQ(s.recovery, PinRecovery::Unknown);
    EXPECT_FALSE(s.probeSafe);
    EXPECT_EQ(s.unblockStyle, UnblockStyle::Unknown);
}

TEST(PinLifecycleDerivation, QuirklessFamilyKeepsEvidenceOnlyChangeAdvertisement)
{
    // Families without a quirk row keep the evidence-only change
    // advertisement every plugin shipped before the derivation engine:
    // any non-PUK, non-SO credential without the change-disabled veto.
    PinEvidence user;
    user.label = "PIN1";
    user.id.reference = 0x01;
    EXPECT_TRUE(derivePinStatus(user, {user}, nullptr).canChange);

    PinEvidence vetoed = user;
    vetoed.changeDisabledFlag = true;
    EXPECT_FALSE(derivePinStatus(vetoed, {vetoed}, nullptr).canChange);

    PinEvidence puk = user;
    puk.unblockingPinFlag = true;
    EXPECT_FALSE(derivePinStatus(puk, {puk}, nullptr).canChange);

    PinEvidence so = user;
    so.soPinFlag = true;
    EXPECT_FALSE(derivePinStatus(so, {so}, nullptr).canChange);
}

TEST(PinLifecycleDerivation, NeedsChangeImpliesChangeOffered)
{
    // A driver-reported must-change state is the card DEMANDING a change:
    // the action must be offered whether family knowledge is absent
    // (quirkless) or the row does not vouch for change on this kind —
    // only the card's own change-disabled veto withholds it.
    PinEvidence e;
    e.label = "PIN1";
    e.id.reference = 0x01;
    e.needsChangeSignal = true;

    const auto quirkless = derivePinStatus(e, {e}, nullptr);
    EXPECT_EQ(quirkless.state, PinState::NeedsChange);
    EXPECT_TRUE(quirkless.canChange);

    FamilyQuirks row; // row with no change knowledge for any kind
    row.id = FamilyId::CurrentLkCardEdge;
    const auto withRow = derivePinStatus(e, {e}, &row);
    EXPECT_EQ(withRow.state, PinState::NeedsChange);
    EXPECT_TRUE(withRow.canChange);

    e.changeDisabledFlag = true; // card veto wins
    EXPECT_FALSE(derivePinStatus(e, {e}, nullptr).canChange);
}

TEST(PinLifecycleDerivation, QuirkRowStillGovernsChangeWhenPresent)
{
    // A present family row keeps precedence over the quirkless fallback:
    // no change advertised for a kind the row does not vouch for (absent
    // a driver-reported must-change demand).
    PinEvidence e;
    e.label = "PIN1";
    e.id.reference = 0x01;
    FamilyQuirks row;
    row.id = FamilyId::CurrentLkCardEdge; // synthetic: no UserPin change knowledge
    EXPECT_FALSE(derivePinStatus(e, {e}, &row).canChange);
}

// ---------------------------------------------------------------------------
// resolveUnblockApdu — the RESET RETRY COUNTER P1 +
// on-wire data-shape decision of a PUK unblock.
// Mirrors the classifyPinOutcome extraction precedent
// (<LibreSCRS/Plugin/PinOutcome.h>): a pure free function living beside the
// derivation engine, unit-tested directly rather than through the plugin
// funnel — the plugin-funnel route is NOT achievable here because
// resolveFamilyId/findFamilyQuirks are non-parametric static lookups (no
// production injection seam). A synthetic quirk row exercises
// rrcVariantKnown=true + each UnblockStyle WITHOUT touching the real
// AppletSuiteGen1 row (which deliberately withholds rrcVariantKnown pending
// hardware verification) and without flipping any [HW-VERIFY] flag on it.
// ---------------------------------------------------------------------------

// The entry carries the id the evidence names the PIN by, and names the PIN
// that unblocks it exactly when it is unblockable.
TEST(PinLifecycleDerivation, UnblockedByNamesThePukExactlyWhenUnblockable)
{
    auto all = appletSuiteGen1All();
    const PinId userId{0x86, PinScope::Global, {}};
    const PinId pukId{0x93, PinScope::Global, {}};
    all[0].id = userId;
    all[1].id = pukId;
    FamilyQuirks synthetic;
    synthetic.id = FamilyId::AppletSuiteGen1;
    auto& userKind = synthetic.kinds[static_cast<std::size_t>(PinKind::UserPin)];
    userKind.rrcVariantKnown = true;
    userKind.unblockStyle = UnblockStyle::UnblockAndChange;

    const auto user = derivePinStatus(all[0], all, &synthetic);
    EXPECT_EQ(user.id, userId);
    ASSERT_TRUE(user.unblockable);
    ASSERT_TRUE(user.unblockedBy.has_value());
    EXPECT_EQ(*user.unblockedBy, pukId);

    // The PUK itself: named by its own id, unblocked by nothing.
    const auto puk = derivePinStatus(all[1], all, &synthetic);
    EXPECT_EQ(puk.id, pukId);
    EXPECT_FALSE(puk.unblockable);
    EXPECT_FALSE(puk.unblockedBy.has_value());

    // No family row: the chain is there, the unblock is not advertised.
    const auto unknownFamily = derivePinStatus(all[0], all, nullptr);
    EXPECT_FALSE(unknownFamily.unblockable);
    EXPECT_FALSE(unknownFamily.unblockedBy.has_value());

    // The PUK is blocked: nothing can unblock with it.
    all[1].blocked = true;
    const auto degraded = derivePinStatus(all[0], all, &synthetic);
    EXPECT_FALSE(degraded.unblockable);
    EXPECT_FALSE(degraded.unblockedBy.has_value());
}

namespace {

FamilyQuirks syntheticUnblockQuirks(UnblockStyle style, std::uint8_t p1)
{
    FamilyQuirks q;
    q.id = FamilyId::AppletSuiteGen1; // arbitrary — resolveUnblockApdu reads only rrcP1[]
    auto& user = q.kinds[static_cast<std::size_t>(PinKind::UserPin)];
    user.rrcVariantKnown = true; // mirrors the shape of a real unblockable case
    user.unblockStyle = style;
    q.rrcP1[static_cast<std::size_t>(style)] = p1;
    return q;
}

} // namespace

TEST(ResolveUnblockApdu, ResetOnlyIsPukOnlyAtTheRowsP1)
{
    const auto quirks = syntheticUnblockQuirks(UnblockStyle::ResetOnly, 0x01);
    const auto apdu = resolveUnblockApdu(UnblockStyle::ResetOnly, quirks, "12345678", "4321");
    EXPECT_EQ(apdu.p1, quirks.rrcP1[static_cast<std::size_t>(UnblockStyle::ResetOnly)]);
    EXPECT_EQ(apdu.puk, "12345678");
    EXPECT_TRUE(apdu.newPin.empty()) << "ResetOnly never sends a new PIN, even when the caller supplied one";
}

TEST(ResolveUnblockApdu, SetsNewPinIsPukPlusNewPinAtTheRowsP1)
{
    const auto quirks = syntheticUnblockQuirks(UnblockStyle::SetsNewPin, 0x02);
    const auto apdu = resolveUnblockApdu(UnblockStyle::SetsNewPin, quirks, "12345678", "4321");
    EXPECT_EQ(apdu.p1, quirks.rrcP1[static_cast<std::size_t>(UnblockStyle::SetsNewPin)]);
    EXPECT_EQ(apdu.puk, "12345678");
    EXPECT_EQ(apdu.newPin, "4321");
}

TEST(ResolveUnblockApdu, UnblockAndChangeSendsNewPinOnlyWhenCallerSuppliesOne)
{
    const auto quirks = syntheticUnblockQuirks(UnblockStyle::UnblockAndChange, 0x03);

    const auto withNewPin = resolveUnblockApdu(UnblockStyle::UnblockAndChange, quirks, "12345678", "4321");
    EXPECT_EQ(withNewPin.p1, quirks.rrcP1[static_cast<std::size_t>(UnblockStyle::UnblockAndChange)]);
    EXPECT_EQ(withNewPin.puk, "12345678");
    EXPECT_EQ(withNewPin.newPin, "4321");

    const auto resetOnlyChoice = resolveUnblockApdu(UnblockStyle::UnblockAndChange, quirks, "12345678", "");
    EXPECT_EQ(resetOnlyChoice.p1, quirks.rrcP1[static_cast<std::size_t>(UnblockStyle::UnblockAndChange)]);
    EXPECT_EQ(resetOnlyChoice.puk, "12345678");
    EXPECT_TRUE(resetOnlyChoice.newPin.empty()) << "holder chose reset-only: no new PIN supplied";
}

// ---------------------------------------------------------------------------
// unblockRequestRefusal: whether an unblock request fits the PIN it names,
// decided from the PIN's own entry before anything is sent -- the unblocking
// PIN must be the one the entry names, and a new PIN value must be present or
// absent as the entry's unblock style says.
// ---------------------------------------------------------------------------

namespace {

const PinId kUnblockingPin{0x93, PinScope::Global, {}};

// An entry as derivePinStatus leaves an unblockable PIN.
PinStatusEntry unblockableEntry(UnblockStyle style)
{
    PinStatusEntry entry;
    entry.id = PinId{0x86, PinScope::Global, {}};
    entry.unblockable = true;
    entry.unblockedBy = kUnblockingPin;
    entry.unblockStyle = style;
    return entry;
}

} // namespace

TEST(UnblockRequestRefusal, ForeignPukIsRefused)
{
    const auto entry = unblockableEntry(UnblockStyle::UnblockAndChange);
    // Another reference, and the same reference under another scope: neither
    // is the PIN the entry names.
    const PinId foreign[] = {PinId{0x94, PinScope::Global, {}}, PinId{0x93, PinScope::Application, {}},
                             PinId{0x93, PinScope::Df, {0x0D, 0xF5}}, entry.id};
    for (const auto& puk : foreign) {
        EXPECT_EQ(unblockRequestRefusal(entry, puk, false), PINResultOutcome::PluginError);
        EXPECT_EQ(unblockRequestRefusal(entry, puk, true), PINResultOutcome::PluginError);
    }
}

TEST(UnblockRequestRefusal, ResetOnlyRefusesANewPin)
{
    const auto entry = unblockableEntry(UnblockStyle::ResetOnly);
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, true), PINResultOutcome::PluginError);
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, false), std::nullopt);
}

TEST(UnblockRequestRefusal, SetsNewPinRequiresANewPin)
{
    const auto entry = unblockableEntry(UnblockStyle::SetsNewPin);
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, false), PINResultOutcome::PluginError);
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, true), std::nullopt);
}

TEST(UnblockRequestRefusal, UnblockAndChangeAcceptsBoth)
{
    const auto entry = unblockableEntry(UnblockStyle::UnblockAndChange);
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, false), std::nullopt);
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, true), std::nullopt);
}

TEST(UnblockRequestRefusal, MatchingRequestIsAccepted)
{
    // The entry derivePinStatus gives for a PIN its PUK can unblock, asked
    // for with the PUK that entry names.
    auto all = appletSuiteGen1All();
    all[0].id = PinId{0x86, PinScope::Global, {}};
    all[1].id = kUnblockingPin;
    const auto quirks = syntheticUnblockQuirks(UnblockStyle::ResetOnly, 0x01);
    const auto entry = derivePinStatus(all[0], all, &quirks);
    ASSERT_TRUE(entry.unblockable);

    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, false), std::nullopt);
}

TEST(UnblockRequestRefusal, EntryWithoutUnblockedByIsRefused)
{
    // Nothing unblocks this PIN: whatever the request names, there is no
    // unblock operation for it.
    PinStatusEntry entry;
    entry.id = PinId{0x86, PinScope::Global, {}};
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, false), PINResultOutcome::Unsupported);
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, true), PINResultOutcome::Unsupported);
    EXPECT_EQ(unblockRequestRefusal(entry, PinId{}, false), PINResultOutcome::Unsupported);
}

TEST(UnblockRequestRefusal, UnknownStyleIsRefused)
{
    // A PUK is named, how the unblock behaves is not known: no command form
    // is assumed for it.
    const auto entry = unblockableEntry(UnblockStyle::Unknown);
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, false), PINResultOutcome::Unsupported);
    EXPECT_EQ(unblockRequestRefusal(entry, kUnblockingPin, true), PINResultOutcome::Unsupported);
}

// ---------------------------------------------------------------------------
// resolveTransportChangeApdu: the CHANGE REFERENCE DATA P1
// + on-wire data-shape decision extracted from pkcs15-plugin's
// activateTransportPin override, following the resolveUnblockApdu precedent
// immediately above. Pure function over its arguments — no FamilyQuirks
// lookup involved beyond the raw P1 byte the caller passes in, so these
// tests exercise arbitrary P1 values directly, exactly like
// resolveUnblockApdu's tests exercise arbitrary rrcP1 rows via a synthetic
// quirk row.
// ---------------------------------------------------------------------------

TEST(ResolveTransportChangeApdu, OneShotFormAtP1ZeroSendsTransportThenNew)
{
    const auto apdu = resolveTransportChangeApdu(0x00, "transport1", "4321");
    EXPECT_EQ(apdu.p1, 0x00);
    EXPECT_EQ(apdu.oldData, "transport1");
    EXPECT_EQ(apdu.newData, "4321");
}

TEST(ResolveTransportChangeApdu, PriorAuthFormAtP1OneSendsNewOnly)
{
    const auto apdu = resolveTransportChangeApdu(0x01, "transport1", "4321");
    EXPECT_EQ(apdu.p1, 0x01);
    EXPECT_TRUE(apdu.oldData.empty()) << "prior-auth form: old-data block omitted, not padded";
    EXPECT_EQ(apdu.newData, "4321");
}

TEST(ResolveTransportChangeApdu, AnyOtherP1ConservativelyBehavesAsOneShot)
{
    // Only 0x01 is the special prior-auth form; any other family-supplied
    // byte (including values ISO doesn't define) conservatively takes the
    // "send everything" one-shot shape rather than silently dropping data.
    const auto apdu = resolveTransportChangeApdu(0x02, "transport1", "4321");
    EXPECT_EQ(apdu.p1, 0x02);
    EXPECT_EQ(apdu.oldData, "transport1");
    EXPECT_EQ(apdu.newData, "4321");
}
