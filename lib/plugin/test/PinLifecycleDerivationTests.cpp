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
// resolveUnblockApdu — the RESET RETRY COUNTER P1 and data of an unblock
// whose unblocking PIN was presented by a command of its own.
// Mirrors the classifyPinOutcome extraction precedent
// (<LibreSCRS/Plugin/PinOutcome.h>): a pure free function living beside the
// derivation engine, unit-tested directly rather than through the plugin
// funnel. The P1 follows what the command carries -- a new value, or
// nothing -- and comes from the family row, so the tests build synthetic
// rows and read no value of a real one. The derivation tests around them
// use a synthetic row too: rrcVariantKnown=true WITHOUT touching the real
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

// A row that lets derivePinStatus call the user PIN unblockable, in @p style.
FamilyQuirks syntheticUnblockQuirks(UnblockStyle style)
{
    FamilyQuirks q;
    q.id = FamilyId::AppletSuiteGen1; // arbitrary
    auto& user = q.kinds[static_cast<std::size_t>(PinKind::UserPin)];
    user.rrcVariantKnown = true; // mirrors the shape of a real unblockable case
    user.unblockStyle = style;
    return q;
}

// A row carrying the two RESET RETRY COUNTER P1 bytes, and nothing else:
// resolveUnblockApdu reads only those.
FamilyQuirks rowWithUnblockP1(std::uint8_t withNewValue, std::uint8_t withoutNewValue)
{
    FamilyQuirks q;
    q.id = FamilyId::AppletSuiteGen1; // arbitrary
    q.rrcP1WithNewValue = withNewValue;
    q.rrcP1WithoutNewValue = withoutNewValue;
    return q;
}

} // namespace

TEST(ResolveUnblockApdu, WithNewValueSendsOnlyTheNewValueAtTheRowsP1)
{
    const auto row = rowWithUnblockP1(0x02, 0x03);
    const auto apdu = resolveUnblockApdu(row, "4321");
    EXPECT_EQ(apdu.p1, row.rrcP1WithNewValue);
    EXPECT_EQ(apdu.newPin, "4321") << "the data is the new value alone: the unblocking PIN is not in it";
}

TEST(ResolveUnblockApdu, WithoutNewValueSendsNoDataAtTheRowsP1)
{
    const auto row = rowWithUnblockP1(0x02, 0x03);
    const auto apdu = resolveUnblockApdu(row, "");
    EXPECT_EQ(apdu.p1, row.rrcP1WithoutNewValue);
    EXPECT_TRUE(apdu.newPin.empty());
}

TEST(ResolveUnblockApdu, RowBytesReachTheResult)
{
    // Bytes no row carries: the P1 comes from the row, not from a constant
    // the function and a real row happen to share.
    const auto row = rowWithUnblockP1(0xA1, 0xA2);
    EXPECT_EQ(resolveUnblockApdu(row, "4321").p1, 0xA1);
    EXPECT_EQ(resolveUnblockApdu(row, "").p1, 0xA2);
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
    const auto quirks = syntheticUnblockQuirks(UnblockStyle::ResetOnly);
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
// resolveUnblockApdu's tests exercise arbitrary P1 bytes via a synthetic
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

// ---------------------------------------------------------------------------
// A PIN whose state the plugin reads from the card (PinEvidence::cardConsulted):
// the entry is composed from what the card said, and from the family row only
// where the card proves nothing. The row driven is the real one unless a test
// says otherwise.
// ---------------------------------------------------------------------------

namespace {

const FamilyQuirks& cardStateRow()
{
    const auto* q = findFamilyQuirks(FamilyId::AppletSuiteGen2);
    EXPECT_NE(q, nullptr);
    static const FamilyQuirks kNone{};
    return q ? *q : kNone;
}

const PinId kCardUnblockingPin{.reference = 0x93, .scope = PinScope::Global, .dfPath = {}};

PinEvidence consulted(PinEvidence e, std::optional<PinCardFacts> card = PinCardFacts{})
{
    e.cardConsulted = true;
    e.card = std::move(card);
    return e;
}

PinStatusEntry deriveFromCard(const PinEvidence& e, const FamilyQuirks& row = cardStateRow())
{
    return derivePinStatus(e, {e}, &row);
}

/// What the card says of a PIN that exactly one presentable other PIN unblocks.
PinCardFacts unblockableFacts()
{
    PinCardFacts c;
    c.unblockedBy = kCardUnblockingPin;
    c.unblockStyle = UnblockStyle::UnblockAndChange;
    c.recovery = PinRecovery::HolderViaPuk;
    return c;
}

FamilyQuirks rowWithUnblockShape(bool shape)
{
    FamilyQuirks row = cardStateRow();
    row.rrcAfterVerify = shape;
    return row;
}

void expectNoUnblockOffer(const PinStatusEntry& out)
{
    EXPECT_FALSE(out.unblockable);
    EXPECT_FALSE(out.unblockedBy.has_value());
    EXPECT_EQ(out.unblockStyle, UnblockStyle::Unknown);
}

void expectSameEntry(const PinStatusEntry& actual, const PinStatusEntry& expected)
{
    EXPECT_EQ(actual.id, expected.id);
    EXPECT_EQ(actual.unblockedBy, expected.unblockedBy);
    EXPECT_EQ(actual.protects, expected.protects);
    EXPECT_EQ(actual.label, expected.label);
    EXPECT_EQ(actual.retriesLeft, expected.retriesLeft);
    EXPECT_EQ(actual.minLength, expected.minLength);
    EXPECT_EQ(actual.maxLength, expected.maxLength);
    EXPECT_EQ(actual.canChange, expected.canChange);
    EXPECT_EQ(actual.unblockable, expected.unblockable);
    EXPECT_EQ(actual.blockedGuidance, expected.blockedGuidance);
    EXPECT_EQ(actual.kind, expected.kind);
    EXPECT_EQ(actual.state, expected.state);
    EXPECT_EQ(actual.retriesMax, expected.retriesMax);
    EXPECT_EQ(actual.usesLeft, expected.usesLeft);
    EXPECT_EQ(actual.usesMax, expected.usesMax);
    EXPECT_EQ(actual.unblocksLeft, expected.unblocksLeft);
    EXPECT_EQ(actual.unblockStyle, expected.unblockStyle);
    EXPECT_EQ(actual.activatable, expected.activatable);
    EXPECT_EQ(actual.recovery, expected.recovery);
    EXPECT_EQ(actual.probeSafe, expected.probeSafe);
    EXPECT_TRUE(actual == expected) << "a field this comparison does not list differs";
}

} // namespace

TEST(CardStateDerivation, StateIsWhatTheCardSays)
{
    PinCardFacts c;
    EXPECT_EQ(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).state, PinState::Operational);

    c.transport = true;
    EXPECT_EQ(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).state, PinState::Transport);
    EXPECT_EQ(deriveFromCard(consulted(appletSuiteGen1UserPin(), c)).state, PinState::Transport)
        << "transport mode is the card's word, for a PIN of any kind";

    c.blocked = true;
    EXPECT_EQ(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).state, PinState::Blocked)
        << "a blocked PIN is blocked in transport mode too";
}

TEST(CardStateDerivation, DirectoryFlagsDoNotDecideTheStateOfAPinThatWasRead)
{
    PinEvidence e = appletSuiteGen1SignPin();
    e.initialized = false;
    EXPECT_EQ(deriveFromCard(consulted(e)).state, PinState::Operational);

    PinCardFacts transport;
    transport.transport = true;
    e.initialized = true;
    EXPECT_EQ(deriveFromCard(consulted(e, transport)).state, PinState::Transport);
}

TEST(CardStateDerivation, KindStillComesFromTheDirectory)
{
    EXPECT_EQ(deriveFromCard(consulted(appletSuiteGen1UserPin())).kind, PinKind::UserPin);
    EXPECT_EQ(deriveFromCard(consulted(appletSuiteGen1SignPin())).kind, PinKind::SignPin);
    EXPECT_EQ(deriveFromCard(consulted(appletSuiteGen1Puk())).kind, PinKind::Puk);
    EXPECT_EQ(deriveFromCard(consulted(appletSuiteGen1Puk(), std::nullopt)).kind, PinKind::Puk);
}

TEST(CardStateDerivation, ChangeIsRefusedOnlyOnTheCardsProof)
{
    PinCardFacts proven;
    proven.changeProven = true;
    PinCardFacts impossible;
    impossible.changeProven = false;
    const PinCardFacts unproven;

    for (const PinEvidence& pin : {appletSuiteGen1UserPin(), appletSuiteGen1SignPin(), appletSuiteGen1Puk()}) {
        EXPECT_TRUE(deriveFromCard(consulted(pin, proven)).canChange) << pin.label;
        EXPECT_FALSE(deriveFromCard(consulted(pin, impossible)).canChange) << pin.label;
    }
    // Unproven: what the row says of that kind of PIN.
    EXPECT_TRUE(deriveFromCard(consulted(appletSuiteGen1UserPin(), unproven)).canChange);
    EXPECT_TRUE(deriveFromCard(consulted(appletSuiteGen1SignPin(), unproven)).canChange);
    EXPECT_FALSE(deriveFromCard(consulted(appletSuiteGen1Puk(), unproven)).canChange);
}

TEST(CardStateDerivation, ChangeDisabledInTheDirectoryWinsOverTheCardAndTheRow)
{
    PinEvidence e = appletSuiteGen1UserPin();
    e.changeDisabledFlag = true;
    PinCardFacts c;
    for (const std::optional<bool> proven :
         {std::optional<bool>{true}, std::optional<bool>{false}, std::optional<bool>{}}) {
        c.changeProven = proven;
        EXPECT_FALSE(deriveFromCard(consulted(e, c)).canChange);
    }
}

TEST(CardStateDerivation, TransportPinIsActivatableUnlessTheCardProvesOtherwise)
{
    PinCardFacts c;
    c.transport = true;

    c.changeProven = true;
    EXPECT_TRUE(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).activatable);
    EXPECT_TRUE(deriveFromCard(consulted(appletSuiteGen1UserPin(), c)).activatable)
        << "the card's proof stands for a PIN of any kind";

    c.changeProven.reset();
    EXPECT_TRUE(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).activatable)
        << "unproven: the row has a transport PIN of this kind";
    EXPECT_FALSE(deriveFromCard(consulted(appletSuiteGen1UserPin(), c)).activatable)
        << "unproven: the row has no transport PIN of this kind";

    c.changeProven = false;
    EXPECT_FALSE(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).activatable);
}

TEST(CardStateDerivation, OnlyATransportPinIsActivatable)
{
    PinCardFacts c;
    c.changeProven = true;
    EXPECT_FALSE(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).activatable);

    c.transport = true;
    c.blocked = true;
    EXPECT_FALSE(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).activatable);
}

TEST(CardStateDerivation, TransportPinThatWouldStrandAKeyOffersNeitherWayOut)
{
    PinCardFacts c;
    c.transport = true;
    c.changeProven = true;
    c.strandsAKey = true;
    const PinStatusEntry out = deriveFromCard(consulted(appletSuiteGen1SignPin(), c));
    EXPECT_EQ(out.state, PinState::Transport);
    EXPECT_FALSE(out.activatable);
    EXPECT_FALSE(out.canChange);

    c.changeProven.reset();
    EXPECT_FALSE(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).activatable);
    EXPECT_FALSE(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).canChange);

    // Out of transport mode a change takes nothing from the key.
    c.transport = false;
    EXPECT_TRUE(deriveFromCard(consulted(appletSuiteGen1SignPin(), c)).canChange);
}

TEST(CardStateDerivation, UnblockIsOfferedWhenTheRowHasTheCommandShape)
{
    const FamilyQuirks row = rowWithUnblockShape(true);
    for (const UnblockStyle style : {UnblockStyle::UnblockAndChange, UnblockStyle::ResetOnly}) {
        PinCardFacts c = unblockableFacts();
        c.unblockStyle = style;
        const PinStatusEntry out = deriveFromCard(consulted(appletSuiteGen1UserPin(), c), row);
        EXPECT_TRUE(out.unblockable);
        ASSERT_TRUE(out.unblockedBy.has_value());
        EXPECT_EQ(*out.unblockedBy, kCardUnblockingPin);
        EXPECT_EQ(out.unblockStyle, style);
        EXPECT_EQ(out.recovery, PinRecovery::HolderViaPuk);
        EXPECT_FALSE(out.blockedGuidance.has_value());
    }
}

TEST(CardStateDerivation, UnblockIsNotOfferedWhenTheRowLacksTheCommandShape)
{
    const PinStatusEntry out =
        deriveFromCard(consulted(appletSuiteGen1UserPin(), unblockableFacts()), rowWithUnblockShape(false));
    expectNoUnblockOffer(out);
    EXPECT_EQ(out.recovery, PinRecovery::Unknown) << "no offer through this software, so no such recovery";
}

TEST(CardStateDerivation, RealRowOffersUnblockExactlyWhenItHasTheCommandShape)
{
    const FamilyQuirks& row = cardStateRow();
    const PinStatusEntry out = deriveFromCard(consulted(appletSuiteGen1UserPin(), unblockableFacts()), row);
    EXPECT_EQ(out.unblockable, row.rrcAfterVerify);
    EXPECT_EQ(out.unblockedBy.has_value(), row.rrcAfterVerify);
    EXPECT_EQ(out.unblockStyle, row.rrcAfterVerify ? UnblockStyle::UnblockAndChange : UnblockStyle::Unknown);
    EXPECT_EQ(out.recovery, row.rrcAfterVerify ? PinRecovery::HolderViaPuk : PinRecovery::Unknown);
}

TEST(CardStateDerivation, VerifiedCommandFormOfAnotherPathIsNotTheShape)
{
    // rrcVariantKnown belongs to the path that does not read the card; it opens nothing here.
    FamilyQuirks row = rowWithUnblockShape(false);
    auto& userKind = row.kinds[static_cast<std::size_t>(PinKind::UserPin)];
    userKind.rrcVariantKnown = true;
    userKind.unblockStyle = UnblockStyle::SetsNewPin;
    expectNoUnblockOffer(deriveFromCard(consulted(appletSuiteGen1UserPin(), unblockableFacts()), row));
}

TEST(CardStateDerivation, NoUnblockingPinOnTheCardMeansNoOffer)
{
    const FamilyQuirks row = rowWithUnblockShape(true);
    for (const PinRecovery recovery : {PinRecovery::Unknown, PinRecovery::IssuerProcess}) {
        PinCardFacts c;
        c.recovery = recovery;
        const PinStatusEntry out = deriveFromCard(consulted(appletSuiteGen1UserPin(), c), row);
        expectNoUnblockOffer(out);
        EXPECT_EQ(out.recovery, recovery);
    }
}

TEST(CardStateDerivation, UnblockDisabledInTheDirectoryWins)
{
    PinEvidence e = appletSuiteGen1UserPin();
    e.unblockDisabledFlag = true;
    const PinStatusEntry out = deriveFromCard(consulted(e, unblockableFacts()), rowWithUnblockShape(true));
    expectNoUnblockOffer(out);
    EXPECT_EQ(out.recovery, PinRecovery::Unknown) << "no offer through this software, so no such recovery";
}

TEST(CardStateDerivation, DirectoryChainOffersNoUnblockOnThisPath)
{
    // The chain to the unblocking PIN, a presentable PIN at its end, a row that knows a command form: on the
    // path that does not read the card this is an offer. Here only the card's own conditions make one.
    auto all = appletSuiteGen1All();
    FamilyQuirks row = rowWithUnblockShape(true);
    auto& userKind = row.kinds[static_cast<std::size_t>(PinKind::UserPin)];
    userKind.rrcVariantKnown = true;
    userKind.unblockStyle = UnblockStyle::UnblockAndChange;
    ASSERT_TRUE(derivePinStatus(all[0], all, &row).unblockable) << "precondition: the chain alone is an offer";

    for (PinEvidence& e : all)
        e = consulted(e);
    const PinStatusEntry read = derivePinStatus(all[0], all, &row);
    expectNoUnblockOffer(read);
    EXPECT_EQ(read.recovery, PinRecovery::Unknown);

    all[0].card.reset();
    const PinStatusEntry unread = derivePinStatus(all[0], all, &row);
    expectNoUnblockOffer(unread);
    EXPECT_EQ(unread.recovery, PinRecovery::Unknown);
}

TEST(CardStateDerivation, IssuerRecoveryCarriesTheIssuerGuidance)
{
    PinCardFacts c;
    c.recovery = PinRecovery::IssuerProcess;
    const PinStatusEntry out = deriveFromCard(consulted(appletSuiteGen1Puk(), c));
    EXPECT_EQ(out.recovery, PinRecovery::IssuerProcess);
    ASSERT_TRUE(out.blockedGuidance.has_value());
    EXPECT_EQ(*out.blockedGuidance, issuerUnblockGuidance());

    EXPECT_FALSE(deriveFromCard(consulted(appletSuiteGen1Puk())).blockedGuidance.has_value());
}

TEST(CardStateDerivation, RowNeverSuppliesRecoveryOrGuidance)
{
    FamilyQuirks row = cardStateRow();
    auto& pukKind = row.kinds[static_cast<std::size_t>(PinKind::Puk)];
    pukKind.blockedRecovery = PinRecovery::None;
    pukKind.blockedGuidance = LibreSCRS::LocalizedText{.key = "test.row.guidance", .defaultText = "From the row."};

    for (const PinRecovery recovery : {PinRecovery::Unknown, PinRecovery::IssuerProcess, PinRecovery::HolderViaPuk}) {
        PinCardFacts c;
        c.recovery = recovery;
        c.blocked = true;
        const PinStatusEntry out = deriveFromCard(consulted(appletSuiteGen1Puk(), c), row);
        // Recovery by the holder is published only together with the offer; these facts name no unblocking PIN.
        EXPECT_EQ(out.recovery, recovery == PinRecovery::HolderViaPuk ? PinRecovery::Unknown : recovery);
        EXPECT_NE(out.recovery, PinRecovery::None);
        EXPECT_EQ(out.blockedGuidance.has_value(), recovery == PinRecovery::IssuerProcess);
    }
    const PinStatusEntry unread = deriveFromCard(consulted(appletSuiteGen1Puk(), std::nullopt), row);
    EXPECT_EQ(unread.recovery, PinRecovery::Unknown);
    EXPECT_FALSE(unread.blockedGuidance.has_value());
}

TEST(CardStateDerivation, LengthsAndCountersComeFromTheCard)
{
    PinCardFacts c;
    c.retriesLeft = 2;
    c.retriesMax = 4;
    c.usesLeft = 6;
    c.usesMax = 8;
    c.unblocksLeft = 1;
    c.minLength = 6;
    c.maxLength = 12;
    const PinStatusEntry out = deriveFromCard(consulted(appletSuiteGen1UserPin(), c));
    EXPECT_EQ(out.retriesLeft, 2);
    EXPECT_EQ(out.retriesMax, 4) << "the card's own maximum, not the row's";
    EXPECT_EQ(out.usesLeft, 6);
    EXPECT_EQ(out.usesMax, 8);
    EXPECT_EQ(out.unblocksLeft, 1);
    EXPECT_EQ(out.minLength, std::size_t{6});
    EXPECT_EQ(out.maxLength, std::size_t{12});
    EXPECT_EQ(out.probeSafe, cardStateRow().probeSafe);
}

TEST(CardStateDerivation, CountersTheCardDoesNotCarryStayEmpty)
{
    const PinStatusEntry out = deriveFromCard(consulted(appletSuiteGen1UserPin()));
    EXPECT_FALSE(out.retriesLeft.has_value());
    EXPECT_FALSE(out.retriesMax.has_value()) << "a PIN that was read takes no maximum from the row";
    EXPECT_FALSE(out.usesLeft.has_value());
    EXPECT_FALSE(out.usesMax.has_value());
    EXPECT_FALSE(out.unblocksLeft.has_value());
    EXPECT_FALSE(out.minLength.has_value());
    EXPECT_FALSE(out.maxLength.has_value());
}

TEST(CardStateDerivation, UnreadInitializedPinHasNoKnownState)
{
    for (const PinEvidence& pin : {appletSuiteGen1UserPin(), appletSuiteGen1SignPin(), appletSuiteGen1Puk()}) {
        const PinStatusEntry out = deriveFromCard(consulted(pin, std::nullopt));
        EXPECT_EQ(out.state, PinState::Unknown) << pin.label;
        EXPECT_FALSE(out.activatable) << pin.label;
    }
}

TEST(CardStateDerivation, UnreadPinKeepsTheStatesTheDirectoryAndCountersGive)
{
    PinEvidence sign = appletSuiteGen1SignPin();
    sign.initialized = false;
    const PinStatusEntry transport = deriveFromCard(consulted(sign, std::nullopt));
    EXPECT_EQ(transport.state, PinState::Transport);
    EXPECT_TRUE(transport.activatable);

    PinEvidence user = appletSuiteGen1UserPin();
    user.initialized = false;
    const PinStatusEntry notATransportKind = deriveFromCard(consulted(user, std::nullopt));
    EXPECT_EQ(notATransportKind.state, PinState::Unknown);
    EXPECT_FALSE(notATransportKind.activatable);

    sign.blocked = true;
    const PinStatusEntry blocked = deriveFromCard(consulted(sign, std::nullopt));
    EXPECT_EQ(blocked.state, PinState::Blocked);
    EXPECT_FALSE(blocked.activatable);

    PinEvidence needsChange = appletSuiteGen1UserPin();
    needsChange.needsChangeSignal = true;
    EXPECT_EQ(deriveFromCard(consulted(needsChange, std::nullopt)).state, PinState::NeedsChange);
}

TEST(CardStateDerivation, UnreadPinKeepsTheRowsChangeOfferAndGetsNoUnblockOffer)
{
    const FamilyQuirks row = rowWithUnblockShape(true);
    EXPECT_TRUE(deriveFromCard(consulted(appletSuiteGen1UserPin(), std::nullopt), row).canChange);
    EXPECT_TRUE(deriveFromCard(consulted(appletSuiteGen1SignPin(), std::nullopt), row).canChange);
    EXPECT_FALSE(deriveFromCard(consulted(appletSuiteGen1Puk(), std::nullopt), row).canChange);

    PinEvidence disabled = appletSuiteGen1UserPin();
    disabled.changeDisabledFlag = true;
    EXPECT_FALSE(deriveFromCard(consulted(disabled, std::nullopt), row).canChange);

    const PinStatusEntry out = deriveFromCard(consulted(appletSuiteGen1UserPin(), std::nullopt), row);
    expectNoUnblockOffer(out);
    EXPECT_EQ(out.recovery, PinRecovery::Unknown);
    EXPECT_FALSE(out.blockedGuidance.has_value());
    EXPECT_EQ(out.retriesMax, row.retriesMax(PinKind::UserPin)) << "family knowledge, as for every row";
    EXPECT_FALSE(out.retriesLeft.has_value());
    EXPECT_EQ(out.probeSafe, row.probeSafe);
}

TEST(CardStateDerivation, UnreadPinPublishesTheCountersItsEvidenceCarries)
{
    PinEvidence puk = appletSuiteGen1Puk();
    puk.retriesLeft = 2;
    puk.retriesMax = 4;
    puk.usesLeft = 7;
    puk.usesMax = 9;
    puk.unblocksLeft = 1;
    const PinStatusEntry out = deriveFromCard(consulted(puk, std::nullopt), rowWithUnblockShape(true));

    EXPECT_EQ(out.retriesLeft, 2);
    EXPECT_EQ(out.retriesMax, 4) << "the card's, where it was read, before the row's";
    EXPECT_EQ(out.usesLeft, 7);
    EXPECT_EQ(out.usesMax, 9);
    EXPECT_EQ(out.unblocksLeft, 1);
    // Counters are all that is known of it.
    EXPECT_EQ(out.state, PinState::Unknown);
    expectNoUnblockOffer(out);
    EXPECT_EQ(out.recovery, PinRecovery::Unknown);
    EXPECT_FALSE(out.minLength.has_value());
    EXPECT_FALSE(out.maxLength.has_value());

    // Without a counter of its own the most tries is the row's, as before.
    PinEvidence onlyTriesLeft = appletSuiteGen1Puk();
    onlyTriesLeft.retriesLeft = 5;
    const PinStatusEntry rowMax = deriveFromCard(consulted(onlyTriesLeft, std::nullopt));
    EXPECT_EQ(rowMax.retriesLeft, 5);
    EXPECT_EQ(rowMax.retriesMax, cardStateRow().retriesMax(PinKind::Puk));
}

TEST(CardStateDerivation, EvidenceCountersAreReadOnlyForAConsultedPinThatWasNotRead)
{
    PinEvidence pin = appletSuiteGen1UserPin();
    PinEvidence withCounters = pin;
    withCounters.retriesLeft = 0;
    withCounters.retriesMax = 9;
    withCounters.usesLeft = 0;
    withCounters.usesMax = 9;
    withCounters.unblocksLeft = 0;

    // Without the flag they are not looked at, with a row and without one.
    const FamilyQuirks& row = cardStateRow();
    expectSameEntry(derivePinStatus(withCounters, {withCounters}, &row), derivePinStatus(pin, {pin}, &row));
    expectSameEntry(derivePinStatus(withCounters, {withCounters}, nullptr), derivePinStatus(pin, {pin}, nullptr));

    // A PIN that was read is described by what the card said of it, counters included.
    PinCardFacts card;
    card.retriesLeft = 3;
    card.retriesMax = 3;
    const PinStatusEntry read = deriveFromCard(consulted(withCounters, card));
    EXPECT_EQ(read.retriesLeft, 3);
    EXPECT_EQ(read.retriesMax, 3);
    EXPECT_FALSE(read.usesLeft.has_value());
    EXPECT_FALSE(read.usesMax.has_value());
    EXPECT_FALSE(read.unblocksLeft.has_value());
    EXPECT_EQ(read.state, PinState::Operational);
}

TEST(CardStateDerivation, WithoutTheCardFlagEveryRowDerivesAsBefore)
{
    // The two row flags and the card's facts are read only behind PinEvidence::cardConsulted. Without it a row
    // derives exactly what a copy of it with both flags cleared derives, whatever else the evidence holds.
    // Every row the table holds, found by asking for every identifier: a row added later is driven too.
    std::vector<const FamilyQuirks*> rows{nullptr};
    for (int id = 0; id <= 0xFF; ++id) {
        if (const auto* row = findFamilyQuirks(static_cast<FamilyId>(id)))
            rows.push_back(row);
    }
    ASSERT_GE(rows.size(), std::size_t{6}) << "no row, and the five rows known when this was written";

    std::vector<std::vector<PinEvidence>> evidenceSets;
    evidenceSets.push_back(appletSuiteGen1All()); // with the directory chain
    {
        auto noChain = appletSuiteGen1All();
        noChain[0].authIdChainTarget.reset();
        noChain[1].unblockingPinFlag = false;
        evidenceSets.push_back(noChain);
    }
    {
        auto notInitialized = appletSuiteGen1All();
        for (PinEvidence& e : notInitialized)
            e.initialized = false;
        evidenceSets.push_back(notInitialized);
    }
    {
        auto blocked = appletSuiteGen1All(); // what a counter at zero makes of the evidence
        for (PinEvidence& e : blocked)
            e.blocked = true;
        evidenceSets.push_back(blocked);
    }
    {
        auto withFacts = appletSuiteGen1All(); // facts without the flag are not read
        for (PinEvidence& e : withFacts) {
            PinCardFacts c = unblockableFacts();
            c.blocked = true;
            c.transport = true;
            c.changeProven = false;
            c.retriesLeft = 1;
            c.retriesMax = 9;
            c.minLength = 4;
            e.card = c;
        }
        evidenceSets.push_back(withFacts);
    }

    for (const FamilyQuirks* row : rows) {
        std::optional<FamilyQuirks> cleared;
        if (row) {
            cleared = *row;
            cleared->stateFromCard = false;
            cleared->rrcAfterVerify = false;
        }
        std::optional<FamilyQuirks> bothSet;
        if (row) {
            bothSet = *row;
            bothSet->stateFromCard = true;
            bothSet->rrcAfterVerify = true;
        }
        for (const auto& all : evidenceSets) {
            for (const PinEvidence& e : all) {
                SCOPED_TRACE(testing::Message() << "row " << (row ? static_cast<int>(row->id) : -1) << ", " << e.label);
                ASSERT_FALSE(e.cardConsulted);
                const PinStatusEntry expected = derivePinStatus(e, all, cleared ? &*cleared : nullptr);
                expectSameEntry(derivePinStatus(e, all, row), expected);
                if (bothSet)
                    expectSameEntry(derivePinStatus(e, all, &*bothSet), expected);
            }
        }
    }
}

TEST(CardStateDerivation, WithoutARowTheCardFlagChangesNothing)
{
    for (const PinEvidence& pin : appletSuiteGen1All()) {
        PinCardFacts c = unblockableFacts();
        c.transport = true;
        c.changeProven = false;
        const PinEvidence withCard = consulted(pin, c);
        expectSameEntry(derivePinStatus(withCard, {withCard}, nullptr), derivePinStatus(pin, {pin}, nullptr));
    }
}

TEST(CardStateDerivation, RealRowWithoutTheCardFlagKeepsTodaysEntry)
{
    // The shape in which a plugin that does not read the card's objects derives this row.
    const FamilyQuirks& row = cardStateRow();
    EXPECT_TRUE(row.stateFromCard);
    const auto all = appletSuiteGen1All();
    for (const PinEvidence& e : all) {
        const PinStatusEntry out = derivePinStatus(e, all, &row);
        if (e.paceEvidence)
            continue;
        EXPECT_EQ(out.state, PinState::Operational) << e.label;
        EXPECT_FALSE(out.unblockable) << e.label;
        EXPECT_FALSE(out.unblockedBy.has_value()) << e.label;
    }
    PinEvidence sign = appletSuiteGen1SignPin();
    sign.initialized = false;
    const PinStatusEntry transport = derivePinStatus(sign, {sign}, &row);
    EXPECT_EQ(transport.state, PinState::Transport);
    EXPECT_TRUE(transport.activatable);
}

TEST(PinNamedByDirectory, IsTheOneOtherEntryThatCarriesTheId)
{
    using LibreSCRS::Plugin::Internal::pinNamedByDirectory;
    const auto entry = [](std::vector<std::uint8_t> own, std::vector<std::uint8_t> protecting) {
        PinEvidence e;
        e.ownId = std::move(own);
        e.protectingAuthId = std::move(protecting);
        return e;
    };
    const std::vector<PinEvidence> card = {entry({0x06}, {0x03}), entry({0x22}, {0x03}), entry({0x03}, {})};
    EXPECT_EQ(pinNamedByDirectory(0, card), std::optional<std::size_t>{2});
    EXPECT_EQ(pinNamedByDirectory(1, card), std::optional<std::size_t>{2});
    EXPECT_FALSE(pinNamedByDirectory(2, card).has_value()) << "names none";
    EXPECT_FALSE(pinNamedByDirectory(3, card).has_value()) << "no such entry";

    EXPECT_FALSE(pinNamedByDirectory(0, {entry({0x06}, {0x04}), entry({0x03}, {})}).has_value());
    EXPECT_FALSE(pinNamedByDirectory(0, {entry({0x06}, {}), entry({}, {})}).has_value()) << "an empty id is no name";
    EXPECT_FALSE(pinNamedByDirectory(0, {entry({0x03}, {0x03}), entry({0x06}, {})}).has_value()) << "itself";
    EXPECT_FALSE(pinNamedByDirectory(0, {entry({0x06}, {0x03}), entry({0x03}, {}), entry({0x03}, {})}).has_value());
    EXPECT_FALSE(pinNamedByDirectory(0, {entry({0x03}, {0x03}), entry({0x03}, {})}).has_value());
}
