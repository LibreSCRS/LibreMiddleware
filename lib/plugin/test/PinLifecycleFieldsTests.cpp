// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>

#include <gtest/gtest.h>

using namespace LibreSCRS::Plugin;

// A key is named by its identity and described by KeyData; a PIN is named by
// its PinId. The members those replaced must not come back.
template <typename T>
concept HasKeyFid = requires(T t) { t.keyFID; };
template <typename T>
concept HasCkaId = requires(T t) { t.ckaId; };
template <typename T>
concept HasAlwaysAuthenticate = requires(T t) { t.alwaysAuthenticate; };
template <typename T>
concept HasCanDerive = requires(T t) { t.canDerive; };
template <typename T>
concept HasCanSignPss = requires(T t) { t.canSignPss; };
template <typename T>
concept HasReference = requires(T t) { t.reference; };
template <typename T>
concept HasKeyActivationPending = requires(T t) { t.keyActivationPending; };
template <typename T>
concept HasKeyActivatable = requires(T t) { t.keyActivatable; };
template <typename T>
concept HasKeyActivationGuidance = requires(T t) { t.keyActivationGuidance; };
static_assert(!HasKeyFid<LibreSCRS::Plugin::CertificateData>);
static_assert(!HasCkaId<LibreSCRS::Plugin::CertificateData>);
static_assert(!HasAlwaysAuthenticate<LibreSCRS::Plugin::CertificateData>);
static_assert(!HasCanDerive<LibreSCRS::Plugin::CertificateData>);
static_assert(!HasCanSignPss<LibreSCRS::Plugin::CertificateData>);
static_assert(!HasReference<LibreSCRS::Plugin::PinStatusEntry>);
static_assert(!HasKeyActivationPending<LibreSCRS::Plugin::PinStatusEntry>);
static_assert(!HasKeyActivatable<LibreSCRS::Plugin::PinStatusEntry>);
static_assert(!HasKeyActivationGuidance<LibreSCRS::Plugin::PinStatusEntry>);
// The guards themselves see a member that is there: a guard whose member name
// is misspelled would pass on every type. The members no public type carries
// any more are shown on a type made for it.
static_assert(HasAlwaysAuthenticate<LibreSCRS::Plugin::KeyData>);
static_assert(HasCanDerive<LibreSCRS::Plugin::KeyData>);
static_assert(HasCanSignPss<LibreSCRS::Plugin::KeyData>);
static_assert(HasReference<LibreSCRS::Plugin::PinId>);
namespace {
struct CarriesTheRetiredMembers
{
    int keyFID;
    int ckaId;
    int keyActivationPending;
    int keyActivatable;
    int keyActivationGuidance;
};
} // namespace
static_assert(HasKeyFid<CarriesTheRetiredMembers>);
static_assert(HasCkaId<CarriesTheRetiredMembers>);
static_assert(HasKeyActivationPending<CarriesTheRetiredMembers>);
static_assert(HasKeyActivatable<CarriesTheRetiredMembers>);
static_assert(HasKeyActivationGuidance<CarriesTheRetiredMembers>);

TEST(PinLifecycleFields, DefaultsAreConservative)
{
    PinStatusEntry e;
    EXPECT_EQ(e.kind, PinKind::Unknown);
    EXPECT_EQ(e.state, PinState::Unknown);
    EXPECT_FALSE(e.retriesMax.has_value());
    EXPECT_FALSE(e.usesLeft.has_value());
    EXPECT_FALSE(e.unblocksLeft.has_value());
    EXPECT_EQ(e.unblockStyle, UnblockStyle::Unknown);
    EXPECT_FALSE(e.activatable);
    EXPECT_EQ(e.recovery, PinRecovery::Unknown);
    EXPECT_FALSE(e.probeSafe);
}

TEST(PinLifecycleFields, EqualityCoversNewFields)
{
    PinStatusEntry a;
    PinStatusEntry b;
    EXPECT_EQ(a, b);
    b.kind = PinKind::Puk;
    EXPECT_NE(a, b);
    b = a;
    b.usesLeft = 20;
    EXPECT_NE(a, b);
}

TEST(PinLifecycleFields, EnumFirstValueIsUnknown)
{
    // Conservative-default convention: value 0 == Unknown for every
    // lifecycle enum, so a zero-initialized record never overclaims.
    EXPECT_EQ(static_cast<int>(PinKind::Unknown), 0);
    EXPECT_EQ(static_cast<int>(PinState::Unknown), 0);
    EXPECT_EQ(static_cast<int>(UnblockStyle::Unknown), 0);
    EXPECT_EQ(static_cast<int>(PinRecovery::Unknown), 0);
}

TEST(PinLifecycleFields, KeyActivationFailedIsAppendedAfterUnsupported)
{
    EXPECT_GT(static_cast<int>(LibreSCRS::Plugin::PINResultOutcome::KeyActivationFailed),
              static_cast<int>(LibreSCRS::Plugin::PINResultOutcome::Unsupported));
}
