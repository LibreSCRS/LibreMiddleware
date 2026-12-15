// SPDX-License-Identifier: LGPL-2.1-or-later
#include <LibreSCRS/Plugin/KeyIdentity.h>

#include <gtest/gtest.h>

#include <map>

using namespace LibreSCRS::Plugin;

static_assert(offersKey(Pairing::Proven));
static_assert(offersKey(Pairing::CardDeclared));
static_assert(!offersKey(Pairing::KeyMismatch));
static_assert(!offersKey(Pairing::NoKey));
static_assert(Pairing{} == Pairing::NoKey);
static_assert(KeyProtection{} == KeyProtection::Unknown);
static_assert(PinScope{} == PinScope::Global);
static_assert(sizeof(KeyId) == kKeyIdSize);

TEST(KeyIdentity, KeyIdComparesByBytes)
{
    KeyId a;
    KeyId b;
    EXPECT_EQ(a, b);
    b.bytes[31] = 1;
    EXPECT_NE(a, b);
    EXPECT_LT(a, b);
}

TEST(KeyIdentity, PinIdScopeIsPartOfIdentity)
{
    const PinId global{0x06, PinScope::Global, {}};
    const PinId application{0x06, PinScope::Application, {}};
    const PinId local{0x06, PinScope::Df, {0x0D, 0xF5}};
    const PinId otherDf{0x06, PinScope::Df, {0x0D, 0xF6}};
    EXPECT_NE(global, application);
    EXPECT_NE(application, local);
    EXPECT_NE(local, otherDf);
    std::map<PinId, int> deposits{{global, 1}, {application, 2}, {local, 3}, {otherDf, 4}};
    EXPECT_EQ(deposits.size(), 4U);
    EXPECT_EQ(deposits.at(local), 3);
}
