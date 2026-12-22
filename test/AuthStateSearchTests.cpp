// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "auth_state_search.h"
#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <utility>
#include <vector>

using LibreSCRS::pkcs15::askOwnNumbers;
using LibreSCRS::pkcs15::AuthStateDfSearch;
using LibreSCRS::pkcs15::AuthStateQuestion;
using LibreSCRS::pkcs15::groupAuthStateQuestions;
using LibreSCRS::pkcs15::outcomeAfterOwnNumbers;
using LibreSCRS::pkcs15::OwnNumberAnswer;
using LibreSCRS::pkcs15::recordAuthStateAnswer;
using Kind = ::pkcs15::SdoSearchOutcome::Kind;

namespace {

using Bytes = std::vector<std::uint8_t>;

const Bytes kMf = {};
const Bytes kSignatureDf = {0x0D, 0xF5};

/// An authentication-state object that defines @p authId.
::pkcs15::SdoObject definer(std::uint8_t authId)
{
    ::pkcs15::SdoObject o;
    o.type = ::pkcs15::kSdoTypeAuthState;
    o.authId = authId;
    o.operation = 0x0C;
    o.crts = {{0xA4, 0x08, 0x00, 0x06}};
    return o;
}

/// A PIN object that grants @p authId.
::pkcs15::SdoObject pinObject(std::uint8_t authId)
{
    ::pkcs15::SdoObject o;
    o.type = ::pkcs15::kSdoTypePin;
    o.authId = authId;
    return o;
}

/// A card that answers by (DF, number); a number it has no answer for holds no object. Records what it was asked.
struct InjectedCard
{
    std::map<std::pair<Bytes, std::uint8_t>, OwnNumberAnswer> answers;
    std::vector<Bytes> refusedEntry;
    Bytes current;
    std::vector<std::pair<Bytes, std::uint8_t>> asked;
    std::vector<Bytes> entered;

    void run(std::vector<AuthStateDfSearch>& searches)
    {
        askOwnNumbers(
            searches,
            [&](AuthStateDfSearch& search) {
                entered.push_back(search.df);
                if (std::ranges::find(refusedEntry, search.df) != refusedEntry.end())
                    return false;
                current = search.df;
                return true;
            },
            [&](std::uint8_t number) {
                asked.emplace_back(current, number);
                const auto it = answers.find({current, number});
                return it != answers.end() ? it->second : OwnNumberAnswer{};
            },
            [] { return false; });
    }
};

const auto kNothingKnown = [](const AuthStateQuestion&) { return false; };

} // namespace

// (1) One search per DF in the order the DFs were first named; an identifier enters its DF once.
TEST(AuthStateSearch, QuestionsAreGroupedByDfInTheOrderFirstNamed)
{
    const std::vector<AuthStateQuestion> questions = {{kMf, 0x13},          {kSignatureDf, 0x2C}, {kMf, 0x13},
                                                      {kSignatureDf, 0x29}, {kMf, 0x22},          {kSignatureDf, 0x2C}};
    const auto searches = groupAuthStateQuestions(questions, kNothingKnown);
    ASSERT_EQ(searches.size(), 2u);
    EXPECT_EQ(searches[0].df, kMf);
    EXPECT_EQ(searches[0].open, (Bytes{0x13, 0x22}));
    EXPECT_EQ(searches[1].df, kSignatureDf);
    EXPECT_EQ(searches[1].open, (Bytes{0x2C, 0x29}));
}

TEST(AuthStateSearch, QuestionsKnownOrNamingNoObjectAreLeftOut)
{
    const std::vector<AuthStateQuestion> questions = {{kMf, 0x00}, {kMf, 0x80}, {kMf, 0x13}, {kSignatureDf, 0x2C}};
    const auto searches =
        groupAuthStateQuestions(questions, [](const AuthStateQuestion& q) { return q.first == kSignatureDf; });
    ASSERT_EQ(searches.size(), 1u);
    EXPECT_EQ(searches[0].open, (Bytes{0x13}));
    EXPECT_TRUE(groupAuthStateQuestions({}, kNothingKnown).empty());
}

// (2) A number is asked at most once in a DF.
TEST(AuthStateSearch, ANumberIsAskedOncePerDf)
{
    auto searches = groupAuthStateQuestions(std::vector<AuthStateQuestion>{{kSignatureDf, 0x2C}, {kSignatureDf, 0x29}},
                                            kNothingKnown);
    ASSERT_EQ(searches.size(), 1u);
    recordAuthStateAnswer(searches[0], 0x29, OwnNumberAnswer{});
    InjectedCard card;
    card.run(searches);
    EXPECT_EQ(card.asked, (std::vector<std::pair<Bytes, std::uint8_t>>{{kSignatureDf, 0x2C}}));
    EXPECT_EQ(searches[0].asked, (Bytes{0x29, 0x2C}));
}

// (3) The answer for one number closes the open question of the same DF whose identifier its object defines.
TEST(AuthStateSearch, OneAnswerClosesTheQuestionItsObjectDefines)
{
    auto searches = groupAuthStateQuestions(std::vector<AuthStateQuestion>{{kSignatureDf, 0x2C}, {kSignatureDf, 0x29}},
                                            kNothingKnown);
    InjectedCard card;
    card.answers[{kSignatureDf, 0x2C}] = OwnNumberAnswer{definer(0x29), false};
    card.run(searches);
    EXPECT_EQ(card.asked, (std::vector<std::pair<Bytes, std::uint8_t>>{{kSignatureDf, 0x2C}}));
    ASSERT_EQ(searches[0].found.count(0x29), 1u);
    EXPECT_EQ(searches[0].found.at(0x29).df, kSignatureDf);
    EXPECT_EQ(searches[0].open, (Bytes{0x2C}));
    EXPECT_EQ(searches[0].ownNumberAsked, (Bytes{0x2C}));
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[0], 0x29).kind, Kind::Found);
    ASSERT_TRUE(outcomeAfterOwnNumbers(searches[0], 0x29).object.has_value());
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[0], 0x29).object->authId, 0x29);
}

// (4) A refusal that is not "no such object" ends the questions of its DF and leaves all of them open; the next
// DF is asked all the same.
TEST(AuthStateSearch, ARefusalEndsTheQuestionsOfItsDf)
{
    auto searches = groupAuthStateQuestions(
        std::vector<AuthStateQuestion>{{kSignatureDf, 0x29}, {kSignatureDf, 0x22}, {kMf, 0x13}}, kNothingKnown);
    InjectedCard card;
    card.answers[{kSignatureDf, 0x29}] = OwnNumberAnswer{std::nullopt, true};
    card.run(searches);
    EXPECT_EQ(card.asked, (std::vector<std::pair<Bytes, std::uint8_t>>{{kSignatureDf, 0x29}, {kMf, 0x13}}));
    EXPECT_TRUE(searches[0].refused);
    EXPECT_EQ(searches[0].open, (Bytes{0x29, 0x22}));
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[0], 0x29).kind, Kind::Unresolved);
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[0], 0x22).kind, Kind::Unresolved);
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[1], 0x13).kind, Kind::OwnNumberOnly);
}

// (5) A question's own number is asked even where a known object holds it.
TEST(AuthStateSearch, TheOwnNumberIsAskedWhereAPinHoldsIt)
{
    auto searches = groupAuthStateQuestions(std::vector<AuthStateQuestion>{{kMf, 0x06}}, kNothingKnown);
    InjectedCard card;
    card.answers[{kMf, 0x06}] = OwnNumberAnswer{pinObject(0x06), false};
    card.run(searches);
    EXPECT_EQ(card.asked, (std::vector<std::pair<Bytes, std::uint8_t>>{{kMf, 0x06}}));
    EXPECT_TRUE(searches[0].found.empty());
    EXPECT_FALSE(searches[0].refused);
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[0], 0x06).kind, Kind::OwnNumberOnly);
    EXPECT_FALSE(outcomeAfterOwnNumbers(searches[0], 0x06).object.has_value());
}

// After the own numbers: found, nothing known of the DF, or only the own number asked.
TEST(AuthStateSearch, OutcomeAfterOwnNumbers)
{
    auto searches = groupAuthStateQuestions(
        std::vector<AuthStateQuestion>{{kMf, 0x13}, {kSignatureDf, 0x2C}, {kSignatureDf, 0x22}}, kNothingKnown);
    InjectedCard card;
    card.refusedEntry = {kMf};
    card.answers[{kSignatureDf, 0x2C}] = OwnNumberAnswer{definer(0x2C), false};
    card.run(searches);
    EXPECT_FALSE(searches[0].entered);
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[0], 0x13).kind, Kind::Unresolved); // the DF did not select
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[1], 0x2C).kind, Kind::Found);
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[1], 0x22).kind, Kind::OwnNumberOnly); // 6A88 at its own number
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[1], 0x30).kind, Kind::Unresolved);    // never asked
}

// A stop ends the questions before the next DF and before the next number.
TEST(AuthStateSearch, AStopEndsTheQuestions)
{
    auto searches = groupAuthStateQuestions(
        std::vector<AuthStateQuestion>{{kSignatureDf, 0x2C}, {kSignatureDf, 0x29}, {kMf, 0x13}}, kNothingKnown);
    std::vector<std::uint8_t> asked;
    askOwnNumbers(
        searches, [](AuthStateDfSearch&) { return true; },
        [&](std::uint8_t number) {
            asked.push_back(number);
            return OwnNumberAnswer{};
        },
        [&] { return asked.size() >= 1; });
    EXPECT_EQ(asked, (Bytes{0x2C}));
    EXPECT_FALSE(searches[1].entered);
    EXPECT_EQ(outcomeAfterOwnNumbers(searches[0], 0x29).kind, Kind::Unresolved);
}
