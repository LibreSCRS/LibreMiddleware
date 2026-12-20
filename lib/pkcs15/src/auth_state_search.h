// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#pragma once
#include "pkcs15_types.h"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace LibreSCRS::pkcs15 {

/// One question of a search for authentication-state objects: a DF, absolute and without the leading 3F00 (the
/// form of ::pkcs15::SdoObject::df), and the identifier whose defining object is looked for there.
using AuthStateQuestion = std::pair<std::vector<std::uint8_t>, std::uint8_t>;

/// The search of one DF: the identifiers still open, and the numbers asked.
struct AuthStateDfSearch
{
    std::vector<std::uint8_t> df;
    std::vector<std::uint8_t> open;                    ///< Not found yet, in the order they were first named.
    std::vector<std::uint8_t> ownNumberAsked;          ///< Those of `open` whose own number was asked.
    std::vector<std::uint8_t> asked;                   ///< Every number asked in this DF.
    std::map<std::uint8_t, ::pkcs15::SdoObject> found; ///< By the identifier defined.
    bool askedThrough = false;                         ///< The whole range was asked.
    bool refused = false;                              ///< A number was refused otherwise than as empty.
    bool entered = false;                              ///< The DF was selected.
};

/// What the card said to the question for one number of the DF that is current.
struct OwnNumberAnswer
{
    std::optional<::pkcs15::SdoObject> object; ///< The object of the number, whole, as the card holds it.
    bool refused = false; ///< Neither the object nor "no such object": it may hide an object looked for.
};

/// The searches @p questions bring, one per DF in the order the DFs were first named; in each, the identifiers in
/// the order they were first named, each once. A question for an identifier outside 01..7F names no object and is
/// left out, as is one @p known says has its answer already. Sends nothing.
[[nodiscard]] std::vector<AuthStateDfSearch>
groupAuthStateQuestions(std::span<const AuthStateQuestion> questions,
                        const std::function<bool(const AuthStateQuestion&)>& known);

/// Records @p answer for @p number of @p search: the number counts as asked; a refusal marks the DF as refused;
/// and an authentication-state object that defines an identifier still open in @p search closes that question.
/// The object is kept with the DF of @p search.
void recordAuthStateAnswer(AuthStateDfSearch& search, std::uint8_t number, OwnNumberAnswer answer);

/// Asks each open question's own number in its DF, the cheap answers first: DF by DF, @p enter selects the DF
/// (false: its questions stay open and nothing is asked there), and @p ask asks one number of the DF that is
/// current. A number is asked once per DF, a question an earlier answer closed is not asked, and a refusal ends
/// the questions of that DF. @p stop, asked before each DF and each number, ends everything.
void askOwnNumbers(std::span<AuthStateDfSearch> searches, const std::function<bool(AuthStateDfSearch&)>& enter,
                   const std::function<OwnNumberAnswer(std::uint8_t)>& ask, const std::function<bool()>& stop);

/// What the question for @p authId of @p search came to when nothing more than the own numbers is asked (no pass
/// through the DF): `Found` with the object; `Unresolved` when the DF was not entered, a number of it was refused,
/// or the question's own number was not asked; `OwnNumberOnly` when its own number was asked and held no such
/// object. Sends nothing.
[[nodiscard]] ::pkcs15::SdoSearchOutcome outcomeAfterOwnNumbers(const AuthStateDfSearch& search, std::uint8_t authId);

} // namespace LibreSCRS::pkcs15
