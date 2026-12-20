// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "auth_state_search.h"
#include "sdo_conditions.h"

#include <algorithm>

namespace LibreSCRS::pkcs15 {

std::vector<AuthStateDfSearch> groupAuthStateQuestions(std::span<const AuthStateQuestion> questions,
                                                       const std::function<bool(const AuthStateQuestion&)>& known)
{
    std::vector<AuthStateDfSearch> searches; // in the order the DFs were first named
    for (const auto& question : questions) {
        const auto& [df, authId] = question;
        if (known && known(question))
            continue;
        if (!isObjectNumber(authId))
            continue;
        auto search = std::ranges::find(searches, df, &AuthStateDfSearch::df);
        if (search == searches.end()) {
            search = searches.emplace(searches.end());
            search->df = df;
        }
        if (std::ranges::find(search->open, authId) == search->open.end())
            search->open.push_back(authId);
    }
    return searches;
}

void recordAuthStateAnswer(AuthStateDfSearch& search, std::uint8_t number, OwnNumberAnswer answer)
{
    search.asked.push_back(number);
    // A refusal that is not "no such object" may hide any of the objects looked for in this DF.
    search.refused = search.refused || answer.refused;
    if (!answer.object)
        return;
    const auto answered = std::ranges::find_if(
        search.open, [&](std::uint8_t authId) { return definesAuthState(*answer.object, authId); });
    if (answered == search.open.end())
        return;
    const std::uint8_t defined = *answered;
    answer.object->df = search.df;
    search.found.emplace(defined, std::move(*answer.object));
    search.open.erase(answered);
    std::erase(search.ownNumberAsked, defined);
}

void askOwnNumbers(std::span<AuthStateDfSearch> searches, const std::function<bool(AuthStateDfSearch&)>& enter,
                   const std::function<OwnNumberAnswer(std::uint8_t)>& ask, const std::function<bool()>& stop)
{
    // Each question's own number first: where it holds the object, one query settles the question.
    for (auto& search : searches) {
        if (stop())
            break;
        search.entered = enter(search);
        if (!search.entered)
            continue;
        const auto wanted = search.open; // an answer takes from the original
        for (const auto authId : wanted) {
            if (stop() || search.refused)
                break;
            if (std::ranges::find(search.open, authId) == search.open.end())
                continue; // an earlier answer of this DF settled it
            if (std::ranges::find(search.asked, authId) == search.asked.end())
                recordAuthStateAnswer(search, authId, ask(authId));
            if (std::ranges::find(search.open, authId) != search.open.end())
                search.ownNumberAsked.push_back(authId);
        }
    }
}

::pkcs15::SdoSearchOutcome outcomeAfterOwnNumbers(const AuthStateDfSearch& search, std::uint8_t authId)
{
    using Kind = ::pkcs15::SdoSearchOutcome::Kind;
    if (const auto found = search.found.find(authId); found != search.found.end())
        return {.kind = Kind::Found, .object = found->second};
    if (!search.entered || search.refused ||
        std::ranges::find(search.ownNumberAsked, authId) == search.ownNumberAsked.end())
        return {.kind = Kind::Unresolved, .object = std::nullopt};
    return {.kind = Kind::OwnNumberOnly, .object = std::nullopt};
}

} // namespace LibreSCRS::pkcs15
