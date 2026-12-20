// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief The scripted card of the second applet suite, as OpenSC talks to it.
///
/// @ref LibreSCRS::TestSupport::ScriptedSdoCard answers the commands the
/// PKCS#15 layer of this project sends. OpenSC asks for the same things in
/// other shapes. The adapter here rewrites those shapes into the card's own
/// and changes nothing else: the card decides every answer, except one a test
/// refuses in its place.

#pragma once

#include "ScriptedSdoCard.h"

#include <apdu.h>

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace LibreSCRS::TestSupport {

struct OpenscScriptedSdoCard
{
    using APDUCommand = LibreSCRS::SmartCard::Internal::APDUCommand;
    using APDUResponse = LibreSCRS::SmartCard::Internal::APDUResponse;

    /// The ATR the vendored driver of the second suite matches.
    static const std::vector<std::uint8_t>& atr()
    {
        static const std::vector<std::uint8_t> bytes{0x3B, 0x8D, 0x80, 0x01, 0x53, 0x52, 0x42, 0x2D, 0x65,
                                                     0x49, 0x44, 0x2D, 0x56, 0x32, 0x2E, 0x30, 0x30, 0x6D};
        return bytes;
    }

    /// The application directory file, which the driver reads to find the
    /// application and the scripted card does not carry.
    static constexpr std::uint16_t kEfDir = 0x2F00;
    /// The token information file of the application.
    static constexpr std::uint16_t kEfTokenInfo = 0x5032;

    /// @p state with the two things OpenSC does not bind a card without, and
    /// the scripted card leaves out because the PKCS#15 layer of this project
    /// does not ask for them:
    ///  - the application directory in the root: one entry, naming the card's
    ///    application by its AID and by its path from the root;
    ///  - the token flags in the token information file, with no flag set.
    ///    A placeholder: the flags were not read from any card, and are here
    ///    only because OpenSC takes the field as mandatory.
    /// Both are files of the card from then on, read like any other.
    explicit OpenscScriptedSdoCard(ScriptedSdoCard state = measuredShapeBCard()) : card(std::move(state))
    {
        card.parentOf[kEfDir] = ScriptedSdoCard::kMf;
        listInEfDir(EfDirListing::Pkcs15Application);

        // SEQUENCE in the short length form, as tokenInfoWithLabel writes it; any other file is left as it is.
        const auto tokenInfo = card.files.find(kEfTokenInfo);
        if (tokenInfo != card.files.end()) {
            const auto& whole = tokenInfo->second;
            if (whole.size() >= 2 && whole[0] == 0x30 && whole[1] < 0x80 && whole.size() == 2u + whole[1]) {
                std::vector<std::uint8_t> fields(whole.begin() + 2, whole.end());
                fields.insert(fields.end(), {0x03, 0x01, 0x00}); // BIT STRING, no bits: a placeholder, not measured
                tokenInfo->second = derTlv(0x30, fields);
            }
        }
    }

    /// The card on its contact interface, whose answer to reset the first
    /// generation shares: EF.DIR lists the applet template beside the
    /// application, the two marks the driver of the second suite confirms the
    /// card by there.
    static OpenscScriptedSdoCard onContact(ScriptedSdoCard state = measuredShapeBCard())
    {
        OpenscScriptedSdoCard contact{std::move(state)};
        contact.listInEfDir(EfDirListing::Both);
        return contact;
    }

    /// The AID of the application template of the second suite. The first
    /// five bytes are the prefix the driver matches; the rest is filler.
    static const std::vector<std::uint8_t>& appletTemplateAid()
    {
        static const std::vector<std::uint8_t> bytes{0xF3, 0x81, 0x00, 0x00, 0x02, 0x01, 0x02, 0x03, 0x04, 0x05, 0x01};
        return bytes;
    }

    /// What the application directory lists, one record each: the card's
    /// application by its AID and by its path from the root, the applet
    /// template by its AID alone.
    enum class EfDirListing {
        Pkcs15Application,
        AppletTemplate,
        Both,
    };

    /// Writes the application directory anew with @p listing.
    void listInEfDir(EfDirListing listing)
    {
        const std::uint16_t df = card.applicationDf;
        std::vector<std::vector<std::uint8_t>> records;
        if (listing != EfDirListing::AppletTemplate)
            records.push_back(derTlv(0x61, joined({derTlv(0x4F, card.applicationAid),
                                                   derTlv(0x51, {0x3F, 0x00, static_cast<std::uint8_t>(df >> 8),
                                                                 static_cast<std::uint8_t>(df)})})));
        if (listing != EfDirListing::Pkcs15Application)
            records.push_back(derTlv(0x61, derTlv(0x4F, appletTemplateAid())));
        std::vector<std::uint8_t> file;
        for (const auto& record : records)
            file.insert(file.end(), record.begin(), record.end());
        card.files[kEfDir] = std::move(file);
    }

    /// The card. After construction only a test changes its fields; the
    /// adapter touches the selection alone, to put it back after a SELECT by
    /// path the card refused.
    ScriptedSdoCard card;
    /// Every command as OpenSC sent it, copied by value. What reached the
    /// card, after rewriting, is in `card.log`.
    std::vector<APDUCommand> log;
    /// The DF that was current on the card when each command of `log` arrived,
    /// one entry per command.
    std::vector<std::uint16_t> currentDfAt;
    /// The commands the adapter knows no rewriting for. Each was answered 6D00.
    std::vector<APDUCommand> unexpected;
    /// Lets a test refuse a command in the card's place: asked before the
    /// command is rewritten or forwarded, and what it answers is the answer.
    /// For a status word alone -- no data, and nothing changed on the card.
    /// The command is in `log` like any other and never reaches the card.
    std::function<std::optional<APDUResponse>(const APDUCommand&)> answerInstead;
    /// When set, every READ BINARY with an extended Le (longer than 256) is
    /// answered with this status word alone, as a reader or a connection that
    /// does not take the extended form answers it. The command is in `log`
    /// and never reaches the card; a read with a short Le is answered as ever.
    std::optional<std::uint16_t> refuseExtendedRead;

    /// Answers @p cmd: the card's answer to it, or to what it was rewritten
    /// into. A SELECT that asks for control parameters gets them added to the
    /// card's answer when the card accepted it.
    APDUResponse operator()(const APDUCommand& cmd)
    {
        log.push_back(cmd);
        currentDfAt.push_back(card.currentDf());
        if (refuseExtendedRead && cmd.ins == 0xB0 && cmd.le > 256)
            return {{},
                    static_cast<std::uint8_t>(*refuseExtendedRead >> 8),
                    static_cast<std::uint8_t>(*refuseExtendedRead)};
        if (answerInstead) {
            if (auto answer = answerInstead(cmd)) {
                if (!answer->data.empty())
                    ADD_FAILURE() << "a test answered " << hex(cmd) << " with data: only a status word may be given";
                return std::move(*answer);
            }
        }
        if (cmd.ins == 0xA4 && cmd.p1 != 0x04) {
            const bool byIdentifier = cmd.p1 == 0x00 && cmd.data.size() == 2;
            const bool byPath = cmd.p1 == 0x08 && !cmd.data.empty() && cmd.data.size() % 2 == 0;
            const bool wantsNothing = cmd.p2 == 0x0C;
            const bool wantsControlParameters = cmd.p2 == 0x00 || cmd.p2 == 0x04;
            if ((!byIdentifier && !byPath) || (!wantsNothing && !wantsControlParameters))
                return refuse(cmd);
            APDUResponse answer = byPath ? selectFromRoot(cmd.data) : card(cmd);
            if (answer.sw1 == 0x90 && wantsControlParameters)
                answer.data = controlParametersOfSelected();
            return answer;
        }
        if (understood(cmd))
            return card(cmd);
        return refuse(cmd);
    }

    /// @p cmd as hexadecimal text: header, then the data, then Le when it has
    /// one -- two digits, or four for an Le longer than one byte holds.
    static std::string hex(const APDUCommand& cmd)
    {
        static constexpr char digits[] = "0123456789ABCDEF";
        std::string out;
        const auto put = [&out](std::uint8_t byte) {
            out.push_back(digits[byte >> 4]);
            out.push_back(digits[byte & 0x0F]);
        };
        for (const std::uint8_t byte : {cmd.cla, cmd.ins, cmd.p1, cmd.p2})
            put(byte);
        if (!cmd.data.empty()) {
            out.push_back(' ');
            put(static_cast<std::uint8_t>(cmd.data.size()));
            out.push_back(' ');
            for (const std::uint8_t byte : cmd.data)
                put(byte);
        }
        if (cmd.hasLe) {
            out.push_back(' ');
            if (cmd.le > 0xFF)
                put(static_cast<std::uint8_t>(cmd.le >> 8));
            put(static_cast<std::uint8_t>(cmd.le));
        }
        return out;
    }

private:
    APDUResponse refuse(const APDUCommand& cmd)
    {
        unexpected.push_back(cmd);
        return {{}, 0x6D, 0x00};
    }

    /// SELECT by path from the root: the root and then each identifier of
    /// @p path, one SELECT by identifier each. The card answers every one of
    /// them; the first it refuses is the answer, and the selection is then
    /// what it was, as after one refused command.
    APDUResponse selectFromRoot(const std::vector<std::uint8_t>& path)
    {
        const std::uint16_t before = card.selectedFid;
        APDUResponse answer = card(APDUCommand{0x00, 0xA4, 0x00, 0x0C, {0x3F, 0x00}, 0, false});
        for (std::size_t at = 0; at + 1 < path.size() && answer.sw1 == 0x90; at += 2)
            answer = card(APDUCommand{0x00, 0xA4, 0x00, 0x0C, {path[at], path[at + 1]}, 0, false});
        if (answer.sw1 != 0x90)
            card.selectedFid = before;
        return answer;
    }

    /// The file control parameters OpenSC reads after a SELECT that asks for
    /// them: the size of the selected file, what it is -- a DF when the card
    /// holds it as one, a transparent file otherwise -- and its identifier.
    /// The card has no such answer; every value is the card's own.
    std::vector<std::uint8_t> controlParametersOfSelected() const
    {
        const std::uint16_t fid = card.selectedFid;
        const auto file = card.files.find(fid);
        const std::size_t size = file != card.files.end() ? file->second.size() : 0;
        return derTlv(0x62,
                      joined({derTlv(0x80, {static_cast<std::uint8_t>(size >> 8), static_cast<std::uint8_t>(size)}),
                              derTlv(0x82, {static_cast<std::uint8_t>(card.dfs.contains(fid) ? 0x38 : 0x01)}),
                              derTlv(0x83, {static_cast<std::uint8_t>(fid >> 8), static_cast<std::uint8_t>(fid)})}));
    }

    /// The shapes the card answers as they are.
    static bool understood(const APDUCommand& cmd)
    {
        switch (cmd.ins) {
        case 0xA4: // by name; the other forms are decided before this is asked
            return cmd.p1 == 0x04;
        case 0xB0: // by offset; the short identifier form is not the card's
            return (cmd.p1 & 0x80) == 0;
        case 0xCB:
        case 0x20:
        case 0x24:
        case 0x2C:
        case 0x44:
            return true;
        default:
            return false;
        }
    }
};

} // namespace LibreSCRS::TestSupport
