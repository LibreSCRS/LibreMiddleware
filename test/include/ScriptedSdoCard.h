// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief A scripted card that models how a card of the second applet suite
///        guards its security data objects, instead of replaying answers.
///
/// The card holds a tree of DFs, and in each DF objects: PINs, keys and
/// authentication states. It remembers which authentication identifiers were
/// acquired and in which DF, and decides every command from that: an object
/// is read only from its own DF, a PIN in transport mode grants another
/// identifier than the same PIN in normal mode, CHANGE REFERENCE DATA and
/// RESET RETRY COUNTER ask for the rights the object's access rule names, and
/// the object form of ACTIVATE checks the rule of a deactivated key only.
/// VERIFY without data, asked while the PIN stands granted, spends a use of
/// a PIN that counts them -- inferred from a control on the card, not
/// measured per ask -- and a test whose card did that fails unless it says
/// so (@ref StatusAskLedger).
///
/// Whether a condition is met is decided here, by the card's own reading of
/// its objects. Nothing of the library's condition resolution is used: a test
/// over this card compares two independent readings of the same rules.
///
/// SELECT by AID and by FID, READ BINARY and the command log come from
/// @ref LibreSCRS::TestSupport::ScriptedPkcs15Card; the card sits in the same
/// rig (`makeRig<ScriptedSdoCard>`).

#pragma once

#include "ScriptedPkcs15Card.h"

#include <apdu.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace LibreSCRS::TestSupport {

/// The secrets of @ref measuredShapeBCard. Made up: no card holds them.
/// The transport value is shorter than the shortest value the PIN accepts,
/// as a transport value may be.
inline constexpr std::string_view kTransportValue = "70707";
inline constexpr std::string_view kUserPin = "246813";
inline constexpr std::string_view kPuk = "8642097531";

/// The status asks (VERIFY without data) that answered 9000 on a PIN that
/// counts uses, and so spent one. A test that did not set @c expected fails
/// when the card that recorded one goes away.
struct StatusAskLedger
{
    std::vector<std::uint8_t> spent; ///< The reference of each such ask, in order.
    bool expected = false;

    StatusAskLedger() = default;
    StatusAskLedger(const StatusAskLedger&) = default;
    StatusAskLedger& operator=(const StatusAskLedger&) = default;
    // A moved-from ledger reports nothing: the card that took it does.
    StatusAskLedger(StatusAskLedger&& other) noexcept : spent(std::exchange(other.spent, {})), expected(other.expected)
    {}
    StatusAskLedger& operator=(StatusAskLedger&& other) noexcept
    {
        spent = std::exchange(other.spent, {});
        expected = other.expected;
        return *this;
    }
    ~StatusAskLedger()
    {
        if (!spent.empty() && !expected)
            ADD_FAILURE() << "a status ask spent a use of a PIN that may have been granted: " << spent.size()
                          << " time(s), first reference " << static_cast<int>(spent.front());
    }
};

struct ScriptedSdoCard : ScriptedPkcs15Card
{
    static constexpr std::uint16_t kMf = 0x3F00;

    /// RESET RETRY COUNTER setting a new value, with the unblock right and
    /// without the change right. The low digit is not a try count.
    static constexpr std::uint16_t kChangeRightMissing = 0x63C0;
    /// RESET RETRY COUNTER on a PIN whose unblock count is used up, or that
    /// carries none.
    static constexpr std::uint16_t kNoUnblockLeft = 0x6983;
    /// A new PIN value shorter or longer than the PIN accepts.
    static constexpr std::uint16_t kValueLengthRefused = 0x6A80;
    /// A PIN command on a PIN whose life cycle is there and is not "active".
    static constexpr std::uint16_t kObjectNotActive = 0x6985;
    /// Object activation of a key that is not deactivated or initialising. A
    /// deliberate departure from the documented behaviour, which allows the
    /// command always: a caller that activates what needs no activation
    /// must see it here.
    static constexpr std::uint16_t kObjectNotDeactivated = 0x6985;

    enum class Kind : std::uint8_t {
        Pin,
        Key,
        AuthState,
        Unreadable ///< The card holds it and never shows it; what it is, is not known.
    };

    /// One security data object. Members of another kind stay unused.
    struct Object
    {
        Kind kind = Kind::Unreadable;
        std::uint8_t orf = 0;               ///< Second byte of its identifier; the first is 00.
        std::array<std::uint8_t, 2> type{}; ///< First two bytes of its type field.
        std::vector<std::uint8_t> acl;      ///< Access rule, one condition byte per operation.
        std::optional<std::uint8_t> lifeCycle;
        bool closed = false;                   ///< Reading is refused whatever was acquired.
        std::optional<std::uint8_t> opensWith; ///< Reading is refused until this condition is met.

        // PIN: the identifier presenting it grants. Authentication state: the one it defines.
        std::uint8_t authId = 0;

        // PIN.
        std::optional<std::uint8_t> reference; ///< What the directory names it by, whole; empty: nothing does.
        bool unnamed = false;                  ///< Its control part carries the identifier 0000.
        std::uint8_t transportAuthId = 0;      ///< Granted instead of authId; 00: not in transport mode.
        std::vector<std::uint8_t> value;
        std::optional<int> retriesMax, retriesLeft, unblocksLeft, usesMax, usesLeft;
        std::uint8_t minLength = 0, maxLength = 0;

        // Key.
        std::optional<std::uint8_t> nonRepudiation;

        // Authentication state.
        std::uint8_t operation = 0;
        std::vector<std::array<std::uint8_t, 4>> crts;
    };

    ScriptedSdoCard()
    {
        selectedFid = kMf; // after a reset the root is current
    }

    /// The DFs of the tree. The files and DFs below them are in `parentOf`.
    std::set<std::uint16_t> dfs{kMf};
    /// The DF SELECT by AID makes current.
    std::uint16_t applicationDf = 0x5015;
    /// DF -> second identifier byte -> object.
    std::map<std::uint16_t, std::map<std::uint8_t, Object>> objects;
    /// The AID SELECT by AID answers to; any other is not found.
    std::vector<std::uint8_t> applicationAid = {0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35};
    /// What was acquired: (the DF that was current when it was, identifier).
    ///
    /// The refusing choice, kept until a card settles it: a failed
    /// presentation of a PIN -- a wrong VERIFY, a wrong old value in CHANGE
    /// REFERENCE DATA -- and a change of its value both take away everything
    /// that PIN had granted.
    ///
    /// The one permissive choice, and not measured on any card: what a PIN
    /// of a DF above granted counts while a DF below it is current -- the
    /// unblocking code presented in the root, then the signature DF selected
    /// -- unless @ref strictSelect. A condition with bit 7 does not accept
    /// it: that one asks for a PIN living in the object's own DF.
    std::set<std::pair<std::uint16_t, std::uint8_t>> acquired;
    /// Every SELECT forgets what was acquired, not only SELECT by AID.
    bool strictSelect = false;
    /// Object activation reached an object that is still being initialised.
    bool touchedInitializingObject = false;
    /// Status asks that spent a use: none on any path a test does not name.
    StatusAskLedger statusAsks;

    // -----------------------------------------------------------------------
    // What a test asks the card.
    // -----------------------------------------------------------------------

    [[nodiscard]] std::uint16_t currentDf() const
    {
        if (dfs.contains(selectedFid))
            return selectedFid;
        const auto parent = parentOf.find(selectedFid);
        return parent != parentOf.end() ? parent->second : kMf;
    }

    [[nodiscard]] Object& object(std::uint16_t df, std::uint8_t orf)
    {
        const auto in = objects.find(df);
        if (in != objects.end()) {
            const auto at = in->second.find(orf);
            if (at != in->second.end())
                return at->second;
        }
        throw std::logic_error("the scripted card holds no object " + hex(orf) + " in DF " + hex(df));
    }

    /// The PIN the authentication object directory names by @p reference.
    [[nodiscard]] Object& pin(std::uint8_t reference)
    {
        for (auto& [df, held] : objects) {
            for (auto& [orf, o] : held) {
                if (o.kind == Kind::Pin && o.reference == reference)
                    return o;
            }
        }
        throw std::logic_error("the scripted card holds no PIN " + hex(reference));
    }

    /// The key the private key directory names by @p reference.
    [[nodiscard]] Object& key(std::uint8_t reference)
    {
        for (auto& [df, held] : objects) {
            const auto at = held.find(reference);
            if (at != held.end() && at->second.kind == Kind::Key)
                return at->second;
        }
        throw std::logic_error("the scripted card holds no key " + hex(reference));
    }

    /// Whether @p condition, a byte of the access rule of an object living in
    /// @p df, is met by what was acquired.
    ///
    /// 00 is always met and FF never. Otherwise the low seven bits name an
    /// identifier: met when it was acquired in @p df by a PIN living in
    /// @p df, or -- bit 7 clear -- by any PIN, in @p df or in a
    /// DF above it, or when the one authentication state of @p df defining it
    /// holds (@ref stateHolds).
    [[nodiscard]] bool satisfied(std::uint8_t condition, std::uint16_t df) const
    {
        if (condition == 0x00)
            return true;
        if (condition == 0xFF)
            return false;
        const auto authId = static_cast<std::uint8_t>(condition & 0x7F);
        if (authId == 0x00 || authId >= 0x7D) // not identifiers: deferred and reserved values
            return false;
        if (heldDirectly(condition, df))
            return true;

        const Object* definition = nullptr;
        const auto in = objects.find(df);
        if (in == objects.end())
            return false;
        for (const auto& [orf, held] : in->second) {
            if (held.kind != Kind::AuthState || held.authId != authId)
                continue;
            if (definition != nullptr)
                return false; // two definitions of one identifier: the card honours neither
            definition = &held;
        }
        return definition != nullptr && stateHolds(*definition, df);
    }

    // -----------------------------------------------------------------------
    // What a test makes the card be.
    // -----------------------------------------------------------------------

    void blockPin(std::uint8_t reference)
    {
        pin(reference).retriesLeft = 0;
    }

    void setRetries(std::uint8_t reference, int left)
    {
        pin(reference).retriesLeft = left;
    }

    /// The unblocking code's uses run out: the first PIN that counts uses.
    void exhaustPukUses()
    {
        for (auto& [df, held] : objects) {
            for (auto& [orf, o] : held) {
                if (o.kind == Kind::Pin && o.usesLeft.has_value() && o.lifeCycle.value_or(0x05) == 0x05) {
                    o.usesLeft = 0;
                    return;
                }
            }
        }
        throw std::logic_error("the scripted card holds no active PIN that counts its uses");
    }

    void exhaustUnblocks(std::uint8_t reference)
    {
        pin(reference).unblocksLeft = 0;
    }

    /// @p lifeCycle empty: the key carries no life-cycle field.
    void setKeyLcs(std::optional<std::uint8_t> lifeCycle, std::uint8_t reference = 0x46)
    {
        key(reference).lifeCycle = lifeCycle;
    }

    void setPinLcs(std::uint8_t reference, std::optional<std::uint8_t> lifeCycle)
    {
        pin(reference).lifeCycle = lifeCycle;
    }

    void setAcl(std::uint16_t df, std::uint8_t orf, std::vector<std::uint8_t> acl)
    {
        object(df, orf).acl = std::move(acl);
    }

    /// Takes the authentication state defining @p authId out of @p df.
    void removeAuthState(std::uint16_t df, std::uint8_t authId)
    {
        const auto in = objects.find(df);
        if (in != objects.end()) {
            const auto erased = std::erase_if(in->second, [authId](const auto& entry) {
                return entry.second.kind == Kind::AuthState && entry.second.authId == authId;
            });
            if (erased != 0)
                return;
        }
        throw std::logic_error("the scripted card holds no authentication state defining " + hex(authId) + " in DF " +
                               hex(df));
    }

    /// The user PIN's condition, met by that PIN and by the unblocking code. Measured: the card takes the change
    /// after the one and the reset, with a new value too, after the other. What defines the identifier it never
    /// shows; that it is this one of the closed objects of the root is chosen here.
    void defineTheUserPinConditionUnseen()
    {
        Object& hidden = object(kMf, 0x05);
        hidden.kind = Kind::AuthState;
        hidden.type = {0x10, 0x43};
        hidden.authId = 0x13;
        hidden.operation = 0x0C;
        hidden.crts = {{0xA4, 0x08, 0x00, 0x06}, {0xA4, 0x08, 0x00, 0x03}};
        hidden.acl = {0xFF, 0x00, 0xFF, 0x00, 0xFF};
        hidden.closed = true;
    }

    void closeObject(std::uint16_t df, std::uint8_t orf)
    {
        object(df, orf).closed = true;
    }

    /// The object is read only once @p condition is met for its DF.
    void closeObjectUntil(std::uint16_t df, std::uint8_t orf, std::uint8_t condition)
    {
        object(df, orf).opensWith = condition;
    }

    /// The next command with instruction @p ins is answered @p statusWord and
    /// does nothing. Only for the instructions this card models itself: SELECT
    /// and READ BINARY are answered before the refusal is looked at.
    void refuseNext(std::uint8_t ins, std::uint16_t statusWord)
    {
        refusals[ins] = statusWord;
    }

    /// The command after the next one with instruction @p ins gets no answer:
    /// the card throws, as a connection that broke does. That command is in
    /// the log -- it was sent -- and changes nothing; the card answers again
    /// from the one after it.
    void dropAfter(std::uint8_t ins)
    {
        dropAfterIns = ins;
    }

    /// Answers @p cmd as the base does. Hides the base's operator so that what
    /// @ref observe changed for one command only is put back before the
    /// caller sees the card again, also when the command threw.
    APDUResponse operator()(const APDUCommand& cmd)
    {
        struct Restore
        {
            ScriptedSdoCard& card;
            ~Restore()
            {
                card.restoreAidAnswer();
            }
        } restore{*this};
        return ScriptedPkcs15Card::operator()(cmd);
    }

protected:
    void observe(const APDUCommand& cmd) override
    {
        if (dropNext) {
            dropNext = false;
            throw std::runtime_error("the scripted card stopped answering");
        }
        if (dropAfterIns == cmd.ins) {
            dropAfterIns.reset();
            dropNext = true;
        }
        restoreAidAnswer(); // a card driven through the base's operator gets it back here, one command late

        if (cmd.ins != 0xA4)
            return;
        if (strictSelect)
            forgetEverything();
        if (cmd.p1 == 0x04) {
            if (cmd.data != applicationAid) {
                // The base answers every AID alike: for this one command it is told the AID is not there.
                aidAnswerToRestore = selectAidSucceeds;
                selectAidSucceeds = false;
            }
            if (selectAidSucceeds) {
                forgetEverything();
                selectedFid = applicationDf;
            }
        } else if (cmd.p1 == 0x00) {
            // SELECT by file identifier looks in the current DF, also while one of its files is selected.
            selectedFid = currentDf();
        }
    }

    std::optional<APDUResponse> answer(const APDUCommand& cmd) override
    {
        if (cmd.ins != 0xCB && cmd.ins != 0x20 && cmd.ins != 0x24 && cmd.ins != 0x2C && cmd.ins != 0x44)
            return std::nullopt;

        const auto refused = refusals.find(cmd.ins);
        if (refused != refusals.end()) {
            const auto statusWord = refused->second;
            refusals.erase(refused);
            return status(statusWord);
        }

        if (cmd.ins == 0x44)
            return activate(cmd);
        if (cmd.cla != 0x00)
            return status(0x6E00);
        switch (cmd.ins) {
        case 0xCB:
            return getData(cmd);
        case 0x20:
            return verify(cmd);
        case 0x24:
            return changeReferenceData(cmd);
        default:
            return resetRetryCounter(cmd);
        }
    }

private:
    struct Found
    {
        std::uint16_t df;
        Object* object;
    };

    static APDUResponse status(std::uint16_t statusWord)
    {
        return APDUResponse{{}, static_cast<std::uint8_t>(statusWord >> 8), static_cast<std::uint8_t>(statusWord)};
    }

    static std::string hex(unsigned value)
    {
        static constexpr char digits[] = "0123456789ABCDEF";
        std::string out;
        for (int shift = value > 0xFF ? 12 : 4; shift >= 0; shift -= 4)
            out.push_back(digits[(value >> shift) & 0xF]);
        return out;
    }

    /// @p above is @p df or a DF on the way from it to the root.
    bool isAtOrAbove(std::uint16_t above, std::uint16_t df) const
    {
        for (std::size_t steps = 0; steps <= parentOf.size(); ++steps) {
            if (df == above)
                return true;
            const auto parent = parentOf.find(df);
            if (parent == parentOf.end())
                return false;
            df = parent->second;
        }
        return false;
    }

    /// @p authId was acquired in @p df, or -- with @p aboveToo -- in a DF above it.
    bool holdsIdentifier(std::uint8_t authId, std::uint16_t df, bool aboveToo) const
    {
        return std::ranges::any_of(acquired, [&](const auto& entry) {
            return entry.second == authId && (entry.first == df || (aboveToo && isAtOrAbove(entry.first, df)));
        });
    }

    /// @p authId was acquired in @p df by presenting a PIN that lives in @p df.
    bool holdsOwnIdentifier(std::uint8_t authId, std::uint16_t df) const
    {
        if (!acquired.contains({df, authId}))
            return false;
        const auto by = granters.find({df, authId});
        return by != granters.end() && by->second.first == df;
    }

    /// Takes away everything presenting the PIN @p orf of @p home had granted.
    void forgetGrantsOf(std::uint16_t home, std::uint8_t orf)
    {
        std::erase_if(acquired, [&](const auto& entry) {
            const auto by = granters.find(entry);
            return by != granters.end() && by->second == std::pair{home, orf};
        });
        std::erase_if(granters, [&](const auto& entry) { return entry.second == std::pair{home, orf}; });
    }

    void forgetEverything()
    {
        acquired.clear();
        granters.clear();
    }

    void restoreAidAnswer()
    {
        if (aidAnswerToRestore) {
            selectAidSucceeds = *aidAnswerToRestore;
            aidAnswerToRestore.reset();
        }
    }

    /// A condition byte read without looking up any authentication state:
    /// states do not build on one another.
    bool heldDirectly(std::uint8_t condition, std::uint16_t df) const
    {
        if (condition == 0x00)
            return true;
        if (condition == 0xFF)
            return false;
        const auto authId = static_cast<std::uint8_t>(condition & 0x7F);
        // Bit 7: only an authentication of the object's own DF, made with a PIN of that DF.
        return (condition & 0x80) != 0 ? holdsOwnIdentifier(authId, df) : holdsIdentifier(authId, df, true);
    }

    /// Whether the authentication state @p state of @p df holds.
    ///
    /// Its rule carries what must hold first (bytes 1 and 3) and what must not
    /// (bytes 2 and 4; FF or left out: nothing). Then its operation runs over
    /// its references to user authentications, each met only by an identifier
    /// acquired while @p df itself was current: OR (0C) holds when one is met,
    /// NOR (F3) when none is. A state that names no reference, or carries an
    /// operation other than these two, holds never.
    bool stateHolds(const Object& state, std::uint16_t df) const
    {
        const auto& rule = state.acl;
        for (const std::size_t required : {std::size_t{1}, std::size_t{3}}) {
            if (required < rule.size() && !heldDirectly(rule[required], df))
                return false;
        }
        for (const std::size_t excluded : {std::size_t{2}, std::size_t{4}}) {
            if (excluded < rule.size() && rule[excluded] != 0xFF && heldDirectly(rule[excluded], df))
                return false;
        }
        if (state.crts.empty())
            return false;
        bool any = false;
        for (const auto& crt : state.crts) {
            const bool userAuthentication = crt[0] == 0xA4 && (crt[1] == 0x08 || crt[1] == 0x04) && crt[2] == 0x00;
            if (userAuthentication && holdsIdentifier(crt[3], df, false))
                any = true;
        }
        if (state.operation == 0x0C)
            return any;
        if (state.operation == 0xF3)
            return !any;
        return false;
    }

    /// The condition byte at @p index of @p rule; a rule too short to carry it never grants.
    static std::uint8_t conditionAt(const std::vector<std::uint8_t>& rule, std::size_t index)
    {
        return index < rule.size() ? rule[index] : std::uint8_t{0xFF};
    }

    /// The PIN a command names by @p reference, as the card resolves it: with
    /// bit 8 set, a PIN of the current DF only -- one of a DF above answers
    /// 6A88 -- and with bit 8 clear, the PIN of the root under that number,
    /// whatever DF is current (ISO 7816-4: specific and global reference
    /// data). An object is matched with bit 8 of its own reference set, so
    /// one whose record carries the bit clear is found the same way.
    std::optional<Found> pinFor(std::uint8_t reference)
    {
        const bool specific = (reference & 0x80) != 0;
        const std::uint16_t df = specific ? currentDf() : kMf;
        const auto named = static_cast<std::uint8_t>(reference | 0x80);
        const auto in = objects.find(df);
        if (in == objects.end())
            return std::nullopt;
        for (auto& [orf, o] : in->second) {
            if (o.kind == Kind::Pin && o.reference && static_cast<std::uint8_t>(*o.reference | 0x80) == named)
                return Found{df, &o};
        }
        return std::nullopt;
    }

    static bool isActive(const Object& o)
    {
        return !o.lifeCycle.has_value() || *o.lifeCycle == 0x05;
    }

    static bool isBlocked(const Object& pin)
    {
        return pin.retriesLeft == 0 || pin.usesLeft == 0;
    }

    static bool lengthFits(const Object& pin, std::size_t length)
    {
        return length >= pin.minLength && length <= pin.maxLength;
    }

    /// One failed presentation of the PIN @p found: a try less, a use less
    /// where uses are counted, what it had granted gone, and the answer.
    APDUResponse failedPresentation(const Found& found)
    {
        Object& pin = *found.object;
        if (pin.retriesLeft.has_value() && *pin.retriesLeft > 0)
            --*pin.retriesLeft;
        if (pin.usesLeft.has_value() && *pin.usesLeft > 0)
            --*pin.usesLeft;
        forgetGrantsOf(found.df, pin.orf);
        const int left = pin.retriesLeft.value_or(0);
        return left == 0 ? status(0x6983) : status(static_cast<std::uint16_t>(0x63C0 | (left & 0x0F)));
    }

    // -----------------------------------------------------------------------
    // GET DATA.
    // -----------------------------------------------------------------------

    static std::vector<std::uint8_t> wrapped(std::vector<std::uint8_t> tag, const std::vector<std::uint8_t>& content)
    {
        const auto encoded = derTlv(0x00, content); // for its length form
        tag.insert(tag.end(), encoded.begin() + 1, encoded.end());
        return tag;
    }

    static std::vector<std::uint8_t> twoBytes(int value)
    {
        return {static_cast<std::uint8_t>((value >> 8) & 0xFF), static_cast<std::uint8_t>(value & 0xFF)};
    }

    static std::vector<std::uint8_t> controlParameters(const Object& o)
    {
        std::vector<std::uint8_t> typeField{o.type[0], o.type[1]};
        if (o.kind == Kind::Pin) {
            typeField.push_back(o.authId);
        } else if (o.kind == Kind::AuthState) {
            typeField.insert(typeField.end(), {o.authId, o.operation});
            for (const auto& crt : o.crts)
                typeField.insert(typeField.end(), crt.begin(), crt.end());
        }
        std::vector<std::uint8_t> fields =
            joined({derTlv(0x82, typeField), derTlv(0x83, {0x00, o.unnamed ? std::uint8_t{0x00} : o.orf}),
                    derTlv(0x86, o.acl)});
        const auto add = [&fields](std::uint8_t tag, const std::vector<std::uint8_t>& value) {
            const auto field = derTlv(tag, value);
            fields.insert(fields.end(), field.begin(), field.end());
        };
        if (o.kind == Kind::Pin) {
            // The same rule for the contactless interface: its first and fourth bytes ask for that set-up.
            auto contactless = o.acl;
            for (const std::size_t index : {std::size_t{0}, std::size_t{3}}) {
                if (index < contactless.size() && contactless[index] == 0x00)
                    contactless[index] = 0x10;
            }
            add(0x87, contactless);
        }
        if (o.lifeCycle)
            add(0x8A, {*o.lifeCycle});
        if (o.unblocksLeft)
            add(0x99, {static_cast<std::uint8_t>(*o.unblocksLeft)});
        if (o.retriesMax)
            add(0x9A, {static_cast<std::uint8_t>(*o.retriesMax)});
        if (o.retriesLeft)
            add(0x9B, {static_cast<std::uint8_t>(*o.retriesLeft)});
        if (o.usesMax)
            add(0x9C, twoBytes(*o.usesMax));
        if (o.usesLeft)
            add(0x9D, twoBytes(*o.usesLeft));
        if (o.nonRepudiation)
            add(0x9E, {*o.nonRepudiation});
        return derTlv(0x70, wrapped({0xBF, 0x80, o.orf}, derTlv(0x62, fields)));
    }

    static std::vector<std::uint8_t> usageParameters(const Object& pin)
    {
        const auto fields =
            joined({derTlv(0x40, {pin.transportAuthId}), derTlv(0x80, {pin.maxLength}), derTlv(0x81, {pin.minLength})});
        return derTlv(0x70, wrapped({0xBF, 0x80, pin.orf}, wrapped({0x7F, 0x41}, fields)));
    }

    APDUResponse getData(const APDUCommand& cmd)
    {
        if (cmd.p1 != 0x3F || cmd.p2 != 0xFF)
            return status(0x6A86);
        // 4D 08 70 06 BF <80 + class> <orf> 02 62 80        control parameters
        // 4D 09 70 07 BF <80 + class> <orf> 03 7F 41 80     usage parameters of a PIN
        const auto& q = cmd.data;
        const bool control = q.size() == 10 && q[0] == 0x4D && q[1] == 0x08 && q[2] == 0x70 && q[3] == 0x06 &&
                             q[4] == 0xBF && q[7] == 0x02 && q[8] == 0x62 && q[9] == 0x80;
        const bool usage = q.size() == 11 && q[0] == 0x4D && q[1] == 0x09 && q[2] == 0x70 && q[3] == 0x07 &&
                           q[4] == 0xBF && q[7] == 0x03 && q[8] == 0x7F && q[9] == 0x41 && q[10] == 0x80;
        if (!control && !usage)
            return status(0x6A80);
        if (q[5] != 0x80) // every object of this card is of class 00
            return status(0x6A88);

        const std::uint16_t df = currentDf();
        const auto in = objects.find(df);
        if (in == objects.end())
            return status(0x6A88);
        const auto at = in->second.find(q[6]);
        if (at == in->second.end())
            return status(0x6A88);
        const Object& o = at->second;

        if (o.kind == Kind::Unreadable || o.closed || (o.opensWith && !satisfied(*o.opensWith, df)))
            return status(0x6982);
        // PINs and keys carry the condition for reading at the fourth place of their rule.
        if ((o.kind == Kind::Pin || o.kind == Kind::Key) && !satisfied(conditionAt(o.acl, 3), df))
            return status(0x6982);

        if (control)
            return APDUResponse{controlParameters(o), 0x90, 0x00};
        if (o.kind != Kind::Pin)
            return status(0x6A88);
        return APDUResponse{usageParameters(o), 0x90, 0x00};
    }

    // -----------------------------------------------------------------------
    // VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER.
    // -----------------------------------------------------------------------

    APDUResponse verify(const APDUCommand& cmd)
    {
        if (cmd.p1 != 0x00)
            return status(0x6A86);
        const auto found = pinFor(cmd.p2);
        if (!found)
            return status(0x6A88);
        Object& pin = *found->object;
        if (!isActive(pin))
            return status(kObjectNotActive);
        if (!satisfied(conditionAt(pin.acl, 0), found->df))
            return status(0x6982);

        const std::uint8_t granted = pin.transportAuthId != 0x00 ? pin.transportAuthId : pin.authId;
        const std::uint16_t here = currentDf();
        if (isBlocked(pin))
            return status(0x6983);
        if (cmd.data.empty()) {
            // The question "how many tries are left": no try is spent. Asked
            // while the PIN stands granted, it spends a use of a PIN that
            // counts them -- inferred from a control on the card, not
            // measured per ask; the conservative reading.
            if (holdsIdentifier(granted, here, true)) {
                if (pin.usesLeft.has_value() && *pin.usesLeft > 0) {
                    --*pin.usesLeft;
                    statusAsks.spent.push_back(cmd.p2);
                }
                return status(0x9000);
            }
            return status(static_cast<std::uint16_t>(0x63C0 | (pin.retriesLeft.value_or(0) & 0x0F)));
        }
        if (cmd.data != pin.value)
            return failedPresentation(*found);

        pin.retriesLeft = pin.retriesMax;
        if (pin.usesLeft.has_value())
            --*pin.usesLeft;
        acquired.insert({here, granted});
        granters[{here, granted}] = {found->df, pin.orf};
        return status(0x9000);
    }

    APDUResponse changeReferenceData(const APDUCommand& cmd)
    {
        const auto found = pinFor(cmd.p2);
        if (!found)
            return status(0x6A88);
        Object& pin = *found->object;
        if (!isActive(pin))
            return status(kObjectNotActive);
        if (cmd.p1 != 0x00 && cmd.p1 != 0x01)
            return status(0x6A86);
        if (cmd.data.empty())
            return status(0x6700);

        // The right to change is asked for in both forms.
        if (!satisfied(conditionAt(pin.acl, 1), found->df))
            return status(0x6982);
        if (isBlocked(pin))
            return status(0x6983);

        std::vector<std::uint8_t> next = cmd.data;
        if (cmd.p1 == 0x00) {
            // Old value then new value: the old one is a presentation of the PIN.
            if (!satisfied(conditionAt(pin.acl, 0), found->df))
                return status(0x6982);
            const auto oldLength = static_cast<std::ptrdiff_t>(pin.value.size());
            if (cmd.data.size() <= pin.value.size() ||
                !std::equal(pin.value.begin(), pin.value.end(), cmd.data.begin()))
                return failedPresentation(*found);
            next.assign(cmd.data.begin() + oldLength, cmd.data.end());
        }
        if (!lengthFits(pin, next.size()))
            return status(kValueLengthRefused);

        pin.value = std::move(next);
        pin.transportAuthId = 0x00; // a changed PIN is no longer in transport mode
        forgetGrantsOf(found->df, pin.orf);
        if (cmd.p1 == 0x00)
            pin.retriesLeft = pin.retriesMax;
        return status(0x9000);
    }

    APDUResponse resetRetryCounter(const APDUCommand& cmd)
    {
        const auto found = pinFor(cmd.p2);
        if (!found)
            return status(0x6A88);
        Object& pin = *found->object;
        if (!isActive(pin))
            return status(kObjectNotActive);
        // 02: the new value in the data. 03: no data. A resetting code in the data (00, 01) is not understood.
        if (cmd.p1 != 0x02 && cmd.p1 != 0x03)
            return status(0x6A86);
        if ((cmd.p1 == 0x02) == cmd.data.empty())
            return status(0x6700);

        if (!satisfied(conditionAt(pin.acl, 2), found->df))
            return status(0x6982);
        if (cmd.p1 == 0x02 && !satisfied(conditionAt(pin.acl, 1), found->df))
            return status(kChangeRightMissing);
        if (pin.unblocksLeft == 0) // no count at all does not limit: measured on the user PIN, which carries none
            return status(kNoUnblockLeft);
        if (cmd.p1 == 0x02 && !lengthFits(pin, cmd.data.size()))
            return status(kValueLengthRefused);

        if (cmd.p1 == 0x02)
            pin.value = cmd.data;
        // Measured: a reset of a PIN whose tries are all left spends no
        // unblock, and one that gives tries back spends one.
        const bool givesTriesBack = pin.retriesLeft != pin.retriesMax;
        pin.retriesLeft = pin.retriesMax;
        if (givesTriesBack && pin.unblocksLeft.has_value())
            --*pin.unblocksLeft;
        return status(0x9000); // a PIN in transport mode stays in it
    }

    // -----------------------------------------------------------------------
    // INS 44.
    // -----------------------------------------------------------------------

    APDUResponse activate(const APDUCommand& cmd)
    {
        // Class 00 is the command for files: accepted, and no object changes.
        if (cmd.cla == 0x00)
            return status(0x9000);
        if (cmd.cla != 0x80)
            return status(0x6E00);
        if (cmd.p1 != 0x00 || cmd.p2 != 0x07)
            return status(0x6A86);
        if (cmd.data.size() != 2)
            return status(0x6700);

        const std::uint16_t df = currentDf();
        const auto in = objects.find(df);
        if (cmd.data[0] != 0x00 || in == objects.end())
            return status(0x6A82);
        const auto at = in->second.find(cmd.data[1]);
        if (at == in->second.end() || at->second.kind != Kind::Key)
            return status(0x6A82);
        Object& key = at->second;

        if (key.lifeCycle == 0x03) {
            // Still being initialised: activated without asking for any right.
            touchedInitializingObject = true;
            key.lifeCycle = 0x05;
            return status(0x9000);
        }
        if (key.lifeCycle != 0x04)
            return status(kObjectNotDeactivated);
        if (!satisfied(conditionAt(key.acl, 11), df))
            return status(0x6982);
        key.lifeCycle = 0x05;
        return status(0x9000);
    }

    /// Which PIN (its DF, its identifier byte) granted an entry of `acquired`; an entry a test put there has none.
    /// Emptied with `acquired`, and an entry goes when its grant does. When two PINs grant the same entry the
    /// later one is its granter: a failed presentation of that one takes the entry away although the earlier PIN
    /// had granted it too -- the refusing side.
    std::map<std::pair<std::uint16_t, std::uint8_t>, std::pair<std::uint16_t, std::uint8_t>> granters;
    std::optional<bool> aidAnswerToRestore;
    std::map<std::uint8_t, std::uint16_t> refusals;
    std::optional<std::uint8_t> dropAfterIns;
    bool dropNext = false;
};

// ---------------------------------------------------------------------------
// The measured card.
// ---------------------------------------------------------------------------

/// One authentication object directory record: the builder for every such
/// record written from now on. It carries what @ref pinRecord leaves out: the
/// object that protects the PIN (@p protectedBy, none when empty), the
/// lengths (shortest, stored, longest) and the character a value is filled
/// with (@p padChar, none when empty).
inline std::vector<std::uint8_t>
pinRecordWithProtector(const std::string& label, std::uint8_t id, std::uint8_t reference, std::uint8_t flags,
                       const std::vector<std::uint8_t>& path, const std::vector<std::uint8_t>& protectedBy,
                       std::array<std::uint8_t, 3> lengths, std::optional<std::uint8_t> padChar = std::nullopt)
{
    return derTlv(
        0x30,
        joined({derTlv(0x30, joined({derTlv(0x0C, std::vector<std::uint8_t>(label.begin(), label.end())),
                                     protectedBy.empty() ? std::vector<std::uint8_t>{} : derTlv(0x04, protectedBy)})),
                derTlv(0x30, derTlv(0x04, {id})),
                derTlv(0xA1, derTlv(0x30, joined({{0x03, 0x02, 0x00, flags},
                                                  {0x0A, 0x01, 0x01},
                                                  {0x02, 0x01, lengths[0]},
                                                  {0x02, 0x01, lengths[1]},
                                                  {0x02, 0x01, lengths[2]},
                                                  {0x80, 0x01, reference},
                                                  padChar ? std::vector<std::uint8_t>{0x04, 0x01, *padChar}
                                                          : std::vector<std::uint8_t>{},
                                                  derTlv(0x30, derTlv(0x04, path))})))}));
}

/// A card in the state one card of the second applet suite was read in: the
/// objects, rules, counters and life cycles as read, the secrets made up.
///
/// Root: the user PIN (reference 86) and the unblocking code (93), a spare
/// unblocking code still being initialised, the card access number and five
/// more objects the card never shows, and two authentication states about
/// the contactless set-up. Signature DF 0DF5: the signature PIN (92) in
/// transport mode, its deactivated key (46), a spare PIN and a spare key
/// still being initialised, an attestation key, and four authentication
/// states. Application DF 5015: the authentication key (47), which carries
/// no life cycle, and an attestation key.
///
/// The profile names four PINs and two keys and carries the label of a card
/// that names no family.
///
/// Not read from that card, and chosen here: the lengths the directory gives
/// the card access number and the unblocking code, the two keys' directory
/// identifiers and usage, and the length limits and transport identifier of
/// the two spare PINs, whose usage part was never asked for. The spare PINs
/// carry no reference: the directory does not name them.
inline ScriptedSdoCard measuredShapeBCard()
{
    using Kind = ScriptedSdoCard::Kind;
    using Object = ScriptedSdoCard::Object;
    using Bytes = std::vector<std::uint8_t>;
    constexpr std::uint16_t mf = ScriptedSdoCard::kMf;
    constexpr std::uint16_t applicationDf = 0x5015;
    constexpr std::uint16_t signatureDf = 0x0DF5;
    constexpr std::uint16_t odf = 0x5031, tokenInfo = 0x5032, aodf = 0x4408, prKdf = 0x4400;

    const auto secret = [](std::string_view text) { return Bytes(text.begin(), text.end()); };
    const auto pin = [](std::uint8_t orf, std::uint8_t authId, Bytes acl, int tries) {
        Object o;
        o.kind = Kind::Pin;
        o.orf = orf;
        o.type = {0x10, 0x41};
        o.authId = authId;
        o.acl = std::move(acl);
        o.retriesMax = o.retriesLeft = tries;
        return o;
    };
    const auto key = [](std::uint8_t orf, std::uint8_t typeLow, Bytes acl, std::optional<std::uint8_t> lifeCycle,
                        std::uint8_t nonRepudiation) {
        Object o;
        o.kind = Kind::Key;
        o.orf = orf;
        o.type = {0x10, typeLow};
        o.acl = std::move(acl);
        o.lifeCycle = lifeCycle;
        o.nonRepudiation = nonRepudiation;
        return o;
    };
    const auto state = [](std::uint8_t orf, std::uint8_t defines, std::uint8_t operation,
                          std::initializer_list<std::uint8_t> references) {
        Object o;
        o.kind = Kind::AuthState;
        o.orf = orf;
        o.type = {0x10, 0x43};
        o.authId = defines;
        o.operation = operation;
        for (const auto reference : references)
            o.crts.push_back({0xA4, 0x08, 0x00, reference});
        o.acl = {0xFF, 0x00, 0xFF, 0x00, 0xFF};
        return o;
    };
    const auto unreadable = [](std::uint8_t orf) {
        Object o;
        o.orf = orf;
        return o;
    };
    constexpr std::uint8_t kOr = 0x0C, kNor = 0xF3;
    const Bytes attestationRule = {0xFF, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0x05, 0x05, 0x05, 0x05};

    ScriptedSdoCard card;
    card.dfs = {mf, applicationDf, signatureDf};
    card.applicationDf = applicationDf;
    card.parentOf = {{applicationDf, mf},        {signatureDf, mf},     {odf, applicationDf},
                     {tokenInfo, applicationDf}, {aodf, applicationDf}, {prKdf, applicationDf}};

    // --- root ---------------------------------------------------------------
    auto& root = card.objects[mf];
    {
        Object user = pin(0x06, 0x06, {0x00, 0x13, 0x13, 0x00, 0x0C}, 3);
        user.reference = 0x86;
        user.value = secret(kUserPin);
        user.minLength = user.maxLength = 6;
        root[0x06] = user;

        Object puk = pin(0x13, 0x03, {0x00, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x05}, 5);
        puk.reference = 0x93;
        puk.value = secret(kPuk);
        puk.unblocksLeft = 5;
        puk.usesMax = puk.usesLeft = 30;
        puk.minLength = puk.maxLength = 10;
        root[0x13] = puk;

        Object sparePuk = pin(0x14, 0x03, {0x00, 0xFF, 0xFF, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05}, 5);
        sparePuk.lifeCycle = 0x03;
        sparePuk.unblocksLeft = 5;
        sparePuk.usesMax = sparePuk.usesLeft = 20;
        sparePuk.minLength = sparePuk.maxLength = 10;
        root[0x14] = sparePuk;
    }
    // Never shown: the two passwords of the contactless set-up (01, and the card access number 02) and four more.
    for (const std::uint8_t orf : {0x01, 0x02, 0x05, 0x21, 0x22, 0x26})
        root[orf] = unreadable(orf);
    root[0x10] = state(0x10, 0x10, kOr, {0x01, 0x02});
    root[0x2D] = state(0x2D, 0x27, kNor, {0x01, 0x02});

    // --- signature DF -------------------------------------------------------
    auto& signature = card.objects[signatureDf];
    {
        Object sign = pin(0x12, 0x22, {0x00, 0x2C, 0x29, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05}, 3);
        sign.reference = 0x92;
        sign.transportAuthId = 0x2C;
        sign.value = secret(kTransportValue);
        sign.lifeCycle = 0x05;
        sign.unblocksLeft = 20;
        sign.minLength = sign.maxLength = 6;
        signature[0x12] = sign;

        Object spare = pin(0x19, 0x43, {0x00, 0x2A, 0x28, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05}, 3);
        spare.lifeCycle = 0x03;
        spare.unblocksLeft = 20;
        spare.minLength = spare.maxLength = 6;
        signature[0x19] = spare;
    }
    signature[0x46] =
        key(0x46, 0x5B, {0xFF, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0x0C, 0x05, 0x22, 0xFF, 0xFF, 0x22}, 0x04, 0x01);
    signature[0x4A] =
        key(0x4A, 0x5B, {0xFF, 0xFF, 0xFF, 0x00, 0x0C, 0x05, 0x0C, 0x05, 0x43, 0xFF, 0xFF, 0x43}, 0x03, 0x01);
    signature[0x44] = key(0x44, 0x59, attestationRule, std::nullopt, 0x00);
    signature[0x01] = state(0x01, 0x2C, kOr, {0x22});
    signature[0x02] = state(0x02, 0x2A, kOr, {0x43});
    signature[0x29] = state(0x29, 0x29, kOr, {0x22, 0x03, 0x2C});
    signature[0x28] = state(0x28, 0x28, kOr, {0x43, 0x03, 0x2A});

    // --- application DF -----------------------------------------------------
    auto& application = card.objects[applicationDf];
    application[0x47] =
        key(0x47, 0x5B, {0xFF, 0xFF, 0x06, 0x00, 0x0C, 0x05, 0x0C, 0x05, 0x06, 0x06, 0xFF, 0x15}, std::nullopt, 0x00);
    application[0x45] = key(0x45, 0x59, attestationRule, std::nullopt, 0x00);

    // --- profile ------------------------------------------------------------
    // pinFlags, first byte: 80 case-sensitive, 40 local, 20 change-disabled, 10 unblock-disabled, 08 initialized,
    // 01 soPin.
    const Bytes inRoot = {0x3F, 0x00};
    const Bytes inSignatureDf = {0x3F, 0x00, 0x0D, 0xF5};
    card.files[odf] = joined({{0xA0, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x00}, odfPointingAtAodf()});
    card.files[tokenInfo] = tokenInfoWithLabel("PKCS15 eID");
    card.files[aodf] =
        joined({pinRecordWithProtector("PACE CAN", 0x02, 0x02, 0xB8, inRoot, {}, {6, 6, 6}),
                pinRecordWithProtector("User PIN", 0x06, 0x86, 0x08, inRoot, {0x03}, {6, 6, 10}),
                pinRecordWithProtector("Signature PIN", 0x22, 0x92, 0x48, inSignatureDf, {0x03}, {6, 6, 10}),
                pinRecordWithProtector("Global PUK", 0x03, 0x93, 0x99, inRoot, {}, {10, 10, 10})});
    card.files[prKdf] =
        joined({ecPrivateKeyRecordWithUsage(0x46, 0x46, {0x22}, signatureDf, true, kKeyUsageNonRepudiationOnly),
                ecPrivateKeyRecordWithUsage(0x47, 0x47, {0x06}, applicationDf, false, kKeyUsageSign)});
    return card;
}

} // namespace LibreSCRS::TestSupport
