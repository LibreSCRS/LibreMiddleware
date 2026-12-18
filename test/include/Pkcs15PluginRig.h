// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief The harness the pkcs15-plugin tests drive the plugin through: a
///        detached card session whose connection hands every command to a
///        scripted card, with a channel to the PKCS#15 application already
///        installed.
///
/// The plugin is the real shared object, loaded through the registry, and the
/// parser path is the real one. No hardware, no PC/SC.
///
/// Also here: the same session put under secure messaging, and what a test
/// asserts about the commands the card saw.

#pragma once

#include "../fixtures/appletsuitegen1_aodf_20260718.h"
#include "../fixtures/appletsuitegen1_docp_20260721.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Auth/PaceSecretKind.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/SmProtocolRequest.h>
#include <LibreSCRS/SmartCard/TransportError.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/SmartCard/detail/ChannelInjection.h>
#include <session_access.h>
#include <LibreSCRS_internal/SecureChannel/ISecureChannel.h>
#include <LibreSCRS_internal/SecureChannel/PlainChannel.h>
#include <LibreSCRS_internal/SecureChannel/SessionKeys.h>

#include "ScriptedPkcs15Card.h"

#include <apdu.h>
#include <pcsc_connection.h>

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace LibreSCRS::TestSupport {

// ---------------------------------------------------------------------------
// Scripted PKCS#15 card (the transmit-funnel test double).
// ---------------------------------------------------------------------------

/// The shared scripted card with the 0DF5 DF on its path, the retry-counter
/// probe answered, and CHANGE REFERENCE DATA and the DOCP GET DATA scripted.
struct LifecycleCard : ScriptedPkcs15Card
{
    LifecycleCard()
    {
        selectableDfs = {0x3F00, 0x0DF5};
        answersRetryProbe = true;
    }

    /// GET DATA (ODD) DOCP answers: ORF (pinReference & 0x1F) → the raw
    /// DOCP TLV payload, returned with SW 9000. ORFs absent here answer
    /// 6A88 (readCounters sees a non-success SW and returns all-absent).
    std::map<std::uint8_t, std::vector<std::uint8_t>> docpByOrf;
    /// CHANGE REFERENCE DATA (INS 0x24) acceptance: the ONE P1 this double
    /// accepts (returns SW 9000 for); absent (the default) or any other P1
    /// answers 6A86 — the same "independently models acceptance, rejects
    /// wrong P1" anti-tautology technique as the scripted doubles of the
    /// card-verb tests, applied at the plugin-funnel level.
    std::optional<std::uint8_t> acceptedChangeRefP1;

protected:
    std::optional<APDUResponse> answer(const APDUCommand& cmd) override
    {
        if (cmd.ins == 0x24) { // CHANGE REFERENCE DATA
            if (!acceptedChangeRefP1.has_value() || cmd.p1 != *acceptedChangeRefP1)
                return APDUResponse{{}, 0x6A, 0x86};
            return APDUResponse{{}, 0x90, 0x00};
        }

        if (cmd.ins == 0xCB && cmd.p1 == 0x3F && cmd.p2 == 0xFF) { // GET DATA (ODD) — DOCP
            // Wire shape (apdu.cpp getDataDocp): data = 4D 08 70 06 BF 80 <orf> 02 62 80.
            if (cmd.data.size() < 7)
                return APDUResponse{{}, 0x6A, 0x88};
            const auto orf = cmd.data[6];
            const auto it = docpByOrf.find(orf);
            if (it == docpByOrf.end())
                return APDUResponse{{}, 0x6A, 0x88};
            return APDUResponse{it->second, 0x90, 0x00};
        }

        return std::nullopt;
    }
};

// ---------------------------------------------------------------------------
// Fixture files.
// ---------------------------------------------------------------------------

// EF.TokenInfo carrying BOTH optional identification fields, in PKCS#15
// order: SEQUENCE { INTEGER 0, OCTET STRING serial,
// UTF8String manufacturerID, [0] IMPLICIT label }. Needed because the
// plugin's family markers are matched per FIELD — a fixture that can only
// set the label cannot tell the two dimensions apart.
// Callers keep both strings short: the single-byte DER length form below
// caps the SEQUENCE at 127 content bytes.
inline std::vector<std::uint8_t> tokenInfoWithManufacturerAndLabel(const std::string& manufacturer,
                                                                   const std::string& label)
{
    std::vector<std::uint8_t> inner = {0x02, 0x01, 0x00, 0x04, 0x02, 0x30, 0x31};
    inner.push_back(0x0C); // UTF8String manufacturerID
    inner.push_back(static_cast<std::uint8_t>(manufacturer.size()));
    inner.insert(inner.end(), manufacturer.begin(), manufacturer.end());
    inner.push_back(0x80); // [0] IMPLICIT label
    inner.push_back(static_cast<std::uint8_t>(label.size()));
    inner.insert(inner.end(), label.begin(), label.end());
    EXPECT_LE(inner.size(), 127u) << "fixture exceeds the single-byte DER length form";
    std::vector<std::uint8_t> out = {0x30, static_cast<std::uint8_t>(inner.size())};
    out.insert(out.end(), inner.begin(), inner.end());
    return out;
}

// The hardware-captured EF.TokenInfo manufacturerID that resolves the
// issuer-tool key-activation family (contact capture 2026-05-10). Kept as
// one constant so the "matched" and "must not match" fixtures built from it
// cannot drift apart.
inline constexpr std::string_view kIssuerToolManufacturerId = "A.E.T. Europe B.V.";

// Stand-in for that card's EF.TokenInfo label. On the real card the label
// is the cardholder's name followed by a national identifier; it is
// replaced here by an obviously synthetic string, and the point of the
// tests that use it is that NO code path ever looks at this field for
// family resolution.
inline constexpr std::string_view kSyntheticHolderLabel = "Synthetic Holder 000000000";

// Synthetic AODF: ONE SIGN PIN ("Sign PIN", ref 0x92) local + in the
// signature DF (path 3F00/0DF5, matching kAppletSuiteGen1SignatureDf), with
// pinFlags 0x40 (local bit set, initialized bit CLEAR) — a transport-state
// credential, unlike the hardware-captured AppletSuiteGen1 fixture's
// Signature PIN (pinFlags 0x48: local + initialized, i.e. already
// personalized). Paired with the "SSCDv1 PACE MD" token label this
// resolves FamilyId::AppletSuiteGen1 (supportsTransportPin=true), so
// derivePinStatus classifies kind=SignPin, state=Transport,
// activatable=true — the plugin-level activateTransportPin "success" path.
inline std::vector<std::uint8_t> transportSignPinAodf()
{
    return {0x30, 0x30,                                      // SEQUENCE (48)
            0x30, 0x0A, 0x0C, 0x08, 0x53, 0x69, 0x67, 0x6E,  //   CommonObjectAttributes
            0x20, 0x50, 0x49, 0x4E,                          //     UTF8String "Sign PIN"
            0x30, 0x03, 0x04, 0x01, 0x92,                    //   CommonAuthObjectAttributes: id 92
            0xA1, 0x1D, 0x30, 0x1B,                          //   [1] { PinAttributes
            0x03, 0x02, 0x00, 0x40,                          //     pinFlags 0x40 (local, NOT initialized)
            0x0A, 0x01, 0x01,                                //     pinType ascii
            0x02, 0x01, 0x04,                                //     minLength 4
            0x02, 0x01, 0x04,                                //     storedLength 4
            0x02, 0x01, 0x08,                                //     maxLength 8
            0x80, 0x01, 0x92,                                //     pinReference 0x92
            0x30, 0x06, 0x04, 0x04, 0x3F, 0x00, 0x0D, 0xF5}; //     path 3F00/0DF5 }
}

// ---------------------------------------------------------------------------
// Harness.
// ---------------------------------------------------------------------------

/// A detached session and the scripted card its connection answers from.
template <class Card>
struct FakeCardRig
{
    std::shared_ptr<LibreSCRS::SmartCard::CardSession> session;
    std::shared_ptr<Card> card;
};

/// A rig over a @p Card serving @p files and answering the retry-counter
/// probe from @p probeTries.
///
/// @param prepare  Called with the card and the session's connection before
///                 the card starts receiving commands: for a card that needs
///                 the connection itself, or a seam of it armed.
template <class Card>
FakeCardRig<Card> makeRig(const std::string& readerName, std::map<std::uint16_t, std::vector<std::uint8_t>> files,
                          std::map<std::uint8_t, int> probeTries = {},
                          const std::function<void(const std::shared_ptr<Card>&,
                                                   LibreSCRS::SmartCard::Internal::PCSCConnection&)>& prepare = {})
{
    using LibreSCRS::SmartCard::Internal::APDUCommand;

    FakeCardRig<Card> rig;
    rig.session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession(readerName);
    rig.card = std::make_shared<Card>();
    rig.card->files = std::move(files);
    rig.card->probeTries = std::move(probeTries);

    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    if (prepare)
        prepare(rig.card, conn);
    conn.setTransmitFilter([card = rig.card](const APDUCommand& cmd) { return (*card)(cmd); });

    // Pre-install a PlainChannel bound to the PKCS#15 AID so the plugin's
    // activateChannelFor takes the injected-channel fast path (the
    // detached session cannot run a real SELECT-based activation).
    LibreSCRS::SmartCard::detail::ChannelInjector::installForTesting(
        *rig.session, std::make_unique<LibreSCRS::SecureChannel::PlainChannel>(conn, pkcs15Aid()));
    return rig;
}

// AppletSuiteGen1 scripted card: hardware-scanned AODF (kAppletSuiteGen1Aodf20260718) behind
// the hardware-captured EF.TokenInfo label "SSCDv1 PACE MD" (contact scan
// 2026-07-20, production readProfile path) — resolveFamilyId classifies it
// FamilyId::AppletSuiteGen1, opening the probe gate (probeSafe family
// row), so the probe script (User PIN 3, Signature PIN 3, PUK 5) supplies
// the counters. The CAN reference is deliberately absent from the script (a
// non-VERIFY-able object — the real card answers 6A88).
inline FakeCardRig<LifecycleCard> makeAppletSuiteGen1Rig(const std::string& readerName,
                                                         const std::string& tokenLabel = "SSCDv1 PACE MD")
{
    const auto& aodf = LibreSCRS::test::fixtures::kAppletSuiteGen1Aodf20260718;
    return makeRig<LifecycleCard>(
        readerName,
        {{0x5031, odfPointingAtAodf()}, {0x5032, tokenInfoWithLabel(tokenLabel)}, {0x4408, {aodf.begin(), aodf.end()}}},
        {{0x86, 3}, {0x92, 3}, {0x93, 5}});
}

// Same AppletSuiteGen1 rig, PLUS a scripted DOCP answer for the PUK (ORF 0x13, ref
// 0x93 & 0x1F) and the User PIN (ORF 0x06, ref 0x86 & 0x1F): readCounters
// now resolves retriesLeft (and, for the PUK, uses/unblocks) from the DOCP
// itself, so the empty-VERIFY fallback probe never reaches those two
// references. The Signature PIN (ORF 0x12) and CAN (ORF 0x02) have no
// DOCP entry and keep going through the empty-VERIFY probe, same as the
// plain AppletSuiteGen1 rig. Kept separate from makeAppletSuiteGen1Rig so the other
// AppletSuiteGen1 tests (which assert the empty-VERIFY probe reaches 0x86/0x93)
// are unaffected.
inline FakeCardRig<LifecycleCard> makeAppletSuiteGen1RigWithDocp(const std::string& readerName,
                                                                 const std::string& tokenLabel = "SSCDv1 PACE MD")
{
    auto rig = makeAppletSuiteGen1Rig(readerName, tokenLabel);
    const auto& pukDocp = LibreSCRS::test::fixtures::kAppletSuiteGen1PukDocp;
    const auto& userPinDocp = LibreSCRS::test::fixtures::kAppletSuiteGen1UserPinDocp;
    rig.card->docpByOrf = {{0x13, {pukDocp.begin(), pukDocp.end()}}, {0x06, {userPinDocp.begin(), userPinDocp.end()}}};
    return rig;
}

// Unseen generic PKCS#15 card: one plain PIN, no family row. The probe
// script would answer tries=3 — the gate must prevent it from ever being
// asked.
inline FakeCardRig<LifecycleCard> makeUnknownRig(const std::string& readerName,
                                                 const std::string& tokenLabel = "PKI Token")
{
    return makeRig<LifecycleCard>(
        readerName, {{0x5031, odfPointingAtAodf()}, {0x5032, tokenInfoWithLabel(tokenLabel)}, {0x4408, plainPinAodf()}},
        {{0x01, 3}});
}

// AppletSuiteGen1 card with a single transport-state Signature PIN
// (transportSignPinAodf): same hardware-captured token label as
// makeAppletSuiteGen1Rig (resolves FamilyId::AppletSuiteGen1,
// supportsTransportPin=true), but the AODF itself is synthetic — a
// not-yet-initialized SIGN PIN, unlike the real hardware capture's
// already-personalized one. Used only by activateTransportPin's success
// tests; no probe script needed (activation never reads counters).
inline FakeCardRig<LifecycleCard> makeAppletSuiteGen1TransportSignRig(const std::string& readerName,
                                                                      const std::string& tokenLabel = "SSCDv1 PACE MD")
{
    return makeRig<LifecycleCard>(
        readerName,
        {{0x5031, odfPointingAtAodf()}, {0x5032, tokenInfoWithLabel(tokenLabel)}, {0x4408, transportSignPinAodf()}},
        {});
}

// Issuer-tool key-activation family rig: one plain PIN behind an
// EF.TokenInfo whose manufacturerID is the hardware capture and whose
// label is a synthetic holder string. The probe script WOULD answer
// tries=3 — that row's probeSafe is false, so nothing may ask.
inline FakeCardRig<LifecycleCard>
makeIssuerToolFamilyRig(const std::string& readerName,
                        const std::string& tokenLabel = std::string(kSyntheticHolderLabel))
{
    return makeRig<LifecycleCard>(
        readerName,
        {{0x5031, odfPointingAtAodf()},
         {0x5032, tokenInfoWithManufacturerAndLabel(std::string(kIssuerToolManufacturerId), tokenLabel)},
         {0x4408, plainPinAodf()}},
        {{0x01, 3}});
}

/// The pkcs15 plugin out of @p registry; null when the registry has none.
inline std::shared_ptr<LibreSCRS::Plugin::CardPlugin> loadPkcs15Plugin(LibreSCRS::Plugin::CardPluginService& registry)
{
    for (const auto& p : registry.plugins()) {
        if (p->pluginId() == "pkcs15")
            return p;
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// A session under secure messaging.
// ---------------------------------------------------------------------------

/// How many commands the secure-messaging channel double is handing to the
/// connection right now, on this thread: not zero exactly while the scripted
/// card answers a command that came through the double.
inline int& secureMessagingForwardDepth()
{
    thread_local int depth = 0;
    return depth;
}

/// Whether the command the scripted card is answering right now came through
/// the secure-messaging channel double. Asked from the connection's transmit
/// filter: a command that reached the card by any other way answers false.
inline bool arrivedUnderSecureMessaging()
{
    return secureMessagingForwardDepth() > 0;
}

/// A channel that hands every command to the connection as the plain channel
/// does, and reports that it carries secure messaging. Nothing is wrapped:
/// the scripted card sees the commands the plugin sent, and
/// @ref arrivedUnderSecureMessaging tells it they came this way.
class SecureMessagingChannelDouble final : public LibreSCRS::SecureChannel::ISecureChannel
{
public:
    SecureMessagingChannelDouble(LibreSCRS::SmartCard::IConnection& connection, LibreSCRS::SmartCard::AppletAid aid)
        : connection(connection), appletAid(std::move(aid))
    {}

    [[nodiscard]] const LibreSCRS::SmartCard::AppletAid& currentApplet() const noexcept override
    {
        return appletAid;
    }

    [[nodiscard]] LibreSCRS::SecureChannel::ChannelState state() const noexcept override
    {
        return channelState;
    }

    [[nodiscard]] std::expected<LibreSCRS::SmartCard::Internal::APDUResponse, LibreSCRS::SmartCard::TransportError>
    transmit(const LibreSCRS::SmartCard::Internal::APDUCommand& cmd, LibreSCRS::CancelToken token) override
    {
        using LibreSCRS::SmartCard::TransportError;
        if (channelState != LibreSCRS::SecureChannel::ChannelState::Open)
            return std::unexpected(
                TransportError{TransportError::Kind::ChannelUnusable, "the channel double is closed"});
        if (token.isCancellable() && token.isCancelled()) {
            return std::unexpected(
                TransportError{TransportError::Kind::Cancelled, "cancelled before the command was sent"});
        }
        struct Forwarding
        {
            Forwarding()
            {
                ++secureMessagingForwardDepth();
            }
            ~Forwarding()
            {
                --secureMessagingForwardDepth();
            }
        } forwarding;
        return connection.transmit(cmd);
    }

    void close() override
    {
        channelState = LibreSCRS::SecureChannel::ChannelState::Closed;
    }

    [[nodiscard]] bool carriesSm() const noexcept override
    {
        return true;
    }

protected:
    void setCurrentApplet(LibreSCRS::SmartCard::AppletAid aid) noexcept override
    {
        appletAid = std::move(aid);
    }

    void replaceKeys(LibreSCRS::SecureChannel::SessionKeys /*keys*/) noexcept override {}

private:
    LibreSCRS::SmartCard::IConnection& connection;
    LibreSCRS::SmartCard::AppletAid appletAid;
    LibreSCRS::SecureChannel::ChannelState channelState = LibreSCRS::SecureChannel::ChannelState::Open;
};

/// @p rig with its session under secure messaging, as @p plugin sees it: the
/// session holds an open channel to the PKCS#15 application that carries
/// secure messaging, recorded as set up from the card access number, and the
/// plugin has been given one. The value is made up; nothing checks it,
/// because the channel is already there.
template <class Card>
FakeCardRig<Card> underSecureMessaging(FakeCardRig<Card> rig, LibreSCRS::Plugin::CardPlugin& plugin)
{
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    LibreSCRS::SmartCard::detail::ChannelInjector::installForTesting(
        *rig.session, std::make_unique<SecureMessagingChannelDouble>(conn, pkcs15Aid()),
        LibreSCRS::SmartCard::SmProtocolRequest{
            LibreSCRS::SmartCard::PaceRequest{LibreSCRS::Auth::PaceSecretKind::Can}});
    plugin.setCredentials(*rig.session, "can", LibreSCRS::Secure::String{"000000"});
    return rig;
}

// ---------------------------------------------------------------------------
// What a test asserts about the commands the card saw.
// ---------------------------------------------------------------------------

/// SELECT, READ BINARY and GET DATA: what reading the card sends. VERIFY
/// without data is not among them.
inline bool isCardRead(const LibreSCRS::SmartCard::Internal::APDUCommand& cmd)
{
    return cmd.ins == 0xA4 || cmd.ins == 0xB0 || cmd.ins == 0xCB;
}

/// The commands of @p log from index @p mark on that are not reads, in the
/// order the card saw them.
inline std::vector<LibreSCRS::SmartCard::Internal::APDUCommand>
commandsOtherThanReads(const std::vector<LibreSCRS::SmartCard::Internal::APDUCommand>& log, std::size_t mark)
{
    std::vector<LibreSCRS::SmartCard::Internal::APDUCommand> out;
    for (std::size_t i = mark; i < log.size(); ++i) {
        if (!isCardRead(log[i]))
            out.push_back(log[i]);
    }
    return out;
}

/// No SELECT lies between the commands at @p from and @p to of @p log. The
/// two commands themselves are not looked at. Both are indices of commands
/// in @p log, @p from not after @p to: anything else fails the test, so an
/// index mixed up by the caller cannot pass as "no SELECT".
inline bool noSelectBetween(const std::vector<LibreSCRS::SmartCard::Internal::APDUCommand>& log, std::size_t from,
                            std::size_t to)
{
    EXPECT_LE(from, to) << "noSelectBetween: the range runs backwards";
    EXPECT_LT(to, log.size()) << "noSelectBetween: the range ends past the log";
    for (std::size_t i = from + 1; i < to && i < log.size(); ++i) {
        if (log[i].ins == 0xA4)
            return false;
    }
    return true;
}

} // namespace LibreSCRS::TestSupport
