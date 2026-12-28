// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// opensc-plugin channel lifecycle + probe-gate unit tests (no hardware).
//
// Compiles the plugin translation unit directly (OpenscPinLifecycleTests
// precedent) so the channel-run seam (runUnderChannel), the probe gates
// (driverPresent / efDirAdvertisesAppletSuiteGen2) and the activation-error
// vocabulary mappers can be driven without a card. Live-SM scenarios ride a
// detached CardSession with an injected FakeChannel: the session's
// CardSession::transmit funnel and the activateChannelWithSm live-protocol reuse
// path then route every APDU through the scripted double, which lets the
// tests pin the deferred-claim probe branches and the channel-run teardown
// rules (fatality by channel STATE, partial teardown preserving the
// sc_context, cancel semantics) end to end.

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <initializer_list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <LibreSCRS/Auth/CredentialProvider.h>
#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/SmartCard/detail/ChannelInjection.h>

#include <apdu.h>
#include <fake_channel.h>
#include <pcsc_connection.h>
#include <session_access.h>
#include <smartcard/read_length_policy.h>
#include <smartcard/session_connection.h>

#include <LibreSCRS_internal/Crypto/DigestInfo.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>
#include <LibreSCRS_internal/SecureChannel/PaceChannel.h>
#include <LibreSCRS_internal/SecureChannel/SessionKeys.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <OpenscScriptedSdoCard.h>
#include <SecondSuiteStateScenarios.h>
#include <chip_auth_card_oracle.h>
#include <ec_test_key.h>
#include <key_identity_helpers.h>
#include <opensc_sm_mode.h>
#include <rsa_test_key.h>
#include <signature_verify.h>

#include <libopensc/cardctl.h>
#include <libopensc/internal.h> // sc_pkcs1_encode

#include "opensc_reader_bridge.h"
#include "opensc_session.h"
#include "opensc_user_consent.h"
#include "primed_select_connection.h"

using LibreSCRS::CancelSource;
using LibreSCRS::CancelToken;
using LibreSCRS::OpenSc::ChannelRunReport;
using LibreSCRS::OpenSc::OpenSCSession;
using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::SecureChannel::ChannelActivationError;
using LibreSCRS::SecureChannel::ChannelState;
using LibreSCRS::SecureChannel::TestSupport::FakeChannel;
using LibreSCRS::SmartCard::AppletAid;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::PaceRequest;
using LibreSCRS::SmartCard::SmProtocolRequest;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::SmartCard::Internal::PCSCConnection;

// The plugin factory exported by the compiled-in translation unit.
extern "C" LibreSCRS::Plugin::CardPlugin* create_card_plugin() noexcept;
extern "C" void destroy_card_plugin(LibreSCRS::Plugin::CardPlugin*) noexcept;

namespace {

AppletAid pkcs15Aid()
{
    return AppletAid{0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35};
}

APDUResponse sw(std::uint8_t sw1, std::uint8_t sw2, std::vector<std::uint8_t> body = {})
{
    APDUResponse r;
    r.data = std::move(body);
    r.sw1 = sw1;
    r.sw2 = sw2;
    return r;
}

// The PIN the key rows of the cases below name.
PinId rowPin()
{
    return PinId{0x01, LibreSCRS::Plugin::PinScope::Df, {0x3F, 0x00, 0x50, 0x15}};
}

// The table row of a key a PIN protects: what a key operation is handed
// beside the key object. Like the row below, of a key that signs.
KeyData pinRow()
{
    KeyData row;
    row.protection = KeyProtection::Pin;
    row.pin = rowPin();
    row.canSign = true;
    return row;
}

// The row of a key the card names no PIN for.
KeyData noPinRow()
{
    KeyData row;
    row.protection = KeyProtection::None;
    row.canSign = true;
    return row;
}

// The row of a key whose PIN could not be told.
KeyData unknownRow()
{
    KeyData row;
    row.protection = KeyProtection::Unknown;
    return row;
}

LibreSCRS::Secure::String somePin()
{
    return LibreSCRS::Secure::String{std::string_view{"1234"}};
}

bool isSelectAid(const APDUCommand& cmd)
{
    return cmd.ins == 0xA4 && cmd.p1 == 0x04;
}

bool isSelectMf(const APDUCommand& cmd)
{
    return cmd.ins == 0xA4 && cmd.p1 == 0x00 && cmd.data == std::vector<std::uint8_t>{0x3F, 0x00};
}

bool isSelectEfDir(const APDUCommand& cmd)
{
    return cmd.ins == 0xA4 && cmd.p1 == 0x00 && cmd.data == std::vector<std::uint8_t>{0x2F, 0x00};
}

bool isEvenReadBinary(const APDUCommand& cmd)
{
    return cmd.ins == 0xB0;
}

std::uint16_t readBinaryOffset(const APDUCommand& cmd)
{
    return static_cast<std::uint16_t>((cmd.p1 << 8) | cmd.p2);
}

/// Detached CardSession + injected FakeChannel wired for live-SM scenarios:
/// carriesSm + Open (hasLiveSecureChannel() == true), cross-applet reuse on,
/// and PaceRequest{Can} recorded so activateChannelWithSm rides the live
/// protocol through the double instead of attempting a real PACE handshake.
struct LiveSmSession
{
    LiveSmSession(const std::string& readerName = "ChannelTestReader")
        : session(LibreSCRS::SmartCard::Testing::makeDetachedCardSession(readerName))
    {
        auto owned = std::make_unique<FakeChannel>(pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true,
                                                   /*crossAppletReuse=*/true);
        channel = owned.get();
        LibreSCRS::SmartCard::detail::ChannelInjector::installForTesting(
            *session, std::move(owned), SmProtocolRequest{PaceRequest{LibreSCRS::Auth::PaceSecretKind::Can}});
    }

    std::shared_ptr<CardSession> session;
    FakeChannel* channel = nullptr; // borrowed; owned by the session
};

struct PluginHandle
{
    PluginHandle() : plugin(create_card_plugin()) {}
    ~PluginHandle()
    {
        destroy_card_plugin(plugin);
    }
    PluginHandle(const PluginHandle&) = delete;
    PluginHandle& operator=(const PluginHandle&) = delete;

    LibreSCRS::Plugin::CardPlugin* plugin;
};

const std::vector<std::uint8_t> kTestAtr{0x3B, 0x00};

// ── Probe gates (seams) ────────────────────────────────────────────────────

TEST(OpenscProbeGates, DriverWalkFindsVendoredDriverAndMissesAbsentOne)
{
    sc_context_t* ctx = nullptr;
    ASSERT_EQ(sc_establish_context(&ctx, "librescrs-lifecycle-test"), 0);
    // Both applet-suite drivers are part of the pinned OpenSC tree: srbeid,
    // and srbeid2 for the second applet suite. A name no driver carries must
    // miss; a null context must miss.
    EXPECT_TRUE(LibreSCRS::OpenSc::driverPresent(ctx, "srbeid"));
    EXPECT_TRUE(LibreSCRS::OpenSc::driverPresent(ctx, "srbeid2"));
    EXPECT_FALSE(LibreSCRS::OpenSc::driverPresent(ctx, "no-such-driver"));
    EXPECT_FALSE(LibreSCRS::OpenSc::driverPresent(nullptr, "srbeid"));
    sc_release_context(ctx);
}

namespace {

// EF.DIR transmit double modelling the LM transport's real behaviour: SELECT
// MF / EF.DIR answer 9000; a READ returns up to `chunkSize` bytes; a FULL
// chunk with more data to follow answers 9000, the final (short) chunk
// answers 6282 (ISO 7816-4 end of file). A READ at or past end of file — one
// the gate must never issue — answers `pastEofSw1 pastEofSw2` (default 6B00;
// pass 6988 to model the SM-fatal card) and increments `pastEofReads` so a
// test can prove the walk stopped in time.
struct EfDirScript
{
    std::function<APDUResponse(const APDUCommand&)> transmit;
    std::shared_ptr<int> pastEofReads;
};

EfDirScript efDirScript(std::vector<std::uint8_t> content, std::size_t chunkSize, std::uint8_t pastEofSw1 = 0x6B,
                        std::uint8_t pastEofSw2 = 0x00)
{
    auto counter = std::make_shared<int>(0);
    auto fn = [content = std::move(content), chunkSize, pastEofSw1, pastEofSw2,
               counter](const APDUCommand& cmd) -> APDUResponse {
        if (isSelectMf(cmd) || isSelectEfDir(cmd))
            return sw(0x90, 0x00);
        if (!isEvenReadBinary(cmd))
            return sw(0x6A, 0x82);
        const std::size_t off = readBinaryOffset(cmd);
        if (off >= content.size()) {
            ++*counter;
            return sw(pastEofSw1, pastEofSw2); // a READ the gate should never make
        }
        const std::size_t n = std::min(chunkSize, content.size() - off);
        std::vector<std::uint8_t> body(content.begin() + static_cast<std::ptrdiff_t>(off),
                                       content.begin() + static_cast<std::ptrdiff_t>(off + n));
        const bool full = n == chunkSize && off + n < content.size();
        return full ? sw(0x90, 0x00, std::move(body)) : sw(0x62, 0x82, std::move(body));
    };
    return {std::move(fn), counter};
}

} // namespace

TEST(OpenscProbeGates, EfDirGateFindsAidPrefixInSingleChunk)
{
    auto script = efDirScript({0x61, 0x09, 0x4F, 0x07, 0xF3, 0x81, 0x00, 0x00, 0x02, 0x53, 0x45}, /*chunkSize=*/256);
    EXPECT_TRUE(LibreSCRS::OpenSc::efDirAdvertisesAppletSuiteGen2(script.transmit));
    EXPECT_EQ(*script.pastEofReads, 0);
}

TEST(OpenscProbeGates, EfDirGateConcatenatesFullChunksBeforeSearching)
{
    // A genuinely multi-read EF.DIR (> 256 bytes): the prefix straddles the
    // 256-byte boundary — F3 81 ends the first FULL (9000) chunk, 00 00 02
    // opens the final (6282) chunk. Only a search over the concatenated
    // content finds it, and the walk stops at the 6282 without a past-EOF READ.
    std::vector<std::uint8_t> efdir(254, 0x00);
    for (std::uint8_t b : {0xF3, 0x81, 0x00, 0x00, 0x02, 0x53})
        efdir.push_back(b);
    auto script = efDirScript(efdir, /*chunkSize=*/256);
    EXPECT_TRUE(LibreSCRS::OpenSc::efDirAdvertisesAppletSuiteGen2(script.transmit));
    EXPECT_EQ(*script.pastEofReads, 0);
}

TEST(OpenscProbeGates, EfDirGateNeverReadsPastEofEvenWhenPrefixAbsent)
{
    // The safety property: on the decline path (prefix absent) the gate must
    // NOT probe one offset past the last data-bearing read. Some cards answer
    // that read with an SM-fatal 6988 that tears down a foreign provider's
    // live tunnel. The card here would answer 6988 past EOF; the gate must
    // decline WITHOUT ever making that read.
    std::vector<std::uint8_t> efdir(151, 0x11); // one-pass file, no prefix
    auto script = efDirScript(efdir, /*chunkSize=*/256, /*pastEofSw1=*/0x69, /*pastEofSw2=*/0x88);
    EXPECT_FALSE(LibreSCRS::OpenSc::efDirAdvertisesAppletSuiteGen2(script.transmit));
    EXPECT_EQ(*script.pastEofReads, 0) << "gate issued a READ at end-of-file — would kill a live SM tunnel";
}

TEST(OpenscProbeGates, EfDirGateDeclinesWhenPrefixAbsent)
{
    auto script = efDirScript({0x61, 0x09, 0x4F, 0x07, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00}, /*chunkSize=*/256);
    EXPECT_FALSE(LibreSCRS::OpenSc::efDirAdvertisesAppletSuiteGen2(script.transmit));
    EXPECT_EQ(*script.pastEofReads, 0);
}

TEST(OpenscProbeGates, EfDirGateDeclinesWhenUnreadable)
{
    // SELECT MF fails.
    auto mfFails = [](const APDUCommand&) { return sw(0x6A, 0x82); };
    EXPECT_FALSE(LibreSCRS::OpenSc::efDirAdvertisesAppletSuiteGen2(mfFails));

    // EF.DIR absent.
    auto dirFails = [](const APDUCommand& cmd) -> APDUResponse {
        if (isSelectMf(cmd))
            return sw(0x90, 0x00);
        return sw(0x6A, 0x82);
    };
    EXPECT_FALSE(LibreSCRS::OpenSc::efDirAdvertisesAppletSuiteGen2(dirFails));

    // EF.DIR selected but READ BINARY rejected.
    auto readFails = [](const APDUCommand& cmd) -> APDUResponse {
        if (isSelectMf(cmd) || isSelectEfDir(cmd))
            return sw(0x90, 0x00);
        return sw(0x69, 0x82);
    };
    EXPECT_FALSE(LibreSCRS::OpenSc::efDirAdvertisesAppletSuiteGen2(readFails));
}

TEST(OpenscProbeGates, EfDirGateUsesSelectWithoutLeOnly)
{
    // Every SELECT in the walk must be P2=0C with NO Le: SELECT-with-FCI
    // carrying DO97 Le!=00 is the measured killer of a live SM channel.
    bool sawLeOnSelect = false;
    const auto script = efDirScript({0xF3, 0x81, 0x00, 0x00, 0x02}, /*chunkSize=*/256);
    auto transmit = [&](const APDUCommand& cmd) -> APDUResponse {
        if (cmd.ins == 0xA4 && (cmd.hasLe || cmd.p2 != 0x0C))
            sawLeOnSelect = true;
        return script.transmit(cmd);
    };
    EXPECT_TRUE(LibreSCRS::OpenSc::efDirAdvertisesAppletSuiteGen2(transmit));
    EXPECT_FALSE(sawLeOnSelect);
}

// ── Probe branches under a live SM channel ─────────────────────────────────

TEST(OpenscProbeLiveSm, SelectSuccessClaimsDeferredWithoutBinding)
{
    PluginHandle h;
    LiveSmSession live;

    // Wrapped SELECT of the PKCS#15 AID answers 9000: claim with the bind
    // DEFERRED. Exactly ONE wrapped APDU may reach the channel — a bind
    // would emit dozens (driver match + PKCS#15 parse) through it.
    live.channel->transmitHandler = [](const APDUCommand& cmd) -> APDUResponse {
        EXPECT_TRUE(isSelectAid(cmd));
        EXPECT_FALSE(cmd.hasLe);
        EXPECT_EQ(cmd.p2, 0x0C);
        return sw(0x90, 0x00);
    };
    EXPECT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session));
    EXPECT_EQ(live.channel->transmits(), 1);

    // The deferred claim announces the CAN requirement to the host.
    EXPECT_EQ(h.plugin->preReadAuth(*live.session), LibreSCRS::Auth::PreReadAuthMethod::Can);
}

// Under a live tunnel the probe neither takes a transaction of its own nor
// answers anything itself: its one selection goes through the tunnel, every
// time it is asked, and nothing reaches the connection raw.
TEST(OpenscProbeLiveSm, NothingIsAnsweredWithoutTheTunnel)
{
    PluginHandle h;
    LiveSmSession live;
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*live.session);
    std::size_t raw = 0;
    std::size_t released = 0;
    conn.setDetachedRawResponder(
        [&](std::span<const std::uint8_t>) -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
            ++raw;
            return sw(0x90, 0x00);
        });
    conn.setDetachedTransactionReleaseObserver([&] { ++released; });
    live.channel->transmitHandler = [](const APDUCommand&) -> APDUResponse { return sw(0x90, 0x00); };

    EXPECT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session));
    EXPECT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session));
    EXPECT_EQ(live.channel->transmits(), 2) << "a selection under the tunnel was answered without it";
    EXPECT_EQ(raw, 0U);
    EXPECT_EQ(released, 0U) << "the probe took a transaction under the tunnel";
}

TEST(OpenscProbeLiveSm, SecurityStatusNotSatisfiedRequiresBothDeferredGates)
{
    PluginHandle h;
    LiveSmSession live;

    // 6982 sends the probe to the deferred-claim gates. The srbeid2 driver
    // is in the pinned OpenSC tree, so the driver gate passes and the probe
    // goes on to EF.DIR; the scripted card answers 6982 to every follow-up,
    // the unreadable EF.DIR declines conservatively. No claim, no CAN
    // announcement.
    live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x69, 0x82); };
    EXPECT_FALSE(h.plugin->canHandleConnection(kTestAtr, *live.session));

    EXPECT_GT(live.channel->transmits(), 1); // the EF.DIR gate was reached
    EXPECT_EQ(h.plugin->preReadAuth(*live.session), LibreSCRS::Auth::PreReadAuthMethod::None);
}

TEST(OpenscProbeLiveSm, AnyOtherAnswerDeclines)
{
    PluginHandle h;
    LiveSmSession live;

    // Under a live SM the bind is forbidden in its entirety, so there is no
    // bind-probe fallback here: anything but 9000/6982 declines outright.
    live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x6A, 0x82); };
    EXPECT_FALSE(h.plugin->canHandleConnection(kTestAtr, *live.session));
    EXPECT_EQ(live.channel->transmits(), 1);
}

TEST(OpenscProbeLiveSm, ReprobeErasesPredecessorGenerationsOfSameReader)
{
    PluginHandle h;

    LiveSmSession first("SameReader");
    first.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *first.session));
    ASSERT_EQ(h.plugin->preReadAuth(*first.session), LibreSCRS::Auth::PreReadAuthMethod::Can);

    // A NEW session (fresh generation) on the same reader name: its probe
    // erases every predecessor entry of that reader, so the first session's
    // claim is gone while the new one stands.
    LiveSmSession second("SameReader");
    second.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *second.session));

    EXPECT_EQ(h.plugin->preReadAuth(*first.session), LibreSCRS::Auth::PreReadAuthMethod::None);
    EXPECT_EQ(h.plugin->preReadAuth(*second.session), LibreSCRS::Auth::PreReadAuthMethod::Can);
}

// ── runUnderChannel semantics (seam-driven) ────────────────────────────────

namespace {

/// Assembles an OpenSCSession the way the probe's deferred-claim branch
/// does: a lease on a real plugin context + bridge, requiresPace set, bind
/// deferred. The bridge is bound to the detached card session's connection
/// for the tests that drive runWithChannelPtr directly; runUnderChannel binds
/// the session it is given, so those tests pass @c session.
struct DeferredSessionFixture
{
    DeferredSessionFixture()
    {
        s = std::make_shared<OpenSCSession>();
        s->readerName = "ChannelTestReader";
        sc_context_t* ctx = owner.context();
        if (!ctx)
            std::abort();
        s->context = owner.lease();
        s->bridge = std::make_unique<LibreSCRS::OpenSc::Bridge::OpenScBridge>();
        s->bridge->data.conn = &conn;
        s->bridge->readerName = s->readerName;
        LibreSCRS::OpenSc::Bridge::initBridgeReader(ctx, *s->bridge, kTestAtr);
        s->requiresPace = true;
    }

    // Declared first so it outlives the session that leases it.
    LibreSCRS::OpenSc::PluginContext owner;
    std::shared_ptr<CardSession> session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("ChannelTestReader");
    PCSCConnection& conn = LibreSCRS::SmartCard::Internal::connectionOf(*session);
    std::shared_ptr<OpenSCSession> s;
};

/// The RAW branch of the same fixture: no PACE gate, so runUnderChannel takes
/// no ActiveChannelHolder and (before this gate existed) took nothing at all.
struct RawSessionFixture : DeferredSessionFixture
{
    RawSessionFixture()
    {
        s->requiresPace = false;
        s->bound = true; // bind already done; fn is reached directly
    }
};

} // namespace

TEST(OpenscChannelRun, ActivationFailureWithoutLiveChannelIsCredentialsRequired)
{
    // No live channel, no cached CAN, no provider: activation reports
    // CredentialsRequired and the session state is untouched.
    DeferredSessionFixture f;
    f.s->bound = true; // simulate an already-bound session (spec obligation a)

    bool ran = false;
    const ChannelRunReport report =
        LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession&) { ran = true; });
    EXPECT_TRUE(report.activationFailed);
    EXPECT_EQ(report.activationError, ChannelActivationError::CredentialsRequired);
    EXPECT_FALSE(ran);
    // Activation failure with bound==true must NOT reset card state.
    EXPECT_TRUE(f.s->bound);
    EXPECT_NE(f.s->context.get(), nullptr);
}

// The bridge opens its OWN PC/SC transaction per libopensc call whenever none
// is held (OpenScBridgeLock.AcquiresOwnTransactionWhenNoneHeld proves exactly
// that, and that behaviour is correct FOR THE BRIDGE). What was missing is an
// outer owner on the raw branch, so two consecutive libopensc calls were two
// consecutive PC/SC transactions with the card open to another process in
// between. This asserts the property, not a proxy for it: inside fn the
// connection reports a held transaction, and it is released by the time
// runUnderChannel returns.
TEST(OpenscChannelRun, RawBranchHoldsTheCardTransaction)
{
    RawSessionFixture f;

    EXPECT_FALSE(f.conn.isTransactionHeld()) << "nothing held before the run";

    bool heldInsideFn = false;
    const ChannelRunReport report = LibreSCRS::OpenSc::runUnderChannel(
        *f.session, *f.s, CancelToken{}, [&](OpenSCSession&) { heldInsideFn = f.conn.isTransactionHeld(); });

    EXPECT_FALSE(report.activationFailed) << "the raw branch never activates a channel";
    EXPECT_TRUE(report.ran) << "fn must have been reached";
    EXPECT_TRUE(heldInsideFn) << "VERIFY and PSO must not be able to fall into two transactions";
    // Only that nothing is left held. WHERE it was released -- on the channel
    // holder's seam, before the teardown, rather than at function exit -- is
    // not visible from out here and is measured by the next test.
    EXPECT_FALSE(f.conn.isTransactionHeld()) << "nothing is left held after the run";
}

// A PIN deposited for a key operation is presented in the SAME card
// transaction as the operation: runUnderChannel holds one transaction for the
// whole callback, and verifyThenRun keeps VERIFY first and inside it. The
// control half runs the two steps as two calls -- the shape a host used to
// have -- and must land in two transactions, so the assertion discriminates.
TEST(OpenscOperationPin, VerifyAndOperationShareOneCardTransaction)
{
    RawSessionFixture f;
    int transaction = 0;
    f.conn.setDetachedTransactionReleaseObserver([&transaction] { ++transaction; });
    struct Step
    {
        bool held = false;
        int transaction = -1;
    };
    Step verified;
    Step operated;
    const LibreSCRS::Secure::String pin{std::string_view{"1234"}};

    (void)LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession&) {
        (void)LibreSCRS::OpenSc::verifyThenRun(
            pin, /*perOperation=*/true,
            [&](const LibreSCRS::Secure::String&) {
                verified = {f.conn.isTransactionHeld(), transaction};
                return SC_SUCCESS;
            },
            [&] { operated = {f.conn.isTransactionHeld(), transaction}; });
    });
    EXPECT_TRUE(verified.held);
    EXPECT_TRUE(operated.held);
    EXPECT_EQ(verified.transaction, operated.transaction) << "VERIFY and the operation must share one transaction";

    // Control: two separate calls fall into two transactions.
    Step first;
    Step second;
    (void)LibreSCRS::OpenSc::runUnderChannel(
        *f.session, *f.s, CancelToken{}, [&](OpenSCSession&) { first = {f.conn.isTransactionHeld(), transaction}; });
    (void)LibreSCRS::OpenSc::runUnderChannel(
        *f.session, *f.s, CancelToken{}, [&](OpenSCSession&) { second = {f.conn.isTransactionHeld(), transaction}; });
    EXPECT_NE(first.transaction, second.transaction) << "rig regression: two calls no longer mean two transactions";
}

TEST(OpenscOperationPin, WrongPinNeverReachesTheOperation)
{
    bool operated = false;
    const int rc = LibreSCRS::OpenSc::verifyThenRun(
        LibreSCRS::Secure::String{std::string_view{"0000"}}, /*perOperation=*/true,
        [](const LibreSCRS::Secure::String&) { return SC_ERROR_PIN_CODE_INCORRECT; }, [&] { operated = true; });
    EXPECT_EQ(rc, SC_ERROR_PIN_CODE_INCORRECT) << "the card's answer must reach the caller";
    EXPECT_FALSE(operated);
}

TEST(OpenscOperationPin, NoDepositedPinRunsAnOrdinaryKeysOperationAsBefore)
{
    bool verifyCalled = false;
    bool operated = false;
    const int rc = LibreSCRS::OpenSc::verifyThenRun(
        LibreSCRS::Secure::String{}, /*perOperation=*/false,
        [&](const LibreSCRS::Secure::String&) {
            verifyCalled = true;
            return SC_SUCCESS;
        },
        [&] { operated = true; });
    EXPECT_EQ(rc, SC_SUCCESS);
    EXPECT_FALSE(verifyCalled);
    EXPECT_TRUE(operated);
}

// CardPlugin::depositPin: a key the card wants the PIN for per operation
// is never used without a deposited PIN -- the sign that follows an erase
// (an empty deposit) fails before anything reaches the card. Driven through the
// plugin's own gate with an unbound session: a gate that let the operation
// through would run it here.
TEST(OpenscOperationPin, PerOperationKeyWithoutADepositedPinNeverRuns)
{
    for (const bool erased : {false, true}) {
        SCOPED_TRACE(erased ? "PIN deposited, then erased" : "no PIN ever deposited");
        OpenSCSession session;
        if (erased) {
            session.pinDeposits.insert_or_assign(rowPin(), somePin());
            session.pinDeposits.erase(rowPin());
        }
        sc_pkcs15_object_t key{};
        key.user_consent = 1; // the PIV Digital Signature key (9C)
        bool operated = false;
        const auto refused =
            LibreSCRS::OpenSc::verifyDepositedPinThenRun(session, pinRow(), key, [&] { operated = true; });
        EXPECT_FALSE(operated) << "a per-operation key signed without its PIN";
        ASSERT_TRUE(refused.has_value());
        EXPECT_EQ(LibreSCRS::OpenSc::signOutcomeForRefusedPin(refused->rc),
                  LibreSCRS::Plugin::SignResultOutcome::PluginError)
            << "no PIN is not the card's verdict on one";
        EXPECT_EQ(LibreSCRS::OpenSc::decipherOutcomeForRefusedPin(refused->rc),
                  LibreSCRS::Plugin::DecipherResultOutcome::PluginError);
    }

    // Control: an ordinary key without a PIN still runs, as it always has.
    OpenSCSession session;
    sc_pkcs15_object_t key{};
    bool operated = false;
    EXPECT_FALSE(
        LibreSCRS::OpenSc::verifyDepositedPinThenRun(session, pinRow(), key, [&] { operated = true; }).has_value());
    EXPECT_TRUE(operated);
}

// A key no PIN guards -- the PIV Card Authentication key (9E), any PrKDF
// entry without an authId -- runs with a PIN deposited exactly as it runs
// without one: no VERIFY, and the deposit stays for the host's next operation
// with a guarded key. There is no PIN object to present the PIN to: a lookup
// by the key's empty auth_id finds none, so a VERIFY attempted here refuses
// an operation that ran before deposits existed. The session carries an
// empty PKCS#15 binding so that lookup can run and come back empty-handed
// instead of dereferencing a null card; only a path that never looks can
// report the operation as run.
TEST(OpenscOperationPin, KeyWithoutAPinRunsWithADepositedPinAndNoVerify)
{
    sc_pkcs15_card_t noObjects{};
    OpenSCSession session;
    session.p15card = &noObjects;
    session.pinDeposits.insert_or_assign(rowPin(), somePin());
    sc_pkcs15_object_t key{}; // auth_id.len == 0, user_consent == 0
    bool operated = false;
    const auto refused =
        LibreSCRS::OpenSc::verifyDepositedPinThenRun(session, noPinRow(), key, [&] { operated = true; });
    session.p15card = nullptr; // not a binding of OpenSC's: nothing to unbind at teardown
    EXPECT_FALSE(refused.has_value()) << "a key without a PIN was refused over the deposited PIN";
    EXPECT_TRUE(operated);
    ASSERT_EQ(session.pinDeposits.size(), 1U) << "the deposit is the host's to erase";
    EXPECT_EQ(session.pinDeposits.begin()->second.view(), std::string_view{"1234"});
}

// On the row that reads state from the card an ordinary key too runs only with
// its PIN deposited; on every other row it runs without one. The channel does
// not matter to either.
TEST(OpenscOperationPin, AnOrdinaryKeyWithoutADepositedPinRunsByTheRow)
{
    for (const bool rowReadsState : {false, true}) {
        for (const bool underChannel : {false, true}) {
            SCOPED_TRACE(std::format("row {}, channel {}", rowReadsState, underChannel));
            RawSessionFixture f;
            FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
            f.s->rowReadsState = rowReadsState;
            f.s->bridge->data.channel = underChannel ? &channel : nullptr;
            sc_pkcs15_object_t key{};
            bool operated = false;
            const auto refused =
                LibreSCRS::OpenSc::verifyDepositedPinThenRun(*f.s, pinRow(), key, [&] { operated = true; });
            f.s->bridge->data.channel = nullptr;
            EXPECT_EQ(operated, !rowReadsState);
            EXPECT_EQ(refused.has_value(), rowReadsState);
        }
    }
}

namespace {

/// A card whose driver sends a command of its own whenever OpenSC's card lock
/// is first obtained, as the PIV driver does: its card_reader_lock_obtained
/// re-reads the Discovery Object. sc_lock calls that hook each time the lock
/// count leaves zero, whether or not the PC/SC transaction under it is already
/// held. Everything OpenSC is real here -- sc_lock, the hook dispatch,
/// sc_pkcs15_find_pin_by_auth_id, sc_pkcs15_verify_pin; only the driver's two
/// entries are doubles, and they record what would reach the card, in order.
struct LockHookCard
{
    LockHookCard(sc_context_t* ctx, sc_reader_t* reader)
    {
        ops.card_reader_lock_obtained = [](sc_card_t* locked, int) {
            static_cast<LockHookCard*>(locked->drv_data)->sent.emplace_back("lock hook");
            return SC_SUCCESS;
        };
        ops.pin_cmd = [](sc_card_t* locked, sc_pin_cmd_data*) {
            auto* self = static_cast<LockHookCard*>(locked->drv_data);
            self->sent.emplace_back("VERIFY");
            return self->verifyAnswer;
        };
        card.ctx = ctx;
        card.reader = reader;
        card.ops = &ops;
        card.drv_data = this;
        // The card's mutex, from the context's own callbacks (sc_mutex_create
        // does the same; it is declared in a header this file does not need).
        if (ctx->thread_ctx == nullptr || ctx->thread_ctx->create_mutex(&card.mutex) != SC_SUCCESS)
            std::abort();
        p15card.card = &card;

        pinInfo.auth_type = SC_PKCS15_PIN_AUTH_TYPE_PIN;
        pinInfo.auth_method = SC_AC_CHV;
        pinInfo.auth_id.value[0] = 0x01;
        pinInfo.auth_id.len = 1;
        pinInfo.attrs.pin.min_length = 4;
        pinInfo.attrs.pin.max_length = 8;
        pin.type = SC_PKCS15_TYPE_AUTH_PIN;
        pin.data = &pinInfo;
        p15card.obj_list = &pin;

        key.type = SC_PKCS15_TYPE_PRKEY_RSA;
        key.auth_id = pinInfo.auth_id;
        key.user_consent = 1; // the PIV Digital Signature key (9C)
    }
    ~LockHookCard()
    {
        card.ctx->thread_ctx->destroy_mutex(card.mutex);
    }
    LockHookCard(const LockHookCard&) = delete;
    LockHookCard& operator=(const LockHookCard&) = delete;

    /// The key operation as sc_pkcs15_compute_signature, sc_pkcs15_decipher
    /// and sc_pkcs15_derive run it: under a card lock of their own.
    void operate()
    {
        if (sc_lock(&card) != SC_SUCCESS)
            return;
        sent.emplace_back("operation");
        sc_unlock(&card);
    }

    std::vector<std::string> sent;
    int verifyAnswer = SC_SUCCESS;
    sc_card_operations ops{};
    sc_card_t card{};
    sc_pkcs15_card_t p15card{};
    sc_pkcs15_auth_info_t pinInfo{};
    sc_pkcs15_object_t pin{};
    sc_pkcs15_object_t key{};
};

} // namespace

// A key that wants its PIN for every operation (PIV 9C, NIST SP 800-73-4
// part 2: the PIN is verified "immediately before" the key operation) loses
// the verified state to ANY command between the two. One PC/SC transaction
// keeps other processes out, but not OpenSC's own driver: each libopensc call
// takes and drops the card lock, and the drop to zero makes the next call
// re-run the driver's lock hook. So the plugin holds the card lock itself
// across VERIFY and the operation. Run inside runUnderChannel, where the
// transaction is already held, because that is where the hook was thought not
// to fire. The control half presents the PIN and runs the operation as two
// libopensc calls without that lock, and must see the hook between them.
TEST(OpenscOperationPin, NothingReachesTheCardBetweenVerifyAndTheOperation)
{
    using Sent = std::vector<std::string>;
    RawSessionFixture f;
    LockHookCard piv(f.owner.context(), &f.s->bridge->reader);
    f.s->pinDeposits.insert_or_assign(rowPin(), somePin());

    std::optional<LibreSCRS::OpenSc::RefusedPin> refused;
    bool heldDuringOperation = false;
    (void)LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
        session.p15card = &piv.p15card;
        refused = LibreSCRS::OpenSc::verifyDepositedPinThenRun(session, pinRow(), piv.key, [&] {
            heldDuringOperation = f.conn.isTransactionHeld();
            piv.operate();
        });
        session.p15card = nullptr; // not a binding of OpenSC's: nothing to unbind at teardown
    });
    EXPECT_FALSE(refused.has_value());
    EXPECT_TRUE(heldDuringOperation);
    EXPECT_EQ(piv.sent, (Sent{"lock hook", "VERIFY", "operation"}))
        << "a command between VERIFY and the operation costs a per-operation key its verified state";
    EXPECT_EQ(piv.card.lock_count, 0) << "the card lock must not outlive the operation";

    // A refused PIN releases the lock too, and the operation never runs.
    piv.sent.clear();
    piv.verifyAnswer = SC_ERROR_PIN_CODE_INCORRECT;
    (void)LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
        session.p15card = &piv.p15card;
        refused = LibreSCRS::OpenSc::verifyDepositedPinThenRun(session, pinRow(), piv.key, [&] { piv.operate(); });
        session.p15card = nullptr;
    });
    ASSERT_TRUE(refused.has_value());
    EXPECT_EQ(refused->rc, SC_ERROR_PIN_CODE_INCORRECT);
    EXPECT_EQ(piv.sent, (Sent{"lock hook", "VERIFY"}));
    EXPECT_EQ(piv.card.lock_count, 0);

    // So does an operation that throws.
    piv.sent.clear();
    piv.verifyAnswer = SC_SUCCESS;
    (void)LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
        session.p15card = &piv.p15card;
        try {
            (void)LibreSCRS::OpenSc::verifyDepositedPinThenRun(session, pinRow(), piv.key,
                                                               [] { throw std::runtime_error("operation"); });
        } catch (const std::runtime_error&) {
        }
        session.p15card = nullptr;
    });
    EXPECT_EQ(piv.card.lock_count, 0);

    // Control: the same two steps as two libopensc calls, in the same held
    // transaction, without the lock across them.
    piv.sent.clear();
    bool heldInControl = false;
    (void)LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession&) {
        heldInControl = f.conn.isTransactionHeld();
        const std::string_view digits{"1234"};
        (void)sc_pkcs15_verify_pin(&piv.p15card, &piv.pin, reinterpret_cast<const unsigned char*>(digits.data()),
                                   digits.size());
        piv.operate();
    });
    EXPECT_TRUE(heldInControl);
    EXPECT_EQ(piv.sent, (Sent{"lock hook", "VERIFY", "lock hook", "operation"}))
        << "rig regression: the driver's lock hook no longer fires between two libopensc calls";
}

// A key whose PIN could not be told is not a key without a PIN: its operation
// does not run, deposited PIN or not, and nothing is presented.
TEST(OpenscOperationPin, KeyWithUnknownProtectionNeverRuns)
{
    for (const bool deposited : {false, true}) {
        SCOPED_TRACE(deposited ? "a PIN is deposited" : "nothing is deposited");
        RawSessionFixture f;
        LockHookCard piv(f.owner.context(), &f.s->bridge->reader);
        piv.key.user_consent = 0;
        f.s->p15card = &piv.p15card;
        if (deposited)
            f.s->pinDeposits.insert_or_assign(rowPin(), somePin());
        bool operated = false;
        const auto refused =
            LibreSCRS::OpenSc::verifyDepositedPinThenRun(*f.s, unknownRow(), piv.key, [&] { operated = true; });
        f.s->p15card = nullptr;
        EXPECT_FALSE(operated);
        ASSERT_TRUE(refused.has_value());
        EXPECT_EQ(LibreSCRS::OpenSc::signOutcomeForRefusedPin(refused->rc),
                  LibreSCRS::Plugin::SignResultOutcome::PluginError);
        EXPECT_TRUE(piv.sent.empty()) << "nothing may reach the card";

        // Control: the same key and the same deposit under a row that names
        // the PIN run, so it is the row that stopped it.
        f.s->p15card = &piv.p15card;
        const auto ran =
            LibreSCRS::OpenSc::verifyDepositedPinThenRun(*f.s, pinRow(), piv.key, [&] { operated = true; });
        f.s->p15card = nullptr;
        EXPECT_FALSE(ran.has_value());
        EXPECT_TRUE(operated);
    }
}

// The deposit is looked up under the PIN the key's row names and under no
// other: a value deposited for another PIN is never presented to this key's
// PIN object. A key the card wants the PIN for per operation then does not
// run; an ordinary key runs with no VERIFY, as it does with nothing deposited.
TEST(OpenscOperationPin, DepositForAnotherPinIsNeverPresented)
{
    const PinId another{0x02, LibreSCRS::Plugin::PinScope::Df, {0x3F, 0x00, 0x50, 0x16}};
    for (const bool perOperation : {true, false}) {
        SCOPED_TRACE(perOperation ? "per-operation key" : "ordinary key");
        RawSessionFixture f;
        LockHookCard piv(f.owner.context(), &f.s->bridge->reader);
        piv.key.user_consent = perOperation ? 1 : 0;
        f.s->p15card = &piv.p15card;
        f.s->pinDeposits.insert_or_assign(another, somePin());
        bool operated = false;
        const auto refused =
            LibreSCRS::OpenSc::verifyDepositedPinThenRun(*f.s, pinRow(), piv.key, [&] { operated = true; });
        EXPECT_EQ(operated, !perOperation);
        EXPECT_EQ(refused.has_value(), perOperation);
        EXPECT_TRUE(piv.sent.empty()) << "the other PIN's value was presented";
        EXPECT_EQ(f.s->pinDeposits.size(), 1U) << "a lookup must not write a deposit";

        // Control: deposited under the row's own PIN, it is presented.
        f.s->pinDeposits.clear();
        f.s->pinDeposits.emplace(pinRow().pin.value(), somePin());
        (void)LibreSCRS::OpenSc::verifyDepositedPinThenRun(*f.s, pinRow(), piv.key, [] {});
        f.s->p15card = nullptr;
        EXPECT_EQ(piv.sent, (std::vector<std::string>{"lock hook", "VERIFY"}));
    }
}

// A refused PIN on the atomic path must say so: a host that sees
// PluginError cannot tell a wrong PIN from a broken card.
// The verdict is the one the OpenSC PKCS#11 slot gives the same VERIFY answer.
TEST(OpenscOperationPin, RefusedPinIsReportedAsAPinOutcome)
{
    using LibreSCRS::OpenSc::decipherOutcomeForRefusedPin;
    using LibreSCRS::OpenSc::signOutcomeForRefusedPin;
    using LibreSCRS::Plugin::DecipherResultOutcome;
    using LibreSCRS::Plugin::SignResultOutcome;
    EXPECT_EQ(signOutcomeForRefusedPin(SC_ERROR_PIN_CODE_INCORRECT), SignResultOutcome::PinIncorrect);
    EXPECT_EQ(signOutcomeForRefusedPin(SC_ERROR_AUTH_METHOD_BLOCKED), SignResultOutcome::PinBlocked);
    EXPECT_EQ(signOutcomeForRefusedPin(SC_ERROR_CARD_CMD_FAILED), SignResultOutcome::PluginError);
    EXPECT_EQ(signOutcomeForRefusedPin(SC_ERROR_INVALID_PIN_LENGTH), SignResultOutcome::PluginError)
        << "only the card's verdict on the PIN is a PIN outcome";
    EXPECT_EQ(decipherOutcomeForRefusedPin(SC_ERROR_PIN_CODE_INCORRECT), DecipherResultOutcome::PinIncorrect);
    EXPECT_EQ(decipherOutcomeForRefusedPin(SC_ERROR_AUTH_METHOD_BLOCKED), DecipherResultOutcome::PinBlocked);
    EXPECT_EQ(decipherOutcomeForRefusedPin(SC_ERROR_CARD_CMD_FAILED), DecipherResultOutcome::PluginError);
}

// The same erase-only-the-PIN contract as the PKCS#15 plugin: an empty
// deposit leaves the session's claim (and with it the PACE requirement) in
// place. A session the plugin has no claim on has nowhere to keep a value.
TEST(OpenscOperations, EmptyPinCredentialKeepsTheSessionClaim)
{
    PluginHandle h;
    LiveSmSession live;
    live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session));

    EXPECT_TRUE(h.plugin->depositPin(*live.session, rowPin(), somePin()));
    EXPECT_TRUE(h.plugin->depositPin(*live.session, rowPin(), LibreSCRS::Secure::String{}));
    EXPECT_EQ(h.plugin->preReadAuth(*live.session), LibreSCRS::Auth::PreReadAuthMethod::Can);

    auto unclaimed = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("UnclaimedDepositReader");
    EXPECT_FALSE(h.plugin->depositPin(*unclaimed, rowPin(), somePin())) << "no claim, nowhere to keep it";
    EXPECT_TRUE(h.plugin->depositPin(*unclaimed, rowPin(), LibreSCRS::Secure::String{})) << "nothing to erase";
}

// That acquisition is the FIRST PC/SC touch of the operation and it sits
// OUTSIDE the try that contains fn, so a card removed, reset or claimed
// exclusively by another process makes SCardBeginTransaction fail and
// CardTransaction::begin return the error. Treated as fatal, it would end the
// operation before it ran. The bridge's own sc_lock has always caught the
// identical failure and returned SC_ERROR_READER, so losing the outer
// transaction must degrade to exactly that per-call behaviour -- never to an
// escaping exception.
TEST(OpenscChannelRun, RawTransactionFailureIsContainedNotPropagated)
{
    RawSessionFixture f;
    f.conn.setDetachedTransactionFailure(SCARD_E_SHARING_VIOLATION);

    bool heldInsideFn = false;
    ChannelRunReport report;
    ASSERT_NO_THROW(
        report = LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{},
                                                    [&](OpenSCSession&) { heldInsideFn = f.conn.isTransactionHeld(); }))
        << "the operation must run, not end on the failed acquisition";
    EXPECT_TRUE(report.ran) << "the operation still runs; the bridge falls back to its own per-call transaction";
    EXPECT_FALSE(heldInsideFn) << "the outer transaction was not acquired";
    EXPECT_FALSE(f.conn.isTransactionHeld()) << "and nothing is left held behind it";
}

// The release has to land on the CHANNEL HOLDER'S seam, not merely somewhere
// before the call returns. runWithChannelPtr tears the card state down AFTER
// that seam -- a failed bind or a dead tunnel unbinds PKCS#15 and disconnects
// the card -- and a transaction still held across that teardown is the
// cross-process window this branch exists to close, held open at the worst
// moment. isTransactionHeld() asked after the call cannot tell the two apart:
// the local owner dies at function exit either way, so the flag reads false in
// both. The flag is therefore sampled AT the release, from inside
// endTransaction, and compared against a piece of state the teardown is about
// to clear.
TEST(OpenscChannelRun, RawTransactionIsReleasedBeforeCardStateReset)
{
    RawSessionFixture f;

    bool observedRelease = false;
    bool boundAtRelease = false;
    f.conn.setDetachedTransactionReleaseObserver([&] {
        observedRelease = true;
        boundAtRelease = f.s->bound;
    });

    // A throwing fn is what drives the teardown: the exception is contained,
    // the operation is reported as failed, and resetCardState() runs.
    const ChannelRunReport report = LibreSCRS::OpenSc::runUnderChannel(
        *f.session, *f.s, CancelToken{}, [](OpenSCSession&) { throw std::runtime_error("fn"); });

    EXPECT_TRUE(report.ran) << "fn must have been reached";
    EXPECT_TRUE(report.bindFailed) << "a throwing fn is reported as a failed operation";
    EXPECT_FALSE(f.s->bound) << "so the teardown after the release seam really ran";
    EXPECT_TRUE(observedRelease) << "the outer transaction was acquired and released";
    EXPECT_TRUE(boundAtRelease) << "released BEFORE the teardown, on the seam the channel holder uses";
    EXPECT_FALSE(f.conn.isTransactionHeld());
}

// The post-activation phase (bind + fn + verdict + teardown) is driven
// through the runWithChannelPtr seam with the FakeChannel installed directly
// as the active tunnel: the production activateChannelWithSm reuse path
// accepts only genuine protocol channels (dynamic_cast against PaceChannel /
// BacChannel / ChipAuthChannel), so a scripted double can never come out of
// a real activation. runUnderChannel's own activation leg is covered by the
// CredentialsRequired test above and by the HW phase.

namespace {

const std::function<void()> kNoHolderRelease = []() {};

} // namespace

TEST(OpenscChannelRun, BindFailureResetsCardStateButPreservesContext)
{
    FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
    DeferredSessionFixture f;

    // Every tunneled APDU of the deferred bind answers 6A82: no driver
    // matches, sc_connect_card fails, and the partial teardown runs — the
    // sc_context and the bridge SURVIVE for the next attempt.
    channel.transmitHandler = [](const APDUCommand&) { return sw(0x6A, 0x82); };

    bool ran = false;
    const ChannelRunReport report = LibreSCRS::OpenSc::runWithChannelPtr(
        *f.s, &channel, CancelToken{}, [&](OpenSCSession&) { ran = true; }, kNoHolderRelease);
    EXPECT_FALSE(report.activationFailed);
    EXPECT_TRUE(report.bindFailed);
    EXPECT_FALSE(ran);
    EXPECT_FALSE(f.s->bound);
    EXPECT_EQ(f.s->card, nullptr);
    EXPECT_EQ(f.s->p15card, nullptr);
    EXPECT_NE(f.s->context.get(), nullptr); // partial teardown never touches the context
    EXPECT_NE(f.s->bridge, nullptr);        // nor the bridge
    EXPECT_GT(channel.transmits(), 0);      // the bind DID ride the tunnel

    // A second run starts a FRESH sc_connect_card over the same ctx/bridge —
    // no second sc_card piles up on the bridge (ASan would flag the leak).
    const ChannelRunReport second =
        LibreSCRS::OpenSc::runWithChannelPtr(*f.s, &channel, CancelToken{}, [&](OpenSCSession&) {}, kNoHolderRelease);
    EXPECT_TRUE(second.bindFailed);
    EXPECT_EQ(f.s->card, nullptr);
}

TEST(OpenscChannelRun, ChannelDeathIsJudgedByStateAndTriggersReset)
{
    FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
    DeferredSessionFixture f;
    f.s->bound = true; // bind already done; fn is reached directly

    // The FIRST SM-fatal reply (measured 6988) flips the channel to Failed —
    // even as the LAST APDU of the run. The verdict is the channel STATE at
    // the end of the run, never the SW pattern.
    const ChannelRunReport report = LibreSCRS::OpenSc::runWithChannelPtr(
        *f.s, &channel, CancelToken{},
        [&](OpenSCSession& session) {
            channel.transmitHandler = [&](const APDUCommand&) {
                channel.setState(ChannelState::Failed);
                return sw(0x69, 0x88);
            };
            sc_apdu_t a{};
            a.cse = SC_APDU_CASE_1;
            a.cla = 0x00;
            a.ins = 0xA4;
            a.p1 = 0x04;
            a.p2 = 0x0C;
            // SW passthrough: libopensc sees the raw 6988 (mapped to an SC
            // error by the caller above the reader op), the channel run sees
            // only the state change.
            (void)session.bridge->reader.ops->transmit(&session.bridge->reader, &a);
            EXPECT_EQ(a.sw1, 0x69u);
            EXPECT_EQ(a.sw2, 0x88u);
        },
        kNoHolderRelease);
    EXPECT_TRUE(report.channelFatal);
    EXPECT_FALSE(f.s->bound); // resetCardState ran
    EXPECT_NE(f.s->context.get(), nullptr);
}

// A transport error fails the transmit, and the line saying so reaches the
// host's log sink rather than this process's stderr.
TEST(OpenscChannelRun, ATransportErrorIsReportedThroughTheLogSink)
{
    std::vector<std::pair<LibreSCRS::log::Level, std::string>> lines;
    struct SinkReset
    {
        ~SinkReset()
        {
            LibreSCRS::log::resetForTest();
        }
    } sinkReset;
    LibreSCRS::log::init(
        [&](LibreSCRS::log::Level level, std::string_view line) { lines.emplace_back(level, std::string(line)); },
        "test.opensc.bridge");

    FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
    DeferredSessionFixture f;
    f.s->bound = true;
    int rv = SC_SUCCESS;
    (void)LibreSCRS::OpenSc::runWithChannelPtr(
        *f.s, &channel, CancelToken{},
        [&](OpenSCSession& session) {
            channel.transmitFailure = LibreSCRS::SmartCard::TransportError{
                LibreSCRS::SmartCard::TransportError::Kind::IntegrityFailure, "mac did not verify"};
            sc_apdu_t a{};
            a.cse = SC_APDU_CASE_1;
            a.cla = 0x00;
            a.ins = 0xA4;
            a.p1 = 0x04;
            a.p2 = 0x0C;
            rv = session.bridge->reader.ops->transmit(&session.bridge->reader, &a);
        },
        kNoHolderRelease);

    EXPECT_EQ(rv, SC_ERROR_TRANSMIT_FAILED);
    const bool reported = std::any_of(lines.begin(), lines.end(), [](const auto& entry) {
        return entry.first == LibreSCRS::log::Level::Warn &&
               entry.second.find("mac did not verify") != std::string::npos;
    });
    EXPECT_TRUE(reported) << lines.size() << " line(s) captured";
}

TEST(OpenscChannelRun, BenignStatusWordDoesNotReset)
{
    FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
    DeferredSessionFixture f;
    f.s->bound = true;

    // A benign card SW (6A82 — file not found, NOT a PIN outcome) leaves the
    // channel Open: no reset, the session stays bound, and the next
    // operation needs no re-PACE.
    const ChannelRunReport report = LibreSCRS::OpenSc::runWithChannelPtr(
        *f.s, &channel, CancelToken{},
        [&](OpenSCSession& session) {
            channel.transmitHandler = [](const APDUCommand&) { return sw(0x6A, 0x82); };
            sc_apdu_t a{};
            a.cse = SC_APDU_CASE_1;
            a.cla = 0x00;
            a.ins = 0xA4;
            a.p1 = 0x00;
            a.p2 = 0x0C;
            (void)session.bridge->reader.ops->transmit(&session.bridge->reader, &a);
        },
        kNoHolderRelease);
    EXPECT_FALSE(report.channelFatal);
    EXPECT_FALSE(report.bindFailed);
    EXPECT_TRUE(report.ran);
    EXPECT_TRUE(f.s->bound); // no reset, no re-PACE needed
    EXPECT_EQ(channel.state(), ChannelState::Open);
}

TEST(OpenscChannelRun, CancelDuringFnLeavesChannelOpenWithoutReset)
{
    FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
    DeferredSessionFixture f;
    f.s->bound = true;

    CancelSource src;
    const ChannelRunReport report = LibreSCRS::OpenSc::runWithChannelPtr(
        *f.s, &channel, src.token(), [&](OpenSCSession&) { src.requestCancel(); }, kNoHolderRelease);
    EXPECT_TRUE(report.cancelled);
    EXPECT_TRUE(report.ran);
    EXPECT_FALSE(report.channelFatal);
    EXPECT_FALSE(report.bindFailed);
    EXPECT_TRUE(f.s->bound);                        // no reset
    EXPECT_EQ(channel.state(), ChannelState::Open); // no channel teardown
}

TEST(OpenscChannelRun, CancelDuringBindResetsCardStateAndChannelStaysOpen)
{
    FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
    DeferredSessionFixture f;

    // Cancel fires during the deferred bind: the first command cancels the
    // run and the channel answers with a Cancelled error, which libopensc
    // sees as a failed transmit. The bind fails, and the reset MUST run --
    // otherwise a second sc_card leaks on the same bridge.
    CancelSource src;
    channel.onTransmitCallback = [&src] { src.requestCancel(); };
    channel.transmitFailure = LibreSCRS::SmartCard::TransportError{
        LibreSCRS::SmartCard::TransportError::Kind::Cancelled, "cancelled before the command was sent"};

    bool ran = false;
    const ChannelRunReport report = LibreSCRS::OpenSc::runWithChannelPtr(
        *f.s, &channel, src.token(), [&](OpenSCSession&) { ran = true; }, kNoHolderRelease);
    EXPECT_FALSE(ran);
    EXPECT_TRUE(report.bindFailed);
    EXPECT_TRUE(report.cancelled);
    EXPECT_FALSE(f.s->bound); // reset fired
    EXPECT_EQ(f.s->card, nullptr);
    EXPECT_EQ(channel.state(), ChannelState::Open); // cancel never kills the channel
}

TEST(OpenscChannelRun, ExceptionFromFnIsContainedNotPropagated)
{
    // A throw from fn (e.g. bad_alloc sizing a card-reported buffer) must be
    // caught inside runWithChannelPtr, folded into the report as a transport
    // failure, and the cleanup (channel/token clear + reset) must still run.
    FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
    DeferredSessionFixture f;
    f.s->bound = true; // bind already done; fn is reached directly

    ChannelRunReport report;
    EXPECT_NO_THROW({
        report = LibreSCRS::OpenSc::runWithChannelPtr(
            *f.s, &channel, CancelToken{},
            [](OpenSCSession&) { throw std::runtime_error("bad_alloc-like failure inside fn"); }, kNoHolderRelease);
    });
    EXPECT_TRUE(report.ran);                       // fn WAS entered
    EXPECT_TRUE(report.bindFailed);                // folded into a transport-class failure
    EXPECT_FALSE(f.s->bound);                      // reset fired on the failure path
    EXPECT_EQ(f.s->bridge->data.channel, nullptr); // borrowed channel cleared
}

// ── Activation-error vocabulary (one test per table cell) ──────────────────

TEST(OpenscErrorVocabulary, ReadResultCells)
{
    using LibreSCRS::OpenSc::mapActivationErrorToReadResult;
    using Status = LibreSCRS::Plugin::ReadResult::Status;
    EXPECT_EQ(mapActivationErrorToReadResult(ChannelActivationError::Cancelled, "t").status, Status::Cancelled);
    EXPECT_EQ(mapActivationErrorToReadResult(ChannelActivationError::UserCancelled, "t").status, Status::Cancelled);
    EXPECT_EQ(mapActivationErrorToReadResult(ChannelActivationError::CredentialsRequired, "t").status,
              Status::AuthenticationFailed);
    EXPECT_EQ(mapActivationErrorToReadResult(ChannelActivationError::PaceWrongSecret, "t").status,
              Status::AuthenticationFailed);
    EXPECT_EQ(mapActivationErrorToReadResult(ChannelActivationError::SelectAppletFailed, "t").status,
              Status::CommunicationError);
}

TEST(OpenscErrorVocabulary, PinOutcomeCells)
{
    using LibreSCRS::OpenSc::mapActivationErrorToPinOutcome;
    using Outcome = LibreSCRS::Plugin::PINResultOutcome;
    EXPECT_EQ(mapActivationErrorToPinOutcome(ChannelActivationError::Cancelled), Outcome::UserCancelled);
    EXPECT_EQ(mapActivationErrorToPinOutcome(ChannelActivationError::UserCancelled), Outcome::UserCancelled);
    EXPECT_EQ(mapActivationErrorToPinOutcome(ChannelActivationError::CredentialsRequired), Outcome::MissingFields);
    EXPECT_EQ(mapActivationErrorToPinOutcome(ChannelActivationError::PaceWrongSecret), Outcome::PluginError);
}

TEST(OpenscErrorVocabulary, SignOutcomeCells)
{
    using LibreSCRS::OpenSc::mapActivationErrorToSignOutcome;
    using Outcome = LibreSCRS::Plugin::SignResultOutcome;
    EXPECT_EQ(mapActivationErrorToSignOutcome(ChannelActivationError::Cancelled), Outcome::Cancelled);
    EXPECT_EQ(mapActivationErrorToSignOutcome(ChannelActivationError::UserCancelled), Outcome::Cancelled);
    EXPECT_EQ(mapActivationErrorToSignOutcome(ChannelActivationError::CredentialsRequired), Outcome::PluginError);
    EXPECT_EQ(mapActivationErrorToSignOutcome(ChannelActivationError::PaceWrongSecret), Outcome::PluginError);
}

TEST(OpenscErrorVocabulary, DecipherOutcomeCells)
{
    using LibreSCRS::OpenSc::mapActivationErrorToDecipherOutcome;
    using Outcome = LibreSCRS::Plugin::DecipherResultOutcome;
    EXPECT_EQ(mapActivationErrorToDecipherOutcome(ChannelActivationError::Cancelled), Outcome::Cancelled);
    EXPECT_EQ(mapActivationErrorToDecipherOutcome(ChannelActivationError::UserCancelled), Outcome::Cancelled);
    EXPECT_EQ(mapActivationErrorToDecipherOutcome(ChannelActivationError::CredentialsRequired), Outcome::PluginError);
    EXPECT_EQ(mapActivationErrorToDecipherOutcome(ChannelActivationError::PaceWrongSecret), Outcome::PluginError);
}

// ── Operation-level vocabulary integration ─────────────────────────────────

TEST(OpenscOperations, DeferredClaimWithoutChannelOrCanIsTyped)
{
    PluginHandle h;
    LiveSmSession live;

    // Claim under the live SM (deferred bind)…
    live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session));

    // …then the tunnel is gone before the first operation: activation now
    // cache-misses with no provider — CredentialsRequired, surfaced TYPED on
    // every operation shape (never collapsed into a generic plugin error).
    live.session->clearActiveChannel();

    const auto pinResult = h.plugin->changePIN(*live.session, PinId{}, LibreSCRS::Secure::String{"0000"},
                                               LibreSCRS::Secure::String{"1111"});
    EXPECT_EQ(pinResult.outcome, LibreSCRS::Plugin::PINResultOutcome::MissingFields);

    const auto readResult = h.plugin->readCard(*live.session);
    EXPECT_EQ(readResult.status, LibreSCRS::Plugin::ReadResult::Status::AuthenticationFailed);

    const auto signResult = h.plugin->sign(*live.session, KeyId{}, std::vector<std::uint8_t>(32, 0xAB),
                                           LibreSCRS::Plugin::SignMechanism::RSA_PKCS);
    EXPECT_EQ(signResult.outcome, LibreSCRS::Plugin::SignResultOutcome::PluginError);

    // getPINList has no error channel: an activation failure yields the empty
    // list (the only representable outcome on this surface).
    EXPECT_TRUE(h.plugin->getPINList(*live.session).empty());
}

// A CardSession is movable and its claim follows it (the key is the reader
// and the generation, both of which move). The bind of the first operation
// must reach the card through the session the operation is given, not the
// object the probe saw: the moved-from one has no connection.
TEST(OpenscOperations, AnOperationOnASessionMovedAfterTheProbeReachesTheCard)
{
    PluginHandle h;

    LiveSmSession control("MovedSessionControl");
    control.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *control.session));
    const int controlBefore = control.channel->transmits();
    (void)h.plugin->readCard(*control.session);
    ASSERT_GT(control.channel->transmits(), controlBefore) << "rig: the bind sends nothing even without a move";

    LiveSmSession live("MovedSessionReader");
    live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session));
    const int before = live.channel->transmits();

    CardSession moved{std::move(*live.session)};
    (void)h.plugin->readCard(moved);
    EXPECT_GT(live.channel->transmits(), before) << "the bind went to the moved-from session";
    h.plugin->clearCredentials(moved);
}

TEST(OpenscOperations, EcdsaInputOfAWrongLengthIsRefusedBeforeAnyChannelWork)
{
    PluginHandle h;
    LiveSmSession live;

    live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session));

    // The tunnel is gone, so any channel activation would ask the credential
    // provider; a request refused before that never reaches it.
    live.session->clearActiveChannel();
    live.channel = nullptr; // destroyed with the tunnel
    // The card is there but answers the capability read with a soft failure,
    // so activation goes on to prompt (a reader that failed would not).
    LibreSCRS::SmartCard::Internal::connectionOf(*live.session).setTransmitFilter([](const APDUCommand&) {
        return sw(0x69, 0x82);
    });
    int providerCalls = 0;
    live.session->setCredentialProvider([&providerCalls](const LibreSCRS::Auth::AuthRequirement&) {
        ++providerCalls;
        return LibreSCRS::Auth::CredentialResult::cancelled();
    });

    const auto wrongLength = h.plugin->sign(*live.session, KeyId{}, std::vector<std::uint8_t>(20, 0xAB),
                                            LibreSCRS::Plugin::SignMechanism::ECDSA_SHA256);
    EXPECT_EQ(wrongLength.outcome, LibreSCRS::Plugin::SignResultOutcome::PluginError);
    EXPECT_EQ(providerCalls, 0) << "no channel activation for a SHA-1 length";

    // Control: the same session does activate for a well-formed request.
    (void)h.plugin->sign(*live.session, KeyId{}, std::vector<std::uint8_t>(32, 0xAB),
                         LibreSCRS::Plugin::SignMechanism::ECDSA_SHA256);
    EXPECT_GT(providerCalls, 0) << "the control must reach activation, or the assertion above proves nothing";
}

TEST(OpenscOperations, PssInputThatIsNotItsHashsDigestIsRefusedBeforeAnyChannelWork)
{
    PluginHandle h;
    LiveSmSession live;

    live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session));

    // As for ECDSA above: with the tunnel gone any channel activation asks the
    // credential provider, and a request refused before that never reaches it.
    live.session->clearActiveChannel();
    live.channel = nullptr; // destroyed with the tunnel
    LibreSCRS::SmartCard::Internal::connectionOf(*live.session).setTransmitFilter([](const APDUCommand&) {
        return sw(0x69, 0x82);
    });
    int providerCalls = 0;
    live.session->setCredentialProvider([&providerCalls](const LibreSCRS::Auth::AuthRequirement&) {
        ++providerCalls;
        return LibreSCRS::Auth::CredentialResult::cancelled();
    });

    for (const std::size_t wrong : {std::size_t{31}, std::size_t{33}, std::size_t{20}}) {
        const auto refused = h.plugin->sign(*live.session, KeyId{}, std::vector<std::uint8_t>(wrong, 0xAB),
                                            LibreSCRS::Plugin::SignMechanism::RSA_PSS_SHA256);
        EXPECT_EQ(refused.outcome, LibreSCRS::Plugin::SignResultOutcome::PluginError);
        EXPECT_EQ(providerCalls, 0) << "no channel activation for " << wrong << " bytes under SHA-256";
    }

    // Control: the same session does activate for a SHA-256 digest.
    (void)h.plugin->sign(*live.session, KeyId{}, std::vector<std::uint8_t>(32, 0xAB),
                         LibreSCRS::Plugin::SignMechanism::RSA_PSS_SHA256);
    EXPECT_GT(providerCalls, 0) << "the control must reach activation, or the assertions above prove nothing";
}

TEST(OpenscOperations, ClearCredentialsOnlyErasesTheMapEntry)
{
    PluginHandle h;
    LiveSmSession live;

    live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session));
    ASSERT_EQ(h.plugin->preReadAuth(*live.session), LibreSCRS::Auth::PreReadAuthMethod::Can);

    h.plugin->clearCredentials(*live.session);
    EXPECT_EQ(h.plugin->preReadAuth(*live.session), LibreSCRS::Auth::PreReadAuthMethod::None);
}

TEST(OpenscSessionOwnership, TeardownRunsAtLastOwnerRelease)
{
    // The plugin map holds shared_ptr<OpenSCSession>; an operation pins a
    // copy before any I/O. A probe/clearCredentials erase removes ONLY the
    // map entry — the libopensc teardown runs when the LAST owner (here: the
    // pinned copy) lets go, never under the map lock.
    LibreSCRS::OpenSc::PluginContext owner;
    ASSERT_NE(owner.context(), nullptr);
    auto mapEntry = std::make_shared<OpenSCSession>();
    mapEntry->readerName = "OwnershipReader";
    mapEntry->context = owner.lease();

    std::weak_ptr<OpenSCSession> watch = mapEntry;
    auto pinned = mapEntry; // the in-flight operation's pin
    mapEntry.reset();       // the map erase

    ASSERT_FALSE(watch.expired());
    EXPECT_NE(pinned->context.get(), nullptr); // still fully alive for the operation

    pinned.reset(); // operation completes — LAST owner runs the teardown
    EXPECT_TRUE(watch.expired());
}

// ── One OpenSC context per plugin instance ────────────────────────────────
//
// The plugin creates one OpenSC context for its whole lifetime and every
// session it claims shares it; a context established per probe and released
// per session was a context, a driver load and a configuration read for every
// card event. The counts are process-wide, so each test measures differences.

namespace {

LibreSCRS::OpenSc::ContextCounts contextCounts()
{
    return LibreSCRS::OpenSc::contextCountsForTest();
}

} // namespace

TEST(OpenscPluginContext, OnePluginEstablishesOneContextForManyProbes)
{
    const auto before = contextCounts();
    {
        PluginHandle h;
        LiveSmSession a("ContextReaderA");
        LiveSmSession b("ContextReaderB");
        a.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
        b.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };

        ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *a.session));
        ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *b.session));
        (void)h.plugin->readCard(*a.session);
        (void)h.plugin->readCard(*b.session);
        // A re-probe of the same reader starts a fresh claim, not a fresh context.
        ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *a.session));

        const auto during = contextCounts();
        EXPECT_EQ(during.created - before.created, 1u) << "one context for three probes and two operations";
        EXPECT_EQ(during.released - before.released, 0u) << "no context is released while the plugin lives";
    }
    const auto after = contextCounts();
    EXPECT_EQ(after.created - before.created, 1u);
    EXPECT_EQ(after.released - before.released, 1u) << "the plugin releases its context when it is destroyed";
}

TEST(OpenscPluginContext, NormalShutdownReleasesSessionsBeforeThePlugin)
{
    // The order a host shuts down in: the card sessions go first, the plugin
    // service last. Every OpenSC session is gone by the time the plugin is, so
    // the plugin releases its context exactly once and nothing stops the process.
    const auto before = contextCounts();
    auto h = std::make_unique<PluginHandle>();
    {
        LiveSmSession a("ShutdownReaderA");
        LiveSmSession b("ShutdownReaderB");
        a.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
        b.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
        ASSERT_TRUE(h->plugin->canHandleConnection(kTestAtr, *a.session));
        ASSERT_TRUE(h->plugin->canHandleConnection(kTestAtr, *b.session));
        (void)h->plugin->readCard(*a.session);
        h->plugin->clearCredentials(*a.session);
    }
    EXPECT_EQ(contextCounts().released - before.released, 0u);
    h.reset();
    const auto after = contextCounts();
    EXPECT_EQ(after.created - before.created, 1u);
    EXPECT_EQ(after.released - before.released, 1u);
}

TEST(OpenscPluginContext, AThousandProbesOnOneContextLeakNothing)
{
    // Each probe claims the reader afresh and drops the previous claim; under
    // a leak checker every one of the thousand dropped sessions must have
    // given back its bridge and its lease, and the plugin still holds one
    // context.
    const auto before = contextCounts();
    {
        PluginHandle h;
        LiveSmSession live("ThousandProbesReader");
        live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
        for (int i = 0; i < 1000; ++i)
            ASSERT_TRUE(h.plugin->canHandleConnection(kTestAtr, *live.session)) << "probe " << i;
        EXPECT_EQ(live.channel->transmits(), 1000) << "every probe reached the card";
        EXPECT_EQ(contextCounts().created - before.created, 1u);
    }
    EXPECT_EQ(contextCounts().released - before.released, 1u);
}

TEST(OpenscPluginContext, TwoReadersWorkConcurrentlyOnTheSharedContext)
{
    // Each reader has its own worker thread, and both now drive libopensc
    // through the one context: claims, binds and disconnects of the two
    // readers interleave on it. Run under a thread sanitizer this is the
    // case the context's thread callbacks exist for.
    PluginHandle h;
    LiveSmSession a("ConcurrentReaderA");
    LiveSmSession b("ConcurrentReaderB");
    a.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };
    b.channel->transmitHandler = [](const APDUCommand&) { return sw(0x90, 0x00); };

    std::atomic<int> claims{0};
    auto worker = [&](LiveSmSession& live) {
        for (int i = 0; i < 100; ++i) {
            if (h.plugin->canHandleConnection(kTestAtr, *live.session))
                ++claims;
            (void)h.plugin->readCard(*live.session);
            h.plugin->clearCredentials(*live.session);
        }
    };
    std::thread ta(worker, std::ref(a));
    std::thread tb(worker, std::ref(b));
    ta.join();
    tb.join();
    EXPECT_EQ(claims.load(), 200);
}

TEST(OpenscPluginContextDeathTest, ASessionThatOutlivesItsPluginStopsTheProcess)
{
    // A session the plugin no longer holds can still be pinned elsewhere: an
    // operation abandoned while stuck in a transmit keeps its session when the
    // process shuts down. Its plugin's context is gone by then, so the plugin
    // stops the process instead of letting that session reach freed memory.
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    EXPECT_DEATH(
        {
            auto owner = std::make_unique<LibreSCRS::OpenSc::PluginContext>();
            if (!owner->context())
                std::_Exit(0); // no context, nothing to prove: the death assertion then fails
            auto session = std::make_shared<OpenSCSession>();
            session->context = owner->lease();
            owner.reset();
        },
        "outlived the plugin");
}

// ── EC surface: mechanism-family key filter, lengths, family mapping ───────

// A key is asked for by its identity, and the mechanism must be of the key's
// family: an EC key signs no RSA mechanism and an RSA key no ECDSA one, an RSA
// key agrees no ECDH secret and an EC key decrypts nothing. Neither reaches
// the PIN or the card -- the session here has no card to reach.
TEST(OpenscEcSurface, KeyOfAnotherFamilyThanTheMechanismIsRefused)
{
    using LibreSCRS::Plugin::DecipherMechanism;
    using LibreSCRS::Plugin::SignMechanism;
    sc_pkcs15_prkey_info_t ecInfo{};
    ecInfo.field_length = 384;
    ecInfo.usage = SC_PKCS15_PRKEY_USAGE_SIGN | SC_PKCS15_PRKEY_USAGE_DERIVE;
    sc_pkcs15_object_t ecObj{};
    ecObj.type = SC_PKCS15_TYPE_PRKEY_EC;
    ecObj.data = &ecInfo;
    sc_pkcs15_prkey_info_t rsaInfo{};
    rsaInfo.modulus_length = 2048;
    rsaInfo.usage = SC_PKCS15_PRKEY_USAGE_SIGN | SC_PKCS15_PRKEY_USAGE_DECRYPT;
    sc_pkcs15_object_t rsaObj{};
    rsaObj.type = SC_PKCS15_TYPE_PRKEY_RSA;
    rsaObj.data = &rsaInfo;

    // Each row says of its key what the key's usage above says.
    KeyData ecRow = pinRow();
    ecRow.id.bytes.fill(0xEC);
    ecRow.publicKey = {0x30, 0x00};
    ecRow.canDerive = true;
    KeyData rsaRow = pinRow();
    rsaRow.id.bytes.fill(0x5A);
    rsaRow.publicKey = {0x30, 0x00};
    rsaRow.canDecipher = true;
    OpenSCSession session;
    session.keyTable = LibreSCRS::Plugin::Internal::PairingTable{{ecRow, rsaRow}, {0, 1}, {}};
    session.keyObjects = {&ecObj, &rsaObj};

    const std::vector<std::uint8_t> hash(48, 0x11);
    LibreSCRS::Plugin::SignResult signature;
    auto run = LibreSCRS::OpenSc::signWithKey(session, ecRow.id, SignMechanism::RSA_PKCS, hash, signature);
    EXPECT_FALSE(signature.ok());
    EXPECT_FALSE(run.refusedPin.has_value());
    EXPECT_TRUE(run.publicKey.empty()) << "an EC key was taken for an RSA mechanism";
    run = LibreSCRS::OpenSc::signWithKey(session, rsaRow.id, SignMechanism::ECDSA_SHA384, hash, signature);
    EXPECT_FALSE(signature.ok());
    EXPECT_TRUE(run.publicKey.empty()) << "an RSA key was taken for an ECDSA mechanism";

    // Control: with the mechanism of its family each key is taken -- and then
    // stopped where the bound-key path stops a per-operation key with nothing
    // deposited, which is past the family check.
    ecObj.user_consent = 1;
    rsaObj.user_consent = 1;
    run = LibreSCRS::OpenSc::signWithKey(session, ecRow.id, SignMechanism::ECDSA_SHA384, hash, signature);
    EXPECT_FALSE(run.publicKey.empty());
    EXPECT_TRUE(run.refusedPin.has_value());
    run = LibreSCRS::OpenSc::signWithKey(session, rsaRow.id, SignMechanism::RSA_PKCS, hash, signature);
    EXPECT_FALSE(run.publicKey.empty());
    EXPECT_TRUE(run.refusedPin.has_value());

    // Decipher: the per-operation refusal is again the mark of a key taken.
    LibreSCRS::Plugin::DecipherResult plain;
    std::vector<std::uint8_t> point(97, 0x3C);
    point[0] = 0x04;
    EXPECT_FALSE(
        LibreSCRS::OpenSc::decipherWithKey(session, rsaRow.id, DecipherMechanism::ECDH_RAW, point, plain).has_value())
        << "an RSA key was taken for key agreement";
    EXPECT_FALSE(LibreSCRS::OpenSc::decipherWithKey(session, ecRow.id, DecipherMechanism::RSA_PKCS1_V15, point, plain)
                     .has_value())
        << "an EC key was taken for RSA decryption";
    EXPECT_FALSE(plain.ok());
    EXPECT_TRUE(LibreSCRS::OpenSc::decipherWithKey(session, rsaRow.id, DecipherMechanism::RSA_PKCS1_V15,
                                                   std::vector<std::uint8_t>(256, 0x01), plain)
                    .has_value());
}

// An identity names a key only when exactly one key of the table carries it
// and that key's protection is known. Anything else is refused -- by the
// table the session keeps, before any channel, and again where the key is
// resolved.
TEST(OpenscEcSurface, IdentityThatNamesNoSingleKnownKeyIsRefused)
{
    using LibreSCRS::Plugin::SignMechanism;
    sc_pkcs15_prkey_info_t info{};
    info.modulus_length = 2048;
    info.usage = SC_PKCS15_PRKEY_USAGE_SIGN;
    sc_pkcs15_object_t object{};
    object.type = SC_PKCS15_TYPE_PRKEY_RSA;
    object.user_consent = 1; // so that a key taken is seen: refused for its PIN
    object.data = &info;

    KeyData known = pinRow();
    known.id.bytes.fill(0x01);
    known.publicKey = {0x30, 0x00};
    KeyData twin = known;
    KeyData unknown = unknownRow();
    unknown.id.bytes.fill(0x02);
    unknown.publicKey = {0x30, 0x00};
    KeyId absent;
    absent.bytes.fill(0x7F);

    OpenSCSession session;
    EXPECT_FALSE(LibreSCRS::OpenSc::keptTableRefuses(session, absent)) << "no table kept: the card has to be read";
    session.keyTable = LibreSCRS::Plugin::Internal::PairingTable{{known, unknown}, {0, 1}, {}};
    session.keyObjects = {&object, &object};
    const std::vector<std::uint8_t> digestInfo(51, 0x11);
    const auto taken = [&](const KeyId& id) {
        LibreSCRS::Plugin::SignResult result;
        const auto run = LibreSCRS::OpenSc::signWithKey(session, id, SignMechanism::RSA_PKCS, digestInfo, result);
        EXPECT_FALSE(result.ok());
        return run.refusedPin.has_value();
    };

    EXPECT_FALSE(LibreSCRS::OpenSc::keptTableRefuses(session, known.id));
    EXPECT_TRUE(taken(known.id)) << "control: the one known key is taken";
    EXPECT_TRUE(LibreSCRS::OpenSc::keptTableRefuses(session, absent));
    EXPECT_FALSE(taken(absent));
    EXPECT_TRUE(LibreSCRS::OpenSc::keptTableRefuses(session, unknown.id));
    EXPECT_FALSE(taken(unknown.id)) << "a key whose PIN is unknown ran";

    session.keyTable = LibreSCRS::Plugin::Internal::PairingTable{{known, twin}, {0, 1}, {}};
    EXPECT_TRUE(LibreSCRS::OpenSc::keptTableRefuses(session, known.id));
    EXPECT_FALSE(taken(known.id)) << "one of two keys under one identity was guessed";
}

TEST(OpenscEcSurface, EcdsaSignatureLengthIsTwiceCeilFieldBytes)
{
    // 2*ceil(field/8), NEVER an RSA modulus idiom: 96 for P-384 even though
    // a 3072-bit RSA modulus on the same card would suggest 384.
    EXPECT_EQ(LibreSCRS::OpenSc::ecdsaSignatureLength(384), 96u);
    EXPECT_EQ(LibreSCRS::OpenSc::ecdsaSignatureLength(256), 64u);
    EXPECT_EQ(LibreSCRS::OpenSc::ecdsaSignatureLength(521), 132u); // P-521: 2*ceil(521/8)=2*66
}

// OpenSC's own reading of PKCS#15 userConsent -- the one its PKCS#11 framework
// turns into CKA_ALWAYS_AUTHENTICATE, and the one the plugin and the slot share.
TEST(OpenscUserConsent, PerOperationAuthIsOpenScsOwnRule)
{
    sc_pkcs15_object_t object{};
    EXPECT_FALSE(LibreSCRS::OpenSc::requiresPerOperationAuth(object));
    object.user_consent = 1; // what the PIV emulator sets on the Digital Signature key (9C)
    EXPECT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(object));
    object.user_consent = 3;
    EXPECT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(object));
}

TEST(OpenscEcSurface, DriverShortNameMapsToQuirkFamily)
{
    using LibreSCRS::Plugin::Internal::FamilyId;
    EXPECT_EQ(LibreSCRS::OpenSc::familyFromDriverShortName("srbeid2"), FamilyId::AppletSuiteGen2);
    EXPECT_EQ(LibreSCRS::OpenSc::familyFromDriverShortName("srbeid"), FamilyId::CurrentLkCardEdge);
    EXPECT_EQ(LibreSCRS::OpenSc::familyFromDriverShortName("PIV-II"), FamilyId::Piv);
    EXPECT_EQ(LibreSCRS::OpenSc::familyFromDriverShortName(nullptr), FamilyId::Unknown);
    EXPECT_EQ(LibreSCRS::OpenSc::familyFromDriverShortName("cardos"), FamilyId::Unknown);
}

// ── EC key agreement and ECDSA: everything refusable is refused off-card ───

struct EcKeyObject
{
    explicit EcKeyObject(std::size_t fieldLengthBits, int userConsent = 0)
    {
        info.field_length = fieldLengthBits;
        info.usage = SC_PKCS15_PRKEY_USAGE_DERIVE | SC_PKCS15_PRKEY_USAGE_SIGN;
        object.type = SC_PKCS15_TYPE_PRKEY_EC;
        object.user_consent = userConsent;
        object.data = &info;
    }
    EcKeyObject(const EcKeyObject&) = delete;
    EcKeyObject& operator=(const EcKeyObject&) = delete;

    sc_pkcs15_prkey_info_t info{};
    sc_pkcs15_object_t object{};
};

std::vector<std::uint8_t> uncompressedPoint(std::size_t fieldBytes)
{
    std::vector<std::uint8_t> point(1 + 2 * fieldBytes, 0x3C);
    point[0] = 0x04;
    return point;
}

// What the card's driver advertises for an EC key of that field: raw ECDH.
constexpr unsigned long kCardEcdh = SC_ALGORITHM_ECDH_CDH_RAW;

TEST(OpenscEcSurface, CanDeriveNeedsAnEcKeyTheDeriveBitAFieldLengthAndTheCardsEcdh)
{
    using LibreSCRS::OpenSc::canDeriveWith;
    EcKeyObject key(384);
    EXPECT_TRUE(canDeriveWith(key.object, kCardEcdh));
    EXPECT_FALSE(canDeriveWith(key.object, SC_ALGORITHM_ECDSA_RAW))
        << "the driver signs with the key but has no ECDH: derive would fail after the PIN";
    EXPECT_FALSE(canDeriveWith(key.object, 0)) << "no algorithm for this field on the card";

    key.info.usage = SC_PKCS15_PRKEY_USAGE_SIGN;
    EXPECT_FALSE(canDeriveWith(key.object, kCardEcdh)) << "no derive bit";

    key.info.usage = SC_PKCS15_PRKEY_USAGE_DERIVE;
    key.info.field_length = 0;
    EXPECT_FALSE(canDeriveWith(key.object, kCardEcdh)) << "no field length: no buffer, no curve width";

    key.info.field_length = 384;
    key.object.type = SC_PKCS15_TYPE_PRKEY_RSA;
    EXPECT_FALSE(canDeriveWith(key.object, kCardEcdh)) << "not an EC key";
}

TEST(OpenscEcSurface, NoCardAdvertisesNothing)
{
    EXPECT_EQ(LibreSCRS::OpenSc::ecAlgorithmFlags(nullptr, 384), 0UL);
}

// sc_card_find_ec_alg reads only the card's algorithm table: one entry per
// field length, and the flags are that entry's -- the same lookup the derive
// and sign paths make.
TEST(OpenscEcSurface, FlagsComeFromTheEntryForTheKeysField)
{
    sc_algorithm_info_t algorithms[3]{};
    algorithms[0].algorithm = SC_ALGORITHM_RSA;
    algorithms[0].key_length = 384;
    algorithms[0].flags = SC_ALGORITHM_RSA_RAW;
    algorithms[1].algorithm = SC_ALGORITHM_EC;
    algorithms[1].key_length = 256;
    algorithms[1].flags = SC_ALGORITHM_ECDSA_RAW;
    algorithms[2].algorithm = SC_ALGORITHM_EC;
    algorithms[2].key_length = 384;
    algorithms[2].flags = SC_ALGORITHM_ECDSA_RAW | SC_ALGORITHM_ECDH_CDH_RAW;
    sc_card_t card{};
    card.algorithms = algorithms;
    card.algorithm_count = 3;

    using LibreSCRS::OpenSc::ecAlgorithmFlags;
    EXPECT_EQ(ecAlgorithmFlags(&card, 384),
              static_cast<unsigned long>(SC_ALGORITHM_ECDSA_RAW | SC_ALGORITHM_ECDH_CDH_RAW));
    EXPECT_EQ(ecAlgorithmFlags(&card, 256), static_cast<unsigned long>(SC_ALGORITHM_ECDSA_RAW));
    EXPECT_EQ(ecAlgorithmFlags(&card, 521), 0UL) << "no entry for that field";
    EXPECT_EQ(ecAlgorithmFlags(&card, 0), 0UL) << "no field length";

    EcKeyObject key(384);
    EXPECT_TRUE(LibreSCRS::OpenSc::canDeriveWith(key.object, ecAlgorithmFlags(&card, 384)));
    key.info.field_length = 256;
    EXPECT_FALSE(LibreSCRS::OpenSc::canDeriveWith(key.object, ecAlgorithmFlags(&card, 256)))
        << "the driver signs over P-256 but has no ECDH there";
}

// ECDH_RAW is a mechanism decipher knows: without a bound session it fails as
// any key operation does, not as NotImplemented. (Where it is routed is not
// proved here.)
TEST(OpenscEcdh, EcdhRawIsNotRefusedAsAnUnknownMechanism)
{
    PluginHandle h;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("ChannelTestReader");
    using LibreSCRS::Plugin::DecipherMechanism;
    using LibreSCRS::Plugin::DecipherResultOutcome;
    const auto point = uncompressedPoint(48);

    EXPECT_EQ(h.plugin->decipher(*session, KeyId{}, point, DecipherMechanism::ECDH_RAW).outcome,
              DecipherResultOutcome::PluginError);
    EXPECT_EQ(h.plugin->decipher(*session, KeyId{}, point, static_cast<DecipherMechanism>(0x7F)).outcome,
              DecipherResultOutcome::NotImplemented)
        << "a mechanism this plugin does not know";
}

// 04 opens both the raw point and its DER OCTET STRING wrapper (04 61 04 ...),
// so length decides; 02/03 are compressed points, 00 is the point at infinity.
TEST(OpenscEcSurface, PeerPointMustBeUncompressedOfTheKeysWidth)
{
    using LibreSCRS::OpenSc::isUncompressedPeerPoint;
    EXPECT_TRUE(isUncompressedPeerPoint(uncompressedPoint(48), 384));
    EXPECT_TRUE(isUncompressedPeerPoint(uncompressedPoint(32), 256));
    EXPECT_TRUE(isUncompressedPeerPoint(uncompressedPoint(66), 521)) << "133 bytes for P-521";

    EXPECT_FALSE(isUncompressedPeerPoint(uncompressedPoint(32), 384)) << "another curve's width";
    auto wrapped = uncompressedPoint(48);
    wrapped.insert(wrapped.begin(), {0x04, 0x61});
    EXPECT_FALSE(isUncompressedPeerPoint(wrapped, 384)) << "DER-wrapped point";
    for (const std::uint8_t lead : {std::uint8_t{0x02}, std::uint8_t{0x03}, std::uint8_t{0x00}}) {
        auto point = uncompressedPoint(48);
        point[0] = lead;
        EXPECT_FALSE(isUncompressedPeerPoint(point, 384)) << "leading byte " << static_cast<int>(lead);
    }
    EXPECT_FALSE(isUncompressedPeerPoint(std::vector<std::uint8_t>{0x00}, 384));
    EXPECT_FALSE(isUncompressedPeerPoint(uncompressedPoint(48), 0)) << "no field length";
}

TEST(OpenscEcdh, DerivesWithCdhRawIntoAFieldWideBuffer)
{
    EcKeyObject key(384);
    OpenSCSession session;
    const auto point = uncompressedPoint(48);
    unsigned long seenFlags = 0;
    std::size_t seenCapacity = 0;
    std::vector<std::uint8_t> seenIn;
    LibreSCRS::Plugin::DecipherResult result;

    const auto refused =
        LibreSCRS::OpenSc::deriveEcdhBound(session, pinRow(), key.object, kCardEcdh, point, result,
                                           [&](unsigned long flags, const std::uint8_t* in, std::size_t inLength,
                                               std::uint8_t* out, std::size_t* outLength) {
                                               seenFlags = flags;
                                               seenCapacity = *outLength;
                                               seenIn.assign(in, in + inLength);
                                               std::fill_n(out, 48, std::uint8_t{0xC3});
                                               *outLength = 48;
                                               return 48;
                                           });

    EXPECT_FALSE(refused.has_value());
    EXPECT_EQ(seenFlags, static_cast<unsigned long>(SC_ALGORITHM_ECDH_CDH_RAW))
        << "the flag OpenSC's own C_DeriveKey passes";
    EXPECT_EQ(seenCapacity, 48U) << "a smaller buffer is a size query that never asks the card";
    EXPECT_EQ(seenIn, point);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.plaintext, std::vector<std::uint8_t>(48, 0xC3));
}

TEST(OpenscEcdh, BadPointOrUnknownFieldNeverReachesTheCard)
{
    OpenSCSession session;
    bool called = false;
    const auto derive = [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t*) {
        called = true;
        return 48;
    };

    EcKeyObject key(384);
    auto compressed = uncompressedPoint(48);
    compressed[0] = 0x02;
    LibreSCRS::Plugin::DecipherResult result;
    EXPECT_FALSE(
        LibreSCRS::OpenSc::deriveEcdhBound(session, pinRow(), key.object, kCardEcdh, compressed, result, derive)
            .has_value());
    EXPECT_FALSE(called);
    EXPECT_FALSE(result.ok());

    EcKeyObject unknownField(0);
    EXPECT_FALSE(LibreSCRS::OpenSc::deriveEcdhBound(session, pinRow(), unknownField.object, kCardEcdh,
                                                    uncompressedPoint(48), result, derive)
                     .has_value());
    EXPECT_FALSE(called) << "no field length: refused before the card";
    EXPECT_FALSE(result.ok());
}

// sc_pkcs15_derive answers 0 for a size query and for a key the card keeps
// on board: no secret came back, so it is never a result.
TEST(OpenscEcdh, SizeQueryOrShortSecretIsNeverOk)
{
    struct Answer
    {
        int rc;
        std::size_t length;
    };
    for (const auto answer : {Answer{0, 48}, Answer{47, 47}, Answer{-1, 48}}) {
        SCOPED_TRACE(answer.rc);
        EcKeyObject key(384);
        OpenSCSession session;
        LibreSCRS::Plugin::DecipherResult result;
        (void)LibreSCRS::OpenSc::deriveEcdhBound(
            session, pinRow(), key.object, kCardEcdh, uncompressedPoint(48), result,
            [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t* outLength) {
                *outLength = answer.length;
                return answer.rc;
            });
        EXPECT_FALSE(result.ok());
        EXPECT_TRUE(result.plaintext.empty());
    }
}

TEST(OpenscEcdh, PerOperationKeyWithoutAPinNeverDerives)
{
    EcKeyObject key(384, /*userConsent=*/1);
    OpenSCSession session; // no PIN deposited
    bool called = false;
    LibreSCRS::Plugin::DecipherResult result;

    const auto refused = LibreSCRS::OpenSc::deriveEcdhBound(
        session, pinRow(), key.object, kCardEcdh, uncompressedPoint(48), result,
        [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t*) {
            called = true;
            return 48;
        });

    EXPECT_FALSE(called);
    ASSERT_TRUE(refused.has_value());
    EXPECT_EQ(LibreSCRS::OpenSc::decipherOutcomeForRefusedPin(refused->rc),
              LibreSCRS::Plugin::DecipherResultOutcome::PluginError);
}

// The derive runs inside runUnderChannel's card transaction, where the
// deposited PIN's VERIFY runs too (OpenscOperationPin above).
TEST(OpenscEcdh, DeriveRunsInsideTheCardTransaction)
{
    RawSessionFixture f;
    EcKeyObject key(384);
    bool held = false;
    LibreSCRS::Plugin::DecipherResult result;

    (void)LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& s) {
        (void)LibreSCRS::OpenSc::deriveEcdhBound(
            s, pinRow(), key.object, kCardEcdh, uncompressedPoint(48), result,
            [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t* out, std::size_t* outLength) {
                held = f.conn.isTransactionHeld();
                std::fill_n(out, *outLength, std::uint8_t{0x5A});
                return static_cast<int>(*outLength);
            });
    });

    EXPECT_TRUE(held);
    EXPECT_TRUE(result.ok());
}

// A key the card does not let derive, or a card whose driver has no raw ECDH
// for the key's field, is refused before the PIN rule: for this per-operation
// key without a PIN that rule would answer RefusedPin, and with a PIN it
// would spend a try on an operation that cannot run.
TEST(OpenscEcdh, KeyTheCardCannotDeriveWithNeverReachesThePin)
{
    OpenSCSession session; // no PIN deposited
    bool called = false;
    const auto derive = [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t*) {
        called = true;
        return 48;
    };
    LibreSCRS::Plugin::DecipherResult result;

    EcKeyObject signOnly(384, /*userConsent=*/1);
    signOnly.info.usage = SC_PKCS15_PRKEY_USAGE_SIGN;
    EXPECT_FALSE(LibreSCRS::OpenSc::deriveEcdhBound(session, pinRow(), signOnly.object, kCardEcdh,
                                                    uncompressedPoint(48), result, derive)
                     .has_value())
        << "no derive bit";

    EcKeyObject key(384, /*userConsent=*/1);
    EXPECT_FALSE(LibreSCRS::OpenSc::deriveEcdhBound(session, pinRow(), key.object, SC_ALGORITHM_ECDSA_RAW,
                                                    uncompressedPoint(48), result, derive)
                     .has_value())
        << "no raw ECDH on the card";

    EXPECT_FALSE(called);
    EXPECT_FALSE(result.ok());
}

namespace {

/// One EC key of a card whose driver agrees keys over the key's field, in a
/// session whose table row for it is made as the plugin makes it. A PIN
/// object guards the key, and the session's PKCS#15 binding holds no object:
/// a key taken as far as its PIN is refused there, for a PIN not found.
/// Nothing stands behind the card, so nothing can be sent to it.
struct EcKeySession
{
    explicit EcKeySession(unsigned int usage) : key(384)
    {
        key.info.usage = usage;
        key.object.auth_id.len = 1;
        key.object.auth_id.value[0] = 0x01;
        pinInfo.auth_id = key.object.auth_id;
        pinObject.type = SC_PKCS15_TYPE_AUTH_PIN;
        pinObject.data = &pinInfo;
        algorithm.algorithm = SC_ALGORITHM_EC;
        algorithm.key_length = 384;
        algorithm.flags = SC_ALGORITHM_ECDSA_RAW | SC_ALGORITHM_ECDH_CDH_RAW;
        card.algorithms = &algorithm;
        card.algorithm_count = 1;
        cardEcFlags = LibreSCRS::OpenSc::ecAlgorithmFlags(&card, 384);
        const LibreSCRS::OpenSc::PinTableRow pins[]{{rowPin(), &pinObject}};
        row = LibreSCRS::OpenSc::keyPolicyOf(key.object, pins, cardEcFlags, /*cardRsaFlags=*/0);
        row.id.bytes.fill(0xEC);
        row.publicKey = {0x30, 0x00};
        session.card = &card;
        session.p15card = &noObjects;
        session.keyTable = LibreSCRS::Plugin::Internal::PairingTable{{row}, {0}, {}};
        session.keyObjects = {&key.object};
    }
    ~EcKeySession()
    {
        // Not bindings of OpenSC's: nothing to unbind at teardown.
        session.card = nullptr;
        session.p15card = nullptr;
    }
    EcKeySession(const EcKeySession&) = delete;
    EcKeySession& operator=(const EcKeySession&) = delete;

    EcKeyObject key;
    sc_pkcs15_auth_info_t pinInfo{};
    sc_pkcs15_object_t pinObject{};
    sc_algorithm_info_t algorithm{};
    sc_card_t card{};
    sc_pkcs15_card_t noObjects{};
    unsigned long cardEcFlags = 0;
    KeyData row;
    OpenSCSession session;
};

} // namespace

// A key the card lets sign and nothing else is described as one that agrees
// on no key, and never does: by the table the session keeps, before any
// channel, and again where the key is resolved, before its PIN is looked for.
// The PIN deposited for it stays where it was.
TEST(OpenscEcdh, KeyWithoutADeriveUsageNeverDerives)
{
    using LibreSCRS::OpenSc::KeyOperation;
    using LibreSCRS::Plugin::DecipherMechanism;
    EcKeySession card(SC_PKCS15_PRKEY_USAGE_SIGN);
    ASSERT_EQ(card.row.protection, KeyProtection::Pin);
    ASSERT_TRUE(card.row.pin.has_value());
    EXPECT_FALSE(card.row.canDerive);
    EXPECT_TRUE(card.row.canSign);
    card.session.pinDeposits.insert_or_assign(*card.row.pin, somePin());

    EXPECT_TRUE(LibreSCRS::OpenSc::keptTableRefuses(card.session, card.row.id, KeyOperation::Derive));
    EXPECT_FALSE(LibreSCRS::OpenSc::keptTableRefuses(card.session, card.row.id, KeyOperation::Sign));
    EXPECT_FALSE(LibreSCRS::OpenSc::keptTableRefuses(card.session, card.row.id))
        << "the key is there, and its PIN known";

    LibreSCRS::Plugin::DecipherResult result;
    EXPECT_FALSE(LibreSCRS::OpenSc::decipherWithKey(card.session, card.row.id, DecipherMechanism::ECDH_RAW,
                                                    uncompressedPoint(48), result)
                     .has_value())
        << "the key was taken as far as its PIN";
    EXPECT_FALSE(result.ok());

    // The row the host was shown decides: a key object that by itself would
    // pass is refused all the same, and no PIN is looked for.
    card.key.info.usage |= SC_PKCS15_PRKEY_USAGE_DERIVE;
    ASSERT_TRUE(LibreSCRS::OpenSc::canDeriveWith(card.key.object, card.cardEcFlags));
    EXPECT_FALSE(LibreSCRS::OpenSc::decipherWithKey(card.session, card.row.id, DecipherMechanism::ECDH_RAW,
                                                    uncompressedPoint(48), result)
                     .has_value())
        << "the key was taken as far as its PIN";
    EXPECT_FALSE(result.ok());

    ASSERT_EQ(card.session.pinDeposits.size(), 1U);
    EXPECT_EQ(card.session.pinDeposits.at(*card.row.pin).view(), somePin().view());
}

// Control: the derive bit alone makes a key that agrees on a key -- and one
// that does not sign.
TEST(OpenscEcdh, KeyWithOnlyADeriveUsageDerives)
{
    using LibreSCRS::OpenSc::KeyOperation;
    using LibreSCRS::Plugin::DecipherMechanism;
    EcKeySession card(SC_PKCS15_PRKEY_USAGE_DERIVE);
    ASSERT_TRUE(card.row.pin.has_value());
    EXPECT_TRUE(card.row.canDerive);
    EXPECT_FALSE(card.row.canSign);
    EXPECT_FALSE(LibreSCRS::OpenSc::keptTableRefuses(card.session, card.row.id, KeyOperation::Derive));
    EXPECT_TRUE(LibreSCRS::OpenSc::keptTableRefuses(card.session, card.row.id, KeyOperation::Sign));

    // With its row the key derives.
    LibreSCRS::Plugin::DecipherResult result;
    const auto refused = LibreSCRS::OpenSc::deriveEcdhBound(
        card.session, card.row, card.key.object, card.cardEcFlags, uncompressedPoint(48), result,
        [](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t* out, std::size_t* outLength) {
            std::fill_n(out, 48, std::uint8_t{0xC3});
            *outLength = 48;
            return 48;
        });
    EXPECT_FALSE(refused.has_value());
    ASSERT_EQ(result.outcome, LibreSCRS::Plugin::DecipherResultOutcome::Ok);
    EXPECT_EQ(result.plaintext, std::vector<std::uint8_t>(48, 0xC3));

    // And by its identity it is taken as far as its PIN, which this card has
    // no object for.
    card.session.pinDeposits.insert_or_assign(*card.row.pin, somePin());
    LibreSCRS::Plugin::DecipherResult taken;
    EXPECT_TRUE(LibreSCRS::OpenSc::decipherWithKey(card.session, card.row.id, DecipherMechanism::ECDH_RAW,
                                                   uncompressedPoint(48), taken)
                    .has_value());
    EXPECT_FALSE(taken.ok());
}

// ── RSA: every PKCS#1 v1.5 mechanism the module's slot signs ─────────────

struct RsaKeyObject
{
    explicit RsaKeyObject(std::size_t modulusBits)
    {
        info.modulus_length = modulusBits;
        info.usage = SC_PKCS15_PRKEY_USAGE_SIGN;
        object.type = SC_PKCS15_TYPE_PRKEY_RSA;
        object.data = &info;
    }
    RsaKeyObject(const RsaKeyObject&) = delete;
    RsaKeyObject& operator=(const RsaKeyObject&) = delete;

    sc_pkcs15_prkey_info_t info{};
    sc_pkcs15_object_t object{};
};

// What the card's driver advertises for an RSA key of that size: the raw
// operation and nothing else, so every padding is OpenSC's on the host.
constexpr unsigned long kCardRsaRaw = SC_ALGORITHM_RSA_RAW;

TEST(OpenscRsa, RawMessageMechanismsAreNotRefusedAsUnknown)
{
    // No claim on this session, so a mechanism the plugin signs fails for that
    // reason; one it does not know is turned away before it looks.
    PluginHandle h;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("ChannelTestReader");
    using LibreSCRS::Plugin::SignMechanism;
    using LibreSCRS::Plugin::SignResultOutcome;
    const std::vector<std::uint8_t> message{'m', 's', 'g'};

    for (const auto mechanism :
         {SignMechanism::RSA_SHA1, SignMechanism::RSA_SHA256, SignMechanism::RSA_SHA384, SignMechanism::RSA_SHA512}) {
        SCOPED_TRACE(static_cast<int>(mechanism));
        EXPECT_EQ(h.plugin->sign(*session, KeyId{}, message, mechanism).outcome, SignResultOutcome::PluginError);
    }
    // RSASSA-PSS is signed too; its input is the digest of its hash.
    for (const auto mechanism :
         {SignMechanism::RSA_PSS_SHA256, SignMechanism::RSA_PSS_SHA384, SignMechanism::RSA_PSS_SHA512}) {
        SCOPED_TRACE(static_cast<int>(mechanism));
        const std::vector<std::uint8_t> digest(LibreSCRS::Plugin::Internal::rsaPssDigestLength(mechanism).value(),
                                               0xAB);
        EXPECT_EQ(h.plugin->sign(*session, KeyId{}, digest, mechanism).outcome, SignResultOutcome::PluginError);
    }
    EXPECT_EQ(h.plugin->sign(*session, KeyId{}, message, static_cast<SignMechanism>(0x7F)).outcome,
              SignResultOutcome::NotImplemented)
        << "a mechanism this plugin does not know";
}

TEST(OpenscRsa, RawMessageReachesTheCardAsTheDigestInfoOverItsHash)
{
    // What libopensc is handed for RSA_PKCS and RSA_SHA*: the DigestInfo, built
    // on the host for a raw message, padded by OpenSC, no hashing on the card.
    using LibreSCRS::Internal::Crypto::DigestInfoHash;
    using LibreSCRS::Plugin::SignMechanism;
    const std::vector<std::uint8_t> message{'t', 'o', ' ', 's', 'i', 'g', 'n'};
    const struct
    {
        SignMechanism mechanism;
        std::vector<std::uint8_t> expected;
    } cases[] = {
        {SignMechanism::RSA_PKCS, message},
        {SignMechanism::RSA_SHA1, LibreSCRS::Internal::Crypto::digestInfoOf(DigestInfoHash::Sha1, message)},
        {SignMechanism::RSA_SHA256, LibreSCRS::Internal::Crypto::digestInfoOf(DigestInfoHash::Sha256, message)},
        {SignMechanism::RSA_SHA384, LibreSCRS::Internal::Crypto::digestInfoOf(DigestInfoHash::Sha384, message)},
        {SignMechanism::RSA_SHA512, LibreSCRS::Internal::Crypto::digestInfoOf(DigestInfoHash::Sha512, message)},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(static_cast<int>(c.mechanism));
        RsaKeyObject key(2048);
        OpenSCSession session;
        unsigned long seenFlags = 0;
        std::vector<std::uint8_t> seenInput;
        std::size_t seenCapacity = 0;
        LibreSCRS::Plugin::SignResult result;

        (void)LibreSCRS::OpenSc::signRsaBound(session, pinRow(), key.object, kCardRsaRaw, c.mechanism, message, result,
                                              [&](unsigned long flags, const std::uint8_t* in, std::size_t inLength,
                                                  std::uint8_t* out, std::size_t outLength) {
                                                  seenFlags = flags;
                                                  seenInput.assign(in, in + inLength);
                                                  seenCapacity = outLength;
                                                  std::fill_n(out, outLength, std::uint8_t{0x5A});
                                                  return static_cast<int>(outLength);
                                              });

        EXPECT_EQ(seenFlags,
                  static_cast<unsigned long>(SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_01 | SC_ALGORITHM_RSA_HASH_NONE));
        EXPECT_EQ(seenInput, c.expected);
        EXPECT_EQ(seenCapacity, 256U);
        ASSERT_TRUE(result.ok());
        EXPECT_EQ(result.signature.size(), 256U);
    }
}

// ── RSASSA-PSS: OpenSC builds the block, the card only exponentiates ──────

struct PssCase
{
    LibreSCRS::Plugin::SignMechanism mechanism;
    std::size_t hashBytes;
    unsigned long flags;
    const EVP_MD* (*md)();
};

const PssCase kPssCases[] = {
    {LibreSCRS::Plugin::SignMechanism::RSA_PSS_SHA256, 32,
     SC_ALGORITHM_RSA_PAD_PSS | SC_ALGORITHM_RSA_HASH_SHA256 | SC_ALGORITHM_MGF1_SHA256, &EVP_sha256},
    {LibreSCRS::Plugin::SignMechanism::RSA_PSS_SHA384, 48,
     SC_ALGORITHM_RSA_PAD_PSS | SC_ALGORITHM_RSA_HASH_SHA384 | SC_ALGORITHM_MGF1_SHA384, &EVP_sha384},
    {LibreSCRS::Plugin::SignMechanism::RSA_PSS_SHA512, 64,
     SC_ALGORITHM_RSA_PAD_PSS | SC_ALGORITHM_RSA_HASH_SHA512 | SC_ALGORITHM_MGF1_SHA512, &EVP_sha512},
};

// A digest whose every byte differs, so a truncated, reordered or re-hashed
// input cannot pass for it.
std::vector<std::uint8_t> countingDigest(std::size_t length)
{
    std::vector<std::uint8_t> digest(length);
    for (std::size_t i = 0; i < length; ++i)
        digest[i] = static_cast<std::uint8_t>(0xA0 + i);
    return digest;
}

TEST(OpenscRsaPss, DigestReachesTheCardUnchangedWithThePssFlagsOfItsHash)
{
    for (const auto& c : kPssCases) {
        SCOPED_TRACE(static_cast<int>(c.mechanism));
        RsaKeyObject key(2048);
        OpenSCSession session;
        const auto digest = countingDigest(c.hashBytes);
        unsigned long seenFlags = 0;
        std::vector<std::uint8_t> seenInput;
        std::size_t seenCapacity = 0;
        LibreSCRS::Plugin::SignResult result;

        (void)LibreSCRS::OpenSc::signRsaBound(session, pinRow(), key.object, kCardRsaRaw, c.mechanism, digest, result,
                                              [&](unsigned long flags, const std::uint8_t* in, std::size_t inLength,
                                                  std::uint8_t* out, std::size_t outLength) {
                                                  seenFlags = flags;
                                                  seenInput.assign(in, in + inLength);
                                                  seenCapacity = outLength;
                                                  std::fill_n(out, outLength, std::uint8_t{0x5A});
                                                  return static_cast<int>(outLength);
                                              });

        EXPECT_EQ(seenFlags, c.flags) << "PSS padding, the digest's hash and MGF1 over the same hash, nothing else";
        EXPECT_EQ(seenInput, digest) << "the digest goes in as given: no DigestInfo, no second hash";
        EXPECT_EQ(seenCapacity, 256U);
        ASSERT_TRUE(result.ok());
        EXPECT_EQ(result.signature.size(), 256U);
    }
}

TEST(OpenscRsaPss, WhatCannotBeSignedNeverReachesThePinOrTheCard)
{
    using LibreSCRS::Plugin::SignMechanism;
    OpenSCSession session;
    bool called = false;
    const auto compute = [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t outLength) {
        called = true;
        return static_cast<int>(outLength);
    };
    LibreSCRS::Plugin::SignResult result;
    const auto sign = [&](const RsaKeyObject& key, unsigned long cardRsaFlags, SignMechanism mechanism,
                          std::size_t inputBytes) {
        called = false; // each refusal is judged on its own
        (void)LibreSCRS::OpenSc::signRsaBound(session, pinRow(), key.object, cardRsaFlags, mechanism,
                                              countingDigest(inputBytes), result, compute);
    };

    RsaKeyObject key(2048);
    for (const std::size_t wrong : {std::size_t{31}, std::size_t{33}, std::size_t{20}, std::size_t{0}}) {
        sign(key, kCardRsaRaw, SignMechanism::RSA_PSS_SHA256, wrong);
        EXPECT_FALSE(called) << wrong << " bytes is no SHA-256 digest";
    }
    sign(key, kCardRsaRaw, SignMechanism::RSA_PSS_SHA384, 32);
    EXPECT_FALSE(called) << "a SHA-256 digest under the SHA-384 mechanism";
    sign(key, kCardRsaRaw, SignMechanism::RSA_PSS_SHA512, 48);
    EXPECT_FALSE(called) << "a SHA-384 digest under the SHA-512 mechanism";

    RsaKeyObject noModulus(0);
    sign(noModulus, kCardRsaRaw, SignMechanism::RSA_PSS_SHA256, 32);
    EXPECT_FALSE(called) << "no modulus: no block size";

    // RFC 8017 9.1.1 step 3: the block must hold the hash, a salt as long, and
    // two more bytes. 128 < 2 * 64 + 2.
    RsaKeyObject small(1024);
    sign(small, kCardRsaRaw, SignMechanism::RSA_PSS_SHA512, 64);
    EXPECT_FALSE(called) << "RSA-1024 cannot hold a SHA-512 PSS block";

    sign(key, SC_ALGORITHM_RSA_PAD_PKCS1, SignMechanism::RSA_PSS_SHA256, 32);
    EXPECT_FALSE(called) << "no raw RSA on the card: OpenSC would refuse after the PIN";
    sign(key, 0, SignMechanism::RSA_PSS_SHA256, 32);
    EXPECT_FALSE(called) << "no algorithm for this key size on the card";
    sign(key, kCardRsaRaw | SC_ALGORITHM_RSA_PAD_PSS, SignMechanism::RSA_PSS_SHA256, 32);
    EXPECT_FALSE(called) << "a card that pads PSS itself picks its own salt";

    key.info.usage = SC_PKCS15_PRKEY_USAGE_DECRYPT;
    sign(key, kCardRsaRaw, SignMechanism::RSA_PSS_SHA256, 32);
    EXPECT_FALSE(called) << "a key the card does not let sign";
    EXPECT_FALSE(result.ok());

    // Control: the same double is reached by a request that can be signed.
    key.info.usage = SC_PKCS15_PRKEY_USAGE_SIGN;
    sign(key, kCardRsaRaw, SignMechanism::RSA_PSS_SHA256, 32);
    EXPECT_TRUE(called) << "the control must reach the card, or the assertions above prove nothing";
}

TEST(OpenscRsaPss, CanSignPssNeedsASigningRsaKeyAndACardThatOnlyDoesRawRsa)
{
    using LibreSCRS::OpenSc::canSignPssWith;
    RsaKeyObject key(2048);
    EXPECT_TRUE(canSignPssWith(key.object, kCardRsaRaw));
    EXPECT_TRUE(canSignPssWith(key.object, kCardRsaRaw | SC_ALGORITHM_RSA_PAD_PKCS1))
        << "a PKCS#1 padding the card also offers takes nothing away";
    EXPECT_FALSE(canSignPssWith(key.object, kCardRsaRaw | SC_ALGORITHM_RSA_PAD_PSS))
        << "a card that pads PSS itself picks its own salt";
    EXPECT_FALSE(canSignPssWith(key.object, SC_ALGORITHM_RSA_PAD_PKCS1))
        << "no raw RSA: OpenSC cannot hand the card a block it padded";
    EXPECT_FALSE(canSignPssWith(key.object, 0)) << "no algorithm for this key size on the card";

    for (const unsigned int usage : {static_cast<unsigned int>(SC_PKCS15_PRKEY_USAGE_SIGNRECOVER),
                                     static_cast<unsigned int>(SC_PKCS15_PRKEY_USAGE_NONREPUDIATION)}) {
        key.info.usage = usage;
        EXPECT_TRUE(canSignPssWith(key.object, kCardRsaRaw)) << "usage " << usage << " signs";
    }
    key.info.usage = SC_PKCS15_PRKEY_USAGE_DECRYPT | SC_PKCS15_PRKEY_USAGE_UNWRAP;
    EXPECT_FALSE(canSignPssWith(key.object, kCardRsaRaw)) << "no signing usage";

    key.info.usage = SC_PKCS15_PRKEY_USAGE_SIGN;
    key.info.modulus_length = 0;
    EXPECT_FALSE(canSignPssWith(key.object, kCardRsaRaw)) << "no modulus: no block size";

    EcKeyObject ecKey(384);
    EXPECT_FALSE(canSignPssWith(ecKey.object, kCardRsaRaw)) << "not an RSA key";
}

// sc_card_find_rsa_alg reads only the card's algorithm table: one entry per
// key size, and the flags are that entry's -- the lookup
// sc_pkcs15_compute_signature makes for the key it signs with.
TEST(OpenscRsaPss, FlagsComeFromTheEntryForTheKeysSize)
{
    sc_algorithm_info_t algorithms[3]{};
    algorithms[0].algorithm = SC_ALGORITHM_EC;
    algorithms[0].key_length = 2048;
    algorithms[0].flags = SC_ALGORITHM_ECDSA_RAW;
    algorithms[1].algorithm = SC_ALGORITHM_RSA;
    algorithms[1].key_length = 2048;
    algorithms[1].flags = SC_ALGORITHM_RSA_RAW;
    algorithms[2].algorithm = SC_ALGORITHM_RSA;
    algorithms[2].key_length = 3072;
    algorithms[2].flags = SC_ALGORITHM_RSA_RAW | SC_ALGORITHM_RSA_PAD_PSS;
    sc_card_t card{};
    card.algorithms = algorithms;
    card.algorithm_count = 3;

    using LibreSCRS::OpenSc::rsaAlgorithmFlags;
    EXPECT_EQ(rsaAlgorithmFlags(&card, 2048), static_cast<unsigned long>(SC_ALGORITHM_RSA_RAW));
    EXPECT_EQ(rsaAlgorithmFlags(&card, 3072),
              static_cast<unsigned long>(SC_ALGORITHM_RSA_RAW | SC_ALGORITHM_RSA_PAD_PSS));
    EXPECT_EQ(rsaAlgorithmFlags(&card, 4096), 0UL) << "no entry for that size";
    EXPECT_EQ(rsaAlgorithmFlags(&card, 0), 0UL) << "no modulus length";
    EXPECT_EQ(rsaAlgorithmFlags(nullptr, 2048), 0UL) << "no card";

    RsaKeyObject key(2048);
    EXPECT_TRUE(LibreSCRS::OpenSc::canSignPssWith(key.object, rsaAlgorithmFlags(&card, 2048)));
    key.info.modulus_length = 3072;
    EXPECT_FALSE(LibreSCRS::OpenSc::canSignPssWith(key.object, rsaAlgorithmFlags(&card, 3072)))
        << "the driver pads PSS itself for that size";
}

namespace {

// The raw RSA private-key operation a card performs on the block it is handed.
std::vector<std::uint8_t> rawRsaPrivate(EVP_PKEY* key, std::span<const std::uint8_t> block)
{
    LibreSCRS::Internal::Crypto::EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(key, nullptr));
    std::size_t length = 0;
    if (!ctx || EVP_PKEY_sign_init(ctx.get()) != 1 || EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_NO_PADDING) != 1 ||
        EVP_PKEY_sign(ctx.get(), nullptr, &length, block.data(), block.size()) != 1)
        return {};
    std::vector<std::uint8_t> signature(length);
    if (EVP_PKEY_sign(ctx.get(), signature.data(), &length, block.data(), block.size()) != 1)
        return {};
    signature.resize(length);
    return signature;
}

} // namespace

// The flags signRsaBound hands OpenSC, taken through OpenSC's own encoder as
// sc_pkcs15_compute_signature does for a card with raw RSA only, and then
// through the private-key operation: the result is RSASSA-PSS with a salt as
// long as the hash and MGF1 over the same hash. It also proves the vendored
// OpenSC was built with its PSS encoder.
TEST(OpenscRsaPss, TheBlockOpenScBuildsIsPssWithASaltAsLongAsTheHash)
{
    LibreSCRS::OpenSc::PluginContext owner;
    sc_context_t* ctx = owner.context();
    ASSERT_NE(ctx, nullptr);
    const auto key = LibreSCRS::TestSupport::makeRsaTestKey();
    const std::size_t modulusBits = static_cast<std::size_t>(EVP_PKEY_get_bits(key.key.get()));
    ASSERT_EQ(modulusBits, 2048U);
    const std::vector<std::uint8_t> message{'t', 'o', ' ', 's', 'i', 'g', 'n'};

    for (const auto& c : kPssCases) {
        SCOPED_TRACE(static_cast<int>(c.mechanism));
        std::vector<std::uint8_t> digest(c.hashBytes);
        unsigned int digestLength = 0;
        ASSERT_EQ(EVP_Digest(message.data(), message.size(), digest.data(), &digestLength, c.md(), nullptr), 1);
        ASSERT_EQ(digestLength, c.hashBytes);

        std::vector<std::uint8_t> block(modulusBits / 8);
        std::size_t blockLength = block.size();
        ASSERT_EQ(sc_pkcs1_encode(ctx, c.flags, digest.data(), digest.size(), block.data(), &blockLength, modulusBits,
                                  nullptr),
                  SC_SUCCESS);
        ASSERT_EQ(blockLength, block.size());
        const auto signature = rawRsaPrivate(key.key.get(), block);
        ASSERT_EQ(signature.size(), block.size());

        EXPECT_TRUE(
            LibreSCRS::Tests::rsaPssVerify(key.key.get(), c.md(), c.md(), RSA_PSS_SALTLEN_DIGEST, digest, signature));
        EXPECT_FALSE(LibreSCRS::Tests::rsaPssVerify(key.key.get(), c.md(), c.md(), 0, digest, signature))
            << "the check does not tell a salt of the hash's length from none";
        const EVP_MD* otherHash = c.md() == EVP_sha256() ? EVP_sha384() : EVP_sha256();
        EXPECT_FALSE(
            LibreSCRS::Tests::rsaPssVerify(key.key.get(), c.md(), otherHash, RSA_PSS_SALTLEN_DIGEST, digest, signature))
            << "MGF1 ran over another hash than the digest's";
    }
}

// ── RSA decryption ────────────────────────────────────────────────────────

TEST(OpenscRsaDecipher, DecryptsWithType02PaddingIntoABlockSizedBuffer)
{
    RsaKeyObject key(2048);
    OpenSCSession session;
    const std::vector<std::uint8_t> ciphertext(256, 0x6B);
    unsigned long seenFlags = 0;
    std::vector<std::uint8_t> seenInput;
    std::size_t seenCapacity = 0;
    LibreSCRS::Plugin::DecipherResult result;

    const auto refused =
        LibreSCRS::OpenSc::decipherRsaBound(session, pinRow(), key.object, ciphertext, result,
                                            [&](unsigned long flags, const std::uint8_t* in, std::size_t inLength,
                                                std::uint8_t* out, std::size_t outLength) {
                                                seenFlags = flags;
                                                seenInput.assign(in, in + inLength);
                                                seenCapacity = outLength;
                                                std::fill_n(out, outLength, std::uint8_t{0xA7});
                                                return 16; // the unpadded plaintext is shorter than the block
                                            });

    EXPECT_FALSE(refused.has_value());
    EXPECT_EQ(seenFlags, static_cast<unsigned long>(SC_ALGORITHM_RSA_PAD_PKCS1_TYPE_02))
        << "the decryption padding: the card runs the raw transform, the host strips";
    EXPECT_EQ(seenInput, ciphertext);
    EXPECT_EQ(seenCapacity, 256U) << "the key's block size";
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.plaintext, std::vector<std::uint8_t>(16, 0xA7)) << "only the bytes the card returned";
}

// A key with no advertised modulus has no block size. It is refused before
// the PIN rule -- for this per-operation key without a PIN that rule would
// answer RefusedPin, and with a PIN it would spend a try -- and the card
// never sees a byte.
TEST(OpenscRsaDecipher, KeyWithoutAModulusNeverReachesThePinOrTheCard)
{
    RsaKeyObject key(0);
    key.object.user_consent = 1;
    OpenSCSession session; // no PIN deposited
    bool called = false;
    LibreSCRS::Plugin::DecipherResult result;

    const auto refused = LibreSCRS::OpenSc::decipherRsaBound(
        session, pinRow(), key.object, std::vector<std::uint8_t>(256, 0x6B), result,
        [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t) {
            called = true;
            return 0;
        });

    EXPECT_FALSE(refused.has_value()) << "refused for the key, not for the PIN";
    EXPECT_FALSE(called);
    EXPECT_FALSE(result.ok());
}

TEST(OpenscRsaDecipher, AnErrorOrACountTheBufferCannotHoldIsNeverOk)
{
    for (const int answer : {-1, 257}) {
        SCOPED_TRACE(answer);
        RsaKeyObject key(2048);
        OpenSCSession session;
        LibreSCRS::Plugin::DecipherResult result;
        (void)LibreSCRS::OpenSc::decipherRsaBound(
            session, pinRow(), key.object, std::vector<std::uint8_t>(256, 0x6B), result,
            [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t) { return answer; });
        EXPECT_FALSE(result.ok());
        EXPECT_TRUE(result.plaintext.empty());
    }
}

TEST(OpenscRsaDecipher, OnTheRowThatReadsStateAnOrdinaryKeyWithoutAPinNeverDeciphers)
{
    for (const bool rowReadsState : {false, true}) {
        SCOPED_TRACE(rowReadsState);
        RsaKeyObject key(2048);
        OpenSCSession session; // no PIN deposited
        session.rowReadsState = rowReadsState;
        bool called = false;
        LibreSCRS::Plugin::DecipherResult result;
        const auto refused = LibreSCRS::OpenSc::decipherRsaBound(
            session, pinRow(), key.object, std::vector<std::uint8_t>(256, 0x6B), result,
            [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t) {
                called = true;
                return 16;
            });
        EXPECT_EQ(called, !rowReadsState);
        EXPECT_EQ(refused.has_value(), rowReadsState);
        EXPECT_EQ(result.ok(), !rowReadsState);
    }
}

TEST(OpenscRsaDecipher, PerOperationKeyWithoutAPinNeverDeciphers)
{
    RsaKeyObject key(2048);
    key.object.user_consent = 1;
    OpenSCSession session; // no PIN deposited
    bool called = false;
    LibreSCRS::Plugin::DecipherResult result;

    const auto refused = LibreSCRS::OpenSc::decipherRsaBound(
        session, pinRow(), key.object, std::vector<std::uint8_t>(256, 0x6B), result,
        [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t) {
            called = true;
            return 16;
        });

    EXPECT_FALSE(called);
    ASSERT_TRUE(refused.has_value());
    EXPECT_FALSE(result.ok());
}

TEST(OpenscEcdsa, UnknownFieldLengthOrNonHashNeverSigns)
{
    OpenSCSession session;
    bool called = false;
    const auto compute = [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t) {
        called = true;
        return 96;
    };
    LibreSCRS::Plugin::SignResult result;

    EcKeyObject unknownField(0);
    (void)LibreSCRS::OpenSc::signEcdsaBound(session, pinRow(), unknownField.object, std::vector<std::uint8_t>(48, 0x01),
                                            result, compute);
    EXPECT_FALSE(called) << "the buffer would be empty";

    EcKeyObject key(384);
    (void)LibreSCRS::OpenSc::signEcdsaBound(session, pinRow(), key.object, std::vector<std::uint8_t>(20, 0x01), result,
                                            compute);
    EXPECT_FALSE(called) << "a SHA-1 length is no ECDSA_SHA* input";
    EXPECT_FALSE(result.ok());
}

TEST(OpenscEcdsa, SignsTheHashIntoAFixedWidthBuffer)
{
    EcKeyObject key(384);
    OpenSCSession session;
    unsigned long seenFlags = 0;
    std::size_t seenCapacity = 0;
    LibreSCRS::Plugin::SignResult result;

    (void)LibreSCRS::OpenSc::signEcdsaBound(
        session, pinRow(), key.object, std::vector<std::uint8_t>(48, 0x01), result,
        [&](unsigned long flags, const std::uint8_t*, std::size_t, std::uint8_t* out, std::size_t outLength) {
            seenFlags = flags;
            seenCapacity = outLength;
            std::fill_n(out, outLength, std::uint8_t{0x77});
            return static_cast<int>(outLength);
        });

    EXPECT_EQ(seenFlags, static_cast<unsigned long>(SC_ALGORITHM_ECDSA_HASH_NONE));
    EXPECT_EQ(seenCapacity, 96U);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.signature.size(), 96U);
}

// A driver writes the fixed-width r || s into the whole buffer and returns
// either its length or 0 (OpenSC's C_Sign reads 0 as "the whole buffer"; EDO
// answers so). Any other positive count is not the contract's r || s, and is
// never returned -- even over a filled buffer.
TEST(OpenscEcdsa, SignatureOfAnotherLengthIsNeverOk)
{
    for (const int rc : {48, 95, 97}) {
        SCOPED_TRACE(rc);
        EcKeyObject key(384);
        OpenSCSession session;
        LibreSCRS::Plugin::SignResult result;

        (void)LibreSCRS::OpenSc::signEcdsaBound(
            session, pinRow(), key.object, std::vector<std::uint8_t>(48, 0x01), result,
            [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t* out, std::size_t outLength) {
                std::fill_n(out, outLength, std::uint8_t{0x77});
                return rc;
            });

        EXPECT_FALSE(result.ok());
        EXPECT_TRUE(result.signature.empty());
    }
}

TEST(OpenscEcdsa, ZeroReturnOverAFilledBufferIsTheSignature)
{
    EcKeyObject key(384);
    OpenSCSession session;
    LibreSCRS::Plugin::SignResult result;

    (void)LibreSCRS::OpenSc::signEcdsaBound(
        session, pinRow(), key.object, std::vector<std::uint8_t>(48, 0x01), result,
        [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t* out, std::size_t outLength) {
            std::fill_n(out, outLength, std::uint8_t{0x77});
            return 0;
        });

    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.signature, std::vector<std::uint8_t>(96, 0x77));
}

// The buffer starts zeroed and neither r nor s of a signature is ever 0, so
// an all-zero half means the driver did not write it -- whatever it returned.
TEST(OpenscEcdsa, HalfTheDriverDidNotWriteIsNeverASignature)
{
    struct Answer
    {
        int rc;
        std::size_t from;
        std::size_t count;
    };
    for (const auto answer :
         {Answer{0, 0, 0}, Answer{0, 0, 48}, Answer{0, 48, 48}, Answer{96, 0, 48}, Answer{96, 48, 48}}) {
        SCOPED_TRACE(testing::Message() << answer.rc << " " << answer.from << "+" << answer.count);
        EcKeyObject key(384);
        OpenSCSession session;
        LibreSCRS::Plugin::SignResult result;

        (void)LibreSCRS::OpenSc::signEcdsaBound(
            session, pinRow(), key.object, std::vector<std::uint8_t>(48, 0x01), result,
            [&](unsigned long, const std::uint8_t*, std::size_t, std::uint8_t* out, std::size_t) {
                std::fill_n(out + answer.from, answer.count, std::uint8_t{0x77});
                return answer.rc;
            });

        EXPECT_FALSE(result.ok());
        EXPECT_TRUE(result.signature.empty());
    }
}

} // namespace

// ── CardEdge qualified-signature key: user_consent supplement ──────────────
//
// The vendored srbeid emulator publishes the AT_SIGNATURE key without
// user_consent. The plugin supplements it at its one binding point.

namespace {

/// A bound-card shape: one driver name, a chain of private-key objects.
struct FakeBinding
{
    explicit FakeBinding(const char* driverShortName)
    {
        driver.short_name = driverShortName;
        card.driver = &driver;
        p15.card = &card;
    }

    /// Appends an RSA private key (or another type) the way an emulator would.
    sc_pkcs15_object_t& addKey(unsigned int type, unsigned int usage, int keyReference)
    {
        auto info = std::make_unique<sc_pkcs15_prkey_info_t>();
        info->usage = usage;
        info->key_reference = keyReference;
        auto object = std::make_unique<sc_pkcs15_object_t>();
        object->type = type;
        object->data = info.get();
        object->user_consent = 0;
        if (tail)
            tail->next = object.get();
        else
            p15.obj_list = object.get();
        tail = object.get();
        infos.push_back(std::move(info));
        objects.push_back(std::move(object));
        return *tail;
    }

    ~FakeBinding()
    {
        p15.obj_list = nullptr; // not OpenSC-allocated: nothing for it to free
    }

    sc_card_driver driver{};
    sc_card_t card{};
    sc_pkcs15_card_t p15{};
    sc_pkcs15_object_t* tail = nullptr;
    std::vector<std::unique_ptr<sc_pkcs15_prkey_info_t>> infos;
    std::vector<std::unique_ptr<sc_pkcs15_object_t>> objects;
};

constexpr unsigned int kSigUsage = SC_PKCS15_PRKEY_USAGE_SIGN | SC_PKCS15_PRKEY_USAGE_NONREPUDIATION;
constexpr unsigned int kKxUsage = SC_PKCS15_PRKEY_USAGE_ENCRYPT | SC_PKCS15_PRKEY_USAGE_DECRYPT |
                                  SC_PKCS15_PRKEY_USAGE_WRAP | SC_PKCS15_PRKEY_USAGE_UNWRAP |
                                  SC_PKCS15_PRKEY_USAGE_SIGN;

} // namespace

// srbeid's NONREPUDIATION key wants its PIN per
// operation; its key-exchange key does not.
TEST(OpenscSrbeidConsent, SigningKeyGetsConsentKeyExchangeKeyDoesNot)
{
    FakeBinding b("srbeid");
    auto& kx = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kKxUsage, 0x6005);
    auto& sig = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x6019);

    LibreSCRS::OpenSc::supplementSrbeidSigningConsent(b.p15);

    EXPECT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(sig)) << "the qualified-signature key signs without a PIN";
    EXPECT_FALSE(LibreSCRS::OpenSc::requiresPerOperationAuth(kx)) << "the key-exchange key must stay lease-governed";
}

// Every container's signature key carries the rule, not just the first.
TEST(OpenscSrbeidConsent, EverySignatureFileOfEveryContainerIsCovered)
{
    FakeBinding b("srbeid");
    auto& first = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x6009);
    auto& second = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x6019);
    auto& third = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x6029);
    LibreSCRS::OpenSc::supplementSrbeidSigningConsent(b.p15);
    EXPECT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(first));
    EXPECT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(second));
    EXPECT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(third));
}

// The rule is the usage alone: a NONREPUDIATION key in a file the emulator's
// naming does not predict (another card platform, a future applet layout) must
// still ask for its PIN -- the safe direction is one prompt more, not one less.
TEST(OpenscSrbeidConsent, SigningUsageUnderAnUnknownFileStillGetsConsent)
{
    FakeBinding b("srbeid");
    auto& unknownFile = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x1234);
    auto& keyExchangeFile = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x6005);
    LibreSCRS::OpenSc::supplementSrbeidSigningConsent(b.p15);
    EXPECT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(unknownFile));
    EXPECT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(keyExchangeFile));
}

// The file number alone decides nothing: a key without NONREPUDIATION stays as
// the emulator published it, even in a signature file.
TEST(OpenscSrbeidConsent, SignatureFileWithoutNonRepudiationIsUntouched)
{
    FakeBinding b("srbeid");
    auto& sigFileNoNr = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, SC_PKCS15_PRKEY_USAGE_SIGN, 0x6009);
    LibreSCRS::OpenSc::supplementSrbeidSigningConsent(b.p15);
    EXPECT_FALSE(LibreSCRS::OpenSc::requiresPerOperationAuth(sigFileNoNr));
}

// Only RSA keys are touched, and a consent value another source already set
// (any level above 1 included) is kept as it is.
TEST(OpenscSrbeidConsent, NonRsaKeyIsUntouchedAndExistingConsentIsKept)
{
    FakeBinding b("srbeid");
    auto& ecKey = b.addKey(SC_PKCS15_TYPE_PRKEY_EC, kSigUsage, 0x6019);
    auto& already = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x6029);
    already.user_consent = 3;
    auto& kx = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kKxUsage, 0x6005);
    LibreSCRS::OpenSc::supplementSrbeidSigningConsent(b.p15);
    EXPECT_FALSE(LibreSCRS::OpenSc::requiresPerOperationAuth(ecKey));
    EXPECT_EQ(already.user_consent, 3);
    EXPECT_FALSE(LibreSCRS::OpenSc::requiresPerOperationAuth(kx));
}

// A marked key never reaches the card without a deposited PIN.
TEST(OpenscSrbeidConsent, SigningKeyDoesNotRunWithoutADepositedPin)
{
    FakeBinding b("srbeid");
    auto& sig = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x6019);
    LibreSCRS::OpenSc::supplementSrbeidSigningConsent(b.p15);
    OpenSCSession session;
    int operated = 0;
    const auto refused = LibreSCRS::OpenSc::verifyDepositedPinThenRun(session, pinRow(), sig, [&] { ++operated; });
    EXPECT_EQ(operated, 0);
    EXPECT_TRUE(refused.has_value());
}

// Controls: the same key shape under any other driver keeps what that card
// declared (card declaration beats an unmeasured override).
TEST(OpenscSrbeidConsent, OtherDriversAreUntouched)
{
    for (const char* driver : {"PIV-II", "srbeid2", "unknown"}) {
        SCOPED_TRACE(driver);
        FakeBinding b(driver);
        auto& sig = b.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x6019);
        LibreSCRS::OpenSc::supplementSrbeidSigningConsent(b.p15);
        EXPECT_FALSE(LibreSCRS::OpenSc::requiresPerOperationAuth(sig));
    }
    // A card with no driver at all must not be dereferenced.
    FakeBinding noDriver("srbeid");
    noDriver.card.driver = nullptr;
    auto& sig = noDriver.addKey(SC_PKCS15_TYPE_PRKEY_RSA, kSigUsage, 0x6019);
    LibreSCRS::OpenSc::supplementSrbeidSigningConsent(noDriver.p15);
    EXPECT_FALSE(LibreSCRS::OpenSc::requiresPerOperationAuth(sig));
}

namespace {

// A CardEdge card that answers just enough for the vendored srbeid driver to
// match and for its PKCS#15 emulator to publish a key-exchange key
// (container 0 -> file 0x6005) and a signature key (container 1 -> 0x6019).
// Both certificate files hold the same certificate.
// A self-signed RSA-1024 certificate (CN=CardEdge Test), served for both keys.
constexpr std::uint8_t kCardEdgeCertDer[] = {
    0x30, 0x82, 0x02, 0x0E, 0x30, 0x82, 0x01, 0x77, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x55, 0x6B, 0x79, 0xC5,
    0x2E, 0x55, 0x89, 0x18, 0x66, 0x97, 0x7B, 0x00, 0x03, 0xE8, 0xCC, 0x52, 0x8C, 0x91, 0x1E, 0xF8, 0x30, 0x0D, 0x06,
    0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x30, 0x18, 0x31, 0x16, 0x30, 0x14, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0C, 0x0D, 0x43, 0x61, 0x72, 0x64, 0x45, 0x64, 0x67, 0x65, 0x20, 0x54, 0x65, 0x73, 0x74,
    0x30, 0x20, 0x17, 0x0D, 0x32, 0x36, 0x31, 0x31, 0x31, 0x39, 0x31, 0x33, 0x34, 0x33, 0x31, 0x38, 0x5A, 0x18, 0x0F,
    0x32, 0x31, 0x32, 0x36, 0x31, 0x30, 0x32, 0x36, 0x31, 0x33, 0x34, 0x33, 0x31, 0x38, 0x5A, 0x30, 0x18, 0x31, 0x16,
    0x30, 0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0D, 0x43, 0x61, 0x72, 0x64, 0x45, 0x64, 0x67, 0x65, 0x20, 0x54,
    0x65, 0x73, 0x74, 0x30, 0x81, 0x9F, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
    0x05, 0x00, 0x03, 0x81, 0x8D, 0x00, 0x30, 0x81, 0x89, 0x02, 0x81, 0x81, 0x00, 0xCD, 0xBC, 0x34, 0xEA, 0x08, 0x89,
    0x3E, 0xA8, 0xAF, 0x22, 0x43, 0x21, 0xBA, 0xB3, 0x53, 0x42, 0x20, 0xD9, 0x0C, 0xAB, 0xAF, 0x9B, 0x6E, 0x52, 0x09,
    0x81, 0xE3, 0xFB, 0x66, 0x4D, 0x6C, 0x8C, 0x6F, 0x25, 0x14, 0xFE, 0xAF, 0x12, 0x85, 0xA4, 0xBE, 0xB5, 0xC7, 0x28,
    0x88, 0xD8, 0x02, 0x75, 0x1C, 0xB1, 0xA5, 0x1D, 0x34, 0xE3, 0x19, 0x0A, 0xF6, 0xB5, 0x55, 0xEA, 0x83, 0x6A, 0x3D,
    0x38, 0x30, 0x62, 0xAF, 0x53, 0x83, 0x88, 0x2E, 0xB3, 0xDD, 0x27, 0x3B, 0xC5, 0x4D, 0x2C, 0xD8, 0xBE, 0x13, 0x9B,
    0xC7, 0xB1, 0x4D, 0xAF, 0xE1, 0xE4, 0x5D, 0x7C, 0x09, 0xE3, 0x9C, 0x15, 0xF7, 0x58, 0x77, 0x90, 0x2F, 0x26, 0x45,
    0xF5, 0x59, 0xB7, 0x7E, 0xC6, 0xFA, 0xAE, 0xE4, 0x03, 0xB0, 0x58, 0x46, 0x85, 0xAA, 0x51, 0xBA, 0xB9, 0x13, 0x07,
    0xC4, 0xBF, 0xD1, 0x89, 0x67, 0xB5, 0x18, 0xB9, 0x02, 0x03, 0x01, 0x00, 0x01, 0xA3, 0x53, 0x30, 0x51, 0x30, 0x1D,
    0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14, 0x48, 0x40, 0x4A, 0x9B, 0x3A, 0x4C, 0x15, 0xCD, 0x67, 0x01,
    0x35, 0xA2, 0x42, 0xDA, 0xE1, 0x7A, 0xDE, 0x8C, 0x5A, 0xF1, 0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x18,
    0x30, 0x16, 0x80, 0x14, 0x48, 0x40, 0x4A, 0x9B, 0x3A, 0x4C, 0x15, 0xCD, 0x67, 0x01, 0x35, 0xA2, 0x42, 0xDA, 0xE1,
    0x7A, 0xDE, 0x8C, 0x5A, 0xF1, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03,
    0x01, 0x01, 0xFF, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x03,
    0x81, 0x81, 0x00, 0x23, 0xCB, 0xD2, 0x94, 0x61, 0x0D, 0x99, 0x05, 0x48, 0x46, 0xE4, 0x45, 0x6C, 0x9D, 0x58, 0xCB,
    0x73, 0xA1, 0x90, 0x35, 0x10, 0x0C, 0x18, 0xDF, 0x5E, 0x22, 0xCE, 0x7A, 0xC7, 0xE9, 0xC4, 0x37, 0xF7, 0x40, 0xE2,
    0xAF, 0x02, 0x81, 0xAF, 0x71, 0x69, 0xF4, 0x45, 0x1F, 0x53, 0x39, 0xA9, 0x35, 0xF2, 0xEF, 0x31, 0x54, 0x50, 0x98,
    0x99, 0x06, 0xB1, 0x5A, 0xB5, 0x9B, 0x6A, 0x2D, 0xAE, 0x9F, 0xBC, 0x59, 0x81, 0x36, 0x6C, 0xEE, 0xD4, 0x18, 0x0E,
    0x4E, 0x8E, 0x3D, 0xF1, 0xE3, 0x15, 0x0C, 0x9D, 0x36, 0x52, 0x5C, 0x3F, 0x9F, 0xD6, 0x82, 0xE9, 0xD5, 0x09, 0xD9,
    0xB2, 0x2B, 0x56, 0x3D, 0xB6, 0x3F, 0x2C, 0x0A, 0x14, 0x80, 0x96, 0x6D, 0x31, 0x46, 0xF5, 0x18, 0xAB, 0x14, 0xB9,
    0x27, 0xE0, 0x01, 0x74, 0x52, 0xDC, 0xDE, 0xEC, 0xCE, 0x79, 0xE3, 0xD8, 0x80, 0xA2, 0x07, 0x63, 0x7D};

class CardEdgeScript
{
public:
    CardEdgeScript()
    {
        std::vector<std::uint8_t> root(10, 0);
        root[6] = 1;
        appendEntry(root, "mscp", kMscpFid, true);
        files[kRootFid] = root;

        std::vector<std::uint8_t> mscp(10, 0);
        mscp[6] = 3;
        appendEntry(mscp, "cmapfile", kCmapFid, false);
        appendEntry(mscp, "kxc00", kKxcFid, false);
        appendEntry(mscp, "ksc01", kKscFid, false);
        files[kMscpFid] = mscp;

        // Two 86-byte cmap records: both valid, 2048-bit signature and exchange keys.
        std::vector<std::uint8_t> cmap(2 * 86, 0);
        for (std::size_t rec = 0; rec < 2; ++rec) {
            cmap[rec * 86 + 80] = 0x01;
            cmap[rec * 86 + 82] = 0x00;
            cmap[rec * 86 + 83] = 0x08; // 0x0800 = 2048
            cmap[rec * 86 + 84] = 0x00;
            cmap[rec * 86 + 85] = 0x08;
        }
        files[kCmapFid] = cmap;
        files[kKxcFid] = certFileOf(kCardEdgeCertDer);
        files[kKscFid] = certFileOf(kCardEdgeCertDer);
    }

    /// The key file of the key-exchange key (container 0) and of the
    /// signature key (container 1), as MANAGE SECURITY ENVIRONMENT names them.
    static constexpr std::uint16_t kKeyExchangeKeyFid = 0x6005;
    static constexpr std::uint16_t kSignatureKeyFid = 0x6019;

    /// Replaces the certificate of the signature key (container 1).
    void setSigningCertificate(std::span<const std::uint8_t> der)
    {
        files[kKscFid] = certFileOf(der);
    }

    /// Replaces the certificate of the key-exchange key (container 0).
    void setKeyExchangeCertificate(std::span<const std::uint8_t> der)
    {
        files[kKxcFid] = certFileOf(der);
    }

    /// The private key (borrowed) the card holds in the key file @p keyFid.
    /// With one set, the card takes MANAGE SECURITY ENVIRONMENT and answers
    /// PERFORM SECURITY OPERATION with what that key makes of the input: the
    /// PKCS#1 v1.5 signature of a DigestInfo it pads (algorithm 0x02), or
    /// the raw private-key operation on a block (algorithm 0x00).
    void setKey(std::uint16_t keyFid, const LibreSCRS::TestSupport::RsaTestKey* key)
    {
        keys[keyFid] = key;
    }

    /// The PIN a VERIFY carrying one is accepted for; any other value is
    /// refused (63C2). Unset, VERIFY is answered as every other command the
    /// script does not know.
    std::optional<std::string> acceptedPin;
    /// Answer a signature as a number: without its leading zero bytes.
    bool dropsLeadingZeros = false;
    /// Every command the card saw, in order.
    std::vector<APDUCommand> log;
    /// The key file the last MANAGE SECURITY ENVIRONMENT named.
    std::uint16_t chosenKey = 0;
    /// How long the last PERFORM SECURITY OPERATION answer was.
    std::size_t lastReplyLength = 0;

    [[nodiscard]] std::size_t count(bool (*matches)(const APDUCommand&)) const
    {
        return static_cast<std::size_t>(std::count_if(log.begin(), log.end(), matches));
    }

    APDUResponse operator()(const APDUCommand& cmd)
    {
        log.push_back(cmd);
        if (cmd.ins == 0x20 && !cmd.data.empty() && acceptedPin) { // VERIFY carrying a PIN, zero-padded
            std::string presented(cmd.data.begin(), cmd.data.end());
            while (!presented.empty() && presented.back() == '\0')
                presented.pop_back();
            return presented == *acceptedPin ? sw(0x90, 0x00) : sw(0x63, 0xC2);
        }
        if (cmd.ins == 0x22 && cmd.p1 == 0x41 && cmd.data.size() == 7 && !keys.empty()) { // MSE SET
            algorithm = cmd.data[2];
            chosenKey = static_cast<std::uint16_t>((cmd.data[5] << 8) | cmd.data[6]);
            return keys.contains(chosenKey) ? sw(0x90, 0x00) : sw(0x6A, 0x88);
        }
        if (cmd.ins == 0x2A && !keys.empty()) { // PSO
            const auto key = keys.find(chosenKey);
            if (key == keys.end())
                return sw(0x69, 0x85);
            std::vector<std::uint8_t> reply;
            if (algorithm == 0x02) {
                reply = key->second->signPkcs1(nullptr, cmd.data);
            } else {
                // A whole block does not fit a short command: its first byte rides in P2.
                std::vector<std::uint8_t> block(cmd.data);
                if (block.size() == 255)
                    block.insert(block.begin(), cmd.p2);
                reply = rawRsaPrivate(key->second->key.get(), block);
            }
            if (reply.empty())
                return sw(0x6A, 0x80);
            while (dropsLeadingZeros && reply.size() > 1 && reply.front() == 0x00)
                reply.erase(reply.begin());
            lastReplyLength = reply.size();
            return sw(0x90, 0x00, std::move(reply));
        }
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return sw(0x90, 0x00); // SELECT applet by AID
        if (cmd.ins == 0xA4 && cmd.p1 == 0x00 && cmd.data.size() == 2) {
            const std::uint16_t fid = static_cast<std::uint16_t>((cmd.data[0] << 8) | cmd.data[1]);
            const auto it = files.find(fid);
            if (it == files.end())
                return sw(0x6A, 0x82);
            selected = fid;
            const auto size = static_cast<std::uint16_t>(it->second.size());
            // CardEdge FCI: FID, size, six ACL bytes (big-endian).
            return sw(0x90, 0x00,
                      {static_cast<std::uint8_t>(fid >> 8), static_cast<std::uint8_t>(fid),
                       static_cast<std::uint8_t>(size >> 8), static_cast<std::uint8_t>(size), 0, 0, 0, 0, 0, 0});
        }
        if (cmd.ins == 0xB0) {
            const auto& content = files[selected];
            const std::size_t off = readBinaryOffset(cmd);
            if (off >= content.size())
                return sw(0x6B, 0x00);
            const std::size_t want = cmd.le == 0 ? 256 : cmd.le;
            const std::size_t n = std::min(want, content.size() - off);
            return sw(0x90, 0x00,
                      std::vector<std::uint8_t>(content.begin() + static_cast<std::ptrdiff_t>(off),
                                                content.begin() + static_cast<std::ptrdiff_t>(off + n)));
        }
        return sw(0x6A, 0x82);
    }

private:
    static constexpr std::uint16_t kRootFid = 0x7000;
    static constexpr std::uint16_t kMscpFid = 0x7001;
    static constexpr std::uint16_t kCmapFid = 0x7002;
    static constexpr std::uint16_t kKxcFid = 0x7003;
    static constexpr std::uint16_t kKscFid = 0x7004;

    // CardEdge certificate file: 2-byte little-endian length, then the DER.
    static std::vector<std::uint8_t> certFileOf(std::span<const std::uint8_t> der)
    {
        std::vector<std::uint8_t> file{static_cast<std::uint8_t>(der.size() & 0xFF),
                                       static_cast<std::uint8_t>(der.size() >> 8)};
        file.insert(file.end(), der.begin(), der.end());
        return file;
    }

    static void appendEntry(std::vector<std::uint8_t>& dir, const char* name, std::uint16_t fid, bool isDir)
    {
        std::string padded(name);
        padded.resize(8, ' ');
        dir.insert(dir.end(), padded.begin(), padded.end());
        dir.push_back(static_cast<std::uint8_t>(fid & 0xFF));
        dir.push_back(static_cast<std::uint8_t>(fid >> 8));
        dir.push_back(isDir ? 1 : 0);
        dir.push_back(0);
    }

    std::map<std::uint16_t, std::vector<std::uint8_t>> files;
    std::map<std::uint16_t, const LibreSCRS::TestSupport::RsaTestKey*> keys;
    std::uint8_t algorithm = 0;
    std::uint16_t selected = 0;
};

bool carriesAPin(const APDUCommand& cmd)
{
    return cmd.ins == 0x20 && !cmd.data.empty();
}

bool isManageSecurityEnvironment(const APDUCommand& cmd)
{
    return cmd.ins == 0x22;
}

bool isSecurityOperation(const APDUCommand& cmd)
{
    return cmd.ins == 0x2A;
}

/// ISO 7816-4 APDU (cases 1-4, short or extended) back into the typed
/// command the script reads. An extended Le of 65536 (00 00) comes out as 0,
/// which the scripts read as 256: no command of these tests asks for that much.
APDUCommand parseShortApdu(std::span<const std::uint8_t> b)
{
    APDUCommand cmd{b[0], b[1], b[2], b[3], {}, 0, false};
    if (b.size() >= 7 && b[4] == 0x00) {
        const auto twoBytes = [&b](std::size_t at) { return static_cast<std::uint16_t>((b[at] << 8) | b[at + 1]); };
        if (b.size() == 7) { // case 2E: Le alone
            cmd.le = twoBytes(5);
            cmd.hasLe = true;
            return cmd;
        }
        const std::size_t lc = twoBytes(5);
        cmd.data.assign(b.begin() + 7, b.begin() + 7 + static_cast<std::ptrdiff_t>(lc));
        if (b.size() == 7 + lc + 2) { // case 4E
            cmd.le = twoBytes(7 + lc);
            cmd.hasLe = true;
        }
        return cmd;
    }
    if (b.size() == 5) {
        cmd.le = b[4];
        cmd.hasLe = true;
    } else if (b.size() > 5) {
        const std::size_t lc = b[4];
        cmd.data.assign(b.begin() + 5, b.begin() + 5 + static_cast<std::ptrdiff_t>(lc));
        if (b.size() > 5 + lc) {
            cmd.le = b[5 + lc];
            cmd.hasLe = true;
        }
    }
    return cmd;
}

/// One fixture bound to a scripted card through the plugin's own binding
/// function. @p Script answers one typed command at a time.
template <class Script>
struct BoundScriptedCard
{
    /// @param atr      what the reader reports; picks the vendored driver.
    /// @param bindNow  false leaves the card unbound, for the deferred-bind path.
    explicit BoundScriptedCard(const std::vector<std::uint8_t>& atr, bool bindNow = true)
    {
        s = std::make_shared<OpenSCSession>();
        s->readerName = "ChannelTestReader";
        sc_context_t* ctx = owner.context();
        if (!ctx)
            std::abort();
        s->context = owner.lease();
        s->bridge = std::make_unique<LibreSCRS::OpenSc::Bridge::OpenScBridge>();
        s->bridge->data.conn = &conn;
        s->bridge->readerName = s->readerName;
        LibreSCRS::OpenSc::Bridge::initBridgeReader(ctx, *s->bridge, atr);
        if (bindNow)
            bind();
    }

    /// Binds the scripted card as it stands now.
    void bind()
    {
        // The bridge ships raw bytes (transmitRaw), which bypass the typed filter.
        conn.setDetachedRawResponder(
            [this](std::span<const std::uint8_t> bytes) { return script(parseShortApdu(bytes)); });
        connectRc = sc_connect_card(&s->bridge->reader, &s->card);
        if (connectRc == SC_SUCCESS)
            bindRc = LibreSCRS::OpenSc::bindWithoutPinCache(s->card, &s->p15card);
    }

    ~BoundScriptedCard()
    {
        s->bound = (s->p15card != nullptr);
        s.reset();
    }

    LibreSCRS::OpenSc::PluginContext owner;
    PCSCConnection conn{PCSCConnection::DetachedTag{}, "ChannelTestReader"};
    Script script;
    std::shared_ptr<OpenSCSession> s;
    int connectRc = -1;
    int bindRc = -1;
};

/// The scripted CardEdge card, bound.
struct BoundCardEdge : BoundScriptedCard<CardEdgeScript>
{
    /// @param bindNow  false leaves the card unbound, for the deferred-bind path.
    explicit BoundCardEdge(bool bindNow = true) : BoundScriptedCard<CardEdgeScript>(atr(), bindNow) {}

    /// An ATR the vendored srbeid driver has in its table.
    static const std::vector<std::uint8_t>& atr()
    {
        static const std::vector<std::uint8_t> bytes{0x3B, 0xFF, 0x94, 0x00, 0x00, 0x81, 0x31, 0x80, 0x43,
                                                     0x80, 0x31, 0x80, 0x65, 0xB0, 0x85, 0x02, 0x01, 0xF3,
                                                     0x12, 0x0F, 0xFF, 0x82, 0x90, 0x00, 0x79};
        return bytes;
    }

    const sc_pkcs15_object_t* keyByReference(int reference) const
    {
        if (!s->p15card)
            return nullptr;
        for (const sc_pkcs15_object_t* o = s->p15card->obj_list; o; o = o->next) {
            const auto* info = static_cast<const sc_pkcs15_prkey_info_t*>(o->data);
            if (o->type == SC_PKCS15_TYPE_PRKEY_RSA && info && info->key_reference == reference)
                return o;
        }
        return nullptr;
    }
};

} // namespace

// The real path. A scripted CardEdge card is matched by the vendored
// srbeid driver and bound by bindWithoutPinCache; the keys the emulator
// published must come out with the consent set. Removing the call from
// bindWithoutPinCache turns this red while the unit cases above stay green:
// it proves the behaviour of the binding, not the existence of the helper.
TEST(OpenscSrbeidConsent, BindingACardEdgeCardMarksOnlyTheSigningKey)
{
    BoundCardEdge card;
    ASSERT_EQ(card.connectRc, SC_SUCCESS);
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    ASSERT_NE(card.s->card, nullptr);
    ASSERT_STREQ(card.s->card->driver->short_name, "srbeid");

    const sc_pkcs15_object_t* kx = card.keyByReference(0x6005);
    const sc_pkcs15_object_t* sig = card.keyByReference(0x6019);
    ASSERT_NE(kx, nullptr) << "the emulator did not publish the key-exchange key: the script is wrong";
    ASSERT_NE(sig, nullptr) << "the emulator did not publish the signature key: the script is wrong";
    // Precondition that the emulator really declares NONREPUDIATION on this key.
    EXPECT_NE(static_cast<const sc_pkcs15_prkey_info_t*>(sig->data)->usage & SC_PKCS15_PRKEY_USAGE_NONREPUDIATION, 0u);

    EXPECT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(*sig));
    EXPECT_FALSE(LibreSCRS::OpenSc::requiresPerOperationAuth(*kx));
}

namespace {

const std::vector<std::uint8_t> kCardEdgeAtr{0x3B, 0xFF, 0x94, 0x00, 0x00, 0x81, 0x31, 0x80, 0x43,
                                             0x80, 0x31, 0x80, 0x65, 0xB0, 0x85, 0x02, 0x01, 0xF3,
                                             0x12, 0x0F, 0xFF, 0x82, 0x90, 0x00, 0x79};

/// The key readKeys describes for @p cert; nullptr when it names none.
const LibreSCRS::Plugin::KeyData* keyOf(const std::vector<LibreSCRS::Plugin::KeyData>& keys,
                                        const LibreSCRS::Plugin::CertificateData& cert)
{
    if (!cert.key)
        return nullptr;
    const auto key = std::find_if(keys.begin(), keys.end(), [&](const auto& k) { return k.id == *cert.key; });
    return key == keys.end() ? nullptr : &*key;
}
/// Refused for a list that dies with the call's full expression: the pointer
/// would outlive it.
const LibreSCRS::Plugin::KeyData* keyOf(std::vector<LibreSCRS::Plugin::KeyData>&&,
                                        const LibreSCRS::Plugin::CertificateData&) = delete;

/// What a consumer reads: the key each certificate the plugin lists names,
/// the certificates keyed by label.
void expectOnlyTheSigningKeyAsksForItsPin(const std::vector<LibreSCRS::Plugin::KeyData>& keys,
                                          const std::vector<LibreSCRS::Plugin::CertificateData>& certs)
{
    bool sawSigning = false;
    bool sawKeyExchange = false;
    for (const auto& cert : certs) {
        const auto* key = keyOf(keys, cert);
        ASSERT_NE(key, nullptr) << cert.label << " names no key readKeys describes";
        if (cert.label == "Digital Signature Certificate") {
            sawSigning = true;
            EXPECT_TRUE(key->alwaysAuthenticate) << "the signing certificate's key signs without a PIN";
        } else if (cert.label == "Key Exchange Certificate") {
            sawKeyExchange = true;
            EXPECT_FALSE(key->alwaysAuthenticate) << "the key-exchange key must stay lease-governed";
        }
    }
    EXPECT_TRUE(sawSigning) << "the signing certificate was not listed: the script is wrong";
    EXPECT_TRUE(sawKeyExchange) << "the key-exchange certificate was not listed: the script is wrong";
}

} // namespace

// Probe-time binding (canHandleConnection, no live secure channel): the
// consumer's view of the card is what readKeys and readCertificates list
// afterwards.
TEST(OpenscSrbeidConsent, ProbeBindingReachesTheCertificatesConsumersRead)
{
    PluginHandle h;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("CardEdgeReader");
    CardEdgeScript script;
    // One certificate per key, or no key is described.
    script.setSigningCertificate(LibreSCRS::TestSupport::makeRsaTestKey("signing").certDer);
    LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedRawResponder(
        [&](std::span<const std::uint8_t> bytes) { return script(parseShortApdu(bytes)); });

    ASSERT_TRUE(h.plugin->canHandleConnection(kCardEdgeAtr, *session));
    expectOnlyTheSigningKeyAsksForItsPin(h.plugin->readKeys(*session), h.plugin->readCertificates(*session));
}

// The same card through readKeys and readCertificates: its driver offers raw
// RSA for the 2048-bit keys and no PSS of its own, and both keys may sign, so
// the key of either certificate is reported as signing RSASSA-PSS
// (canSignPssWith).
TEST(OpenscRsaPss, CertificatesOfACardWithRawRsaAreReportedAsSigningPss)
{
    PluginHandle h;
    auto session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("CardEdgePssReader");
    CardEdgeScript script;
    // One certificate per key, or no key is described.
    script.setSigningCertificate(LibreSCRS::TestSupport::makeRsaTestKey("signing").certDer);
    LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedRawResponder(
        [&](std::span<const std::uint8_t> bytes) { return script(parseShortApdu(bytes)); });

    ASSERT_TRUE(h.plugin->canHandleConnection(kCardEdgeAtr, *session));
    const auto keys = h.plugin->readKeys(*session);
    const auto certs = h.plugin->readCertificates(*session);

    ASSERT_EQ(certs.size(), 2U) << "the script lists a signing and a key-exchange certificate";
    for (const auto& cert : certs) {
        const auto* key = keyOf(keys, cert);
        ASSERT_NE(key, nullptr) << cert.label;
        EXPECT_TRUE(key->canSignPss) << cert.label;
    }
}

// Deferred binding: the card is claimed behind a live secure channel and bound
// later, inside the channel run (runWithChannelPtr). The bind APDUs ride the
// channel; afterwards each certificate's key is looked up as the key table
// finds its candidate (the private key under the certificate's iD) and asked
// requiresPerOperationAuth, the rule KeyData::alwaysAuthenticate is filled
// from. The plugin's own readKeys is not reachable here: activating a channel
// needs a real PACE channel, the injected double does not qualify.
TEST(OpenscSrbeidConsent, DeferredBindingReachesTheKeysConsumersRead)
{
    BoundCardEdge card(/*bindNow=*/false);
    FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
    channel.transmitHandler = [&](const APDUCommand& cmd) { return card.script(cmd); };

    bool signingAsks = false;
    bool keyExchangeAsks = true;
    bool sawBoth = false;
    const ChannelRunReport report = LibreSCRS::OpenSc::runWithChannelPtr(
        *card.s, &channel, CancelToken{},
        [&](OpenSCSession& session) {
            int found = 0;
            sc_pkcs15_object_t* certObjects[8] = {};
            const int certCount = sc_pkcs15_get_objects(session.p15card, SC_PKCS15_TYPE_CERT_X509, certObjects, 8);
            for (int i = 0; i < certCount; ++i) {
                const sc_pkcs15_object_t* object = certObjects[i];
                const auto* certInfo = static_cast<const sc_pkcs15_cert_info_t*>(object->data);
                sc_pkcs15_object_t* keyObj = nullptr;
                if (sc_pkcs15_find_prkey_by_id(session.p15card, &certInfo->id, &keyObj) != 0 || !keyObj)
                    continue;
                ++found;
                const bool asks = LibreSCRS::OpenSc::requiresPerOperationAuth(*keyObj);
                if (std::string_view{object->label} == "Digital Signature Certificate")
                    signingAsks = asks;
                else if (std::string_view{object->label} == "Key Exchange Certificate")
                    keyExchangeAsks = asks;
            }
            sawBoth = found == 2;
        },
        kNoHolderRelease);
    ASSERT_TRUE(report.ran) << "the deferred bind did not succeed: the script is wrong";
    EXPECT_TRUE(sawBoth);
    EXPECT_TRUE(signingAsks) << "the signing key signs without a PIN";
    EXPECT_FALSE(keyExchangeAsks) << "the key-exchange key must stay lease-governed";
}

// ── Keys and their certificates, through the plugin's entry points ─────────

namespace {

/// The scripted CardEdge card claimed by the plugin, with every command the
/// card saw recorded by its instruction byte and whether it carried data.
struct ClaimedCardEdge
{
    explicit ClaimedCardEdge(const char* reader)
        : session(LibreSCRS::SmartCard::Testing::makeDetachedCardSession(reader))
    {
        LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedRawResponder(
            [this](std::span<const std::uint8_t> bytes) {
                const auto command = parseShortApdu(bytes);
                commands.emplace_back(command.ins, !command.data.empty());
                return script(command);
            });
    }

    [[nodiscard]] bool claim()
    {
        return h.plugin->canHandleConnection(kCardEdgeAtr, *session);
    }

    /// Commands since the last call that are neither a SELECT, a READ BINARY
    /// nor a VERIFY without data (the status form, which presents no PIN).
    [[nodiscard]] std::vector<std::uint8_t> commandsBeyondReading()
    {
        std::vector<std::uint8_t> other;
        for (const auto& [ins, hasData] : commands) {
            const bool statusVerify = ins == 0x20 && !hasData;
            if (ins != 0xA4 && ins != 0xB0 && !statusVerify)
                other.push_back(ins);
        }
        commands.clear();
        return other;
    }

    PluginHandle h;
    std::shared_ptr<CardSession> session;
    CardEdgeScript script;
    std::vector<std::pair<std::uint8_t, bool>> commands;
};

} // namespace

// The emulator of this card publishes no public key object, so each key is
// the one its certificate declares: both keys are described, each certificate
// names its key, and each key names the PIN the PIN list publishes.
TEST(OpenscKeyTableOnCard, ReadKeysDescribesTheKeysAnEmulatedCardDeclares)
{
    ClaimedCardEdge card("CardEdgeKeysReader");
    const auto signing = LibreSCRS::TestSupport::makeRsaTestKey("signing");
    card.script.setSigningCertificate(signing.certDer);
    ASSERT_TRUE(card.claim());
    (void)card.commandsBeyondReading();

    const auto keys = card.h.plugin->readKeys(*card.session);
    const auto certs = card.h.plugin->readCertificates(*card.session);
    const auto pins = card.h.plugin->getPINList(*card.session);
    EXPECT_EQ(card.commandsBeyondReading(), std::vector<std::uint8_t>{})
        << "describing keys and PINs must only select and read";

    ASSERT_EQ(keys.size(), 2U);
    EXPECT_NE(keys[0].id, keys[1].id);
    ASSERT_EQ(pins.size(), 1U);
    EXPECT_EQ(pins[0].id.scope, LibreSCRS::Plugin::PinScope::Application);
    EXPECT_TRUE(pins[0].id.dfPath.empty());
    std::size_t perOperation = 0;
    for (const auto& key : keys) {
        SCOPED_TRACE(key.label);
        EXPECT_EQ(key.protection, LibreSCRS::Plugin::KeyProtection::Pin);
        ASSERT_TRUE(key.pin.has_value());
        EXPECT_EQ(*key.pin, pins[0].id) << "a key names its PIN by the id the PIN list publishes";
        EXPECT_TRUE(key.canSign);
        EXPECT_TRUE(key.canSignPss);
        EXPECT_FALSE(key.publicKey.empty());
        EXPECT_FALSE(key.cardId.empty());
        perOperation += key.alwaysAuthenticate ? 1 : 0;
        EXPECT_NE(std::find(pins[0].protects.begin(), pins[0].protects.end(), key.id), pins[0].protects.end());
    }
    EXPECT_EQ(perOperation, 1U) << "only the signature key asks for its PIN per operation";
    EXPECT_EQ(pins[0].protects.size(), 2U);

    ASSERT_EQ(certs.size(), 2U);
    for (const auto& cert : certs) {
        SCOPED_TRACE(cert.label);
        EXPECT_EQ(cert.pairing, LibreSCRS::Plugin::Pairing::CardDeclared);
        ASSERT_TRUE(cert.key.has_value());
        ASSERT_NE(keyOf(keys, cert), nullptr) << "a certificate names a key readKeys describes";
        EXPECT_EQ(cert.key.has_value(), LibreSCRS::Plugin::offersKey(cert.pairing));
    }
    EXPECT_NE(*certs[0].key, *certs[1].key);
}

// One certificate served under two keys: a public key two keys would carry
// names neither, so no key is described and no certificate offers one.
TEST(OpenscKeyTableOnCard, OneCertificateUnderTwoKeysNamesNeither)
{
    ClaimedCardEdge card("CardEdgeSharedCertificateReader");
    ASSERT_TRUE(card.claim());

    EXPECT_TRUE(card.h.plugin->readKeys(*card.session).empty());
    const auto certs = card.h.plugin->readCertificates(*card.session);
    ASSERT_EQ(certs.size(), 2U);
    for (const auto& cert : certs) {
        EXPECT_EQ(cert.pairing, LibreSCRS::Plugin::Pairing::NoKey) << cert.label;
        EXPECT_FALSE(cert.key.has_value()) << cert.label;
    }
    const auto pins = card.h.plugin->getPINList(*card.session);
    ASSERT_EQ(pins.size(), 1U);
    EXPECT_TRUE(pins[0].protects.empty());
}

// A complete table stays with the session: the next call answers from it, and
// it goes with the binding whose objects it names.
TEST(OpenscKeyTableOnCard, TheSessionKeepsItsTableUntilTheBindingGoes)
{
    BoundCardEdge card(/*bindNow=*/false);
    card.script.setSigningCertificate(LibreSCRS::TestSupport::makeRsaTestKey("signing").certDer);
    card.bind();
    ASSERT_EQ(card.bindRc, SC_SUCCESS);

    const auto first = LibreSCRS::OpenSc::keyTableOf(*card.s).table;
    ASSERT_EQ(first.keys.size(), 2U);
    ASSERT_TRUE(card.s->keyTable.has_value());
    ASSERT_EQ(card.s->keyObjects.size(), 2U);
    for (std::size_t i = 0; i < first.keys.size(); ++i) {
        const auto* info = static_cast<const sc_pkcs15_prkey_info_t*>(card.s->keyObjects[i]->data);
        EXPECT_EQ(first.keys[i].cardId, std::vector<std::uint8_t>(info->id.value, info->id.value + info->id.len))
            << "the object kept beside a key is that key's";
    }

    // What the session keeps is what the next call answers.
    card.s->keyTable->keys.pop_back();
    const auto kept = LibreSCRS::OpenSc::keyTableOf(*card.s);
    EXPECT_EQ(kept.table.keys.size(), 1U);
    EXPECT_TRUE(kept.complete);

    card.s->resetCardState();
    EXPECT_FALSE(card.s->keyTable.has_value());
    EXPECT_TRUE(card.s->keyObjects.empty());
}

// A table with an unjudged read is not kept, but it still describes keys: each
// of them comes back with its key object, the session keeps neither, and the
// next call builds again.
TEST(OpenscKeyTableOnCard, AnIncompleteTableStillHandsEachKeyItsObject)
{
    BoundCardEdge card(/*bindNow=*/false);
    card.script.setSigningCertificate(LibreSCRS::TestSupport::makeRsaTestKey("signing").certDer);
    card.bind();
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto real = LibreSCRS::OpenSc::keyTableSourcesOf(card.s->p15card);
    int certificateReads = 0;
    LibreSCRS::OpenSc::KeyTableSources sources = real;
    sources.readCertificate = [&](const sc_pkcs15_object_t& object, std::vector<std::uint8_t>& out) {
        ++certificateReads;
        if (std::string_view{object.label} == "Digital Signature Certificate")
            return LibreSCRS::OpenSc::CardRead::NoVerdict;
        return real.readCertificate(object, out);
    };

    const auto built = LibreSCRS::OpenSc::keyTableOf(*card.s, sources);

    EXPECT_FALSE(built.complete);
    ASSERT_EQ(built.table.keys.size(), 1U) << "the key-exchange key is still described";
    ASSERT_EQ(built.keyObjects.size(), built.table.keys.size()) << "a published key without its object";
    const auto* info = static_cast<const sc_pkcs15_prkey_info_t*>(built.keyObjects[0]->data);
    EXPECT_EQ(built.table.keys[0].cardId, std::vector<std::uint8_t>(info->id.value, info->id.value + info->id.len));
    EXPECT_EQ(built.keyObjects[0], card.keyByReference(0x6005));
    EXPECT_FALSE(card.s->keyTable.has_value());
    EXPECT_TRUE(card.s->keyObjects.empty());

    // Nothing was kept, so the next call reads the certificates again -- and
    // with every read judged it keeps what it built.
    const int readsBefore = certificateReads;
    (void)LibreSCRS::OpenSc::keyTableOf(*card.s, sources);
    EXPECT_GT(certificateReads, readsBefore);
    const auto complete = LibreSCRS::OpenSc::keyTableOf(*card.s, real);
    EXPECT_TRUE(complete.complete);
    EXPECT_EQ(complete.table.keys.size(), 2U);
    EXPECT_EQ(complete.keyObjects.size(), 2U);
    EXPECT_EQ(card.s->keyObjects, complete.keyObjects);
}

// A new claim is a new session: its table is read from the card as it is then.
TEST(OpenscKeyTableOnCard, ANewClaimReadsItsOwnTable)
{
    ClaimedCardEdge card("CardEdgeKeyTableClaimReader");
    card.script.setSigningCertificate(LibreSCRS::TestSupport::makeRsaTestKey("signing").certDer);
    ASSERT_TRUE(card.claim());
    const auto first = card.h.plugin->readKeys(*card.session);
    ASSERT_EQ(first.size(), 2U);
    EXPECT_EQ(card.h.plugin->readKeys(*card.session), first);

    card.script.setSigningCertificate(LibreSCRS::TestSupport::makeRsaTestKey("replaced").certDer);
    ASSERT_TRUE(card.claim());
    const auto after = card.h.plugin->readKeys(*card.session);
    ASSERT_EQ(after.size(), 2U);
    EXPECT_NE(after, first);
}

// ── Sign and decipher by the key's identity, the PIN by the PIN's ──────────

namespace {

using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResultOutcome;
using LibreSCRS::TestSupport::describedKey;
using LibreSCRS::TestSupport::keyIdOf;
using LibreSCRS::TestSupport::RsaTestKey;

const std::vector<std::uint8_t> kCardEdgeMessage{'t', 'o', ' ', 'b', 'e', ' ', 's', 'i', 'g', 'n', 'e', 'd'};

// The two keys of the scripted card, made once: key generation is the slow
// part of these cases.
struct CardEdgeKeys
{
    RsaTestKey exchange = LibreSCRS::TestSupport::makeRsaTestKey("exchange");
    RsaTestKey signing = LibreSCRS::TestSupport::makeRsaTestKey("signing");
};

const CardEdgeKeys& cardEdgeKeys()
{
    static const CardEdgeKeys keys;
    return keys;
}

// The scripted card with a certificate and a private key of its own for each
// of its two keys, and a PIN it accepts.
void makeItSign(CardEdgeScript& script)
{
    const auto& keys = cardEdgeKeys();
    script.setKeyExchangeCertificate(keys.exchange.certDer);
    script.setSigningCertificate(keys.signing.certDer);
    script.setKey(CardEdgeScript::kKeyExchangeKeyFid, &keys.exchange);
    script.setKey(CardEdgeScript::kSignatureKeyFid, &keys.signing);
    script.acceptedPin = "1234";
}

std::vector<std::uint8_t> spkiOfCertificate(std::span<const std::uint8_t> certDer)
{
    const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(certDer);
    return canonical ? canonical->spki : std::vector<std::uint8_t>{};
}

} // namespace

// An identity the card has no key for: refused with no PIN presented, no key
// chosen and nothing signed, though the card's PIN is deposited. The first
// request reads the card to find that out; once the session keeps its table,
// the same request costs the card nothing at all.
TEST(OpenscSignByKeyId, UnknownKeyIdIsRefusedBeforeVerify)
{
    ClaimedCardEdge card("CardEdgeUnknownKeyReader");
    makeItSign(card.script);
    ASSERT_TRUE(card.claim());
    const auto pins = card.h.plugin->getPINList(*card.session);
    ASSERT_EQ(pins.size(), 1U);
    ASSERT_TRUE(card.h.plugin->depositPin(*card.session, pins[0].id, somePin()));
    KeyId absent;
    absent.bytes.fill(0x7F);
    card.h.plugin->clearCredentials(*card.session);
    ASSERT_TRUE(card.claim()); // a claim with no table kept yet
    ASSERT_TRUE(card.h.plugin->depositPin(*card.session, pins[0].id, somePin()));

    auto result = card.h.plugin->sign(*card.session, absent, kCardEdgeMessage, SignMechanism::RSA_SHA256);
    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());

    ASSERT_EQ(card.h.plugin->readKeys(*card.session).size(), 2U);
    int transactions = 0;
    LibreSCRS::SmartCard::Internal::connectionOf(*card.session).setDetachedTransactionReleaseObserver([&transactions] {
        ++transactions;
    });
    const auto before = card.script.log.size();
    result = card.h.plugin->sign(*card.session, absent, kCardEdgeMessage, SignMechanism::RSA_SHA256);
    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(card.script.log.size(), before) << "the kept table answers; the card is not asked";
    EXPECT_EQ(transactions, 0) << "the kept table answers before any channel work";
    const auto plain = card.h.plugin->decipher(*card.session, absent, std::vector<std::uint8_t>(256, 0x01),
                                               LibreSCRS::Plugin::DecipherMechanism::RSA_PKCS1_V15);
    EXPECT_EQ(plain.outcome, LibreSCRS::Plugin::DecipherResultOutcome::PluginError);
    EXPECT_EQ(card.script.log.size(), before);
    EXPECT_EQ(transactions, 0);
    EXPECT_EQ(card.script.count(carriesAPin), 0U);
    EXPECT_EQ(card.script.count(isManageSecurityEnvironment), 0U);
    EXPECT_EQ(card.script.count(isSecurityOperation), 0U);

    // Control: a key the card has is taken to the card, under a transaction.
    const auto exchange = describedKey(*card.h.plugin, *card.session, keyIdOf(cardEdgeKeys().exchange.certDer));
    EXPECT_EQ(card.h.plugin->sign(*card.session, exchange.id, kCardEdgeMessage, SignMechanism::RSA_SHA256).outcome,
              SignResultOutcome::Ok);
    EXPECT_GT(transactions, 0) << "rig regression: an operation no longer takes a card transaction";
    LibreSCRS::SmartCard::Internal::connectionOf(*card.session).setDetachedTransactionReleaseObserver({});
}

// Each key signs under its own identity with the PIN deposited under the id
// the PIN list publishes, presented once per signature and in the key's own
// key file -- and what leaves is that key's signature.
TEST(OpenscSignByKeyId, SignsWithTheNamedKeyAfterOneVerify)
{
    ClaimedCardEdge card("CardEdgeSignByKeyReader");
    makeItSign(card.script);
    ASSERT_TRUE(card.claim());
    const auto& keys = cardEdgeKeys();
    const auto signing = describedKey(*card.h.plugin, *card.session, keyIdOf(keys.signing.certDer));
    const auto exchange = describedKey(*card.h.plugin, *card.session, keyIdOf(keys.exchange.certDer));
    ASSERT_TRUE(signing.pin.has_value());
    EXPECT_TRUE(signing.alwaysAuthenticate);
    EXPECT_FALSE(exchange.alwaysAuthenticate);
    ASSERT_TRUE(card.h.plugin->depositPin(*card.session, *signing.pin, somePin()));

    auto result = card.h.plugin->sign(*card.session, signing.id, kCardEdgeMessage, SignMechanism::RSA_SHA256);
    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(keys.signing.verifies(EVP_sha256(), kCardEdgeMessage, result.signature));
    EXPECT_EQ(card.script.chosenKey, CardEdgeScript::kSignatureKeyFid);
    EXPECT_EQ(card.script.count(carriesAPin), 1U);
    EXPECT_EQ(card.script.count(isSecurityOperation), 1U);

    result = card.h.plugin->sign(*card.session, exchange.id, kCardEdgeMessage, SignMechanism::RSA_SHA256);
    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(keys.exchange.verifies(EVP_sha256(), kCardEdgeMessage, result.signature));
    EXPECT_FALSE(keys.signing.verifies(EVP_sha256(), kCardEdgeMessage, result.signature));
    EXPECT_EQ(card.script.chosenKey, CardEdgeScript::kKeyExchangeKeyFid);
    EXPECT_EQ(card.script.count(carriesAPin), 2U);

    // An erased deposit: the key that wants its PIN per operation does not run.
    ASSERT_TRUE(card.h.plugin->depositPin(*card.session, *signing.pin, LibreSCRS::Secure::String{}));
    result = card.h.plugin->sign(*card.session, signing.id, kCardEdgeMessage, SignMechanism::RSA_SHA256);
    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(card.script.count(carriesAPin), 2U);
    EXPECT_EQ(card.script.count(isSecurityOperation), 2U);
}

// The card signs with another key than the one its certificate declares: a
// well-formed signature that the named key's public key does not verify. The
// card answered, and nothing is returned.
TEST(OpenscSignByKeyId, SignatureOfAnotherKeyIsKeyMismatch)
{
    ClaimedCardEdge card("CardEdgeKeyMismatchReader");
    makeItSign(card.script);
    const auto& keys = cardEdgeKeys();
    card.script.setKey(CardEdgeScript::kSignatureKeyFid, &keys.exchange); // not the certified key
    ASSERT_TRUE(card.claim());
    const auto signing = describedKey(*card.h.plugin, *card.session, keyIdOf(keys.signing.certDer));
    ASSERT_TRUE(signing.pin.has_value());
    ASSERT_TRUE(card.h.plugin->depositPin(*card.session, *signing.pin, somePin()));

    const auto result = card.h.plugin->sign(*card.session, signing.id, kCardEdgeMessage, SignMechanism::RSA_SHA256);

    EXPECT_EQ(result.outcome, SignResultOutcome::KeyMismatch);
    EXPECT_TRUE(result.signature.empty());
    EXPECT_EQ(card.script.count(isSecurityOperation), 1U) << "the card signed; the plugin refused what came back";
}

// A card that writes the signature as a number drops its leading zero byte:
// 255 bytes for a 2048-bit key. It is the same integer, so it leaves the
// plugin at the modulus length, and verified.
TEST(OpenscSignByKeyId, RsaReplyShorterThanTheModulusIsLeftPadded)
{
    ClaimedCardEdge card("CardEdgeShortReplyReader");
    makeItSign(card.script);
    card.script.dropsLeadingZeros = true;
    ASSERT_TRUE(card.claim());
    const auto& keys = cardEdgeKeys();
    const auto chosen = LibreSCRS::TestSupport::leadingZeroSignature(keys.signing);
    ASSERT_EQ(chosen.signature.size(), 256U);
    const auto signing = describedKey(*card.h.plugin, *card.session, keyIdOf(keys.signing.certDer));
    ASSERT_TRUE(signing.pin.has_value());
    ASSERT_TRUE(card.h.plugin->depositPin(*card.session, *signing.pin, somePin()));

    const auto result = card.h.plugin->sign(*card.session, signing.id, chosen.message, SignMechanism::RSA_SHA256);

    EXPECT_EQ(card.script.lastReplyLength, 255U) << "rig regression: the card no longer answers a byte short";
    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_EQ(result.signature, chosen.signature);
    EXPECT_TRUE(keys.signing.verifies(EVP_sha256(), chosen.message, result.signature));
}

// The judge by itself: only an Ok result is judged; what the key verifies
// leaves at the modulus length; a longer reply, a wrong one and one judged
// with no usable key are KeyMismatch with nothing in them.
TEST(OpenscSignByKeyId, JudgeReturnsOnlyWhatTheKeyVerifies)
{
    using LibreSCRS::OpenSc::judgedSignature;
    using LibreSCRS::Plugin::SignResult;
    const auto& key = cardEdgeKeys().signing;
    const auto spki = spkiOfCertificate(key.certDer);
    ASSERT_FALSE(spki.empty());
    const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromSpki(spki);
    ASSERT_TRUE(canonical);
    const auto& keyInfo = canonical->info;
    const auto chosen = LibreSCRS::TestSupport::leadingZeroSignature(key);
    const auto okWith = [](std::vector<std::uint8_t> signature) {
        SignResult r;
        r.outcome = SignResultOutcome::Ok;
        r.signature = std::move(signature);
        return r;
    };

    auto judged = judgedSignature(okWith(chosen.signature), spki, keyInfo, SignMechanism::RSA_SHA256, chosen.message);
    EXPECT_EQ(judged.outcome, SignResultOutcome::Ok);
    EXPECT_EQ(judged.signature, chosen.signature);

    judged = judgedSignature(okWith({chosen.signature.begin() + 1, chosen.signature.end()}), spki, keyInfo,
                             SignMechanism::RSA_SHA256, chosen.message);
    EXPECT_EQ(judged.outcome, SignResultOutcome::Ok);
    EXPECT_EQ(judged.signature, chosen.signature) << "left-padded to the modulus length";

    auto longer = chosen.signature;
    longer.insert(longer.begin(), std::uint8_t{0x00});
    judged = judgedSignature(okWith(longer), spki, keyInfo, SignMechanism::RSA_SHA256, chosen.message);
    EXPECT_EQ(judged.outcome, SignResultOutcome::KeyMismatch);
    EXPECT_TRUE(judged.signature.empty());

    judged = judgedSignature(okWith(chosen.signature), spki, keyInfo, SignMechanism::RSA_SHA256, kCardEdgeMessage);
    EXPECT_EQ(judged.outcome, SignResultOutcome::KeyMismatch) << "the key's signature over another message";
    EXPECT_TRUE(judged.signature.empty());

    judged = judgedSignature(okWith({}), spki, keyInfo, SignMechanism::RSA_SHA256, chosen.message);
    EXPECT_EQ(judged.outcome, SignResultOutcome::KeyMismatch);
    judged = judgedSignature(okWith(chosen.signature), {}, keyInfo, SignMechanism::RSA_SHA256, chosen.message);
    EXPECT_EQ(judged.outcome, SignResultOutcome::KeyMismatch) << "no public key to judge with";
    EXPECT_TRUE(judged.signature.empty());

    SignResult refused;
    refused.outcome = SignResultOutcome::PinIncorrect;
    EXPECT_EQ(judgedSignature(refused, spki, keyInfo, SignMechanism::RSA_SHA256, chosen.message).outcome,
              SignResultOutcome::PinIncorrect)
        << "an outcome that is not Ok is not judged";
}

namespace {

/// The scripted card, signing, bound directly: the key and PIN objects can be
/// reshaped before the key table is built from them.
struct SigningBoundCardEdge : BoundCardEdge
{
    SigningBoundCardEdge() : BoundCardEdge(/*bindNow=*/false)
    {
        makeItSign(script);
        bind();
    }

    [[nodiscard]] sc_pkcs15_object_t* key(int reference) const
    {
        return const_cast<sc_pkcs15_object_t*>(keyByReference(reference));
    }

    /// A signature with @p id as the plugin makes it: resolved, run, judged.
    /// The outcome mapping mirrors the plugin's doSign and must follow it.
    /// These cases reshape the card's key and PIN objects before the key
    /// table is built from them, and only a card bound directly gives the
    /// test those objects: a session the plugin claims binds its own card
    /// and keeps it to itself, so the request cannot go through the plugin.
    [[nodiscard]] LibreSCRS::Plugin::SignResult sign(const KeyId& id)
    {
        LibreSCRS::Plugin::SignResult result;
        const auto run = LibreSCRS::OpenSc::signWithKey(*s, id, SignMechanism::RSA_SHA256, kCardEdgeMessage, result);
        if (run.refusedPin) {
            LibreSCRS::Plugin::SignResult refused;
            refused.outcome = LibreSCRS::OpenSc::signOutcomeForRefusedPin(run.refusedPin->rc);
            return refused;
        }
        if (!result.ok()) {
            LibreSCRS::Plugin::SignResult failed;
            failed.outcome = SignResultOutcome::PluginError;
            return failed;
        }
        return LibreSCRS::OpenSc::judgedSignature(std::move(result), run.publicKey, run.keyInfo,
                                                  SignMechanism::RSA_SHA256, kCardEdgeMessage);
    }

    /// RSA decryption with @p id as the plugin makes it, mapped as its
    /// doDecipher maps it.
    [[nodiscard]] LibreSCRS::Plugin::DecipherResult decipher(const KeyId& id, std::span<const std::uint8_t> ciphertext)
    {
        LibreSCRS::Plugin::DecipherResult result;
        const auto refusedPin = LibreSCRS::OpenSc::decipherWithKey(
            *s, id, LibreSCRS::Plugin::DecipherMechanism::RSA_PKCS1_V15, ciphertext, result);
        if (refusedPin) {
            LibreSCRS::Plugin::DecipherResult refused;
            refused.outcome = LibreSCRS::OpenSc::decipherOutcomeForRefusedPin(refusedPin->rc);
            return refused;
        }
        if (!result.ok()) {
            LibreSCRS::Plugin::DecipherResult failed;
            failed.outcome = LibreSCRS::Plugin::DecipherResultOutcome::PluginError;
            return failed;
        }
        return result;
    }

    /// The table row of the key certified by @p certDer.
    [[nodiscard]] KeyData row(std::span<const std::uint8_t> certDer)
    {
        const auto id = keyIdOf(certDer);
        for (const auto& k : LibreSCRS::OpenSc::keyTableOf(*s).table.keys) {
            if (k.id == id)
                return k;
        }
        ADD_FAILURE() << "the key table describes no such key";
        return {};
    }
};

} // namespace

// A key the card names no PIN object for signs with nothing deposited and
// nothing presented.
TEST(OpenscSignByKeyId, KeyWithoutAPinSignsWithoutADeposit)
{
    SigningBoundCardEdge card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    auto* exchangeKey = card.key(CardEdgeScript::kKeyExchangeKeyFid);
    ASSERT_NE(exchangeKey, nullptr);
    exchangeKey->auth_id.len = 0;
    const auto& keys = cardEdgeKeys();
    const auto exchange = card.row(keys.exchange.certDer);
    ASSERT_EQ(exchange.protection, KeyProtection::None);
    EXPECT_FALSE(exchange.pin.has_value());

    const auto result = card.sign(exchange.id);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(keys.exchange.verifies(EVP_sha256(), kCardEdgeMessage, result.signature));
    EXPECT_EQ(card.script.count(carriesAPin), 0U);
    EXPECT_TRUE(card.s->pinDeposits.empty());
}

// A key that wants its PIN per operation and names no PIN object: which PIN
// is not known, and "unknown" is not "none". Nothing is presented, no key is
// chosen and nothing is signed, whatever is deposited.
TEST(OpenscSignByKeyId, KeyWithUnknownProtectionNeverSigns)
{
    SigningBoundCardEdge card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    auto* signatureKey = card.key(CardEdgeScript::kSignatureKeyFid);
    ASSERT_NE(signatureKey, nullptr);
    ASSERT_TRUE(LibreSCRS::OpenSc::requiresPerOperationAuth(*signatureKey));
    // The PIN the key would have named, before the key stops naming it.
    const auto& keys = cardEdgeKeys();
    const auto exchange = card.row(keys.exchange.certDer);
    ASSERT_TRUE(exchange.pin.has_value());
    card.s->keyTable.reset(); // built again from the reshaped key
    card.s->keyObjects.clear();
    signatureKey->auth_id.len = 0;
    const auto signing = card.row(keys.signing.certDer);
    ASSERT_EQ(signing.protection, KeyProtection::Unknown);
    card.s->pinDeposits.insert_or_assign(*exchange.pin, somePin());

    const auto result = card.sign(signing.id);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());
    EXPECT_EQ(card.script.count(carriesAPin), 0U);
    EXPECT_EQ(card.script.count(isManageSecurityEnvironment), 0U);
    EXPECT_EQ(card.script.count(isSecurityOperation), 0U);
    EXPECT_TRUE(LibreSCRS::OpenSc::keptTableRefuses(*card.s, signing.id));

    // Control: the other key of the same card, with the same deposit, signs.
    EXPECT_EQ(card.sign(exchange.id).outcome, SignResultOutcome::Ok);
}

// A key whose PIN cannot be told from another PIN of the card -- a second PIN
// object under the id the key names, or one that comes to the same PinId --
// has no PIN this plugin may present. The key stays described; nothing is
// presented, no key is chosen and nothing is signed, whatever is deposited.
TEST(OpenscSignByKeyId, KeyWhosePinIsAmbiguousNeverSigns)
{
    for (const bool sameAuthId : {true, false}) {
        SCOPED_TRACE(sameAuthId ? "a second PIN object under the same id" : "a second PIN object with the same PinId");
        SigningBoundCardEdge card;
        ASSERT_EQ(card.bindRc, SC_SUCCESS);
        const auto& keys = cardEdgeKeys();
        const auto before = card.row(keys.exchange.certDer);
        ASSERT_EQ(before.protection, KeyProtection::Pin);
        ASSERT_TRUE(before.pin.has_value());
        ASSERT_TRUE(before.canSign);

        // The card's PIN object, a second time: same reference and path, so
        // the same PinId; under the same object id, or under another.
        sc_pkcs15_object_t* pin = nullptr;
        for (sc_pkcs15_object_t* o = card.s->p15card->obj_list; o != nullptr; o = o->next) {
            if (o->type == SC_PKCS15_TYPE_AUTH_PIN)
                pin = o;
        }
        ASSERT_NE(pin, nullptr);
        sc_pkcs15_auth_info_t twinInfo = *static_cast<const sc_pkcs15_auth_info_t*>(pin->data);
        if (!sameAuthId)
            twinInfo.auth_id.value[0] = static_cast<std::uint8_t>(twinInfo.auth_id.value[0] ^ 0x40);
        sc_pkcs15_object_t twin = *pin;
        twin.data = &twinInfo;
        twin.prev = pin;
        twin.next = pin->next;
        if (pin->next != nullptr)
            pin->next->prev = &twin;
        pin->next = &twin;
        // The twin is the test's: out of the list again however this scope
        // ends, before OpenSC frees the list.
        const auto unlink = [pin](sc_pkcs15_object_t* spliced) {
            pin->next = spliced->next;
            if (spliced->next != nullptr)
                spliced->next->prev = pin;
        };
        const std::unique_ptr<sc_pkcs15_object_t, decltype(unlink)> unlinked(&twin, unlink);
        card.s->keyTable.reset(); // built again from the reshaped PIN objects
        card.s->keyObjects.clear();

        const auto exchange = card.row(keys.exchange.certDer);
        EXPECT_EQ(exchange.id, before.id) << "the key stays described";
        EXPECT_EQ(exchange.protection, KeyProtection::Unknown);
        EXPECT_FALSE(exchange.pin.has_value());
        EXPECT_FALSE(exchange.canSign);
        card.s->pinDeposits.insert_or_assign(*before.pin, somePin());

        const auto result = card.sign(exchange.id);

        EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
        EXPECT_TRUE(result.signature.empty());
        EXPECT_EQ(card.script.count(carriesAPin), 0U);
        EXPECT_EQ(card.script.count(isManageSecurityEnvironment), 0U);
        EXPECT_EQ(card.script.count(isSecurityOperation), 0U);
        const auto plain = card.decipher(exchange.id, std::vector<std::uint8_t>(256, 0x01));
        EXPECT_EQ(plain.outcome, LibreSCRS::Plugin::DecipherResultOutcome::PluginError);
        EXPECT_EQ(card.script.count(carriesAPin), 0U);
        EXPECT_EQ(card.script.count(isManageSecurityEnvironment), 0U);
        EXPECT_EQ(card.script.count(isSecurityOperation), 0U);
    }
}

// A key the card lets decrypt and nothing else is described as one that does
// not sign, and never signs: nothing is presented, no key is chosen, and the
// PIN deposited for it stays where it was. OpenSC itself would refuse such a
// key only after the PIN.
TEST(OpenscSignByKeyId, KeyWithoutASigningUsageNeverSigns)
{
    SigningBoundCardEdge card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    auto* exchangeKey = card.key(CardEdgeScript::kKeyExchangeKeyFid);
    ASSERT_NE(exchangeKey, nullptr);
    static_cast<sc_pkcs15_prkey_info_t*>(exchangeKey->data)->usage =
        SC_PKCS15_PRKEY_USAGE_DECRYPT | SC_PKCS15_PRKEY_USAGE_UNWRAP;
    const auto& keys = cardEdgeKeys();
    const auto exchange = card.row(keys.exchange.certDer);
    ASSERT_EQ(exchange.protection, KeyProtection::Pin);
    ASSERT_TRUE(exchange.pin.has_value());
    EXPECT_FALSE(exchange.canSign);
    card.s->pinDeposits.insert_or_assign(*exchange.pin, somePin());
    const auto commands = card.script.log.size();

    const auto result = card.sign(exchange.id);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());
    EXPECT_EQ(card.script.log.size(), commands) << "a command reached the card";
    EXPECT_TRUE(LibreSCRS::OpenSc::keptTableRefuses(*card.s, exchange.id, LibreSCRS::OpenSc::KeyOperation::Sign));
    EXPECT_FALSE(LibreSCRS::OpenSc::keptTableRefuses(*card.s, exchange.id)) << "the key is there, and its PIN known";
    ASSERT_EQ(card.s->pinDeposits.size(), 1U);
    EXPECT_EQ(card.s->pinDeposits.at(*exchange.pin).view(), somePin().view());

    // Control: the other key of the same card, with the same deposit, signs.
    const auto signing = card.row(keys.signing.certDer);
    EXPECT_FALSE(LibreSCRS::OpenSc::keptTableRefuses(*card.s, signing.id, LibreSCRS::OpenSc::KeyOperation::Sign));
    EXPECT_EQ(card.sign(signing.id).outcome, SignResultOutcome::Ok);
}

// Control: nonRepudiation alone is a signing usage.
TEST(OpenscSignByKeyId, KeyWithOnlyNonRepudiationSigns)
{
    SigningBoundCardEdge card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    auto* signatureKey = card.key(CardEdgeScript::kSignatureKeyFid);
    ASSERT_NE(signatureKey, nullptr);
    static_cast<sc_pkcs15_prkey_info_t*>(signatureKey->data)->usage = SC_PKCS15_PRKEY_USAGE_NONREPUDIATION;
    const auto& keys = cardEdgeKeys();
    const auto signing = card.row(keys.signing.certDer);
    ASSERT_TRUE(signing.pin.has_value());
    EXPECT_TRUE(signing.canSign);
    card.s->pinDeposits.insert_or_assign(*signing.pin, somePin());

    const auto result = card.sign(signing.id);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(keys.signing.verifies(EVP_sha256(), kCardEdgeMessage, result.signature));
}

namespace {

// What a sender encrypts to a key of the scripted card.
const std::vector<std::uint8_t> kCardEdgeSecret{'a', ' ', 's', 'e', 's', 's', 'i', 'o', 'n', ' ', 'k', 'e', 'y'};

} // namespace

// The card's signature key is one the card does not let decrypt: it is
// described so, and never decrypts, though the ciphertext is one it could
// open and its PIN is deposited. The first request reads the card to find
// that out and stops before the PIN; once the session keeps its table, the
// same request costs the card nothing at all. The deposit is still there for
// the signature that follows. OpenSC itself would refuse such a key only
// after the PIN.
TEST(OpenscDecipherByKeyId, KeyWithoutADecryptUsageNeverDeciphers)
{
    using LibreSCRS::Plugin::DecipherMechanism;
    using LibreSCRS::Plugin::DecipherResultOutcome;
    ClaimedCardEdge card("CardEdgeNoDecryptUsageReader");
    makeItSign(card.script);
    ASSERT_TRUE(card.claim());
    const auto& keys = cardEdgeKeys();
    const auto pins = card.h.plugin->getPINList(*card.session);
    ASSERT_EQ(pins.size(), 1U);
    const auto signingId = keyIdOf(keys.signing.certDer);
    const auto ciphertext = keys.signing.encryptPkcs1(kCardEdgeSecret);
    ASSERT_EQ(ciphertext.size(), 256U);
    card.h.plugin->clearCredentials(*card.session);
    ASSERT_TRUE(card.claim()); // a claim with no table kept yet
    ASSERT_TRUE(card.h.plugin->depositPin(*card.session, pins[0].id, somePin()));

    auto plain = card.h.plugin->decipher(*card.session, signingId, ciphertext, DecipherMechanism::RSA_PKCS1_V15);
    EXPECT_EQ(plain.outcome, DecipherResultOutcome::PluginError);
    EXPECT_TRUE(plain.plaintext.empty());
    EXPECT_EQ(card.script.count(carriesAPin), 0U);
    EXPECT_EQ(card.script.count(isManageSecurityEnvironment), 0U);
    EXPECT_EQ(card.script.count(isSecurityOperation), 0U);

    const auto signing = describedKey(*card.h.plugin, *card.session, signingId);
    EXPECT_FALSE(signing.canDecipher);
    EXPECT_TRUE(signing.canSign);
    ASSERT_EQ(signing.pin, pins[0].id);
    int transactions = 0;
    LibreSCRS::SmartCard::Internal::connectionOf(*card.session).setDetachedTransactionReleaseObserver([&transactions] {
        ++transactions;
    });
    const auto before = card.script.log.size();
    plain = card.h.plugin->decipher(*card.session, signingId, ciphertext, DecipherMechanism::RSA_PKCS1_V15);
    EXPECT_EQ(plain.outcome, DecipherResultOutcome::PluginError);
    EXPECT_TRUE(plain.plaintext.empty());
    EXPECT_EQ(card.script.log.size(), before) << "the kept table answers; the card is not asked";
    EXPECT_EQ(transactions, 0) << "the kept table answers before any channel work";
    LibreSCRS::SmartCard::Internal::connectionOf(*card.session).setDetachedTransactionReleaseObserver({});

    // The deposit survived both refusals: the key wants its PIN for every
    // signature, and signs.
    ASSERT_TRUE(signing.alwaysAuthenticate);
    const auto signature = card.h.plugin->sign(*card.session, signingId, kCardEdgeMessage, SignMechanism::RSA_SHA256);
    ASSERT_EQ(signature.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(keys.signing.verifies(EVP_sha256(), kCardEdgeMessage, signature.signature));
    EXPECT_EQ(card.script.count(carriesAPin), 1U);
}

// Control: the decrypt bit alone makes a key that decrypts -- and one that
// does not sign.
TEST(OpenscDecipherByKeyId, KeyWithOnlyADecryptUsageDeciphers)
{
    SigningBoundCardEdge card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    auto* exchangeKey = card.key(CardEdgeScript::kKeyExchangeKeyFid);
    ASSERT_NE(exchangeKey, nullptr);
    static_cast<sc_pkcs15_prkey_info_t*>(exchangeKey->data)->usage = SC_PKCS15_PRKEY_USAGE_DECRYPT;
    const auto& keys = cardEdgeKeys();
    const auto exchange = card.row(keys.exchange.certDer);
    ASSERT_TRUE(exchange.pin.has_value());
    EXPECT_TRUE(exchange.canDecipher);
    EXPECT_FALSE(exchange.canSign);
    EXPECT_FALSE(LibreSCRS::OpenSc::keptTableRefuses(*card.s, exchange.id, LibreSCRS::OpenSc::KeyOperation::Decipher));
    card.s->pinDeposits.insert_or_assign(*exchange.pin, somePin());

    const auto plain = card.decipher(exchange.id, keys.exchange.encryptPkcs1(kCardEdgeSecret));

    ASSERT_EQ(plain.outcome, LibreSCRS::Plugin::DecipherResultOutcome::Ok);
    EXPECT_EQ(plain.plaintext, kCardEdgeSecret);
    EXPECT_EQ(card.script.chosenKey, CardEdgeScript::kKeyExchangeKeyFid);
    EXPECT_EQ(card.script.count(carriesAPin), 1U);
    EXPECT_EQ(card.script.count(isSecurityOperation), 1U);
}

// A PIN object whose path is the application's own is published as a PIN of
// the application, and that published id is the one name a deposit is found
// under: the key's row carries it, and the operation asks for nothing else.
// The same value deposited under another name for the same PIN -- the DF form
// with the application's path -- is never presented.
TEST(OpenscSignByKeyId, DepositByPublishedPinIdIsFoundForApplicationPathPin)
{
    SigningBoundCardEdge card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    // The application directory, and the PIN object placed in it.
    sc_path_t applicationPath{};
    sc_format_path("7001", &applicationPath);
    applicationPath.type = SC_PATH_TYPE_FILE_ID;
    ASSERT_EQ(card.s->p15card->file_app, nullptr) << "rig: the emulated card declares no application directory";
    card.s->p15card->file_app = sc_file_new();
    ASSERT_NE(card.s->p15card->file_app, nullptr);
    card.s->p15card->file_app->path = applicationPath;
    sc_pkcs15_object_t* pinObjects[2] = {};
    ASSERT_EQ(sc_pkcs15_get_objects(card.s->p15card, SC_PKCS15_TYPE_AUTH_PIN, pinObjects, 2), 1);
    static_cast<sc_pkcs15_auth_info_t*>(pinObjects[0]->data)->path = applicationPath;

    const auto& keys = cardEdgeKeys();
    const auto signing = card.row(keys.signing.certDer);
    ASSERT_EQ(signing.protection, KeyProtection::Pin);
    ASSERT_TRUE(signing.pin.has_value());
    EXPECT_EQ(signing.pin->scope, LibreSCRS::Plugin::PinScope::Application);
    EXPECT_TRUE(signing.alwaysAuthenticate);

    // Under another name for the same PIN: not found, so the key that wants
    // its PIN per operation does not run.
    const PinId dfForm{signing.pin->reference, LibreSCRS::Plugin::PinScope::Df, {0x70, 0x01}};
    ASSERT_NE(dfForm, *signing.pin);
    card.s->pinDeposits.insert_or_assign(dfForm, somePin());
    auto result = card.sign(signing.id);
    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(card.script.count(carriesAPin), 0U);
    EXPECT_EQ(card.script.count(isSecurityOperation), 0U);

    // Under the published id: presented once, and the key signs.
    card.s->pinDeposits.clear();
    card.s->pinDeposits.insert_or_assign(*signing.pin, somePin());
    result = card.sign(signing.id);
    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(keys.signing.verifies(EVP_sha256(), kCardEdgeMessage, result.signature));
    EXPECT_EQ(card.script.count(carriesAPin), 1U);
}

// A PIN the card refuses is the card's verdict on the PIN, reported as such,
// and the key is not used.
TEST(OpenscSignByKeyId, RefusedPinIsReportedAndNothingIsSigned)
{
    ClaimedCardEdge card("CardEdgeRefusedPinReader");
    makeItSign(card.script);
    card.script.acceptedPin = "9999";
    ASSERT_TRUE(card.claim());
    const auto signing = describedKey(*card.h.plugin, *card.session, keyIdOf(cardEdgeKeys().signing.certDer));
    ASSERT_TRUE(signing.pin.has_value());
    ASSERT_TRUE(card.h.plugin->depositPin(*card.session, *signing.pin, somePin()));

    const auto result = card.h.plugin->sign(*card.session, signing.id, kCardEdgeMessage, SignMechanism::RSA_SHA256);

    EXPECT_EQ(result.outcome, SignResultOutcome::PinIncorrect);
    EXPECT_EQ(card.script.count(carriesAPin), 1U) << "a refused PIN is presented once";
    EXPECT_EQ(card.script.count(isSecurityOperation), 0U);
}

// ── existing rows: begin
//
// What the plugin does today for every card it serves, written down as it
// was measured: the commands a claim and a listing send, and the records a
// listing returns. The values below are a recording, not a rule; a change
// that moves one of them changed a card this suite stands for.

// Internal seam defined in lib/opensc-plugin/src/opensc_card_plugin.cpp
// (compiled into this test binary).
namespace LibreSCRS::OpenSc {
std::vector<LibreSCRS::Plugin::PinStatusEntry> buildPinStatusEntries(const sc_pkcs15_card_t& card,
                                                                     sc_pkcs15_object_t* const* pinObjs, int pinCount,
                                                                     const char* driverShortName,
                                                                     std::span<const LibreSCRS::Plugin::KeyData> keys);
} // namespace LibreSCRS::OpenSc

namespace {

using LibreSCRS::Plugin::Pairing;
using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinRecovery;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::Plugin::UnblockStyle;

/// A command as the rig records it: its instruction byte and whether it carried data.
using RecordedCommand = std::pair<std::uint8_t, bool>;

const std::optional<int> kNoCount;
const std::optional<std::size_t> kNoLength;
const std::optional<PinId> kNoPin;

/// What one PIN record carried when it was recorded. The keys it protects
/// are named by the case, which knows them.
struct RecordedPin
{
    const char* label;
    PinId id;
    PinKind kind;
    PinState state;
    std::optional<int> retriesLeft;
    std::optional<int> retriesMax;
    bool canChange;
    bool activatable;
    bool unblockable;
    std::optional<PinId> unblockedBy;
    UnblockStyle unblockStyle;
    PinRecovery recovery;
    bool probeSafe;
    std::optional<int> unblocksLeft;
    std::optional<int> usesLeft;
    std::optional<int> usesMax;
    std::optional<std::size_t> minLength;
    std::optional<std::size_t> maxLength;
    bool givesBlockedGuidance;
};

/// Every field of @p entry against @p recorded, and @p protects against the
/// keys it lists.
void expectAsRecorded(const PinStatusEntry& entry, const RecordedPin& recorded, const std::vector<KeyId>& protects)
{
    SCOPED_TRACE(recorded.label);
    EXPECT_EQ(entry.label, recorded.label);
    EXPECT_EQ(entry.id, recorded.id);
    EXPECT_EQ(entry.kind, recorded.kind);
    EXPECT_EQ(entry.state, recorded.state);
    EXPECT_EQ(entry.retriesLeft, recorded.retriesLeft);
    EXPECT_EQ(entry.retriesMax, recorded.retriesMax);
    EXPECT_EQ(entry.canChange, recorded.canChange);
    EXPECT_EQ(entry.activatable, recorded.activatable);
    EXPECT_EQ(entry.unblockable, recorded.unblockable);
    EXPECT_EQ(entry.unblockedBy, recorded.unblockedBy);
    EXPECT_EQ(entry.unblockStyle, recorded.unblockStyle);
    EXPECT_EQ(entry.recovery, recorded.recovery);
    EXPECT_EQ(entry.probeSafe, recorded.probeSafe);
    EXPECT_EQ(entry.unblocksLeft, recorded.unblocksLeft);
    EXPECT_EQ(entry.usesLeft, recorded.usesLeft);
    EXPECT_EQ(entry.usesMax, recorded.usesMax);
    EXPECT_EQ(entry.minLength, recorded.minLength);
    EXPECT_EQ(entry.maxLength, recorded.maxLength);
    EXPECT_EQ(entry.blockedGuidance.has_value(), recorded.givesBlockedGuidance);
    EXPECT_EQ(entry.protects, protects);
}

/// What one key record carried when it was recorded.
struct RecordedKey
{
    const char* label;
    KeyProtection protection;
    std::optional<PinId> pin;
    bool canSign;
    bool canDecipher;
    bool canDerive;
    bool canSignPss;
    bool alwaysAuthenticate;
    bool activationPending;
    bool activatable;
    bool givesActivationGuidance;
};

void expectAsRecorded(const KeyData& key, const RecordedKey& recorded)
{
    SCOPED_TRACE(recorded.label);
    EXPECT_EQ(key.label, recorded.label);
    EXPECT_EQ(key.protection, recorded.protection);
    EXPECT_EQ(key.pin, recorded.pin);
    EXPECT_EQ(key.canSign, recorded.canSign);
    EXPECT_EQ(key.canDecipher, recorded.canDecipher);
    EXPECT_EQ(key.canDerive, recorded.canDerive);
    EXPECT_EQ(key.canSignPss, recorded.canSignPss);
    EXPECT_EQ(key.alwaysAuthenticate, recorded.alwaysAuthenticate);
    EXPECT_EQ(key.activationPending, recorded.activationPending);
    EXPECT_EQ(key.activatable, recorded.activatable);
    EXPECT_EQ(key.activationGuidance.has_value(), recorded.givesActivationGuidance);
}

/// The commands the scripted card saw while it was claimed. The driver's
/// selection of the application the probe has just selected is answered
/// without the card, so it is not among them.
const std::vector<RecordedCommand> kRecordedClaim{
    {0xA4, true},  {0xA4, true}, {0xA4, true},  {0xA4, true},  {0xA4, true}, {0xB0, false}, {0xA4, true},
    {0xB0, false}, {0xA4, true}, {0xB0, false}, {0x20, false}, {0xA4, true}, {0xB0, false}, {0xB0, false},
    {0xB0, false}, {0xA4, true}, {0xB0, false}, {0xB0, false}, {0xB0, false}};

/// The commands it saw while its keys, certificates and PINs were listed.
/// Each of the two PIN lists asks for the tries left: the PIN's directory is
/// selected and the VERIFY carries no data, so it presents nothing.
const std::vector<RecordedCommand> kRecordedListing{{0xA4, true}, {0x20, false}, {0xA4, true}, {0x20, false}};

/// The one PIN the scripted card lists.
const PinId kRecordedCardPin{0x80, PinScope::Application, {}};
const RecordedPin kRecordedCardPinRecord{"User PIN",
                                         kRecordedCardPin,
                                         PinKind::UserPin,
                                         PinState::Operational,
                                         kNoCount,
                                         kNoCount,
                                         true,
                                         false,
                                         false,
                                         kNoPin,
                                         UnblockStyle::Unknown,
                                         PinRecovery::IssuerProcess,
                                         true,
                                         kNoCount,
                                         kNoCount,
                                         kNoCount,
                                         std::size_t{4},
                                         std::size_t{8},
                                         true};

std::size_t countOf(const std::vector<RecordedCommand>& commands, std::uint8_t instruction)
{
    return static_cast<std::size_t>(std::count_if(
        commands.begin(), commands.end(), [instruction](const auto& command) { return command.first == instruction; }));
}

/// The PIN objects every row below is given: a plain PIN, a local one whose
/// counter is unknown, a PIN with no tries left, a PIN the card wants
/// changed, and the unblocking PIN the first and the third name.
struct RecordedPinObjects
{
    static constexpr std::size_t kCount = 5;

    RecordedPinObjects()
    {
        set(0, "PIN", 0x01, SC_PKCS15_PIN_FLAG_INITIALIZED, 2);
        set(1, "Local PIN", 0x02, SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_LOCAL, -1);
        set(2, "Spent PIN", 0x03, SC_PKCS15_PIN_FLAG_INITIALIZED, 0);
        set(3, "PIN to change", 0x04, SC_PKCS15_PIN_FLAG_INITIALIZED, 2);
        set(4, "PUK", 0x05, SC_PKCS15_PIN_FLAG_INITIALIZED | SC_PKCS15_PIN_FLAG_UNBLOCKING_PIN, 2);
        infos[3].logged_in = SC_PIN_STATE_LOGGED_OUT | SC_PIN_STATE_NEEDS_CHANGE;
        infos[4].auth_id.value[0] = 0x09;
        infos[4].auth_id.len = 1;
        for (const std::size_t unblocked : {std::size_t{0}, std::size_t{2}}) {
            objects[unblocked].auth_id.value[0] = 0x09;
            objects[unblocked].auth_id.len = 1;
        }
    }

    void set(std::size_t i, const char* label, int reference, unsigned int flags, int triesLeft)
    {
        infos[i].attrs.pin.flags = flags;
        infos[i].attrs.pin.reference = reference;
        infos[i].tries_left = triesLeft;
        objects[i].type = SC_PKCS15_TYPE_AUTH_PIN;
        std::strncpy(objects[i].label, label, sizeof(objects[i].label) - 1);
        objects[i].data = &infos[i];
        pointers[i] = &objects[i];
    }

    std::array<sc_pkcs15_auth_info_t, kCount> infos{};
    std::array<sc_pkcs15_object_t, kCount> objects{};
    std::array<sc_pkcs15_object_t*, kCount> pointers{};
};

/// The records of one driver's row, in the order of @ref RecordedPinObjects.
struct RecordedRow
{
    const char* driver;
    std::array<RecordedPin, RecordedPinObjects::kCount> pins;
};

const PinId kPlain{0x01, PinScope::Global, {}};
const PinId kLocal{0x02, PinScope::Application, {}};
const PinId kSpent{0x03, PinScope::Global, {}};
const PinId kToChange{0x04, PinScope::Global, {}};
const PinId kPuk{0x05, PinScope::Global, {}};

/// A record of the rows that carry no counters but the tries, no lengths
/// and no keys: the fields that differ between them.
RecordedPin recordedPin(const char* label, const PinId& id, PinKind kind, PinState state,
                        std::optional<int> retriesLeft, bool canChange, bool unblockable,
                        std::optional<PinId> unblockedBy, UnblockStyle unblockStyle, PinRecovery recovery,
                        bool probeSafe, bool givesBlockedGuidance)
{
    return RecordedPin{label,
                       id,
                       kind,
                       state,
                       retriesLeft,
                       kNoCount,
                       canChange,
                       false,
                       unblockable,
                       unblockedBy,
                       unblockStyle,
                       recovery,
                       probeSafe,
                       kNoCount,
                       kNoCount,
                       kNoCount,
                       kNoLength,
                       kNoLength,
                       givesBlockedGuidance};
}

std::array<RecordedPin, RecordedPinObjects::kCount> recordedWithoutARow()
{
    const auto unknown = PinRecovery::Unknown;
    const auto noStyle = UnblockStyle::Unknown;
    return {{
        recordedPin("PIN", kPlain, PinKind::UserPin, PinState::Operational, 2, true, false, kNoPin, noStyle, unknown,
                    false, false),
        recordedPin("Local PIN", kLocal, PinKind::UserPin, PinState::Operational, kNoCount, true, false, kNoPin,
                    noStyle, unknown, false, false),
        recordedPin("Spent PIN", kSpent, PinKind::UserPin, PinState::Blocked, 0, true, false, kNoPin, noStyle, unknown,
                    false, false),
        recordedPin("PIN to change", kToChange, PinKind::UserPin, PinState::NeedsChange, 2, true, false, kNoPin,
                    noStyle, unknown, false, false),
        recordedPin("PUK", kPuk, PinKind::Puk, PinState::Operational, 2, false, false, kNoPin, noStyle, unknown, false,
                    false),
    }};
}

std::vector<RecordedRow> recordedRows()
{
    const auto unknown = PinRecovery::Unknown;
    const auto issuer = PinRecovery::IssuerProcess;
    const auto viaPuk = PinRecovery::HolderViaPuk;
    const auto noStyle = UnblockStyle::Unknown;
    const auto newPin = UnblockStyle::SetsNewPin;
    return {
        {"PIV-II",
         {{
             recordedPin("PIN", kPlain, PinKind::UserPin, PinState::Operational, 2, true, true, kPuk, newPin, viaPuk,
                         true, false),
             recordedPin("Local PIN", kLocal, PinKind::UserPin, PinState::Operational, kNoCount, true, false, kNoPin,
                         noStyle, unknown, true, false),
             recordedPin("Spent PIN", kSpent, PinKind::UserPin, PinState::Blocked, 0, true, true, kPuk, newPin, viaPuk,
                         true, false),
             recordedPin("PIN to change", kToChange, PinKind::UserPin, PinState::NeedsChange, 2, true, false, kNoPin,
                         noStyle, unknown, true, false),
             recordedPin("PUK", kPuk, PinKind::Puk, PinState::Operational, 2, false, false, kNoPin, noStyle,
                         PinRecovery::None, true, false),
         }}},
        {"srbeid",
         {{
             recordedPin("PIN", kPlain, PinKind::UserPin, PinState::Operational, 2, true, false, kNoPin, noStyle,
                         issuer, true, true),
             recordedPin("Local PIN", kLocal, PinKind::UserPin, PinState::Operational, kNoCount, true, false, kNoPin,
                         noStyle, issuer, true, true),
             recordedPin("Spent PIN", kSpent, PinKind::UserPin, PinState::Blocked, 0, true, false, kNoPin, noStyle,
                         issuer, true, true),
             recordedPin("PIN to change", kToChange, PinKind::UserPin, PinState::NeedsChange, 2, true, false, kNoPin,
                         noStyle, issuer, true, true),
             recordedPin("PUK", kPuk, PinKind::Puk, PinState::Operational, 2, false, false, kNoPin, noStyle, unknown,
                         true, false),
         }}},
        {"no-such-driver", recordedWithoutARow()},
        {nullptr, recordedWithoutARow()},
    };
}

} // namespace

// A first-generation card whose two containers hold one certificate: the
// claim, then keys, certificates and PINs, the PINs twice. The commands the
// card saw are the recording, each with whether it carried data; so is every
// record the listing returned.
TEST(OpenscExistingRowsUnchanged, ListingACardEdgeCardSendsTheRecordedCommands)
{
    ClaimedCardEdge card("CardEdgeRecordedListingReader");
    ASSERT_TRUE(card.claim());
    const auto claiming = card.commands;
    card.commands.clear();

    const auto keys = card.h.plugin->readKeys(*card.session);
    const auto certs = card.h.plugin->readCertificates(*card.session);
    const auto pins = card.h.plugin->getPINList(*card.session);
    const auto pinsAgain = card.h.plugin->getPINList(*card.session);
    const auto listing = card.commands;

    EXPECT_EQ(claiming, kRecordedClaim);
    EXPECT_EQ(listing, kRecordedListing);
    EXPECT_EQ(countOf(claiming, 0xCB), 0U) << "no card of this row is sent GET DATA";
    EXPECT_EQ(countOf(listing, 0xCB), 0U) << "no card of this row is sent GET DATA";

    EXPECT_EQ(keys.size(), 0U);
    ASSERT_EQ(pins.size(), 1U);
    expectAsRecorded(pins[0], kRecordedCardPinRecord, {});
    ASSERT_EQ(pinsAgain.size(), 1U);
    expectAsRecorded(pinsAgain[0], kRecordedCardPinRecord, {});

    ASSERT_EQ(certs.size(), 2U);
    EXPECT_EQ(certs[0].label, "Key Exchange Certificate");
    EXPECT_EQ(certs[1].label, "Digital Signature Certificate");
    for (const auto& cert : certs) {
        SCOPED_TRACE(cert.label);
        EXPECT_EQ(cert.pairing, Pairing::NoKey);
        EXPECT_FALSE(cert.key.has_value());
    }
}

// The same PIN objects under every other driver name: each record carries
// what it carried when it was recorded, field by field.
TEST(OpenscExistingRowsUnchanged, RecordsOfEveryOtherRowAreAsRecorded)
{
    const sc_pkcs15_card_t noApplicationFile{};
    for (const auto& row : recordedRows()) {
        SCOPED_TRACE(row.driver != nullptr ? row.driver : "(no driver name)");
        RecordedPinObjects pins;
        const auto entries = LibreSCRS::OpenSc::buildPinStatusEntries(
            noApplicationFile, pins.pointers.data(), static_cast<int>(RecordedPinObjects::kCount), row.driver, {});
        ASSERT_EQ(entries.size(), RecordedPinObjects::kCount);
        for (std::size_t i = 0; i < entries.size(); ++i)
            expectAsRecorded(entries[i], row.pins[i], {});
    }
}

// A first-generation card with a certificate of its own for each key: no key
// waits for an activation step and none offers one, and the keys, the
// certificates and the PIN are listed as they were recorded, with no command
// after the claim but the question for the tries left.
TEST(OpenscExistingRowsUnchanged, KeysOfACardEdgeCardCarryNoActivationState)
{
    ClaimedCardEdge card("CardEdgeRecordedKeysReader");
    card.script.setSigningCertificate(LibreSCRS::TestSupport::makeRsaTestKey("signing").certDer);
    ASSERT_TRUE(card.claim());
    const auto claiming = card.commands;
    card.commands.clear();

    const auto keys = card.h.plugin->readKeys(*card.session);
    const auto certs = card.h.plugin->readCertificates(*card.session);
    const auto pins = card.h.plugin->getPINList(*card.session);
    const auto pinsAgain = card.h.plugin->getPINList(*card.session);
    const auto listing = card.commands;

    ASSERT_EQ(keys.size(), 2U);
    expectAsRecorded(keys[0], RecordedKey{"Key Exchange Certificate", KeyProtection::Pin, kRecordedCardPin, true, true,
                                          false, true, false, false, false, false});
    expectAsRecorded(keys[1], RecordedKey{"Digital Signature Certificate", KeyProtection::Pin, kRecordedCardPin, true,
                                          false, false, true, true, false, false, false});

    const std::vector<KeyId> bothKeys{keys[0].id, keys[1].id};
    ASSERT_EQ(pins.size(), 1U);
    expectAsRecorded(pins[0], kRecordedCardPinRecord, bothKeys);
    ASSERT_EQ(pinsAgain.size(), 1U);
    expectAsRecorded(pinsAgain[0], kRecordedCardPinRecord, bothKeys);

    ASSERT_EQ(certs.size(), 2U);
    EXPECT_EQ(certs[0].label, "Key Exchange Certificate");
    EXPECT_EQ(certs[1].label, "Digital Signature Certificate");
    for (std::size_t i = 0; i < certs.size(); ++i) {
        SCOPED_TRACE(certs[i].label);
        EXPECT_EQ(certs[i].pairing, Pairing::CardDeclared);
        EXPECT_EQ(certs[i].key, std::optional<KeyId>{keys[i].id});
    }

    EXPECT_EQ(listing, kRecordedListing);
    EXPECT_EQ(countOf(claiming, 0xCB), 0U) << "no card of this row is sent GET DATA";
    EXPECT_EQ(countOf(listing, 0xCB), 0U) << "no card of this row is sent GET DATA";
}

// ── existing rows: end

// ── second-suite card behind the vendored driver ────────────────────────────
//
// The scripted card of the second applet suite, connected and bound by the
// srbeid2 driver that is linked into this binary. What OpenSC sends that the
// card does not know is rewritten by the adapter; the card answers.

namespace {

using LibreSCRS::TestSupport::OpenscScriptedSdoCard;

/// The scripted second-suite card behind sc_connect_card and the plugin's
/// binding function. A test changes the fields of `script.card`; to start
/// from another state it passes that state to the constructor, never assigns
/// it to `script.card`: the adapter adds files to the state it is built over.
struct BoundSecondSuiteCard : BoundScriptedCard<OpenscScriptedSdoCard>
{
    /// @param bindNow  false leaves the card unbound, for a test that changes it first.
    explicit BoundSecondSuiteCard(bool bindNow = true)
        : BoundScriptedCard<OpenscScriptedSdoCard>(OpenscScriptedSdoCard::atr(), bindNow)
    {}

    /// @param state    the card to start from, in place of the measured one.
    /// @param bindNow  false leaves the card unbound, for a test that changes it first.
    explicit BoundSecondSuiteCard(LibreSCRS::TestSupport::ScriptedSdoCard state, bool bindNow = true)
        : BoundScriptedCard<OpenscScriptedSdoCard>(OpenscScriptedSdoCard::atr(), false)
    {
        script = OpenscScriptedSdoCard{std::move(state)};
        if (bindNow)
            bind();
    }

    /// The objects OpenSC lists for @p type, read from the card when their
    /// directory was not read yet.
    std::vector<sc_pkcs15_object_t*> objectsOfType(unsigned int type) const
    {
        std::vector<sc_pkcs15_object_t*> found(16);
        const int count = s->p15card ? sc_pkcs15_get_objects(s->p15card, type, found.data(), found.size()) : 0;
        found.resize(count > 0 ? static_cast<std::size_t>(count) : 0);
        return found;
    }

    /// The first command the adapter could not rewrite, for a failure message.
    std::string firstUnexpected() const
    {
        return script.unexpected.empty() ? std::string{"(none)"}
                                         : OpenscScriptedSdoCard::hex(script.unexpected.front());
    }
};

} // namespace

TEST(OpenscSecondSuiteCard, TheVendoredDriverBindsTheScriptedCard)
{
    BoundSecondSuiteCard card;
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();
    ASSERT_EQ(card.connectRc, SC_SUCCESS);
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    ASSERT_NE(card.s->card, nullptr);
    ASSERT_STREQ(card.s->card->driver->short_name, "srbeid2");

    // The card access number is in the directory and is not a PIN to anyone above the driver.
    EXPECT_EQ(card.objectsOfType(SC_PKCS15_TYPE_AUTH_PIN).size(), 3u);
    EXPECT_EQ(card.objectsOfType(SC_PKCS15_TYPE_PRKEY).size(), 2u);
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();
}

// A test that starts from another card state hands it to the rig, which
// builds the adapter over it: the files OpenSC needs are added to that state
// too, and the card binds as the default one does.
TEST(OpenscSecondSuiteCard, AStatePassedToTheRigBinds)
{
    auto state = LibreSCRS::TestSupport::measuredShapeBCard();
    state.setRetries(0x86, 2);

    BoundSecondSuiteCard card{std::move(state)};
    ASSERT_EQ(card.connectRc, SC_SUCCESS);
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    ASSERT_STREQ(card.s->card->driver->short_name, "srbeid2");
    EXPECT_EQ(card.objectsOfType(SC_PKCS15_TYPE_AUTH_PIN).size(), 3u);
    EXPECT_EQ(card.script.card.pin(0x86).retriesLeft, 2);
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();
}

// The driver that is linked here answers the state query of a PIN from the
// PIN object: GET DATA, and no VERIFY. A driver that left the query to the
// ISO 7816 layer would get "not supported" from it, or -- once it declares
// that the card answers the query -- the VERIFY without data. Either turns
// this red.
//
// The query is made the way the plugin will make it: under the card lock, the
// DF of the PIN selected first, with a structure of its own. The answer is
// read from that structure; what the directory object holds is not touched.
TEST(OpenscSecondSuiteCard, ThePinStateQueryOfTheDriverSendsNoVerify)
{
    BoundSecondSuiteCard card;
    ASSERT_EQ(card.connectRc, SC_SUCCESS);
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    ASSERT_STREQ(card.s->card->driver->short_name, "srbeid2");

    struct Expected
    {
        int reference;
        int tries;
        bool needsChange;
    };
    // The user PIN, the signature PIN in transport mode, the unblocking code.
    const std::vector<Expected> expected{{0x86, 3, false}, {0x92, 3, true}, {0x93, 5, false}};

    const auto pins = card.objectsOfType(SC_PKCS15_TYPE_AUTH_PIN);
    ASSERT_EQ(pins.size(), expected.size());

    std::vector<int> asked;
    for (const sc_pkcs15_object_t* object : pins) {
        const auto* info = static_cast<const sc_pkcs15_auth_info_t*>(object->data);
        ASSERT_NE(info, nullptr);
        SCOPED_TRACE(object->label);
        const auto row = std::find_if(expected.begin(), expected.end(),
                                      [&](const Expected& e) { return e.reference == info->attrs.pin.reference; });
        ASSERT_NE(row, expected.end()) << "PIN reference " << info->attrs.pin.reference;
        asked.push_back(row->reference);

        const sc_pkcs15_auth_info_t before = *info;
        const std::size_t from = card.script.log.size();

        sc_pin_cmd_data data{};
        data.cmd = SC_PIN_CMD_GET_INFO;
        data.pin_type = info->auth_method;
        data.pin_reference = info->attrs.pin.reference;

        ASSERT_GT(info->path.len, 0u);
        ASSERT_EQ(sc_lock(card.s->card), SC_SUCCESS);
        const int selectRc = sc_select_file(card.s->card, &info->path, nullptr);
        const int queryRc = selectRc == SC_SUCCESS ? sc_pin_cmd(card.s->card, &data) : selectRc;
        ASSERT_EQ(sc_unlock(card.s->card), SC_SUCCESS);

        std::size_t objectReads = 0;
        for (std::size_t i = from; i < card.script.log.size(); ++i) {
            const auto& cmd = card.script.log[i];
            EXPECT_NE(cmd.ins, 0x20) << OpenscScriptedSdoCard::hex(cmd);
            if (cmd.ins == 0xCB) {
                ++objectReads;
                EXPECT_EQ(cmd.p1, 0x3F) << OpenscScriptedSdoCard::hex(cmd);
                EXPECT_EQ(cmd.p2, 0xFF) << OpenscScriptedSdoCard::hex(cmd);
            }
        }
        EXPECT_GT(objectReads, 0u);

        ASSERT_EQ(selectRc, SC_SUCCESS);
        ASSERT_EQ(queryRc, SC_SUCCESS);
        EXPECT_EQ(data.pin1.tries_left, row->tries);
        EXPECT_EQ(data.pin1.max_tries, row->tries);
        EXPECT_EQ((data.pin1.logged_in & SC_PIN_STATE_NEEDS_CHANGE) != 0, row->needsChange);

        EXPECT_EQ(info->tries_left, before.tries_left);
        EXPECT_EQ(info->max_tries, before.max_tries);
        EXPECT_EQ(info->logged_in, before.logged_in);
    }
    std::sort(asked.begin(), asked.end());
    EXPECT_EQ(asked, (std::vector<int>{0x86, 0x92, 0x93}));
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();
}

// ── the bare platform ATR ───────────────────────────────────────────────────

namespace {

/// A scripted card claimed through the plugin's entry points. @p Script
/// answers one typed command at a time and keeps its own record of them.
template <class Script>
struct ClaimedScriptedCard
{
    /// @param reader   the name of the detached reader the session stands on.
    /// @param initial  the card to start from; a test that needs another
    ///                 state passes it here.
    explicit ClaimedScriptedCard(const char* reader, Script initial = Script{})
        : session(LibreSCRS::SmartCard::Testing::makeDetachedCardSession(reader)), script(std::move(initial))
    {
        LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedRawResponder(
            [this](std::span<const std::uint8_t> bytes) { return script(parseShortApdu(bytes)); });
    }

    /// Offers the card to the plugin under @p atr.
    [[nodiscard]] bool claim(const std::vector<std::uint8_t>& atr)
    {
        return h.plugin->canHandleConnection(atr, *session);
    }

    PluginHandle h;
    std::shared_ptr<CardSession> session;
    Script script;
};

/// The bare platform ATR a card of the second suite may carry on its
/// contact interface. The driver of the second suite does not list it.
const std::vector<std::uint8_t> kBarePlatformAtr{0x3B, 0xDE, 0x97, 0x00, 0x80, 0x31, 0xFE, 0x45, 0x53, 0x43, 0x45, 0x20,
                                                 0x38, 0x2E, 0x30, 0x2D, 0x43, 0x32, 0x56, 0x30, 0x0D, 0x0A, 0x2D};

/// The commands of @p log from @p from on, each as hexadecimal text.
std::vector<std::string> sentFrom(const std::vector<APDUCommand>& log, std::size_t from)
{
    std::vector<std::string> sent;
    for (std::size_t i = from; i < log.size(); ++i)
        sent.push_back(OpenscScriptedSdoCard::hex(log[i]));
    return sent;
}

/// The status word of @p answer as hexadecimal text.
std::string statusText(const APDUResponse& answer)
{
    return std::format("{:04X}", (answer.sw1 << 8) | answer.sw2);
}

} // namespace

// A card of the second suite that answers to reset with the bare platform
// string, and nothing configured: who takes it, what is sent to it, and what
// the plugin publishes for it.
//
// The first generation shares this ATR, so the driver of the second suite
// lists it as one to confirm: it reads EF.DIR and takes the card when that
// lists the applet template of the suite and the card then selects the
// application. The card is bound, and the plugin claims it and lists its
// certificates.
TEST(OpenscSecondSuiteCard, TheContactAnswerToResetIsRecognizedByContent)
{
    using Sent = std::vector<std::string>;
    const std::string selectApplication = "00A4040C 0C A000000063504B43532D3135";
    // SELECT of EF.DIR by its path from the root, READ BINARY of all of it, SELECT of the application.
    const Sent recognition{"00A40800 02 2F00 00", "00B00000 25", selectApplication};

    // Connected and bound directly, each answer of the card beside its command.
    {
        BoundScriptedCard<OpenscScriptedSdoCard> card(kBarePlatformAtr, false);
        card.script = OpenscScriptedSdoCard::onContact(LibreSCRS::TestSupport::secondSuiteCardWithCertificates());
        Sent answers;
        card.conn.setDetachedRawResponder([&](std::span<const std::uint8_t> bytes) {
            const auto answer = card.script(parseShortApdu(bytes));
            answers.push_back(statusText(answer));
            return answer;
        });

        card.connectRc = sc_connect_card(&card.s->bridge->reader, &card.s->card);
        ASSERT_EQ(card.connectRc, SC_SUCCESS);
        ASSERT_NE(card.s->card, nullptr);
        ASSERT_STREQ(card.s->card->driver->short_name, "srbeid2");
        EXPECT_EQ(LibreSCRS::OpenSc::familyFromDriverShortName(card.s->card->driver->short_name),
                  LibreSCRS::Plugin::Internal::FamilyId::AppletSuiteGen2);
        EXPECT_EQ(sentFrom(card.script.log, 0), recognition);
        EXPECT_EQ(answers, (Sent{"9000", "9000", "9000"}));

        card.bindRc = LibreSCRS::OpenSc::bindWithoutPinCache(card.s->card, &card.s->p15card);
        EXPECT_EQ(card.bindRc, SC_SUCCESS);
        EXPECT_NE(card.s->p15card, nullptr);
        EXPECT_TRUE(card.script.unexpected.empty()) << OpenscScriptedSdoCard::hex(card.script.unexpected.front());
    }

    // Through the plugin: the claim, then the certificates.
    {
        ClaimedScriptedCard<OpenscScriptedSdoCard> card(
            "BarePlatformAtrReader",
            OpenscScriptedSdoCard::onContact(LibreSCRS::TestSupport::secondSuiteCardWithCertificates()));
        EXPECT_TRUE(card.claim(kBarePlatformAtr));

        // The plugin's own SELECT of the application, the recognition as
        // above, then the binding: TokenInfo (5032), the ODF (5031) and the
        // two directory files the ODF names.
        Sent claim{selectApplication};
        claim.insert(claim.end(), recognition.begin(), recognition.end());
        claim.insert(claim.end(), {"00A4080C 02 5015", "00A40800 04 50155032 00", "00B00000 18",
                                   "00A40800 04 50155031 00", "00B00000 18", "00A40800 04 50154408 00", "00B00000 CF",
                                   "00A40800 04 50154400 00", "00B00000 4C"});
        EXPECT_EQ(sentFrom(card.script.log, 0), claim);

        const auto certificates = card.h.plugin->readCertificates(*card.session);
        EXPECT_FALSE(certificates.empty());
        EXPECT_TRUE(card.script.unexpected.empty()) << OpenscScriptedSdoCard::hex(card.script.unexpected.front());
    }
}

// ── recognition on the contact interface ────────────────────────────────────
//
// The bare platform ATR is shared by both generations, so the driver of the
// second suite confirms it by what EF.DIR lists. A first-generation card with
// any ATR of its driver's table must reach its driver as before.

namespace {

/// The answers to reset of the first-generation driver's table, as OpenSC
/// writes them.
const std::vector<std::string_view> kFirstGenerationAtrs{
    "3B:FF:94:00:00:81:31:80:43:80:31:80:65:B0:85:02:01:F3:12:0F:FF:82:90:00:79",
    "3B:F8:13:00:00:81:31:FE:45:4A:43:4F:50:76:32:34:31:B7",
    "3B:FA:13:00:00:81:31:FE:45:4A:43:4F:50:32:31:56:32:33:31:91",
    "3B:F4:13:00:00:81:31:FE:45:52:46:5A:4F:ED",
    "3B:7A:96:00:00:80:65:A2:01:01:02:3D:72:D6:43",
    "3B:F9:96:00:00:80:31:FE:45:53:43:45:37:20:47:43:4E:33:5E",
    "3B:FD:94:00:00:81:31:80:43:80:31:80:65:B1:F3:01:07:0F:83:01:90:00:17",
    "3B:89:80:01:53:43:45:2E:37:20:20:20:20:44",
    "3B:F9:96:00:00:80:31:FE:45:53:43:45:37:20:20:00:20:20:07",
    "3B:DE:97:00:80:31:FE:45:53:43:45:20:38:2E:30:2D:43:31:56:30:0D:0A:2E",
    "3B:9E:96:80:31:FE:45:53:43:45:20:38:2E:30:2D:43:31:56:30:0D:0A:6F",
    "3B:9E:96:80:31:FE:45:53:43:45:20:38:2E:30:2D:43:32:56:30:0D:0A:6C",
    "3B:D5:18:FF:81:91:FE:1F:C3:80:73:C8:21:10:0A",
    "3B:DE:97:00:80:31:FE:45:53:43:45:20:38:2E:30:2D:43:32:56:30:0D:0A:2D",
    "3B:9E:97:80:31:FE:45:53:43:45:20:38:2E:30:2D:43:31:56:30:0D:0A:6E",
};

std::vector<std::uint8_t> atrFromText(std::string_view text)
{
    std::vector<std::uint8_t> bytes;
    for (std::size_t at = 0; at + 1 < text.size(); at += 3)
        bytes.push_back(static_cast<std::uint8_t>(std::stoul(std::string{text.substr(at, 2)}, nullptr, 16)));
    return bytes;
}

std::string bytesText(std::span<const std::uint8_t> bytes)
{
    std::string out;
    for (const std::uint8_t byte : bytes)
        out += std::format("{}{:02X}", out.empty() ? "" : " ", byte);
    return out;
}

/// Who takes a scripted first-generation card under @p atr, and every
/// command the bridge carries to it inside sc_connect_card, each beside the
/// card's status word.
std::string connectTraceOfFirstGeneration(const std::vector<std::uint8_t>& atr)
{
    BoundScriptedCard<CardEdgeScript> card(atr, false);
    std::string commands;
    card.conn.setDetachedRawResponder([&](std::span<const std::uint8_t> bytes) {
        const auto answer = card.script(parseShortApdu(bytes));
        commands += "  " + bytesText(bytes) + " -> " + statusText(answer) + "\n";
        return answer;
    });
    const int rc = sc_connect_card(&card.s->bridge->reader, &card.s->card);
    const char* driver = rc == SC_SUCCESS && card.s->card != nullptr ? card.s->card->driver->short_name : "-";
    return std::format("driver {} rc {}\n", driver, rc) + commands;
}

/// The traces recorded on the driver tree before the contact interface was
/// recognized, by ATR.
const std::map<std::string_view, std::string_view>& firstGenerationConnectTraces()
{
    static const std::map<std::string_view, std::string_view> kRecorded = {
#include "fixtures/opensc_gen1_connect_trace.inc"
    };
    return kRecorded;
}

} // namespace

// What connecting sends a first-generation card, for every ATR of its
// driver's table, against what it sent before the second suite's driver
// learned the contact interface. Every ATR but one is sent exactly that. The
// bare platform ATR, which the contact interface of the second suite shares,
// is sent one command first: the second suite's driver asks for EF.DIR, which
// the card does not have, and lets the card go. A run with
// LIBRESCRS_RECORD_GOLDEN=<dir> writes <dir>/opensc_gen1_connect_trace.inc
// instead of comparing, and fails: recording is never a passing run.
TEST(OpenscGen1Recognition, ConnectingSendsWhatItDid)
{
    const std::string confirmation = "  00 A4 08 00 02 2F 00 00 -> 6A82\n";
    std::string recording;
    for (const std::string_view atrText : kFirstGenerationAtrs) {
        SCOPED_TRACE(std::string{atrText});
        const std::string trace = connectTraceOfFirstGeneration(atrFromText(atrText));
        EXPECT_TRUE(trace.starts_with("driver srbeid rc 0\n")) << trace;
        recording += std::format("{{\"{}\", R\"golden({})golden\"}},\n", atrText, trace);

        const auto recorded = firstGenerationConnectTraces().find(atrText);
        if (recorded == firstGenerationConnectTraces().end()) {
            ADD_FAILURE() << "no recorded trace";
            continue;
        }
        std::string expected{recorded->second};
        if (atrFromText(atrText) == kBarePlatformAtr)
            expected.insert(expected.find('\n') + 1, confirmation);
        EXPECT_EQ(trace, expected);
    }
    if (const char* dir = std::getenv("LIBRESCRS_RECORD_GOLDEN"); dir != nullptr && *dir != '\0') {
        std::ofstream file(std::filesystem::path(dir) / "opensc_gen1_connect_trace.inc",
                           std::ios::binary | std::ios::trunc);
        file << recording;
        file.close();
        EXPECT_TRUE(file.good()) << "could not write the recording";
        FAIL() << "recording run";
    }
}

namespace {

/// What connecting a card of the second suite under the bare platform ATR,
/// with EF.DIR listing one mark alone, came to.
const std::string kSelectPkcs15Application = "00A4040C 0C A000000063504B43532D3135";

struct OneMarkOnly
{
    std::string driver = "-";
    std::vector<std::string> sent;
};

OneMarkOnly connectWithOneMarkOnly(OpenscScriptedSdoCard::EfDirListing listing)
{
    BoundScriptedCard<OpenscScriptedSdoCard> card(kBarePlatformAtr, false);
    card.script = OpenscScriptedSdoCard::onContact(LibreSCRS::TestSupport::secondSuiteCardWithCertificates());
    card.script.listInEfDir(listing);
    card.conn.setDetachedRawResponder(
        [&card](std::span<const std::uint8_t> bytes) { return card.script(parseShortApdu(bytes)); });
    card.connectRc = sc_connect_card(&card.s->bridge->reader, &card.s->card);
    OneMarkOnly result;
    result.sent = sentFrom(card.script.log, 0);
    if (card.connectRc == SC_SUCCESS && card.s->card != nullptr)
        result.driver = card.s->card->driver->short_name;
    return result;
}

} // namespace

// The application alone is not the card of the second suite: its driver reads
// EF.DIR, declines, and the card goes on to the driver of the first
// generation, whose own SELECT follows. What the declining driver read from
// EF.DIR is freed; the leak check of the sanitizer build holds that.
TEST(OpenscSecondSuiteRecognition, TheApplicationAloneIsNotEnough)
{
    const auto result = connectWithOneMarkOnly(OpenscScriptedSdoCard::EfDirListing::Pkcs15Application);
    EXPECT_EQ(result.driver, "srbeid");
    // SELECT and READ BINARY of EF.DIR, then the first-generation driver's
    // own SELECT.
    EXPECT_EQ(result.sent, (std::vector<std::string>{"00A40800 02 2F00 00", "00B00000 16", kSelectPkcs15Application}));
}

// The applet template is the mark only the second suite has. That the card
// holds the application is shown by selecting it, not by its entry in EF.DIR.
TEST(OpenscSecondSuiteRecognition, TheAppletTemplateIsConfirmedByTheSelection)
{
    const auto result = connectWithOneMarkOnly(OpenscScriptedSdoCard::EfDirListing::AppletTemplate);
    EXPECT_EQ(result.driver, "srbeid2");
    EXPECT_EQ(result.sent, (std::vector<std::string>{"00A40800 02 2F00 00", "00B00000 0F", kSelectPkcs15Application}));
}

// ── an inactive PIN, and the state of a key ─────────────────────────────────
//
// On the row that reads state from the card's own objects: a PIN the card says
// is not active is not listed, and the key that names it has no PIN this
// plugin could present; the life cycle of a key is asked of the driver on
// every listing of the keys. Both reads are injected here, so what is proved
// is what the plugin does with their answers and when it asks at all -- not
// what the driver sends.

namespace {

using LibreSCRS::OpenSc::KeyTableSources;
using LibreSCRS::Plugin::Internal::PinCardFacts;

/// The ids the measured card's user PIN and signature PIN are published under.
const PinId kSecondSuiteUserPin{0x86, PinScope::Global, {}};
const PinId kSecondSuiteSignaturePin{0x92, PinScope::Df, {0x0D, 0xF5}};

/// The directory ids of the measured card's two keys: the signature key, in
/// the signature DF under the signature PIN, and the key of the application,
/// under the user PIN.
const std::vector<std::uint8_t> kSignatureKeyId{0x46};
const std::vector<std::uint8_t> kApplicationKeyId{0x47};

using LibreSCRS::TestSupport::secondSuiteCardWithCertificates;

/// The two state reads, injected: each answers from a table the test fills
/// and writes down what it was asked. One set for the process, emptied by
/// every rig below.
struct InjectedStateReads
{
    struct KeyAnswer
    {
        int rc = SC_SUCCESS;
        int lifeCycle = -1;
    };
    struct KeyQuestion
    {
        std::vector<std::uint8_t> df;
        int pathType = 0;
        unsigned int reference = 0;
    };

    /// The code the read of a PIN answers, by the PIN's reference; success for one that is not here.
    static inline std::map<int, int> pinAnswers;
    /// The references of the PINs asked about, in order.
    static inline std::vector<int> pinsAsked;
    /// What the read of a key answers, by the key's reference; success without a life cycle for one that is not here.
    static inline std::map<unsigned int, KeyAnswer> keyAnswers;
    /// What was asked about each key, in order.
    static inline std::vector<KeyQuestion> keysAsked;

    static void reset()
    {
        pinAnswers.clear();
        pinsAsked.clear();
        keyAnswers.clear();
        keysAsked.clear();
    }

    static int readPin(sc_pkcs15_card_t*, sc_pkcs15_object_t* pin, const PinId&, PinCardFacts* facts,
                       ::pkcs15::SdoObject* /*object*/, LibreSCRS::OpenSc::CurrentDf* /*current*/)
    {
        const int reference = static_cast<const sc_pkcs15_auth_info_t*>(pin->data)->attrs.pin.reference;
        pinsAsked.push_back(reference);
        const auto answer = pinAnswers.find(reference);
        if (answer != pinAnswers.end() && answer->second != SC_SUCCESS)
            return answer->second;
        PinCardFacts read;
        read.retriesLeft = 3;
        read.retriesMax = 3;
        *facts = read;
        return SC_SUCCESS;
    }

    static int readKey(sc_pkcs15_card_t*, const sc_path_t& df, unsigned int reference, int* lifeCycle,
                       ::pkcs15::SdoObject* /*object*/, LibreSCRS::OpenSc::CurrentDf* /*current*/)
    {
        keysAsked.push_back({std::vector<std::uint8_t>(df.value, df.value + df.len), df.type, reference});
        const auto answer = keyAnswers.find(reference);
        const KeyAnswer said = answer != keyAnswers.end() ? answer->second : KeyAnswer{};
        // Written whatever the code: a caller must not read it after a failure.
        *lifeCycle = said.lifeCycle;
        return said.rc;
    }
};

/// The measured card with its certificates, bound by the driver of the second
/// suite, in a run that may read state, with both state reads injected.
struct SecondSuiteKeys : BoundSecondSuiteCard
{
    SecondSuiteKeys() : BoundSecondSuiteCard(secondSuiteCardWithCertificates())
    {
        InjectedStateReads::reset();
        if (bindRc != SC_SUCCESS)
            return;
        sources = LibreSCRS::OpenSc::keyTableSourcesOf(s->p15card);
        const auto readCertificate = sources.readCertificate;
        sources.readCertificate = [this, readCertificate](const sc_pkcs15_object_t& object,
                                                          std::vector<std::uint8_t>& out) {
            ++certificateReads;
            return readCertificate(object, out);
        };
        sources.readPinState = &InjectedStateReads::readPin;
        sources.readKeyState = &InjectedStateReads::readKey;
    }

    /// The keys of a table built without a read of a PIN's state.
    [[nodiscard]] std::vector<KeyData> tableKeysWithoutAState()
    {
        auto without = sources;
        without.readPinState = nullptr;
        return LibreSCRS::OpenSc::keyTableOf(*s, without).table.keys;
    }

    /// What readKeys answers.
    [[nodiscard]] std::vector<KeyData> readKeys()
    {
        return LibreSCRS::OpenSc::readKeysOf(*s, sources);
    }

    /// What getPINList answers.
    [[nodiscard]] std::vector<LibreSCRS::Plugin::PinStatusEntry> pinList()
    {
        return LibreSCRS::OpenSc::pinListOf(*s, sources);
    }

    /// The key table of the session, built when the session keeps none.
    [[nodiscard]] std::vector<KeyData> tableKeys()
    {
        return LibreSCRS::OpenSc::keyTableOf(*s, sources).table.keys;
    }

    /// Drops the table the session keeps, so that the next call builds one.
    void forgetTheTable()
    {
        s->keyTable.reset();
        s->keyObjects.clear();
    }

    /// The private key object the directory lists under @p id.
    [[nodiscard]] sc_pkcs15_object_t* keyObject(const std::vector<std::uint8_t>& id) const
    {
        for (sc_pkcs15_object_t* object : objectsOfType(SC_PKCS15_TYPE_PRKEY)) {
            const auto* info = static_cast<const sc_pkcs15_prkey_info_t*>(object->data);
            if (info != nullptr && std::vector<std::uint8_t>(info->id.value, info->id.value + info->id.len) == id)
                return object;
        }
        return nullptr;
    }

    KeyTableSources sources;
    int certificateReads = 0;
};

/// The key of @p keys the directory lists under @p id; a default record, and
/// a failure, when there is none.
KeyData keyUnder(const std::vector<KeyData>& keys, const std::vector<std::uint8_t>& id)
{
    for (const auto& key : keys) {
        if (key.cardId == id)
            return key;
    }
    ADD_FAILURE() << "no key is described under that directory id";
    return {};
}

/// The card's driver under another name for as long as this lives: the name
/// is all the plugin picks a row by.
struct DriverNamed
{
    DriverNamed(sc_card_t* card, const char* name) : card(card), original(card->driver), renamed(*card->driver)
    {
        renamed.short_name = name;
        card->driver = &renamed;
    }
    ~DriverNamed()
    {
        card->driver = original;
    }
    DriverNamed(const DriverNamed&) = delete;
    DriverNamed& operator=(const DriverNamed&) = delete;

    sc_card_t* card;
    sc_card_driver* original;
    sc_card_driver renamed;
};

void expectOfferedForNothing(const KeyData& key)
{
    EXPECT_FALSE(key.canSign);
    EXPECT_FALSE(key.canDecipher);
    EXPECT_FALSE(key.canDerive);
    EXPECT_FALSE(key.canSignPss);
}

} // namespace

// The rig itself: both keys of the card are described, each under its PIN,
// and the signature key is one the plugin signs with. The cases below change
// one answer at a time against this.
TEST(OpenscCardState, TheCardOfTheseCasesDescribesBothKeys)
{
    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();

    const auto keys = card.tableKeys();
    ASSERT_EQ(keys.size(), 2U);
    const auto signature = keyUnder(keys, kSignatureKeyId);
    EXPECT_EQ(signature.protection, KeyProtection::Pin);
    EXPECT_EQ(signature.pin, std::optional<PinId>{kSecondSuiteSignaturePin});
    EXPECT_TRUE(signature.canSign);
    const auto application = keyUnder(keys, kApplicationKeyId);
    EXPECT_EQ(application.protection, KeyProtection::Pin);
    EXPECT_EQ(application.pin, std::optional<PinId>{kSecondSuiteUserPin});
    EXPECT_TRUE(application.canSign);
    // The PINs of one DF together: the two of the master file first.
    EXPECT_EQ(InjectedStateReads::pinsAsked, (std::vector<int>{0x86, 0x93, 0x92}));
}

// Only the row that reads state from the card's own objects is ever asked.
// The same bound card under every other driver name, and under none: neither
// read is called once, by the listing of the keys or by the listing of the
// PINs, and the keys are the ones a plugin with no state read describes.
TEST(OpenscCardState, OnlyTheRowThatReadsStateIsAsked)
{
    std::vector<KeyData> withoutAStateRead;
    {
        SecondSuiteKeys card;
        ASSERT_EQ(card.bindRc, SC_SUCCESS);
        card.sources.readPinState = nullptr;
        card.sources.readKeyState = nullptr;
        withoutAStateRead = card.readKeys();
        ASSERT_EQ(withoutAStateRead.size(), 2U);
    }

    for (const char* name : {"PIV-II", "srbeid", "no-such-driver", static_cast<const char*>(nullptr)}) {
        SCOPED_TRACE(name != nullptr ? name : "(no driver name)");
        SecondSuiteKeys card;
        ASSERT_EQ(card.bindRc, SC_SUCCESS);
        // Every key says it waits for activation, and every PIN that it is
        // not active: an answer that would show in the records if it were asked for.
        InjectedStateReads::keyAnswers[0x46] = {SC_SUCCESS, 0x04};
        InjectedStateReads::keyAnswers[0x47] = {SC_SUCCESS, 0x04};
        for (const int reference : {0x86, 0x92, 0x93})
            InjectedStateReads::pinAnswers[reference] = SC_ERROR_REF_DATA_NOT_USABLE;
        const DriverNamed other(card.s->card, name);

        const auto keys = card.readKeys();
        EXPECT_TRUE(InjectedStateReads::pinsAsked.empty()) << "listing the keys asked about a PIN";
        EXPECT_TRUE(InjectedStateReads::keysAsked.empty()) << "listing the keys asked about a key";
        const auto pins = card.pinList();
        EXPECT_TRUE(InjectedStateReads::pinsAsked.empty()) << "listing the PINs asked about a PIN";
        EXPECT_TRUE(InjectedStateReads::keysAsked.empty()) << "listing the PINs asked about a key";

        EXPECT_EQ(keys, withoutAStateRead);
        EXPECT_EQ(pins.size(), 3U);
        EXPECT_TRUE(card.s->keyTable.has_value()) << "a table no state was read for is kept as it always was";
    }

    // The row of the second suite is asked: about every PIN for the table
    // and about every key for the listing of the keys, then about every PIN
    // again for the listing of the PINs.
    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    ASSERT_STREQ(card.s->card->driver->short_name, "srbeid2");
    (void)card.readKeys();
    EXPECT_EQ(InjectedStateReads::pinsAsked, (std::vector<int>{0x86, 0x93, 0x92}));
    EXPECT_EQ(InjectedStateReads::keysAsked.size(), 2U);
    (void)card.pinList();
    EXPECT_EQ(InjectedStateReads::pinsAsked, (std::vector<int>{0x86, 0x93, 0x92, 0x86, 0x93, 0x92}));
    EXPECT_EQ(InjectedStateReads::keysAsked.size(), 2U) << "the listing of the PINs asks about no key";
}

// The PIN a key names is not active: which PIN would open the key is not
// known, so the key is offered for nothing and names no PIN. The same key
// whose PIN was read, or whose read failed, is the key it always was -- a
// failed read does not say the PIN is inactive.
TEST(OpenscCardState, AKeyOfAnInactivePinHasUnknownProtection)
{
    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto asToday = card.tableKeysWithoutAState();
    ASSERT_EQ(asToday.size(), 2U);
    ASSERT_EQ(keyUnder(asToday, kSignatureKeyId).protection, KeyProtection::Pin);

    card.forgetTheTable();
    InjectedStateReads::pinAnswers[0x92] = SC_ERROR_REF_DATA_NOT_USABLE;
    const auto inactive = card.tableKeys();
    ASSERT_EQ(inactive.size(), 2U);
    const auto signature = keyUnder(inactive, kSignatureKeyId);
    EXPECT_EQ(signature.protection, KeyProtection::Unknown);
    EXPECT_FALSE(signature.pin.has_value());
    expectOfferedForNothing(signature);
    {
        const auto before = keyUnder(asToday, kSignatureKeyId);
        auto restored = signature;
        restored.protection = before.protection;
        restored.pin = before.pin;
        restored.canSign = before.canSign;
        restored.canDecipher = before.canDecipher;
        restored.canDerive = before.canDerive;
        restored.canSignPss = before.canSignPss;
        EXPECT_EQ(restored, before) << "nothing but the protection, the PIN and the four offers differs";
    }
    EXPECT_EQ(keyUnder(inactive, kApplicationKeyId), keyUnder(asToday, kApplicationKeyId))
        << "the key of another PIN is untouched";

    card.forgetTheTable();
    InjectedStateReads::pinAnswers[0x92] = SC_SUCCESS;
    EXPECT_EQ(card.tableKeys(), asToday) << "a PIN that was read";

    // The first PIN asked about fails, so the signature PIN is not asked
    // about at all; then the signature PIN itself fails.
    for (const int failing : {0x86, 0x92}) {
        SCOPED_TRACE(failing);
        card.forgetTheTable();
        InjectedStateReads::pinAnswers.clear();
        InjectedStateReads::pinAnswers[failing] = SC_ERROR_CARD_CMD_FAILED;
        EXPECT_EQ(card.tableKeys(), asToday) << "a PIN whose read failed";
    }
}

// A PIN that is not active is not in the list; the others are, and none of
// them lists the key that named the inactive one.
TEST(OpenscCardState, AnInactivePinIsNotListed)
{
    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto everyPin = card.pinList();
    ASSERT_EQ(everyPin.size(), 3U);
    const auto listed = [](const std::vector<LibreSCRS::Plugin::PinStatusEntry>& pins, const PinId& id) {
        return std::find_if(pins.begin(), pins.end(), [&](const auto& pin) { return pin.id == id; });
    };
    const auto signaturePin = listed(everyPin, kSecondSuiteSignaturePin);
    ASSERT_NE(signaturePin, everyPin.end());
    const auto signatureKey = keyUnder(card.readKeys(), kSignatureKeyId).id;
    EXPECT_EQ(signaturePin->protects, std::vector<KeyId>{signatureKey});

    card.forgetTheTable();
    InjectedStateReads::pinAnswers[0x92] = SC_ERROR_REF_DATA_NOT_USABLE;
    const auto pins = card.pinList();

    ASSERT_EQ(pins.size(), 2U);
    EXPECT_EQ(listed(pins, kSecondSuiteSignaturePin), pins.end());
    const auto userPin = listed(pins, kSecondSuiteUserPin);
    ASSERT_NE(userPin, pins.end());
    EXPECT_EQ(userPin->protects, std::vector<KeyId>{keyUnder(card.readKeys(), kApplicationKeyId).id});
    for (const auto& pin : pins) {
        EXPECT_EQ(std::find(pin.protects.begin(), pin.protects.end(), signatureKey), pin.protects.end())
            << pin.label << " lists the key of the inactive PIN";
    }
}

// A key whose PIN is not active is refused like any key whose PIN is not
// known: before a PIN is presented and before a key is chosen, whatever is
// deposited. Nothing at all reaches the card.
TEST(OpenscSignByKeyId, KeyOfAnInactivePinNeverSigns)
{
    const std::vector<std::uint8_t> hash(48, 0x5A);
    // A value of a length the directory allows for both PINs, and not the value of either.
    const LibreSCRS::Secure::String sixDigits{std::string_view{"135790"}};
    const auto signWith = [&](SecondSuiteKeys& card, const KeyId& id) {
        LibreSCRS::Plugin::SignResult result;
        const auto run = LibreSCRS::OpenSc::signWithKey(*card.s, id, SignMechanism::ECDSA_SHA384, hash, result);
        return std::pair{run.refusedPin.has_value(), result.ok()};
    };

    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    InjectedStateReads::pinAnswers[0x92] = SC_ERROR_REF_DATA_NOT_USABLE;
    const auto signature = keyUnder(card.tableKeys(), kSignatureKeyId);
    ASSERT_EQ(signature.protection, KeyProtection::Unknown);
    ASSERT_TRUE(card.s->keyTable.has_value()) << "the table every operation answers from";
    card.s->pinDeposits.insert_or_assign(kSecondSuiteSignaturePin, sixDigits);
    card.s->pinDeposits.insert_or_assign(kSecondSuiteUserPin, sixDigits);
    const std::size_t sentBefore = card.script.log.size();

    const auto [refusedPin, signedIt] = signWith(card, signature.id);

    EXPECT_FALSE(refusedPin) << "no PIN was presented, so none was refused";
    EXPECT_FALSE(signedIt);
    EXPECT_EQ(sentFrom(card.script.log, sentBefore), std::vector<std::string>{})
        << "no VERIFY, no MANAGE SECURITY ENVIRONMENT and no PERFORM SECURITY OPERATION";
    EXPECT_TRUE(LibreSCRS::OpenSc::keptTableRefuses(*card.s, signature.id));
    EXPECT_EQ(card.s->pinDeposits.size(), 2U) << "deposits stay where the host put them";

    // Control: the same key of the same card with its PIN read is not
    // refused by the table, and its PIN is presented.
    SecondSuiteKeys active;
    ASSERT_EQ(active.bindRc, SC_SUCCESS);
    const auto activeKey = keyUnder(active.tableKeys(), kSignatureKeyId);
    ASSERT_EQ(activeKey.protection, KeyProtection::Pin);
    EXPECT_FALSE(LibreSCRS::OpenSc::keptTableRefuses(*active.s, activeKey.id));
    active.s->pinDeposits.insert_or_assign(kSecondSuiteSignaturePin, sixDigits);
    const std::size_t activeSentBefore = active.script.log.size();
    (void)signWith(active, activeKey.id);
    const auto& log = active.script.log;
    EXPECT_TRUE(std::any_of(log.begin() + static_cast<std::ptrdiff_t>(activeSentBefore), log.end(),
                            [](const APDUCommand& cmd) { return cmd.ins == 0x20 && !cmd.data.empty(); }))
        << "the control key was not asked for its PIN: the refusal above proves nothing";
}

// A table built while a state read failed is handed out and not kept: it
// would say for the rest of the session that no PIN is inactive when none
// was asked. The next call builds again, and a table whose state reads all
// came to an answer is kept.
TEST(OpenscCardState, AKeyTableBuiltOnAFailedReadIsNotKept)
{
    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto asToday = card.tableKeysWithoutAState();
    card.forgetTheTable();

    InjectedStateReads::pinAnswers[0x86] = SC_ERROR_CARD_CMD_FAILED;
    const int readsBeforeFirst = card.certificateReads;
    const auto first = LibreSCRS::OpenSc::keyTableOf(*card.s, card.sources);
    EXPECT_GT(card.certificateReads, readsBeforeFirst);
    EXPECT_EQ(first.table.keys, asToday) << "the keys are described as without a state read";
    EXPECT_EQ(first.keyObjects.size(), first.table.keys.size()) << "a published key without its object";
    EXPECT_FALSE(card.s->keyTable.has_value()) << "a table from a failed state read was kept";
    EXPECT_TRUE(card.s->keyObjects.empty());

    InjectedStateReads::pinAnswers.clear();
    InjectedStateReads::pinAnswers[0x92] = SC_ERROR_REF_DATA_NOT_USABLE;
    const int readsBeforeSecond = card.certificateReads;
    const auto second = LibreSCRS::OpenSc::keyTableOf(*card.s, card.sources);
    EXPECT_GT(card.certificateReads, readsBeforeSecond) << "the table was not built again";
    EXPECT_EQ(keyUnder(second.table.keys, kSignatureKeyId).protection, KeyProtection::Unknown);
    ASSERT_TRUE(card.s->keyTable.has_value()) << "a table whose state reads all answered was not kept";
    EXPECT_EQ(card.s->keyTable->keys, second.table.keys);
    EXPECT_EQ(card.s->keyObjects, second.keyObjects);

    const int readsBeforeThird = card.certificateReads;
    const std::size_t pinsAskedBeforeThird = InjectedStateReads::pinsAsked.size();
    const auto third = LibreSCRS::OpenSc::keyTableOf(*card.s, card.sources);
    EXPECT_EQ(card.certificateReads, readsBeforeThird) << "a kept table is not read again";
    EXPECT_EQ(InjectedStateReads::pinsAsked.size(), pinsAskedBeforeThird) << "nor are its PINs asked about again";
    EXPECT_EQ(third.table.keys, second.table.keys);
}

// A PIN the card cannot be asked about -- nothing was sent for it -- does not
// keep the table from being kept: the next call would learn no more. Only a
// read the card failed does.
TEST(OpenscCardState, AKeyTableWithAPinThatCannotBeAskedAboutIsKept)
{
    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto asToday = card.tableKeysWithoutAState();
    card.forgetTheTable();
    // The unblocking code stops being a PIN object: there is no state query for it.
    sc_pkcs15_auth_info_t* unblocking = nullptr;
    for (sc_pkcs15_object_t* object : card.objectsOfType(SC_PKCS15_TYPE_AUTH_PIN)) {
        auto* info = static_cast<sc_pkcs15_auth_info_t*>(object->data);
        if (info != nullptr && info->attrs.pin.reference == 0x93)
            unblocking = info;
    }
    ASSERT_NE(unblocking, nullptr);
    unblocking->auth_type = SC_PKCS15_PIN_AUTH_TYPE_BIOMETRIC;

    const auto built = LibreSCRS::OpenSc::keyTableOf(*card.s, card.sources);

    EXPECT_EQ(InjectedStateReads::pinsAsked, (std::vector<int>{0x86, 0x92})) << "the other PINs are asked about";
    EXPECT_EQ(built.table.keys, asToday);
    ASSERT_TRUE(card.s->keyTable.has_value()) << "a PIN that was never asked about kept the table from being kept";
    EXPECT_EQ(card.s->keyTable->keys, built.table.keys);

    // The same card with a read the card failed is still not kept.
    card.forgetTheTable();
    InjectedStateReads::pinAnswers[0x92] = SC_ERROR_CARD_CMD_FAILED;
    (void)LibreSCRS::OpenSc::keyTableOf(*card.s, card.sources);
    EXPECT_FALSE(card.s->keyTable.has_value());
}

// A key the card says is deactivated waits for its activation step. The
// injected read gives no object of the key, so nothing proves which mode of
// its PIN activates it, and the step is not offered; what the key is offered
// for stays what the table says.
TEST(OpenscCardState, ADeactivatedKeyWaitsForActivation)
{
    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto table = card.tableKeys();
    InjectedStateReads::keyAnswers[0x46] = {SC_SUCCESS, 0x04};

    const auto keys = card.readKeys();

    ASSERT_EQ(keys.size(), 2U);
    auto signature = keyUnder(keys, kSignatureKeyId);
    EXPECT_TRUE(signature.activationPending);
    EXPECT_FALSE(signature.activatable);
    signature.activationPending = false;
    EXPECT_EQ(signature, keyUnder(table, kSignatureKeyId)) << "nothing but the activation state differs";
    EXPECT_EQ(keyUnder(keys, kApplicationKeyId), keyUnder(table, kApplicationKeyId));
    ASSERT_TRUE(card.s->keyTable.has_value());
    EXPECT_EQ(card.s->keyTable->keys, table) << "the table the session keeps was changed";
}

// A key that is still being initialised, or is terminated, is offered for
// nothing: the card would refuse every use of it. It does not wait for an
// activation step.
TEST(OpenscCardState, AKeyBeingInitialisedOrTerminatedOffersNothing)
{
    for (const int lifeCycle : {0x03, 0x0F}) {
        SCOPED_TRACE(lifeCycle);
        SecondSuiteKeys card;
        ASSERT_EQ(card.bindRc, SC_SUCCESS);
        const auto table = card.tableKeys();
        ASSERT_TRUE(keyUnder(table, kSignatureKeyId).canSign) << "the key must be offered for something first";
        InjectedStateReads::keyAnswers[0x46] = {SC_SUCCESS, lifeCycle};

        const auto keys = card.readKeys();

        ASSERT_EQ(keys.size(), 2U);
        auto signature = keyUnder(keys, kSignatureKeyId);
        expectOfferedForNothing(signature);
        EXPECT_FALSE(signature.activationPending);
        EXPECT_FALSE(signature.activatable);
        EXPECT_EQ(signature.protection, KeyProtection::Pin) << "its PIN is still known";
        signature.canSign = keyUnder(table, kSignatureKeyId).canSign;
        signature.canDecipher = keyUnder(table, kSignatureKeyId).canDecipher;
        signature.canDerive = keyUnder(table, kSignatureKeyId).canDerive;
        signature.canSignPss = keyUnder(table, kSignatureKeyId).canSignPss;
        EXPECT_EQ(signature, keyUnder(table, kSignatureKeyId)) << "nothing but the four offers differs";
        EXPECT_EQ(keyUnder(keys, kApplicationKeyId), keyUnder(table, kApplicationKeyId));
    }
}

// Every other answer changes nothing: an active key, a key that shows no
// life cycle, a value this plugin has no rule for, and a read that failed.
// After the first failure the keys behind it are not asked about.
TEST(OpenscCardState, AnyOtherKeyStateChangesNothing)
{
    for (const int lifeCycle : {0x05, -1, 0x07}) {
        SCOPED_TRACE(lifeCycle);
        SecondSuiteKeys card;
        ASSERT_EQ(card.bindRc, SC_SUCCESS);
        const auto table = card.tableKeys();
        InjectedStateReads::keyAnswers[0x46] = {SC_SUCCESS, lifeCycle};
        InjectedStateReads::keyAnswers[0x47] = {SC_SUCCESS, lifeCycle};
        EXPECT_EQ(card.readKeys(), table);
        EXPECT_EQ(InjectedStateReads::keysAsked.size(), 2U);
    }

    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto table = card.tableKeys();
    (void)card.readKeys();
    ASSERT_EQ(InjectedStateReads::keysAsked.size(), 2U);
    const unsigned int firstAsked = InjectedStateReads::keysAsked[0].reference;
    const unsigned int secondAsked = InjectedStateReads::keysAsked[1].reference;
    InjectedStateReads::keysAsked.clear();

    // The failed read leaves a value behind, and the key after it would say
    // it is deactivated: neither is taken.
    InjectedStateReads::keyAnswers[firstAsked] = {SC_ERROR_CARD_CMD_FAILED, 0x04};
    InjectedStateReads::keyAnswers[secondAsked] = {SC_SUCCESS, 0x04};
    EXPECT_EQ(card.readKeys(), table);
    ASSERT_EQ(InjectedStateReads::keysAsked.size(), 1U) << "a key was asked about after a read had failed";
    EXPECT_EQ(InjectedStateReads::keysAsked[0].reference, firstAsked);

    // The failure ends that listing only: the next one asks again.
    InjectedStateReads::keysAsked.clear();
    InjectedStateReads::keyAnswers[firstAsked] = {SC_SUCCESS, 0x05};
    const auto next = card.readKeys();
    EXPECT_EQ(InjectedStateReads::keysAsked.size(), 2U);
    for (const auto& key : next)
        EXPECT_EQ(key.activationPending,
                  key.cardId == std::vector<std::uint8_t>{static_cast<std::uint8_t>(secondAsked)});
}

// The state of a key is asked for by every listing of the keys and is not
// kept with the table: a key activated between two listings no longer waits.
TEST(OpenscCardState, TheKeyStateIsReadOnEveryCall)
{
    SecondSuiteKeys card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    InjectedStateReads::keyAnswers[0x46] = {SC_SUCCESS, 0x04};
    EXPECT_TRUE(keyUnder(card.readKeys(), kSignatureKeyId).activationPending);
    const int readsAfterFirst = card.certificateReads;
    ASSERT_EQ(InjectedStateReads::keysAsked.size(), 2U);

    InjectedStateReads::keyAnswers[0x46] = {SC_SUCCESS, 0x05};
    EXPECT_FALSE(keyUnder(card.readKeys(), kSignatureKeyId).activationPending);
    EXPECT_EQ(InjectedStateReads::keysAsked.size(), 4U) << "the second listing did not ask";
    EXPECT_EQ(card.certificateReads, readsAfterFirst) << "the table itself is the one the session keeps";
}

// A key is asked about in the DF its directory record names -- on the
// measured card the record's path is that DF, the root and one DF below it,
// and is passed whole -- and by the reference of that record. A record without a path is asked
// about in the DF of the application. A record that names its place any
// other way, or has none, is not asked about; the keys after it are.
TEST(OpenscCardState, TheKeyStateIsAskedInTheKeysOwnDf)
{
    using Bytes = std::vector<std::uint8_t>;
    const auto questionAbout = [](unsigned int reference) -> std::optional<InjectedStateReads::KeyQuestion> {
        for (const auto& question : InjectedStateReads::keysAsked) {
            if (question.reference == reference)
                return question;
        }
        return std::nullopt;
    };

    {
        SecondSuiteKeys card;
        ASSERT_EQ(card.bindRc, SC_SUCCESS);
        (void)card.readKeys();
        ASSERT_EQ(InjectedStateReads::keysAsked.size(), 2U);
        const auto signature = questionAbout(0x46);
        ASSERT_TRUE(signature.has_value());
        EXPECT_EQ(signature->df, (Bytes{0x3F, 0x00, 0x0D, 0xF5}));
        EXPECT_EQ(signature->pathType, SC_PATH_TYPE_PATH);
        const auto application = questionAbout(0x47);
        ASSERT_TRUE(application.has_value());
        EXPECT_EQ(application->df, (Bytes{0x3F, 0x00, 0x50, 0x15}));
    }

    // What the record of the signature key is changed into, and where the
    // key is then asked about; nothing for a key that must not be asked about.
    struct Shape
    {
        const char* name;
        void (*reshape)(sc_pkcs15_card_t&, sc_pkcs15_prkey_info_t&);
        std::optional<Bytes> df;
    };
    const Shape shapes[] = {
        {"no path: the DF of the application", [](sc_pkcs15_card_t&, sc_pkcs15_prkey_info_t& key) { key.path = {}; },
         Bytes{0x3F, 0x00, 0x50, 0x15}},
        {"no path, and no application DF known",
         [](sc_pkcs15_card_t& card, sc_pkcs15_prkey_info_t& key) {
             key.path = {};
             card.file_app = nullptr;
         },
         std::nullopt},
        {"a path by application identifier",
         [](sc_pkcs15_card_t&, sc_pkcs15_prkey_info_t& key) {
             key.path.aid.len = 5;
             std::memset(key.path.aid.value, 0xA0, 5);
         },
         std::nullopt},
        {"an application identifier alone",
         [](sc_pkcs15_card_t&, sc_pkcs15_prkey_info_t& key) {
             key.path = {};
             key.path.aid.len = 5;
             std::memset(key.path.aid.value, 0xA0, 5);
         },
         std::nullopt},
        {"a DF name", [](sc_pkcs15_card_t&, sc_pkcs15_prkey_info_t& key) { key.path.type = SC_PATH_TYPE_DF_NAME; },
         std::nullopt},
        {"a path that does not start at the root",
         [](sc_pkcs15_card_t&, sc_pkcs15_prkey_info_t& key) {
             key.path.value[0] = 0x0D;
             key.path.value[1] = 0xF5;
             key.path.len = 2;
         },
         std::nullopt},
        {"a path longer than the root and one DF",
         [](sc_pkcs15_card_t&, sc_pkcs15_prkey_info_t& key) {
             key.path.value[4] = 0x44;
             key.path.value[5] = 0x01;
             key.path.len = 6;
         },
         std::nullopt},
        {"a reference the card has no key object under",
         [](sc_pkcs15_card_t&, sc_pkcs15_prkey_info_t& key) { key.key_reference = 0x80; }, std::nullopt},
    };
    for (const auto& shape : shapes) {
        SCOPED_TRACE(shape.name);
        SecondSuiteKeys card;
        ASSERT_EQ(card.bindRc, SC_SUCCESS);
        const auto table = card.tableKeys();
        sc_pkcs15_object_t* object = card.keyObject(kSignatureKeyId);
        ASSERT_NE(object, nullptr);
        auto* info = static_cast<sc_pkcs15_prkey_info_t*>(object->data);
        const unsigned int reference = static_cast<unsigned int>(info->key_reference);
        ASSERT_EQ(reference, 0x46U);
        sc_file_t* const applicationFile = card.s->p15card->file_app;
        ASSERT_NE(applicationFile, nullptr);
        shape.reshape(*card.s->p15card, *info);
        InjectedStateReads::keyAnswers[0x46] = {SC_SUCCESS, 0x04};
        InjectedStateReads::keyAnswers[0x80] = {SC_SUCCESS, 0x04};
        InjectedStateReads::keyAnswers[0x47] = {SC_SUCCESS, 0x04};

        const auto keys = card.readKeys();
        card.s->p15card->file_app = applicationFile;

        const auto asked = questionAbout(static_cast<unsigned int>(info->key_reference));
        ASSERT_EQ(asked.has_value(), shape.df.has_value());
        ASSERT_EQ(keys.size(), 2U);
        EXPECT_EQ(keyUnder(keys, kSignatureKeyId).activationPending, shape.df.has_value());
        if (shape.df) {
            EXPECT_EQ(asked->df, *shape.df);
            EXPECT_EQ(asked->pathType, SC_PATH_TYPE_PATH);
        }
        // A key that is not asked about ends nothing: the other key is asked about.
        EXPECT_TRUE(questionAbout(0x47).has_value());
        EXPECT_TRUE(keyUnder(keys, kApplicationKeyId).activationPending);
    }
}

// ── one table of card states, both plugins ──────────────────────────────────
//
// The states of a card of the second applet suite, through this plugin's
// entry points and the driver of the suite: for every scenario of the shared
// table the PIN list and the keys are what the table says -- the table the
// pkcs15 plugin is held to over the same scripted card. Neither state read
// is injected here: the plugin's own reads run, and what they send is judged
// too.

namespace {

using LibreSCRS::TestSupport::answeredInsteadIn;
using LibreSCRS::TestSupport::cardOf;
using LibreSCRS::TestSupport::expectKeysOf;
using LibreSCRS::TestSupport::expectPinsOf;
using LibreSCRS::TestSupport::secondSuiteStateScenarios;
using LibreSCRS::TestSupport::StateScenario;

/// The card of a scenario behind the adapter, with the scenario's refusal
/// armed; every refusal given is counted in @p refusals.
OpenscScriptedSdoCard scriptOf(const StateScenario& scenario, std::shared_ptr<std::size_t> refusals = nullptr)
{
    OpenscScriptedSdoCard script{cardOf(scenario)};
    script.answerInstead = answeredInsteadIn(scenario, std::move(refusals));
    return script;
}

/// The DF the card of the scenarios holds each object a state read asks for
/// in, by the second byte of the object's identifier: the user PIN and the
/// unblocking code in the root, the signature PIN and its key in the
/// signature DF, the key of the application in the application's DF. The
/// number of the signature PIN's unblock condition is asked in the signature
/// DF, where that object is.
const std::map<std::uint8_t, std::uint16_t> kHomeOfObject{{0x06, 0x3F00}, {0x13, 0x3F00}, {0x12, 0x0DF5},
                                                          {0x46, 0x0DF5}, {0x47, 0x5015}, {0x29, 0x0DF5}};
/// The object of the card access number, in the root.
constexpr std::uint8_t kCardAccessNumberObject = 0x02;

/// The commands of @p script from @p from on are SELECT, READ BINARY and the
/// query for an object, and nothing else; every query asks for one of the
/// objects of @ref kHomeOfObject, never for the card access number, and was
/// sent while the DF that holds the object was current.
/// @return how many queries for an object there were.
std::size_t expectOnlyReadsEachObjectInItsDf(const OpenscScriptedSdoCard& script, std::size_t from)
{
    std::size_t objectQueries = 0;
    for (std::size_t i = from; i < script.log.size(); ++i) {
        const auto& cmd = script.log[i];
        const std::string text = OpenscScriptedSdoCard::hex(cmd);
        EXPECT_TRUE(cmd.ins == 0xA4 || cmd.ins == 0xB0 || cmd.ins == 0xCB) << text;
        if (cmd.ins != 0xCB)
            continue;
        ++objectQueries;
        if (cmd.data.size() < 7) {
            ADD_FAILURE() << "a query that names no object: " << text;
            continue;
        }
        const std::uint8_t object = cmd.data[6];
        EXPECT_NE(object, kCardAccessNumberObject) << text;
        const auto home = kHomeOfObject.find(object);
        if (home == kHomeOfObject.end()) {
            ADD_FAILURE() << "a query for an object no state read asks for: " << text;
            continue;
        }
        EXPECT_EQ(script.currentDfAt[i], home->second) << text;
    }
    return objectQueries;
}

// One suite for the cases of the table and for the single cases beside them,
// so that every case about the scenarios is found under the one name. The
// table's cases are TEST_P; a single case is a TEST_F on the same fixture and
// has no parameter: it must not call GetParam().
class OpenscSecondSuiteScenarios : public testing::TestWithParam<StateScenario>
{};

} // namespace

TEST_P(OpenscSecondSuiteScenarios, ThePluginPublishesWhatTheTableSays)
{
    const StateScenario& scenario = GetParam();
    const auto refusals = std::make_shared<std::size_t>(0);
    ClaimedScriptedCard<OpenscScriptedSdoCard> card("SecondSuiteScenarioReader", scriptOf(scenario, refusals));
    ASSERT_TRUE(card.claim(OpenscScriptedSdoCard::atr()));
    const std::size_t claimed = card.script.log.size();

    const auto pins = card.h.plugin->getPINList(*card.session);
    const auto keys = card.h.plugin->readKeys(*card.session);

    expectPinsOf(scenario, pins);
    expectKeysOf(scenario, keys);
    EXPECT_GT(expectOnlyReadsEachObjectInItsDf(card.script, claimed), 0U) << "the card was not asked about any object";
    if (scenario.usageRefusal) {
        EXPECT_GT(*refusals, 0U) << "the refusal of the scenario was never given";
    }
    EXPECT_TRUE(card.script.unexpected.empty())
        << "first command without a rewriting: " << OpenscScriptedSdoCard::hex(card.script.unexpected.front());
}

INSTANTIATE_TEST_SUITE_P(, OpenscSecondSuiteScenarios, testing::ValuesIn(secondSuiteStateScenarios()),
                         [](const testing::TestParamInfo<StateScenario>& info) { return info.param.name; });

namespace {

/// @p channel carries a new secure messaging session with the card of
/// @p script: an answer outside it ends the channel.
void answerUnder(FakeChannel* channel, OpenscScriptedSdoCard& script)
{
    script.beginSecureMessaging();
    channel->transmitHandler = [channel, &script](const APDUCommand& cmd) {
        auto answer = script(cmd);
        if (script.answeredInPlain)
            channel->setState(ChannelState::Failed);
        return answer;
    };
}

/// The scripted card of the second suite behind a secure channel that is
/// already open on the card session: the plugin claims it without binding,
/// and the first operation binds it inside the channel.
struct ClaimedUnderSecureMessaging
{
    ClaimedUnderSecureMessaging(const char* reader, OpenscScriptedSdoCard initial)
        : live(reader), script(std::move(initial))
    {
        answerUnder(live.channel, script);
    }

    [[nodiscard]] bool claim()
    {
        return h.plugin->canHandleConnection(OpenscScriptedSdoCard::atr(), *live.session);
    }

    PluginHandle h;
    LiveSmSession live;
    OpenscScriptedSdoCard script;
};

/// How many commands of @p log from @p from on carry the instruction @p ins.
std::size_t countOfInstruction(const std::vector<APDUCommand>& log, std::size_t from, std::uint8_t ins)
{
    std::size_t count = 0;
    for (std::size_t i = from; i < log.size(); ++i)
        count += log[i].ins == ins ? 1 : 0;
    return count;
}

/// The measured card with certificates whose user PIN is changed by its old
/// and new value alone: the measured rule asks for a right first that
/// presenting the PIN does not give.
LibreSCRS::TestSupport::ScriptedSdoCard cardWhoseUserPinChangesFreely()
{
    auto card = secondSuiteCardWithCertificates();
    card.setAcl(LibreSCRS::TestSupport::ScriptedSdoCard::kMf, 0x06, {0x00, 0x00, 0x13, 0x00, 0x0C});
    return card;
}

/// A new value for the user PIN of that card. Made up.
const LibreSCRS::Secure::String kNewUserPin{"135790"};

} // namespace

// Under a secure channel the card is asked, and the listings say, what they
// do on the contact interface.
TEST_F(OpenscSecondSuiteScenarios, UnderSecureMessagingTheSameIsPublished)
{
    const StateScenario& measured = secondSuiteStateScenarios().front();
    ClaimedUnderSecureMessaging card("SecondSuiteSmReader", scriptOf(measured));
    ASSERT_TRUE(card.claim());
    expectPinsOf(measured, card.h.plugin->getPINList(*card.live.session));
    expectKeysOf(measured, card.h.plugin->readKeys(*card.live.session));
    EXPECT_GT(expectOnlyReadsEachObjectInItsDf(card.script, 0), 0U);
    EXPECT_TRUE(card.live.session->hasLiveSecureChannel());
    EXPECT_TRUE(card.script.unexpected.empty())
        << "first command without a rewriting: " << OpenscScriptedSdoCard::hex(card.script.unexpected.front());
}

// The state read by a listing is published and kept nowhere else: the three
// fields of every PIN object OpenSC holds for the card are after the
// listings what the binding left there. The plugin's own state read runs
// here, through the driver that bound the card.
TEST_F(OpenscSecondSuiteScenarios, AfterAReadTheObjectsAreAsBound)
{
    const StateScenario& measured = secondSuiteStateScenarios().front();
    BoundSecondSuiteCard card{cardOf(measured)};
    ASSERT_EQ(card.bindRc, SC_SUCCESS);

    struct Held
    {
        int triesLeft;
        int maxTries;
        int loggedIn;
        bool operator==(const Held&) const = default;
    };
    const auto heldNow = [&card] {
        std::map<int, Held> held;
        for (const sc_pkcs15_object_t* object : card.objectsOfType(SC_PKCS15_TYPE_AUTH_PIN)) {
            const auto* info = static_cast<const sc_pkcs15_auth_info_t*>(object->data);
            held[info->attrs.pin.reference] = {info->tries_left, info->max_tries, info->logged_in};
        }
        return held;
    };
    const auto bound = heldNow();
    ASSERT_EQ(bound.size(), 3U);

    const auto sources = LibreSCRS::OpenSc::keyTableSourcesOf(card.s->p15card);
    const std::size_t from = card.script.log.size();
    const auto pins = LibreSCRS::OpenSc::pinListOf(*card.s, sources);
    const auto keys = LibreSCRS::OpenSc::readKeysOf(*card.s, sources);

    // The read happened and was published.
    expectPinsOf(measured, pins);
    expectKeysOf(measured, keys);
    EXPECT_GT(expectOnlyReadsEachObjectInItsDf(card.script, from), 0U);

    const auto after = heldNow();
    ASSERT_EQ(after.size(), bound.size());
    for (const auto& [reference, held] : bound) {
        SCOPED_TRACE("PIN reference " + std::to_string(reference));
        const auto now = after.find(reference);
        ASSERT_NE(now, after.end());
        EXPECT_EQ(now->second.triesLeft, held.triesLeft);
        EXPECT_EQ(now->second.maxTries, held.maxTries);
        EXPECT_EQ(now->second.loggedIn, held.loggedIn);
    }
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();
}

// A change of a PIN, under a secure channel and without one, is VERIFY of
// the current value, then CHANGE REFERENCE DATA with only the new value (P1
// 01), followed by the read of the PIN's object.
TEST_F(OpenscSecondSuiteScenarios, AChangeIsVerifyThenChangeOnBothInterfaces)
{
    using LibreSCRS::TestSupport::kScenarioUserPin;
    using LibreSCRS::TestSupport::kUserPin;
    const LibreSCRS::Secure::String oldPin{std::string{kUserPin}};
    const auto expectTheChange = [&](LibreSCRS::Plugin::CardPlugin& plugin, CardSession& session,
                                     const std::vector<APDUCommand>& log) {
        const auto result = plugin.changePIN(session, kScenarioUserPin, oldPin, kNewUserPin);
        EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::Ok);
        EXPECT_EQ(result.retriesLeft, 3);

        const auto change = static_cast<std::size_t>(
            std::find_if(log.begin(), log.end(), [](const APDUCommand& cmd) { return cmd.ins == 0x24; }) - log.begin());
        ASSERT_LT(change, log.size()) << "the change was not sent";
        ASSERT_GT(change, 0U);
        EXPECT_EQ(countOfInstruction(log, 0, 0x24), 1U);
        // The current value goes in a VERIFY of its own, right before the change.
        const auto& verify = log[change - 1];
        EXPECT_EQ(verify.ins, 0x20) << OpenscScriptedSdoCard::hex(verify);
        EXPECT_EQ(verify.p1, 0x00);
        EXPECT_EQ(verify.p2, log[change].p2);
        EXPECT_FALSE(verify.data.empty());
        EXPECT_EQ(log[change].p1, 0x01) << OpenscScriptedSdoCard::hex(log[change]);
        EXPECT_FALSE(log[change].data.empty());
        EXPECT_EQ(countOfInstruction(log, 0, 0x20), 1U);
        EXPECT_GT(countOfInstruction(log, change + 1, 0xCB), 0U) << "the PIN's object was not read after the change";
        for (std::size_t i = change + 1; i < log.size(); ++i)
            EXPECT_FALSE(log[i].ins == 0x20 && log[i].data.empty()) << OpenscScriptedSdoCard::hex(log[i]);
    };
    {
        SCOPED_TRACE("under a secure channel");
        ClaimedUnderSecureMessaging card("SecondSuiteSmChangeReader",
                                         OpenscScriptedSdoCard{cardWhoseUserPinChangesFreely()});
        ASSERT_TRUE(card.claim());
        expectTheChange(*card.h.plugin, *card.live.session, card.script.log);
        EXPECT_TRUE(card.live.session->hasLiveSecureChannel());
    }
    {
        SCOPED_TRACE("without one");
        ClaimedScriptedCard<OpenscScriptedSdoCard> card("SecondSuiteNoSmChangeReader",
                                                        OpenscScriptedSdoCard{cardWhoseUserPinChangesFreely()});
        ASSERT_TRUE(card.claim(OpenscScriptedSdoCard::atr()));
        expectTheChange(*card.h.plugin, *card.session, card.script.log);
    }
}

// ── the DF a PIN is asked about in ──────────────────────────────────────────
//
// The object of a PIN is read from the DF that holds it, selected for that
// PIN: the DF its directory record names, and for a record without a path
// the place the PIN's scope names. Each case below reads its PIN after a PIN
// of another DF, so a read that relied on the DF left selected would ask in
// the wrong one, and the card would know no such object there.

namespace {

/// The four directory records of the measured card's PINs, each replaceable.
struct PinDirectory
{
    using Bytes = std::vector<std::uint8_t>;
    Bytes cardAccessNumber =
        LibreSCRS::TestSupport::pinRecordWithProtector("PACE CAN", 0x02, 0x02, 0xB8, {0x3F, 0x00}, {}, {6, 6, 6});
    Bytes user =
        LibreSCRS::TestSupport::pinRecordWithProtector("User PIN", 0x06, 0x86, 0x08, {0x3F, 0x00}, {0x03}, {6, 6, 10});
    Bytes signature = LibreSCRS::TestSupport::pinRecordWithProtector("Signature PIN", 0x22, 0x92, 0x48,
                                                                     {0x3F, 0x00, 0x0D, 0xF5}, {0x03}, {6, 6, 10});
    Bytes unblocking =
        LibreSCRS::TestSupport::pinRecordWithProtector("Global PUK", 0x03, 0x93, 0x99, {0x3F, 0x00}, {}, {10, 10, 10});

    [[nodiscard]] Bytes file() const
    {
        return LibreSCRS::TestSupport::joined({cardAccessNumber, user, signature, unblocking});
    }
};

constexpr std::uint16_t kAuthenticationObjectDirectory = 0x4408;
constexpr std::uint16_t kPrivateKeyDirectory = 0x4400;

/// The records above are a copy of the measured card's: a case that replaces
/// one of them changes nothing else only for as long as the copy is exact.
void expectThePinDirectoryIsTheMeasuredOne()
{
    EXPECT_EQ(PinDirectory{}.file(), secondSuiteCardWithCertificates().files.at(kAuthenticationObjectDirectory))
        << "the PIN records of these cases are no longer the measured card's";
}

/// The PIN object OpenSC holds under @p reference.
const sc_pkcs15_auth_info_t* pinInfoOf(const BoundSecondSuiteCard& card, int reference)
{
    for (const sc_pkcs15_object_t* object : card.objectsOfType(SC_PKCS15_TYPE_AUTH_PIN)) {
        const auto* info = static_cast<const sc_pkcs15_auth_info_t*>(object->data);
        if (info != nullptr && info->attrs.pin.reference == reference)
            return info;
    }
    return nullptr;
}

/// The PIN list of @p card with the plugin's own state reads.
std::vector<LibreSCRS::Plugin::PinStatusEntry> pinListReadingState(BoundSecondSuiteCard& card)
{
    return LibreSCRS::OpenSc::pinListOf(*card.s, LibreSCRS::OpenSc::keyTableSourcesOf(card.s->p15card));
}

/// The operations of @p card's driver changed by @p change for as long as
/// this lives.
struct ReplacedOperations
{
    template <typename Change>
    ReplacedOperations(sc_card_t* c, Change&& change) : card(c), original(c->ops), replaced(*c->ops)
    {
        change(replaced);
        card->ops = &replaced;
    }
    ~ReplacedOperations()
    {
        card->ops = original;
    }
    ReplacedOperations(const ReplacedOperations&) = delete;
    ReplacedOperations& operator=(const ReplacedOperations&) = delete;

    sc_card_t* card;
    sc_card_operations* original;
    sc_card_operations replaced;
};

/// Every read of the control part of the object @p object among the commands
/// of @p script from @p from on stands right after a SELECT that is
/// @p select, and arrived while @p df was current.
/// @return how many of those reads followed a query that was sent in another DF.
std::size_t expectObjectSelectedThenRead(const OpenscScriptedSdoCard& script, std::size_t from, std::uint8_t object,
                                         std::uint16_t df, const std::string& select)
{
    std::size_t reads = 0;
    std::size_t afterAnotherDf = 0;
    std::optional<std::uint16_t> dfOfLastQuery;
    for (std::size_t i = from; i < script.log.size(); ++i) {
        const auto& cmd = script.log[i];
        if (cmd.ins != 0xCB)
            continue;
        const bool controlPartOfObject = cmd.data.size() == 10 && cmd.data[6] == object;
        if (controlPartOfObject) {
            ++reads;
            EXPECT_EQ(script.currentDfAt[i], df) << OpenscScriptedSdoCard::hex(cmd);
            // The DF is selected once for the reads made in it: the last
            // SELECT before the read is the one that names it.
            std::optional<std::size_t> lastSelect;
            for (std::size_t j = i; j > from; --j) {
                if (script.log[j - 1].ins == 0xA4) {
                    lastSelect = j - 1;
                    break;
                }
            }
            if (!lastSelect)
                ADD_FAILURE() << "no SELECT stands before the read";
            else
                EXPECT_EQ(OpenscScriptedSdoCard::hex(script.log[*lastSelect]), select);
            if (dfOfLastQuery && *dfOfLastQuery != df)
                ++afterAnotherDf;
        }
        dfOfLastQuery = script.currentDfAt[i];
    }
    EXPECT_GT(reads, 0U) << "the object was not asked for";
    return afterAnotherDf;
}

const std::string kSelectMasterFile = "00A4000C 02 3F00";

/// The entry of @p pins published under @p id; nullptr when there is none.
const LibreSCRS::Plugin::PinStatusEntry* listedUnder(const std::vector<LibreSCRS::Plugin::PinStatusEntry>& pins,
                                                     const PinId& id)
{
    const auto at = std::find_if(pins.begin(), pins.end(), [&](const auto& entry) { return entry.id == id; });
    return at == pins.end() ? nullptr : &*at;
}
/// Refused for a list that dies with the call's full expression: the pointer
/// would outlive it.
const LibreSCRS::Plugin::PinStatusEntry* listedUnder(std::vector<LibreSCRS::Plugin::PinStatusEntry>&&,
                                                     const PinId&) = delete;

} // namespace

TEST(OpenscSecondSuiteCard, AGlobalPinWithoutAPathIsReadInTheMasterFile)
{
    using LibreSCRS::Plugin::PinState;
    expectThePinDirectoryIsTheMeasuredOne();
    // The user PIN and the unblocking code, of the whole card, with no path in their records.
    PinDirectory directory;
    directory.user =
        LibreSCRS::TestSupport::pinRecordWithProtector("User PIN", 0x06, 0x86, 0x08, {}, {0x03}, {6, 6, 10});
    directory.unblocking =
        LibreSCRS::TestSupport::pinRecordWithProtector("Global PUK", 0x03, 0x93, 0x99, {}, {}, {10, 10, 10});
    auto state = secondSuiteCardWithCertificates();
    state.files[kAuthenticationObjectDirectory] = directory.file();

    BoundSecondSuiteCard card{std::move(state)};
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    for (const int reference : {0x86, 0x93}) {
        const auto* info = pinInfoOf(card, reference);
        ASSERT_NE(info, nullptr);
        ASSERT_EQ(info->path.len, 0U) << "rig: the record carries a path";
        ASSERT_EQ(info->path.aid.len, 0U);
    }

    const std::size_t from = card.script.log.size();
    const auto pins = pinListReadingState(card);

    const auto* user = listedUnder(pins, PinId{0x86, PinScope::Global, {}});
    ASSERT_NE(user, nullptr);
    EXPECT_EQ(user->state, PinState::Operational);
    EXPECT_EQ(user->retriesLeft, 3);
    const auto* unblocking = listedUnder(pins, PinId{0x93, PinScope::Global, {}});
    ASSERT_NE(unblocking, nullptr);
    EXPECT_EQ(unblocking->state, PinState::Operational);
    EXPECT_EQ(unblocking->retriesLeft, 5);

    // The PINs of one DF are read together, so both are read in the master
    // file before the PIN of another DF is.
    (void)expectObjectSelectedThenRead(card.script, from, 0x06, 0x3F00, kSelectMasterFile);
    (void)expectObjectSelectedThenRead(card.script, from, 0x13, 0x3F00, kSelectMasterFile);
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();
}

// A PIN of the application whose record carries no path is read in the DF of
// the application. The signature PIN is that PIN here: its object is held by
// the application's DF, and its record says "local" and names no place.
TEST(OpenscSecondSuiteCard, AnApplicationPinWithoutAPathIsReadInTheApplicationDf)
{
    using LibreSCRS::Plugin::PinState;
    constexpr std::uint16_t applicationDf = 0x5015, signatureDf = 0x0DF5;
    constexpr std::uint8_t signaturePinObject = 0x12;
    expectThePinDirectoryIsTheMeasuredOne();
    PinDirectory directory;
    directory.signature =
        LibreSCRS::TestSupport::pinRecordWithProtector("Signature PIN", 0x22, 0x92, 0x48, {}, {0x03}, {6, 6, 10});
    auto state = secondSuiteCardWithCertificates();
    state.files[kAuthenticationObjectDirectory] = directory.file();
    state.objects[applicationDf][signaturePinObject] = state.objects[signatureDf].at(signaturePinObject);
    state.objects[signatureDf].erase(signaturePinObject);

    BoundSecondSuiteCard card{std::move(state)};
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto* info = pinInfoOf(card, 0x92);
    ASSERT_NE(info, nullptr);
    // OpenSC's decoder gives a local PIN without a path the path of the
    // application; the record itself named none.
    ASSERT_EQ(std::vector<std::uint8_t>(info->path.value, info->path.value + info->path.len),
              (std::vector<std::uint8_t>{0x3F, 0x00, 0x50, 0x15}));
    ASSERT_EQ(info->path.aid.len, 0U);

    const std::size_t from = card.script.log.size();
    const auto pins = pinListReadingState(card);

    const auto* signature = listedUnder(pins, PinId{0x92, PinScope::Application, {}});
    ASSERT_NE(signature, nullptr);
    EXPECT_EQ(signature->state, PinState::Transport);
    EXPECT_EQ(signature->retriesLeft, 3);

    EXPECT_GT(expectObjectSelectedThenRead(card.script, from, signaturePinObject, applicationDf, "00A4080C 02 5015"),
              0U)
        << "the signature PIN was never read after a PIN of another DF";
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();
}

// A PIN of another DF, whose record names that DF, is read there: the
// signature PIN of the measured card.
TEST(OpenscSecondSuiteCard, APinOfAnotherDfIsReadInThatDf)
{
    using LibreSCRS::Plugin::PinState;
    BoundSecondSuiteCard card{secondSuiteCardWithCertificates()};
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto* info = pinInfoOf(card, 0x92);
    ASSERT_NE(info, nullptr);
    ASSERT_EQ(std::vector<std::uint8_t>(info->path.value, info->path.value + info->path.len),
              (std::vector<std::uint8_t>{0x3F, 0x00, 0x0D, 0xF5}));

    const std::size_t from = card.script.log.size();
    const auto pins = pinListReadingState(card);

    const auto* signature = listedUnder(pins, PinId{0x92, PinScope::Df, {0x0D, 0xF5}});
    ASSERT_NE(signature, nullptr);
    EXPECT_EQ(signature->state, PinState::Transport);
    EXPECT_EQ(signature->retriesLeft, 3);

    EXPECT_GT(expectObjectSelectedThenRead(card.script, from, 0x12, 0x0DF5, "00A4080C 02 0DF5"), 0U)
        << "the signature PIN was never read after a PIN of another DF";
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();
}

// ── extended reads ──────────────────────────────────────────────────────────
//
// The driver of the second suite reads with extended length, on the contact
// interface and through a secure channel alike, and the bridge takes the
// longer answer for that driver only. Under the channel, the channel fits
// each read to what the card announced. Without one, a refused extended read
// is the bridge's to fall back from, to short reads until the next binding.

namespace {

using TransportKind = LibreSCRS::SmartCard::TransportError::Kind;

/// Whether @p bytes are a READ BINARY with an extended Le.
bool isExtendedReadBinary(std::span<const std::uint8_t> bytes)
{
    return bytes.size() == 7 && bytes[1] == 0xB0 && bytes[4] == 0x00;
}

/// Whether @p bytes are a READ BINARY with a short Le.
bool isShortReadBinary(std::span<const std::uint8_t> bytes)
{
    return bytes.size() == 5 && bytes[1] == 0xB0;
}

/// Whether @p bytes are a command in the extended form.
bool isExtendedForm(std::span<const std::uint8_t> bytes)
{
    return bytes.size() >= 7 && bytes[4] == 0x00;
}

/// What the wire carried to a scripted card, and how it fails an extended
/// READ BINARY in transport when a test asks it to.
struct Wire
{
    /// Every command as the bridge sent it.
    std::vector<std::vector<std::uint8_t>> sent;
    /// When set, every extended READ BINARY fails in transport with this
    /// kind and never reaches the card.
    std::optional<TransportKind> failExtendedRead;
    /// The reader whose receive limit is recorded at each command; none
    /// records nothing.
    const sc_reader_t* reader = nullptr;
    /// That limit, one entry per command of @ref sent once a reader is set.
    std::vector<std::size_t> receiveLimitAt;

    /// How many commands from @p from on @p matches.
    [[nodiscard]] std::size_t count(bool (*matches)(std::span<const std::uint8_t>), std::size_t from = 0) const
    {
        std::size_t n = 0;
        for (std::size_t i = from; i < sent.size(); ++i)
            n += matches(sent[i]) ? 1 : 0;
        return n;
    }

    /// The first command from @p from on that @p matches; sent.size() for none.
    [[nodiscard]] std::size_t first(bool (*matches)(std::span<const std::uint8_t>), std::size_t from = 0) const
    {
        for (std::size_t i = from; i < sent.size(); ++i)
            if (matches(sent[i]))
                return i;
        return sent.size();
    }
};

/// The one answer of the connection for every harness below: @p script's
/// answer to the command, or the transport failure @p wire asks for in its
/// place.
template <class Script>
PCSCConnection::RawResponder wireResponder(Script& script, Wire& wire)
{
    return [&script, &wire](std::span<const std::uint8_t> bytes)
               -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
        wire.sent.emplace_back(bytes.begin(), bytes.end());
        if (wire.reader != nullptr)
            wire.receiveLimitAt.push_back(wire.reader->max_recv_size);
        if (wire.failExtendedRead && isExtendedReadBinary(bytes))
            return std::unexpected(LibreSCRS::SmartCard::TransportError{*wire.failExtendedRead, "scripted failure"});
        return script(parseShortApdu(bytes));
    };
}

/// The contact card of the second suite with its certificates.
OpenscScriptedSdoCard contactCard()
{
    return OpenscScriptedSdoCard::onContact(LibreSCRS::TestSupport::secondSuiteCardWithCertificates());
}

/// The contact card claimed through the plugin's probe, every command
/// recorded as the wire carried it.
struct ClaimedContactCard : ClaimedScriptedCard<OpenscScriptedSdoCard>
{
    explicit ClaimedContactCard(const char* reader) : ClaimedScriptedCard<OpenscScriptedSdoCard>(reader, contactCard())
    {
        LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedRawResponder(wireResponder(script, wire));
    }

    /// The DER of every certificate the plugin lists, in order.
    std::vector<std::vector<std::uint8_t>> certificateDers()
    {
        std::vector<std::vector<std::uint8_t>> ders;
        for (const auto& certificate : h.plugin->readCertificates(*session))
            ders.push_back(certificate.derBytes);
        return ders;
    }

    Wire wire;
};

/// The certificates of the contact card as the plugin lists them when no
/// read is refused, and how many READ BINARY commands the claim and the
/// listing sent.
struct UnrefusedListing
{
    std::vector<std::vector<std::uint8_t>> ders;
    std::size_t reads = 0;
};

const UnrefusedListing& unrefusedListing()
{
    static const UnrefusedListing listing = [] {
        UnrefusedListing out;
        ClaimedContactCard card("UnrefusedContactReader");
        if (card.claim(kBarePlatformAtr))
            out.ders = card.certificateDers();
        out.reads = countOfInstruction(card.script.log, 0, 0xB0);
        return out;
    }();
    return listing;
}

/// An OpenSC session over a scripted card, not bound yet, for the deferred
/// bind of runUnderChannel and runWithChannelPtr: the fixture of the raw
/// branch with @p atr on its bridge and @p initial on the card session's
/// connection, as ClaimedScriptedCard answers it.
template <class Script = OpenscScriptedSdoCard>
struct UnboundSession : RawSessionFixture
{
    explicit UnboundSession(Script initial = contactCard(), const std::vector<std::uint8_t>& atr = kBarePlatformAtr)
        : script(std::move(initial))
    {
        LibreSCRS::OpenSc::Bridge::initBridgeReader(owner.context(), *s->bridge, atr);
        s->bound = false;
        wire.reader = &s->bridge->reader;
        conn.setDetachedRawResponder(wireResponder(script, wire));
    }

    Script script;
    Wire wire;
};

/// What a binding left on the bridge reader and the card.
struct Limits
{
    std::size_t readerReceive = 0;
    std::size_t readerSend = 0;
    std::size_t cardReceive = 0;
    std::size_t cardSend = 0;
    bool extended = false;
    std::string driver = "-";
};

Limits limitsOf(const OpenSCSession& session)
{
    Limits limits;
    limits.readerReceive = session.bridge->reader.max_recv_size;
    limits.readerSend = session.bridge->reader.max_send_size;
    if (session.card != nullptr) {
        limits.cardReceive = session.card->max_recv_size;
        limits.cardSend = session.card->max_send_size;
        limits.extended = (session.card->caps & SC_CARD_CAP_APDU_EXT) != 0;
        limits.driver = session.card->driver->short_name;
    }
    return limits;
}

/// A certificate file of the bound card: its path and its size.
struct CertificateFile
{
    sc_path_t path{};
    std::size_t size = 0;
};

/// The first certificate file of @p session's binding, selected.
std::optional<CertificateFile> selectFirstCertificate(OpenSCSession& session)
{
    sc_pkcs15_object_t* objects[4]{};
    if (session.p15card == nullptr ||
        sc_pkcs15_get_objects(session.p15card, SC_PKCS15_TYPE_CERT_X509, objects, std::size(objects)) < 1)
        return std::nullopt;
    CertificateFile certificate;
    certificate.path = static_cast<const sc_pkcs15_cert_info_t*>(objects[0]->data)->path;
    sc_file_t* file = nullptr;
    if (sc_select_file(session.card, &certificate.path, &file) != SC_SUCCESS || file == nullptr)
        return std::nullopt;
    certificate.size = file->size;
    sc_file_free(file);
    return certificate;
}

/// The lines the library logs while this lives.
class LoggedLines
{
public:
    LoggedLines()
    {
        LibreSCRS::log::init([this](LibreSCRS::log::Level, std::string_view line) { lines.emplace_back(line); },
                             "test.opensc.read");
    }
    ~LoggedLines()
    {
        LibreSCRS::log::resetForTest();
    }
    LoggedLines(const LoggedLines&) = delete;
    LoggedLines& operator=(const LoggedLines&) = delete;

    /// How many lines logged so far carry @p text.
    [[nodiscard]] std::size_t with(std::string_view text) const
    {
        return static_cast<std::size_t>(std::ranges::count_if(
            lines, [text](const std::string& line) { return line.find(text) != std::string::npos; }));
    }

private:
    std::vector<std::string> lines;
};

/// What the bridge logs when it gives extended reads up for the binding.
constexpr std::string_view kShortFromNowOn = "extended read refused, reading short";

/// One way an extended READ BINARY is refused: a status word of the card,
/// or a failure of the transport.
struct Refusal
{
    std::string name;
    std::optional<std::uint16_t> statusWord;
    std::optional<TransportKind> transport;

    void armOn(OpenscScriptedSdoCard& script, Wire& wire) const
    {
        script.refuseExtendedRead = statusWord;
        wire.failExtendedRead = transport;
    }
};

std::vector<Refusal> refusals()
{
    std::vector<Refusal> all{
        {"WrongLength6700", 0x6700, std::nullopt},
        {"ParameterInData6A87", 0x6A87, std::nullopt},
        {"WrongParameters6B00", 0x6B00, std::nullopt},
        {"IncorrectParameters6A86", 0x6A86, std::nullopt},
    };
    // Every failure of the transport but a reset of the card, which the
    // bridge does not repeat.
    for (const auto& [kind, name] : std::initializer_list<std::pair<TransportKind, const char*>>{
             {TransportKind::ReaderUnavailable, "ReaderUnavailable"},
             {TransportKind::NoCardPresent, "NoCardPresent"},
             {TransportKind::ProtocolError, "ProtocolError"},
             {TransportKind::SessionRefused, "SessionRefused"},
             {TransportKind::ChannelUnusable, "ChannelUnusable"},
             {TransportKind::IntegrityFailure, "IntegrityFailure"},
             {TransportKind::SecureChannelActive, "SecureChannelActive"},
             {TransportKind::Cancelled, "Cancelled"},
             {TransportKind::InvalidCommand, "InvalidCommand"},
         })
        all.push_back({std::string{"Transport"} + name, std::nullopt, kind});
    return all;
}

void PrintTo(const Refusal& refusal, std::ostream* out)
{
    *out << refusal.name;
}

class OpenscExtendedReadRefused : public testing::TestWithParam<Refusal>
{};

} // namespace

// The probe binds the contact card with extended reads: certificates longer
// than a short answer come in extended READ BINARY commands, and no command
// is sent in the extended form otherwise -- the send limit stays short.
TEST(OpenscExtendedRead, TheProbeBindsTheContactCardForExtendedReads)
{
    ClaimedContactCard card("ExtendedContactReader");
    ASSERT_TRUE(card.claim(kBarePlatformAtr));
    const auto ders = card.certificateDers();
    ASSERT_FALSE(ders.empty());
    EXPECT_EQ(ders, unrefusedListing().ders);

    EXPECT_GT(card.wire.count(isExtendedReadBinary), 0U) << "no extended READ BINARY was sent";
    // The listing as measured on the scripted card: eight READ BINARY, two of
    // them extended. A change in either is a change in how fast the card is
    // read.
    EXPECT_EQ(countOfInstruction(card.script.log, 0, 0xB0), 8U);
    EXPECT_EQ(card.wire.count(isExtendedReadBinary), 2U);
    EXPECT_EQ(unrefusedListing().reads, 8U);
    for (const auto& bytes : card.wire.sent) {
        if (!isExtendedForm(bytes))
            continue;
        EXPECT_TRUE(isExtendedReadBinary(bytes)) << bytesText(bytes);
        EXPECT_GT((bytes[5] << 8) | bytes[6], 256) << bytesText(bytes);
    }
    EXPECT_TRUE(card.script.unexpected.empty()) << OpenscScriptedSdoCard::hex(card.script.unexpected.front());
}

// A refused extended read costs the refused command and a short read of the
// same offset; from then on the session reads short, and the plugin lists
// the same certificates as when nothing is refused.
TEST_P(OpenscExtendedReadRefused, ThePluginListsTheSameCertificates)
{
    ClaimedContactCard card("RefusedContactReader");
    GetParam().armOn(card.script, card.wire);
    ASSERT_TRUE(card.claim(kBarePlatformAtr));
    EXPECT_EQ(card.certificateDers(), unrefusedListing().ders);

    const auto& sent = card.wire.sent;
    const std::size_t refused = card.wire.first(isExtendedReadBinary);
    ASSERT_LT(refused, sent.size()) << "no extended READ BINARY was sent";
    EXPECT_EQ(card.wire.count(isExtendedReadBinary), 1U) << "extended reads went on after the refusal";
    ASSERT_LT(refused + 1, sent.size());
    const auto& retry = sent[refused + 1];
    EXPECT_TRUE(isShortReadBinary(retry)) << bytesText(retry);
    EXPECT_EQ(retry[2], sent[refused][2]) << "the short read is not of the same offset";
    EXPECT_EQ(retry[3], sent[refused][3]) << "the short read is not of the same offset";
    EXPECT_EQ(retry[4], 0x00) << "the short read does not ask for a whole short answer";
    // The extended listing needs fewer reads than this one.
    EXPECT_LT(unrefusedListing().reads, countOfInstruction(card.script.log, 0, 0xB0));
    // On the wire, whatever refused the read: the refused one, then eleven
    // READ BINARY in all against the eight of the extended listing.
    EXPECT_EQ(card.wire.count(+[](std::span<const std::uint8_t> bytes) {
        return isExtendedReadBinary(bytes) || isShortReadBinary(bytes);
    }),
              11U);
}

// The same through the deferred bind of an operation, where the driver is in
// reach: the read returns the whole file, the reader is back to the short
// receive limit, the bridge says so once, and the next read is short. The
// driver's own sizes stay; the reader's limit is the lower one.
TEST_P(OpenscExtendedReadRefused, TheBridgeFallsBackForTheBinding)
{
    UnboundSession<> f;
    const LoggedLines log;
    GetParam().armOn(f.script, f.wire);

    int rc = SC_ERROR_INTERNAL;
    std::vector<std::uint8_t> bytes;
    Limits after;
    std::size_t again = 0;
    std::size_t extendedBefore = 0;
    std::size_t logged = 0;
    const ChannelRunReport report =
        LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
            const auto certificate = selectFirstCertificate(session);
            ASSERT_TRUE(certificate.has_value());
            ASSERT_GT(certificate->size, 256U);
            bytes.resize(certificate->size);
            extendedBefore = f.wire.count(isExtendedReadBinary);
            rc = sc_read_binary(session.card, 0, bytes.data(), bytes.size(), 0);
            after = limitsOf(session);
            logged = log.with(kShortFromNowOn);
            again = f.wire.sent.size();
            std::vector<std::uint8_t> second(certificate->size);
            EXPECT_EQ(sc_read_binary(session.card, 0, second.data(), second.size(), 0),
                      static_cast<int>(second.size()));
            EXPECT_EQ(second, bytes);
        });
    ASSERT_TRUE(report.ran);
    EXPECT_EQ(rc, static_cast<int>(bytes.size()));
    bytes.resize(rc > 0 ? static_cast<std::size_t>(rc) : 0);
    EXPECT_FALSE(bytes.empty());
    EXPECT_EQ(extendedBefore, 0U) << "the bind already met the refusal";
    EXPECT_EQ(f.wire.count(isExtendedReadBinary), 1U);
    EXPECT_EQ(after.readerReceive, 256U);
    EXPECT_EQ(after.readerSend, 255U);
    EXPECT_TRUE(after.extended);
    EXPECT_EQ(after.cardReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_EQ(after.cardSend, 255U);
    EXPECT_EQ(logged, 1U);
    EXPECT_EQ(f.wire.count(isExtendedReadBinary, again), 0U) << "the next read was extended again";
    EXPECT_GT(f.wire.count(isShortReadBinary, again), 0U);
}

INSTANTIATE_TEST_SUITE_P(, OpenscExtendedReadRefused, testing::ValuesIn(refusals()),
                         [](const testing::TestParamInfo<Refusal>& info) { return info.param.name; });

// A reset of the card on an extended read is not retried short: the caller
// gets the reset as it is, and the extended mode stays.
TEST(OpenscExtendedRead, AResetOnAnExtendedReadReachesTheCaller)
{
    UnboundSession<> f;
    int rc = SC_SUCCESS;
    std::size_t from = 0;
    Limits after;
    const ChannelRunReport report =
        LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
            const auto certificate = selectFirstCertificate(session);
            ASSERT_TRUE(certificate.has_value());
            ASSERT_GT(certificate->size, 256U);
            std::vector<std::uint8_t> bytes(certificate->size);
            f.wire.failExtendedRead = TransportKind::CardReset;
            from = f.wire.sent.size();
            rc = sc_read_binary(session.card, 0, bytes.data(), bytes.size(), 0);
            after = limitsOf(session);
        });
    ASSERT_TRUE(report.ran);
    EXPECT_EQ(rc, SC_ERROR_CARD_RESET);
    const std::size_t reset = f.wire.first(isExtendedReadBinary, from);
    ASSERT_LT(reset, f.wire.sent.size());
    EXPECT_EQ(f.wire.count(isShortReadBinary, reset), 0U) << "the reset read was retried short";
    EXPECT_TRUE(after.extended);
    EXPECT_EQ(after.cardReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
}

// The end of a file is not a refusal: an extended read there gives nothing,
// is not repeated, and the extended mode stays.
TEST(OpenscExtendedRead, TheEndOfAFileKeepsExtendedReads)
{
    UnboundSession<> f;
    const LoggedLines log;
    std::size_t from = 0;
    Limits after;
    std::size_t logged = 0;
    const ChannelRunReport report =
        LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
            const auto certificate = selectFirstCertificate(session);
            ASSERT_TRUE(certificate.has_value());
            std::vector<std::uint8_t> bytes(300);
            from = f.wire.sent.size();
            (void)sc_read_binary(session.card, static_cast<unsigned int>(certificate->size), bytes.data(), bytes.size(),
                                 0);
            after = limitsOf(session);
            logged = log.with(kShortFromNowOn);
        });
    ASSERT_TRUE(report.ran);
    const std::size_t extended = f.wire.first(isExtendedReadBinary, from);
    ASSERT_LT(extended, f.wire.sent.size());
    EXPECT_EQ(extended + 1, f.wire.sent.size()) << "the read at the end of the file was repeated";
    EXPECT_TRUE(after.extended);
    EXPECT_EQ(after.readerReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_EQ(after.cardReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_EQ(logged, 0U);
}

// The deferred bind of an operation takes extended reads as the probe does,
// and only the receive limit grows. A reset of the card state drops the
// binding, not the raised limit; the next binding starts from the short one
// again and decides anew.
TEST(OpenscExtendedRead, TheDeferredBindDecidesAgainAfterAReset)
{
    UnboundSession<> f;
    Limits first;
    ASSERT_TRUE(LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
                    first = limitsOf(session);
                }).ran);
    EXPECT_EQ(first.driver, "srbeid2");
    EXPECT_TRUE(first.extended);
    EXPECT_EQ(first.readerReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_EQ(first.cardReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_EQ(first.readerSend, 255U);
    EXPECT_EQ(first.cardSend, 255U);
    ASSERT_FALSE(f.wire.receiveLimitAt.empty());
    EXPECT_EQ(f.wire.receiveLimitAt.front(), 256U) << "the binding did not start from the short limit";

    f.s->resetCardState();
    EXPECT_FALSE(f.s->bound);
    const std::size_t rebind = f.wire.sent.size();
    Limits second;
    ASSERT_TRUE(LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
                    second = limitsOf(session);
                }).ran);
    ASSERT_LT(rebind, f.wire.receiveLimitAt.size());
    EXPECT_EQ(f.wire.receiveLimitAt[rebind], 256U) << "the raised limit outlived the binding";
    EXPECT_EQ(second.driver, "srbeid2");
    EXPECT_EQ(second.readerReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_EQ(second.cardReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_EQ(second.readerSend, 255U);
}

// A bind without a channel takes extended reads, whoever runs it.
TEST(OpenscExtendedRead, ABindWithoutAChannelReadsExtended)
{
    UnboundSession<> f;
    Limits limits;
    int rc = SC_ERROR_INTERNAL;
    const ChannelRunReport report = LibreSCRS::OpenSc::runWithChannelPtr(
        *f.s, nullptr, CancelToken{},
        [&](OpenSCSession& session) {
            limits = limitsOf(session);
            const auto certificate = selectFirstCertificate(session);
            ASSERT_TRUE(certificate.has_value());
            std::vector<std::uint8_t> bytes(certificate->size);
            rc = sc_read_binary(session.card, 0, bytes.data(), bytes.size(), 0);
        },
        kNoHolderRelease);
    ASSERT_TRUE(report.ran);
    EXPECT_EQ(limits.driver, "srbeid2");
    EXPECT_TRUE(limits.extended);
    EXPECT_EQ(limits.readerReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_EQ(limits.cardReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_GT(rc, 256);
    EXPECT_EQ(f.wire.count(isExtendedReadBinary), 1U);
}

// Under PACE the bind rides the channel, and the bridge hands the channel the
// same extended reads it sends on the contact interface.
TEST(OpenscExtendedRead, UnderPaceTheBridgeReadsExtended)
{
    LiveSmSession live;
    DeferredSessionFixture f;
    LibreSCRS::OpenSc::Bridge::initBridgeReader(f.owner.context(), *f.s->bridge, kBarePlatformAtr);
    OpenscScriptedSdoCard script = contactCard();
    answerUnder(live.channel, script);

    Limits limits;
    int rc = SC_ERROR_INTERNAL;
    std::size_t size = 0;
    std::size_t from = 0;
    const ChannelRunReport report =
        LibreSCRS::OpenSc::runUnderChannel(*live.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
            limits = limitsOf(session);
            const auto certificate = selectFirstCertificate(session);
            ASSERT_TRUE(certificate.has_value());
            size = certificate->size;
            std::vector<std::uint8_t> bytes(size);
            from = script.log.size();
            rc = sc_read_binary(session.card, 0, bytes.data(), bytes.size(), 0);
        });
    ASSERT_TRUE(report.ran);
    EXPECT_EQ(limits.driver, "srbeid2");
    EXPECT_EQ(limits.readerReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    EXPECT_EQ(limits.cardReceive, LibreSCRS::OpenSc::Bridge::kExtendedRecvSize);
    ASSERT_GT(size, 256U);
    EXPECT_EQ(rc, static_cast<int>(size));
    ASSERT_EQ(script.log.size(), from + 1);
    EXPECT_EQ(script.log.back().ins, 0xB0);
    EXPECT_EQ(script.log.back().le, size);
}

namespace {

/// The contact card with each certificate file longer than one protected read
/// of the card gives, as a card fills a file of a fixed size.
OpenscScriptedSdoCard cardWithLongCertificateFiles()
{
    auto state = secondSuiteCardWithCertificates();
    for (const std::uint16_t file : {0xC146, 0xC147})
        state.files.at(file) = LibreSCRS::TestSupport::withFilling(state.files.at(file), 1500);
    return OpenscScriptedSdoCard::onContact(std::move(state));
}

/// The Le the card is asked for inside a protected frame with a short or an
/// extended Lc and no data; nothing when it carries none.
std::optional<std::size_t> innerLe(std::span<const std::uint8_t> frame)
{
    std::size_t at = 4;
    if (at >= frame.size())
        return std::nullopt;
    at += frame[at] == 0x00 ? 3 : 1;
    if (at + 2 > frame.size() || frame[at] != 0x97 || at + 2 + frame[at + 1] > frame.size())
        return std::nullopt;
    std::size_t le = 0;
    for (std::size_t i = 0; i < frame[at + 1]; ++i)
        le = (le << 8) | frame[at + 2 + i];
    return le == 0 ? 256 : le;
}

/// A card session over a real PACE channel to @ref script, claimed through
/// the plugin: every command is protected, and the card's side opens it,
/// answers and protects the answer.
struct ClaimedUnderPace
{
    explicit ClaimedUnderPace(OpenscScriptedSdoCard initial)
        : session(LibreSCRS::SmartCard::Testing::makeDetachedCardSession("PaceReader")), script(std::move(initial))
    {
        auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*session);
        conn.setDetachedRawResponder([this](std::span<const std::uint8_t> frame)
                                         -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
            if ((frame[0] & 0x0C) != 0x0C)
                ++plainCommands;
            const auto le = innerLe(frame);
            if (frame[1] == 0xB0)
                readLengths.push_back(le.value_or(0));
            std::optional<APDUResponse> answered;
            auto wrapped = oracle.respond(
                frame, [&](std::uint8_t ins, std::uint8_t p1, std::uint8_t p2, const std::vector<std::uint8_t>& data) {
                    answered = script(APDUCommand{static_cast<std::uint8_t>(frame[0] & 0xF0), ins, p1, p2, data,
                                                  static_cast<std::uint16_t>(le.value_or(0)), le.has_value()});
                    return *answered;
                });
            return script.answeredInPlain && answered ? *answered : wrapped;
        });
        script.beginSecureMessaging();
        LibreSCRS::SecureChannel::SessionKeys keys;
        keys.encKey = LibreSCRS::Secure::Buffer{std::vector<std::uint8_t>(16, 0x11)};
        keys.macKey = LibreSCRS::Secure::Buffer{std::vector<std::uint8_t>(16, 0x22)};
        keys.ssc = LibreSCRS::Secure::Buffer{std::vector<std::uint8_t>(16, 0x00)};
        keys.cipher = LibreSCRS::SecureChannel::SmCipher::Aes;
        LibreSCRS::SmartCard::detail::ChannelInjector::installForTesting(
            *session, std::make_unique<LibreSCRS::SecureChannel::PaceChannel>(conn, pkcs15Aid(), std::move(keys)),
            SmProtocolRequest{PaceRequest{LibreSCRS::Auth::PaceSecretKind::Can}});
    }

    /// What the card said it accepts, as the session learns it before PACE.
    void announce(std::size_t responseMax)
    {
        LibreSCRS::SmartCard::Internal::connectionOf(*session).readLengthPolicy()->learn(
            LibreSCRS::SmartCard::Internal::ReadLengthState::Declared, responseMax);
    }

    PluginHandle h;
    std::shared_ptr<CardSession> session;
    OpenscScriptedSdoCard script;
    LibreSCRS::Test::AesSmCardOracle oracle{std::vector<std::uint8_t>(16, 0x11), std::vector<std::uint8_t>(16, 0x22),
                                            std::vector<std::uint8_t>(16, 0x00)};
    std::vector<std::size_t> readLengths; ///< The inner Le of every READ BINARY, in order.
    std::size_t plainCommands = 0;
};

} // namespace

// Through a real channel the card is asked, inside the protection, for what
// fits the answer it announced: 927 bytes of 960. Without an announcement it
// is asked for 256. The certificates are those of the contact interface.
TEST(OpenscExtendedRead, UnderPaceAReadAsksForWhatTheCardAnnounced)
{
    ClaimedScriptedCard<OpenscScriptedSdoCard> contact("LongContactReader", cardWithLongCertificateFiles());
    ASSERT_TRUE(contact.claim(kBarePlatformAtr));
    std::vector<std::vector<std::uint8_t>> expected;
    for (const auto& certificate : contact.h.plugin->readCertificates(*contact.session))
        expected.push_back(certificate.derBytes);
    ASSERT_EQ(expected.size(), 2U);

    for (const auto& [announced, longest] : {std::pair<std::size_t, std::size_t>{960, 927}, {0, 256}}) {
        SCOPED_TRACE(announced);
        ClaimedUnderPace card(cardWithLongCertificateFiles());
        if (announced > 0)
            card.announce(announced);
        ASSERT_TRUE(card.h.plugin->canHandleConnection(kBarePlatformAtr, *card.session));
        std::vector<std::vector<std::uint8_t>> read;
        for (const auto& certificate : card.h.plugin->readCertificates(*card.session))
            read.push_back(certificate.derBytes);
        EXPECT_EQ(read, expected);
        ASSERT_FALSE(card.readLengths.empty());
        EXPECT_EQ(std::ranges::max(card.readLengths), longest);
        EXPECT_EQ(card.plainCommands, 0U);
        EXPECT_TRUE(card.session->hasLiveSecureChannel());
        EXPECT_TRUE(card.script.unexpected.empty());
    }
}

// A protocol another provider activated on the card session: the raw bind is
// refused under that channel altogether, so nothing reaches the decision to
// raise the bridge, and the bridge stays short.
TEST(OpenscExtendedRead, AProtocolActivatedOnTheSessionRefusesTheRawBind)
{
    LiveSmSession live;
    UnboundSession<> f;
    const ChannelRunReport report =
        LibreSCRS::OpenSc::runUnderChannel(*live.session, *f.s, CancelToken{}, [](OpenSCSession&) {});
    EXPECT_FALSE(report.ran);
    EXPECT_EQ(f.s->bridge->reader.max_recv_size, 256U);
    EXPECT_EQ(f.s->bridge->reader.max_send_size, 255U);
}

// A first-generation card binds as before: its driver takes no extended
// mode, and the bridge and the card keep the short limits.
TEST(OpenscExtendedRead, AFirstGenerationCardStaysShort)
{
    UnboundSession<CardEdgeScript> f(CardEdgeScript{}, BoundCardEdge::atr());
    Limits limits;
    ASSERT_TRUE(LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
                    limits = limitsOf(session);
                }).ran);
    EXPECT_EQ(limits.driver, "srbeid");
    EXPECT_FALSE(limits.extended);
    EXPECT_EQ(limits.readerReceive, 256U);
    EXPECT_EQ(limits.cardReceive, 256U);
    EXPECT_EQ(limits.readerSend, 255U);
    EXPECT_EQ(f.wire.count(isExtendedForm), 0U);
}

// Which bound card takes extended reads, over the card's own fields: the
// driver of the second suite with the capability, and no other. Drivers of
// other cards that declare the capability keep the short sizes, so what they
// send is unchanged.
namespace {

struct FakeBoundCard
{
    explicit FakeBoundCard(const char* shortName, bool extended)
    {
        driver.short_name = shortName;
        card.driver = shortName == nullptr ? nullptr : &driver;
        card.caps = extended ? SC_CARD_CAP_APDU_EXT : 0;
    }
    sc_card_driver driver{};
    sc_card_t card{};
};

bool takes(const char* shortName, bool extended)
{
    const FakeBoundCard fake(shortName, extended);
    return LibreSCRS::OpenSc::takesExtendedReads(fake.card);
}

} // namespace

TEST(OpenscExtendedReadDecision, TheSecondSuiteWithTheCapability)
{
    EXPECT_TRUE(takes("srbeid2", true));
}

TEST(OpenscExtendedReadDecision, APivCardStaysShortWithOrWithoutTheCapability)
{
    EXPECT_FALSE(takes("PIV-II", true));
    EXPECT_FALSE(takes("PIV-II", false));
}

TEST(OpenscExtendedReadDecision, AnotherDriverWithTheCapabilityStaysShort)
{
    EXPECT_FALSE(takes("cardos", true));
    EXPECT_FALSE(takes("srbeid", true));
}

TEST(OpenscExtendedReadDecision, TheSecondSuiteWithoutTheCapabilityStaysShort)
{
    EXPECT_FALSE(takes("srbeid2", false));
}

TEST(OpenscExtendedReadDecision, ACardWithoutADriverNameStaysShort)
{
    EXPECT_FALSE(takes(nullptr, true));
    FakeBoundCard unnamed("srbeid2", true);
    unnamed.driver.short_name = nullptr;
    EXPECT_FALSE(LibreSCRS::OpenSc::takesExtendedReads(unnamed.card));
}

// ── the steps of a PIN's and a key's life on the second suite ───────────────
//
// On the row that reads the state of PINs and keys from the card's own
// objects, the plugin reads each object in its own DF, asks the card about
// the conditions of its PINs and of the keys that wait for their activation,
// and runs every step it offers with commands of its own: VERIFY of the value
// that grants the step, the step, and the selection of the application again
// to clear what the VERIFY granted. All of it against the scripted card,
// through the driver linked into this binary.

namespace {

using LibreSCRS::Plugin::PINResult;
using LibreSCRS::Plugin::PINResultOutcome;
using Steps = std::vector<std::string>;

/// One command of the log in words where it is a SELECT or a read of an
/// object -- "SELECT MF", "SELECT 0DF5", "SELECT application", "DOCP 12"
/// (control part of the object 12), "DOUP 12" (its usage part) -- and as
/// hexadecimal text otherwise.
std::string stepOf(const APDUCommand& cmd)
{
    const auto& d = cmd.data;
    if (cmd.ins == 0xA4) {
        if (cmd.p1 == 0x04)
            return "SELECT application";
        if (cmd.p1 == 0x00 && d == std::vector<std::uint8_t>{0x3F, 0x00})
            return "SELECT MF";
        if (cmd.p1 == 0x08 && d.size() == 2)
            return std::format("SELECT {:02X}{:02X}", d[0], d[1]);
    }
    if (cmd.ins == 0xCB && cmd.p1 == 0x3F && cmd.p2 == 0xFF) {
        if (d.size() == 10 && d[8] == 0x62)
            return std::format("DOCP {:02X}", d[6]);
        if (d.size() == 11 && d[8] == 0x7F && d[9] == 0x41)
            return std::format("DOUP {:02X}", d[6]);
    }
    return OpenscScriptedSdoCard::hex(cmd);
}

/// The commands of @p log from @p from on, each by @ref stepOf.
Steps stepsFrom(const std::vector<APDUCommand>& log, std::size_t from)
{
    Steps steps;
    for (std::size_t i = from; i < log.size(); ++i)
        steps.push_back(stepOf(log[i]));
    return steps;
}

/// Where in @p log, from @p from on, the first command with instruction
/// @p ins is; log.size() when there is none.
std::size_t firstOf(const std::vector<APDUCommand>& log, std::size_t from, std::uint8_t ins)
{
    for (std::size_t i = from; i < log.size(); ++i) {
        if (log[i].ins == ins)
            return i;
    }
    return log.size();
}

/// The bytes of @p text, as a command carries a value.
std::vector<std::uint8_t> bytesOf(std::string_view text)
{
    return {text.begin(), text.end()};
}

/// A new value for the signature PIN, and the one it holds once out of
/// transport mode. Made up.
const LibreSCRS::Secure::String kNewSignaturePin{"135790"};
const LibreSCRS::Secure::String kSignaturePinInUse{"975310"};

const LibreSCRS::Secure::String& transportValue()
{
    static const LibreSCRS::Secure::String value{std::string{LibreSCRS::TestSupport::kTransportValue}};
    return value;
}

const LibreSCRS::Secure::String& unblockingCode()
{
    static const LibreSCRS::Secure::String value{std::string{LibreSCRS::TestSupport::kPuk}};
    return value;
}

const LibreSCRS::Secure::String& userPinValue()
{
    static const LibreSCRS::Secure::String value{std::string{LibreSCRS::TestSupport::kUserPin}};
    return value;
}

/// The measured card with certificates after its holder left transport mode:
/// the signature PIN holds @ref kSignaturePinInUse, and the signature key
/// still waits for its activation.
LibreSCRS::TestSupport::ScriptedSdoCard cardWithTheSignaturePinInUse()
{
    auto card = secondSuiteCardWithCertificates();
    auto& pin = card.pin(0x92);
    pin.transportAuthId = 0x00;
    pin.value = bytesOf(kSignaturePinInUse.view());
    return card;
}

/// The measured card with certificates whose signature PIN has no tries left.
LibreSCRS::TestSupport::ScriptedSdoCard cardWithTheSignaturePinBlocked()
{
    auto card = secondSuiteCardWithCertificates();
    card.setRetries(0x92, 0);
    return card;
}

/// The measured card with certificates whose directory says that the
/// signature PIN is filled to eight bytes with @p padChar -- none when
/// empty -- and whose PIN object holds its transport value filled so.
/// @param applicationDf  the PIN's object lives in the application's DF and
///                       its record names no place, in place of the
///                       signature DF.
LibreSCRS::TestSupport::ScriptedSdoCard cardWithAPaddedSignaturePin(std::optional<std::uint8_t> padChar,
                                                                    bool applicationDf = false)
{
    constexpr std::uint16_t application = 0x5015, signature = 0x0DF5;
    constexpr std::uint8_t signaturePinObject = 0x12;
    PinDirectory directory;
    // 4C: local, initialized, needs padding.
    directory.signature = LibreSCRS::TestSupport::pinRecordWithProtector(
        "Signature PIN", 0x22, 0x92, 0x4C,
        applicationDf ? std::vector<std::uint8_t>{} : std::vector<std::uint8_t>{0x3F, 0x00, 0x0D, 0xF5}, {0x03},
        {6, 8, 10}, padChar);
    auto card = secondSuiteCardWithCertificates();
    card.files[kAuthenticationObjectDirectory] = directory.file();
    auto& pin = card.pin(0x92);
    pin.value = bytesOf(LibreSCRS::TestSupport::kTransportValue);
    pin.value.resize(8, padChar.value_or(0xFF));
    // The card takes the holder's six digits and up, filled to eight.
    pin.minLength = 6;
    pin.maxLength = 8;
    if (applicationDf) {
        card.objects[application][signaturePinObject] = card.objects[signature].at(signaturePinObject);
        card.objects[signature].erase(signaturePinObject);
    }
    return card;
}

/// The scripted card claimed through the plugin, every command recorded.
struct ClaimedSecondSuiteCard : ClaimedScriptedCard<OpenscScriptedSdoCard>
{
    explicit ClaimedSecondSuiteCard(const char* reader,
                                    LibreSCRS::TestSupport::ScriptedSdoCard state = secondSuiteCardWithCertificates())
        : ClaimedScriptedCard<OpenscScriptedSdoCard>(reader, OpenscScriptedSdoCard{std::move(state)})
    {
        claimed = claim(OpenscScriptedSdoCard::atr());
    }

    /// The commands from @p from on with instruction @p ins.
    [[nodiscard]] std::size_t count(std::uint8_t ins, std::size_t from = 0) const
    {
        return countOfInstruction(script.log, from, ins);
    }

    /// The id of the key the directory lists under @p cardId, as readKeys publishes it.
    [[nodiscard]] KeyId keyUnder(std::uint8_t cardId)
    {
        for (const auto& key : h.plugin->readKeys(*session)) {
            if (key.cardId == std::vector<std::uint8_t>{cardId})
                return key.id;
        }
        ADD_FAILURE() << "no key is listed under that directory id";
        return {};
    }

    /// The next command with instruction @p ins gets no answer: the
    /// connection says the card was reset, and the card never sees it.
    void resetOn(std::uint8_t ins)
    {
        resetAt = ins;
        LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedRawResponder(
            [this](std::span<const std::uint8_t> bytes)
                -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
                const APDUCommand cmd = parseShortApdu(bytes);
                if (resetAt && cmd.ins == *resetAt) {
                    resetAt.reset();
                    script.log.push_back(cmd);
                    return std::unexpected(
                        LibreSCRS::SmartCard::TransportError{TransportKind::CardReset, "scripted reset"});
                }
                return script(cmd);
            });
    }

    bool claimed = false;
    std::optional<std::uint8_t> resetAt;
};

/// What a step sent to the card from its first VERIFY on, through the
/// selection of the application after it: @p length commands, each as
/// hexadecimal text, and the one before the VERIFY in front. Empty when no
/// VERIFY was sent.
Steps stepAround(const std::vector<APDUCommand>& log, std::size_t from, std::size_t before, std::size_t length)
{
    const std::size_t verify = firstOf(log, from, 0x20);
    if (verify == log.size() || verify < from + before)
        return {};
    Steps out;
    for (std::size_t i = verify - before; i < log.size() && i < verify + length; ++i)
        out.push_back(OpenscScriptedSdoCard::hex(log[i]));
    return out;
}

const std::string kSelectSignatureDf = "00A4080C 02 0DF5";

/// The listings of the measured card with the key table already built: what
/// each asks the card.
struct BoundAndListed : BoundSecondSuiteCard
{
    explicit BoundAndListed(LibreSCRS::TestSupport::ScriptedSdoCard state = secondSuiteCardWithCertificates())
        : BoundSecondSuiteCard(std::move(state))
    {
        if (bindRc != SC_SUCCESS)
            return;
        sources = LibreSCRS::OpenSc::keyTableSourcesOf(s->p15card);
        (void)LibreSCRS::OpenSc::keyTableOf(*s, sources);
    }

    LibreSCRS::OpenSc::KeyTableSources sources;
};

} // namespace

// The PIN list reads each PIN in its own DF, then the key whose PIN is in
// transport mode, then asks the one number a condition of theirs needs: 29
// of the signature DF. The numbers of the change conditions, and those a PIN
// just read grants directly -- the root's 13 and the key's 22 -- are not
// asked for. The keys are read the same way, then the PIN of the key that
// waits for its activation, which grants it directly. Each DF is selected once:
// what is read or asked in a DF is read and asked while it is current.
// Nothing else is asked: no scan of a DF, and no GET DATA with a path of its
// own.
TEST(OpenscSecondSuiteSteps, EachListingAsksEachObjectAndEachNumberOnce)
{
    BoundAndListed card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    ASSERT_TRUE(card.s->keyTable.has_value()) << "rig: the key table was not kept";

    std::size_t from = card.script.log.size();
    (void)LibreSCRS::OpenSc::pinListOf(*card.s, card.sources);
    EXPECT_EQ(stepsFrom(card.script.log, from), (Steps{"SELECT MF", "DOCP 06", "DOUP 06", "DOCP 13", "DOUP 13",
                                                       "SELECT 0DF5", "DOCP 12", "DOUP 12", "DOCP 46", "DOCP 29"}));
    // By kind, what the time of the listing is reckoned from: SELECT and GET DATA, and nothing else.
    EXPECT_EQ(countOfInstruction(card.script.log, from, 0xA4), 2U);
    EXPECT_EQ(countOfInstruction(card.script.log, from, 0xCB), 8U);
    EXPECT_EQ(card.script.log.size() - from, 10U);

    from = card.script.log.size();
    (void)LibreSCRS::OpenSc::readKeysOf(*card.s, card.sources);
    EXPECT_EQ(stepsFrom(card.script.log, from),
              (Steps{"SELECT 0DF5", "DOCP 46", "DOCP 12", "DOUP 12", "SELECT 5015", "DOCP 47"}));
    EXPECT_EQ(countOfInstruction(card.script.log, from, 0xA4), 2U);
    EXPECT_EQ(countOfInstruction(card.script.log, from, 0xCB), 4U);
    EXPECT_EQ(card.script.log.size() - from, 6U);
    EXPECT_TRUE(card.script.unexpected.empty()) << "first command without a rewriting: " << card.firstUnexpected();
}

// Leaving transport mode by a change: the DF of the PIN, VERIFY of the
// transport value -- shorter than the shortest value the directory allows,
// and sent as it is --, CHANGE REFERENCE DATA with the new value alone, and
// the selection of the application again.
TEST(OpenscSecondSuiteSteps, AChangeOutOfTransportModeIsVerifyThenChange)
{
    ClaimedSecondSuiteCard card("StepsChangeReader");
    ASSERT_TRUE(card.claimed);
    // The key table is read once, and kept: what is read after this is the step's.
    (void)card.h.plugin->readCertificates(*card.session);
    const std::size_t from = card.script.log.size();
    const PINResult result = card.h.plugin->changePIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                                      transportValue(), kNewSignaturePin);
    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(stepAround(card.script.log, from, 1, 3), (Steps{kSelectSignatureDf, "00200092 05 3730373037",
                                                              "00240192 06 313335373930", kSelectPkcs15Application}));
    EXPECT_EQ(card.count(0x20, from), 1U);
    EXPECT_EQ(card.count(0x24, from), 1U);
    // The directory needs no padding: it is not read.
    EXPECT_EQ(card.count(0xB0, from), 0U);
    EXPECT_EQ(card.script.card.pin(0x92).value, bytesOf(kNewSignaturePin.view()));
    EXPECT_TRUE(card.script.unexpected.empty());
}

// A PIN whose directory record asks for padding is filled as that record
// says, to its stored length with its padding character: the directory is
// read first, then the DF of the PIN is selected and the value presented.
// The same for a PIN of the application whose record names no place: the
// record is found by the PIN's DF.
TEST(OpenscSecondSuiteSteps, APaddedPinIsFilledAsItsRecordSays)
{
    for (const bool applicationDf : {false, true}) {
        SCOPED_TRACE(applicationDf ? "the PIN of the application" : "the PIN of the signature DF");
        ClaimedSecondSuiteCard card("StepsPaddedReader", cardWithAPaddedSignaturePin(0xFF, applicationDf));
        ASSERT_TRUE(card.claimed);
        const PinId id = applicationDf ? PinId{0x92, LibreSCRS::Plugin::PinScope::Application, {}}
                                       : LibreSCRS::TestSupport::kScenarioSignaturePin;
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->changePIN(*card.session, id, transportValue(), kNewSignaturePin);
        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        EXPECT_EQ(stepAround(card.script.log, from, 1, 3),
                  (Steps{applicationDf ? "00A4080C 02 5015" : kSelectSignatureDf, "00200092 08 3730373037FFFFFF",
                         "00240192 08 313335373930FFFF", kSelectPkcs15Application}));
        // The directory was read after the state of the PIN and before its DF was selected.
        const std::size_t verify = firstOf(card.script.log, from, 0x20);
        std::optional<std::size_t> lastRead, lastObjectQuery;
        for (std::size_t i = from; i < verify && i < card.script.log.size(); ++i) {
            if (card.script.log[i].ins == 0xB0)
                lastRead = i;
            if (card.script.log[i].ins == 0xCB)
                lastObjectQuery = i;
        }
        ASSERT_TRUE(lastRead.has_value()) << "the directory was not read";
        ASSERT_TRUE(lastObjectQuery.has_value()) << "the state of the PIN was not read";
        EXPECT_GT(*lastRead, *lastObjectQuery);
        // The directory is read once, for both values.
        std::size_t directorySelections = 0;
        for (std::size_t i = from; i < card.script.log.size(); ++i) {
            const auto& cmd = card.script.log[i];
            const auto& d = cmd.data;
            directorySelections +=
                cmd.ins == 0xA4 && d.size() >= 2 && d[d.size() - 2] == 0x44 && d[d.size() - 1] == 0x08 ? 1 : 0;
        }
        EXPECT_EQ(directorySelections, 1U);
        EXPECT_TRUE(card.script.unexpected.empty());
    }
}

// A record that asks for padding and names no padding character gives no
// value to present: the change is an error of the plugin, and nothing of it
// is sent after the directory was read.
TEST(OpenscSecondSuiteSteps, APaddedPinWithoutAPaddingCharacterIsNotPresented)
{
    ClaimedSecondSuiteCard card("StepsNoPadCharReader", cardWithAPaddedSignaturePin(std::nullopt));
    ASSERT_TRUE(card.claimed);
    const std::size_t from = card.script.log.size();
    const PINResult result = card.h.plugin->changePIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                                      transportValue(), kNewSignaturePin);
    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_GT(card.count(0xB0, from), 0U) << "the directory was not read";
    EXPECT_EQ(card.count(0x20, from), 0U);
    EXPECT_EQ(card.count(0x24, from), 0U);
}

// Leaving transport mode through its own entry is the same commands as the
// change; a PIN that is not in transport mode has no such step.
TEST(OpenscSecondSuiteSteps, LeavingTransportModeIsTheChangesCommands)
{
    {
        ClaimedSecondSuiteCard card("StepsTransportReader");
        ASSERT_TRUE(card.claimed);
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->activateTransportPin(
            *card.session, LibreSCRS::TestSupport::kScenarioSignaturePin, transportValue(), kNewSignaturePin);
        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        EXPECT_EQ(stepAround(card.script.log, from, 1, 3),
                  (Steps{kSelectSignatureDf, "00200092 05 3730373037", "00240192 06 313335373930",
                         kSelectPkcs15Application}));
        EXPECT_EQ(card.script.card.pin(0x92).transportAuthId, 0x00) << "the PIN is still in transport mode";
    }
    {
        ClaimedSecondSuiteCard card("StepsNoTransportReader", cardWithTheSignaturePinInUse());
        ASSERT_TRUE(card.claimed);
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->activateTransportPin(
            *card.session, LibreSCRS::TestSupport::kScenarioSignaturePin, kSignaturePinInUse, kNewSignaturePin);
        EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
        EXPECT_EQ(card.count(0x20, from), 0U);
        EXPECT_EQ(card.count(0x24, from), 0U);
    }
}

// The unblock of the blocked signature PIN by the unblocking code: the DF of
// the PIN, VERIFY of the unblocking code under its global reference (it lives
// in the root, and the card finds it from there only so), RESET RETRY COUNTER
// without data
// (the PIN keeps its value), and the selection of the application again. A
// new value for a PIN whose unblock sets none is refused before any command.
TEST(OpenscSecondSuiteSteps, AnUnblockIsVerifyOfTheUnblockingCodeThenReset)
{
    {
        ClaimedSecondSuiteCard card("StepsUnblockReader", cardWithTheSignaturePinBlocked());
        ASSERT_TRUE(card.claimed);
        const std::size_t from = card.script.log.size();
        const PINResult result =
            card.h.plugin->unblockPIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                      LibreSCRS::TestSupport::kScenarioUnblockingCode, unblockingCode(), {});
        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        EXPECT_EQ(
            stepAround(card.script.log, from, 1, 3),
            (Steps{kSelectSignatureDf, "00200013 0A 38363432303937353331", "002C0392", kSelectPkcs15Application}));
        EXPECT_EQ(card.script.card.pin(0x92).retriesLeft, 3);
    }
    {
        ClaimedSecondSuiteCard card("StepsUnblockNewValueReader", cardWithTheSignaturePinBlocked());
        ASSERT_TRUE(card.claimed);
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->unblockPIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                                           LibreSCRS::TestSupport::kScenarioUnblockingCode,
                                                           unblockingCode(), kNewSignaturePin);
        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_EQ(card.count(0x20, from), 0U);
        EXPECT_EQ(card.count(0x2C, from), 0U);
    }
}

// The user PIN lives in the root and so does the code: the root, VERIFY of the
// code, RESET RETRY COUNTER with the new value alone, and the clearing.
TEST(OpenscSecondSuiteSteps, AnUnblockOfTheUserPinSetsTheNewValue)
{
    auto state = LibreSCRS::TestSupport::measuredShapeBCard();
    state.defineTheUserPinConditionUnseen();
    state.setRetries(0x86, 0);
    ClaimedSecondSuiteCard card("StepsUnblockUserPinReader", std::move(state));
    ASSERT_TRUE(card.claimed);
    const std::size_t from = card.script.log.size();
    const PINResult result =
        card.h.plugin->unblockPIN(*card.session, LibreSCRS::TestSupport::kScenarioUserPin,
                                  LibreSCRS::TestSupport::kScenarioUnblockingCode, unblockingCode(), kNewUserPin);
    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(stepAround(card.script.log, from, 1, 3), (Steps{"00A4000C 02 3F00", "00200093 0A 38363432303937353331",
                                                              "002C0286 06 313335373930", kSelectPkcs15Application}));
    EXPECT_EQ(card.script.card.pin(0x86).value, bytesOf(kNewUserPin.view()));
}

// The card does not find the unblocking code (6A88 to its VERIFY): no verdict
// on the code, no tries reported, and no reset sent.
TEST(OpenscSecondSuiteSteps, AnUnblockingCodeTheCardDoesNotFindIsNoVerdict)
{
    ClaimedSecondSuiteCard card("StepsUnblockNotFoundReader", cardWithTheSignaturePinBlocked());
    ASSERT_TRUE(card.claimed);
    const std::size_t from = card.script.log.size();
    card.script.answerInstead = [](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (cmd.ins == 0x20 && !cmd.data.empty())
            return APDUResponse{{}, 0x6A, 0x88};
        return std::nullopt;
    };
    const PINResult result =
        card.h.plugin->unblockPIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                  LibreSCRS::TestSupport::kScenarioUnblockingCode, unblockingCode(), {});
    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_FALSE(result.blocked);
    EXPECT_EQ(card.count(0x2C, from), 0U);
    EXPECT_EQ(card.script.card.pin(0x93).usesLeft, 30);
}

/// The measured card with its signature PIN blocked, and its DFs moved: the
/// unblocking code into the application's DF, the signature DF below that
/// one. The listing still offers the unblock -- the code's right counts in
/// the DFs below the one it lives in -- but from the signature DF no
/// reference reaches a code of the application's DF: only a code of the root
/// has a global form.
LibreSCRS::TestSupport::ScriptedSdoCard cardWithTheUnblockingCodeInTheApplicationDf()
{
    using LibreSCRS::TestSupport::ScriptedSdoCard;
    constexpr std::uint16_t application = 0x5015, signature = 0x0DF5;
    constexpr std::uint8_t unblockingCodeObject = 0x13;
    auto card = cardWithTheSignaturePinBlocked();
    card.parentOf[signature] = application;
    card.objects[application][unblockingCodeObject] = card.objects[ScriptedSdoCard::kMf].at(unblockingCodeObject);
    card.objects[ScriptedSdoCard::kMf].erase(unblockingCodeObject);
    PinDirectory directory;
    directory.signature = LibreSCRS::TestSupport::pinRecordWithProtector(
        "Signature PIN", 0x22, 0x92, 0x48, {0x3F, 0x00, 0x50, 0x15, 0x0D, 0xF5}, {0x03}, {6, 6, 10});
    directory.unblocking = LibreSCRS::TestSupport::pinRecordWithProtector("Global PUK", 0x03, 0x93, 0x99,
                                                                          {0x3F, 0x00, 0x50, 0x15}, {}, {10, 10, 10});
    card.files[kAuthenticationObjectDirectory] = directory.file();
    card.files[0x4400] = LibreSCRS::TestSupport::joined(
        {LibreSCRS::TestSupport::ecPrivateKeyRecordAt(0x46, 0x46, {0x22}, {0x3F, 0x00, 0x50, 0x15, 0x0D, 0xF5}, true,
                                                      LibreSCRS::TestSupport::kKeyUsageNonRepudiationOnly),
         LibreSCRS::TestSupport::ecPrivateKeyRecordWithUsage(0x47, 0x47, {0x06}, application, false,
                                                             LibreSCRS::TestSupport::kKeyUsageSign)});
    return card;
}

// The listing offers the unblock, and the step finds no reference for the code
// from the DF of the PIN: Unsupported, and nothing is presented.
TEST(OpenscSecondSuiteSteps, AnUnblockingCodeOfAnotherDfThanTheRootIsNotPresented)
{
    ClaimedSecondSuiteCard card("StepsUnblockDeeperReader", cardWithTheUnblockingCodeInTheApplicationDf());
    ASSERT_TRUE(card.claimed);
    const auto pins = card.h.plugin->getPINList(*card.session);
    const auto labelled = [&](std::string_view label) -> const LibreSCRS::Plugin::PinStatusEntry* {
        const auto at = std::ranges::find(pins, label, &LibreSCRS::Plugin::PinStatusEntry::label);
        return at == pins.end() ? nullptr : &*at;
    };
    const auto* signature = labelled("Signature PIN");
    const auto* code = labelled("Global PUK");
    ASSERT_NE(signature, nullptr);
    ASSERT_NE(code, nullptr);
    ASSERT_TRUE(signature->unblockable) << "rig: the listing must offer the unblock, or the step is never reached";
    ASSERT_TRUE(signature->unblockedBy.has_value());
    ASSERT_EQ(*signature->unblockedBy, code->id) << "rig: the unblock is offered with another code";

    const std::size_t from = card.script.log.size();
    const PINResult result = card.h.plugin->unblockPIN(*card.session, signature->id, code->id, unblockingCode(), {});
    EXPECT_EQ(result.outcome, PINResultOutcome::Unsupported);
    EXPECT_EQ(card.count(0x20, from), 0U);
    EXPECT_EQ(card.count(0x2C, from), 0U);
    EXPECT_EQ(card.script.card.pin(0x93).usesLeft, 30);
}

namespace {

/// Answers the @p nth control query about the key 46 from now on with
/// @p refusal, in the card's place; the others go to the card.
void refuseTheKeysControlPart(ClaimedSecondSuiteCard& card, std::size_t nth, std::uint16_t refusal = 0x6982)
{
    card.script.answerInstead = [nth, refusal,
                                 seen = std::size_t{0}](const APDUCommand& cmd) mutable -> std::optional<APDUResponse> {
        if (stepOf(cmd) != "DOCP 46" || ++seen != nth)
            return std::nullopt;
        return APDUResponse{{}, static_cast<std::uint8_t>(refusal >> 8), static_cast<std::uint8_t>(refusal)};
    };
}

} // namespace

// The activation of the signature key: the DF of the key, its control part
// (it must still wait for its activation: the PIN is presented only when the
// key reads as waiting), VERIFY of its PIN, the activation, which the driver
// sends between two reads of the control part of its own, and the selection
// of the application. A key that does not read as waiting is not activated and
// its PIN not presented. After the VERIFY every refusal by the card, and a key
// that does not read as active in the end, is an activation that failed.
TEST(OpenscSecondSuiteSteps, AnActivationReadsTheKeyBeforeAndAfter)
{
    {
        ClaimedSecondSuiteCard card("StepsActivationReader", cardWithTheSignaturePinInUse());
        ASSERT_TRUE(card.claimed);
        const KeyId key = card.keyUnder(0x46);
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        const Steps sent = stepAround(card.script.log, from, 2, 5);
        ASSERT_EQ(sent.size(), 7U);
        const std::size_t verify = firstOf(card.script.log, from, 0x20);
        EXPECT_EQ(sent[0], kSelectSignatureDf);
        EXPECT_EQ(stepOf(card.script.log[verify - 1]), "DOCP 46");
        EXPECT_EQ(sent[2], "00200092 06 393735333130");
        EXPECT_EQ(stepOf(card.script.log[verify + 1]), "DOCP 46");
        EXPECT_EQ(sent[4], "80440007 02 0046");
        EXPECT_EQ(stepOf(card.script.log[verify + 3]), "DOCP 46");
        EXPECT_EQ(sent[6], kSelectPkcs15Application);
        EXPECT_EQ(card.script.card.object(0x0DF5, 0x46).lifeCycle, 0x05);
    }
    {
        // The listing reads the key once; the step's own read is the second.
        ClaimedSecondSuiteCard card("StepsActivationNotWaitingReader", cardWithTheSignaturePinInUse());
        ASSERT_TRUE(card.claimed);
        const KeyId key = card.keyUnder(0x46);
        refuseTheKeysControlPart(card, 2);
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
        EXPECT_EQ(result.outcome, PINResultOutcome::KeyActivationFailed);
        EXPECT_EQ(card.count(0x20, from), 0U);
        EXPECT_EQ(card.count(0x44, from), 0U);
    }
    {
        ClaimedSecondSuiteCard card("StepsActivationNotActiveReader", cardWithTheSignaturePinInUse());
        ASSERT_TRUE(card.claimed);
        const KeyId key = card.keyUnder(0x46);
        refuseTheKeysControlPart(card, 4);
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
        EXPECT_EQ(result.outcome, PINResultOutcome::KeyActivationFailed);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_EQ(card.count(0x44, from), 1U);
    }
}

// A refusal after the VERIFY is a failed activation whatever the card's status
// word, also one OpenSC maps to a code its transport reports too (6700, 6F00).
TEST(OpenscSecondSuiteSteps, ARefusedActivationIsAFailedActivation)
{
    for (const std::uint16_t refusal : {0x6982, 0x6985, 0x6A88, 0x6A80, 0x6700, 0x6F00, 0x6D00}) {
        SCOPED_TRACE(std::format("{:04X}", refusal));
        {
            ClaimedSecondSuiteCard card("StepsActivationRefusedReader", cardWithTheSignaturePinInUse());
            ASSERT_TRUE(card.claimed);
            const KeyId key = card.keyUnder(0x46);
            card.script.card.refuseNext(0x44, refusal);
            const std::size_t from = card.script.log.size();
            const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
            EXPECT_EQ(result.outcome, PINResultOutcome::KeyActivationFailed);
            EXPECT_FALSE(result.retriesLeft.has_value());
            EXPECT_FALSE(result.blocked);
            EXPECT_EQ(card.count(0x20, from), 1U);
            EXPECT_EQ(card.count(0x44, from), 1U);
        }
        {
            // The driver's own read before the command: the listing reads the
            // key once and the step once before the VERIFY.
            ClaimedSecondSuiteCard card("StepsActivationReadRefusedReader", cardWithTheSignaturePinInUse());
            ASSERT_TRUE(card.claimed);
            const KeyId key = card.keyUnder(0x46);
            refuseTheKeysControlPart(card, 3, refusal);
            const std::size_t from = card.script.log.size();
            const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
            EXPECT_EQ(result.outcome, PINResultOutcome::KeyActivationFailed);
            EXPECT_EQ(card.count(0x20, from), 1U);
            EXPECT_EQ(card.count(0x44, from), 0U);
        }
    }
}

// A key that is no longer deactivated once its PIN was verified is refused by
// the driver without the command, and one the command left as it was is not
// activated: both are failed activations.
TEST(OpenscSecondSuiteSteps, AKeyThatDoesNotEndActiveIsAFailedActivation)
{
    {
        ClaimedSecondSuiteCard card("StepsActivationOvertakenReader", cardWithTheSignaturePinInUse());
        ASSERT_TRUE(card.claimed);
        const KeyId key = card.keyUnder(0x46);
        card.script.answerInstead = [&card,
                                     verified = false](const APDUCommand& cmd) mutable -> std::optional<APDUResponse> {
            if (verified && cmd.ins == 0xCB)
                card.script.card.object(0x0DF5, 0x46).lifeCycle = ::pkcs15::kSdoLifeCycleTerminated;
            verified = verified || (cmd.ins == 0x20 && !cmd.data.empty());
            return std::nullopt;
        };
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
        EXPECT_EQ(result.outcome, PINResultOutcome::KeyActivationFailed);
        EXPECT_EQ(card.count(0x20, from), 1U);
        EXPECT_EQ(card.count(0x44, from), 0U);
    }
    {
        ClaimedSecondSuiteCard card("StepsActivationWithoutEffectReader", cardWithTheSignaturePinInUse());
        ASSERT_TRUE(card.claimed);
        const KeyId key = card.keyUnder(0x46);
        card.script.answerInstead = [](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (cmd.ins != 0x44)
                return std::nullopt;
            return APDUResponse{{}, 0x90, 0x00};
        };
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
        EXPECT_EQ(result.outcome, PINResultOutcome::KeyActivationFailed);
        EXPECT_EQ(card.count(0x44, from), 1U);
    }
}

// Every command of the driver's activation that gets no answer leaves the
// activation without a verdict, whatever broke the exchange.
TEST(OpenscSecondSuiteSteps, AnActivationWithoutAnAnswerIsNoVerdict)
{
    for (const auto kind : {TransportKind::ProtocolError, TransportKind::CardReset}) {
        for (const std::size_t unanswered : {1U, 2U, 3U}) {
            SCOPED_TRACE(unanswered);
            ClaimedSecondSuiteCard card("StepsActivationBrokenReader", cardWithTheSignaturePinInUse());
            ASSERT_TRUE(card.claimed);
            const KeyId key = card.keyUnder(0x46);
            std::size_t afterVerify = 0;
            LibreSCRS::SmartCard::Internal::connectionOf(*card.session)
                .setDetachedRawResponder([&](std::span<const std::uint8_t> bytes)
                                             -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
                    const APDUCommand cmd = parseShortApdu(bytes);
                    if (afterVerify > 0 && afterVerify++ == unanswered) {
                        card.script.log.push_back(cmd);
                        return std::unexpected(LibreSCRS::SmartCard::TransportError{kind, "scripted failure"});
                    }
                    if (cmd.ins == 0x20 && !cmd.data.empty())
                        afterVerify = 1;
                    return card.script(cmd);
                });
            const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
            EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
            EXPECT_FALSE(result.retriesLeft.has_value());
            EXPECT_GT(afterVerify, unanswered) << "rig: the exchange was not reached";
        }
    }
}

// Neither is a driver that fails without a command: what the card answered
// before it is not the answer to the activation.
TEST(OpenscSecondSuiteSteps, AnActivationThatSendsNothingIsNoVerdict)
{
    BoundAndListed card(cardWithTheSignaturePinInUse());
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const KeyId key = keyUnder(LibreSCRS::OpenSc::readKeysOf(*card.s, card.sources), kSignatureKeyId).id;
    const ReplacedOperations replaced(card.s->card, [](sc_card_operations& ops) {
        ops.card_ctl = [](sc_card_t*, unsigned long, void*) { return SC_ERROR_INTERNAL; };
    });
    const std::size_t from = card.script.log.size();
    EXPECT_EQ(LibreSCRS::OpenSc::activateSigningKeyOnTheCard(*card.s, card.sources, key, kSignaturePinInUse).outcome,
              PINResultOutcome::PluginError);
    EXPECT_EQ(countOfInstruction(card.script.log, from, 0x20), 1U) << "rig: the step did not come to the activation";
    EXPECT_EQ(countOfInstruction(card.script.log, from, 0x44), 0U);
}

// A key whose object carries the identifier 0000 cannot be named in the
// activation: refused before the PIN is presented, so a wrong value spends no
// try.
TEST(OpenscSecondSuiteSteps, AKeyWithoutAnIdentifierIsRefusedBeforeThePin)
{
    auto state = cardWithTheSignaturePinInUse();
    state.key(0x46).unnamed = true;
    ClaimedSecondSuiteCard card("StepsUnnamedKeyReader", state);
    ASSERT_TRUE(card.claimed);
    const KeyId key = card.keyUnder(0x46);
    const std::size_t from = card.script.log.size();
    EXPECT_EQ(card.h.plugin->activateSigningKey(*card.session, key, kNewSignaturePin).outcome,
              PINResultOutcome::Unsupported);
    EXPECT_EQ(card.count(0x20, from), 0U);
    EXPECT_EQ(card.script.card.pin(0x92).retriesLeft, 3);
}

// After the VERIFY was accepted, a refusal of the step is no verdict on the
// value presented: neither a counter in the card's refusal (63C2) nor a
// refusal of the condition (6985) makes it a wrong PIN.
TEST(OpenscSecondSuiteSteps, ARefusedStepAfterAnAcceptedVerifyIsAnError)
{
    {
        ClaimedSecondSuiteCard card("StepsChangeRefusedReader", cardWhoseUserPinChangesFreely());
        ASSERT_TRUE(card.claimed);
        card.script.card.refuseNext(0x24, 0x63C2);
        const std::size_t from = card.script.log.size();
        const PINResult result = card.h.plugin->changePIN(*card.session, LibreSCRS::TestSupport::kScenarioUserPin,
                                                          userPinValue(), kNewUserPin);
        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_EQ(card.count(0x20, from), 1U);
        EXPECT_EQ(card.count(0x24, from), 1U);
    }
    {
        ClaimedSecondSuiteCard card("StepsUnblockRefusedReader", cardWithTheSignaturePinBlocked());
        ASSERT_TRUE(card.claimed);
        card.script.card.refuseNext(0x2C, 0x6985);
        const std::size_t from = card.script.log.size();
        const PINResult result =
            card.h.plugin->unblockPIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                      LibreSCRS::TestSupport::kScenarioUnblockingCode, unblockingCode(), {});
        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_EQ(card.count(0x20, from), 1U);
        EXPECT_EQ(card.count(0x2C, from), 1U);
    }
}

// 63C0 on the VERIFY of a step: refused, and no tries are left.
TEST(OpenscSecondSuiteSteps, NoTriesLeftInTheRefusalIsABlockedPin)
{
    ClaimedSecondSuiteCard card("StepsNoTriesLeftReader", cardWithTheSignaturePinBlocked());
    ASSERT_TRUE(card.claimed);
    card.script.card.refuseNext(0x20, 0x63C0);
    const PINResult result =
        card.h.plugin->unblockPIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                  LibreSCRS::TestSupport::kScenarioUnblockingCode, unblockingCode(), {});
    EXPECT_EQ(result.outcome, PINResultOutcome::Blocked);
    EXPECT_TRUE(result.blocked);
    EXPECT_EQ(result.retriesLeft, 0);
}

// A card reset on the step is no verdict either: the change and the
// activation end in an error, neither a wrong PIN nor a failed activation.
TEST(OpenscSecondSuiteSteps, AResetOnTheStepIsNoVerdict)
{
    {
        ClaimedSecondSuiteCard card("StepsChangeResetReader", cardWhoseUserPinChangesFreely());
        ASSERT_TRUE(card.claimed);
        card.resetOn(0x24);
        const PINResult result = card.h.plugin->changePIN(*card.session, LibreSCRS::TestSupport::kScenarioUserPin,
                                                          userPinValue(), kNewUserPin);
        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(result.retriesLeft.has_value());
        EXPECT_FALSE(card.resetAt.has_value()) << "rig: the step was not sent";
    }
    {
        ClaimedSecondSuiteCard card("StepsActivationResetReader", cardWithTheSignaturePinInUse());
        ASSERT_TRUE(card.claimed);
        const KeyId key = card.keyUnder(0x46);
        card.resetOn(0x44);
        const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_FALSE(card.resetAt.has_value()) << "rig: the activation was not sent";
    }
}

// The step the card accepted is done: a failure of the selection that clears
// what the VERIFY granted, after it, changes nothing of the outcome.
TEST(OpenscSecondSuiteSteps, AFailedClearingAfterADoneStepIsStillDone)
{
    {
        ClaimedSecondSuiteCard card("StepsChangeClearReader", cardWhoseUserPinChangesFreely());
        ASSERT_TRUE(card.claimed);
        card.script.card.dropAfter(0x24);
        const PINResult result = card.h.plugin->changePIN(*card.session, LibreSCRS::TestSupport::kScenarioUserPin,
                                                          userPinValue(), kNewUserPin);
        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        EXPECT_EQ(card.script.card.pin(0x86).value, bytesOf(kNewUserPin.view()));
    }
    {
        ClaimedSecondSuiteCard card("StepsUnblockClearReader", cardWithTheSignaturePinBlocked());
        ASSERT_TRUE(card.claimed);
        card.script.card.dropAfter(0x2C);
        const PINResult result =
            card.h.plugin->unblockPIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                      LibreSCRS::TestSupport::kScenarioUnblockingCode, unblockingCode(), {});
        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        EXPECT_EQ(card.script.card.pin(0x92).retriesLeft, 3);
    }
    {
        ClaimedSecondSuiteCard card("StepsActivationClearReader", cardWithTheSignaturePinInUse());
        ASSERT_TRUE(card.claimed);
        const KeyId key = card.keyUnder(0x46);
        // The selection after the activation never reaches the card: the
        // connection fails it. The read of the key before it is the step's last.
        card.script.answerInstead = [seenActivation =
                                         false](const APDUCommand& cmd) mutable -> std::optional<APDUResponse> {
            if (cmd.ins == 0x44)
                seenActivation = true;
            if (seenActivation && cmd.ins == 0xA4 && cmd.p1 == 0x04)
                throw std::runtime_error("the connection failed");
            return std::nullopt;
        };
        const PINResult result = card.h.plugin->activateSigningKey(*card.session, key, kSignaturePinInUse);
        EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
        EXPECT_EQ(card.script.card.object(0x0DF5, 0x46).lifeCycle, 0x05);
    }
}

// Every step the plugin offers on this row is one it runs: on the measured
// card, on the card with its signature PIN in use and on the one with that
// PIN blocked, each offer of a listing is taken, and none answers that it
// has no such step -- but one, which the pkcs15 plugin has as well: a key is
// offered for its activation whenever the card activates it for its PIN in
// normal mode, and the step runs only while that PIN is operational. While
// the PIN is in transport mode, or blocked, the step is Unsupported. When
// that is no longer so, this list changes.
TEST(OpenscSecondSuiteSteps, EveryOfferHasItsStep)
{
    struct Offered
    {
        const char* name;
        LibreSCRS::TestSupport::ScriptedSdoCard state;
        LibreSCRS::Secure::String signaturePin;
    };
    const std::vector<Offered> cards{
        {"measured", secondSuiteCardWithCertificates(), transportValue()},
        {"signature PIN in use", cardWithTheSignaturePinInUse(), kSignaturePinInUse},
        {"signature PIN blocked", cardWithTheSignaturePinBlocked(), transportValue()},
    };
    std::size_t offers = 0;
    std::size_t offersWithoutAStep = 0;
    for (const auto& offered : cards) {
        SCOPED_TRACE(offered.name);
        const auto valueOf = [&offered](const PinId& id) -> const LibreSCRS::Secure::String& {
            if (id == LibreSCRS::TestSupport::kScenarioUserPin)
                return userPinValue();
            if (id == LibreSCRS::TestSupport::kScenarioUnblockingCode)
                return unblockingCode();
            return offered.signaturePin;
        };
        std::vector<PinStatusEntry> pins;
        {
            ClaimedSecondSuiteCard card("OffersListingReader", offered.state);
            ASSERT_TRUE(card.claimed);
            pins = card.h.plugin->getPINList(*card.session);
        }
        for (const auto& pin : pins) {
            SCOPED_TRACE(pin.label);
            if (pin.canChange) {
                ++offers;
                ClaimedSecondSuiteCard card("OffersChangeReader", offered.state);
                ASSERT_TRUE(card.claimed);
                EXPECT_NE(card.h.plugin->changePIN(*card.session, pin.id, valueOf(pin.id), kNewSignaturePin).outcome,
                          PINResultOutcome::Unsupported);
            }
            if (pin.activatable) {
                ++offers;
                ClaimedSecondSuiteCard card("OffersTransportReader", offered.state);
                ASSERT_TRUE(card.claimed);
                EXPECT_NE(card.h.plugin->activateTransportPin(*card.session, pin.id, valueOf(pin.id), kNewSignaturePin)
                              .outcome,
                          PINResultOutcome::Unsupported);
            }
            if (pin.unblockable && pin.unblockedBy) {
                ++offers;
                ClaimedSecondSuiteCard card("OffersUnblockReader", offered.state);
                ASSERT_TRUE(card.claimed);
                const bool setsNoValue = pin.unblockStyle == LibreSCRS::Plugin::UnblockStyle::ResetOnly;
                EXPECT_NE(card.h.plugin
                              ->unblockPIN(*card.session, pin.id, *pin.unblockedBy, valueOf(*pin.unblockedBy),
                                           setsNoValue ? LibreSCRS::Secure::String{} : kNewSignaturePin)
                              .outcome,
                          PINResultOutcome::Unsupported);
            }
        }
        ClaimedSecondSuiteCard card("OffersKeysReader", offered.state);
        ASSERT_TRUE(card.claimed);
        for (const auto& key : card.h.plugin->readKeys(*card.session)) {
            if (!key.activatable || !key.pin)
                continue;
            const auto pin = std::ranges::find(pins, *key.pin, &PinStatusEntry::id);
            const bool pinOperational = pin != pins.end() && pin->state == LibreSCRS::Plugin::PinState::Operational;
            ++(pinOperational ? offers : offersWithoutAStep);
            ClaimedSecondSuiteCard step("OffersActivationReader", offered.state);
            ASSERT_TRUE(step.claimed);
            const auto outcome =
                step.h.plugin->activateSigningKey(*step.session, step.keyUnder(key.cardId.at(0)), valueOf(*key.pin))
                    .outcome;
            if (pinOperational)
                EXPECT_NE(outcome, PINResultOutcome::Unsupported);
            else
                EXPECT_EQ(outcome, PINResultOutcome::Unsupported);
        }
    }
    EXPECT_GT(offers, 0U) << "rig: no listing offered any step";
    EXPECT_GT(offersWithoutAStep, 0U)
        << "no key is offered while its PIN is not operational any more: update this list";
}

// The change needs the PIN's own object read whole. A usage part the card
// does not give is no ground for a command: the change is an error of the
// plugin, and nothing of it is sent.
TEST(OpenscSecondSuiteSteps, AChangeWithoutThePinsWholeObjectSendsNothing)
{
    ClaimedSecondSuiteCard card("StepsNoUsageReader", cardWhoseUserPinChangesFreely());
    ASSERT_TRUE(card.claimed);
    card.script.answerInstead = [](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (stepOf(cmd) != "DOUP 06")
            return std::nullopt;
        return APDUResponse{{}, 0x6A, 0x88};
    };
    const std::size_t from = card.script.log.size();
    const PINResult result =
        card.h.plugin->changePIN(*card.session, LibreSCRS::TestSupport::kScenarioUserPin, userPinValue(), kNewUserPin);
    EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
    EXPECT_FALSE(result.retriesLeft.has_value());
    EXPECT_EQ(card.count(0x20, from), 0U);
    EXPECT_EQ(card.count(0x24, from), 0U);
}

// A step ends by the driver's logout, which selects the application again and
// so clears what a VERIFY granted -- on the contact interface. Under a secure
// channel that selection clears nothing, and it is not sent.
TEST(OpenscSecondSuiteSteps, TheClearingIsForTheContactInterfaceAlone)
{
    const auto afterTheVerify = [](const std::vector<APDUCommand>& log) {
        const auto sent = sentFrom(log, firstOf(log, 0, 0x20));
        return std::ranges::count(sent, kSelectPkcs15Application);
    };
    ClaimedSecondSuiteCard contact("ClearingReader", cardWhoseUserPinChangesFreely());
    ASSERT_TRUE(contact.claimed);
    ClaimedUnderSecureMessaging channel("ClearingSmReader", OpenscScriptedSdoCard{cardWhoseUserPinChangesFreely()});
    ASSERT_TRUE(channel.claim());
    const auto change = [](LibreSCRS::Plugin::CardPlugin& plugin, CardSession& session) {
        return plugin.changePIN(session, LibreSCRS::TestSupport::kScenarioUserPin, userPinValue(), kNewUserPin).outcome;
    };
    EXPECT_EQ(change(*contact.h.plugin, *contact.session), PINResultOutcome::Ok);
    EXPECT_EQ(change(*channel.h.plugin, *channel.live.session), PINResultOutcome::Ok);
    EXPECT_EQ(afterTheVerify(contact.script.log), 1);
    EXPECT_EQ(afterTheVerify(channel.script.log), 0);
    EXPECT_TRUE(contact.script.card.acquired.empty()) << "the contact interface keeps a grant";
}

namespace {

/// The reader of @p card with an entry on its keypad that counts its calls
/// and takes nothing, for as long as this lives.
struct CountedKeypad
{
    explicit CountedKeypad(sc_card_t* card) : reader(card->reader), original(reader->ops), counted(*reader->ops)
    {
        calls = 0;
        counted.perform_verify = [](sc_reader_t*, sc_pin_cmd_data*) {
            ++calls;
            return SC_ERROR_KEYPAD_CANCELLED;
        };
        reader->ops = &counted;
    }
    ~CountedKeypad()
    {
        reader->ops = original;
    }
    CountedKeypad(const CountedKeypad&) = delete;
    CountedKeypad& operator=(const CountedKeypad&) = delete;

    static inline int calls = 0;
    sc_reader_t* reader;
    const sc_reader_operations* original;
    sc_reader_operations counted;
};

/// VERIFY of the user PIN on the reader's keypad.
int verifyOnTheKeypad(sc_card_t* card)
{
    sc_pin_cmd_data data{};
    data.cmd = SC_PIN_CMD_VERIFY;
    data.flags = SC_PIN_CMD_USE_PINPAD;
    data.pin_type = SC_AC_CHV;
    data.pin_reference = 0x86;
    return sc_pin_cmd(card, &data);
}

} // namespace

// The keypad of the reader is not asked for a PIN while OpenSC's own secure
// messaging is on: what it sends goes around the channel. The entry is refused
// before the reader is asked, and nothing goes to the card. Without secure
// messaging the reader's keypad is asked.
TEST(OpenscSecondSuiteSteps, TheKeypadIsNotAskedUnderSecureMessaging)
{
    {
        BoundSecondSuiteCard card;
        ASSERT_EQ(card.bindRc, SC_SUCCESS);
        CountedKeypad keypad(card.s->card);
        LibreSCRS::TestSupport::setSecureMessaging(card.s->card, true);
        const std::size_t from = card.script.log.size();
        EXPECT_EQ(verifyOnTheKeypad(card.s->card), SC_ERROR_NOT_SUPPORTED);
        EXPECT_EQ(CountedKeypad::calls, 0);
        EXPECT_EQ(card.script.log.size(), from);
        LibreSCRS::TestSupport::setSecureMessaging(card.s->card, false);
    }
    {
        BoundSecondSuiteCard card;
        ASSERT_EQ(card.bindRc, SC_SUCCESS);
        CountedKeypad keypad(card.s->card);
        (void)verifyOnTheKeypad(card.s->card);
        EXPECT_EQ(CountedKeypad::calls, 1);
    }
}

// The change of the transport PIN through its seam leaves the PIN's directory
// object as it was: the counter the card answered goes to the result, never
// into the object OpenSC parsed.
TEST(OpenscSecondSuiteSteps, AChangeLeavesTheDirectoryObjectAsItWas)
{
    BoundAndListed card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    sc_pkcs15_object_t* signaturePin = nullptr;
    for (auto* object : card.objectsOfType(SC_PKCS15_TYPE_AUTH_PIN)) {
        if (LibreSCRS::OpenSc::pinIdOf(*card.s->p15card, *object) == LibreSCRS::TestSupport::kScenarioSignaturePin)
            signaturePin = object;
    }
    ASSERT_NE(signaturePin, nullptr);
    const auto* info = static_cast<const sc_pkcs15_auth_info_t*>(signaturePin->data);
    const int triesBefore = info->tries_left;
    const int maxTriesBefore = info->max_tries;

    const PINResult result = LibreSCRS::OpenSc::changePinOnTheCard(
        *card.s, card.sources, LibreSCRS::TestSupport::kScenarioSignaturePin, transportValue(), kNewSignaturePin);
    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    EXPECT_EQ(result.retriesLeft, 3);
    EXPECT_EQ(info->tries_left, triesBefore);
    EXPECT_EQ(info->max_tries, maxTriesBefore);
    EXPECT_EQ(card.script.card.pin(0x92).value, bytesOf(kNewSignaturePin.view()));
}

// A PIN whose DF has no form below the root -- here one named by the AID of
// another application -- is not asked about, nothing is sent for it, and the
// PINs after it are still read.
TEST(OpenscSecondSuiteSteps, APinWithoutADfOfThisCardIsSkippedAndTheOthersAreRead)
{
    BoundAndListed card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    bool renamed = false;
    for (auto* object : card.objectsOfType(SC_PKCS15_TYPE_AUTH_PIN)) {
        auto* info = static_cast<sc_pkcs15_auth_info_t*>(object->data);
        if (info->attrs.pin.reference != 0x92)
            continue;
        info->path = sc_path_t{};
        const std::uint8_t otherApplication[] = {0xA0, 0x00, 0x00, 0x00, 0x01};
        info->path.aid.len = sizeof otherApplication;
        std::copy(std::begin(otherApplication), std::end(otherApplication), info->path.aid.value);
        renamed = true;
    }
    ASSERT_TRUE(renamed) << "rig: the signature PIN is in the directory";

    const std::size_t from = card.script.log.size();
    (void)LibreSCRS::OpenSc::pinListOf(*card.s, card.sources);
    // As in EachListingAsksEachObjectAndEachNumberOnce without the signature
    // PIN's reads: its parts (0DF5, 12), the read of its key in transport
    // mode (46) and the number of its unblock condition (29).
    EXPECT_EQ(stepsFrom(card.script.log, from), (Steps{"SELECT MF", "DOCP 06", "DOUP 06", "DOCP 13", "DOUP 13"}));
    EXPECT_TRUE(card.script.unexpected.empty()) << card.firstUnexpected();
}

// The same for a key: one whose DF has no form below the root -- here a key
// without a path, so of the application's DF, on a card whose application is
// known by its AID alone -- is skipped with nothing sent, and the key after
// it is read.
TEST(OpenscSecondSuiteSteps, AKeyWithoutADfOfThisCardIsSkippedAndTheOthersAreRead)
{
    BoundAndListed card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    ASSERT_NE(card.s->p15card->file_app, nullptr);
    sc_pkcs15_object_t* signatureKey = nullptr;
    for (auto* object : card.objectsOfType(SC_PKCS15_TYPE_PRKEY)) {
        if (static_cast<const sc_pkcs15_prkey_info_t*>(object->data)->key_reference == 0x46)
            signatureKey = object;
    }
    ASSERT_NE(signatureKey, nullptr) << "rig: the signature key is in the directory";
    auto* info = static_cast<sc_pkcs15_prkey_info_t*>(signatureKey->data);
    const sc_path_t keyPath = info->path;
    const sc_path_t applicationPath = card.s->p15card->file_app->path;
    info->path = sc_path_t{};
    auto& application = card.s->p15card->file_app->path;
    application.aid.len = card.script.card.applicationAid.size();
    std::copy(card.script.card.applicationAid.begin(), card.script.card.applicationAid.end(), application.aid.value);
    application.len = 0;

    const std::size_t from = card.script.log.size();
    (void)LibreSCRS::OpenSc::readKeysOf(*card.s, card.sources);
    const auto steps = stepsFrom(card.script.log, from);
    info->path = keyPath;
    card.s->p15card->file_app->path = applicationPath;
    // The signature key, and its PIN (12) and activation condition (22)
    // after it, are not asked about; the key after it is.
    EXPECT_EQ(steps, (Steps{"SELECT 5015", "DOCP 47"}));
    EXPECT_TRUE(card.script.unexpected.empty()) << card.firstUnexpected();
}

namespace {

/// The card of cardWithAPaddedSignaturePin with its signature PIN in the
/// application's DF, bound with an application that names its AID. OpenSC
/// gives a local PIN without a path in its record that AID alone as its path
/// (pkcs15-pin.c). The driver of the second suite has the application found by
/// its default path, not through EF.DIR, so no application record comes from
/// the bind: the record and the path are written here as OpenSC writes them
/// for a card it finds through EF.DIR. OpenSC frees the record with the card.
struct BoundWithAnApplicationAid : BoundSecondSuiteCard
{
    BoundWithAnApplicationAid() : BoundSecondSuiteCard(cardWithAPaddedSignaturePin(0xFF, true), false)
    {
        bind();
        if (bindRc != SC_SUCCESS || s->p15card == nullptr || s->p15card->app != nullptr)
            return;
        s->p15card->app = static_cast<sc_app_info_t*>(std::calloc(1, sizeof(sc_app_info_t)));
        if (s->p15card->app == nullptr)
            return;
        sources = LibreSCRS::OpenSc::keyTableSourcesOf(s->p15card);
        // Listed first: the certificates are read by their paths before the application names an AID.
        (void)LibreSCRS::OpenSc::keyTableOf(*s, sources);
        auto& aid = s->p15card->app->ddo.aid;
        const auto& applicationAid = script.card.applicationAid;
        aid.len = applicationAid.size();
        std::copy(applicationAid.begin(), applicationAid.end(), aid.value);
        for (auto* object : objectsOfType(SC_PKCS15_TYPE_AUTH_PIN)) {
            auto* info = static_cast<sc_pkcs15_auth_info_t*>(object->data);
            if (info->attrs.pin.reference != 0x92)
                continue;
            signaturePin = object;
            info->path = sc_path_t{};
            info->path.aid = aid;
        }
    }

    LibreSCRS::OpenSc::KeyTableSources sources;
    sc_pkcs15_object_t* signaturePin = nullptr;
};

} // namespace

// A PIN known by the application's AID alone is read in the application's DF,
// and its object is placed there: the DF its conditions are asked in.
TEST(OpenscSecondSuiteSteps, APinKnownByTheApplicationAidIsPlacedInTheApplicationDf)
{
    BoundWithAnApplicationAid card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    ASSERT_NE(card.signaturePin, nullptr);
    const auto* info = static_cast<const sc_pkcs15_auth_info_t*>(card.signaturePin->data);
    ASSERT_EQ(info->path.len, 0U) << "rig: OpenSC must give the PIN the AID alone";
    ASSERT_GT(info->path.aid.len, 0U) << "rig: OpenSC must give the PIN the AID alone";

    const PinId id{0x92, LibreSCRS::Plugin::PinScope::Application, {}};
    LibreSCRS::Plugin::Internal::PinCardFacts facts;
    ::pkcs15::SdoObject object;
    ASSERT_EQ(card.sources.readPinState(card.s->p15card, card.signaturePin, id, &facts, &object, nullptr), SC_SUCCESS);
    EXPECT_EQ(object.df, (std::vector<std::uint8_t>{0x50, 0x15}));
}

// The record of such a PIN that asks for padding is found by that DF, and the
// change runs with the value filled as the record says.
TEST(OpenscSecondSuiteSteps, APaddedPinKnownByTheApplicationAidFindsItsRecord)
{
    BoundWithAnApplicationAid card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    ASSERT_NE(card.signaturePin, nullptr);
    const auto* info = static_cast<const sc_pkcs15_auth_info_t*>(card.signaturePin->data);
    ASSERT_EQ(info->path.len, 0U) << "rig: OpenSC must give the PIN the AID alone";
    ASSERT_NE(info->attrs.pin.flags & SC_PKCS15_PIN_FLAG_NEEDS_PADDING, 0U) << "rig: the record asks for padding";

    const PINResult result = LibreSCRS::OpenSc::changePinOnTheCard(
        *card.s, card.sources, PinId{0x92, LibreSCRS::Plugin::PinScope::Application, {}}, transportValue(),
        kNewSignaturePin);
    EXPECT_EQ(result.outcome, PINResultOutcome::Ok);
    auto filled = bytesOf(kNewSignaturePin.view());
    filled.resize(8, 0xFF);
    EXPECT_EQ(card.script.card.pin(0x92).value, filled);
    EXPECT_TRUE(card.script.unexpected.empty()) << card.firstUnexpected();
}

namespace {

/// The driver of @p card under another name, for as long as it lives: the
/// plugin tells its rows apart by that name alone.
class RenamedDriver
{
public:
    RenamedDriver(sc_card_t* card, const char* name) : card(card), original(card->driver), renamed(*card->driver)
    {
        renamed.short_name = name;
        card->driver = &renamed;
    }
    ~RenamedDriver()
    {
        card->driver = original;
    }
    RenamedDriver(const RenamedDriver&) = delete;
    RenamedDriver& operator=(const RenamedDriver&) = delete;

private:
    sc_card_t* card;
    sc_card_driver* original;
    sc_card_driver renamed;
};

} // namespace

// The one row that offers a step it does not run: the PIV row publishes the
// unblock of a PIN its unblocking PIN protects, and has no unblock entry.
// When that is no longer so, this list changes; nothing here fails by
// itself. On that row the steps of the row that reads state are not run
// either: every entry is Unsupported with nothing sent, and no key is
// published as waiting for its activation.
TEST(OpenscSecondSuiteSteps, OnThePivRowTheUnblockIsTheOneOfferWithoutAStep)
{
    BoundAndListed card(cardWithTheSignaturePinBlocked());
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    RenamedDriver piv(card.s->card, "PIV-II");

    const auto pins = LibreSCRS::OpenSc::pinListOf(*card.s, card.sources);
    const PinStatusEntry* offered = nullptr;
    for (const auto& pin : pins) {
        if (pin.unblockable && pin.unblockedBy)
            offered = &pin;
    }
    ASSERT_NE(offered, nullptr) << "the PIV row no longer offers an unblock: update this list";
    EXPECT_EQ(offered->recovery, LibreSCRS::Plugin::PinRecovery::HolderViaPuk);

    const std::size_t from = card.script.log.size();
    EXPECT_EQ(LibreSCRS::OpenSc::unblockPinOnTheCard(*card.s, card.sources, offered->id, *offered->unblockedBy,
                                                     unblockingCode(), {})
                  .outcome,
              PINResultOutcome::Unsupported);
    EXPECT_EQ(LibreSCRS::OpenSc::activateTransportPinOnTheCard(*card.s, card.sources,
                                                               LibreSCRS::TestSupport::kScenarioSignaturePin,
                                                               transportValue(), kNewSignaturePin)
                  .outcome,
              PINResultOutcome::Unsupported);
    EXPECT_EQ(card.script.log.size(), from) << "a command was sent for a step this row does not run";

    for (const auto& key : LibreSCRS::OpenSc::readKeysOf(*card.s, card.sources)) {
        EXPECT_FALSE(key.activationPending);
        EXPECT_FALSE(key.activatable);
    }
}

// An empty value is refused before any command of a step, as the plugin
// interface says for every entry that takes one: a value is presented, never
// a request to enter it on the reader. An empty new value of an unblock is
// the unblock that sets none, not an empty value.
TEST(OpenscSecondSuiteSteps, AnEmptyValueIsRefusedBeforeAnyCommand)
{
    const LibreSCRS::Secure::String empty;
    BoundAndListed card;
    ASSERT_EQ(card.bindRc, SC_SUCCESS);
    const auto refusedWithNothingSent = [&card](const PINResult& result) {
        EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
        EXPECT_FALSE(result.retriesLeft.has_value());
    };
    const std::size_t from = card.script.log.size();
    refusedWithNothingSent(LibreSCRS::OpenSc::changePinOnTheCard(
        *card.s, card.sources, LibreSCRS::TestSupport::kScenarioUserPin, empty, kNewUserPin));
    refusedWithNothingSent(LibreSCRS::OpenSc::changePinOnTheCard(
        *card.s, card.sources, LibreSCRS::TestSupport::kScenarioUserPin, userPinValue(), empty));
    refusedWithNothingSent(LibreSCRS::OpenSc::activateTransportPinOnTheCard(
        *card.s, card.sources, LibreSCRS::TestSupport::kScenarioSignaturePin, empty, kNewSignaturePin));
    refusedWithNothingSent(
        LibreSCRS::OpenSc::unblockPinOnTheCard(*card.s, card.sources, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                               LibreSCRS::TestSupport::kScenarioUnblockingCode, empty, {}));
    for (const auto& key : card.s->keyTable->keys)
        refusedWithNothingSent(LibreSCRS::OpenSc::activateSigningKeyOnTheCard(*card.s, card.sources, key.id, empty));
    EXPECT_EQ(card.script.log.size(), from);
}

namespace {

/// Whether the result is the refusal of a value the card cannot take, with
/// no PIN command sent since @p from: no VERIFY, no change, no unblock and no
/// activation.
void expectRefusedWithoutAPinCommand(const ClaimedSecondSuiteCard& card, std::size_t from, const PINResult& result)
{
    EXPECT_EQ(result.outcome, PINResultOutcome::InvalidPin);
    EXPECT_FALSE(result.retriesLeft.has_value());
    for (const std::uint8_t ins : {std::uint8_t{0x20}, std::uint8_t{0x24}, std::uint8_t{0x2C}, std::uint8_t{0x44}})
        EXPECT_EQ(card.count(ins, from), 0U) << "a PIN command was sent: " << int{ins};
}

} // namespace

// A value longer than the card takes is refused before any PIN command, as
// the plugin interface says: the new value of a change or of leaving
// transport mode, longer than the card's own longest; the current value of
// an operational PIN, likewise; the transport value or the unblocking code,
// longer than the directory stores.
TEST(OpenscSecondSuiteSteps, AValueTooLongIsRefusedBeforeAnyPinCommand)
{
    const LibreSCRS::Secure::String sevenDigits{"1357913"};
    const LibreSCRS::Secure::String elevenDigits{"86420975319"};
    {
        ClaimedSecondSuiteCard card("LengthsLongChangeReader");
        ASSERT_TRUE(card.claimed);
        const std::size_t from = card.script.log.size();
        expectRefusedWithoutAPinCommand(card, from,
                                        card.h.plugin->changePIN(*card.session,
                                                                 LibreSCRS::TestSupport::kScenarioUserPin,
                                                                 userPinValue(), sevenDigits));
        expectRefusedWithoutAPinCommand(card, from,
                                        card.h.plugin->changePIN(*card.session,
                                                                 LibreSCRS::TestSupport::kScenarioUserPin, sevenDigits,
                                                                 kNewSignaturePin));
    }
    {
        ClaimedSecondSuiteCard card("LengthsLongTransportReader");
        ASSERT_TRUE(card.claimed);
        const std::size_t from = card.script.log.size();
        expectRefusedWithoutAPinCommand(
            card, from,
            card.h.plugin->activateTransportPin(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                                transportValue(), sevenDigits));
        expectRefusedWithoutAPinCommand(
            card, from,
            card.h.plugin->activateTransportPin(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                                sevenDigits, kNewSignaturePin));
    }
    {
        ClaimedSecondSuiteCard card("LengthsLongUnblockReader", cardWithTheSignaturePinBlocked());
        ASSERT_TRUE(card.claimed);
        const std::size_t from = card.script.log.size();
        expectRefusedWithoutAPinCommand(
            card, from,
            card.h.plugin->unblockPIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                      LibreSCRS::TestSupport::kScenarioUnblockingCode, elevenDigits, {}));
    }
}

// A new value shorter than the card's own shortest is refused before the
// VERIFY of the current one: the card would accept the VERIFY and then
// refuse the change. A transport value shorter than that is the issuer's,
// and is presented.
TEST(OpenscSecondSuiteSteps, ANewValueTooShortSendsNoVerify)
{
    const LibreSCRS::Secure::String fiveDigits{"13579"};
    {
        ClaimedSecondSuiteCard card("LengthsShortChangeReader");
        ASSERT_TRUE(card.claimed);
        const std::size_t from = card.script.log.size();
        expectRefusedWithoutAPinCommand(card, from,
                                        card.h.plugin->changePIN(*card.session,
                                                                 LibreSCRS::TestSupport::kScenarioUserPin,
                                                                 userPinValue(), fiveDigits));
        EXPECT_EQ(card.script.card.pin(0x86).value, bytesOf(userPinValue().view()));
    }
    {
        ClaimedSecondSuiteCard card("LengthsShortTransportReader");
        ASSERT_TRUE(card.claimed);
        const std::size_t from = card.script.log.size();
        expectRefusedWithoutAPinCommand(
            card, from,
            card.h.plugin->activateTransportPin(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                                transportValue(), fiveDigits));
        EXPECT_EQ(card.script.card.pin(0x92).retriesLeft, 3);
    }
}

// A value for the activation shorter than the card's own shortest for the
// key's PIN is refused before any command of the step: the card would count
// its VERIFY as a wrong PIN.
TEST(OpenscSecondSuiteSteps, ASigningValueTooShortIsRefusedBeforeAnyCommand)
{
    ClaimedSecondSuiteCard card("LengthsShortActivationReader", cardWithTheSignaturePinInUse());
    ASSERT_TRUE(card.claimed);
    const KeyId key = card.keyUnder(0x46);
    const std::size_t from = card.script.log.size();
    expectRefusedWithoutAPinCommand(
        card, from, card.h.plugin->activateSigningKey(*card.session, key, LibreSCRS::Secure::String{"97531"}));
    EXPECT_EQ(card.script.card.pin(0x92).retriesLeft, 3);
    EXPECT_EQ(card.script.card.object(0x0DF5, 0x46).lifeCycle, 0x04);
}

// An unblock that sets a new value holds it to the lengths the card gives
// for the PIN, before the VERIFY of the unblocking code: too long and too
// short are both refused, and the card's counters are left as they were.
TEST(OpenscSecondSuiteSteps, ANewValueOfAnUnblockOutsideTheLengthsSendsNoVerify)
{
    for (const std::string_view value : {std::string_view{"1357913"}, std::string_view{"13579"}}) {
        SCOPED_TRACE(std::string{value.size() > 6 ? "too long" : "too short"});
        // The signature PIN blocked, and its change granted to the unblocking
        // code as its unblock is: the unblock sets a new value.
        auto state = cardWithTheSignaturePinBlocked();
        state.pin(0x92).acl[1] = 0x29;
        ClaimedSecondSuiteCard card("LengthsUnblockNewValueReader", std::move(state));
        ASSERT_TRUE(card.claimed);
        const auto pins = card.h.plugin->getPINList(*card.session);
        const auto signature =
            std::ranges::find(pins, LibreSCRS::TestSupport::kScenarioSignaturePin, &PinStatusEntry::id);
        ASSERT_NE(signature, pins.end());
        ASSERT_TRUE(signature->unblockable) << "rig: the signature PIN cannot be unblocked";
        ASSERT_EQ(signature->unblockStyle, LibreSCRS::Plugin::UnblockStyle::UnblockAndChange)
            << "rig: the unblock of the signature PIN sets no new value";
        const std::size_t from = card.script.log.size();
        expectRefusedWithoutAPinCommand(
            card, from,
            card.h.plugin->unblockPIN(*card.session, LibreSCRS::TestSupport::kScenarioSignaturePin,
                                      LibreSCRS::TestSupport::kScenarioUnblockingCode, unblockingCode(),
                                      LibreSCRS::Secure::String{std::string{value}}));
        EXPECT_EQ(card.script.card.pin(0x92).retriesLeft, 0);
        EXPECT_EQ(card.script.card.pin(0x93).usesLeft, 30);
    }
}

// A value for the activation longer than the card's own longest for the
// key's PIN is refused before any command of the step.
TEST(OpenscSecondSuiteSteps, ASigningValueTooLongIsRefusedBeforeAnyCommand)
{
    ClaimedSecondSuiteCard card("LengthsLongActivationReader", cardWithTheSignaturePinInUse());
    ASSERT_TRUE(card.claimed);
    const KeyId key = card.keyUnder(0x46);
    const std::size_t from = card.script.log.size();
    expectRefusedWithoutAPinCommand(
        card, from, card.h.plugin->activateSigningKey(*card.session, key, LibreSCRS::Secure::String{"9753108"}));
    EXPECT_EQ(card.script.card.pin(0x92).retriesLeft, 3);
    EXPECT_EQ(card.script.card.object(0x0DF5, 0x46).lifeCycle, 0x04);
}

// ── the probe's selection and the driver's ──────────────────────────────────
//
// The probe selects the PKCS#15 application; the driver of the second suite
// starts by selecting it again, the same bytes. Both through the probe's
// connection, every command recorded as it reached the connection together
// with whether a transaction was held for it.

namespace {

/// The selection of the PKCS#15 application, without control parameters, as
/// the probe and the driver send it.
const std::vector<std::uint8_t>& applicationSelection()
{
    static const std::vector<std::uint8_t> bytes{0x00, 0xA4, 0x04, 0x0C, 0x0C, 0xA0, 0x00, 0x00, 0x00,
                                                 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35};
    return bytes;
}

/// The scripted card of the second suite offered to the probe.
struct ProbedSecondSuiteCard
{
    struct Sent
    {
        std::vector<std::uint8_t> bytes;
        bool held = false;
    };

    ProbedSecondSuiteCard()
        : session(LibreSCRS::SmartCard::Testing::makeDetachedCardSession("ProbeGatesReader")),
          conn(LibreSCRS::SmartCard::Internal::connectionOf(*session))
    {
        conn.setDetachedAtr(OpenscScriptedSdoCard::atr());
        conn.setDetachedRawResponder([this](std::span<const std::uint8_t> bytes)
                                         -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
            sent.push_back({std::vector<std::uint8_t>(bytes.begin(), bytes.end()), conn.isTransactionHeld()});
            if (onCommand)
                onCommand();
            if (firstSelectionAnswer && !firstSelectionAnswered && sent.back().bytes == applicationSelection()) {
                firstSelectionAnswered = true;
                return *firstSelectionAnswer;
            }
            return script(parseShortApdu(bytes));
        });
        conn.setDetachedTransactionReleaseObserver([this] { releasedAfter.push_back(sent.size()); });
    }

    [[nodiscard]] bool claim()
    {
        return h.plugin->canHandleConnection(OpenscScriptedSdoCard::atr(), *session);
    }

    /// How many selections of the application reached the connection.
    [[nodiscard]] std::size_t applicationSelectionsSent() const
    {
        return static_cast<std::size_t>(
            std::ranges::count(sent, applicationSelection(), [](const Sent& one) { return one.bytes; }));
    }

    PluginHandle h;
    std::shared_ptr<CardSession> session;
    PCSCConnection& conn;
    OpenscScriptedSdoCard script;
    std::vector<Sent> sent;
    /// For each release of a transaction, how many commands had been sent.
    std::vector<std::size_t> releasedAfter;
    /// The answer to the first selection of the application in place of the card's.
    std::optional<APDUResponse> firstSelectionAnswer;
    bool firstSelectionAnswered = false;
    /// Run for every command before it is answered.
    std::function<void()> onCommand;
};

} // namespace

// The driver's selection right after the probe's, the same bytes, with
// nothing in between and the card held: the card is asked once.
TEST(OpenscProbeGates, AdjacentIdenticalSelectOfTheProbeIsNotSentTwice)
{
    ProbedSecondSuiteCard card;
    ASSERT_TRUE(card.claim());
    ASSERT_FALSE(card.sent.empty());
    EXPECT_EQ(card.sent.front().bytes, applicationSelection()) << "rig: the probe starts with the selection";
    EXPECT_EQ(card.applicationSelectionsSent(), 1U);
    EXPECT_TRUE(card.script.unexpected.empty())
        << "first command without a rewriting: " << OpenscScriptedSdoCard::hex(card.script.unexpected.front());
}

// Only an answer of 9000 with no data says what the driver's selection
// would be told. Any other answer to the probe's and the driver's goes to
// the card as it does without the probe.
TEST(OpenscProbeGates, SelectAnsweredWithDataOrErrorIsSentAgain)
{
    for (const APDUResponse& answer : {sw(0x90, 0x00, {0x6F, 0x00}), sw(0x6A, 0x82)}) {
        SCOPED_TRACE(statusText(answer) + (answer.data.empty() ? "" : " with data"));
        ProbedSecondSuiteCard card;
        card.firstSelectionAnswer = answer;
        ASSERT_TRUE(card.claim());
        EXPECT_TRUE(card.firstSelectionAnswered) << "rig: the probe's selection was not answered in its place";
        EXPECT_EQ(card.applicationSelectionsSent(), 2U);
    }
}

// From its selection to the end of the binding the probe holds the card:
// every command is sent under one transaction, released once, after the
// last of them.
TEST(OpenscProbeGates, HoldsOneTransactionFromItsSelectToTheEndOfBinding)
{
    ProbedSecondSuiteCard card;
    ASSERT_TRUE(card.claim());
    ASSERT_FALSE(card.sent.empty());
    for (std::size_t i = 0; i < card.sent.size(); ++i)
        EXPECT_TRUE(card.sent[i].held) << "command " << i << " was sent without a transaction";
    EXPECT_EQ(card.releasedAfter, (std::vector<std::size_t>{card.sent.size()}));
    EXPECT_FALSE(card.conn.isTransactionHeld()) << "nothing is left held after the probe";
}

// A transaction its caller holds is not nested: the probe takes none of its
// own, releases nothing, and the driver's selection goes to the card.
TEST(OpenscProbeGates, AnOuterTransactionIsNotNestedAndNothingIsPrimed)
{
    ProbedSecondSuiteCard card;
    {
        auto outer = LibreSCRS::SmartCard::Internal::CardTransaction::begin(card.conn);
        ASSERT_TRUE(outer.has_value());
        ASSERT_TRUE(card.claim());
        EXPECT_TRUE(card.releasedAfter.empty()) << "the probe released a transaction it does not own";
        EXPECT_TRUE(card.conn.isTransactionHeld());
        EXPECT_EQ(card.applicationSelectionsSent(), 2U);
    }
    EXPECT_EQ(card.releasedAfter.size(), 1U) << "rig: the outer transaction was released by its owner";
}

// A transaction the reader refuses leaves the probe as it was without one:
// it goes on, and the driver's selection goes to the card.
TEST(OpenscProbeGates, TransactionFailureFallsBackToTodaysProbe)
{
    ProbedSecondSuiteCard card;
    card.conn.setDetachedTransactionFailure(SCARD_E_SHARING_VIOLATION);
    // Refused for whatever comes before the first command; the bridge's own
    // transactions after it are granted, so the binding can go on.
    card.onCommand = [&card] { card.conn.setDetachedTransactionFailure(SCARD_S_SUCCESS); };
    ASSERT_TRUE(card.claim());
    ASSERT_FALSE(card.sent.empty());
    EXPECT_FALSE(card.sent.front().held);
    EXPECT_EQ(card.applicationSelectionsSent(), 2U);
}

// ── the connection that answers a selection already made ─────────────────────

namespace {

/// A connection over a detached session whose card answers 9000 to every
/// command, each one recorded as it reached the wire.
struct PrimedSelectRig
{
    PrimedSelectRig()
    {
        LibreSCRS::SmartCard::Internal::connectionOf(*session).setDetachedRawResponder(
            [this](std::span<const std::uint8_t> bytes)
                -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
                wire.emplace_back(bytes.begin(), bytes.end());
                return sw(0x90, 0x00);
            });
    }

    std::shared_ptr<CardSession> session = LibreSCRS::SmartCard::Testing::makeDetachedCardSession("PrimedSelectReader");
    std::vector<std::vector<std::uint8_t>> wire;
    LibreSCRS::SmartCard::SessionConnection conn{*session};
    LibreSCRS::OpenSc::PrimedSelectConnection primed{conn};
};

APDUCommand readBinaryCommand()
{
    APDUCommand cmd{};
    cmd.cla = 0x00;
    cmd.ins = 0xB0;
    cmd.p1 = 0x00;
    cmd.p2 = 0x00;
    cmd.hasLe = true;
    cmd.le = 0;
    return cmd;
}

const std::vector<std::uint8_t> kOtherSelection{0x00, 0xA4, 0x04, 0x0C, 0x07, 0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01};

} // namespace

// The same bytes, with the transaction held: answered 9000, no data, and
// nothing reaches the wire.
TEST(OpenscPrimedSelect, TheSameSelectionUnderTheTransactionIsAnsweredWithoutTheWire)
{
    PrimedSelectRig rig;
    auto txn = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed);
    ASSERT_TRUE(txn.has_value());
    rig.primed.prime(applicationSelection());
    const auto answer = rig.primed.transmitRaw(applicationSelection());
    ASSERT_TRUE(answer.has_value());
    EXPECT_EQ(answer->statusWord(), 0x9000);
    EXPECT_TRUE(answer->data.empty());
    EXPECT_TRUE(rig.wire.empty());
}

// Any exchange in between empties the priming: the selection after it goes
// to the wire.
TEST(OpenscPrimedSelect, AnExchangeInBetweenEmptiesThePriming)
{
    {
        PrimedSelectRig rig;
        auto txn = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed);
        ASSERT_TRUE(txn.has_value());
        rig.primed.prime(applicationSelection());
        ASSERT_TRUE(rig.primed.transmit(readBinaryCommand()).has_value());
        ASSERT_TRUE(rig.primed.transmitRaw(applicationSelection()).has_value());
        EXPECT_EQ(rig.wire,
                  (std::vector<std::vector<std::uint8_t>>{readBinaryCommand().toBytes(), applicationSelection()}));
    }
    {
        PrimedSelectRig rig;
        auto txn = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed);
        ASSERT_TRUE(txn.has_value());
        rig.primed.prime(applicationSelection());
        ASSERT_TRUE(rig.primed.transmitRaw(kOtherSelection).has_value());
        ASSERT_TRUE(rig.primed.transmitRaw(applicationSelection()).has_value());
        EXPECT_EQ(rig.wire, (std::vector<std::vector<std::uint8_t>>{kOtherSelection, applicationSelection()}));
    }
}

// Other bytes go to the wire.
TEST(OpenscPrimedSelect, OtherBytesGoToTheWire)
{
    PrimedSelectRig rig;
    auto txn = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed);
    ASSERT_TRUE(txn.has_value());
    rig.primed.prime(applicationSelection());
    ASSERT_TRUE(rig.primed.transmitRaw(kOtherSelection).has_value());
    EXPECT_EQ(rig.wire, (std::vector<std::vector<std::uint8_t>>{kOtherSelection}));
}

// The priming belongs to the transaction it was made in: one that ends, one
// that begins, and a reconnection each empty it, so the selection after them
// goes to the wire.
TEST(OpenscPrimedSelect, ATransactionThatEndsOrBeginsOrAReconnectionEmptiesThePriming)
{
    {
        SCOPED_TRACE("the transaction ends and another begins");
        PrimedSelectRig rig;
        {
            auto first = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed);
            ASSERT_TRUE(first.has_value());
            rig.primed.prime(applicationSelection());
        }
        ASSERT_FALSE(rig.primed.isTransactionHeld());
        auto second = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed);
        ASSERT_TRUE(second.has_value());
        ASSERT_TRUE(rig.primed.transmitRaw(applicationSelection()).has_value());
        EXPECT_EQ(rig.wire, (std::vector<std::vector<std::uint8_t>>{applicationSelection()}));
    }
    {
        SCOPED_TRACE("primed before a transaction begins");
        PrimedSelectRig rig;
        rig.primed.prime(applicationSelection());
        auto txn = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed);
        ASSERT_TRUE(txn.has_value());
        ASSERT_TRUE(rig.primed.transmitRaw(applicationSelection()).has_value());
        EXPECT_EQ(rig.wire, (std::vector<std::vector<std::uint8_t>>{applicationSelection()}));
    }
    {
        SCOPED_TRACE("a reconnection");
        PrimedSelectRig rig;
        auto txn = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed);
        ASSERT_TRUE(txn.has_value());
        rig.primed.prime(applicationSelection());
        (void)rig.primed.reconnect();
        std::optional<LibreSCRS::SmartCard::Internal::CardTransaction> again;
        if (!rig.primed.isTransactionHeld()) {
            if (auto began = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed))
                again.emplace(std::move(*began));
        }
        ASSERT_TRUE(rig.primed.isTransactionHeld()) << "rig: no transaction after the reconnection";
        ASSERT_TRUE(rig.primed.transmitRaw(applicationSelection()).has_value());
        EXPECT_EQ(rig.wire, (std::vector<std::vector<std::uint8_t>>{applicationSelection()}));
    }
}

// Without a held transaction another client may have selected something
// else in between: the priming is not used.
TEST(OpenscPrimedSelect, WithoutAHeldTransactionThePrimingIsNotUsed)
{
    PrimedSelectRig rig;
    ASSERT_FALSE(rig.primed.isTransactionHeld());
    rig.primed.prime(applicationSelection());
    ASSERT_TRUE(rig.primed.transmitRaw(applicationSelection()).has_value());
    EXPECT_EQ(rig.wire, (std::vector<std::vector<std::uint8_t>>{applicationSelection()}));
}

// The priming answers one selection: the next one goes to the wire.
TEST(OpenscPrimedSelect, ThePrimingIsUsedOnce)
{
    PrimedSelectRig rig;
    auto txn = LibreSCRS::SmartCard::Internal::CardTransaction::begin(rig.primed);
    ASSERT_TRUE(txn.has_value());
    rig.primed.prime(applicationSelection());
    ASSERT_TRUE(rig.primed.transmitRaw(applicationSelection()).has_value());
    ASSERT_TRUE(rig.primed.transmitRaw(applicationSelection()).has_value());
    EXPECT_EQ(rig.wire, (std::vector<std::vector<std::uint8_t>>{applicationSelection()}));
}

// ── the state of the PINs and keys, one selection per DF ────────────────────

namespace {

/// For each DF of @p script's card, how many times the commands of its log
/// in [@p from, @p to) selected it for a state read: a SELECT whose last
/// identifier names the DF, answered next by a query for an object.
std::map<std::uint16_t, int> stateSelectionsOfEachDf(const OpenscScriptedSdoCard& script, std::size_t from,
                                                     std::size_t to)
{
    std::map<std::uint16_t, int> selections;
    for (std::size_t i = from; i + 1 < to && i + 1 < script.log.size(); ++i) {
        const auto& cmd = script.log[i];
        if (cmd.ins != 0xA4 || cmd.p1 == 0x04 || cmd.data.size() < 2 || cmd.data.size() % 2 != 0)
            continue;
        const auto last = static_cast<std::uint16_t>((cmd.data[cmd.data.size() - 2] << 8) | cmd.data.back());
        if (script.card.dfs.contains(last) && script.log[i + 1].ins == 0xCB)
            ++selections[last];
    }
    return selections;
}

/// The card with certificates as a holder has it after leaving transport
/// mode and activating the signature key.
LibreSCRS::TestSupport::ScriptedSdoCard cardInUseWithTheKeyActivated()
{
    auto card = cardWithTheSignaturePinInUse();
    card.object(0x0DF5, 0x46).lifeCycle = ::pkcs15::kSdoLifeCycleActive;
    return card;
}

} // namespace

// The calls a host makes for the certificates and then for the state of the
// credentials: within one call, a DF the state reads need is selected once.
TEST(OpenscCardState, EachDfIsSelectedOncePerCall)
{
    const std::pair<const char*, LibreSCRS::TestSupport::ScriptedSdoCard> cards[] = {
        {"transport mode", secondSuiteCardWithCertificates()},
        {"in use", cardInUseWithTheKeyActivated()},
    };
    for (const auto& [name, state] : cards) {
        SCOPED_TRACE(name);
        ClaimedSecondSuiteCard card("OncePerCallReader", state);
        ASSERT_TRUE(card.claimed);
        const auto measured = [&card](const char* call, const auto& run) {
            SCOPED_TRACE(call);
            const std::size_t from = card.script.log.size();
            run();
            const std::size_t to = card.script.log.size();
            EXPECT_GT(card.count(0xCB, from), 0U) << "rig: the call read no state";
            for (const auto& [df, times] : stateSelectionsOfEachDf(card.script, from, to))
                EXPECT_EQ(times, 1) << std::format("DF {:04X}", df);
        };
        measured("certificates", [&] { (void)card.h.plugin->readCertificates(*card.session); });
        measured("keys", [&] { (void)card.h.plugin->readKeys(*card.session); });
        measured("PINs", [&] { (void)card.h.plugin->getPINList(*card.session); });
        measured("keys again", [&] { (void)card.h.plugin->readKeys(*card.session); });
        EXPECT_TRUE(card.script.unexpected.empty())
            << "first command without a rewriting: " << OpenscScriptedSdoCard::hex(card.script.unexpected.front());
    }
}

// A number whose object a PIN read of the same call has just read is not
// asked for again: the PUK's 13, which the user PIN names, is answered from
// the PUK's own read in the master file. The listing of the PINs a holder
// makes after the certificates and keys: 2 SELECTs and 7 GET DATA, each DF
// once and each object once.
TEST(OpenscCardState, AnObjectReadAsAPinIsNotAskedForAgain)
{
    ClaimedSecondSuiteCard card("ReadOnceReader", cardInUseWithTheKeyActivated());
    ASSERT_TRUE(card.claimed);
    (void)card.h.plugin->readCertificates(*card.session);
    (void)card.h.plugin->readKeys(*card.session);

    const std::size_t from = card.script.log.size();
    const auto pins = card.h.plugin->getPINList(*card.session);
    EXPECT_EQ(pins.size(), 3U);
    EXPECT_EQ(stepsFrom(card.script.log, from), (Steps{"SELECT MF", "DOCP 06", "DOUP 06", "DOCP 13", "DOUP 13",
                                                       "SELECT 0DF5", "DOCP 12", "DOUP 12", "DOCP 29"}));
    EXPECT_TRUE(card.script.unexpected.empty())
        << "first command without a rewriting: " << OpenscScriptedSdoCard::hex(card.script.unexpected.front());
}

// A card that can no longer be reached is sent nothing more in that call:
// not the PIN after it, not a key.
TEST(OpenscCardState, NothingIsSentAfterAnUnreachableCard)
{
    ClaimedSecondSuiteCard card("UnreachableStateReader", cardInUseWithTheKeyActivated());
    ASSERT_TRUE(card.claimed);
    bool failed = false;
    std::vector<APDUCommand> after;
    LibreSCRS::SmartCard::Internal::connectionOf(*card.session)
        .setDetachedRawResponder([&](std::span<const std::uint8_t> bytes)
                                     -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
            const APDUCommand cmd = parseShortApdu(bytes);
            if (failed) {
                after.push_back(cmd);
                return card.script(cmd);
            }
            if (cmd.ins == 0xCB && card.script.card.currentDf() == 0x0DF5) {
                failed = true;
                card.script.log.push_back(cmd);
                return std::unexpected(
                    LibreSCRS::SmartCard::TransportError{TransportKind::ProtocolError, "scripted failure"});
            }
            return card.script(cmd);
        });

    (void)card.h.plugin->readKeys(*card.session);
    ASSERT_TRUE(failed) << "rig: no state read was asked in the signature DF";
    for (const auto& cmd : after)
        ADD_FAILURE() << "sent after the card could not be reached: " << OpenscScriptedSdoCard::hex(cmd);
}

// ── what the card said to a query for an object ─────────────────────────────
//
// OpenSC gives one code for "the card refused" and "the command did not get
// through" alike: 6700 and 6F00 map to codes its transport reports too. The
// plugin tells the three outcomes apart: no such object, a refusal, no answer.

namespace {

/// A question for the object @p number of the signature DF, which is current.
struct ObjectQuestion : BoundSecondSuiteCard
{
    ObjectQuestion() : BoundSecondSuiteCard(secondSuiteCardWithCertificates())
    {
        sc_path_t df{};
        sc_format_path("3F000DF5", &df);
        selected = bindRc == SC_SUCCESS && sc_select_file(s->card, &df, nullptr) == SC_SUCCESS;
        answer.refused = true;
    }

    int ask(std::uint8_t number)
    {
        from = script.log.size();
        return LibreSCRS::OpenSc::askAuthStateOfCard(s->card, number, &answer);
    }

    [[nodiscard]] std::size_t sent() const
    {
        return script.log.size() - from;
    }

    bool selected = false;
    std::size_t from = 0;
    LibreSCRS::pkcs15::OwnNumberAnswer answer;
};

} // namespace

TEST(OpenscObjectAnswer, AnObjectIsRead)
{
    ObjectQuestion card;
    ASSERT_TRUE(card.selected);
    EXPECT_EQ(card.ask(0x46), SC_SUCCESS);
    ASSERT_TRUE(card.answer.object.has_value());
    EXPECT_FALSE(card.answer.refused);
    EXPECT_EQ(card.sent(), 1U);
}

// 6A88 says the number holds none. Neither the card access number nor the
// number 0 names an object anyone reads: the driver sends nothing for them.
TEST(OpenscObjectAnswer, ANumberWithoutAnObjectIsNoRefusal)
{
    ObjectQuestion card;
    ASSERT_TRUE(card.selected);
    EXPECT_EQ(card.ask(0x7E), SC_SUCCESS);
    EXPECT_FALSE(card.answer.object.has_value());
    EXPECT_FALSE(card.answer.refused);
    EXPECT_EQ(card.sent(), 1U);
    for (const std::uint8_t number : {0x02, 0x00}) {
        card.answer.refused = true;
        EXPECT_EQ(card.ask(number), SC_SUCCESS);
        EXPECT_FALSE(card.answer.object.has_value());
        EXPECT_FALSE(card.answer.refused);
        EXPECT_EQ(card.sent(), 0U);
    }
}

// What the card said to the question before is not the answer to one the
// driver did not send.
TEST(OpenscObjectAnswer, ARefusalIsNotTheAnswerToTheNextQuestion)
{
    ObjectQuestion card;
    ASSERT_TRUE(card.selected);
    card.script.answerInstead = [](const APDUCommand&) { return APDUResponse{{}, 0x69, 0x82}; };
    EXPECT_EQ(card.ask(0x46), SC_SUCCESS);
    EXPECT_TRUE(card.answer.refused);
    for (const std::uint8_t number : {0x02, 0x00}) {
        card.answer.refused = true;
        EXPECT_EQ(card.ask(number), SC_SUCCESS);
        EXPECT_FALSE(card.answer.refused);
        EXPECT_FALSE(card.answer.object.has_value());
        EXPECT_EQ(card.sent(), 0U);
    }
}

// A driver that cannot ask says nothing of the card: only for 00 and 02 is
// "not supported" the absence of an object.
TEST(OpenscObjectAnswer, ADriverThatCannotAskIsAnError)
{
    ObjectQuestion card;
    ASSERT_TRUE(card.selected);
    const ReplacedOperations replaced(card.s->card, [](sc_card_operations& ops) { ops.get_data = nullptr; });
    EXPECT_EQ(card.ask(0x46), SC_ERROR_NOT_SUPPORTED);
    EXPECT_FALSE(card.answer.object.has_value());
    EXPECT_EQ(card.ask(0x02), SC_SUCCESS);
    EXPECT_EQ(card.sent(), 0U);
}

TEST(OpenscObjectAnswer, EveryOtherStatusWordIsARefusal)
{
    for (const std::uint16_t refusal : {0x6982, 0x6985, 0x6A80, 0x6A82, 0x6700, 0x6F00, 0x6D00, 0x6B00}) {
        SCOPED_TRACE(std::format("{:04X}", refusal));
        ObjectQuestion card;
        ASSERT_TRUE(card.selected);
        card.answer.refused = false;
        card.script.answerInstead = [refusal](const APDUCommand&) {
            return APDUResponse{{}, static_cast<std::uint8_t>(refusal >> 8), static_cast<std::uint8_t>(refusal)};
        };
        EXPECT_EQ(card.ask(0x46), SC_SUCCESS);
        EXPECT_FALSE(card.answer.object.has_value());
        EXPECT_TRUE(card.answer.refused);

        // The read of a key ends with the code OpenSC gives the status word.
        sc_path_t df{};
        sc_format_path("3F000DF5", &df);
        card.script.answerInstead = [refusal](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (cmd.ins != 0xCB)
                return std::nullopt;
            return APDUResponse{{}, static_cast<std::uint8_t>(refusal >> 8), static_cast<std::uint8_t>(refusal)};
        };
        int lifeCycle = 0;
        EXPECT_EQ(LibreSCRS::OpenSc::readKeyStateFromCard(card.s->p15card, df, 0x46, &lifeCycle, nullptr, nullptr),
                  sc_check_sw(card.s->card, refusal >> 8, refusal & 0xFF));
    }
}

TEST(OpenscObjectAnswer, ACommandWithoutAnAnswerIsAnError)
{
    for (const auto& [kind, code] :
         {std::pair<TransportKind, int>{TransportKind::ProtocolError, SC_ERROR_TRANSMIT_FAILED},
          {TransportKind::CardReset, SC_ERROR_CARD_RESET}}) {
        ObjectQuestion card;
        ASSERT_TRUE(card.selected);
        card.conn.setDetachedRawResponder(
            [kind](std::span<const std::uint8_t>) -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
                return std::unexpected(LibreSCRS::SmartCard::TransportError{kind, "scripted failure"});
            });
        EXPECT_EQ(card.ask(0x46), code);
        EXPECT_FALSE(card.answer.object.has_value());
    }
}

// ── one path for the contact interface and for secure messaging ─────────────
//
// The same card on its contact interface and under PACE, over a real channel:
// the listings, the steps and the signatures are the same, and so are the
// commands, but for the selection that clears what a step was granted. The
// card answers in plain, and ends the channel, where a card was seen to.

namespace {

using LibreSCRS::TestSupport::secondSuiteCardInUse;
using LibreSCRS::TestSupport::secondSuiteCardWithItsFiles;

enum class Interface { Contact, Pace };

/// The scripted card claimed through the plugin on one of its interfaces,
/// signing with the keys its certificates certify.
struct CardOn
{
    CardOn(Interface interface, LibreSCRS::TestSupport::ScriptedSdoCard state)
    {
        if (interface == Interface::Contact)
            contact = std::make_unique<ClaimedScriptedCard<OpenscScriptedSdoCard>>(
                "ContactReader", OpenscScriptedSdoCard{std::move(state)});
        else
            pace = std::make_unique<ClaimedUnderPace>(OpenscScriptedSdoCard{std::move(state)});
        script().signsWith = {{0x46, &LibreSCRS::TestSupport::secondSuiteSignatureCertificateKey()},
                              {0x47, &LibreSCRS::TestSupport::secondSuiteApplicationCertificateKey()}};
        claimed = plugin().canHandleConnection(OpenscScriptedSdoCard::atr(), session());
    }

    ~CardOn()
    {
        EXPECT_TRUE(script().unexpected.empty()) << OpenscScriptedSdoCard::hex(script().unexpected.front());
        if (pace && !endsItsChannel) {
            EXPECT_TRUE(session().hasLiveSecureChannel()) << "the channel did not survive";
            EXPECT_EQ(pace->plainCommands, 0U);
        }
    }
    CardOn(const CardOn&) = delete;
    CardOn& operator=(const CardOn&) = delete;

    LibreSCRS::Plugin::CardPlugin& plugin()
    {
        return pace ? *pace->h.plugin : *contact->h.plugin;
    }
    CardSession& session()
    {
        return pace ? *pace->session : *contact->session;
    }
    OpenscScriptedSdoCard& script()
    {
        return pace ? pace->script : contact->script;
    }
    std::vector<APDUCommand>& log()
    {
        return script().log;
    }

    KeyId keyUnder(std::uint8_t cardId)
    {
        for (const auto& key : plugin().readKeys(session())) {
            if (key.cardId == std::vector<std::uint8_t>{cardId})
                return key.id;
        }
        ADD_FAILURE() << "no key is listed under that directory id";
        return {};
    }

    std::unique_ptr<ClaimedScriptedCard<OpenscScriptedSdoCard>> contact;
    std::unique_ptr<ClaimedUnderPace> pace;
    bool claimed = false;
    /// The case ends the channel on purpose.
    bool endsItsChannel = false;
};

/// The card with its files, whose signature PIN is in use and whose signature
/// key still waits for its activation.
LibreSCRS::TestSupport::ScriptedSdoCard cardWaitingForItsActivation()
{
    auto card = secondSuiteCardInUse();
    card.setKeyLcs(0x04);
    return card;
}

/// The card in use whose user PIN is changed by its values alone.
LibreSCRS::TestSupport::ScriptedSdoCard cardInUseWhoseUserPinChangesFreely()
{
    auto card = secondSuiteCardInUse();
    card.setAcl(LibreSCRS::TestSupport::ScriptedSdoCard::kMf, 0x06, {0x00, 0x00, 0x13, 0x00, 0x0C});
    return card;
}

LibreSCRS::TestSupport::ScriptedSdoCard newCardWithTheSignaturePinBlocked()
{
    auto card = secondSuiteCardWithItsFiles();
    card.setRetries(0x92, 0);
    return card;
}

/// The queries for the control part of @p number in @p log.
std::size_t queriesFor(const std::vector<APDUCommand>& log, std::uint8_t number)
{
    return static_cast<std::size_t>(std::ranges::count_if(
        log, [&](const APDUCommand& cmd) { return stepOf(cmd) == std::format("DOCP {:02X}", number); }));
}

/// The commands of @p log from @p from on, without the selections of the
/// application: a run under a channel may begin with one, and the clearing
/// after a step is for the contact interface alone.
Steps stepsWithoutTheApplication(const std::vector<APDUCommand>& log, std::size_t from)
{
    Steps steps = stepsFrom(log, from);
    std::erase(steps, "SELECT application");
    return steps;
}

const std::vector<std::uint8_t> kHashToSign(48, 0x5A);

const std::vector<std::pair<const char*, std::function<LibreSCRS::TestSupport::ScriptedSdoCard()>>>&
cardsOfBothInterfaces()
{
    static const std::vector<std::pair<const char*, std::function<LibreSCRS::TestSupport::ScriptedSdoCard()>>> cards{
        {"in use", secondSuiteCardInUse},
        {"new, in transport mode", secondSuiteCardWithItsFiles},
        {"waiting for its activation", cardWaitingForItsActivation},
        {"signature PIN blocked", newCardWithTheSignaturePinBlocked},
        {"user PIN changed by its values", cardInUseWhoseUserPinChangesFreely},
    };
    return cards;
}

/// What a step came to, and what it sent.
struct StepRun
{
    PINResult result;
    Steps sent;
    LibreSCRS::TestSupport::ScriptedSdoCard after;
};

/// Runs @p step on @p state on each interface, the key table read before it:
/// the outcome, the commands and the state of the card are the same.
template <typename Step>
void expectTheSameStep(const char* name, const LibreSCRS::TestSupport::ScriptedSdoCard& state, PINResultOutcome outcome,
                       Step&& step)
{
    SCOPED_TRACE(name);
    std::vector<StepRun> runs;
    for (const Interface interface : {Interface::Contact, Interface::Pace}) {
        CardOn card(interface, state);
        ASSERT_TRUE(card.claimed);
        (void)card.plugin().readCertificates(card.session());
        const std::size_t from = card.log().size();
        const PINResult result = step(card);
        runs.push_back({result, stepsWithoutTheApplication(card.log(), from), card.script().card});
        const std::size_t verify = firstOf(card.log(), from, 0x20);
        const auto clearings = std::ranges::count_if(card.log().begin() + static_cast<std::ptrdiff_t>(verify),
                                                     card.log().end(), isSelectAid);
        EXPECT_EQ(clearings, interface == Interface::Contact && verify < card.log().size() ? 1 : 0);
    }
    ASSERT_EQ(runs.size(), 2U);
    EXPECT_EQ(runs[0].result.outcome, outcome);
    EXPECT_EQ(runs[1].result.outcome, runs[0].result.outcome);
    EXPECT_EQ(runs[1].result.retriesLeft, runs[0].result.retriesLeft);
    EXPECT_EQ(runs[1].result.blocked, runs[0].result.blocked);
    EXPECT_EQ(runs[1].sent, runs[0].sent);
    for (const std::uint8_t reference : {0x86, 0x92, 0x93}) {
        EXPECT_EQ(runs[1].after.pin(reference).value, runs[0].after.pin(reference).value);
        EXPECT_EQ(runs[1].after.pin(reference).retriesLeft, runs[0].after.pin(reference).retriesLeft);
        EXPECT_EQ(runs[1].after.pin(reference).usesLeft, runs[0].after.pin(reference).usesLeft);
    }
    EXPECT_EQ(runs[1].after.key(0x46).lifeCycle, runs[0].after.key(0x46).lifeCycle);
}

} // namespace

// Every PIN and every key in full, and every certificate, whatever is read
// first; and neither a change condition's number nor one a PIN grants
// directly is ever asked for.
TEST(OpenscBothInterfaces, TheListingsAreTheSame)
{
    for (const auto& [name, state] : cardsOfBothInterfaces()) {
        SCOPED_TRACE(name);
        std::vector<std::vector<LibreSCRS::Plugin::PinStatusEntry>> pins;
        std::vector<std::vector<KeyData>> keys;
        std::vector<std::vector<std::vector<std::uint8_t>>> certificates;
        std::vector<Steps> sent;
        for (const Interface interface : {Interface::Contact, Interface::Pace}) {
            CardOn card(interface, state());
            ASSERT_TRUE(card.claimed);
            pins.push_back(card.plugin().getPINList(card.session()));
            const std::size_t from = card.log().size();
            keys.push_back(card.plugin().readKeys(card.session()));
            auto& ders = certificates.emplace_back();
            for (const auto& one : card.plugin().readCertificates(card.session()))
                ders.push_back(one.derBytes);
            EXPECT_EQ(card.plugin().getPINList(card.session()), pins.back()) << "a second listing says otherwise";
            sent.push_back(stepsWithoutTheApplication(card.log(), from));
            EXPECT_EQ(queriesFor(card.log(), 0x2C), 0U);
            EXPECT_EQ(queriesFor(card.log(), 0x22), 0U);
            EXPECT_EQ(countOfInstruction(card.log(), 0, 0x20), 0U);
        }
        EXPECT_EQ(pins[0].size(), 3U);
        EXPECT_EQ(keys[0].size(), 2U);
        EXPECT_EQ(certificates[0].size(), 4U);
        EXPECT_EQ(pins[1], pins[0]);
        EXPECT_EQ(keys[1], keys[0]);
        EXPECT_EQ(certificates[1], certificates[0]);
        EXPECT_EQ(sent[1], sent[0]);
    }
}

// The card in use, field by field, on each interface.
TEST(OpenscBothInterfaces, TheCardInUseIsListedAsItStands)
{
    using namespace LibreSCRS::TestSupport;
    for (const Interface interface : {Interface::Contact, Interface::Pace}) {
        SCOPED_TRACE(interface == Interface::Contact ? "contact" : "PACE");
        CardOn card(interface, secondSuiteCardInUse());
        ASSERT_TRUE(card.claimed);
        const auto pins = card.plugin().getPINList(card.session());
        const auto* user = listedUnder(pins, kScenarioUserPin);
        const auto* signature = listedUnder(pins, kScenarioSignaturePin);
        const auto* code = listedUnder(pins, kScenarioUnblockingCode);
        ASSERT_TRUE(user != nullptr && signature != nullptr && code != nullptr);
        EXPECT_EQ(user->state, LibreSCRS::Plugin::PinState::Operational);
        EXPECT_EQ(user->retriesLeft, 3);
        EXPECT_TRUE(user->canChange);
        EXPECT_TRUE(user->unblockable);
        EXPECT_EQ(user->unblockedBy, kScenarioUnblockingCode);
        EXPECT_EQ(user->unblockStyle, LibreSCRS::Plugin::UnblockStyle::UnblockAndChange);
        EXPECT_EQ(user->recovery, LibreSCRS::Plugin::PinRecovery::HolderViaPuk);
        EXPECT_EQ(signature->state, LibreSCRS::Plugin::PinState::Operational);
        EXPECT_EQ(signature->retriesLeft, 3);
        EXPECT_EQ(signature->unblocksLeft, 20);
        EXPECT_TRUE(signature->canChange);
        EXPECT_TRUE(signature->unblockable);
        EXPECT_EQ(signature->unblockedBy, kScenarioUnblockingCode);
        EXPECT_EQ(signature->unblockStyle, LibreSCRS::Plugin::UnblockStyle::ResetOnly);
        EXPECT_EQ(signature->recovery, LibreSCRS::Plugin::PinRecovery::HolderViaPuk);
        EXPECT_EQ(code->retriesLeft, 5);
        EXPECT_EQ(code->usesLeft, 24);
        EXPECT_EQ(code->unblocksLeft, 5);
        EXPECT_FALSE(code->canChange);

        const auto keys = card.plugin().readKeys(card.session());
        ASSERT_EQ(keys.size(), 2U);
        const auto signatureKey = keyUnder(keys, kSignatureKeyId);
        EXPECT_TRUE(signatureKey.alwaysAuthenticate);
        EXPECT_TRUE(signatureKey.canSign);
        EXPECT_FALSE(signatureKey.activationPending);
        const auto applicationKey = keyUnder(keys, kApplicationKeyId);
        EXPECT_FALSE(applicationKey.alwaysAuthenticate);
        EXPECT_TRUE(applicationKey.canSign);
    }
}

// The certificates the session already has cost no command, under a channel
// as on contact.
TEST(OpenscBothInterfaces, CertificatesAlreadyReadSendNothing)
{
    for (const Interface interface : {Interface::Contact, Interface::Pace}) {
        SCOPED_TRACE(interface == Interface::Contact ? "contact" : "PACE");
        CardOn card(interface, secondSuiteCardInUse());
        ASSERT_TRUE(card.claimed);
        const auto first = card.plugin().readCertificates(card.session());
        ASSERT_FALSE(first.empty());

        const std::size_t from = card.log().size();
        const auto again = card.plugin().readCertificates(card.session());
        EXPECT_EQ(card.log().size(), from) << "a command was sent for what is already known";
        ASSERT_EQ(again.size(), first.size());
        for (std::size_t i = 0; i < first.size(); ++i)
            EXPECT_EQ(again[i].derBytes, first[i].derBytes);
    }
}

// Under a channel they are given only with the card in the reader and the
// channel open: a card that is gone refuses the transaction.
TEST(OpenscBothInterfaces, CertificatesAlreadyReadAreNotGivenWithoutTheCard)
{
    {
        CardOn card(Interface::Pace, secondSuiteCardInUse());
        ASSERT_TRUE(card.claimed);
        ASSERT_FALSE(card.plugin().readCertificates(card.session()).empty());
        auto& connection = LibreSCRS::SmartCard::Internal::connectionOf(card.session());
        connection.setDetachedTransactionFailure(SCARD_W_REMOVED_CARD);
        EXPECT_TRUE(card.plugin().readCertificates(card.session()).empty());
        connection.setDetachedTransactionFailure(SCARD_S_SUCCESS);
        EXPECT_FALSE(card.plugin().readCertificates(card.session()).empty());
    }
    CardOn card(Interface::Pace, secondSuiteCardInUse());
    ASSERT_TRUE(card.claimed);
    ASSERT_FALSE(card.plugin().readCertificates(card.session()).empty());
    card.endsItsChannel = true;
    auto closed = std::make_unique<LibreSCRS::SecureChannel::PaceChannel>(
        LibreSCRS::SmartCard::Internal::connectionOf(card.session()), pkcs15Aid(),
        LibreSCRS::SecureChannel::SessionKeys{});
    closed->close();
    LibreSCRS::SmartCard::detail::ChannelInjector::installForTesting(
        card.session(), std::move(closed), SmProtocolRequest{PaceRequest{LibreSCRS::Auth::PaceSecretKind::Can}});
    ASSERT_FALSE(card.session().hasLiveSecureChannel());
    EXPECT_TRUE(card.plugin().readCertificates(card.session()).empty()) << "no channel, and none can be made here";
}

TEST(OpenscBothInterfaces, TheStepsAreTheSame)
{
    using LibreSCRS::TestSupport::kScenarioSignaturePin;
    using LibreSCRS::TestSupport::kScenarioUnblockingCode;
    using LibreSCRS::TestSupport::kScenarioUserPin;
    expectTheSameStep("change of the user PIN", cardInUseWhoseUserPinChangesFreely(), PINResultOutcome::Ok,
                      [](CardOn& card) {
                          return card.plugin().changePIN(card.session(), kScenarioUserPin, userPinValue(), kNewUserPin);
                      });
    expectTheSameStep("change with a wrong value", cardInUseWhoseUserPinChangesFreely(), PINResultOutcome::InvalidPin,
                      [](CardOn& card) {
                          return card.plugin().changePIN(card.session(), kScenarioUserPin, kNewSignaturePin,
                                                         kNewUserPin);
                      });
    expectTheSameStep("leaving transport mode", secondSuiteCardWithItsFiles(), PINResultOutcome::Ok, [](CardOn& card) {
        return card.plugin().activateTransportPin(card.session(), kScenarioSignaturePin, transportValue(),
                                                  kNewSignaturePin);
    });
    expectTheSameStep("unblock", newCardWithTheSignaturePinBlocked(), PINResultOutcome::Ok, [](CardOn& card) {
        return card.plugin().unblockPIN(card.session(), kScenarioSignaturePin, kScenarioUnblockingCode,
                                        unblockingCode(), {});
    });
    auto blockedInUse = secondSuiteCardInUse();
    blockedInUse.setRetries(0x92, 0);
    expectTheSameStep("unblock on a card in use", blockedInUse, PINResultOutcome::Ok, [](CardOn& card) {
        const auto result = card.plugin().unblockPIN(card.session(), kScenarioSignaturePin, kScenarioUnblockingCode,
                                                     unblockingCode(), {});
        EXPECT_EQ(card.script().card.pin(0x92).retriesLeft, 3);
        EXPECT_EQ(card.script().card.pin(0x93).usesLeft, 23);
        return result;
    });
    auto userBlocked = secondSuiteCardInUse();
    userBlocked.defineTheUserPinConditionUnseen();
    userBlocked.setRetries(0x86, 0);
    expectTheSameStep("unblock of the user PIN with a new value", userBlocked, PINResultOutcome::Ok, [](CardOn& card) {
        const std::size_t from = card.log().size();
        const auto result = card.plugin().unblockPIN(card.session(), kScenarioUserPin, kScenarioUnblockingCode,
                                                     unblockingCode(), kNewUserPin);
        EXPECT_EQ(countOfInstruction(card.log(), from, 0x20), 1U);
        EXPECT_EQ(countOfInstruction(card.log(), from, 0x2C), 1U);
        EXPECT_EQ(card.script().card.pin(0x86).retriesLeft, 3);
        EXPECT_EQ(card.script().card.pin(0x86).value, bytesOf(kNewUserPin.view()));
        EXPECT_EQ(card.script().card.pin(0x93).usesLeft, 23);
        return result;
    });
    expectTheSameStep("unblock of the user PIN that keeps its value", userBlocked, PINResultOutcome::Ok,
                      [](CardOn& card) {
                          const auto result = card.plugin().unblockPIN(card.session(), kScenarioUserPin,
                                                                       kScenarioUnblockingCode, unblockingCode(), {});
                          EXPECT_EQ(card.script().card.pin(0x86).retriesLeft, 3);
                          EXPECT_EQ(card.script().card.pin(0x86).value, bytesOf(userPinValue().view()));
                          return result;
                      });
    expectTheSameStep(
        "unblock of the user PIN with a wrong code", userBlocked, PINResultOutcome::InvalidPin, [](CardOn& card) {
            const auto result = card.plugin().unblockPIN(card.session(), kScenarioUserPin, kScenarioUnblockingCode,
                                                         LibreSCRS::Secure::String{"0000000000"}, kNewUserPin);
            EXPECT_EQ(result.retriesLeft, 4);
            EXPECT_EQ(countOfInstruction(card.log(), 0, 0x2C), 0U);
            return result;
        });
    auto codeSpent = userBlocked;
    codeSpent.exhaustPukUses();
    expectTheSameStep("unblock of the user PIN by a code with no uses left", codeSpent, PINResultOutcome::Unsupported,
                      [](CardOn& card) {
                          const auto result = card.plugin().unblockPIN(
                              card.session(), kScenarioUserPin, kScenarioUnblockingCode, unblockingCode(), kNewUserPin);
                          EXPECT_EQ(countOfInstruction(card.log(), 0, 0x20), 0U);
                          return result;
                      });
    expectTheSameStep("activation of the key", cardWaitingForItsActivation(), PINResultOutcome::Ok, [](CardOn& card) {
        return card.plugin().activateSigningKey(card.session(), card.keyUnder(0x46), kSignaturePinInUse);
    });
    expectTheSameStep("a step that is not offered", secondSuiteCardInUse(), PINResultOutcome::Unsupported,
                      [](CardOn& card) {
                          return card.plugin().activateTransportPin(card.session(), kScenarioSignaturePin,
                                                                    transportValue(), kNewSignaturePin);
                      });
}

namespace {

/// The selection of the passport application by its reader on the session of
/// @p card, as it takes the session's channel: over the one that is live.
void readAPassportOn(CardOn& card)
{
    const LibreSCRS::SmartCard::AppletAid passport{0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01};
    card.script().answerInstead = [&](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x04 && cmd.data == passport.asVector())
            return APDUResponse{{}, 0x90, 0x00};
        return std::nullopt;
    };
    const auto live = card.session().activatedProtocol();
    ASSERT_TRUE(live.has_value());
    const auto holder = card.session().activateChannelWithSm(passport, *live, CancelToken{});
    EXPECT_TRUE(holder.has_value());
    card.script().answerInstead = nullptr;
}

} // namespace

// A new card, from its first listing to its first signature, and a passport
// read on the way: one session of secure messaging carries it all. No command
// is plain, and the driver starts no PACE of its own also where its
// environment gives it the card access number.
TEST(OpenscBothInterfaces, ANewCardIsTakenIntoUseUnderOneChannel)
{
    using LibreSCRS::TestSupport::kScenarioSignaturePin;
    ASSERT_EQ(::setenv("SRBEID2_CAN", "000000", 1), 0);
    for (const Interface interface : {Interface::Contact, Interface::Pace}) {
        SCOPED_TRACE(interface == Interface::Contact ? "contact" : "PACE");
        CardOn card(interface, secondSuiteCardWithItsFiles());
        EXPECT_TRUE(card.claimed);
        EXPECT_EQ(card.plugin().getPINList(card.session()).size(), 3U);
        EXPECT_EQ(card.plugin()
                      .activateTransportPin(card.session(), kScenarioSignaturePin, transportValue(), kNewSignaturePin)
                      .outcome,
                  PINResultOutcome::Ok);
        const auto waiting = keyUnder(card.plugin().readKeys(card.session()), kSignatureKeyId);
        EXPECT_TRUE(waiting.activationPending);
        EXPECT_TRUE(waiting.activatable);
        EXPECT_EQ(card.plugin().activateSigningKey(card.session(), waiting.id, kNewSignaturePin).outcome,
                  PINResultOutcome::Ok);
        EXPECT_FALSE(keyUnder(card.plugin().readKeys(card.session()), kSignatureKeyId).activationPending);

        if (interface == Interface::Pace)
            readAPassportOn(card);
        const std::size_t from = card.log().size();
        EXPECT_TRUE(card.plugin().depositPin(card.session(), kScenarioSignaturePin, kNewSignaturePin));
        for (int i = 0; i < 2; ++i)
            EXPECT_TRUE(card.plugin().sign(card.session(), waiting.id, kHashToSign, SignMechanism::ECDSA_SHA384).ok());
        // Each signature: the DF of the PIN, VERIFY, the DF of the key, the
        // key and the signature; no more.
        std::vector<std::uint8_t> sent;
        for (std::size_t i = from; i < card.log().size(); ++i) {
            if (!isSelectAid(card.log()[i]))
                sent.push_back(card.log()[i].ins);
        }
        EXPECT_EQ(sent, (std::vector<std::uint8_t>{0xA4, 0x20, 0xA4, 0x22, 0x2A, 0xA4, 0x20, 0xA4, 0x22, 0x2A}));

        for (const auto& cmd : card.log()) {
            // PACE begins with the read of EF.CardAccess by its short identifier.
            EXPECT_FALSE((cmd.ins == 0xB0 && cmd.p1 == 0x9C) || cmd.ins == 0x86 || (cmd.ins == 0x22 && cmd.p1 == 0xC1))
                << OpenscScriptedSdoCard::hex(cmd);
        }
    }
    ::unsetenv("SRBEID2_CAN");
}

// A key operation needs its PIN given for it, on each interface alike: neither
// the signature key, whose PIN is asked for by every use, nor the other key,
// for a signature or a key agreement, sends anything without it. A step before
// it, or a grant it left on the card, changes nothing.
TEST(OpenscBothInterfaces, NoKeyOperationIsSentWithoutItsPin)
{
    using LibreSCRS::Plugin::DecipherMechanism;
    using LibreSCRS::Plugin::DecipherResultOutcome;
    using LibreSCRS::TestSupport::ecPrivateKeyRecordWithUsage;
    using LibreSCRS::TestSupport::kScenarioSignaturePin;
    using LibreSCRS::TestSupport::kScenarioUserPin;
    auto state = cardInUseWhoseUserPinChangesFreely();
    // The key of the application also agrees on keys: sign and derive.
    state.files[kPrivateKeyDirectory] = LibreSCRS::TestSupport::joined(
        {ecPrivateKeyRecordWithUsage(0x46, 0x46, {0x22}, 0x0DF5, true,
                                     LibreSCRS::TestSupport::kKeyUsageNonRepudiationOnly),
         ecPrivateKeyRecordWithUsage(0x47, 0x47, {0x06}, 0x5015, false, {0x07, 0x20, 0x80})});
    for (const Interface interface : {Interface::Contact, Interface::Pace}) {
        SCOPED_TRACE(interface == Interface::Contact ? "contact" : "PACE");
        CardOn card(interface, state);
        ASSERT_TRUE(card.claimed);
        const auto keys = card.plugin().readKeys(card.session());
        const auto signature = keyUnder(keys, kSignatureKeyId);
        const auto application = keyUnder(keys, kApplicationKeyId);
        ASSERT_TRUE(application.canSign);
        ASSERT_TRUE(application.canDerive);
        ASSERT_FALSE(application.alwaysAuthenticate);
        ASSERT_EQ(card.plugin()
                      .changePIN(card.session(), kScenarioSignaturePin, kSignaturePinInUse, kNewSignaturePin)
                      .outcome,
                  PINResultOutcome::Ok);
        ASSERT_EQ(card.plugin().changePIN(card.session(), kScenarioUserPin, userPinValue(), kNewUserPin).outcome,
                  PINResultOutcome::Ok);

        std::size_t from = card.log().size();
        for (const KeyId& key : {signature.id, application.id})
            EXPECT_EQ(card.plugin().sign(card.session(), key, kHashToSign, SignMechanism::ECDSA_SHA384).outcome,
                      SignResultOutcome::PluginError);
        const auto agree = [&] {
            return card.plugin()
                .decipher(card.session(), application.id, uncompressedPoint(48), DecipherMechanism::ECDH_RAW)
                .outcome;
        };
        EXPECT_EQ(agree(), DecipherResultOutcome::PluginError);
        EXPECT_EQ(stepsWithoutTheApplication(card.log(), from), Steps{});

        // Control: with its PIN the same key signs, and is taken to the card
        // for the key agreement, which this card does not carry out.
        ASSERT_TRUE(card.plugin().depositPin(card.session(), kScenarioUserPin, kNewUserPin));
        from = card.log().size();
        EXPECT_TRUE(card.plugin().sign(card.session(), application.id, kHashToSign, SignMechanism::ECDSA_SHA384).ok());
        EXPECT_EQ(countOfInstruction(card.log(), from, 0x20), 1U);
        (void)agree();
        EXPECT_EQ(countOfInstruction(card.log(), from, 0x20), 2U);
    }
}

// The certificates of the signature DF are read whatever began the session:
// the first listing, and the one after a channel that ended and was
// established again, by this plugin or by the reader of a passport.
TEST(OpenscBothInterfaces, EveryCertificateIsReadUnderANewChannel)
{
    const auto passport = LibreSCRS::SmartCard::AppletAid{0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01};
    for (const auto& applet : {pkcs15Aid(), passport}) {
        ClaimedUnderSecureMessaging card("NewChannelReader", OpenscScriptedSdoCard{secondSuiteCardInUse()});
        ASSERT_TRUE(card.claim());
        const auto unreadable = [&] {
            std::size_t count = 0;
            const auto read = card.h.plugin->readCard(*card.live.session);
            EXPECT_TRUE(read.data.has_value());
            if (!read.data)
                return count;
            for (const auto& group : read.data->groups) {
                for (const auto& field : group.fields)
                    count += std::string(field.value.begin(), field.value.end()) == "(unreadable)" ? 1 : 0;
            }
            return count;
        };
        EXPECT_EQ(card.h.plugin->readCertificates(*card.live.session).size(), 4U);

        // The card ends the channel in the middle of a listing.
        card.script.answerInstead = [&](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (cmd.ins != 0xCB)
                return std::nullopt;
            card.live.channel->setState(ChannelState::Failed);
            return APDUResponse{{}, 0x69, 0x88};
        };
        (void)card.h.plugin->getPINList(*card.live.session);
        ASSERT_FALSE(card.live.session->hasLiveSecureChannel());
        card.script.answerInstead = nullptr;

        const auto reestablish = [&] {
            auto next = std::make_unique<FakeChannel>(applet, ChannelState::Open, /*carriesSm=*/true,
                                                      /*crossAppletReuse=*/true);
            card.live.channel = next.get();
            LibreSCRS::SmartCard::detail::ChannelInjector::installForTesting(
                *card.live.session, std::move(next),
                SmProtocolRequest{PaceRequest{LibreSCRS::Auth::PaceSecretKind::Can}});
            answerUnder(card.live.channel, card.script);
        };
        reestablish();
        EXPECT_EQ(card.h.plugin->readCertificates(*card.live.session).size(), 4U);
        EXPECT_TRUE(card.live.session->hasLiveSecureChannel());
        reestablish();
        EXPECT_EQ(unreadable(), 0U);
        EXPECT_TRUE(card.live.session->hasLiveSecureChannel());
    }
}

// Only the row that reads state has the DF of a file selected before the file,
// and only where the path of the file says which DF of the card that is.
TEST(OpenscBothInterfaces, TheDfOfAFileIsSelectedForItsRowAndFromAFullPath)
{
    UnboundSession<> f(OpenscScriptedSdoCard::onContact(secondSuiteCardInUse()));
    FakeChannel channel{pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true};
    answerUnder(&channel, f.script);
    const auto selections = [&](OpenSCSession& session) {
        const std::size_t from = f.script.log.size();
        EXPECT_TRUE(LibreSCRS::OpenSc::selectDfsOfFiles(session));
        return stepsFrom(f.script.log, from);
    };
    const auto report = LibreSCRS::OpenSc::runWithChannelPtr(
        *f.s, &channel, CancelToken{},
        [&](OpenSCSession& session) {
            std::array<sc_pkcs15_object_t*, 8> certificates{};
            const int count = sc_pkcs15_get_objects(session.p15card, SC_PKCS15_TYPE_CERT_X509, certificates.data(),
                                                    certificates.size());
            EXPECT_EQ(count, 4);
            // Reads the directories of the public keys, once.
            (void)selections(session);
            EXPECT_EQ(selections(session), Steps{"SELECT 0DF5"});

            session.rowReadsState = false;
            EXPECT_EQ(selections(session), Steps{});
            session.rowReadsState = true;

            for (int i = 0; i < count; ++i) {
                auto& path = static_cast<sc_pkcs15_cert_info_t*>(certificates[static_cast<std::size_t>(i)]->data)->path;
                if (path.len == 6 && path.value[2] == 0x0D) {
                    std::copy_n(path.value + 2, 4, path.value);
                    path.len = 4;
                }
            }
            EXPECT_EQ(selections(session), Steps{});
        },
        kNoHolderRelease);
    EXPECT_TRUE(report.ran);
}

// What a PIN of another DF grants is known only once that DF is read: a
// condition that names it is not asked before, in a listing of the PINs that
// begins in the signature DF, and in a listing of the keys that needs one PIN.
TEST(OpenscBothInterfaces, AConditionOnAPinOfAnotherDfIsNotAskedBeforeThatPinIsRead)
{
    auto state = cardWaitingForItsActivation();
    state.setAcl(0x0DF5, 0x12, {0x00, 0x2C, 0x03, 0x00, 0x05, 0x05, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0x05});
    auto rule = state.key(0x46).acl;
    rule[11] = 0x03;
    state.setAcl(0x0DF5, 0x46, rule);
    for (const Interface interface : {Interface::Contact, Interface::Pace}) {
        SCOPED_TRACE(interface == Interface::Contact ? "contact" : "PACE");
        CardOn card(interface, state);
        ASSERT_TRUE(card.claimed);
        EXPECT_EQ(card.plugin().getPINList(card.session()).size(), 3U);
        const auto keys = card.plugin().readKeys(card.session());
        ASSERT_EQ(keys.size(), 2U);
        EXPECT_TRUE(keyUnder(keys, kSignatureKeyId).activationPending);
        EXPECT_FALSE(keyUnder(keys, kSignatureKeyId).activatable);
        EXPECT_EQ(queriesFor(card.log(), 0x03), 0U);
    }
}

namespace {

/// A channel another plugin's Chip Authentication left on @p session, over
/// the card of @p script.
FakeChannel* installChipAuthentication(CardSession& session, OpenscScriptedSdoCard& script)
{
    auto owned = std::make_unique<FakeChannel>(
        LibreSCRS::SmartCard::AppletAid{0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01}, ChannelState::Open,
        /*carriesSm=*/true, /*crossAppletReuse=*/true);
    FakeChannel* channel = owned.get();
    LibreSCRS::SmartCard::detail::ChannelInjector::installForTesting(
        session, std::move(owned), SmProtocolRequest{LibreSCRS::SmartCard::ChipAuthRequest{}});
    answerUnder(channel, script);
    return channel;
}

/// How many times the card was bound: each binding reads the object directory once.
std::size_t bindings(const std::vector<APDUCommand>& log, std::size_t from)
{
    std::size_t count = 0;
    for (std::size_t i = from; i < log.size(); ++i)
        count += log[i].ins == 0xA4 && log[i].data.size() >= 2 && log[i].data[log[i].data.size() - 2] == 0x50 &&
                         log[i].data.back() == 0x31
                     ? 1
                     : 0;
    return count;
}

} // namespace

// A contact session on which another plugin opens secure messaging goes on
// under that channel: bound once more, and not again by the next operation.
TEST(OpenscBothInterfaces, AContactSessionGoesUnderTheChannelItIsGiven)
{
    ClaimedSecondSuiteCard card("ChipAuthReader", secondSuiteCardInUse());
    ASSERT_TRUE(card.claimed);
    const auto pins = card.h.plugin->getPINList(*card.session);
    ASSERT_EQ(pins.size(), 3U);

    FakeChannel* channel = installChipAuthentication(*card.session, card.script);
    std::size_t from = card.script.log.size();
    EXPECT_EQ(card.h.plugin->getPINList(*card.session), pins);
    EXPECT_EQ(bindings(card.script.log, from), 1U);
    EXPECT_EQ(card.h.plugin->readCertificates(*card.session).size(), 4U);
    EXPECT_EQ(card.h.plugin->readKeys(*card.session).size(), 2U);
    EXPECT_EQ(bindings(card.script.log, from), 1U) << "a later operation bound the card again";
    EXPECT_EQ(static_cast<std::size_t>(channel->transmits()), card.script.log.size() - from)
        << "a command went around the channel";
    EXPECT_TRUE(card.session->hasLiveSecureChannel());
}

// A step on such a session runs whole under that channel, which stays live;
// a key operation after it still needs its PIN.
TEST(OpenscBothInterfaces, AStepOnAContactSessionRunsUnderTheChannelItIsGiven)
{
    using LibreSCRS::TestSupport::kScenarioUserPin;
    ClaimedSecondSuiteCard card("ChipAuthStepReader", cardInUseWhoseUserPinChangesFreely());
    ASSERT_TRUE(card.claimed);
    const KeyId application = card.keyUnder(0x47);

    const FakeChannel* channel = installChipAuthentication(*card.session, card.script);
    const std::size_t from = card.script.log.size();
    EXPECT_EQ(card.h.plugin->changePIN(*card.session, kScenarioUserPin, userPinValue(), kNewUserPin).outcome,
              PINResultOutcome::Ok);
    EXPECT_EQ(card.script.card.pin(0x86).value, bytesOf(kNewUserPin.view()));
    EXPECT_EQ(card.count(0x20, from), 1U);
    EXPECT_FALSE(card.h.plugin->sign(*card.session, application, kHashToSign, SignMechanism::ECDSA_SHA384).ok());
    EXPECT_EQ(card.count(0x22, from) + card.count(0x2A, from), 0U);
    EXPECT_EQ(static_cast<std::size_t>(channel->transmits()), card.script.log.size() - from)
        << "a command went around the channel";
    EXPECT_TRUE(card.session->hasLiveSecureChannel());
}

// The row of the card outlives the binding it was learned from.
TEST(OpenscBothInterfaces, AResetContactSessionGoesUnderTheChannelItIsGiven)
{
    UnboundSession<> f(OpenscScriptedSdoCard::onContact(secondSuiteCardInUse()));
    ASSERT_TRUE(LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [](OpenSCSession&) {}).ran);
    f.s->resetCardState();
    const FakeChannel* channel = installChipAuthentication(*f.session, f.script);
    bool underChannel = false;
    EXPECT_TRUE(LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& session) {
                    underChannel = session.bridge->data.channel != nullptr;
                }).ran);
    EXPECT_TRUE(underChannel);
    EXPECT_GT(channel->transmits(), 0);
}

// Only the row that reads state follows the channel; the others stay on
// their raw path, and stay bound.
TEST(OpenscBothInterfaces, TheOtherRowsKeepTheirPath)
{
    UnboundSession<CardEdgeScript> f(CardEdgeScript{}, BoundCardEdge::atr());
    ASSERT_TRUE(LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [](OpenSCSession&) {}).ran);
    const auto* bound = f.s->card;
    OpenscScriptedSdoCard unused;
    const FakeChannel* channel = installChipAuthentication(*f.session, unused);
    bool raw = false;
    EXPECT_TRUE(LibreSCRS::OpenSc::runUnderChannel(*f.session, *f.s, CancelToken{}, [&](OpenSCSession& inside) {
                    raw = inside.bridge->data.channel == nullptr;
                    EXPECT_STREQ(inside.card->driver->short_name, "srbeid");
                }).ran);
    EXPECT_TRUE(raw);
    EXPECT_EQ(f.s->card, bound) << "the card was bound again";
    EXPECT_EQ(channel->transmits(), 0);
}

// One operation is all the listing is given: the second runs over another
// channel, and there is no third.
TEST(OpenscBothInterfaces, AListingIsRepeatedOnce)
{
    auto state = secondSuiteCardInUse();
    state.removeAuthState(0x0DF5, 0x29);
    for (const bool secondEndsToo : {false, true}) {
        SCOPED_TRACE(secondEndsToo);
        UnboundSession<> f(OpenscScriptedSdoCard::onContact(state));
        std::vector<std::unique_ptr<FakeChannel>> channels;
        std::size_t discarded = 0;
        std::vector<LibreSCRS::Plugin::PinStatusEntry> pins;
        LibreSCRS::OpenSc::listWithOneRepeat(
            [&](const std::function<void(OpenSCSession&)>& body) {
                channels.push_back(std::make_unique<FakeChannel>(pkcs15Aid(), ChannelState::Open, /*carriesSm=*/true));
                answerUnder(channels.back().get(), f.script);
                return LibreSCRS::OpenSc::runWithChannelPtr(*f.s, channels.back().get(), CancelToken{}, body,
                                                            kNoHolderRelease);
            },
            [&] { ++discarded; },
            [&](OpenSCSession& session, const LibreSCRS::OpenSc::KeyTableSources& sources) {
                // The repeat asks no question that could end the channel again.
                EXPECT_EQ(sources.refreshPinInfo == nullptr, channels.size() == 2U);
                pins = LibreSCRS::OpenSc::pinListOf(session, sources);
                if (secondEndsToo)
                    channels.back()->setState(ChannelState::Failed);
            });
        EXPECT_EQ(channels.size(), 2U);
        EXPECT_EQ(discarded, 1U);
        if (!secondEndsToo) {
            EXPECT_EQ(channels.back()->state(), ChannelState::Open);
        }
        ASSERT_EQ(pins.size(), 3U);
        for (const auto& pin : pins)
            EXPECT_TRUE(pin.retriesLeft.has_value()) << pin.label;
        EXPECT_EQ(queriesFor(f.script.log, 0x29), 1U);
    }
}

// A card that does not hold the state a condition names answers the question
// for it in plain. The listing is then made once more, without the questions
// and under what the session has left, and is whole; the unblocks are the
// directory's, as they would be with the answer. A step ends in an error and
// presents nothing.
TEST(OpenscBothInterfaces, AListingThatLosesItsChannelIsMadeOnceMoreWithoutTheQuestions)
{
    auto state = secondSuiteCardInUse();
    state.removeAuthState(0x0DF5, 0x29);
    {
        ClaimedSecondSuiteCard card("RepeatReader", state);
        ASSERT_TRUE(card.claimed);
        (void)installChipAuthentication(*card.session, card.script);
        const auto pins = card.h.plugin->getPINList(*card.session);
        ASSERT_EQ(pins.size(), 3U);
        for (const auto& pin : pins)
            EXPECT_TRUE(pin.retriesLeft.has_value()) << pin.label;
        const auto styleOf = [&](const LibreSCRS::Plugin::PinId& id) {
            const auto* pin = listedUnder(pins, id);
            return pin != nullptr && pin->unblockable ? pin->unblockStyle : LibreSCRS::Plugin::UnblockStyle::Unknown;
        };
        EXPECT_EQ(styleOf(LibreSCRS::TestSupport::kScenarioUserPin), LibreSCRS::Plugin::UnblockStyle::UnblockAndChange);
        EXPECT_EQ(styleOf(LibreSCRS::TestSupport::kScenarioSignaturePin), LibreSCRS::Plugin::UnblockStyle::ResetOnly);
        EXPECT_FALSE(card.session->activatedProtocol().has_value());
        EXPECT_EQ(queriesFor(card.script.log, 0x29), 1U);
    }
    {
        CardOn card(Interface::Pace, state);
        card.endsItsChannel = true;
        ASSERT_TRUE(card.claimed);
        card.script().card.setRetries(0x92, 0);
        const auto result =
            card.plugin().unblockPIN(card.session(), LibreSCRS::TestSupport::kScenarioSignaturePin,
                                     LibreSCRS::TestSupport::kScenarioUnblockingCode, unblockingCode(), {});
        EXPECT_EQ(result.outcome, PINResultOutcome::PluginError);
        EXPECT_EQ(countOfInstruction(card.log(), 0, 0x20), 0U);
        EXPECT_EQ(card.script().card.pin(0x93).usesLeft, 24);
        EXPECT_EQ(card.pace->plainCommands, 0U);
    }
}

// A question that listing leaves unsent stays open by itself: what the PINs
// that were read say about the other conditions stands. Leaving transport
// mode is offered as in the first listing, and is not where the key is
// activated in that mode alone.
TEST(OpenscBothInterfaces, AnUnsentQuestionLeavesTheOtherConditionsDecided)
{
    constexpr std::uint8_t signatureKey = 0x46;
    constexpr std::size_t activationCondition = 11;
    for (const bool strandsTheKey : {false, true}) {
        SCOPED_TRACE(strandsTheKey);
        auto state = secondSuiteCardWithItsFiles();
        if (strandsTheKey) {
            const auto transportIdentifier = state.pin(0x92).transportAuthId;
            auto rule = state.key(signatureKey).acl;
            rule.at(activationCondition) = transportIdentifier;
            state.setAcl(0x0DF5, signatureKey, rule);
            state.removeAuthState(0x0DF5, transportIdentifier);
        }
        ClaimedSecondSuiteCard card(strandsTheKey ? "StrandedReader" : "TransportReader", state);
        ASSERT_TRUE(card.claimed);
        const auto offered = [&] {
            const auto pins = card.h.plugin->getPINList(*card.session);
            const auto* signature = listedUnder(pins, LibreSCRS::TestSupport::kScenarioSignaturePin);
            EXPECT_TRUE(signature != nullptr && signature->state == LibreSCRS::Plugin::PinState::Transport);
            return signature != nullptr && signature->activatable;
        };
        ASSERT_EQ(offered(), !strandsTheKey);
        ASSERT_EQ(queriesFor(card.script.log, 0x29), 1U) << "a listing has a question to send";

        FakeChannel* channel = installChipAuthentication(*card.session, card.script);
        bool ended = false;
        card.script.answerInstead = [&](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (ended || cmd.ins != 0xCB)
                return std::nullopt;
            ended = true;
            channel->setState(ChannelState::Failed);
            return APDUResponse{{}, 0x69, 0x88};
        };
        EXPECT_EQ(offered(), !strandsTheKey);
        EXPECT_TRUE(ended);
        EXPECT_EQ(queriesFor(card.script.log, 0x29), 1U) << "the repeated listing sent the question";
    }
}

// The listing made once more sends no question, and needs none for a key
// whose activation a PIN that was read grants directly.
TEST(OpenscBothInterfaces, AKeyItsPinActivatesIsOfferedInTheRepeatedListingToo)
{
    ClaimedSecondSuiteCard card("RepeatedKeysReader", cardWaitingForItsActivation());
    ASSERT_TRUE(card.claimed);
    ASSERT_TRUE(keyUnder(card.h.plugin->readKeys(*card.session), kSignatureKeyId).activatable);

    FakeChannel* channel = installChipAuthentication(*card.session, card.script);
    bool ended = false;
    card.script.answerInstead = [&](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (ended || cmd.ins != 0xCB)
            return std::nullopt;
        ended = true;
        channel->setState(ChannelState::Failed);
        return APDUResponse{{}, 0x69, 0x88};
    };
    const auto keys = card.h.plugin->readKeys(*card.session);
    EXPECT_TRUE(ended);
    ASSERT_EQ(keys.size(), 2U);
    EXPECT_TRUE(keyUnder(keys, kSignatureKeyId).activationPending);
    EXPECT_TRUE(keyUnder(keys, kSignatureKeyId).activatable);
}

// ── one key and its PIN before it is used ───────────────────────────────────
//
// A host about to use a key needs the state of that key and of its PIN, not of
// every key and PIN. The plugin reads those two and nothing else, and answers
// only when both reads say what the listings would.

namespace {

using LibreSCRS::Plugin::KeyUse;
using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinState;
using LibreSCRS::Plugin::PinStatusEntry;

/// The fields KeyUse::pin promises, against the PIN list's own entry.
void expectPinAsListed(const PinStatusEntry& read, const PinStatusEntry& listed)
{
    EXPECT_EQ(read.id, listed.id);
    EXPECT_EQ(read.label, listed.label);
    EXPECT_EQ(read.kind, listed.kind);
    EXPECT_EQ(read.state, listed.state);
    EXPECT_EQ(read.retriesLeft, listed.retriesLeft);
    EXPECT_EQ(read.retriesMax, listed.retriesMax);
    EXPECT_EQ(read.usesLeft, listed.usesLeft);
    EXPECT_EQ(read.usesMax, listed.usesMax);
    EXPECT_EQ(read.unblocksLeft, listed.unblocksLeft);
    EXPECT_EQ(read.minLength, listed.minLength);
    EXPECT_EQ(read.maxLength, listed.maxLength);
    EXPECT_EQ(read.protects, listed.protects);
}

/// Every field the card was not asked for holds its default.
void expectNoStepOffered(const PinStatusEntry& read)
{
    const PinStatusEntry none;
    EXPECT_EQ(read.canChange, none.canChange);
    EXPECT_EQ(read.activatable, none.activatable);
    EXPECT_EQ(read.unblockable, none.unblockable);
    EXPECT_EQ(read.unblockedBy, none.unblockedBy);
    EXPECT_EQ(read.unblockStyle, none.unblockStyle);
    EXPECT_EQ(read.recovery, none.recovery);
    EXPECT_EQ(read.blockedGuidance, none.blockedGuidance);
    EXPECT_EQ(read.probeSafe, none.probeSafe);
}

/// The new card whose signature key is active while its PIN is still in
/// transport mode.
LibreSCRS::TestSupport::ScriptedSdoCard cardWithAnActiveKeyInTransportMode()
{
    auto card = secondSuiteCardWithItsFiles();
    card.setKeyLcs(::pkcs15::kSdoLifeCycleActive);
    return card;
}

/// The card in use whose signature PIN has no tries left.
LibreSCRS::TestSupport::ScriptedSdoCard cardInUseWithTheSignaturePinBlocked()
{
    auto card = secondSuiteCardInUse();
    card.setRetries(0x92, 0);
    return card;
}

/// The id of the signature key and of the application key of these cards.
struct KeyIds
{
    KeyId signature;
    KeyId application;
};

KeyIds keyIdsOfTheCard()
{
    static const KeyIds ids = [] {
        CardOn card(Interface::Contact, secondSuiteCardInUse());
        return KeyIds{card.keyUnder(0x46), card.keyUnder(0x47)};
    }();
    return ids;
}

/// The keys of @ref SecondSuiteKeys with the table kept and what building it
/// asked forgotten.
struct KeysReadyForUse : SecondSuiteKeys
{
    KeysReadyForUse()
    {
        const auto keys = tableKeys();
        signature = keyUnder(keys, kSignatureKeyId);
        application = keyUnder(keys, kApplicationKeyId);
        forgetTheQuestions();
    }

    static void forgetTheQuestions()
    {
        InjectedStateReads::pinsAsked.clear();
        InjectedStateReads::keysAsked.clear();
    }

    [[nodiscard]] std::optional<KeyUse> use(const KeyId& key)
    {
        return LibreSCRS::OpenSc::keyUseOf(*s, sources, key);
    }

    /// The directory's record of the PIN @p reference.
    [[nodiscard]] sc_pkcs15_auth_info_t& pinRecord(int reference) const
    {
        for (sc_pkcs15_object_t* object : objectsOfType(SC_PKCS15_TYPE_AUTH_PIN)) {
            auto* info = static_cast<sc_pkcs15_auth_info_t*>(object->data);
            if (info->attrs.pin.reference == reference)
                return *info;
        }
        std::abort();
    }

    KeyData signature;
    KeyData application;
};

} // namespace

// The two keys of the card in use, on each interface: the key, then its PIN,
// each DF selected once. The signature key and its PIN share a DF; the key of
// the application and the user PIN do not.
TEST(OpenscKeyUse, OnlyTheKeyAndItsPinAreRead)
{
    for (const Interface interface : {Interface::Contact, Interface::Pace}) {
        SCOPED_TRACE(interface == Interface::Contact ? "contact" : "PACE");
        CardOn card(interface, secondSuiteCardInUse());
        ASSERT_TRUE(card.claimed);
        const KeyId signature = card.keyUnder(0x46), application = card.keyUnder(0x47);

        std::size_t from = card.log().size();
        EXPECT_TRUE(card.plugin().readKeyUse(card.session(), signature).has_value());
        EXPECT_EQ(stepsWithoutTheApplication(card.log(), from),
                  (Steps{"SELECT 0DF5", "DOCP 46", "DOCP 12", "DOUP 12"}));

        from = card.log().size();
        EXPECT_TRUE(card.plugin().readKeyUse(card.session(), application).has_value());
        EXPECT_EQ(stepsWithoutTheApplication(card.log(), from),
                  (Steps{"SELECT 5015", "DOCP 47", "SELECT MF", "DOCP 06", "DOUP 06"}));

        // Nothing is kept from one call to the next.
        from = card.log().size();
        EXPECT_TRUE(card.plugin().readKeyUse(card.session(), signature).has_value());
        EXPECT_EQ(stepsWithoutTheApplication(card.log(), from),
                  (Steps{"SELECT 0DF5", "DOCP 46", "DOCP 12", "DOUP 12"}));
    }
}

// What is read of one key and its PIN is what the two listings say of them,
// for a PIN that is ready, blocked or in transport mode. A key that waits for
// its activation has no answer, and neither listing is touched by the read.
TEST(OpenscKeyUse, TheKeyAndItsPinAreAsTheListingsSay)
{
    auto cards = cardsOfBothInterfaces();
    cards.emplace_back("active key, PIN in transport mode", cardWithAnActiveKeyInTransportMode);
    cards.emplace_back("in use, signature PIN blocked", cardInUseWithTheSignaturePinBlocked);
    std::set<PinState> states;
    std::size_t waiting = 0;
    for (const auto& [name, state] : cards) {
        for (const Interface interface : {Interface::Contact, Interface::Pace}) {
            SCOPED_TRACE(std::format("{}, {}", name, interface == Interface::Contact ? "contact" : "PACE"));
            CardOn card(interface, state());
            ASSERT_TRUE(card.claimed);
            const auto keys = card.plugin().readKeys(card.session());
            const auto pins = card.plugin().getPINList(card.session());
            ASSERT_EQ(keys.size(), 2U);
            for (const auto& key : keys) {
                SCOPED_TRACE(key.label);
                const auto use = card.plugin().readKeyUse(card.session(), key.id);
                if (key.activationPending) {
                    ++waiting;
                    EXPECT_FALSE(use.has_value());
                    continue;
                }
                ASSERT_TRUE(use.has_value());
                EXPECT_EQ(use->key, key);
                ASSERT_TRUE(use->pin.has_value() && key.pin.has_value());
                const auto* listed = listedUnder(pins, *key.pin);
                ASSERT_NE(listed, nullptr);
                expectPinAsListed(*use->pin, *listed);
                states.insert(use->pin->state);
            }
        }
    }
    EXPECT_EQ(states, (std::set<PinState>{PinState::Operational, PinState::Transport, PinState::Blocked}))
        << "rig: a state of a PIN was not covered";
    EXPECT_GT(waiting, 0U) << "rig: no key waited for its activation";
}

// Every command of a read, from the second read in a row and from one after a
// signature, on each interface: the application is not selected for it.
TEST(OpenscKeyUse, NoReadSelectsTheApplicationFirst)
{
    const Steps shared{"SELECT 0DF5", "DOCP 46", "DOCP 12", "DOUP 12"};
    const Steps apart{"SELECT 5015", "DOCP 47", "SELECT MF", "DOCP 06", "DOUP 06"};
    for (const Interface interface : {Interface::Contact, Interface::Pace}) {
        SCOPED_TRACE(interface == Interface::Contact ? "contact" : "PACE");
        CardOn card(interface, secondSuiteCardInUse());
        ASSERT_TRUE(card.claimed);
        const KeyId signature = card.keyUnder(0x46), application = card.keyUnder(0x47);
        const auto read = [&](const KeyId& key) {
            const std::size_t from = card.log().size();
            EXPECT_TRUE(card.plugin().readKeyUse(card.session(), key).has_value());
            return stepsFrom(card.log(), from);
        };
        (void)read(application);
        EXPECT_EQ(read(application), apart);
        EXPECT_EQ(read(signature), shared);
        EXPECT_EQ(read(signature), shared);

        ASSERT_TRUE(card.plugin().depositPin(card.session(), kSecondSuiteSignaturePin, kSignaturePinInUse));
        const auto signedHash =
            card.plugin().sign(card.session(), signature, kHashToSign, LibreSCRS::Plugin::SignMechanism::ECDSA_SHA384);
        ASSERT_EQ(signedHash.outcome, LibreSCRS::Plugin::SignResultOutcome::Ok);
        EXPECT_EQ(read(signature), shared);
        EXPECT_EQ(read(application), apart);
    }
}

// The passport application is the selected one when the read begins: each file
// is still reached from the root, by the same commands. The passport's reader
// then selects its application again.
TEST(OpenscKeyUse, AReadAfterThePassportStartsFromTheRoot)
{
    CardOn card(Interface::Pace, secondSuiteCardInUse());
    ASSERT_TRUE(card.claimed);
    const KeyId signature = card.keyUnder(0x46), application = card.keyUnder(0x47);
    const Steps passportSelected{"SELECT application"};
    const auto passportSteps = [&card] {
        const std::size_t from = card.log().size();
        readAPassportOn(card);
        return stepsFrom(card.log(), from);
    };
    const auto readSteps = [&card](const KeyId& key) {
        const std::size_t from = card.log().size();
        EXPECT_TRUE(card.plugin().readKeyUse(card.session(), key).has_value());
        return stepsFrom(card.log(), from);
    };
    EXPECT_EQ(passportSteps(), passportSelected);
    EXPECT_EQ(passportSteps(), Steps{}) << "rig: the passport application is not the selected one";
    EXPECT_EQ(readSteps(signature), (Steps{"SELECT 0DF5", "DOCP 46", "DOCP 12", "DOUP 12"}));
    EXPECT_EQ(passportSteps(), passportSelected);
    EXPECT_EQ(readSteps(application), (Steps{"SELECT 5015", "DOCP 47", "SELECT MF", "DOCP 06", "DOUP 06"}));
    EXPECT_EQ(passportSteps(), passportSelected);
}

// The read leaves the application, and what follows it on the same tunnel
// selects the application by itself and comes to what it always does.
TEST(OpenscKeyUse, WhatFollowsAReadSelectsTheApplicationItself)
{
    CardOn card(Interface::Pace, secondSuiteCardInUse());
    ASSERT_TRUE(card.claimed);
    const KeyId application = card.keyUnder(0x47), signature = card.keyUnder(0x46);
    const auto keys = card.plugin().readKeys(card.session());
    const auto pins = card.plugin().getPINList(card.session());
    ASSERT_EQ(keys.size(), 2U);
    ASSERT_FALSE(pins.empty());
    const auto afterARead = [&](const char* what, const auto& operation) {
        SCOPED_TRACE(what);
        ASSERT_TRUE(card.plugin().readKeyUse(card.session(), application).has_value());
        const std::size_t from = card.log().size();
        operation();
        const auto steps = stepsFrom(card.log(), from);
        ASSERT_FALSE(steps.empty());
        EXPECT_EQ(steps.front(), "SELECT application");
    };
    afterARead("the keys", [&] { EXPECT_EQ(card.plugin().readKeys(card.session()), keys); });
    afterARead("the PINs", [&] { EXPECT_EQ(card.plugin().getPINList(card.session()), pins); });
    afterARead("a signature", [&] {
        ASSERT_TRUE(card.plugin().depositPin(card.session(), kSecondSuiteSignaturePin, kSignaturePinInUse));
        EXPECT_EQ(card.plugin()
                      .sign(card.session(), signature, kHashToSign, LibreSCRS::Plugin::SignMechanism::ECDSA_SHA384)
                      .outcome,
                  LibreSCRS::Plugin::SignResultOutcome::Ok);
    });
}

// The tunnel is gone before the read, or ends in it. The read starts no other
// and asks nobody for the card access number: that is for the listings, which
// the control shows would ask.
TEST(OpenscKeyUse, ATunnelThatIsGoneIsNotReplacedByTheRead)
{
    for (const bool endsInTheRead : {false, true}) {
        SCOPED_TRACE(endsInTheRead ? "ends in the read" : "gone before it");
        CardOn card(Interface::Pace, secondSuiteCardInUse());
        card.endsItsChannel = true;
        ASSERT_TRUE(card.claimed);
        const KeyId signature = card.keyUnder(0x46);
        // The card is there but refuses the read of its capabilities, so an
        // activation goes on to ask for the number.
        int plain = 0;
        LibreSCRS::SmartCard::Internal::connectionOf(card.session()).setTransmitFilter([&plain](const APDUCommand&) {
            ++plain;
            return sw(0x69, 0x82);
        });
        int prompts = 0;
        card.session().setCredentialProvider([&prompts](const LibreSCRS::Auth::AuthRequirement&) {
            ++prompts;
            return LibreSCRS::Auth::CredentialResult::cancelled();
        });
        if (endsInTheRead) {
            card.script().answerInstead = [&](const APDUCommand& cmd) -> std::optional<APDUResponse> {
                if (stepOf(cmd) != "DOCP 46")
                    return std::nullopt;
                card.script().answeredInPlain = true;
                return APDUResponse{{}, 0x69, 0x88};
            };
        } else {
            card.session().clearActiveChannel();
        }
        const std::size_t from = card.log().size();

        EXPECT_FALSE(card.plugin().readKeyUse(card.session(), signature).has_value());

        EXPECT_EQ(stepsFrom(card.log(), from), (endsInTheRead ? Steps{"SELECT 0DF5", "DOCP 46"} : Steps{}));
        EXPECT_EQ(plain, 0);
        EXPECT_EQ(prompts, 0);
        EXPECT_FALSE(card.session().channelState().has_value()) << "the failed channel stayed on the session";

        EXPECT_TRUE(card.plugin().readKeys(card.session()).empty());
        EXPECT_GT(prompts, 0) << "rig: a listing does not ask for the number";
    }
}

// A card bound on the contact interface, and then a channel: the card has to be
// bound again under it, which the listings do. The read costs nothing until
// then.
TEST(OpenscKeyUse, ACardNotBoundUnderItsChannelIsNotRead)
{
    ClaimedSecondSuiteCard card("KeyUseLateChannelReader", secondSuiteCardInUse());
    ASSERT_TRUE(card.claimed);
    const KeyId signature = card.keyUnder(0x46);
    ASSERT_TRUE(card.h.plugin->readKeyUse(*card.session, signature).has_value());
    (void)installChipAuthentication(*card.session, card.script);
    const std::size_t from = card.script.log.size();

    EXPECT_FALSE(card.h.plugin->readKeyUse(*card.session, signature).has_value());

    EXPECT_EQ(stepsFrom(card.script.log, from), Steps{});
    EXPECT_EQ(card.h.plugin->readKeys(*card.session).size(), 2U);
    EXPECT_TRUE(card.h.plugin->readKeyUse(*card.session, signature).has_value());
}

// What can be done about the PIN was not asked, so nothing is offered: this
// card refuses the change of its user PIN, which its family allows.
TEST(OpenscKeyUse, NoStepIsOfferedForThePin)
{
    for (const Interface interface : {Interface::Contact, Interface::Pace}) {
        SCOPED_TRACE(interface == Interface::Contact ? "contact" : "PACE");
        auto state = secondSuiteCardInUse();
        state.setAcl(LibreSCRS::TestSupport::ScriptedSdoCard::kMf, 0x06, {0x00, 0xFF, 0x13, 0x00, 0x0C});
        CardOn card(interface, std::move(state));
        ASSERT_TRUE(card.claimed);
        const KeyId application = card.keyUnder(0x47);
        const auto pins = card.plugin().getPINList(card.session());
        const auto* listed = listedUnder(pins, kSecondSuiteUserPin);
        ASSERT_NE(listed, nullptr);
        ASSERT_FALSE(listed->canChange) << "rig: the card allows the change";

        const auto use = card.plugin().readKeyUse(card.session(), application);

        ASSERT_TRUE(use && use->pin);
        expectNoStepOffered(*use->pin);
    }
    CardOn transport(Interface::Contact, cardWithAnActiveKeyInTransportMode());
    ASSERT_TRUE(transport.claimed);
    const auto use = transport.plugin().readKeyUse(transport.session(), transport.keyUnder(0x46));
    ASSERT_TRUE(use && use->pin);
    ASSERT_EQ(use->pin->state, PinState::Transport);
    expectNoStepOffered(*use->pin);
}

// A PIN another PIN's record names as its protector is an unblocking code by
// the rule of the PIN list. That is seen only over every record, so it must
// hold here too, where one PIN is read.
TEST(OpenscKeyUse, ThePinsKindIsJudgedOverEveryPin)
{
    expectThePinDirectoryIsTheMeasuredOne();
    PinDirectory directory;
    directory.signature = LibreSCRS::TestSupport::pinRecordWithProtector("Signature PIN", 0x22, 0x92, 0x48,
                                                                         {0x3F, 0x00, 0x0D, 0xF5}, {0x06}, {6, 6, 10});
    auto state = secondSuiteCardInUse();
    state.files[kAuthenticationObjectDirectory] = directory.file();
    ClaimedSecondSuiteCard card("KindReader", state);
    ASSERT_TRUE(card.claimed);
    const KeyId application = card.keyUnder(0x47);
    const auto pins = card.h.plugin->getPINList(*card.session);
    const auto* listed = listedUnder(pins, kSecondSuiteUserPin);
    ASSERT_NE(listed, nullptr);
    ASSERT_EQ(listed->kind, PinKind::Puk) << "rig: the record names no protector";

    const auto use = card.h.plugin->readKeyUse(*card.session, application);

    ASSERT_TRUE(use && use->pin);
    expectPinAsListed(*use->pin, *listed);
}

// Only an active key has an answer, and one whose object shows no life cycle
// is active: the key of the application is such a key on the measured card.
// For every other life cycle, a value without a rule among them, the PIN is
// not even read.
TEST(OpenscKeyUse, OnlyAnActiveKeyHasAnAnswer)
{
    constexpr int notShown = -1;
    for (const int lifeCycle : {0x05, notShown}) {
        SCOPED_TRACE(lifeCycle);
        KeysReadyForUse card;
        InjectedStateReads::keyAnswers[0x46] = {SC_SUCCESS, lifeCycle};
        const auto use = card.use(card.signature.id);
        ASSERT_TRUE(use.has_value());
        EXPECT_EQ(use->key, card.signature);
        ASSERT_TRUE(use->pin.has_value());
        EXPECT_EQ(use->pin->id, kSecondSuiteSignaturePin);
        EXPECT_EQ(InjectedStateReads::keysAsked.size(), 1U);
        EXPECT_EQ(InjectedStateReads::pinsAsked, (std::vector<int>{0x92}));
    }
    for (const int lifeCycle : {0x03, 0x04, 0x0F, 0x00, 0x01, 0x07}) {
        SCOPED_TRACE(lifeCycle);
        KeysReadyForUse card;
        InjectedStateReads::keyAnswers[0x46] = {SC_SUCCESS, lifeCycle};
        EXPECT_FALSE(card.use(card.signature.id).has_value());
        EXPECT_EQ(InjectedStateReads::keysAsked.size(), 1U);
        EXPECT_TRUE(InjectedStateReads::pinsAsked.empty()) << "the PIN of a key that cannot be used was read";
    }

    const auto measured = secondSuiteCardInUse();
    ASSERT_FALSE(measured.objects.at(0x5015).at(0x47).lifeCycle.has_value()) << "rig: that key shows a life cycle";
    CardOn card(Interface::Contact, measured);
    ASSERT_TRUE(card.claimed);
    const auto use = card.plugin().readKeyUse(card.session(), card.keyUnder(0x47));
    ASSERT_TRUE(use && use->pin);
    EXPECT_EQ(use->pin->state, PinState::Operational);
    EXPECT_EQ(use->pin->retriesLeft, 3);
}

// Any of the three reads refused by the card, and the PIN read as inactive:
// no answer, and nothing after the read that failed. The next call answers.
TEST(OpenscKeyUse, AReadThatFailsLeavesNoAnswer)
{
    CardOn card(Interface::Contact, secondSuiteCardInUse());
    ASSERT_TRUE(card.claimed);
    const KeyId signature = card.keyUnder(0x46);
    const Steps whole{"SELECT 0DF5", "DOCP 46", "DOCP 12", "DOUP 12"};
    for (std::size_t refused = 1; refused < whole.size(); ++refused) {
        SCOPED_TRACE(whole[refused]);
        card.script().answerInstead = [&](const APDUCommand& cmd) -> std::optional<APDUResponse> {
            if (stepOf(cmd) != whole[refused])
                return std::nullopt;
            return APDUResponse{{}, 0x6F, 0x00};
        };
        std::size_t from = card.log().size();
        EXPECT_FALSE(card.plugin().readKeyUse(card.session(), signature).has_value());
        EXPECT_EQ(stepsWithoutTheApplication(card.log(), from),
                  Steps(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(refused) + 1));

        card.script().answerInstead = nullptr;
        EXPECT_TRUE(card.plugin().readKeyUse(card.session(), signature).has_value());
    }

    KeysReadyForUse inactive;
    InjectedStateReads::pinAnswers[0x92] = SC_ERROR_REF_DATA_NOT_USABLE;
    EXPECT_FALSE(inactive.use(inactive.signature.id).has_value());
    EXPECT_EQ(InjectedStateReads::pinsAsked, (std::vector<int>{0x92}));
}

// What the table and the directory already refuse is asked about at no cost:
// not the key, though the key alone could have been read.
TEST(OpenscKeyUse, WhatCannotBeAnsweredIsNotAsked)
{
    struct Case
    {
        const char* name;
        void (*change)(KeysReadyForUse&);
    };
    const Case cases[] = {
        {"no such key", [](KeysReadyForUse& card) { card.application.id = KeyId{}; }},
        {"two keys under one id",
         [](KeysReadyForUse& card) {
             card.s->keyTable->keys.push_back(card.application);
             card.s->keyObjects.push_back(card.keyObject(kApplicationKeyId));
         }},
        {"the protection is unknown",
         [](KeysReadyForUse& card) {
             for (auto& key : card.s->keyTable->keys) {
                 key.protection = KeyProtection::Unknown;
                 key.pin.reset();
             }
         }},
        {"two PINs under one id", [](KeysReadyForUse& card) { card.pinRecord(0x93).attrs.pin.reference = 0x86; }},
        {"a PIN that cannot be asked about",
         [](KeysReadyForUse& card) { card.pinRecord(0x86).auth_type = SC_PKCS15_PIN_AUTH_TYPE_BIOMETRIC; }},
        {"a key without a DF",
         [](KeysReadyForUse& card) {
             auto* info = static_cast<sc_pkcs15_prkey_info_t*>(card.keyObject(kApplicationKeyId)->data);
             info->path.len = 2;
         }},
        {"no table", [](KeysReadyForUse& card) { card.forgetTheTable(); }},
    };
    for (const auto& [name, change] : cases) {
        SCOPED_TRACE(name);
        KeysReadyForUse card;
        ASSERT_TRUE(card.use(card.application.id).has_value()) << "rig: the key has no answer as it is";
        ASSERT_EQ(InjectedStateReads::keysAsked.size(), 1U);
        ASSERT_EQ(InjectedStateReads::pinsAsked.size(), 1U);
        KeysReadyForUse::forgetTheQuestions();
        change(card);
        const std::size_t from = card.script.log.size();

        EXPECT_FALSE(card.use(card.application.id).has_value());
        EXPECT_TRUE(InjectedStateReads::keysAsked.empty());
        EXPECT_TRUE(InjectedStateReads::pinsAsked.empty());
        EXPECT_EQ(stepsFrom(card.script.log, from), Steps{});
    }
}

// Before the keys were listed there is nothing to answer from: the card gets
// no command, no transaction is taken, and no card access number is asked for,
// though the channel is gone and a listing would ask. A key the table does
// not name costs as little.
TEST(OpenscKeyUse, WithoutAKeptTableNoChannelIsOpened)
{
    const KeyIds ids = keyIdsOfTheCard();
    {
        SCOPED_TRACE("contact");
        ClaimedSecondSuiteCard card("NoTableReader", secondSuiteCardInUse());
        ASSERT_TRUE(card.claimed);
        int transactions = 0;
        LibreSCRS::SmartCard::Internal::connectionOf(*card.session)
            .setDetachedTransactionReleaseObserver([&transactions] { ++transactions; });
        const std::size_t from = card.script.log.size();
        EXPECT_FALSE(card.h.plugin->readKeyUse(*card.session, ids.signature).has_value());
        EXPECT_EQ(stepsFrom(card.script.log, from), Steps{});
        EXPECT_EQ(transactions, 0);

        EXPECT_FALSE(card.h.plugin->readCertificates(*card.session).empty());
        EXPECT_GT(transactions, 0) << "rig: a run is not seen";
        EXPECT_TRUE(card.h.plugin->readKeyUse(*card.session, ids.signature).has_value());

        // Nor is one opened for a key the kept table does not name.
        transactions = 0;
        EXPECT_FALSE(card.h.plugin->readKeyUse(*card.session, KeyId{}).has_value());
        EXPECT_EQ(transactions, 0);
    }
    {
        SCOPED_TRACE("contactless, the channel gone");
        ClaimedUnderSecureMessaging card("NoTableSmReader", OpenscScriptedSdoCard{secondSuiteCardInUse()});
        ASSERT_TRUE(card.claim());
        card.live.session->clearActiveChannel();
        card.live.channel = nullptr; // destroyed with the tunnel
        // The card is there but refuses the read of its capabilities, so an
        // activation goes on to ask for the number.
        int plain = 0;
        LibreSCRS::SmartCard::Internal::connectionOf(*card.live.session)
            .setTransmitFilter([&plain](const APDUCommand&) {
                ++plain;
                return sw(0x69, 0x82);
            });
        int prompts = 0;
        card.live.session->setCredentialProvider([&prompts](const LibreSCRS::Auth::AuthRequirement&) {
            ++prompts;
            return LibreSCRS::Auth::CredentialResult::cancelled();
        });
        const std::size_t from = card.script.log.size();
        EXPECT_FALSE(card.h.plugin->readKeyUse(*card.live.session, ids.signature).has_value());
        EXPECT_EQ(prompts, 0);
        EXPECT_EQ(plain, 0);
        EXPECT_EQ(stepsFrom(card.script.log, from), Steps{});

        EXPECT_TRUE(card.h.plugin->readKeys(*card.live.session).empty());
        EXPECT_GT(prompts, 0) << "rig: a listing does not ask for the number";
    }
}

// A card of a row whose state is not read from the card: no answer, no
// command and no transaction, though its keys were listed.
TEST(OpenscKeyUse, AnotherRowHasNoAnswerAndOpensNothing)
{
    ClaimedCardEdge card("KeyUseCardEdgeReader");
    const auto signing = LibreSCRS::TestSupport::makeRsaTestKey("signing");
    card.script.setSigningCertificate(signing.certDer);
    ASSERT_TRUE(card.claim());
    const auto keys = card.h.plugin->readKeys(*card.session);
    ASSERT_FALSE(keys.empty());
    int transactions = 0;
    LibreSCRS::SmartCard::Internal::connectionOf(*card.session).setDetachedTransactionReleaseObserver([&transactions] {
        ++transactions;
    });
    card.commands.clear();
    for (const auto& key : keys)
        EXPECT_FALSE(card.h.plugin->readKeyUse(*card.session, key.id).has_value());
    EXPECT_TRUE(card.commands.empty());
    EXPECT_EQ(transactions, 0);
    (void)card.h.plugin->readKeys(*card.session);
    EXPECT_GT(transactions, 0) << "rig: a run is not seen";

    KeysReadyForUse renamed;
    ASSERT_TRUE(renamed.use(renamed.signature.id).has_value());
    KeysReadyForUse::forgetTheQuestions();
    const DriverNamed other(renamed.s->card, "PIV-II");
    EXPECT_FALSE(renamed.use(renamed.signature.id).has_value());
    EXPECT_TRUE(InjectedStateReads::keysAsked.empty());
}

// A key no PIN protects: the key is read, there is no PIN to read, and the
// answer says so.
TEST(OpenscKeyUse, AKeyWithoutAPinIsAnsweredWithoutOne)
{
    KeysReadyForUse card;
    card.forgetTheTable();
    card.keyObject(kApplicationKeyId)->auth_id.len = 0;
    const auto application = keyUnder(card.tableKeys(), kApplicationKeyId);
    ASSERT_EQ(application.protection, KeyProtection::None);
    KeysReadyForUse::forgetTheQuestions();

    const auto use = card.use(application.id);

    ASSERT_TRUE(use.has_value());
    EXPECT_EQ(use->key, application);
    EXPECT_FALSE(use->pin.has_value());
    EXPECT_EQ(InjectedStateReads::keysAsked.size(), 1U);
    EXPECT_TRUE(InjectedStateReads::pinsAsked.empty());
}

// The channel a contact session was given ends in the read. There is no
// answer, and the failed channel does not stay on the session: the listing a
// host makes next finds the keys.
TEST(OpenscKeyUse, AChannelThatEndsInTheReadLeavesTheListingsWhole)
{
    ClaimedSecondSuiteCard card("KeyUseChannelReader", secondSuiteCardInUse());
    ASSERT_TRUE(card.claimed);
    FakeChannel* channel = installChipAuthentication(*card.session, card.script);
    const KeyId signature = card.keyUnder(0x46);
    ASSERT_TRUE(card.h.plugin->readKeyUse(*card.session, signature).has_value());

    bool ended = false;
    card.script.answerInstead = [&](const APDUCommand& cmd) -> std::optional<APDUResponse> {
        if (ended || cmd.ins != 0xCB)
            return std::nullopt;
        ended = true;
        channel->setState(ChannelState::Failed);
        return APDUResponse{{}, 0x69, 0x88};
    };
    EXPECT_FALSE(card.h.plugin->readKeyUse(*card.session, signature).has_value());
    EXPECT_TRUE(ended);
    EXPECT_FALSE(card.session->discardFailedChannel()) << "the failed channel stayed on the session";

    EXPECT_EQ(card.h.plugin->readKeys(*card.session).size(), 2U);
    EXPECT_TRUE(card.h.plugin->readKeyUse(*card.session, signature).has_value());
}
