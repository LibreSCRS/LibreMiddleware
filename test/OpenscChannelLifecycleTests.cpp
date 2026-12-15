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
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <LibreSCRS/CancelToken.h>
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/SmartCard/detail/ChannelInjection.h>

#include <apdu.h>
#include <fake_channel.h>
#include <pcsc_connection.h>
#include <session_access.h>

#include <LibreSCRS_internal/Crypto/DigestInfo.h>
#include <LibreSCRS_internal/Crypto/OpenSslPtr.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <key_identity_helpers.h>
#include <rsa_test_key.h>
#include <signature_verify.h>

#include <libopensc/internal.h> // sc_pkcs1_encode

#include "opensc_reader_bridge.h"
#include "opensc_session.h"
#include "opensc_user_consent.h"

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
    // srbeid always ships in the vendored snapshot; a name no driver carries
    // must miss; a null context must miss. srbeid2 is deliberately NOT
    // asserted either way: it is absent until the snapshot bump and present
    // under the local hardware-verification override — the probe-level
    // branch test below adapts to whichever state the build is in.
    EXPECT_TRUE(LibreSCRS::OpenSc::driverPresent(ctx, "srbeid"));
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

TEST(OpenscProbeLiveSm, SecurityStatusNotSatisfiedRequiresBothDeferredGates)
{
    PluginHandle h;
    LiveSmSession live;

    // 6982 sends the probe to the deferred-claim gates, and the scripted
    // card fails whichever gate applies: without the srbeid2 driver in the
    // vendored snapshot gate 2a declines before EF.DIR is touched (exactly
    // one wrapped APDU — the AID SELECT); under the local driver override
    // gate 2b runs and the unreadable EF.DIR (every follow-up answers 6982)
    // declines conservatively. Either way: no claim, no CAN announcement.
    live.channel->transmitHandler = [](const APDUCommand&) { return sw(0x69, 0x82); };
    EXPECT_FALSE(h.plugin->canHandleConnection(kTestAtr, *live.session));

    sc_context_t* probeCtx = nullptr;
    ASSERT_EQ(sc_establish_context(&probeCtx, "librescrs-lifecycle-test"), 0);
    const bool driverShipped = LibreSCRS::OpenSc::driverPresent(probeCtx, "srbeid2");
    sc_release_context(probeCtx);
    if (driverShipped) {
        EXPECT_GT(live.channel->transmits(), 1); // gate 2b walked EF.DIR
    } else {
        EXPECT_EQ(live.channel->transmits(), 1); // the AID SELECT only
    }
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

/// ISO 7816-4 short APDU (cases 1-4) back into the typed command the script reads.
APDUCommand parseShortApdu(std::span<const std::uint8_t> b)
{
    APDUCommand cmd{b[0], b[1], b[2], b[3], {}, 0, false};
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

/// One fixture bound to the scripted CardEdge card through the plugin's own
/// binding function, never the supplement directly.
struct BoundCardEdge
{
    /// @param bindNow  false leaves the card unbound, for the deferred-bind path.
    explicit BoundCardEdge(bool bindNow = true)
    {
        // ATR of "Serbian eID (Gemalto Multiapp 80K)" in the vendored table.
        static const std::vector<std::uint8_t> atr{0x3B, 0xFF, 0x94, 0x00, 0x00, 0x81, 0x31, 0x80, 0x43,
                                                   0x80, 0x31, 0x80, 0x65, 0xB0, 0x85, 0x02, 0x01, 0xF3,
                                                   0x12, 0x0F, 0xFF, 0x82, 0x90, 0x00, 0x79};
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

    ~BoundCardEdge()
    {
        s->bound = (s->p15card != nullptr);
        s.reset();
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

    LibreSCRS::OpenSc::PluginContext owner;
    PCSCConnection conn{PCSCConnection::DetachedTag{}, "ChannelTestReader"};
    CardEdgeScript script;
    std::shared_ptr<OpenSCSession> s;
    int connectRc = -1;
    int bindRc = -1;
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
