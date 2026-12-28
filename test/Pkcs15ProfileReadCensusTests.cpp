// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// EF.ODF re-read census for pkcs15-plugin's public entry points.
//
// PKCS15Card::readProfile is the plugin's heavyweight structural read
// (applet SELECT + EF.ODF + EF.TokenInfo + CDF + PrKDF + AODF). Ten call
// sites in pkcs15_card_plugin.cpp invoke it, and two source comments there
// describe the repeated acquireChannel/readProfile/findPin shape as
// deliberate. This suite measures how many times readProfile actually
// EXECUTES per public entry point, so a proposal to cache the parsed
// profile is argued from a measured number rather than from the static
// call-site count.
//
// Counting method: SELECT-by-FID of EF.ODF (0x5031) is emitted by
// readProfile and by nothing else — `{0x50, 0x31}` occurs exactly once in
// lib/, inside readProfile — so the number of such APDUs on the wire IS
// the number of readProfile executions. readTokenInfo reads EF.TokenInfo
// (0x5032) without touching EF.ODF, which the census asserts explicitly so
// the marker's specificity is itself under test.
//
// Harness: the plugin .so through the registry against a scripted PKCS#15
// card behind the PCSCConnection transmit filter on a detached
// CardSession, mirroring Pkcs15PinLifecycleTests. Every APDU is recorded
// BY VALUE — assertions scan value snapshots and never hold pointers into
// the filter's state across transmits. No hardware, no PC/SC, no real
// credential values.
//
// The same scripted card also carries the plugin's signing cases, ECDSA and
// RSA: what each mechanism sends the card, and that the answer verifies.

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/testing/CardSessionTesting.h>
#include <LibreSCRS/SmartCard/detail/ChannelInjection.h>
#include <session_access.h>
#include <LibreSCRS_internal/SecureChannel/PlainChannel.h>

#include "ecdsa_signature.h"
#include "pkcs15_card.h"
#include "pkcs15_parser.h"

#include "ec_test_key.h"
#include "key_identity_helpers.h"
#include "fixtures/appletsuitegen1_aodf_20260718.h"
#include "pkcs15_test_vectors.h"
#include "rsa_test_key.h"

#include <LibreSCRS_internal/Crypto/DigestInfo.h>

#include "Pkcs15PluginRig.h"
#include "ScriptedPkcs15Card.h"

#include <apdu.h>
#include <pcsc_connection.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <initializer_list>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::SecureChannel::PlainChannel;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::TestSupport::certificateRecord;
using LibreSCRS::TestSupport::derTlv;
using LibreSCRS::TestSupport::ecPrivateKeyRecord;
using LibreSCRS::TestSupport::FakeCardRig;
using LibreSCRS::TestSupport::joined;
using LibreSCRS::TestSupport::loadPkcs15Plugin;
using LibreSCRS::TestSupport::makeRig;
using LibreSCRS::TestSupport::pkcs15Aid;
using LibreSCRS::TestSupport::plainPinAodf;
using LibreSCRS::TestSupport::PublicKeyAtPath;
using LibreSCRS::TestSupport::publicKeyFile;
using LibreSCRS::TestSupport::PublicKeyInRecord;
using LibreSCRS::TestSupport::publicKeyRecord;
using LibreSCRS::TestSupport::rsaKeyRecord;
using LibreSCRS::TestSupport::ScriptedPkcs15Card;
using LibreSCRS::TestSupport::tokenInfoWithLabel;

constexpr std::uint16_t kEfOdf = 0x5031;
constexpr std::uint16_t kEfTokenInfo = 0x5032;
constexpr std::uint16_t kPrkdfFid = 0x4401;
constexpr std::uint16_t kCdfFid = 0x4404;
constexpr std::uint16_t kAodfFid = 0x4408;
constexpr std::uint16_t kCertFid = 0x4410;

// ---------------------------------------------------------------------------
// Scripted PKCS#15 card (the transmit-funnel test double).
// ---------------------------------------------------------------------------

/// The shared scripted card with the retry-counter probe answered, plus the
/// optional signing behaviour and a record of the card transaction each
/// command arrived under.
struct CensusCard : ScriptedPkcs15Card
{
    CensusCard()
    {
        answersRetryProbe = true;
    }

    // --- Optional signing behaviour. The defaults answer exactly what the
    // census rows have always seen (6D00), so no profile count moves. ---

    /// VERIFY carrying a PIN: the PINs this card accepts. Empty answers 6D00.
    std::set<std::string> acceptedPins;
    int triesLeft = 3;
    /// The wrong PIN that spends the last try is answered 63C0 rather than
    /// 6983 (some cards do); the VERIFY after it is 6983 either way.
    bool lastTryAnswers63C0 = false;
    /// A wrong PIN is answered 6300: refused, with no count of the tries left.
    bool countsNoTries = false;
    /// MSE SET and PSO COMPUTE DIGITAL SIGNATURE (a fixed 256-byte signature).
    bool answersSigning = false;
    /// PSO COMPUTE DIGITAL SIGNATURE body when signing is answered. Unset: the
    /// fixed 256-byte RSA-shaped answer the census has always seen.
    std::function<std::vector<std::uint8_t>(const APDUCommand&)> psoReply;
    /// A real RSA key (borrowed). When set, MSE SET takes only one-byte
    /// algorithm references and refuses those in @ref refusedAlgorithms, and
    /// PSO answers what a card holding the key signs for the chosen one.
    const LibreSCRS::TestSupport::RsaTestKey* rsaKey = nullptr;
    std::set<std::uint8_t> refusedAlgorithms;
    std::optional<std::uint8_t> mseAlgorithm;
    /// PSO COMPUTE DIGITAL SIGNATURE data longer than this is refused (6700),
    /// as a card refuses a message it cannot take in one short APDU.
    std::size_t maxPsoData = static_cast<std::size_t>(-1);

    /// Per log entry: whether a card transaction was held, and which one.
    struct TransactionMark
    {
        bool held = false;
        int number = 0;
    };
    std::vector<TransactionMark> transactions;
    /// Bumped each time the detached connection releases a transaction.
    int transaction = 0;
    const LibreSCRS::SmartCard::Internal::PCSCConnection* connection = nullptr;

    /// The PKCS#1 v1.5 signature this card's key makes for @p input under
    /// @p algorithm: a DigestInfo it pads (0x02, 0x08), or a message it
    /// hashes first (0x0A, 0x28, 0x29, 0x2A). Empty for anything else.
    [[nodiscard]] std::vector<std::uint8_t> rsaCardSignature(std::uint8_t algorithm,
                                                             std::span<const std::uint8_t> input) const;

protected:
    void observe(const APDUCommand&) override
    {
        transactions.push_back(TransactionMark{connection != nullptr && connection->isTransactionHeld(), transaction});
    }

    std::optional<APDUResponse> answer(const APDUCommand& cmd) override
    {
        if (cmd.ins == 0x20 && !acceptedPins.empty()) { // VERIFY with a PIN
            if (triesLeft == 0)
                return APDUResponse{{}, 0x69, 0x83};
            std::string pin(cmd.data.begin(), cmd.data.end());
            while (!pin.empty() && (pin.back() == '\0' || pin.back() == '\xFF'))
                pin.pop_back();
            if (acceptedPins.contains(pin)) {
                triesLeft = 3;
                return APDUResponse{{}, 0x90, 0x00};
            }
            --triesLeft;
            if (countsNoTries)
                return APDUResponse{{}, 0x63, 0x00};
            if (triesLeft == 0)
                return lastTryAnswers63C0 ? APDUResponse{{}, 0x63, 0xC0} : APDUResponse{{}, 0x69, 0x83};
            return APDUResponse{{}, 0x63, static_cast<std::uint8_t>(0xC0 | triesLeft)};
        }
        if (rsaKey != nullptr && cmd.ins == 0x22) { // MSE SET
            mseAlgorithm.reset();
            if (cmd.data.size() < 3 || cmd.data[0] != 0x80 || cmd.data[1] != 0x01 ||
                refusedAlgorithms.contains(cmd.data[2]))
                return APDUResponse{{}, 0x6A, 0x80};
            mseAlgorithm = cmd.data[2];
            return APDUResponse{{}, 0x90, 0x00};
        }
        if (rsaKey != nullptr && cmd.ins == 0x2A && cmd.p1 == 0x9E && cmd.p2 == 0x9A) { // PSO CDS
            if (cmd.data.size() > maxPsoData)
                return APDUResponse{{}, 0x67, 0x00};
            auto signature = mseAlgorithm ? rsaCardSignature(*mseAlgorithm, cmd.data) : std::vector<std::uint8_t>{};
            if (signature.empty())
                return APDUResponse{{}, 0x6A, 0x80};
            return APDUResponse{std::move(signature), 0x90, 0x00};
        }
        if (answersSigning && cmd.ins == 0x22) // MSE SET
            return APDUResponse{{}, 0x90, 0x00};
        if (answersSigning && cmd.ins == 0x2A && cmd.p1 == 0x9E && cmd.p2 == 0x9A) // PSO CDS
            return APDUResponse{psoReply ? psoReply(cmd) : std::vector<std::uint8_t>(256, 0x5A), 0x90, 0x00};

        return std::nullopt;
    }
};

std::vector<std::uint8_t> CensusCard::rsaCardSignature(std::uint8_t algorithm,
                                                       std::span<const std::uint8_t> input) const
{
    switch (algorithm) {
    case 0x02:
    case 0x08:
        return rsaKey->signPkcs1(nullptr, input);
    case 0x0A:
        return rsaKey->signPkcs1(EVP_sha1(), input);
    case 0x28:
        return rsaKey->signPkcs1(EVP_sha256(), input);
    case 0x29:
        return rsaKey->signPkcs1(EVP_sha384(), input);
    case 0x2A:
        return rsaKey->signPkcs1(EVP_sha512(), input);
    default:
        return {};
    }
}

/// The readProfile marker: SELECT-by-FID of EF.ODF. readProfile is the ONLY
/// producer of this APDU in the whole library, so counting it counts
/// readProfile executions exactly.
bool isSelectEfOdf(const APDUCommand& cmd)
{
    return cmd.ins == 0xA4 && cmd.p1 == 0x00 && cmd.data.size() == 2 && cmd.data[0] == 0x50 && cmd.data[1] == 0x31;
}

std::size_t countProfileReads(const std::vector<APDUCommand>& log)
{
    return static_cast<std::size_t>(std::count_if(log.begin(), log.end(), isSelectEfOdf));
}

// ---------------------------------------------------------------------------
// Fixture files.
// ---------------------------------------------------------------------------

// EF.ODF listing all three directories readProfile walks: [A0] PrKDF,
// [A4] CDF, [A8] AODF. A full-shape ODF is deliberate — a profile read
// against it performs the maximal structural walk, which is the shape a
// cache proposal would be trying to avoid repeating.
std::vector<std::uint8_t> fullOdf()
{
    return {
        0xA0, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x01, // privateKeys → 4401
        0xA4, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x04, // certificates → 4404
        0xA8, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x08, // authObjects → 4408
    };
}

// EF.CDF: ONE certificate ("Cert", id 01) whose content lives at FID 4410.
// Present so readCertificates performs its per-certificate SELECT+READ work
// on top of the profile read — proving the census counts profile reads and
// not merely "entry point touched the card".
std::vector<std::uint8_t> oneCertCdf()
{
    return {0x30, 0x17,                                     // SEQUENCE (23)
            0x30, 0x06, 0x0C, 0x04, 0x43, 0x65, 0x72, 0x74, //   CommonObjectAttributes "Cert"
            0x30, 0x03, 0x04, 0x01, 0x01,                   //   CommonCertificateAttributes: id 01
            0xA1, 0x08, 0x30, 0x06, 0x04, 0x04,             //   [1] { SEQUENCE { OCTET STRING
            0x3F, 0x00, 0x44, 0x10};                        //     path 3F00/4410 } }
}

// EF.PrKDF: ONE RSA private key (id 01, protected by PIN 01) at path
// 3F00/4410, so the key/cert
// pairing in readCertificates resolves and doSign has a key to match. With
// @p userConsent its CommonObjectAttributes carry userConsent INTEGER 1. Its
// modulusLength is the empty INTEGER the census has always read unless
// @p modulusBits is given: a signature needs it to pad the input. Its usage
// is sign.
std::vector<std::uint8_t> onePrivateKeyPrkdf(bool userConsent = false, std::uint16_t modulusBits = 0)
{
    // "KEY", protected by the PIN whose id is 01.
    std::vector<std::uint8_t> commonObject = {0x0C, 0x03, 0x4B, 0x45, 0x59, 0x04, 0x01, 0x01};
    if (userConsent)
        commonObject.insert(commonObject.end(), {0x02, 0x01, 0x01});
    std::vector<std::uint8_t> body = {0x30, static_cast<std::uint8_t>(commonObject.size())};
    body.insert(body.end(), commonObject.begin(), commonObject.end());
    // PrivateRSAKeyAttributes: { Path { 3F00/4410, index 0 } [, modulusLength] }
    std::vector<std::uint8_t> rsaAttributes = {0x30, 0x08, 0x04, 0x04, 0x3F, 0x00, 0x44, 0x10, 0x02, 0x00};
    if (modulusBits != 0)
        rsaAttributes.insert(rsaAttributes.end(), {0x02, 0x02, static_cast<std::uint8_t>(modulusBits >> 8),
                                                   static_cast<std::uint8_t>(modulusBits & 0xFF)});
    body.insert(body.end(), {0x30, 0x07, 0x04, 0x01, 0x01, // id 01
                             0x03, 0x02, 0x05, 0x20,       // usage: sign
                             0xA1, static_cast<std::uint8_t>(rsaAttributes.size() + 2), 0x30,
                             static_cast<std::uint8_t>(rsaAttributes.size())});
    body.insert(body.end(), rsaAttributes.begin(), rsaAttributes.end());
    std::vector<std::uint8_t> out = {0x30, static_cast<std::uint8_t>(body.size())};
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

// Stand-in certificate content. The census never parses it as X.509; it only
// needs a non-empty READ BINARY payload so readCertificates keeps the entry.
std::vector<std::uint8_t> certBlob()
{
    return {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02};
}

// ---------------------------------------------------------------------------
// Harness.
// ---------------------------------------------------------------------------

FakeCardRig<CensusCard> makeCensusRig(const char* readerName, bool userConsent = false)
{
    return makeRig<CensusCard>(
        readerName,
        {
            {kEfOdf, fullOdf()},
            {kEfTokenInfo, tokenInfoWithLabel("Census Token")},
            {kPrkdfFid, onePrivateKeyPrkdf(userConsent)},
            {kCdfFid, oneCertCdf()},
            {kAodfFid, plainPinAodf()},
            {kCertFid, certBlob()},
        },
        {{0x01, 3}}, [](const std::shared_ptr<CensusCard>& card, LibreSCRS::SmartCard::Internal::PCSCConnection& conn) {
            card->connection = &conn;
            conn.setDetachedTransactionReleaseObserver([card] { ++card->transaction; });
        });
}

std::filesystem::path pluginDir()
{
    return std::filesystem::path(PLUGIN_DIR);
}

// One census row: drive `op` against a FRESH rig and return how many
// readProfile executions it produced.
template <typename Op>
std::size_t profileReadsFor(const char* readerName, Op&& op)
{
    auto rig = makeCensusRig(readerName);
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    EXPECT_NE(plugin, nullptr);
    if (plugin == nullptr)
        return 0;
    op(*plugin, *rig.session);
    return countProfileReads(rig.card->log);
}

} // namespace

// ---------------------------------------------------------------------------
// Marker validity: EF.ODF SELECT is emitted by readProfile and by nothing
// else. readTokenInfo reads EF.TokenInfo directly, so it must produce ZERO
// profile reads while still reaching the card. Without this anchor the
// census could be silently counting "any card touch".
// ---------------------------------------------------------------------------
TEST(Pkcs15ProfileReadCensus, ReadTokenInfoTouchesCardWithoutReadingTheProfile)
{
    auto rig = makeCensusRig("Census Reader TokenInfo");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto group = plugin->readTokenInfo(*rig.session);

    EXPECT_EQ(countProfileReads(rig.card->log), 0u) << "readTokenInfo must not perform a full profile read";
    EXPECT_FALSE(rig.card->log.empty()) << "readTokenInfo did not reach the card at all; the rig is not wired";
    EXPECT_EQ(group.groupKey, "token");
}

// Every EF is asked for whole: READ BINARY at offset 0 carries the longest Le
// the file-size ceiling leaves, and a card that answers less is read on from
// where its answer ended.
TEST(Pkcs15ProfileReadCensus, FilesAreAskedForWholeAndShortAnswersAreContinued)
{
    auto rig = makeCensusRig("Census Reader Whole Read");
    std::vector<std::uint8_t> cert{0x30, 0x82, 0x07, 0xFC};
    for (std::size_t i = 0; i < 2044; ++i)
        cert.push_back(static_cast<std::uint8_t>((i * 13 + 7) & 0xFF));
    rig.card->files[kCertFid] = cert;
    rig.card->perAnswer = 958;

    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    (void)plugin->readCertificates(*rig.session);

    std::uint16_t selected = 0;
    std::vector<std::pair<std::size_t, std::size_t>> certReads; // offset, Le
    for (const auto& cmd : rig.card->log) {
        if (cmd.ins == 0xA4 && cmd.p1 == 0x00 && cmd.data.size() == 2)
            selected = static_cast<std::uint16_t>((cmd.data[0] << 8) | cmd.data[1]);
        if (cmd.ins == 0xB0) {
            EXPECT_NE(cmd.le, 128u) << "the fixed 128-byte chunk is gone";
            if (selected == kCertFid)
                certReads.emplace_back((static_cast<std::size_t>(cmd.p1) << 8) | cmd.p2, cmd.le);
        }
    }
    ASSERT_GE(certReads.size(), 3u);
    EXPECT_EQ(certReads[0].first, 0u);
    EXPECT_EQ(certReads[0].second, 32767u);
    EXPECT_EQ(certReads[1].first, 958u);
    EXPECT_EQ(certReads[1].second, 32767u - 958u);
    EXPECT_EQ(certReads[2].first, 1916u);
}

// ---------------------------------------------------------------------------
// The census proper. Each public entry point is driven against its own
// fresh rig, and the profile-read count is asserted. These expectations are
// the measurement of record: if a future change makes any entry point read
// the profile more than once, the corresponding row turns red.
// ---------------------------------------------------------------------------

TEST(Pkcs15ProfileReadCensus, ReadCardPerformsExactlyOneProfileRead)
{
    const auto n = profileReadsFor("Census Reader ReadCard", [](CardPlugin& p, CardSession& s) {
        const auto result = p.readCard(s);
        EXPECT_EQ(result.status, LibreSCRS::Plugin::ReadResult::Status::Ok)
            << "readCard did not complete against the scripted card";
    });
    EXPECT_EQ(n, 1u);
}

// A reader failure in the middle of a multi-step read is not a half-read card:
// the SELECTs succeed, the first READ BINARY finds the card gone, and the
// result is a communication error with no data.
TEST(Pkcs15ProfileReadCensus, ReaderFailureMidReadIsACommunicationError)
{
    auto rig = makeCensusRig("Census Reader Removed Mid Read");
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setTransmitFilter(
        [card = rig.card](const APDUCommand& cmd) -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
            if (cmd.ins == 0xB0) {
                return std::unexpected(LibreSCRS::SmartCard::TransportError{
                    LibreSCRS::SmartCard::TransportError::Kind::NoCardPresent, "card removed"});
            }
            return (*card)(cmd);
        });
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto result = plugin->readCard(*rig.session);

    EXPECT_EQ(result.status, LibreSCRS::Plugin::ReadResult::Status::CommunicationError);
    EXPECT_FALSE(result.data.has_value());
}

TEST(Pkcs15ProfileReadCensus, ReadCertificatesPerformsExactlyOneProfileRead)
{
    std::size_t certCount = 0;
    const auto n = profileReadsFor("Census Reader ReadCertificates", [&certCount](CardPlugin& p, CardSession& s) {
        certCount = p.readCertificates(s).size();
    });
    // The per-certificate SELECT+READ work happened on top of the profile
    // read; the count must still be one.
    EXPECT_EQ(certCount, 1u) << "fixture regression: the scripted CDF no longer yields a readable certificate";
    EXPECT_EQ(n, 1u);
}

TEST(Pkcs15ProfileReadCensus, GetPinListPerformsExactlyOneProfileRead)
{
    std::size_t pinCount = 0;
    const auto n = profileReadsFor("Census Reader GetPinList",
                                   [&pinCount](CardPlugin& p, CardSession& s) { pinCount = p.getPINList(s).size(); });
    EXPECT_EQ(pinCount, 1u) << "fixture regression: the scripted AODF no longer yields a PIN entry";
    EXPECT_EQ(n, 1u);
}

// The census card's one PIN (plainPinAodf): reference 0x01, of the whole card.
const LibreSCRS::Plugin::PinId kPlainPin{0x01, LibreSCRS::Plugin::PinScope::Global, {}};

TEST(Pkcs15ProfileReadCensus, ChangePinPerformsExactlyOneProfileRead)
{
    const auto n = profileReadsFor("Census Reader ChangePin", [](CardPlugin& p, CardSession& s) {
        LibreSCRS::Secure::String oldValue{std::string_view{"0000"}};
        LibreSCRS::Secure::String newValue{std::string_view{"1111"}};
        (void)p.changePIN(s, kPlainPin, oldValue, newValue);
    });
    EXPECT_EQ(n, 1u);
}

TEST(Pkcs15ProfileReadCensus, ActivateTransportPinPerformsExactlyOneProfileRead)
{
    const auto n = profileReadsFor("Census Reader ActivateTransportPin", [](CardPlugin& p, CardSession& s) {
        LibreSCRS::Secure::String transport{std::string_view{"00000000"}};
        LibreSCRS::Secure::String newValue{std::string_view{"1111"}};
        (void)p.activateTransportPin(s, kPlainPin, transport, newValue);
    });
    EXPECT_EQ(n, 1u);
}

TEST(Pkcs15ProfileReadCensus, ActivateSigningKeyPerformsExactlyOneProfileRead)
{
    const auto n = profileReadsFor("Census Reader ActivateSigningKey", [](CardPlugin& p, CardSession& s) {
        LibreSCRS::Secure::String signPin{std::string_view{"0000"}};
        (void)p.activateSigningKey(s, LibreSCRS::Plugin::KeyId{}, signPin);
    });
    EXPECT_EQ(n, 1u);
}

// ---------------------------------------------------------------------------
// Cross-entry-point census: the profile is invariant for the life of a card
// session, so ONE session pays for ONE read however many entry points run —
// the parsed profile is cached in the plugin's SessionContext and dies with
// it. This suite used to pin the numbers at 1/2/3 (each entry point opened
// its own transaction and re-read the profile); that measurement is what
// argued for a session-scoped cache, and these inverted expectations are the
// cache's regression guard. The invalidation contract is the test below.
// ---------------------------------------------------------------------------
TEST(Pkcs15ProfileReadCensus, SequentialEntryPointsShareOneProfileRead)
{
    auto rig = makeCensusRig("Census Reader Sequential");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto readResult = plugin->readCard(*rig.session);
    EXPECT_EQ(readResult.status, LibreSCRS::Plugin::ReadResult::Status::Ok);
    const auto afterReadCard = countProfileReads(rig.card->log);

    (void)plugin->readCertificates(*rig.session);
    const auto afterReadCertificates = countProfileReads(rig.card->log);

    (void)plugin->getPINList(*rig.session);
    const auto afterGetPinList = countProfileReads(rig.card->log);

    EXPECT_EQ(afterReadCard, 1u);
    EXPECT_EQ(afterReadCertificates, 1u) << "second entry point re-read the profile the cache should have served";
    EXPECT_EQ(afterGetPinList, 1u) << "third entry point re-read the profile the cache should have served";
}

// clearCredentials erases the whole SessionContext — the cached profile must
// go with it, so a session whose credentials were cleared re-reads from the
// card instead of serving structure that may have outlived a card swap.
TEST(Pkcs15ProfileReadCensus, ClearCredentialsDropsTheCachedProfile)
{
    auto rig = makeCensusRig("Census Reader ClearCredentials");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    (void)plugin->readCard(*rig.session);
    EXPECT_EQ(countProfileReads(rig.card->log), 1u);

    plugin->clearCredentials(*rig.session);

    (void)plugin->readCertificates(*rig.session);
    EXPECT_EQ(countProfileReads(rig.card->log), 2u)
        << "a cleared session must not serve the previous session's profile";
}

// ===========================================================================
// Signing through the plugin and PKCS15Card over the same scripted card, with
// its optional signing behaviour on.
// ===========================================================================

namespace {

using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::TestSupport::describedKey;
using LibreSCRS::TestSupport::keyIdOf;
using LibreSCRS::TestSupport::leadingZeroSignature;

const std::vector<std::uint8_t> kToBeSigned(20, 0x42);

// A PIN name to deposit under on a card whose keys are never read: the
// deposit is there, so it is not the missing deposit that stops a request.
const PinId kAnyPin{0x01, LibreSCRS::Plugin::PinScope::Global, {}};

// The one key the plugin describes on the card.
KeyData soleKey(const CardPlugin& plugin, CardSession& session)
{
    const auto keys = plugin.readKeys(session);
    EXPECT_EQ(keys.size(), 1U) << "rig regression: the card no longer has exactly one described key";
    return keys.size() == 1 ? keys.front() : KeyData{};
}

// Deposits @p value for the PIN @p key names.
void depositFor(CardPlugin& plugin, CardSession& session, const KeyData& key, std::string_view value)
{
    ASSERT_TRUE(key.pin.has_value()) << "rig regression: the key names no PIN";
    EXPECT_TRUE(plugin.depositPin(session, *key.pin, LibreSCRS::Secure::String{value}));
}

// Deposits the rig's PIN for the PIN the card's one key names, and returns
// that key's identity -- what a sign is then asked with.
KeyId depositPin(CardPlugin& plugin, CardSession& session, std::string_view value = "1234")
{
    const auto key = soleKey(plugin, session);
    depositFor(plugin, session, key, value);
    return key.id;
}

// The PIN the card lists first, by the name the plugin publishes for it.
PinId listedPin(const CardPlugin& plugin, CardSession& session)
{
    const auto pins = plugin.getPINList(session);
    EXPECT_FALSE(pins.empty()) << "rig regression: the card lists no PIN";
    return pins.empty() ? PinId{} : pins.front().id;
}

FakeCardRig<CensusCard> makeSigningRig(const char* readerName, bool userConsent)
{
    auto rig = makeCensusRig(readerName, userConsent);
    rig.card->files[kPrkdfFid] = onePrivateKeyPrkdf(userConsent, 2048);
    rig.card->acceptedPins = {"1234"};
    rig.card->answersSigning = true;
    return rig;
}

bool isVerifyWithPin(const APDUCommand& cmd)
{
    return cmd.ins == 0x20 && !cmd.data.empty();
}

bool isPso(const APDUCommand& cmd)
{
    return cmd.ins == 0x2A && cmd.p1 == 0x9E && cmd.p2 == 0x9A;
}

} // namespace

TEST(Pkcs15PinRefusal, NoTriesLeftIsABlockedPin)
{
    using pkcs15::PinResult;
    using pkcs15::refusalBlocksPin;
    EXPECT_TRUE(refusalBlocksPin(PinResult{false, 0, true}));   // 6983
    EXPECT_TRUE(refusalBlocksPin(PinResult{false, 0, false}));  // 63C0
    EXPECT_FALSE(refusalBlocksPin(PinResult{false, 1, false})); // 63C1
    EXPECT_FALSE(refusalBlocksPin(PinResult{false, -1, false})) << "an unknown count is not a blocked PIN";
    EXPECT_FALSE(refusalBlocksPin(PinResult{true, -1, false}));
}

// ---------------------------------------------------------------------------
// The card plugin's PIN deposit
// ---------------------------------------------------------------------------

// An empty deposit erases that PIN's value and nothing else: the session
// entry stays, and the PACE requirement with it. Were the entry gone -- which
// is clearCredentials, not this -- the next sign would read the profile over
// the plain channel instead of stopping at the tunnel it cannot open.
TEST(Pkcs15PluginPinCredential, ErasingThePinKeepsThePaceRequirement)
{
    auto rig = makeCensusRig("AA Plugin Reader 0", true);
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    plugin->setCredentials(*rig.session, "can", LibreSCRS::Secure::String{std::string_view{"123456"}});
    ASSERT_TRUE(plugin->depositPin(*rig.session, kAnyPin, LibreSCRS::Secure::String{std::string_view{"1234"}}));
    ASSERT_TRUE(plugin->depositPin(*rig.session, kAnyPin, LibreSCRS::Secure::String{}));

    auto result = plugin->sign(*rig.session, KeyId{}, kToBeSigned, LibreSCRS::Plugin::SignMechanism::RSA_SHA256);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::SignResultOutcome::PluginError);

    ASSERT_TRUE(plugin->depositPin(*rig.session, kAnyPin, LibreSCRS::Secure::String{std::string_view{"1234"}}));
    result = plugin->sign(*rig.session, KeyId{}, kToBeSigned, LibreSCRS::Plugin::SignMechanism::RSA_SHA256);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::SignResultOutcome::PluginError);
    EXPECT_EQ(countProfileReads(rig.card->log), 0U) << "the profile was read without the tunnel the session requires";
}

// RSASSA-PSS, and any mechanism the plugin has no scheme for, is turned away
// before the PIN is looked up and before a channel is opened: the card
// receives nothing, and no PKCS#1 v1.5 or ECDSA signature is made in its place.
TEST(Pkcs15PluginSignMechanism, MechanismWithoutASchemeNeverReachesTheCard)
{
    using LibreSCRS::Plugin::SignMechanism;
    auto rig = makeCensusRig("Scheme Reader 0", true);
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    plugin->setCredentials(*rig.session, "can", LibreSCRS::Secure::String{std::string_view{"123456"}});
    ASSERT_TRUE(plugin->depositPin(*rig.session, kAnyPin, LibreSCRS::Secure::String{std::string_view{"1234"}}));

    // Control: with this rig a mechanism the plugin signs goes to the card.
    auto transactions = rig.card->transaction;
    auto apdus = rig.card->log.size();
    (void)plugin->sign(*rig.session, KeyId{}, kToBeSigned, SignMechanism::RSA_SHA256);
    ASSERT_TRUE(rig.card->transaction > transactions || rig.card->log.size() > apdus)
        << "rig regression: a deposited PIN no longer drives the sign to the card";

    const struct
    {
        SignMechanism mechanism;
        std::size_t inputBytes;
    } cases[] = {
        {SignMechanism::RSA_PSS_SHA256, 32},
        {SignMechanism::RSA_PSS_SHA384, 48},
        {SignMechanism::RSA_PSS_SHA512, 64},
        {static_cast<SignMechanism>(0x7F), 32},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(static_cast<int>(c.mechanism));
        transactions = rig.card->transaction;
        apdus = rig.card->log.size();
        const auto result =
            plugin->sign(*rig.session, KeyId{}, std::vector<std::uint8_t>(c.inputBytes, 0xAB), c.mechanism);

        EXPECT_EQ(result.outcome, LibreSCRS::Plugin::SignResultOutcome::NotImplemented);
        EXPECT_EQ(rig.card->transaction, transactions);
        EXPECT_EQ(rig.card->log.size(), apdus) << "nothing may reach the card for a mechanism with no scheme";
    }
}

// PKCS15Card::sign owns VERIFY + MSE + PSO, so the card's refusal of the PIN
// it presents must stay readable after the throw (pinRefusal) for the plugin
// to report PinIncorrect / PinBlocked instead of PluginError -- and a blocked
// PIN (6983) is a verdict like a wrong one: it is presented once, never again
// on another reference or path. (The plugin's own hash-on-card sign needs a
// PACE channel, which a detached session cannot establish, so the verdict is
// held at the layer the plugin reads it from.)
TEST(Pkcs15CardSignPin, RefusedPinIsPresentedOnceAndKeptForTheCaller)
{
    struct Case
    {
        int triesBefore;
        bool answers63C0;
        const char* reader;
    };
    for (const auto& c :
         {Case{3, false, "AA Card Reader 0"}, Case{1, false, "AA Card Reader 1"}, Case{1, true, "AA Card Reader 2"}}) {
        const int triesBefore = c.triesBefore;
        SCOPED_TRACE(c.reader);
        auto rig = makeSigningRig(c.reader, true);
        rig.card->triesLeft = triesBefore;
        rig.card->lastTryAnswers63C0 = c.answers63C0;
        auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
        PlainChannel channel(conn, pkcs15Aid());
        pkcs15::PKCS15Card card(channel);
        const auto profile = card.readProfile();
        ASSERT_FALSE(profile.privateKeys.empty());
        ASSERT_FALSE(profile.pins.empty());

        const auto mark = rig.card->log.size();
        EXPECT_THROW((void)card.sign(profile.privateKeys[0], "0000", profile.pins[0], kToBeSigned, kToBeSigned,
                                     pkcs15::SignScheme::RsaPkcs1, [](std::span<const std::uint8_t>) { return true; }),
                     std::runtime_error);
        const auto& log = rig.card->log;
        EXPECT_EQ(std::count_if(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(), isVerifyWithPin), 1)
            << "a refused PIN is presented once";

        ASSERT_TRUE(card.pinRefusal().has_value());
        EXPECT_FALSE(card.pinRefusal()->success);
        // The plugin reports PinBlocked exactly when refusalBlocksPin holds.
        if (triesBefore == 3) {
            EXPECT_FALSE(card.pinRefusal()->blocked);
            EXPECT_EQ(card.pinRefusal()->retriesLeft, 2);
            EXPECT_FALSE(pkcs15::refusalBlocksPin(*card.pinRefusal()));
        } else if (c.answers63C0) {
            EXPECT_EQ(card.pinRefusal()->retriesLeft, 0);
            EXPECT_TRUE(pkcs15::refusalBlocksPin(*card.pinRefusal())) << "63C0 leaves no tries: a blocked PIN";
        } else {
            EXPECT_TRUE(card.pinRefusal()->blocked) << "6983 is a blocked PIN, not 'no strategy worked'";
            EXPECT_TRUE(pkcs15::refusalBlocksPin(*card.pinRefusal()));
        }
    }
}

// ISO/IEC 7816-4: 6300 is a wrong PIN too, from a card that does not say how
// many tries are left.
TEST(Pkcs15CardSignPin, APinRefusedWithoutACountIsPresentedOnce)
{
    auto rig = makeSigningRig("AA Card Reader 3", true);
    rig.card->countsNoTries = true;
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    PlainChannel channel(conn, pkcs15Aid());
    pkcs15::PKCS15Card card(channel);
    const auto profile = card.readProfile();
    ASSERT_FALSE(profile.privateKeys.empty());
    ASSERT_FALSE(profile.pins.empty());
    auto pin = profile.pins[0];
    pin.localBitFallback = true;
    pin.path = {0x3F, 0x00, 0x50, 0x15};

    const auto presented = [&log = rig.card->log] { return std::ranges::count_if(log, isVerifyWithPin); };
    const auto before = presented();
    EXPECT_THROW((void)card.sign(profile.privateKeys[0], "0000", pin, kToBeSigned, kToBeSigned,
                                 pkcs15::SignScheme::RsaPkcs1, [](std::span<const std::uint8_t>) { return true; }),
                 std::runtime_error);
    EXPECT_EQ(presented() - before, 1);
    ASSERT_TRUE(card.pinRefusal().has_value());
    EXPECT_FALSE(card.pinRefusal()->success);
    EXPECT_FALSE(pkcs15::refusalBlocksPin(*card.pinRefusal()));

    const auto verdict = card.verifyPIN(pin, "0000");
    EXPECT_FALSE(verdict.success);
    EXPECT_EQ(verdict.retriesLeft, -1);
    EXPECT_EQ(presented() - before, 2);
}

// A private key record may leave the key's length out. The padded forms are
// then made for the length such a key has almost always, 2048 bits.
TEST(Pkcs15CardSignPin, AKeyOfUnsaidLengthSigns)
{
    for (const auto scheme : {pkcs15::SignScheme::RsaPkcs1, pkcs15::SignScheme::RsaPssSha256}) {
        SCOPED_TRACE(static_cast<int>(scheme));
        auto rig = makeSigningRig("AA Card Reader 4", true);
        auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
        PlainChannel channel(conn, pkcs15Aid());
        pkcs15::PKCS15Card card(channel);
        const auto profile = card.readProfile();
        ASSERT_FALSE(profile.privateKeys.empty());
        ASSERT_FALSE(profile.pins.empty());
        auto key = profile.privateKeys[0];
        key.keySizeBits = 0;

        const auto signature = card.sign(key, "1234", profile.pins[0], kToBeSigned, kToBeSigned, scheme,
                                         [](std::span<const std::uint8_t>) { return true; });
        EXPECT_EQ(signature.size(), 256U);
    }
}

// ---------------------------------------------------------------------------
// The public key a public key directory record names
// ---------------------------------------------------------------------------

namespace {

constexpr std::uint16_t kKeyDf = 0x5015;
constexpr std::uint16_t kPublicKeyFid = 0x440D;

// The directory record of a key whose value is in the file 3F00/5015/440D.
pkcs15::PublicKeyInfo publicKeyInFile()
{
    const auto keys =
        pkcs15::parsePuKDF(publicKeyRecord({0x01}, 0x47, PublicKeyAtPath{{0x3F, 0x00, 0x50, 0x15, 0x44, 0x0D}}));
    if (keys.size() != 1)
        throw std::logic_error("the public key record did not parse");
    return keys[0];
}

} // namespace

// The file is read to its end, however little the card hands out per answer.
TEST(Pkcs15CardReadPublicKey, ReturnsTheFileThePathNames)
{
    auto rig = makeCensusRig("Public Key Reader 0");
    const auto spki = LibreSCRS::TestSupport::spkiOf(LibreSCRS::TestSupport::makeEcTestKey("P-256").certDer);
    ASSERT_GT(spki.size(), 64U);
    rig.card->selectableDfs.push_back(kKeyDf);
    rig.card->files[kPublicKeyFid] = publicKeyFile(spki);
    rig.card->perAnswer = 32;
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    PlainChannel channel(conn, pkcs15Aid());
    pkcs15::PKCS15Card card(channel);

    EXPECT_EQ(card.readPublicKey(publicKeyInFile()), spki);
}

// A record whose file the card does not have (6A82) is a key the directory
// cannot show -- an empty answer, not an error.
TEST(Pkcs15CardReadPublicKey, MissingFileIsEmpty)
{
    auto rig = makeCensusRig("Public Key Reader 1");
    rig.card->selectableDfs.push_back(kKeyDf);
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    PlainChannel channel(conn, pkcs15Aid());
    pkcs15::PKCS15Card card(channel);

    const auto mark = rig.card->log.size();
    EXPECT_TRUE(card.readPublicKey(publicKeyInFile()).empty());

    const auto& log = rig.card->log;
    const auto asked =
        std::any_of(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(), [](const APDUCommand& c) {
            return c.ins == 0xA4 && c.data == std::vector<std::uint8_t>{0x44, 0x0D};
        });
    EXPECT_TRUE(asked) << "the card must have been asked for the file";
    EXPECT_EQ(std::count_if(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(),
                            [](const APDUCommand& c) { return c.ins == 0xB0; }),
              0)
        << "nothing is read after a failed SELECT";
}

// A reader failure is not "the card has no such key": it leaves as the
// exception it is, so the caller cannot mistake it for an absent file.
TEST(Pkcs15CardReadPublicKey, TransportFailureIsNotSwallowed)
{
    auto rig = makeCensusRig("Public Key Reader 2");
    rig.card->selectableDfs.push_back(kKeyDf);
    rig.card->files[kPublicKeyFid] = publicKeyFile(std::vector<std::uint8_t>(91, 0x5A));
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setTransmitFilter(
        [card = rig.card](const APDUCommand& cmd) -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
            if (cmd.ins == 0xB0) {
                return std::unexpected(LibreSCRS::SmartCard::TransportError{
                    LibreSCRS::SmartCard::TransportError::Kind::NoCardPresent, "card removed"});
            }
            return (*card)(cmd);
        });
    PlainChannel channel(conn, pkcs15Aid());
    pkcs15::PKCS15Card card(channel);

    EXPECT_THROW((void)card.readPublicKey(publicKeyInFile()), std::runtime_error);
}

// A key written into the record needs no card: not one command is sent.
TEST(Pkcs15CardReadPublicKey, DirectValueIsReturnedWithoutTouchingTheCard)
{
    auto rig = makeCensusRig("Public Key Reader 3");
    const auto spki = LibreSCRS::TestSupport::spkiOf(LibreSCRS::TestSupport::makeEcTestKey("P-256").certDer);
    const auto keys = pkcs15::parsePuKDF(publicKeyRecord({0x01}, 0x47, PublicKeyInRecord{spki}));
    ASSERT_EQ(keys.size(), 1U);
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    PlainChannel channel(conn, pkcs15Aid());
    pkcs15::PKCS15Card card(channel);

    const auto mark = rig.card->log.size();
    EXPECT_EQ(card.readPublicKey(keys[0]), spki);
    EXPECT_EQ(rig.card->log.size(), mark);
}

// A record that names neither a file nor a value has nothing to read: the
// answer is empty and the card is not asked.
TEST(Pkcs15CardReadPublicKey, RecordWithoutALocationSendsNothing)
{
    auto rig = makeCensusRig("Public Key Reader 4");
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    PlainChannel channel(conn, pkcs15Aid());
    pkcs15::PKCS15Card card(channel);
    pkcs15::PublicKeyInfo key;
    key.id = {0x01};
    key.keyType = pkcs15::KeyType::Ec;

    const auto mark = rig.card->log.size();
    EXPECT_TRUE(card.readPublicKey(key).empty());
    EXPECT_EQ(rig.card->log.size(), mark);
}

// ---------------------------------------------------------------------------
// The card plugin's KeyData
// ---------------------------------------------------------------------------

namespace {

// The census card with a real certificate over its one key, so the key has a
// public key to be named by.
FakeCardRig<CensusCard> makeDescribedKeyRig(const char* readerName, bool userConsent)
{
    auto rig = makeSigningRig(readerName, userConsent);
    rig.card->files[kCertFid] = LibreSCRS::TestSupport::makeRsaTestKey().certDer;
    return rig;
}

} // namespace

TEST(Pkcs15PluginAlwaysAuthenticate, PerOperationKeyIsReportedInKeyData)
{
    auto rig = makeDescribedKeyRig("AA Plugin Reader 2", true);
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto keys = plugin->readKeys(*rig.session);
    ASSERT_EQ(keys.size(), 1U);
    EXPECT_TRUE(keys[0].alwaysAuthenticate);
}

TEST(Pkcs15PluginAlwaysAuthenticate, OrdinaryKeyIsReportedWithoutTheFlag)
{
    auto rig = makeDescribedKeyRig("AA Plugin Reader 3", false);
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto keys = plugin->readKeys(*rig.session);
    ASSERT_EQ(keys.size(), 1U);
    EXPECT_FALSE(keys[0].alwaysAuthenticate);
}

namespace {

constexpr std::uint16_t kSecondCertFid = 0x4411;

} // namespace

// ---------------------------------------------------------------------------
// ECDSA through the card plugin: the contract's fixed-width r || s
// ---------------------------------------------------------------------------

namespace {

using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResultOutcome;
using LibreSCRS::TestSupport::EcTestKey;

const std::vector<std::uint8_t> kHash384(48, 0x37);

struct EcSigningRig
{
    FakeCardRig<CensusCard> rig;
    std::shared_ptr<const EcTestKey> key;
};

// The PKCS#15 card with one EC P-384 key shaped like the Serbian eID's (no
// field size in the PrKDF, reference 0x47 in DF 3F00/5015) and a real
// certificate over it. It answers the signature in DER, as that card does.
EcSigningRig makeEcSigningRig(const char* readerName, bool derive = false)
{
    EcSigningRig r;
    r.rig = makeCensusRig(readerName);
    r.key = std::make_shared<const EcTestKey>(LibreSCRS::TestSupport::makeEcTestKey("P-384"));
    r.rig.card->files[kPrkdfFid] = ecPrivateKeyRecord(0x01, 0x47, derive);
    r.rig.card->files[kCertFid] = r.key->certDer;
    r.rig.card->acceptedPins = {"1234"};
    r.rig.card->answersSigning = true;
    r.rig.card->psoReply = [key = r.key](const APDUCommand& cmd) { return key->signDer(cmd.data); };
    return r;
}

bool isMseSet(const APDUCommand& cmd)
{
    return cmd.ins == 0x22 && cmd.p1 == 0x41 && cmd.p2 == 0xB6;
}

std::size_t countSince(const std::vector<APDUCommand>& log, std::size_t mark, bool (*matches)(const APDUCommand&))
{
    return static_cast<std::size_t>(std::count_if(log.begin() + static_cast<std::ptrdiff_t>(mark), log.end(), matches));
}

std::optional<APDUCommand> lastMseSince(const std::vector<APDUCommand>& log, std::size_t mark)
{
    std::optional<APDUCommand> found;
    for (std::size_t i = mark; i < log.size(); ++i) {
        if (isMseSet(log[i]))
            found = log[i];
    }
    return found;
}

} // namespace

// ---------------------------------------------------------------------------
// RSA through the card plugin: every RSA mechanism the plugin offers
// ---------------------------------------------------------------------------

namespace {

struct RsaSigningRig
{
    FakeCardRig<CensusCard> rig;
    std::shared_ptr<const LibreSCRS::TestSupport::RsaTestKey> key;
};

// A plain PKCS#15 card -- no PACE -- with one 2048-bit RSA key and its
// certificate. @p refused names the algorithm references its MSE SET refuses:
// {0x02, 0x08} makes a card that signs only what it hashes itself.
RsaSigningRig makeRsaSigningRig(const char* readerName, std::set<std::uint8_t> refused = {})
{
    RsaSigningRig r;
    r.rig = makeSigningRig(readerName, false);
    r.key = std::make_shared<const LibreSCRS::TestSupport::RsaTestKey>(LibreSCRS::TestSupport::makeRsaTestKey());
    r.rig.card->files[kCertFid] = r.key->certDer;
    r.rig.card->rsaKey = r.key.get();
    r.rig.card->refusedAlgorithms = std::move(refused);
    return r;
}

const std::vector<std::uint8_t> kMessage{'t', 'o', ' ', 'b', 'e', ' ', 's', 'i', 'g', 'n', 'e', 'd'};

struct RsaDigestCase
{
    LibreSCRS::Plugin::SignMechanism mechanism;
    const EVP_MD* (*md)();
    LibreSCRS::Internal::Crypto::DigestInfoHash hash;
    std::uint8_t onCardAlgorithm;
    const char* name;
};

const RsaDigestCase kRsaDigestCases[] = {
    {LibreSCRS::Plugin::SignMechanism::RSA_SHA1, &EVP_sha1, LibreSCRS::Internal::Crypto::DigestInfoHash::Sha1, 0x0A,
     "RSA_SHA1"},
    {LibreSCRS::Plugin::SignMechanism::RSA_SHA256, &EVP_sha256, LibreSCRS::Internal::Crypto::DigestInfoHash::Sha256,
     0x28, "RSA_SHA256"},
    {LibreSCRS::Plugin::SignMechanism::RSA_SHA384, &EVP_sha384, LibreSCRS::Internal::Crypto::DigestInfoHash::Sha384,
     0x29, "RSA_SHA384"},
    {LibreSCRS::Plugin::SignMechanism::RSA_SHA512, &EVP_sha512, LibreSCRS::Internal::Crypto::DigestInfoHash::Sha512,
     0x2A, "RSA_SHA512"},
};

std::optional<APDUCommand> lastPsoSince(const std::vector<APDUCommand>& log, std::size_t mark)
{
    std::optional<APDUCommand> found;
    for (std::size_t i = mark; i < log.size(); ++i) {
        if (log[i].ins == 0x2A && log[i].p1 == 0x9E && log[i].p2 == 0x9A)
            found = log[i];
    }
    return found;
}

} // namespace

// canSignPss means "this plugin will make an RSASSA-PSS signature", and this
// one makes none: an RSA key it signs PKCS#1 v1.5 with is still not offered.
TEST(Pkcs15PluginRsa, NoKeyIsOfferedForPss)
{
    auto r = makeRsaSigningRig("RSA Reader PSS");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto keys = plugin->readKeys(*r.rig.session);

    ASSERT_FALSE(keys.empty()) << "rig regression: the RSA key is no longer described";
    for (const auto& key : keys) {
        EXPECT_TRUE(key.canSign) << key.label;
        EXPECT_FALSE(key.canSignPss) << key.label;
    }
}

// A key stored in its own file, without a reference, is described like any
// other, and the card is told to sign with that file.
TEST(Pkcs15PluginKeyAddressing, KeyFileWithoutAReferenceIsSelectedByItsFile)
{
    auto r = makeRsaSigningRig("Key Handle Reader 1");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);
    ASSERT_EQ(key, keyIdOf(r.key->certDer));

    const auto digestInfo =
        LibreSCRS::Internal::Crypto::digestInfoOf(LibreSCRS::Internal::Crypto::DigestInfoHash::Sha256, kMessage);
    const auto result = plugin->sign(*r.rig.session, key, digestInfo, SignMechanism::RSA_PKCS);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    const auto mse = lastMseSince(r.rig.card->log, 0);
    ASSERT_TRUE(mse.has_value());
    ASSERT_GE(mse->data.size(), 4U);
    EXPECT_EQ(std::vector<std::uint8_t>(mse->data.end() - 4, mse->data.end()),
              (std::vector<std::uint8_t>{0x81, 0x02, 0x00, 0x10}))
        << "the key file's id, as a file reference";
}

// The caller's DigestInfo is signed as given, with no secure channel: a plain
// PKCS#15 card signs RSA without PACE.
TEST(Pkcs15PluginRsa, DigestInfoIsSignedWithoutPace)
{
    auto r = makeRsaSigningRig("RSA Reader 0");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto digestInfo =
        LibreSCRS::Internal::Crypto::digestInfoOf(LibreSCRS::Internal::Crypto::DigestInfoHash::Sha256, kMessage);
    const auto result = plugin->sign(*r.rig.session, key, digestInfo, SignMechanism::RSA_PKCS);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(r.key->verifies(EVP_sha256(), kMessage, result.signature));
}

// A raw message under every RSA_SHA* mechanism: the card is handed the
// DigestInfo over that hash, built on the host, as the module hands it.
TEST(Pkcs15PluginRsa, RawMessageIsSignedOverEachHashWithoutPace)
{
    for (const auto& c : kRsaDigestCases) {
        SCOPED_TRACE(c.name);
        auto r = makeRsaSigningRig(c.name);
        CardPluginService registry{pluginDir()};
        auto plugin = loadPkcs15Plugin(registry);
        ASSERT_NE(plugin, nullptr);
        const auto key = depositPin(*plugin, *r.rig.session);
        const auto mark = r.rig.card->log.size();

        const auto result = plugin->sign(*r.rig.session, key, kMessage, c.mechanism);

        ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
        EXPECT_TRUE(r.key->verifies(c.md(), kMessage, result.signature));
        const auto pso = lastPsoSince(r.rig.card->log, mark);
        ASSERT_TRUE(pso.has_value());
        EXPECT_EQ(pso->data, LibreSCRS::Internal::Crypto::digestInfoOf(c.hash, kMessage));
    }
}

// A card that signs only what it hashes itself refuses the DigestInfo forms;
// the plugin then reaches the card's own algorithm for that hash with the raw
// message, as the module's ladder does.
TEST(Pkcs15PluginRsa, HashOnCardCardGetsItsAlgorithmAndTheMessage)
{
    for (const auto& c : kRsaDigestCases) {
        SCOPED_TRACE(c.name);
        auto r = makeRsaSigningRig(c.name, {0x02, 0x08});
        CardPluginService registry{pluginDir()};
        auto plugin = loadPkcs15Plugin(registry);
        ASSERT_NE(plugin, nullptr);
        const auto key = depositPin(*plugin, *r.rig.session);
        const auto mark = r.rig.card->log.size();

        const auto result = plugin->sign(*r.rig.session, key, kMessage, c.mechanism);

        ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
        EXPECT_TRUE(r.key->verifies(c.md(), kMessage, result.signature));
        EXPECT_EQ(r.rig.card->mseAlgorithm, std::optional<std::uint8_t>{c.onCardAlgorithm});
        const auto pso = lastPsoSince(r.rig.card->log, mark);
        ASSERT_TRUE(pso.has_value());
        EXPECT_EQ(pso->data, kMessage);
    }
}

// A card that hashes on card refuses the long message, and then "signs" the
// hash it is handed under its hash-on-card algorithm -- a well-formed RSA
// signature over SHA-256 of the hash, not of the message. It does not verify
// with the certificate's key, so it is never returned as the signature.
TEST(Pkcs15PluginRsa, SignatureThatDoesNotVerifyIsNeverReturned)
{
    auto r = makeRsaSigningRig("RSA Reader Verify", {0x02, 0x08});
    r.rig.card->maxPsoData = 64;
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);
    const std::vector<std::uint8_t> longMessage(300, 0x6D);

    const auto result = plugin->sign(*r.rig.session, key, longMessage, SignMechanism::RSA_SHA256);

    EXPECT_EQ(result.outcome, SignResultOutcome::KeyMismatch) << "no attempt this card answers signs the message";
    EXPECT_TRUE(result.signature.empty());
}

// A card that answers ECDSA in DER and whose PrKDF records no field size:
// the plugin takes the width from the certificate, reads the reply and
// checks it with that certificate's key. No CAN is deposited -- ECDSA input
// is always the hash, so it needs no PACE gate.
TEST(Pkcs15PluginEcdsa, DerReplyComesBackAsFixedWidthRawSignature)
{
    auto r = makeEcSigningRig("ECDSA Reader 0");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kHash384, SignMechanism::ECDSA_SHA384);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_EQ(result.signature.size(), 96U);
    EXPECT_TRUE(r.key->verifiesRaw(kHash384, result.signature));
    const auto mse = lastMseSince(r.rig.card->log, 0);
    ASSERT_TRUE(mse.has_value());
    EXPECT_EQ(mse->data, (std::vector<std::uint8_t>{0x80, 0x01, 0x04, 0x84, 0x01, 0x47}))
        << "ECDSA-plain with the key's reference";
}

// A real signature whose r is below 2^376 (about one in 256): DER writes r
// at least a byte short, the contract wants it left-padded.
TEST(Pkcs15PluginEcdsa, ShortIntegerIsLeftPadded)
{
    auto r = makeEcSigningRig("ECDSA Reader 1");
    const auto shortRs =
        r.key->rawSignatureWhere(kHash384, [](std::span<const std::uint8_t> raw) { return raw[0] == 0x00; });
    r.rig.card->psoReply =
        [der = LibreSCRS::TestSupport::ecdsaDer(std::span(shortRs).first(48), std::span(shortRs).subspan(48))](
            const APDUCommand&) { return der; };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kHash384, SignMechanism::ECDSA_SHA384);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    ASSERT_EQ(result.signature.size(), 96U);
    EXPECT_EQ(result.signature[0], 0x00);
    EXPECT_EQ(result.signature, shortRs);
}

TEST(Pkcs15PluginEcdsa, RawReplyOfTheKeysWidthIsKept)
{
    auto r = makeEcSigningRig("ECDSA Reader 2");
    r.rig.card->psoReply = [key = r.key](const APDUCommand& cmd) {
        return LibreSCRS::TestSupport::ecdsaRawOf(key->signDer(cmd.data), key->fieldBytes);
    };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kHash384, SignMechanism::ECDSA_SHA384);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(r.key->verifiesRaw(kHash384, result.signature));
}

// A valid signature whose DER is exactly 96 bytes also reads as raw r || s.
// The plugin settles it with the certificate's public key.
TEST(Pkcs15PluginEcdsa, AmbiguousReplyIsSettledByTheCertificate)
{
    auto r = makeEcSigningRig("ECDSA Reader 3");
    const auto chosen = r.key->signatureWithRawWidthDer();
    r.rig.card->psoReply = [der = chosen.der](const APDUCommand&) { return der; };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, chosen.hash, SignMechanism::ECDSA_SHA384);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_NE(result.signature, chosen.der);
    EXPECT_TRUE(r.key->verifiesRaw(chosen.hash, result.signature));
}

// A reply that reads as no signature at all is a signature the key does not
// verify: the judge refuses it like any other.
TEST(Pkcs15PluginEcdsa, ReplyOfNeitherShapeIsRefused)
{
    auto r = makeEcSigningRig("ECDSA Reader 4");
    r.rig.card->psoReply = [](const APDUCommand&) { return std::vector<std::uint8_t>(50, 0xA5); };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::KeyMismatch);
    EXPECT_TRUE(result.signature.empty());
}

// A key whose certificate does not read as one, on a card with no public key
// directory, has no public key the plugin can describe it by: it is not among
// the card's keys, and a request under the identity its real certificate
// would give it stops before the PIN reaches the card, so no try is spent.
TEST(Pkcs15PluginEcdsa, NoCertificateWidthStopsBeforeThePin)
{
    auto r = makeEcSigningRig("ECDSA Reader 5");
    r.rig.card->files[kCertFid] = certBlob(); // not X.509
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    EXPECT_TRUE(plugin->readKeys(*r.rig.session).empty());
    // The card's PIN is deposited, so it is not a missing deposit that stops it.
    ASSERT_TRUE(plugin->depositPin(*r.rig.session, listedPin(*plugin, *r.rig.session),
                                   LibreSCRS::Secure::String{std::string_view{"1234"}}));

    const auto result = plugin->sign(*r.rig.session, keyIdOf(r.key->certDer), kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(countSince(r.rig.card->log, 0, isVerifyWithPin), 0U);
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 0U);
}

TEST(Pkcs15PluginEcdsa, RsaKeyRefusesAnEcdsaMechanism)
{
    auto r = makeRsaSigningRig("ECDSA Reader 6");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::NotImplemented);
    EXPECT_EQ(countSince(r.rig.card->log, 0, isVerifyWithPin), 0U) << "no PIN try spent";
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 0U);
}

TEST(Pkcs15PluginEcdsa, WrongHashLengthNeverReachesTheCard)
{
    auto r = makeEcSigningRig("ECDSA Reader 7");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);
    const auto apdus = r.rig.card->log.size();

    const auto result =
        plugin->sign(*r.rig.session, key, std::vector<std::uint8_t>(20, 0x01), SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(r.rig.card->log.size(), apdus);
}

// A wrong PIN must read as a wrong PIN: a host that sees PluginError cannot
// tell it from a broken card, and the agent would read it as a lost channel.
TEST(Pkcs15PluginEcdsa, RefusedPinIsReportedAsPinIncorrect)
{
    auto r = makeEcSigningRig("ECDSA Reader 8");
    r.rig.card->acceptedPins = {"9999"};
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PinIncorrect);
    EXPECT_EQ(countSince(r.rig.card->log, 0, isVerifyWithPin), 1U) << "a refused PIN is presented once";
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 0U);
}

TEST(Pkcs15PluginEcdsa, EachKeyInOneDfSignsWithItsOwnReference)
{
    auto r = makeEcSigningRig("ECDSA Reader 9");
    const auto second = std::make_shared<const EcTestKey>(LibreSCRS::TestSupport::makeEcTestKey("P-384"));
    r.rig.card->files[kPrkdfFid] =
        joined({ecPrivateKeyRecord(0x01, 0x47, false), ecPrivateKeyRecord(0x02, 0x48, false)});
    r.rig.card->files[kCdfFid] = joined({certificateRecord(0x01, kCertFid), certificateRecord(0x02, kSecondCertFid)});
    r.rig.card->files[kSecondCertFid] = second->certDer;
    // The card signs with the key its last MANAGE SECURITY ENVIRONMENT chose.
    r.rig.card->psoReply = [first = r.key, second, card = r.rig.card.get()](const APDUCommand& cmd) {
        const auto mse = lastMseSince(card->log, 0);
        const bool choseSecond = mse && !mse->data.empty() && mse->data.back() == 0x48;
        return (choseSecond ? second : first)->signDer(cmd.data);
    };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    // Both keys name the card's one PIN.
    depositFor(*plugin, *r.rig.session, describedKey(*plugin, *r.rig.session, keyIdOf(r.key->certDer)), "1234");

    const struct
    {
        std::shared_ptr<const EcTestKey> key;
        std::uint8_t reference;
    } cases[] = {{second, 0x48}, {r.key, 0x47}};
    for (const auto& c : cases) {
        SCOPED_TRACE(static_cast<int>(c.reference));
        const auto mark = r.rig.card->log.size();
        const auto result =
            plugin->sign(*r.rig.session, keyIdOf(c.key->certDer), kHash384, SignMechanism::ECDSA_SHA384);
        ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
        EXPECT_TRUE(c.key->verifiesRaw(kHash384, result.signature));
        const auto mse = lastMseSince(r.rig.card->log, mark);
        ASSERT_TRUE(mse.has_value());
        ASSERT_FALSE(mse->data.empty());
        EXPECT_EQ(mse->data.back(), c.reference);
    }
}

// Two EC keys in ONE DF, told apart only by their key references: each is
// described on its own, under its own public key, and each certificate names
// its own key.
TEST(Pkcs15PluginKeyAddressing, KeysInOneDfAreDescribedApart)
{
    auto r = makeEcSigningRig("Key Handle Reader 0");
    const auto second = LibreSCRS::TestSupport::makeEcTestKey("P-384");
    r.rig.card->files[kPrkdfFid] =
        joined({ecPrivateKeyRecord(0x01, 0x47, false), ecPrivateKeyRecord(0x02, 0x48, false)});
    r.rig.card->files[kCdfFid] = joined({certificateRecord(0x01, kCertFid), certificateRecord(0x02, kSecondCertFid)});
    r.rig.card->files[kSecondCertFid] = second.certDer;
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto keys = plugin->readKeys(*r.rig.session);
    const auto certs = plugin->readCertificates(*r.rig.session);

    ASSERT_EQ(keys.size(), 2U);
    EXPECT_EQ(keys[0].id, keyIdOf(r.key->certDer));
    EXPECT_EQ(keys[1].id, keyIdOf(second.certDer));
    EXPECT_EQ(keys[0].cardId, (std::vector<std::uint8_t>{0x01}));
    EXPECT_EQ(keys[1].cardId, (std::vector<std::uint8_t>{0x02}));
    ASSERT_EQ(certs.size(), 2U);
    EXPECT_EQ(certs[0].key, keys[0].id);
    EXPECT_EQ(certs[1].key, keys[1].id);
}

// ---------------------------------------------------------------------------
// The card's key usage decides whether a key signs at all
// ---------------------------------------------------------------------------

// A key the card lets decrypt and nothing else is described as one that does
// not sign, and a request to sign with it stops at the session's own key
// table: no transaction, no command, and the PIN deposited for it stays where
// it was -- the card's other key, under the same PIN, then signs with it.
TEST(Pkcs15PluginSignUsage, KeyWithoutASignBitIsRefusedWithoutTheCard)
{
    auto r = makeEcSigningRig("Sign Usage Reader 0");
    const auto second = std::make_shared<const EcTestKey>(LibreSCRS::TestSupport::makeEcTestKey("P-384"));
    r.rig.card->files[kPrkdfFid] =
        joined({LibreSCRS::TestSupport::ecPrivateKeyRecordWithUsage(0x01, 0x47, {0x01}, 0x5015, false,
                                                                    LibreSCRS::TestSupport::kKeyUsageDecryptOnly),
                ecPrivateKeyRecord(0x02, 0x48, false)});
    r.rig.card->files[kCdfFid] = joined({certificateRecord(0x01, kCertFid), certificateRecord(0x02, kSecondCertFid)});
    r.rig.card->files[kSecondCertFid] = second->certDer;
    r.rig.card->psoReply = [second](const APDUCommand& cmd) { return second->signDer(cmd.data); };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto decryptOnly = describedKey(*plugin, *r.rig.session, keyIdOf(r.key->certDer));
    const auto signing = describedKey(*plugin, *r.rig.session, keyIdOf(second->certDer));
    EXPECT_FALSE(decryptOnly.canSign);
    EXPECT_TRUE(signing.canSign);
    ASSERT_EQ(decryptOnly.pin, signing.pin) << "rig: both keys name the card's one PIN";
    depositFor(*plugin, *r.rig.session, decryptOnly, "1234");

    const auto commands = r.rig.card->log.size();
    const auto transactions = r.rig.card->transaction;
    const auto refused = plugin->sign(*r.rig.session, decryptOnly.id, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(refused.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(refused.signature.empty());
    EXPECT_EQ(r.rig.card->log.size(), commands) << "a command reached the card";
    EXPECT_EQ(r.rig.card->transaction, transactions) << "a transaction was taken";

    // The deposit is still there: nothing is deposited again.
    const auto signedWith = plugin->sign(*r.rig.session, signing.id, kHash384, SignMechanism::ECDSA_SHA384);
    ASSERT_EQ(signedWith.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(second->verifiesRaw(kHash384, signedWith.signature));
    EXPECT_EQ(countSince(r.rig.card->log, commands, isVerifyWithPin), 1U);
}

// The same key on a session that has not read its keys yet: the card is read
// to find the key, and that is all -- no PIN is presented, no key is chosen,
// nothing is signed.
TEST(Pkcs15PluginSignUsage, KeyWithoutASignBitIsRefusedBeforeItsPinOnAFreshSession)
{
    auto r = makeEcSigningRig("Sign Usage Reader 1");
    r.rig.card->files[kPrkdfFid] = LibreSCRS::TestSupport::ecPrivateKeyRecordWithUsage(
        0x01, 0x47, {0x01}, 0x5015, false, LibreSCRS::TestSupport::kKeyUsageDecryptOnly);
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    // The card's one PIN, by the name the plugin will give it: reference 01,
    // not local.
    ASSERT_TRUE(plugin->depositPin(*r.rig.session, kAnyPin, LibreSCRS::Secure::String{std::string_view{"1234"}}));
    ASSERT_TRUE(r.rig.card->log.empty()) << "rig: a deposit reads nothing";

    const auto result = plugin->sign(*r.rig.session, keyIdOf(r.key->certDer), kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_FALSE(r.rig.card->log.empty()) << "control: the card was read to find the key";
    EXPECT_EQ(countSince(r.rig.card->log, 0, isVerifyWithPin), 0U);
    EXPECT_EQ(countSince(r.rig.card->log, 0, isMseSet), 0U);
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 0U);
    // The key was found and the deposit is the one it names: with the usage
    // aside nothing else stops it (KeyWithOnlyNonRepudiationSigns).
    const auto key = soleKey(*plugin, *r.rig.session);
    EXPECT_FALSE(key.canSign);
    EXPECT_EQ(key.pin, kAnyPin);
}

// Control: nonRepudiation alone is a signing usage.
TEST(Pkcs15PluginSignUsage, KeyWithOnlyNonRepudiationSigns)
{
    auto r = makeEcSigningRig("Sign Usage Reader 2");
    r.rig.card->files[kPrkdfFid] = LibreSCRS::TestSupport::ecPrivateKeyRecordWithUsage(
        0x01, 0x47, {0x01}, 0x5015, false, LibreSCRS::TestSupport::kKeyUsageNonRepudiationOnly);
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    ASSERT_TRUE(plugin->depositPin(*r.rig.session, kAnyPin, LibreSCRS::Secure::String{std::string_view{"1234"}}));

    const auto result = plugin->sign(*r.rig.session, keyIdOf(r.key->certDer), kHash384, SignMechanism::ECDSA_SHA384);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(r.key->verifiesRaw(kHash384, result.signature));
    EXPECT_TRUE(soleKey(*plugin, *r.rig.session).canSign);
}

// Cards that write r and s at the full field width answer
// 30 66 02 31 00 r 02 31 00 s or 30 64 02 30 r 02 30 s -- not DER for about
// half of all signatures. Both are the key's signature, and come back as one.
TEST(Pkcs15PluginEcdsa, FixedWidthIntegersFromTheCardAreAccepted)
{
    for (const bool zeroPrefix : {true, false}) {
        SCOPED_TRACE(zeroPrefix);
        auto r = makeEcSigningRig(zeroPrefix ? "ECDSA Reader 10" : "ECDSA Reader 11");
        r.rig.card->psoReply = [key = r.key, zeroPrefix](const APDUCommand& cmd) {
            return LibreSCRS::TestSupport::fixedWidthSequence(
                LibreSCRS::TestSupport::ecdsaRawOf(key->signDer(cmd.data), key->fieldBytes), zeroPrefix);
        };
        CardPluginService registry{pluginDir()};
        auto plugin = loadPkcs15Plugin(registry);
        ASSERT_NE(plugin, nullptr);
        const auto key = depositPin(*plugin, *r.rig.session);

        const auto result = plugin->sign(*r.rig.session, key, kHash384, SignMechanism::ECDSA_SHA384);

        ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
        EXPECT_EQ(result.signature.size(), 96U);
        EXPECT_TRUE(r.key->verifiesRaw(kHash384, result.signature));
    }
}

// Key references are local to a DF: two keys in two DFs may carry the same
// one and so share a handle -- and here the card describes both by one public
// key, so they would share an identity too. Such an identity names no single
// key: neither is described, none is guessed, and no PIN try is spent on it.
TEST(Pkcs15PluginEcdsa, KeysSharingAHandleAreNeverGuessed)
{
    auto r = makeEcSigningRig("ECDSA Reader 13");
    r.rig.card->files[kPrkdfFid] =
        joined({ecPrivateKeyRecord(0x01, 0x47, false), ecPrivateKeyRecord(0x02, 0x47, false, 0x5016)});
    // Both keys have a readable certificate, so only the shared name can
    // stop the request: without the check either key would sign.
    r.rig.card->files[kCdfFid] = joined({certificateRecord(0x01, kCertFid), certificateRecord(0x02, kSecondCertFid)});
    r.rig.card->files[kSecondCertFid] = r.key->certDer;
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto shared = keyIdOf(r.key->certDer);
    EXPECT_TRUE(plugin->readKeys(*r.rig.session).empty()) << "a public key two keys carry describes neither";
    // The card's PIN is deposited, so it is not a missing deposit that stops it.
    ASSERT_TRUE(plugin->depositPin(*r.rig.session, listedPin(*plugin, *r.rig.session),
                                   LibreSCRS::Secure::String{std::string_view{"1234"}}));

    const auto result = plugin->sign(*r.rig.session, shared, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(countSince(r.rig.card->log, 0, isVerifyWithPin), 0U);
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 0U);

    // No certificate names a key either: a host reads a certificate without
    // one as "verify-only", not as a key it may ask to sign.
    const auto certs = plugin->readCertificates(*r.rig.session);
    ASSERT_EQ(certs.size(), 2U);
    for (const auto& cert : certs)
        EXPECT_FALSE(cert.key.has_value());
}

// A hash longer than the key's field -- SHA-512 with a P-384 key, a pair TLS
// allows: the card gets its leftmost 48 bytes, the ones FIPS 186-4 signs and
// the ones OpenSC sends. This card refuses a wider input, as one under PACE
// might with a plain reply that ends the session. The signature verifies
// over the whole hash.
TEST(Pkcs15PluginEcdsa, HashLongerThanTheFieldReachesTheCardCut)
{
    auto r = makeEcSigningRig("ECDSA Reader 14");
    std::vector<std::uint8_t> hash512(64);
    for (std::size_t i = 0; i < hash512.size(); ++i)
        hash512[i] = static_cast<std::uint8_t>(0xB0 + i);
    r.rig.card->psoReply = [key = r.key](const APDUCommand& cmd) {
        return cmd.data.size() == key->fieldBytes ? key->signDer(cmd.data) : std::vector<std::uint8_t>{};
    };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, hash512, SignMechanism::ECDSA_SHA512);

    std::optional<APDUCommand> pso;
    for (const auto& cmd : r.rig.card->log) {
        if (isPso(cmd))
            pso = cmd;
    }
    ASSERT_TRUE(pso.has_value());
    EXPECT_EQ(pso->data, std::vector<std::uint8_t>(hash512.begin(), hash512.begin() + 48))
        << "the card was sent " << pso->data.size() << " bytes";
    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_TRUE(r.key->verifiesRaw(hash512, result.signature));
}

// ---------------------------------------------------------------------------
// The signature judge: nothing the named key does not verify leaves the plugin
// ---------------------------------------------------------------------------

// The card layer signs only under a judge: without one it refuses before the
// applet is selected, so no PIN try is spent on a signature nobody checks.
TEST(Pkcs15SignatureJudge, SignWithEmptyAcceptorThrowsBeforeVerify)
{
    auto rig = makeSigningRig("Judge Reader 0", false);
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    PlainChannel channel(conn, pkcs15Aid());
    pkcs15::PKCS15Card card(channel);
    const auto profile = card.readProfile();
    ASSERT_FALSE(profile.privateKeys.empty());
    ASSERT_FALSE(profile.pins.empty());
    const auto mark = rig.card->log.size();

    EXPECT_THROW((void)card.sign(profile.privateKeys[0], "1234", profile.pins[0], kToBeSigned, kToBeSigned,
                                 pkcs15::SignScheme::RsaPkcs1, pkcs15::EcdsaRawCheck{}),
                 std::invalid_argument);

    EXPECT_EQ(rig.card->log.size(), mark) << "nothing reaches the card";
    EXPECT_FALSE(card.signatureRefused());
}

// The accessor the plugin builds KeyMismatch from: set when the card answered
// and the judge passed nothing, cleared by a signature the judge accepts.
TEST(Pkcs15SignatureJudge, RefusalIsReportedOnlyWhenNoSignaturePassed)
{
    auto rig = makeSigningRig("Judge Reader 1", false);
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    PlainChannel channel(conn, pkcs15Aid());
    pkcs15::PKCS15Card card(channel);
    const auto profile = card.readProfile();
    ASSERT_FALSE(profile.privateKeys.empty());
    ASSERT_FALSE(profile.pins.empty());
    const auto sign = [&](const pkcs15::EcdsaRawCheck& accepts) {
        return card.sign(profile.privateKeys[0], "1234", profile.pins[0], kToBeSigned, kToBeSigned,
                         pkcs15::SignScheme::RsaPkcs1, accepts);
    };

    EXPECT_THROW((void)sign([](std::span<const std::uint8_t>) { return false; }), std::runtime_error);
    EXPECT_TRUE(card.signatureRefused());
    EXPECT_FALSE(card.pinRefusal().has_value());

    // The first answer is refused, the second accepted: a ladder that ends in
    // an accepted signature reports no refusal.
    int asked = 0;
    const auto signature = sign([&asked](std::span<const std::uint8_t>) { return ++asked > 1; });
    EXPECT_FALSE(signature.empty());
    EXPECT_EQ(asked, 2);
    EXPECT_FALSE(card.signatureRefused());

    // A judge that throws after it refused has given no verdict.
    asked = 0;
    EXPECT_THROW((void)sign([&asked](std::span<const std::uint8_t>) -> bool {
                     if (++asked > 1)
                         throw std::bad_alloc();
                     return false;
                 }),
                 std::bad_alloc);
    EXPECT_EQ(asked, 2);
    EXPECT_FALSE(card.signatureRefused());

    // A refused PIN is not a refused signature.
    EXPECT_THROW((void)card.sign(profile.privateKeys[0], "0000", profile.pins[0], kToBeSigned, kToBeSigned,
                                 pkcs15::SignScheme::RsaPkcs1, [](std::span<const std::uint8_t>) { return false; }),
                 std::runtime_error);
    EXPECT_FALSE(card.signatureRefused());
    EXPECT_TRUE(card.pinRefusal().has_value());
}

// A well-formed PKCS#1 signature made by a key other than the certificate's:
// the card answered, and nothing is returned.
TEST(Pkcs15SignatureJudge, SignRefusesRsaSignatureOfAnotherKey)
{
    auto r = makeRsaSigningRig("Judge Reader 2");
    const auto other = LibreSCRS::TestSupport::makeRsaTestKey("another RSA key");
    r.rig.card->rsaKey = &other;
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kMessage, SignMechanism::RSA_SHA256);

    EXPECT_EQ(result.outcome, SignResultOutcome::KeyMismatch);
    EXPECT_TRUE(result.signature.empty());
    // What a mismatch costs the card, exactly: every form of the ladder under
    // both strategies, and the PIN once per strategy. More is a regression.
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 20U) << "the card signed; the plugin refused what came back";
    EXPECT_EQ(countSince(r.rig.card->log, 0, isVerifyWithPin), 2U);
}

TEST(Pkcs15SignatureJudge, SignRefusesEcdsaSignatureOfAnotherKey)
{
    auto r = makeEcSigningRig("Judge Reader 3");
    const auto other = std::make_shared<const EcTestKey>(LibreSCRS::TestSupport::makeEcTestKey("P-384"));
    r.rig.card->psoReply = [other](const APDUCommand& cmd) { return other->signDer(cmd.data); };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::KeyMismatch);
    EXPECT_TRUE(result.signature.empty());
    // The judge sits in the ladder for ECDSA too: a refused answer is asked
    // for again under the other key reference and the other strategy, with
    // the PIN once per strategy. That is the whole cost; more is a regression.
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 4U) << "the card signed; the plugin refused what came back";
    EXPECT_EQ(countSince(r.rig.card->log, 0, isVerifyWithPin), 2U);
}

// The card answers a signature the key does not verify, and then the reader
// fails before the ladder is through. Nothing was decided: the failure is the
// reader's, and is not reported as a signature that does not verify.
TEST(Pkcs15SignatureJudge, ReaderFailureAfterARefusedSignatureIsNotAKeyMismatch)
{
    auto r = makeEcSigningRig("Judge Reader 9");
    const auto other = std::make_shared<const EcTestKey>(LibreSCRS::TestSupport::makeEcTestKey("P-384"));
    r.rig.card->psoReply = [other](const APDUCommand& cmd) { return other->signDer(cmd.data); };
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*r.rig.session);
    // The second VERIFY carrying the PIN opens the second strategy: the reader goes there.
    conn.setTransmitFilter([card = r.rig.card, verifies = 0](const APDUCommand& cmd) mutable
                               -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
        if (isVerifyWithPin(cmd) && ++verifies == 2) {
            return std::unexpected(LibreSCRS::SmartCard::TransportError{
                LibreSCRS::SmartCard::TransportError::Kind::NoCardPresent, "card removed"});
        }
        return (*card)(cmd);
    });
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kHash384, SignMechanism::ECDSA_SHA384);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_TRUE(result.signature.empty());
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 2U) << "rig: the first strategy was refused before the failure";
}

// The deposit of the key's PIN is erased while another PIN's stays: the next
// sign finds nothing under the key's own PIN and stops there, before a
// transaction and before any command. The deposit that is left is never the
// one presented.
TEST(Pkcs15PluginPinCredential, ErasedPinStopsTheNextSignBeforeTheCard)
{
    auto r = makeRsaSigningRig("AA Plugin Reader 1");
    auto& rig = r.rig;
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = soleKey(*plugin, *rig.session);
    ASSERT_TRUE(key.pin.has_value());
    const PinId another{
        static_cast<std::uint8_t>(key.pin->reference + 1), LibreSCRS::Plugin::PinScope::Df, {0x3F, 0x00}};
    ASSERT_NE(another, *key.pin);
    ASSERT_TRUE(plugin->depositPin(*rig.session, another, LibreSCRS::Secure::String{std::string_view{"1234"}}));
    ASSERT_TRUE(plugin->depositPin(*rig.session, *key.pin, LibreSCRS::Secure::String{std::string_view{"1234"}}));

    // Control: with the key's PIN deposited, the sign goes to the card.
    auto transactions = rig.card->transaction;
    auto apdus = rig.card->log.size();
    ASSERT_EQ(plugin->sign(*rig.session, key.id, kMessage, SignMechanism::RSA_SHA256).outcome, SignResultOutcome::Ok);
    ASSERT_TRUE(rig.card->transaction > transactions && rig.card->log.size() > apdus)
        << "rig regression: a deposited PIN no longer drives the sign to the card";

    ASSERT_TRUE(plugin->depositPin(*rig.session, *key.pin, LibreSCRS::Secure::String{}));
    transactions = rig.card->transaction;
    apdus = rig.card->log.size();
    const auto result = plugin->sign(*rig.session, key.id, kMessage, SignMechanism::RSA_SHA256);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(rig.card->transaction, transactions);
    EXPECT_EQ(rig.card->log.size(), apdus) << "an erased PIN must stop the sign before anything reaches the card";
}

// A key whose certificate file does not hold a certificate, on a card with no
// public key directory, is not among the keys the plugin describes: the
// identity its real certificate would give it names no key, and a request
// under it is turned away before the PIN is presented, though the card holds
// the key and would sign.
TEST(Pkcs15SignatureJudge, SignWithUnreadableCertificateIsRefused)
{
    auto r = makeRsaSigningRig("Judge Reader 5");
    auto& rig = r.rig;
    rig.card->files[kCertFid] = certBlob(); // not X.509
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    EXPECT_TRUE(plugin->readKeys(*rig.session).empty());
    ASSERT_TRUE(plugin->depositPin(*rig.session, listedPin(*plugin, *rig.session),
                                   LibreSCRS::Secure::String{std::string_view{"1234"}}));

    const auto result = plugin->sign(*rig.session, keyIdOf(r.key->certDer), kMessage, SignMechanism::RSA_SHA256);

    EXPECT_EQ(result.outcome, SignResultOutcome::PluginError);
    EXPECT_EQ(countSince(rig.card->log, 0, isVerifyWithPin), 0U) << "no PIN try spent";
    EXPECT_EQ(countSince(rig.card->log, 0, isPso), 0U);
}

// The first form the card answers is the key's signature over another value;
// the ladder goes on, and the second form's answer is the one returned.
TEST(Pkcs15SignatureJudge, LadderStillFindsTheSecondForm)
{
    auto r = makeRsaSigningRig("Judge Reader 6");
    r.rig.card->rsaKey = nullptr; // scripted answers instead of the key's own
    const std::vector<std::uint8_t> anotherMessage{'a', 'n', 'o', 't', 'h', 'e', 'r'};
    const auto wrong = r.key->signPkcs1(EVP_sha256(), anotherMessage);
    const auto right = r.key->signPkcs1(EVP_sha256(), kMessage);
    ASSERT_FALSE(wrong.empty());
    ASSERT_FALSE(right.empty());
    r.rig.card->psoReply = [wrong, right, asked = 0](const APDUCommand&) mutable {
        return asked++ == 0 ? wrong : right;
    };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kMessage, SignMechanism::RSA_SHA256);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_EQ(result.signature, right);
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 2U);
}

// A card that writes the signature as a number drops its leading zero byte:
// 255 bytes for a 2048-bit key. It is the same integer, so it leaves the
// plugin at the modulus length, and verified.
TEST(Pkcs15SignatureJudge, RsaReplyShorterThanTheModulusIsLeftPadded)
{
    auto r = makeRsaSigningRig("Judge Reader 7");
    r.rig.card->rsaKey = nullptr;
    const auto chosen = leadingZeroSignature(*r.key);
    ASSERT_EQ(chosen.signature.size(), 256U);
    const std::vector<std::uint8_t> shortReply(chosen.signature.begin() + 1, chosen.signature.end());
    r.rig.card->psoReply = [shortReply](const APDUCommand&) { return shortReply; };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, chosen.message, SignMechanism::RSA_SHA256);

    ASSERT_EQ(result.outcome, SignResultOutcome::Ok);
    EXPECT_EQ(result.signature.size(), 256U);
    EXPECT_EQ(result.signature, chosen.signature);
    EXPECT_TRUE(r.key->verifies(EVP_sha256(), chosen.message, result.signature));
    EXPECT_EQ(countSince(r.rig.card->log, 0, isPso), 1U) << "the first answer is the signature";
}

// A reply longer than the modulus is not that integer written out: refused,
// though the bytes after its first are the key's signature.
TEST(Pkcs15SignatureJudge, RsaReplyLongerThanTheModulusIsRefused)
{
    auto r = makeRsaSigningRig("Judge Reader 8");
    r.rig.card->rsaKey = nullptr;
    auto longReply = r.key->signPkcs1(EVP_sha256(), kMessage);
    ASSERT_EQ(longReply.size(), 256U);
    longReply.insert(longReply.begin(), std::uint8_t{0x00});
    r.rig.card->psoReply = [longReply](const APDUCommand&) { return longReply; };
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);

    const auto result = plugin->sign(*r.rig.session, key, kMessage, SignMechanism::RSA_SHA256);

    EXPECT_EQ(result.outcome, SignResultOutcome::KeyMismatch);
    EXPECT_TRUE(result.signature.empty());
}

// ---------------------------------------------------------------------------
// Key agreement: the card may allow it, this plugin does not perform it
// ---------------------------------------------------------------------------

class Pkcs15PluginDerive : public ::testing::Test
{
protected:
    void SetUp() override
    {
        LibreSCRS::log::init([this](LibreSCRS::log::Level, std::string_view line) { lines.emplace_back(line); },
                             "test.pkcs15");
    }
    void TearDown() override
    {
        LibreSCRS::log::resetForTest();
    }

    [[nodiscard]] std::size_t linesMentioningKeyAgreement() const
    {
        return static_cast<std::size_t>(std::count_if(lines.begin(), lines.end(), [](const std::string& line) {
            return line.find("key agreement") != std::string::npos;
        }));
    }

    std::vector<std::string> lines;
};

// canDerive means "this plugin will run ECDH", not "the card allows it". The
// card's bit is not lost: one line per card session says why the key is not
// offered for it.
TEST_F(Pkcs15PluginDerive, CardAllowsDeriveButThisPluginDoesNot)
{
    auto r = makeEcSigningRig("Derive Reader 0", /*derive=*/true);
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto keys = plugin->readKeys(*r.rig.session);

    ASSERT_EQ(keys.size(), 1U);
    EXPECT_FALSE(keys[0].canDerive);
    EXPECT_EQ(linesMentioningKeyAgreement(), 1U);

    // A host resolves its key through readCertificates on every operation;
    // the line belongs to the card session, not to each of those reads.
    (void)plugin->readCertificates(*r.rig.session);
    (void)plugin->readCertificates(*r.rig.session);
    EXPECT_EQ(linesMentioningKeyAgreement(), 1U) << "once per card session";

    // Control: a key without the bit says nothing.
    auto quiet = makeEcSigningRig("Derive Reader 1", /*derive=*/false);
    lines.clear();
    (void)plugin->readCertificates(*quiet.rig.session);
    EXPECT_EQ(linesMentioningKeyAgreement(), 0U);
}

TEST_F(Pkcs15PluginDerive, EcdhIsNotImplemented)
{
    auto r = makeEcSigningRig("Derive Reader 2", /*derive=*/true);
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = depositPin(*plugin, *r.rig.session);
    std::vector<std::uint8_t> point(97, 0x3C);
    point[0] = 0x04;
    const auto apdus = r.rig.card->log.size();

    const auto result = plugin->decipher(*r.rig.session, key, point, LibreSCRS::Plugin::DecipherMechanism::ECDH_RAW);

    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::DecipherResultOutcome::NotImplemented);
    EXPECT_EQ(r.rig.card->log.size(), apdus);
}

// ---------------------------------------------------------------------------
// The PIN a key names, and one user-PIN rule for every operation
// ---------------------------------------------------------------------------

namespace {

// The PIN reference of the one VERIFY carrying a PIN after @p mark.
std::vector<std::uint8_t> verifyReferencesSince(const std::vector<APDUCommand>& log, std::size_t mark)
{
    std::vector<std::uint8_t> refs;
    for (std::size_t i = mark; i < log.size(); ++i) {
        if (isVerifyWithPin(log[i]))
            refs.push_back(log[i].p2);
    }
    return refs;
}

// Three RSA keys, made once: key generation is the slow part of these rigs.
const std::array<std::shared_ptr<const LibreSCRS::TestSupport::RsaTestKey>, 3>& twoPinRigKeys()
{
    static const std::array<std::shared_ptr<const LibreSCRS::TestSupport::RsaTestKey>, 3> keys{
        std::make_shared<const LibreSCRS::TestSupport::RsaTestKey>(LibreSCRS::TestSupport::makeRsaTestKey("User key")),
        std::make_shared<const LibreSCRS::TestSupport::RsaTestKey>(
            LibreSCRS::TestSupport::makeRsaTestKey("Signature key")),
        std::make_shared<const LibreSCRS::TestSupport::RsaTestKey>(
            LibreSCRS::TestSupport::makeRsaTestKey("Key without a PIN")),
    };
    return keys;
}

constexpr std::uint16_t kThirdCertFid = 0x4412;

// The hardware-scanned AppletSuiteGen1 AODF (User PIN id 06 ref 0x86,
// Signature PIN id 22 ref 0x92) and a PrKDF of two keys, one protected by
// each, plus a key that names no PIN. Each key has its own certificate, and
// the card pads and signs the DigestInfo it is handed with the key whose PIN
// was presented last.
FakeCardRig<CensusCard> makeTwoPinRig(const char* readerName)
{
    auto rig = makeCensusRig(readerName);
    const auto& aodf = LibreSCRS::test::fixtures::kAppletSuiteGen1Aodf20260718;
    rig.card->files[kAodfFid] = std::vector<std::uint8_t>(aodf.begin(), aodf.end());
    rig.card->files[kPrkdfFid] = joined(
        {rsaKeyRecord(0x01, {0x06}, 0x4410), rsaKeyRecord(0x02, {0x22}, 0x4411), rsaKeyRecord(0x03, {}, 0x4412)});
    const auto& keys = twoPinRigKeys();
    rig.card->files[kCdfFid] = joined({certificateRecord(0x01, kCertFid), certificateRecord(0x02, kSecondCertFid),
                                       certificateRecord(0x03, kThirdCertFid)});
    rig.card->files[kCertFid] = keys[0]->certDer;
    rig.card->files[kSecondCertFid] = keys[1]->certDer;
    rig.card->files[kThirdCertFid] = keys[2]->certDer;
    rig.card->selectableDfs.push_back(0x0DF5);
    rig.card->acceptedPins = {"123456"};
    rig.card->answersSigning = true;
    rig.card->psoReply = [keys, card = rig.card.get()](const APDUCommand& cmd) {
        std::uint8_t presented = 0;
        for (const auto& sent : card->log) {
            if (isVerifyWithPin(sent))
                presented = sent.p2;
        }
        return keys[presented == 0x92 ? 1 : 0]->signPkcs1(nullptr, cmd.data);
    };
    return rig;
}

} // namespace

// Each key is signed with the PIN its authId names: the authentication key
// with the User PIN (0x86), the signing key with the Signature PIN (0x92).
// "The first user PIN" for both would present one PIN to the other's key and
// spend the other's tries.
TEST(Pkcs15PluginKeyPin, EachKeyIsSignedWithThePinItNames)
{
    auto rig = makeTwoPinRig("Two PIN Reader 0");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto& keys = twoPinRigKeys();
    const auto userKey = describedKey(*plugin, *rig.session, keyIdOf(keys[0]->certDer));
    const auto signatureKey = describedKey(*plugin, *rig.session, keyIdOf(keys[1]->certDer));
    ASSERT_TRUE(userKey.pin.has_value());
    ASSERT_TRUE(signatureKey.pin.has_value());
    EXPECT_NE(*userKey.pin, *signatureKey.pin);
    depositFor(*plugin, *rig.session, userKey, "123456");
    depositFor(*plugin, *rig.session, signatureKey, "123456");

    const auto digestInfo =
        LibreSCRS::Internal::Crypto::digestInfoOf(LibreSCRS::Internal::Crypto::DigestInfoHash::Sha256, kToBeSigned);
    auto mark = rig.card->log.size();
    auto result = plugin->sign(*rig.session, userKey.id, digestInfo, LibreSCRS::Plugin::SignMechanism::RSA_PKCS);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::SignResultOutcome::Ok);
    EXPECT_EQ(verifyReferencesSince(rig.card->log, mark), (std::vector<std::uint8_t>{0x86}));

    mark = rig.card->log.size();
    result = plugin->sign(*rig.session, signatureKey.id, digestInfo, LibreSCRS::Plugin::SignMechanism::RSA_PKCS);
    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::SignResultOutcome::Ok);
    EXPECT_EQ(verifyReferencesSince(rig.card->log, mark), (std::vector<std::uint8_t>{0x92}));
}

// A key the card names no PIN for is described, and not signed with: this
// plugin runs no private-key operation without a VERIFY, and guesses no PIN
// for it though both of the card's PINs are deposited.
TEST(Pkcs15PluginKeyPin, KeyThatNamesNoPinNeverReachesTheCard)
{
    auto rig = makeTwoPinRig("Two PIN Reader 1");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto& keys = twoPinRigKeys();
    depositFor(*plugin, *rig.session, describedKey(*plugin, *rig.session, keyIdOf(keys[0]->certDer)), "123456");
    depositFor(*plugin, *rig.session, describedKey(*plugin, *rig.session, keyIdOf(keys[1]->certDer)), "123456");
    const auto unprotected = describedKey(*plugin, *rig.session, keyIdOf(keys[2]->certDer));
    EXPECT_FALSE(unprotected.pin.has_value());

    const auto digestInfo =
        LibreSCRS::Internal::Crypto::digestInfoOf(LibreSCRS::Internal::Crypto::DigestInfoHash::Sha256, kToBeSigned);
    const auto mark = rig.card->log.size();
    const auto result =
        plugin->sign(*rig.session, unprotected.id, digestInfo, LibreSCRS::Plugin::SignMechanism::RSA_PKCS);

    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::SignResultOutcome::PluginError);
    EXPECT_TRUE(verifyReferencesSince(rig.card->log, mark).empty()) << "no PIN is guessed for it";
    EXPECT_EQ(rig.card->log.size(), mark) << "nothing reaches the card for it";
}

// A PIN longer than the AODF allows is refused before any VERIFY: the card's
// counter is not spent on a value that cannot be its PIN.
TEST(Pkcs15PluginKeyPin, PinOfTheWrongLengthNeverReachesTheCard)
{
    auto rig = makeTwoPinRig("Two PIN Reader 2");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto userKey = describedKey(*plugin, *rig.session, keyIdOf(twoPinRigKeys()[0]->certDer));
    depositFor(*plugin, *rig.session, userKey, "1234567890123");

    const auto digestInfo =
        LibreSCRS::Internal::Crypto::digestInfoOf(LibreSCRS::Internal::Crypto::DigestInfoHash::Sha256, kToBeSigned);
    const auto mark = rig.card->log.size();
    const auto result = plugin->sign(*rig.session, userKey.id, digestInfo, LibreSCRS::Plugin::SignMechanism::RSA_PKCS);

    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::SignResultOutcome::PinIncorrect);
    EXPECT_TRUE(verifyReferencesSince(rig.card->log, mark).empty());
}

// A change names its PIN by the id the PIN list publishes: a "PACE CAN" label
// without the CAN's shape is listed as a user PIN, and a change under that
// entry's id addresses that PIN, not one a label rule skips to.
TEST(Pkcs15PluginUserPin, ChangeAddressesTheUserPinTheListShows)
{
    auto rig = makeCensusRig("User PIN Reader 0");
    // SAMPLE_AODF's first two entries -- "PACE CAN" (ref 0x02) and "User PIN"
    // (ref 0x86) -- with the User PIN's local flag cleared, so neither is a
    // local PIN and the rule's order alone decides.
    const auto& sample = pkcs15::test_vectors::SAMPLE_AODF;
    std::vector<std::uint8_t> aodf(sample.begin(), sample.begin() + 96);
    for (std::size_t i = 48; i + 3 < aodf.size(); ++i) {
        if (aodf[i] == 0x03 && aodf[i + 1] == 0x02 && aodf[i + 2] == 0x03 && aodf[i + 3] == 0x48) {
            aodf[i + 3] = 0x08;
            break;
        }
    }
    rig.card->files[kAodfFid] = aodf;
    rig.card->acceptedPins = {"123456"};
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    const auto list = plugin->getPINList(*rig.session);
    std::optional<PinId> listed;
    for (const auto& entry : list) {
        if (entry.kind == LibreSCRS::Plugin::PinKind::UserPin &&
            entry.state != LibreSCRS::Plugin::PinState::Transport) {
            listed = entry.id;
            break;
        }
    }
    ASSERT_TRUE(listed.has_value());

    const auto mark = rig.card->log.size();
    (void)plugin->changePIN(*rig.session, *listed, LibreSCRS::Secure::String{std::string_view{"123456"}},
                            LibreSCRS::Secure::String{std::string_view{"654321"}});
    std::vector<std::uint8_t> changed;
    for (std::size_t i = mark; i < rig.card->log.size(); ++i) {
        if (rig.card->log[i].ins == 0x24) // CHANGE REFERENCE DATA
            changed.push_back(rig.card->log[i].p2);
    }
    EXPECT_EQ(changed, (std::vector<std::uint8_t>{listed->reference}));
}

// ---------------------------------------------------------------------------
// Key activation names its key. An identity the card has no key for is
// refused; a key the card does have is not one this plugin can activate, and
// says so before its PIN is presented: neither a VERIFY nor an ACTIVATE
// reaches the card either way.
// ---------------------------------------------------------------------------

namespace {

bool isActivate(const APDUCommand& cmd)
{
    return cmd.ins == 0x44;
}

void expectNoVerifyAndNoActivate(const std::vector<APDUCommand>& log)
{
    EXPECT_TRUE(std::none_of(log.begin(), log.end(), isVerifyWithPin)) << "a PIN was presented";
    EXPECT_TRUE(std::none_of(log.begin(), log.end(), isActivate)) << "an ACTIVATE reached the card";
}

} // namespace

TEST(Pkcs15PluginKeyActivation, UnknownKeyIdIsRefused)
{
    auto r = makeRsaSigningRig("Key Activation Reader 0");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    ASSERT_EQ(soleKey(*plugin, *r.rig.session).id, keyIdOf(r.key->certDer));
    KeyId unknown;
    unknown.bytes.fill(0xEE);

    const auto result =
        plugin->activateSigningKey(*r.rig.session, unknown, LibreSCRS::Secure::String{std::string_view{"1234"}});

    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::PluginError);
    expectNoVerifyAndNoActivate(r.rig.card->log);
}

TEST(Pkcs15PluginKeyActivation, KnownKeyIsUnsupportedBeforeItsPinIsPresented)
{
    auto r = makeRsaSigningRig("Key Activation Reader 1");
    // A family whose ACTIVATE form is known, and a PIN value the card would
    // take: nothing but the key's own description stands between the request
    // and the card.
    r.rig.card->files[kEfTokenInfo] = tokenInfoWithLabel("SSCDv1 PACE MD");
    CardPluginService registry{pluginDir()};
    auto plugin = loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);
    const auto key = soleKey(*plugin, *r.rig.session);
    ASSERT_EQ(key.id, keyIdOf(r.key->certDer));
    ASSERT_FALSE(key.activatable);

    const auto result =
        plugin->activateSigningKey(*r.rig.session, key.id, LibreSCRS::Secure::String{std::string_view{"1234"}});

    EXPECT_EQ(result.outcome, LibreSCRS::Plugin::PINResultOutcome::Unsupported);
    expectNoVerifyAndNoActivate(r.rig.card->log);
}
