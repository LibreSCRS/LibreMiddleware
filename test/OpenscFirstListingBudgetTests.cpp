// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

/// @file
/// @brief How many commands the first certificate listing of a contact card
///        of the second applet suite costs, from recognition on.
///
/// Every plugin of the build tree loads as it ships and meets one scripted
/// card on its contact interface, with the files the card holds: the
/// application with its directories, four certificates, the card's copy of a
/// public key and the signature DF. The card is identified the way a host
/// does it (the registry's candidate lookup), and its certificates are then
/// listed the way the agent lists them: every plugin that handles keys or
/// PINs is asked whether the card wants a channel, and the first of them with
/// certificates is read for its certificates and its keys, and no other.
///
/// Each command is counted in the step and against the plugin that sent it.
/// The upper bounds are the counts this card gave when the test was written:
/// a change that sends more, such as reading in short chunks again, fails
/// here. The table of every command, for a time estimate made outside the
/// test, is printed when the test fails or LIBRESCRS_BUDGET_TABLE is set.
///
/// The listing is the agent's walk over the plugins, copied here, not run:
/// a change to that walk is not seen by this test. The agent's own trace of
/// the card's view, on the real card, is what checks the walk itself.

#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/SmartCard/CardSession.h>

#include <apdu.h>
#include <pcsc_connection.h>
#include <session_access.h>

#include "OpenscScriptedSdoCard.h"
#include "ScriptedSdoCard.h"
#include "SecondSuiteStateScenarios.h"
#include "ec_test_key.h"
#include "test_certificate.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <iostream>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using LibreSCRS::Plugin::CardCapabilities;
using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::SmartCard::CardSession;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::SmartCard::Testing::SessionAccess;
using LibreSCRS::TestSupport::derTlv;
using LibreSCRS::TestSupport::joined;
using LibreSCRS::TestSupport::OpenscScriptedSdoCard;
using LibreSCRS::TestSupport::ScriptedSdoCard;
using Bytes = std::vector<std::uint8_t>;

/// The answer to reset of the card on its contact interface: the platform's
/// own string, which the first generation shares.
const Bytes kContactAtr{0x3B, 0xDE, 0x97, 0x00, 0x80, 0x31, 0xFE, 0x45, 0x53, 0x43, 0x45, 0x20,
                        0x38, 0x2E, 0x30, 0x2D, 0x43, 0x32, 0x56, 0x30, 0x0D, 0x0A, 0x2D};

/// The size of the files the certificates are kept in: the one certificate
/// file measured on the card. The other three are taken to be as large.
constexpr std::size_t kCertificateFileSize = 2187;
/// The size of the file of the card's copy of a public key, as measured.
constexpr std::size_t kPublicKeyFileSize = 592;

/// One record of a certificate directory: certificate @p id in the file at
/// @p path from the root.
Bytes certificateRecordAt(std::uint8_t id, const Bytes& path)
{
    return derTlv(0x30, joined({derTlv(0x30, {0x0C, 0x04, 0x43, 0x65, 0x72, 0x74}), derTlv(0x30, derTlv(0x04, {id})),
                                derTlv(0xA1, derTlv(0x30, derTlv(0x30, derTlv(0x04, path))))}));
}

/// One entry of the object directory: directory @p tag in file @p fid of the
/// application.
Bytes odfEntry(std::uint8_t tag, std::uint16_t fid)
{
    return derTlv(tag,
                  derTlv(0x30, derTlv(0x04, {static_cast<std::uint8_t>(fid >> 8), static_cast<std::uint8_t>(fid)})));
}

/// A key made for this test, with its self-signed certificate: the issuers
/// whose certificates the card keeps beside the holder's.
const LibreSCRS::TestSupport::EcTestKey& issuer(int which)
{
    static const LibreSCRS::TestSupport::EcTestKey first = LibreSCRS::TestSupport::makeEcTestKey("P-384");
    static const LibreSCRS::TestSupport::EcTestKey second = LibreSCRS::TestSupport::makeEcTestKey("P-384");
    return which == 0 ? first : second;
}

/// The scripted card with the files a contact card of the second applet suite
/// holds, as measured on such a card, each in its place:
///  - in the application DF 5015: the object directory, the token
///    information, the private key directory, two public key directories,
///    three certificate directories, the authentication object directory, the
///    card's copy of the application key's public key (440D) and three
///    certificates (4409, 440A, 440C);
///  - in the signature DF 0DF5: the certificate of the signature key (0115).
/// Made up: which certificate is in which file and directory, the size of
/// three of the certificate files, and the record of the second public key
/// directory, which names the same copy of the key under an id no private key
/// has.
ScriptedSdoCard firstListingCard()
{
    const auto& signing = LibreSCRS::TestSupport::secondSuiteSignatureCertificateKey();
    const auto& application = LibreSCRS::TestSupport::secondSuiteApplicationCertificateKey();
    constexpr std::uint16_t odf = 0x5031, puKdf = 0x4401, trustedPuKdf = 0x4402, cdf = 0x4404, trustedCdf = 0x4405,
                            usefulCdf = 0x4406, publicKey = 0x440D, applicationCertificate = 0x4409,
                            firstIssuerCertificate = 0x440A, secondIssuerCertificate = 0x440C,
                            signatureCertificate = 0x0115;
    const auto inApplication = [](std::uint16_t fid) {
        return Bytes{0x3F, 0x00, 0x50, 0x15, static_cast<std::uint8_t>(fid >> 8), static_cast<std::uint8_t>(fid)};
    };
    const Bytes inSignatureDf = {0x3F, 0x00, 0x0D, 0xF5, 0x01, 0x15};

    ScriptedSdoCard card = LibreSCRS::TestSupport::measuredShapeBCard();
    for (const std::uint16_t fid : {puKdf, trustedPuKdf, cdf, trustedCdf, usefulCdf, publicKey, applicationCertificate,
                                    firstIssuerCertificate, secondIssuerCertificate})
        card.parentOf[fid] = card.applicationDf;
    card.parentOf[signatureCertificate] = 0x0DF5;

    card.files[odf] = joined({card.files[odf], odfEntry(0xA1, puKdf), odfEntry(0xA2, trustedPuKdf), odfEntry(0xA4, cdf),
                              odfEntry(0xA5, trustedCdf), odfEntry(0xA6, usefulCdf)});
    card.files[cdf] = joined(
        {certificateRecordAt(0x46, inSignatureDf), certificateRecordAt(0x47, inApplication(applicationCertificate))});
    card.files[trustedCdf] = certificateRecordAt(0x81, inApplication(firstIssuerCertificate));
    card.files[usefulCdf] = certificateRecordAt(0x82, inApplication(secondIssuerCertificate));
    card.files[puKdf] = LibreSCRS::TestSupport::publicKeyRecord(
        {0x47}, 0x47, LibreSCRS::TestSupport::PublicKeyAtPath{inApplication(publicKey)});
    card.files[trustedPuKdf] = LibreSCRS::TestSupport::publicKeyRecord(
        {0x91}, 0x11, LibreSCRS::TestSupport::PublicKeyAtPath{inApplication(publicKey)});

    const auto filled = [](const Bytes& object, std::size_t size) {
        return LibreSCRS::TestSupport::withFilling(object, size > object.size() ? size - object.size() : 0);
    };
    card.files[publicKey] = filled(LibreSCRS::TestSupport::spkiOf(application.certDer), kPublicKeyFileSize);
    card.files[applicationCertificate] = filled(application.certDer, kCertificateFileSize);
    card.files[firstIssuerCertificate] = filled(issuer(0).certDer, kCertificateFileSize);
    card.files[secondIssuerCertificate] = filled(issuer(1).certDer, kCertificateFileSize);
    card.files[signatureCertificate] = filled(signing.certDer, kCertificateFileSize);
    return card;
}

enum class Step { Recognition, CertificateListing };

const char* nameOf(Step step)
{
    return step == Step::Recognition ? "recognition" : "certificate-listing";
}

/// One command as it reached the card, and what the card answered.
struct Sent
{
    Step step;
    std::string plugin;
    bool raw = false;
    APDUCommand cmd;
    std::size_t answerBytes = 0;
    std::uint16_t statusWord = 0;
    /// The file selected on the card once the command was answered.
    std::uint16_t file = 0;
};

/// The card, on a detached session whose connection hands every command --
/// typed or raw -- to it, recording who sent it in which step.
struct FirstListingRig
{
    FirstListingRig() : script(OpenscScriptedSdoCard::onContact(firstListingCard()))
    {
        session = SessionAccess::detached("first-listing-reader");
        auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*session);
        conn.setDetachedAtr(kContactAtr);
        SessionAccess::setAtr(*session, kContactAtr);
        conn.setTransmitFilter([this](const APDUCommand& cmd) { return answer(cmd, false); });
        conn.setDetachedRawResponder([this](std::span<const std::uint8_t> bytes) {
            const auto cmd = LibreSCRS::SmartCard::Internal::decodeCommand(bytes);
            if (!cmd) {
                ADD_FAILURE() << "a raw command that does not decode";
                return APDUResponse{{}, 0x67, 0x00};
            }
            return answer(*cmd, true);
        });
    }

    APDUResponse answer(const APDUCommand& cmd, bool raw)
    {
        APDUResponse response = script(cmd);
        sent.push_back({step, plugin, raw, cmd, response.data.size(),
                        static_cast<std::uint16_t>((response.sw1 << 8) | response.sw2), script.card.selectedFid});
        return response;
    }

    [[nodiscard]] std::size_t count(Step in, std::uint8_t ins = 0, std::string_view by = {}) const
    {
        std::size_t n = 0;
        for (const auto& command : sent)
            n += command.step == in && (ins == 0 || command.cmd.ins == ins) && (by.empty() || command.plugin == by);
        return n;
    }

    OpenscScriptedSdoCard script;
    std::shared_ptr<CardSession> session;
    std::vector<Sent> sent;
    Step step = Step::Recognition;
    std::string plugin = "-";
};

/// The plugin the registry probes now, read off its probe trace: every
/// command until the next line is that plugin's.
class FirstListingBudget : public ::testing::Test
{
protected:
    void SetUp() override
    {
        ::setenv("LIBRESCRS_PROBE_TRACE", "1", 1);
        LibreSCRS::log::resetForTest();
        LibreSCRS::log::init([this](LibreSCRS::log::Level, std::string_view line) {
            constexpr std::string_view marker = "PROBE-PLUGIN plugin=";
            const auto at = line.find(marker);
            if (at == std::string_view::npos)
                return;
            const auto from = at + marker.size();
            rig.plugin = std::string(line.substr(from, line.find(' ', from) - from));
        });
    }

    void TearDown() override
    {
        ::unsetenv("LIBRESCRS_PROBE_TRACE");
        LibreSCRS::log::resetForTest();
    }

    FirstListingRig rig;
};

bool handlesKeysOrPins(const CardPlugin& plugin)
{
    return LibreSCRS::Plugin::hasCapability(plugin.capabilities(), CardCapabilities::PKI) ||
           LibreSCRS::Plugin::hasCapability(plugin.capabilities(), CardCapabilities::PinManagement);
}

/// What the test reports and judges, per step.
struct Budget
{
    std::size_t commands = 0;
    std::size_t reads = 0;
};

// The bounds: the counts this card gave when the test was written. Read in
// chunks of 256 bytes, the four certificates alone take 36 reads.
constexpr Budget kRecognitionBound{.commands = 25, .reads = 6};
constexpr Budget kListingBound{.commands = 36, .reads = 9};

} // namespace

TEST_F(FirstListingBudget, TheFirstListingStaysWithinItsCommands)
{
    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    ASSERT_GT(registry.size(), 0U);

    // Recognition: the registry's lookup, as a host makes it for a new card.
    rig.step = Step::Recognition;
    const auto candidates = registry.findAllCandidates(kContactAtr, *rig.session);

    // The listing: every plugin that handles keys or PINs is asked whether
    // the card wants a channel; the first with certificates gives them and
    // its keys, and no other is read.
    rig.step = Step::CertificateListing;
    std::vector<std::shared_ptr<CardPlugin>> asked;
    for (const auto& candidate : candidates)
        if (candidate && handlesKeysOrPins(*candidate))
            asked.push_back(candidate);
    for (const auto& candidate : asked) {
        rig.plugin = candidate->pluginId();
        EXPECT_EQ(candidate->preReadAuth(*rig.session), LibreSCRS::Auth::PreReadAuthMethod::None) << rig.plugin;
    }
    std::string listedBy;
    std::size_t certificates = 0;
    std::size_t keys = 0;
    for (const auto& candidate : asked) {
        if (!LibreSCRS::Plugin::hasCapability(candidate->capabilities(), CardCapabilities::PKI))
            continue;
        rig.plugin = candidate->pluginId();
        const auto listed = candidate->readCertificates(*rig.session);
        if (listed.empty())
            continue;
        listedBy = rig.plugin;
        certificates = listed.size();
        keys = candidate->readKeys(*rig.session).size();
        break;
    }

    const Budget recognition{rig.count(Step::Recognition), rig.count(Step::Recognition, 0xB0)};
    const Budget listing{rig.count(Step::CertificateListing), rig.count(Step::CertificateListing, 0xB0)};

    EXPECT_EQ(listedBy, "opensc") << "the card's certificates come from the opensc plugin";
    EXPECT_EQ(certificates, 4U);
    EXPECT_EQ(keys, 2U);

    EXPECT_LE(recognition.commands, kRecognitionBound.commands);
    EXPECT_LE(recognition.reads, kRecognitionBound.reads);
    EXPECT_LE(listing.commands, kListingBound.commands);
    EXPECT_LE(listing.reads, kListingBound.reads);

    if (!HasFailure() && std::getenv("LIBRESCRS_BUDGET_TABLE") == nullptr)
        return;
    std::string order;
    for (const auto& candidate : candidates)
        order += candidate->pluginId() + " ";
    std::cout << "budget candidates: " << order << "\n";
    for (const auto& command : rig.sent)
        std::cout << std::format("budget-command step={} plugin={} path={} ins={:02X} p1={:02X} p2={:02X} lc={} "
                                 "le={} answer={} sw={:04X} file={:04X}\n",
                                 nameOf(command.step), command.plugin, command.raw ? "raw" : "plain", command.cmd.ins,
                                 command.cmd.p1, command.cmd.p2, command.cmd.data.size(), command.cmd.le,
                                 command.answerBytes, command.statusWord, command.file);
    std::cout << std::format("budget recognition commands={} reads={}; certificate-listing commands={} reads={}\n",
                             recognition.commands, recognition.reads, listing.commands, listing.reads);
}
