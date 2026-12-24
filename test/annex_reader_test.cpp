// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <gtest/gtest.h>

#include "AnnexDispatch.h"
#include "AnnexRegistry.h"
#include "RsAnnexReader.h"
#include "chip_auth_card_oracle.h"
#include "fake_pcsc_connection.h"
#include "rs-eid-core/synthetic_annex.h"

#include <LibreSCRS/Secure/Buffer.h>
#include <LibreSCRS/SmartCard/AppletAid.h>
#include <LibreSCRS_internal/SecureChannel/ChipAuthChannel.h>
#include <LibreSCRS_internal/SecureChannel/SessionKeys.h>

#include <rs_container.h>
#include <rs_digest_binding.h>
#include <rs_tags.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <string>
#include <vector>

using namespace LibreSCRS::Annex;
namespace Core = LibreSCRS::RsEId::Core;
namespace Fx = LibreSCRS::RsEId::Core::TestData;
using LibreSCRS::SecureChannel::TestSupport::FakePCSCConnection;

namespace {

// The text of a Text field; empty for any other field type.
std::string textOf(const LibreSCRS::Plugin::CardField& field)
{
    if (field.type != LibreSCRS::Plugin::FieldType::Text)
        return {};
    return std::string(field.value.begin(), field.value.end());
}

constexpr std::uint16_t kDf = 0x0FF3;

/// A card that answers SELECT-by-path and READ BINARY from a file table.
/// Built from the format, never from card bytes.
class FakeAnnexCard
{
public:
    std::map<std::uint16_t, std::vector<std::uint8_t>> files;
    /// The most one answer carries, whatever the Le asked for.
    std::size_t perAnswer = std::numeric_limits<std::size_t>::max();
    /// Every READ BINARY seen: offset and Le.
    std::vector<std::pair<std::size_t, std::size_t>> reads;
    /// As under PACE: a file named while its folder is not current ends the channel.
    bool folderFirst{false};
    bool channelLost{false};
    std::size_t folderSelects{0};

    void install(FakePCSCConnection& conn)
    {
        conn.setResponder([this](const LibreSCRS::SmartCard::Internal::APDUCommand& cmd) {
            LibreSCRS::SmartCard::Internal::APDUResponse r;
            if (channelLost) {
                r.sw1 = 0x6F;
                r.sw2 = 0x00;
                return r;
            }
            if (cmd.ins == 0xA4 && cmd.data == std::vector<std::uint8_t>{0x0F, 0xF3}) {
                ++folderSelects;
                folderCurrent = !files.empty();
                r.sw1 = folderCurrent ? 0x90 : 0x6A;
                r.sw2 = folderCurrent ? 0x00 : 0x82;
                return r;
            }
            if (cmd.ins == 0xA4) {
                if (folderFirst && !folderCurrent) {
                    channelLost = true;
                    r.sw1 = 0x6F;
                    r.sw2 = 0x00;
                    return r;
                }
                // Path is relative to the master file: <df><fid>, no leading 3F00.
                if (cmd.data.size() < 4 || cmd.data[0] != 0x0F || cmd.data[1] != 0xF3) {
                    r.sw1 = 0x6A;
                    r.sw2 = 0x80;
                    return r;
                }
                const auto fid = static_cast<std::uint16_t>((cmd.data[2] << 8) | cmd.data[3]);
                if (!files.count(fid)) {
                    r.sw1 = 0x6A;
                    r.sw2 = 0x82;
                    return r;
                }
                selected = fid;
                r.sw1 = 0x90;
                r.sw2 = 0x00;
                return r;
            }
            if (cmd.ins == 0xB0) {
                const auto& f = files.at(selected);
                const std::size_t off = static_cast<std::size_t>((cmd.p1 << 8) | cmd.p2);
                reads.emplace_back(off, cmd.le);
                const std::size_t len = std::min<std::size_t>(std::min<std::size_t>(cmd.le, perAnswer),
                                                              off < f.size() ? f.size() - off : 0);
                r.data.assign(f.begin() + static_cast<long>(off), f.begin() + static_cast<long>(off + len));
                r.sw1 = 0x90;
                r.sw2 = 0x00;
                return r;
            }
            r.sw1 = 0x6D;
            r.sw2 = 0x00;
            return r;
        });
    }

private:
    std::uint16_t selected{0};
    bool folderCurrent{false};
};

std::vector<std::uint8_t> le(std::uint16_t v)
{
    return {static_cast<std::uint8_t>(v & 0xFF), static_cast<std::uint8_t>(v >> 8)};
}

/// A signed-object file @p sodFid (outer container, inner header, CMS) whose digests cover
/// @p covered, in that order, as the card's files stand now.
std::vector<std::uint8_t> signedObjectFile(FakeAnnexCard& card, std::uint16_t sodFid,
                                           const std::vector<std::uint16_t>& covered)
{
    std::vector<std::uint8_t> content;
    for (const auto fid : covered) {
        const auto tlv = Core::leadingTlv(card.files[fid]);
        const auto d = Core::sha256(*tlv);
        content.insert(content.end(), d->begin(), d->end());
    }
    const auto signed_ = Fx::makeSignedObject(content);

    // The signed object sits inside the same container, behind an inner header.
    std::vector<std::uint8_t> inner{0x10, 0x08};
    const auto lenBytes = le(static_cast<std::uint16_t>(signed_.cms.size()));
    inner.insert(inner.end(), lenBytes.begin(), lenBytes.end());
    inner.insert(inner.end(), signed_.cms.begin(), signed_.cms.end());

    std::vector<std::uint8_t> sodFile = le(sodFid);
    const auto outerLen = le(static_cast<std::uint16_t>(inner.size()));
    sodFile.insert(sodFile.end(), outerLen.begin(), outerLen.end());
    sodFile.insert(sodFile.end(), inner.begin(), inner.end());
    return sodFile;
}

/// A well-formed annex: manifest, two data files, an id hash, and the fixed
/// object that covers them in the order the manifest implies.
/// @param docData contents of 0F02, so a test can vary it and still get a card
///        whose signed object actually covers what it carries.
FakeAnnexCard goodCard(std::vector<std::pair<std::uint16_t, std::string>> docData = {{1548, "ID000000000"}})
{
    FakeAnnexCard card;
    card.files[0x0F1B] = Fx::makeManifest({0x0F02, 0x0F03, 0x0FA1, 0x0F1C}, 150);
    card.files[0x0F02] = Fx::makeContainer(0x0F02, docData, 157);
    card.files[0x0F03] = Fx::makeContainer(0x0F03, {{1561, "PARENT"}}, 822);
    card.files[0x0FA1] = Fx::makeContainer(0x0FA1, {{554, "0123456789ABCDEF"}}, 26);

    card.files[0x0F1C] = signedObjectFile(card, 0x0F1C, {0x0F1B, 0x0F02, 0x0F03, 0x0FA1});
    return card;
}

EfDirEntry annexEntry()
{
    return EfDirEntry{{0xF3, 0x81, 0x00, 0x00, 0x02, 0x53, 0x45, 0x52, 0x4F, 0x44, 0x49, 0x44, 0x01},
                      "Additional Data",
                      {0x3F, 0x00, 0x0F, 0xF3}};
}

std::vector<LibreSCRS::Plugin::CardFieldGroup> readWith(FakeAnnexCard& card, const EfDirEntry& entry)
{
    FakePCSCConnection conn;
    card.install(conn);
    AnnexContext ctx;
    ctx.conn = &conn;
    return RsAnnexReader{}.read(entry, ctx);
}

} // namespace

// EF.DIR states the path from the root, but SELECT-by-path is already relative
// to it and the card rejects the redundant leading identifier.
TEST(RsAnnexReader, DropsTheRedundantMasterFileFromThePath)
{
    EXPECT_EQ(annexDfPath(annexEntry()), (std::vector<std::uint8_t>{0x0F, 0xF3}));
}

TEST(RsAnnexReader, HandlesEntryMatchedByAid)
{
    EXPECT_TRUE(RsAnnexReader{}.handles(annexEntry()));
}

// The identifier has moved once already; a record found only by path must still
// be tried, or the annex vanishes silently on a card that renames it.
TEST(RsAnnexReader, HandlesEntryMatchedByPathWhenAidIsUnknown)
{
    EfDirEntry moved = annexEntry();
    moved.aid = {0xDE, 0xAD, 0xBE, 0xEF};
    EXPECT_TRUE(RsAnnexReader{}.handles(moved));
}

TEST(RsAnnexReader, DoesNotClaimTheBaseApplications)
{
    const EfDirEntry icao{
        {0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01}, "ICAO", {0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01}};
    EXPECT_FALSE(RsAnnexReader{}.handles(icao));
}

TEST(RsAnnexReader, EmitsDataGroupAndItsOwnVerdictGroup)
{
    auto card = goodCard();
    const auto groups = readWith(card, annexEntry());

    ASSERT_EQ(groups.size(), 2u);
    EXPECT_EQ(groups[0].groupKey, "annex.rs.personal");
    EXPECT_EQ(groups[1].groupKey, "annex.rs.security");
    EXPECT_EQ(textOf(groups[1].fields.at(0)), "PASSED");
    // Authenticity is not silently implied by integrity: no anchor was offered,
    // so the signer is unproven and the group says so.
    EXPECT_EQ(groups[1].fields.at(1).key, "annex_authenticity");
    EXPECT_EQ(textOf(groups[1].fields.at(1)), "NOT_PERFORMED");
}

// Under PACE the card answers a file of a folder that is not current in plain,
// and the channel is gone for everything that follows.
TEST(RsAnnexReader, SelectsTheFolderOnceBeforeItsFiles)
{
    auto card = goodCard();
    card.folderFirst = true;
    const auto groups = readWith(card, annexEntry());

    EXPECT_FALSE(card.channelLost);
    EXPECT_EQ(card.folderSelects, 1u);
    ASSERT_EQ(groups.size(), 2u);
    EXPECT_EQ(textOf(groups[1].fields.at(0)), "PASSED");
}

// Each file is asked for whole: the first body read asks for what the container
// header says is left, and a card that answers less is read on from there.
TEST(RsAnnexReader, ContainerIsAskedForWholeAndShortAnswersAreContinued)
{
    auto card = goodCard();
    card.perAnswer = 40;
    const auto groups = readWith(card, annexEntry());

    ASSERT_EQ(groups.size(), 2u);
    EXPECT_EQ(textOf(groups[1].fields.at(0)), "PASSED");

    // The signed object is the longest file: its body is far over one answer.
    const auto& sod = card.files.at(0x0F1C);
    const std::size_t body = static_cast<std::size_t>(sod[2] | (sod[3] << 8));
    ASSERT_GT(body, 2u * 40u);
    using Read = std::pair<std::size_t, std::size_t>;
    const auto seen = [&card](Read r) {
        return std::find(card.reads.begin(), card.reads.end(), r) != card.reads.end();
    };
    EXPECT_TRUE(seen({Core::kContainerHeaderSize, body}));
    EXPECT_TRUE(seen({Core::kContainerHeaderSize + 40, body - 40}));
}

// Without a folder there is nothing to select, and nothing is sent.
TEST(RsAnnexReader, AnEntryWithoutAFolderSendsNothing)
{
    for (const auto& path : {std::vector<std::uint8_t>{}, std::vector<std::uint8_t>{0x3F, 0x00}}) {
        FakePCSCConnection conn;
        std::size_t sent = 0;
        conn.setResponder([&sent](const LibreSCRS::SmartCard::Internal::APDUCommand&) {
            ++sent;
            LibreSCRS::SmartCard::Internal::APDUResponse r;
            r.sw1 = 0x6F;
            r.sw2 = 0x00;
            return r;
        });
        EfDirEntry entry = annexEntry();
        entry.path = path;
        AnnexContext ctx;
        ctx.conn = &conn;
        EXPECT_TRUE(RsAnnexReader{}.read(entry, ctx).empty());
        EXPECT_EQ(sent, 0U);
    }
}

// A refused folder ends the read: no file of it is named.
TEST(RsAnnexReader, ARefusedFolderIsNotReadFrom)
{
    FakePCSCConnection conn;
    std::size_t sent = 0;
    conn.setResponder([&sent](const LibreSCRS::SmartCard::Internal::APDUCommand&) {
        ++sent;
        LibreSCRS::SmartCard::Internal::APDUResponse r;
        r.sw1 = 0x6A;
        r.sw2 = 0x82;
        return r;
    });
    AnnexContext ctx;
    ctx.conn = &conn;
    EXPECT_TRUE(RsAnnexReader{}.read(annexEntry(), ctx).empty());
    EXPECT_EQ(sent, 1U);
}

// The contract that protects every other card in the field.
TEST(RsAnnexReader, MissingDedicatedFileYieldsNoGroups)
{
    FakeAnnexCard empty;
    EXPECT_TRUE(readWith(empty, annexEntry()).empty());
}

// A foreign issuer sitting on the same path is dropped on content, not trusted
// because the path matched.
TEST(RsAnnexReader, WithdrawsWhenManifestOuterTagIsNotTheManifestFileId)
{
    auto card = goodCard();
    card.files[0x0F1B] = Fx::makeContainer(0x0F02, {{1537, "05"}}, 150); // wrong outer tag
    EXPECT_TRUE(readWith(card, annexEntry()).empty());
}

TEST(RsAnnexReader, RejectsFileWhoseOuterTagDoesNotMatchItsFileId)
{
    auto card = goodCard();
    card.files[0x0F03] = Fx::makeContainer(0x0F04, {{1561, "PARENT"}}, 822);
    EXPECT_TRUE(readWith(card, annexEntry()).empty());
}

// Tampering through the reader: a covered file swapped after signing. Nothing is
// published -- personal details that cannot be attributed are withheld, not
// shown with a warning beside them.
TEST(RsAnnexReader, SubstitutedCoveredFileYieldsNoGroups)
{
    auto card = goodCard();
    card.files[0x0F02] = Fx::makeContainer(0x0F02, {{1548, "ID999999999"}}, 157);
    EXPECT_TRUE(readWith(card, annexEntry()).empty());
}

// A missing signed object is the same answer: unverifiable is unpublished.
TEST(RsAnnexReader, MissingSignedObjectYieldsNoGroups)
{
    auto card = goodCard();
    card.files.erase(0x0F1C);
    EXPECT_TRUE(readWith(card, annexEntry()).empty());
}

// Tags whose meaning is unconfirmed carry filler on the test card, and a
// wrongly named personal field is worse than an absent one.
TEST(RsAnnexReader, DoesNotPublishTagsOfUnconfirmedMeaning)
{
    // The card is built around this content, so the object covers it and the
    // annex verifies -- otherwise nothing would be published for any reason.
    auto card = goodCard({{1548, "ID000000000"}, {1552, "SC"}, {1681, "X11111111X"}});
    const auto groups = readWith(card, annexEntry());

    ASSERT_FALSE(groups.empty());
    for (const auto& f : groups[0].fields) {
        EXPECT_NE(textOf(f), "SC");
        EXPECT_NE(textOf(f), "X11111111X");
    }
}

// --- characterization: today's output, frozen before the rewrite ---

namespace {

struct FrozenField
{
    const char* key;
    const char* label;
    const char* value;
};

struct FrozenGroup
{
    const char* groupKey;
    const char* groupLabel;
    std::vector<FrozenField> fields;
};

// Every tag the reader names, plus the ones it deliberately leaves out and the
// ones a newer card adds, spread over the data files as the card has them.
FakeAnnexCard fullCard()
{
    FakeAnnexCard card;
    card.files[0x0F1B] = Fx::makeManifest({0x0F02, 0x0F03, 0x0F04, 0x0FA1, 0x0F1C, 0x0F1D}, 150);
    card.files[0x0F02] = Fx::makeContainer(0x0F02,
                                           {{1548, "ID400000099"},
                                            {1552, "SC"},
                                            {1553, "SC"},
                                            {1557, "917d20b304b647"},
                                            {1681, "LS00036515"},
                                            {1682, "DOZVOLA ZA PRIVREMENI BORAVAK I RAD"}},
                                           157);
    card.files[0x0F03] = Fx::makeContainer(0x0F03,
                                           {{1561, "JOVAN"},
                                            {1564, "SAVSKI VENAC"},
                                            {1565, "REPUBLIKA SRBIJA"},
                                            {1567, "SRB"},
                                            {1576, "AAAAAAAA"},
                                            {1577, "BBBBBBBB"},
                                            {1683, "KRETANJE U OKVIRU PRIVREDNOG DRUŠTVA"},
                                            {1684, "JEDINSTVENA DOZVOLA"}},
                                           822);
    card.files[0x0F04] = Fx::makeContainer(0x0F04,
                                           {{1568, "SRBIJA"},
                                            {1569, "NOVI BEOGRAD"},
                                            {1570, "BEOGRAD"},
                                            {1571, "UTOPIJA"},
                                            {1572, "BB"},
                                            {1573, "A"},
                                            {1574, "2"},
                                            {1575, "1"},
                                            {1578, "8"},
                                            {1580, "06082016"},
                                            {1581, "PREBIVALIŠTE"}},
                                           886);
    card.files[0x0FA1] = Fx::makeContainer(0x0FA1, {{554, "0123456789ABCDEF"}}, 26);
    card.files[0x0F1C] = signedObjectFile(card, 0x0F1C, {0x0F1B, 0x0F02, 0x0F03, 0x0FA1});
    card.files[0x0F1D] = signedObjectFile(card, 0x0F1D, {0x0F04});
    return card;
}

std::string canonicalLines(const std::vector<LibreSCRS::Plugin::CardFieldGroup>& groups)
{
    std::string out;
    for (const auto& g : groups) {
        for (const auto& f : g.fields) {
            out += g.groupKey + '\t' + f.key + '\t' + f.label + '\t' + textOf(f) + '\n';
        }
    }
    return out;
}

std::vector<std::uint8_t> slurp(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

} // namespace

// The whole output, literally: group order, labels, field order, types. Expected
// values were checked by hand against the annex rows of the profile, file by file -- fields come
// out in table order, not card order, and the unnamed tags stay out.
TEST(RsAnnexReaderCharacterization, SyntheticCardOutputIsFrozen)
{
    auto card = fullCard();
    const auto groups = readWith(card, annexEntry());

    const std::vector<FrozenGroup> expected{
        {"annex.rs.personal",
         "Additional Data",
         {
             {"document_serial", "Document Number", "ID400000099"},
             {"parent_given_name", "Parent Given Name", "JOVAN"},
             {"community_of_birth", "Community of Birth", "SAVSKI VENAC"},
             {"state_of_birth", "State of Birth", "REPUBLIKA SRBIJA"},
             {"state", "State", "SRBIJA"},
             {"community", "Community", "NOVI BEOGRAD"},
             {"place", "Place", "BEOGRAD"},
             {"street", "Street", "UTOPIJA"},
             {"house_number", "House Number", "BB"},
             {"house_letter", "House Letter", "A"},
             {"entrance", "Entrance", "2"},
             {"floor", "Floor", "1"},
             {"apartment_number", "Apartment", "8"},
             {"address_date", "Address Date", "06082016"},
             {"address_label", "Address Label", "PREBIVALIŠTE"},
         }},
        {"annex.rs.security",
         "Additional Data Verification",
         {
             {"annex_integrity", "Data Integrity", "PASSED"},
             {"annex_authenticity", "Data Authenticity", "NOT_PERFORMED"},
         }},
    };

    ASSERT_EQ(groups.size(), expected.size());
    for (std::size_t i = 0; i < expected.size(); ++i) {
        EXPECT_EQ(groups[i].groupKey, expected[i].groupKey);
        EXPECT_EQ(groups[i].groupLabel, expected[i].groupLabel);
        ASSERT_EQ(groups[i].fields.size(), expected[i].fields.size()) << expected[i].groupKey;
        for (std::size_t j = 0; j < expected[i].fields.size(); ++j) {
            const auto& got = groups[i].fields[j];
            EXPECT_EQ(got.key, expected[i].fields[j].key) << expected[i].groupKey << " #" << j;
            EXPECT_EQ(got.label, expected[i].fields[j].label) << expected[i].groupKey << " #" << j;
            EXPECT_EQ(got.type, LibreSCRS::Plugin::FieldType::Text) << expected[i].groupKey << " #" << j;
            EXPECT_EQ(textOf(got), expected[i].fields[j].value) << expected[i].groupKey << " #" << j;
        }
    }
}

// A dual-interface card read from a dump supplied through the environment: its
// bytes never enter this repository, and neither does the oracle it is compared with.
TEST(RsAnnexReaderCharacterization, ScannedDualInterfaceCardMatchesOracle)
{
    const char* dir = std::getenv("LIBRESCRS_RS_EID_DUAL_DIR");
    const char* oracleDir = std::getenv("LIBRESCRS_RS_EID_ORACLE_DIR");
    if (dir == nullptr || oracleDir == nullptr) {
        GTEST_SKIP() << "LIBRESCRS_RS_EID_DUAL_DIR and LIBRESCRS_RS_EID_ORACLE_DIR are not set";
    }

    FakeAnnexCard card;
    const std::pair<std::uint16_t, const char*> dumps[]{
        {0x0F1B, "od_0F1B_portrait_hdr.bin"}, {0x0F02, "od_0F02_doc.bin"},  {0x0F03, "od_0F03_person.bin"},
        {0x0F04, "od_0F04_residence.bin"},    {0x0FA1, "od_0FA1_misc.bin"}, {0x0F1C, "od_0F1C_sod_fx.bin"},
        {0x0F1D, "od_0F1D_sod_vx.bin"},
    };
    for (const auto& [fid, name] : dumps) {
        card.files[fid] = slurp(std::filesystem::path(dir) / name);
        ASSERT_FALSE(card.files[fid].empty()) << name;
    }

    const auto actual = canonicalLines(readWith(card, annexEntry()));
    const auto oracle = std::filesystem::path(oracleDir) / "dual-lk-annex.txt";

    if (const char* write = std::getenv("LIBRESCRS_RS_EID_ORACLE_WRITE");
        write != nullptr && std::string{write} == "1") {
        std::ofstream(oracle, std::ios::binary) << actual;
        GTEST_SKIP() << "oracle written to " << oracle;
    }

    std::ifstream in(oracle, std::ios::binary);
    ASSERT_TRUE(in) << "missing oracle " << oracle;
    const std::string expected{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    EXPECT_EQ(actual, expected);
}

// --- dispatch ---

namespace {

/// The fake card again, now also answering the master file and EF.DIR, so the
/// dispatcher can find the annex the way the real one does.
class FakeCardWithEfDir
{
public:
    std::map<std::uint16_t, std::vector<std::uint8_t>> files;
    std::vector<std::uint8_t> efDir;
    /// Every READ BINARY seen: offset and Le.
    std::vector<std::pair<std::size_t, std::size_t>> reads;

    void install(FakePCSCConnection& conn)
    {
        conn.setResponder([this](const LibreSCRS::SmartCard::Internal::APDUCommand& cmd) {
            LibreSCRS::SmartCard::Internal::APDUResponse r;
            r.sw1 = 0x90;
            r.sw2 = 0x00;

            if (cmd.ins == 0xA4 && cmd.data.size() == 2) {
                selected = static_cast<std::uint16_t>((cmd.data[0] << 8) | cmd.data[1]);
                mfSelected = (selected == 0x3F00);
                return r;
            }
            if (cmd.ins == 0xA4 && cmd.data.size() == 4) {
                mfSelected = false;
                const auto fid = static_cast<std::uint16_t>((cmd.data[2] << 8) | cmd.data[3]);
                if (cmd.data[0] != 0x0F || cmd.data[1] != 0xF3 || !files.count(fid)) {
                    r.sw1 = 0x6A;
                    r.sw2 = 0x82;
                    return r;
                }
                selected = fid;
                return r;
            }
            if (cmd.ins == 0xB0) {
                const std::vector<std::uint8_t>* src = nullptr;
                if (selected == 0x2F00) {
                    src = &efDir;
                } else if (files.count(selected)) {
                    src = &files.at(selected);
                }
                if (src == nullptr) {
                    r.sw1 = 0x6A;
                    r.sw2 = 0x82;
                    return r;
                }
                const std::size_t off = static_cast<std::size_t>((cmd.p1 << 8) | cmd.p2);
                reads.emplace_back(off, cmd.le);
                const std::size_t len = std::min<std::size_t>(cmd.le, off < src->size() ? src->size() - off : 0);
                r.data.assign(src->begin() + static_cast<long>(off), src->begin() + static_cast<long>(off + len));
                if (len < cmd.le) {
                    // As the real card does: fewer bytes than asked for ends with
                    // a warning, not 9000.
                    r.sw1 = 0x62;
                    r.sw2 = 0x82;
                }
                return r;
            }
            r.sw1 = 0x6D;
            r.sw2 = 0x00;
            return r;
        });
    }

    [[nodiscard]] bool masterFileSelected() const
    {
        return mfSelected;
    }

private:
    std::uint16_t selected{0};
    bool mfSelected{false};
};

std::vector<std::uint8_t> efDirWithAnnex()
{
    const std::vector<std::uint8_t> aid{0xF3, 0x81, 0x00, 0x00, 0x02, 0x53, 0x45, 0x52, 0x4F, 0x44, 0x49, 0x44, 0x01};
    const std::string label = "Additional Data";
    const std::vector<std::uint8_t> path{0x3F, 0x00, 0x0F, 0xF3};

    std::vector<std::uint8_t> body;
    body.push_back(0x4F);
    body.push_back(static_cast<std::uint8_t>(aid.size()));
    body.insert(body.end(), aid.begin(), aid.end());
    body.push_back(0x50);
    body.push_back(static_cast<std::uint8_t>(label.size()));
    body.insert(body.end(), label.begin(), label.end());
    body.push_back(0x51);
    body.push_back(static_cast<std::uint8_t>(path.size()));
    body.insert(body.end(), path.begin(), path.end());

    std::vector<std::uint8_t> out{0x61, static_cast<std::uint8_t>(body.size())};
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

FakeCardWithEfDir cardWithAnnex()
{
    FakeCardWithEfDir c;
    c.files = goodCard().files;
    c.efDir = efDirWithAnnex();
    return c;
}

} // namespace

TEST(AnnexDispatch, FindsTheAnnexThroughEfDir)
{
    auto card = cardWithAnnex();
    FakePCSCConnection conn;
    card.install(conn);
    AnnexContext ctx;
    ctx.conn = &conn;

    const auto groups = readAllAnnexes(ctx);
    ASSERT_EQ(groups.size(), 2u);
    EXPECT_EQ(groups[0].groupKey, "annex.rs.personal");
}

// EF.DIR has no length of its own, so the read asks up to the ceiling it keeps
// for the file rather than a fixed chunk, and still ends on the first short answer.
TEST(AnnexDispatch, EfDirIsAskedForUpToItsCeilingAndEndsOnAShortAnswer)
{
    auto card = cardWithAnnex();
    FakePCSCConnection conn;
    card.install(conn);
    AnnexContext ctx;
    ctx.conn = &conn;

    ASSERT_EQ(readAllAnnexes(ctx).size(), 2u);
    ASSERT_FALSE(card.reads.empty());
    EXPECT_EQ(card.reads.front(), (std::pair<std::size_t, std::size_t>{0, 0x1000}));
    // One read of EF.DIR: the short answer (6282) ended it.
    std::size_t efDirReads = 0;
    for (const auto& [off, ask] : card.reads)
        if (ask == 0x1000)
            ++efDirReads;
    EXPECT_EQ(efDirReads, 1u);
}

// D7: the annex directory must not stay selected, or the next plugin on this
// session starts from a directory it did not choose.
TEST(AnnexDispatch, MasterFileIsSelectedAgainAfterAnnexRead)
{
    auto card = cardWithAnnex();
    FakePCSCConnection conn;
    card.install(conn);
    AnnexContext ctx;
    ctx.conn = &conn;

    ASSERT_FALSE(readAllAnnexes(ctx).empty());
    EXPECT_TRUE(card.masterFileSelected());
}

// ...and also when there was nothing to read at all.
TEST(AnnexDispatch, MasterFileIsSelectedAgainWhenNoAnnexIsPresent)
{
    FakeCardWithEfDir card;
    card.efDir = efDirWithAnnex(); // advertised, but no files behind it
    FakePCSCConnection conn;
    card.install(conn);
    AnnexContext ctx;
    ctx.conn = &conn;

    EXPECT_TRUE(readAllAnnexes(ctx).empty());
    EXPECT_TRUE(card.masterFileSelected());
}

TEST(AnnexDispatch, CardWithoutEfDirYieldsNoGroups)
{
    FakeCardWithEfDir card;
    FakePCSCConnection conn;
    card.install(conn);
    AnnexContext ctx;
    ctx.conn = &conn;

    EXPECT_TRUE(readAllAnnexes(ctx).empty());
}

TEST(AnnexDispatch, NullConnectionYieldsNoGroups)
{
    const AnnexContext ctx;
    EXPECT_TRUE(readAllAnnexes(ctx).empty());
}

// When the read runs over a session-scoped SM channel, the master-file restore
// at the end of the annex pass must clear the channel's cached applet AID: the
// MF select rode the tunnel but did not update the cached AID, so a second
// read's same-applet fast path would otherwise skip the re-SELECT and read the
// master file. After the pass the cached AID must be the empty sentinel.
TEST(AnnexDispatch, MasterFileRestoreClearsCachedAppletOnSmChannel)
{
    // A minimal SM oracle: success to every wrapped SELECT, empty to every
    // wrapped READ, so EF.DIR comes back empty (no annexes) but the wrapped MF
    // restore still runs at scope exit.
    FakePCSCConnection conn;
    auto oracle = std::make_shared<LibreSCRS::Test::AesSmCardOracle>(
        std::vector<std::uint8_t>(16, 0x11), std::vector<std::uint8_t>(16, 0x22), std::vector<std::uint8_t>(16, 0x00));
    // SM commands reach the test double via transmitRaw, which hands the
    // responder a header-only command — replay the full wire frame from
    // rawHistory into the oracle.
    conn.setResponder([&conn, oracle](const LibreSCRS::SmartCard::Internal::APDUCommand&) {
        return oracle->respond(conn.rawHistory().back());
    });

    const LibreSCRS::SmartCard::AppletAid boundAid{0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01};
    LibreSCRS::SecureChannel::SessionKeys keys;
    keys.encKey = LibreSCRS::Secure::Buffer{std::vector<std::uint8_t>(16, 0x11)};
    keys.macKey = LibreSCRS::Secure::Buffer{std::vector<std::uint8_t>(16, 0x22)};
    keys.ssc = LibreSCRS::Secure::Buffer{std::vector<std::uint8_t>(16, 0x00)};
    keys.cipher = LibreSCRS::SecureChannel::SmCipher::Aes;
    LibreSCRS::SecureChannel::ChipAuthChannel channel{conn, boundAid, std::move(keys)};
    ASSERT_FALSE(channel.currentApplet().empty());

    AnnexContext ctx;
    ctx.conn = &conn;
    ctx.channel = &channel;
    (void)readAllAnnexes(ctx);

    EXPECT_TRUE(channel.currentApplet().empty())
        << "the SM channel's cached applet AID must be cleared after the master-file restore";
}

// The clear must not depend on the MF select surviving the wire: a throw out
// of the restore's own dispatch (cancellation, transient PC/SC failure) must
// still leave the cached AID cleared, or the stale-AID same-applet fast path
// re-arms against whatever file the card was actually left on.
TEST(AnnexDispatch, MasterFileRestoreClearsCachedAppletEvenWhenSelectThrows)
{
    FakePCSCConnection conn;
    conn.setResponder(
        [](const LibreSCRS::SmartCard::Internal::APDUCommand&) -> LibreSCRS::SmartCard::Internal::APDUResponse {
            throw std::runtime_error{"wire lost"};
        });

    const LibreSCRS::SmartCard::AppletAid boundAid{0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01};
    LibreSCRS::SecureChannel::SessionKeys keys;
    keys.encKey = LibreSCRS::Secure::Buffer{std::vector<std::uint8_t>(16, 0x11)};
    keys.macKey = LibreSCRS::Secure::Buffer{std::vector<std::uint8_t>(16, 0x22)};
    keys.ssc = LibreSCRS::Secure::Buffer{std::vector<std::uint8_t>(16, 0x00)};
    keys.cipher = LibreSCRS::SecureChannel::SmCipher::Aes;
    LibreSCRS::SecureChannel::ChipAuthChannel channel{conn, boundAid, std::move(keys)};
    ASSERT_FALSE(channel.currentApplet().empty());

    AnnexContext ctx;
    ctx.conn = &conn;
    ctx.channel = &channel;
    try {
        (void)readAllAnnexes(ctx);
    } catch (...) {
        // The read itself may propagate the wire failure; the restore must not
        // depend on it succeeding.
    }

    EXPECT_TRUE(channel.currentApplet().empty())
        << "the cached applet AID must be cleared even when the MF select throws";
}
