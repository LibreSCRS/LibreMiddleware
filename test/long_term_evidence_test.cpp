// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// Where a long-term signature keeps its evidence, and how often it asks for
// it: what the ETSI standards prescribe and a tolerant validator lets pass.

#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/x509.h>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "listed_service.h"
#include "native/native_utils.h"
#include "native/pdf_parser.h"
#include "native/revocation_client.h"
#include "indirect_form.h"
#include "pdf_revisions.h"
#include "test_authority.h"

#include <json.hpp>
#include <libxml/parser.h>
#include <libxml/tree.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <format>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace libresign;
using namespace libresign::test;
using ::testing::ElementsAre;
using ::testing::HasSubstr;
using ::testing::IsEmpty;
using ::testing::Not;

namespace {

constexpr std::string_view kXades132 = "http://uri.etsi.org/01903/v1.3.2#";
constexpr std::string_view kXades141 = "http://uri.etsi.org/01903/v1.4.1#";

std::string text(const SigningResult& result)
{
    return {result.signedDocument.begin(), result.signedDocument.end()};
}

std::size_t occurrences(std::string_view in, std::string_view what)
{
    std::size_t count = 0;
    for (auto at = in.find(what); at != std::string_view::npos; at = in.find(what, at + what.size()))
        ++count;
    return count;
}

xmlNodePtr descendant(xmlNodePtr node, std::string_view name)
{
    for (; node; node = node->next) {
        if (node->type == XML_ELEMENT_NODE && name == reinterpret_cast<const char*>(node->name))
            return node;
        if (xmlNodePtr found = descendant(node->children, name))
            return found;
    }
    return nullptr;
}

/// The unsigned properties of the XAdES signature in @p document, in order,
/// each with the version of XAdES its namespace belongs to.
std::vector<std::string> unsignedProperties(const std::string& document)
{
    const std::unique_ptr<xmlDoc, decltype(&xmlFreeDoc)> doc(
        xmlReadMemory(document.data(), static_cast<int>(document.size()), nullptr, nullptr, XML_PARSE_HUGE),
        &xmlFreeDoc);
    std::vector<std::string> names;
    xmlNodePtr properties = doc ? descendant(xmlDocGetRootElement(doc.get()), "UnsignedSignatureProperties") : nullptr;
    for (xmlNodePtr child = properties ? properties->children : nullptr; child; child = child->next) {
        const std::string_view ns = child->ns ? reinterpret_cast<const char*>(child->ns->href) : "";
        names.push_back((ns == kXades141 ? "141:" : (ns == kXades132 ? "132:" : "?:")) +
                        std::string(reinterpret_cast<const char*>(child->name)));
    }
    return names;
}

/// The etsiU components of the first signature in the JAdES @p document.
std::vector<nlohmann::json> components(const std::string& document)
{
    std::vector<nlohmann::json> out;
    const auto jws = nlohmann::json::parse(document);
    for (const auto& component : jws["signatures"][0]["header"]["etsiU"]) {
        const auto bytes = native_utils::base64urlDecode(component.get<std::string>());
        out.push_back(nlohmann::json::parse(bytes.begin(), bytes.end()));
    }
    return out;
}

std::vector<std::string> componentNames(const std::string& document)
{
    std::vector<std::string> names;
    for (const auto& component : components(document))
        names.push_back(component.begin().key());
    return names;
}

/// Neither certificate has an OCSP answer: one CRL covers both.
constexpr TestAuthority::Options kCrlOnly{.ocspStatus = std::nullopt, .tsaOcspStatus = std::nullopt};

class LongTermEvidence : public ::testing::Test
{
protected:
    void SetUp() override
    {
        ASSERT_TRUE(service.loaded) << "the test Trusted Lists did not load";
    }

    ListedService service;
};

} // namespace

// ETSI EN 319 132-1 clause 5.5.1.2: the validation data of a time-stamp comes
// immediately after its container; ArchiveTimeStamp is a XAdES 1.4.1 element.
TEST_F(LongTermEvidence, XadesKeepsTheTimestampsEvidenceBesideIt)
{
    TestAuthority authority({});
    const auto result = service.sign(kXadesEnveloped, SignatureLevel::B_LTA, authority);
    ASSERT_TRUE(result.success) << result.errorMessage;
    EXPECT_THAT(unsignedProperties(text(result)), ElementsAre("132:SignatureTimeStamp", "141:TimeStampValidationData",
                                                              "132:RevocationValues", "141:ArchiveTimeStamp"));
}

// ETSI TS 119 182-1 clause 5.3.6.1 says the same of tstVD.
TEST_F(LongTermEvidence, JadesKeepsTheTimestampsEvidenceBesideIt)
{
    TestAuthority authority({});
    const auto result = service.sign(kJadesDetached, SignatureLevel::B_LTA, authority);
    ASSERT_TRUE(result.success) << result.errorMessage;
    EXPECT_THAT(componentNames(text(result)), ElementsAre("sigTst", "tstVD", "rVals", "arcTst"));
}

TEST_F(LongTermEvidence, XadesCarriesSharedEvidenceOnce)
{
    TestAuthority authority(kCrlOnly);
    const auto result = service.sign(kXadesEnveloped, SignatureLevel::B_LT, authority);
    ASSERT_TRUE(result.success) << result.errorMessage;
    const auto document = text(result);
    EXPECT_EQ(occurrences(document, native_utils::base64Encode(authority.revocationList())), 1U);
    EXPECT_EQ(occurrences(document, native_utils::base64Encode(authority.chain()[1])), 1U);
    EXPECT_THAT(unsignedProperties(document), ElementsAre("132:SignatureTimeStamp", "132:RevocationValues"));
}

TEST_F(LongTermEvidence, JadesCarriesSharedEvidenceOnce)
{
    TestAuthority authority(kCrlOnly);
    const auto result = service.sign(kJadesDetached, SignatureLevel::B_LT, authority);
    ASSERT_TRUE(result.success) << result.errorMessage;
    std::string unsignedPart;
    for (const auto& component : components(text(result)))
        unsignedPart += component.dump();
    EXPECT_EQ(occurrences(unsignedPart, native_utils::base64Encode(authority.revocationList())), 1U);
    // The issuer's certificate is in x5c already.
    EXPECT_EQ(occurrences(unsignedPart, native_utils::base64Encode(authority.chain()[1])), 0U);
}

class SharedCrl : public LongTermEvidence, public ::testing::WithParamInterface<Shape>
{};

TEST_P(SharedCrl, IsDownloadedOnce)
{
    TestAuthority authority(kCrlOnly);
    const auto result = service.sign(GetParam(), SignatureLevel::B_LTA, authority);
    ASSERT_TRUE(result.success) << result.errorMessage;
    EXPECT_EQ(authority.crlRequests(), 1);
}

INSTANTIATE_TEST_SUITE_P(All, SharedCrl, ::testing::ValuesIn(kShapes), shapeName);

// Each signature on a document with a national CRL carries it again. The limit
// on the document taken in must leave room for the signers it had.
TEST_F(LongTermEvidence, JadesWithALargeCrlTakesMoreSigners)
{
    auto options = kCrlOnly;
    options.crlBytes = 30U * 1024 * 1024;
    TestAuthority authority(options);
    auto document = documentFor(kJadesEnveloped);
    for (std::size_t signers = 1; signers <= 3; ++signers) {
        SCOPED_TRACE(signers);
        const auto before = document.size();
        const auto result = service.sign(kJadesEnveloped, SignatureLevel::B_LT, authority, std::move(document));
        ASSERT_TRUE(result.success) << result.errorMessage;
        std::printf("[size] signer %zu: %zu -> %zu bytes, CRL %zu\n", signers, before, result.signedDocument.size(),
                    authority.revocationList().size());
        EXPECT_EQ(occurrences(text(result), "\"protected\":"), signers);
        document = result.signedDocument;
    }
}

namespace {

constexpr std::size_t kLargestJades = 128U * 1024 * 1024;

/// A document in the form of a JAdES one, up to a further member's value.
constexpr std::string_view kJadesHead = R"({"payload":"eA","signatures":[{"protected":"e30","signature":"AA"}],"x":)";

/// @p open, then @p item over and over up to the largest size taken in, then
/// @p close.
std::string filled(std::string_view open, std::string_view item, std::string_view close)
{
    std::string document(kJadesHead);
    document += open;
    document.reserve(kLargestJades);
    while (document.size() + item.size() + close.size() + 1 <= kLargestJades)
        document += item;
    document += close;
    return document + "}";
}

struct Hostile
{
    const char* name;
    std::string (*document)();
};

constexpr Hostile kHostile[] = {
    {"TooLarge", [] { return std::string(kJadesHead) + '"' + std::string(kLargestJades, 'A') + "\"}"; }},
    {"ManyNumbers", [] { return filled("[0", ",0", "]"); }},
    {"ManyEmptyObjects", [] { return filled("[{}", ",{}", "]"); }},
    {"DeepNesting", [] { return filled("", "[", ""); }},
};

class HostileJades : public LongTermEvidence, public ::testing::WithParamInterface<Hostile>
{};

} // namespace

// The document taken in is not to be trusted. Past a limit it is not read any
// further: to the end, some of these would take gigabytes, or many minutes.
TEST_P(HostileJades, IsRefusedAtTheLimit)
{
    TestAuthority authority({});
    const auto document = GetParam().document();
    const auto result = service.sign(kJadesEnveloped, SignatureLevel::B_B, authority,
                                     std::vector<std::uint8_t>(document.begin(), document.end()));
    EXPECT_FALSE(result.success);
    EXPECT_THAT(result.errorMessage, HasSubstr("not a well-formed JWS"));
}

INSTANTIATE_TEST_SUITE_P(All, HostileJades, ::testing::ValuesIn(kHostile),
                         [](const auto& info) { return std::string(info.param.name); });

TEST_F(LongTermEvidence, AJadesDocumentWithinTheLimitsTakesASigner)
{
    TestAuthority authority({});
    std::string document(kJadesHead);
    document += std::string(30, '[') + std::string(30, ']') + R"(,"y":[0)";
    for (int i = 0; i < 9000; ++i)
        document += ",0";
    document += "]}";
    const auto result = service.sign(kJadesEnveloped, SignatureLevel::B_B, authority,
                                     std::vector<std::uint8_t>(document.begin(), document.end()));
    EXPECT_TRUE(result.success) << result.errorMessage;
}

// ---- the time-stamping certificate's status in the log ----

TEST_F(LongTermEvidence, ATimestampingUnitWithoutAKnownIssuerIsLogged)
{
    const CapturedWarnings warnings;
    RevocationClient client;
    const auto data =
        native_utils::collectTimestampRevocationData({MockTsaServer::anchoredCertificate()}, RevocationData{}, client);
    EXPECT_THAT(data.crls, IsEmpty());
    EXPECT_THAT(data.ocspResponses, IsEmpty());
    EXPECT_THAT(warnings.all(),
                ElementsAre(HasSubstr("No revocation evidence for certificate 'CN=LibreSCRS Mock Time-Stamp Authority' "
                                      "of the time-stamping authority: its issuer is not known")));
}

namespace {

/// The certificate of the test authority, issued by a root nobody has.
std::vector<std::uint8_t> rootlessIssuer()
{
    const LibreSCRS::Internal::Crypto::EvpPkeyPtr absentRoot(EVP_EC_gen("P-256"));
    const LibreSCRS::Internal::Crypto::X509Ptr cert(X509_dup(testListAuthority().cert.get()));
    const LibreSCRS::Internal::Crypto::X509Ptr root(X509_new());
    X509_NAME_add_entry_by_txt(X509_get_subject_name(root.get()), "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("Absent Root"), -1, -1, 0);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(root.get()));
    if (X509_sign(cert.get(), absentRoot.get(), EVP_sha256()) == 0)
        throw std::runtime_error("X509_sign failed");
    return native_utils::derEncode(i2d_X509, cert.get());
}

} // namespace

// A list may name the unit itself, and the token carry its issuer without the
// root. The unit's status is required; the issuer's could not be verified, and
// trust does not rest on it.
TEST_F(LongTermEvidence, OfAnAnchoredTimestampingUnitOnlyItsOwnStatusIsRequired)
{
    const std::vector<std::vector<std::uint8_t>> path{MockTsaServer::anchoredCertificate(), rootlessIssuer()};
    {
        TestAuthority authority(kCrlOnly);
        RevocationClient client;
        EXPECT_EQ(native_utils::collectTimestampRevocationData(path, {}, client).crls.size(), 1U);
        EXPECT_EQ(authority.crlRequests(), 1);
    }
    TestAuthority authority({.tsaOcspStatus = std::nullopt, .crlRevokesTsa = true});
    RevocationClient client;
    EXPECT_THROW(native_utils::collectTimestampRevocationData(path, {}, client), SignFailureException);
}

// ---- the Document Security Store of a PDF ----

namespace {

struct Store
{
    std::vector<PdfRef> certs;
    std::vector<PdfRef> crls;
    std::vector<PdfRef> ocsps;
};

/// The store the last revision of @p pdf names.
Store storeOf(const std::vector<std::uint8_t>& pdf)
{
    PdfParser parser(pdf);
    EXPECT_TRUE(parser.parse());
    const auto catalog = parser.readObject(parser.trailer().get("Root").asRef().objNum);
    const auto dss = parser.readObject(catalog.get("DSS").asRef().objNum);
    const auto refs = [&dss](const char* key) {
        std::vector<PdfRef> out;
        const auto value = dss.get(key);
        if (value.type() == PdfValueType::Array) {
            for (const auto& element : value.asArray())
                out.push_back(element.asRef());
        }
        return out;
    };
    return {refs("Certs"), refs("CRLs"), refs("OCSPs")};
}

} // namespace

TEST_F(LongTermEvidence, ASecondPdfSignatureKeepsTheFirstOnesEvidence)
{
    TestAuthority authority({});
    const auto first = service.sign(kPades, SignatureLevel::B_LT, authority);
    ASSERT_TRUE(first.success) << first.errorMessage;
    EXPECT_THAT(text(first), Not(HasSubstr("/VRI")));
    const auto before = storeOf(first.signedDocument);
    ASSERT_EQ(before.ocsps.size(), 2U);

    const auto second = service.sign(kPades, SignatureLevel::B_LTA, authority, first.signedDocument);
    ASSERT_TRUE(second.success) << second.errorMessage;
    const auto after = storeOf(second.signedDocument);
    EXPECT_THAT(after.certs, ::testing::IsSupersetOf(before.certs));
    EXPECT_THAT(after.ocsps, ::testing::IsSupersetOf(before.ocsps));
    EXPECT_EQ(after.ocsps.size(), 4U);
}

// The document to sign is not to be trusted: a store that is not one is left
// behind, and the signature is made.
TEST_F(LongTermEvidence, ADamagedPdfStoreIsLeftBehind)
{
    TestAuthority authority({});
    const auto first = service.sign(kPades, SignatureLevel::B_LT, authority);
    ASSERT_TRUE(first.success) << first.errorMessage;
    const auto original = text(first);

    // Offsets in the file must not move, so each edit keeps the length.
    const auto edited = [&original](std::string_view from, const std::function<void(std::string&, std::size_t)>& edit) {
        auto pdf = original;
        const auto at = pdf.rfind(from);
        EXPECT_NE(at, std::string::npos) << from;
        edit(pdf, at + from.size());
        EXPECT_EQ(pdf.size(), original.size());
        return pdf;
    };
    // Put @p with over the value, which ends before @p end.
    const auto replaceValue = [](std::string_view with, std::string_view end) {
        return [with, end](std::string& pdf, std::size_t at) {
            const auto length = pdf.find(end, at) - at;
            pdf.replace(at, length, std::string(with) + std::string(length - with.size(), ' '));
        };
    };
    const std::string unreadable = "The document's security store cannot be read";
    const std::string badArray = "/OCSPs of the document's security store cannot be read";
    const std::string badEntries = "2 entries in /OCSPs of the document's security store";
    struct Case
    {
        const char* name;
        std::string pdf;
        std::string logged;
        bool restIsCarried;
    };
    const Case cases[] = {
        {"store is a number", edited("/DSS ", replaceValue("7", "/")), unreadable, false},
        {"store is no object", edited("/DSS ", replaceValue("0 0 ", "R")), unreadable, false},
        {"store is a page", edited("/DSS ", replaceValue("3 0 ", "R")), "", false},
        {"array is a number", edited("/OCSPs ", replaceValue("7", "\n")), badArray, true},
        {"array is the catalog", edited("/OCSPs ", replaceValue("1 0 R", "\n")), badArray, true},
        {"array is no object", edited("/OCSPs ", replaceValue("99 0 R", "\n")), badArray, true},
        {"elements are numbers", edited("/OCSPs ", replaceValue("[7 7]", "\n")), badEntries, true},
        {"elements are no objects", edited("/OCSPs ", replaceValue("[99 0 R 0 0 R]", "\n")), badEntries, true},
        {"array is not closed", edited("/OCSPs ", replaceValue("[<", "\n")), badArray, true},
    };
    const auto before = storeOf(first.signedDocument);
    for (const auto& [name, pdf, logged, restIsCarried] : cases) {
        SCOPED_TRACE(name);
        const CapturedWarnings warnings;
        const auto second =
            service.sign(kPades, SignatureLevel::B_LT, authority, std::vector<std::uint8_t>(pdf.begin(), pdf.end()));
        ASSERT_TRUE(second.success) << second.errorMessage;
        if (logged.empty())
            EXPECT_THAT(warnings.all(), IsEmpty()); // there is no evidence to lose
        else
            EXPECT_THAT(warnings.all(), ElementsAre(HasSubstr(logged)));
        const auto after = storeOf(second.signedDocument);
        EXPECT_EQ(after.ocsps.size(), 2U);
        EXPECT_EQ(after.certs.size(), before.certs.size() * (restIsCarried ? 2 : 1));
    }
}

// One entry that cannot be read does not take the readable ones with it.
TEST_F(LongTermEvidence, ADamagedEntryOfAPdfStoreLeavesTheOthers)
{
    TestAuthority authority({});
    auto objects = onePageObjects();
    objects[1] = "<< /Type /Catalog /Pages 2 0 R /DSS 4 0 R >>";
    objects[4] = "<< /Type /DSS /Certs [5 0 R 6 0 R 5 0 R] >>";
    objects[5] = "<< /Length 1 >>\nstream\nA\nendstream";
    objects[6] = std::string(300, '['); // deeper than is read
    const CapturedWarnings warnings;
    const auto result =
        service.sign(kPades, SignatureLevel::B_LT, authority, PdfRevisions().withTable(objects).bytes());
    ASSERT_TRUE(result.success) << result.errorMessage;
    EXPECT_THAT(warnings.all(), ElementsAre(HasSubstr("1 entry in /Certs of the document's security store")));
    EXPECT_THAT(storeOf(result.signedDocument).certs, ::testing::Contains(PdfRef{5, 0}));
}

// ---- a PDF another program has changed ----

namespace {

/// The object the trailer names, as the last revision has it.
PdfValue lastObject(const std::vector<std::uint8_t>& pdf, const char* fromTrailer)
{
    PdfParser parser(pdf);
    EXPECT_TRUE(parser.parse());
    return parser.readObject(parser.trailer().get(fromTrailer).asRef().objNum);
}

} // namespace

// Another program may put the object it changes into an object stream, where
// it was a plain one. The signature is made on what it wrote.
TEST_F(LongTermEvidence, APdfIsSignedAsItsLastRevisionHasIt)
{
    const PdfRevisions::Objects changed{
        {1, "<< /Type /Catalog /Pages 2 0 R /Lang (sr) >>"},
        {3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 300] >>"},
    };
    const std::pair<const char*, std::vector<std::uint8_t>> cases[] = {
        {"plain, then in an object stream", PdfRevisions().withTable(onePageObjects()).withStream(changed).bytes()},
        {"in an object stream with its length elsewhere",
         PdfRevisions().withTable(onePageObjects()).withStreamLengthIn(8).withStream(changed).bytes()},
        {"in an object stream, then plain", PdfRevisions().withStream(onePageObjects()).withTable(changed).bytes()},
        {"hybrid", PdfRevisions().withTable(onePageObjects()).withTable({}, {}, changed).bytes()},
    };
    TestAuthority authority({});
    for (const auto& [name, pdf] : cases) {
        SCOPED_TRACE(name);
        const auto result = service.sign(kPades, SignatureLevel::B_LTA, authority, pdf);
        ASSERT_TRUE(result.success) << result.errorMessage;
        EXPECT_EQ(lastObject(result.signedDocument, "Root").get("Lang").type(), PdfValueType::String);
        PdfParser parser(result.signedDocument);
        ASSERT_TRUE(parser.parse());
        const auto page = parser.readObject(parser.pageReference(0).objNum);
        ASSERT_EQ(page.type(), PdfValueType::Dict);
        EXPECT_EQ(page.get("MediaBox").asArray()[2].asInt(), 200);
        EXPECT_EQ(page.get("Annots").asArray().size(), 1U);
    }
}

// The evidence another program adds to the store, under the same number.
TEST_F(LongTermEvidence, EvidenceAnotherProgramAddedToAPdfIsKept)
{
    TestAuthority authority({});
    const auto first = service.sign(kPades, SignatureLevel::B_LT, authority);
    ASSERT_TRUE(first.success) << first.errorMessage;
    PdfParser parser(first.signedDocument);
    ASSERT_TRUE(parser.parse());
    const int end = static_cast<int>(parser.trailer().get("Size").asInt());
    const int root = parser.trailer().get("Root").asRef().objNum;
    const int store = parser.readObject(root).get("DSS").asRef().objNum;
    auto entries = parser.readObject(store).asDict();
    auto ocsps = entries["OCSPs"].asArray();
    ocsps.push_back(PdfValue::ref(end));
    entries["OCSPs"] = PdfValue::array(ocsps);

    PdfRevisions revised(first.signedDocument, parser.resolvedXrefOffset(), end, root);
    revised.withStream({{store, PdfValue::dict(entries).serialize()}},
                       {{end, "<< /Length 1 >>\nstream\nA\nendstream"}});
    const auto second = service.sign(kPades, SignatureLevel::B_LT, authority, revised.bytes());
    ASSERT_TRUE(second.success) << second.errorMessage;
    EXPECT_THAT(storeOf(second.signedDocument).ocsps, ::testing::Contains(PdfRef{end, 0}));
}

// A number used again has the next generation, and the page tree asks for it.
TEST_F(LongTermEvidence, APageKeepsItsGeneration)
{
    TestAuthority authority({});
    auto objects = onePageObjects();
    const PdfRevisions::Objects again{{2, "<< /Type /Pages /Kids [3 1 R] /Count 1 >>"}, {3, objects[3]}};
    const auto document =
        PdfRevisions().withTable(objects).withTable({}, {3}).withTable(again, {}, {}, {{3, 1}}).bytes();
    const auto result = service.sign(kPades, SignatureLevel::B_LTA, authority, document);
    ASSERT_TRUE(result.success) << result.errorMessage;
    const auto added = text(result).substr(document.size());
    const auto page = added.find("\n3 1 obj\n");
    ASSERT_NE(page, std::string::npos);
    EXPECT_THAT(added, HasSubstr("/P 3 1 R\n"));
    // Objects 4 to 6 are new and follow the page in the table.
    EXPECT_THAT(added, HasSubstr(std::format("\n3 4\n{:010} 00001 n \n", document.size() + page + 1)));
    EXPECT_THAT(added, Not(HasSubstr("\n3 0 obj")));
}

TEST_F(LongTermEvidence, APdfWithADamagedHybridSectionIsRefused)
{
    TestAuthority authority({});
    const auto bytes = PdfRevisions()
                           .withTable(onePageObjects())
                           .withTable({}, {3}, {{3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 300] >>"}})
                           .bytes();
    const std::string pdf(bytes.begin(), bytes.end());
    const auto entry = pdf.rfind("/XRefStm ") + 9;
    const auto section = std::stoul(pdf.substr(entry));
    const auto edited = [&pdf](std::size_t at, std::string_view with) {
        auto copy = pdf;
        copy.replace(at, with.size(), with);
        return std::vector<std::uint8_t>(copy.begin(), copy.end());
    };
    const std::pair<const char*, std::vector<std::uint8_t>> cases[] = {
        {"past the end", edited(entry, "999")},
        {"negative", edited(entry, "-12")},
        {"not a stream", edited(entry, "009")},
        {"no field widths", edited(pdf.find("/W [", section), "/V")},
        {"negative length", edited(pdf.find("/Length ", section) + 8, "-1")},
    };
    for (const auto& [name, document] : cases) {
        SCOPED_TRACE(name);
        const auto result = service.sign(kPades, SignatureLevel::B_LT, authority, document);
        EXPECT_FALSE(result.success);
        EXPECT_THAT(result.errorMessage, HasSubstr("failed to parse input PDF"));
    }
}

TEST_F(LongTermEvidence, APdfWithoutItsPageIsRefused)
{
    TestAuthority authority({});
    for (const int freed : {1, 2, 3}) {
        SCOPED_TRACE(freed);
        const auto result = service.sign(kPades, SignatureLevel::B_LT, authority,
                                         PdfRevisions().withTable(onePageObjects()).withTable({}, {freed}).bytes());
        EXPECT_FALSE(result.success);
    }
}

// ---- the form and the annotations a PDF has ----

namespace {

/// What the last revision has in the form and on the first page.
struct Form
{
    PdfValue entries;
    std::vector<PdfRef> fields;
    std::vector<std::string> names;
    PdfValue page;
};

Form formOf(const std::vector<std::uint8_t>& pdf)
{
    PdfParser parser(pdf);
    EXPECT_TRUE(parser.parse());
    Form form;
    form.entries = parser.readObject(parser.trailer().get("Root").asRef().objNum).get("AcroForm");
    const auto fields = form.entries.get("Fields");
    for (const auto& field : fields.asArray()) {
        if (field.type() != PdfValueType::Ref)
            continue;
        form.fields.push_back(field.asRef());
        const auto name = parser.resolve(field).get("T");
        form.names.push_back(name.type() == PdfValueType::String ? name.asString() : "");
    }
    form.page = parser.readObject(parser.pageReference(0).objNum);
    return form;
}

/// One page with a form of a text field, 6, and an empty signature field, 7.
/// The form is object 4, its fields 5, the annotations 8.
PdfRevisions::Objects formObjects()
{
    return {{1, "<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>"},
            {2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
            {3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots 8 0 R >>"},
            {4, "<< /Fields 5 0 R /SigFlags 4 /Q 1 /DA (/Arial#20Bold 0 Tf) "
                "/DR << /Font << /Arial#20Bold 9 0 R >> >> >>"},
            {5, "[6 0 R 7 0 R]"},
            {6, "<< /Type /Annot /Subtype /Widget /FT /Tx /T (Name) /Rect [0 0 9 9] >>"},
            {7, "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [0 0 0 0] >>"},
            {8, "[6 0 R 7 0 R]"},
            {9, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"}};
}

} // namespace

TEST_F(LongTermEvidence, AFormThatIsAnObjectOfItsOwnIsCarried)
{
    TestAuthority authority({});
    auto fieldsInPlace = formObjects();
    fieldsInPlace[4].replace(fieldsInPlace[4].find("5 0 R"), 5, fieldsInPlace[5]);
    for (const auto& [name, objects] :
         {std::pair{"fields in place", fieldsInPlace}, std::pair{"fields an object", formObjects()}}) {
        SCOPED_TRACE(name);
        const CapturedWarnings warnings;
        const auto result =
            service.sign(kPades, SignatureLevel::B_LTA, authority, PdfRevisions().withTable(objects).bytes());
        ASSERT_TRUE(result.success) << result.errorMessage;
        EXPECT_THAT(warnings.all(), IsEmpty());
        const auto form = formOf(result.signedDocument);
        EXPECT_THAT(form.names, ElementsAre("Name", "Signature1", "LibreSCRS_Sig_2", "LibreSCRS_DocTS"));
        EXPECT_EQ(form.entries.get("SigFlags").serialize(), "7");
        EXPECT_EQ(form.entries.get("Q").serialize(), "1");
        EXPECT_EQ(form.entries.get("DA").serialize(), "(/Arial#20Bold 0 Tf)");
        EXPECT_EQ(form.entries.get("DR").get("Font").get("Arial Bold").serialize(), "9 0 R");
        const auto annotations = form.page.get("Annots");
        ASSERT_EQ(annotations.type(), PdfValueType::Array);
        EXPECT_THAT(annotations.serialize(), ::testing::StartsWith("[6 0 R 7 0 R "));
        EXPECT_EQ(annotations.asArray().size(), 3U);
    }
}

TEST_F(LongTermEvidence, ANewFieldTakesANameTheFormDoesNotHave)
{
    TestAuthority authority({});
    auto objects = formObjects();
    objects[5] = "[6 0 R 7 0 R 10 0 R 11 0 R << /FT /Tx /T (LibreSCRS_Sig_4) >>]";
    // LibreSCRS_Sig_2 in UTF-16, and the name in an object of its own.
    objects[6] = "<< /FT /Tx /T <FEFF004C00690062007200650053004300520053005F005300690067005F0032> >>";
    objects[10] = "<< /FT /Tx /T 12 0 R >>";
    objects[11] = "<< /FT /Tx /T (LibreSCRS_DocTS) >>";
    objects[12] = "(LibreSCRS_Sig_3)";
    const auto result =
        service.sign(kPades, SignatureLevel::B_LTA, authority, PdfRevisions().withTable(objects).bytes());
    ASSERT_TRUE(result.success) << result.errorMessage;
    const auto names = formOf(result.signedDocument).names;
    ASSERT_EQ(names.size(), 6U);
    EXPECT_EQ(names[4], "LibreSCRS_Sig_5");
    EXPECT_EQ(names[5], "LibreSCRS_DocTS_2");
}

// The document is not to be trusted: what cannot be read is left out and
// logged, and the signature is made.
TEST_F(LongTermEvidence, ADamagedFormIsLeftBehind)
{
    TestAuthority authority({});
    const std::string tooDeep(300, '[');
    const std::string noForm = "The document's /AcroForm cannot be read";
    const std::string noFields = "The document's /AcroForm /Fields cannot be read";
    const std::string noAnnotations = "The page's /Annots cannot be read";
    struct Case
    {
        const char* name;
        int object;
        std::string value;
        std::string logged; ///< empty: nothing is left out
        std::size_t fields; ///< with the new one
        std::size_t annotations;
    };
    const Case cases[] = {
        {"form refers to itself", 4, "4 0 R", noForm, 1, 3},
        {"form is a number", 4, "7", noForm, 1, 3},
        {"form cannot be parsed", 4, tooDeep, noForm, 1, 3},
        {"form is no object", 1, "<< /Type /Catalog /Pages 2 0 R /AcroForm 99 0 R >>", noForm, 1, 3},
        {"fields refer to each other", 5, "10 0 R", noFields, 1, 3},
        {"fields are a dictionary", 5, "<< >>", noFields, 1, 3},
        {"fields cannot be parsed", 5, tooDeep, noFields, 1, 3},
        {"fields are no object", 4, "<< /Fields 99 0 R >>", noFields, 1, 3},
        {"a field cannot be parsed", 6, tooDeep, "", 3, 3},
        {"a field refers to itself", 6, "6 0 R", "", 3, 3},
        {"a field is no object", 5, "[99 0 R 7 0 R]", "", 3, 3},
        {"annotations refer to themselves", 8, "8 0 R", noAnnotations, 3, 1},
        {"annotations are a number", 8, "7", noAnnotations, 3, 1},
        {"annotations cannot be parsed", 8, tooDeep, noAnnotations, 3, 1},
    };
    for (const auto& [name, object, value, logged, fields, annotations] : cases) {
        SCOPED_TRACE(name);
        auto objects = formObjects();
        objects[object] = value;
        objects[10] = "5 0 R";
        const CapturedWarnings warnings;
        const auto result =
            service.sign(kPades, SignatureLevel::B_LT, authority, PdfRevisions().withTable(objects).bytes());
        EXPECT_TRUE(result.success) << result.errorMessage;
        if (!result.success)
            continue;
        if (logged.empty())
            EXPECT_THAT(warnings.all(), IsEmpty());
        else
            EXPECT_THAT(warnings.all(), ElementsAre(HasSubstr(logged)));
        const auto form = formOf(result.signedDocument);
        EXPECT_EQ(form.fields.size(), fields);
        EXPECT_EQ(form.page.get("Annots").asArray().size(), annotations);
    }
}

// The page tree of a PDF may keep its lists and counts as objects of their own.
TEST_F(LongTermEvidence, APageTreeOfIndirectListsAndCountsIsRead)
{
    TestAuthority authority({});
    // Two branches of one page each; the signature goes on the last page.
    const PdfRevisions::Objects objects{{1, "<< /Type /Catalog /Pages 2 0 R >>"},
                                        {2, "<< /Type /Pages /Kids 7 0 R /Count 8 0 R >>"},
                                        {3, "<< /Type /Pages /Parent 2 0 R /Kids 9 0 R /Count 10 0 R >>"},
                                        {4, "<< /Type /Pages /Parent 2 0 R /Kids 11 0 R /Count 10 0 R >>"},
                                        {5, "<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] >>"},
                                        {6, "<< /Type /Page /Parent 4 0 R /MediaBox [0 0 612 792] >>"},
                                        {7, "[3 0 R 4 0 R]"},
                                        {8, "2"},
                                        {9, "[5 0 R]"},
                                        {10, "1"},
                                        {11, "[6 0 R]"}};
    const auto document = PdfRevisions().withTable(objects).bytes();
    PdfParser parser(document);
    ASSERT_TRUE(parser.parse());
    EXPECT_EQ(parser.pageReference(0), (PdfRef{5, 0}));
    EXPECT_EQ(parser.pageReference(1), (PdfRef{6, 0}));
    EXPECT_ANY_THROW((void)parser.pageReference(2));

    const auto result = service.sign(kPades, SignatureLevel::B_LTA, authority, document);
    ASSERT_TRUE(result.success) << result.errorMessage;
}

// Every revision's trailer says again what the document is, ISO 32000-1
// §7.5.6: the information dictionary, and the identifier, whose second half is
// new with each revision (§14.4).
TEST_F(LongTermEvidence, TheTrailerKeepsTheInformationAndTheIdentifier)
{
    TestAuthority authority({});
    auto objects = onePageObjects();
    objects[4] = "<< /Title (Contract) >>";
    objects[5] = "[<00FF10> <00FF10>]";
    for (const char* entries : {"/Info 4 0 R /ID [<00FF10> <00FF10>]", "/Info 4 0 R /ID 5 0 R"}) {
        for (const bool stream : {false, true}) {
            SCOPED_TRACE(std::format("{} {}", entries, stream ? "stream" : "table"));
            PdfRevisions revisions;
            revisions.withTrailer(entries);
            const auto document = (stream ? revisions.withStream({}, objects) : revisions.withTable(objects)).bytes();
            const auto result = service.sign(kPades, SignatureLevel::B_LTA, authority, document);
            ASSERT_TRUE(result.success) << result.errorMessage;
            const auto added = text(result).substr(document.size());
            // The signature, its evidence and the time-stamp over both.
            std::set<std::string> changing;
            std::size_t trailers = 0;
            for (auto at = added.find("trailer\n"); at != std::string::npos; at = added.find("trailer\n", at + 1)) {
                ++trailers;
                const auto trailer = added.substr(at, added.find("startxref", at) - at);
                EXPECT_THAT(trailer, HasSubstr(" /Info 4 0 R"));
                EXPECT_THAT(trailer, HasSubstr(" /ID [<00FF10> <"));
                changing.insert(trailer.substr(trailer.find("/ID [")));
            }
            EXPECT_EQ(trailers, 3U);
            EXPECT_EQ(changing.size(), 3U);
        }
    }
}

// A trailer without the two gets neither, and one whose entries are not what
// they should be does not pass them on.
TEST_F(LongTermEvidence, ATrailerGetsNoEntryTheDocumentDoesNotHave)
{
    TestAuthority authority({});
    for (const char* entries : {"", "/Info << /Title (a) >> /ID 99 0 R", "/ID [(a)]", "/ID [1 2]", "/ID (a)"}) {
        SCOPED_TRACE(entries);
        const auto document = PdfRevisions().withTrailer(entries).withTable(onePageObjects()).bytes();
        const auto result = service.sign(kPades, SignatureLevel::B_LTA, authority, document);
        ASSERT_TRUE(result.success) << result.errorMessage;
        const auto added = text(result).substr(document.size());
        EXPECT_THAT(added, Not(HasSubstr("/Info")));
        EXPECT_THAT(added, Not(HasSubstr("/ID")));
    }
}

// The engine refuses an encrypted PDF whoever calls it, whichever kind of
// section names the encryption.
TEST_F(LongTermEvidence, AnEncryptedPdfIsRefused)
{
    TestAuthority authority({});
    auto objects = onePageObjects();
    objects[4] = "<< /Filter /Standard /V 1 /R 2 /P -4 /O (o) /U (u) >>";
    for (const char* entries : {"/Encrypt 4 0 R", "/Encrypt << /Filter /Standard >>"}) {
        for (const bool stream : {false, true}) {
            SCOPED_TRACE(std::format("{} {}", entries, stream ? "stream" : "table"));
            PdfRevisions revisions;
            revisions.withTrailer(entries);
            const auto document = (stream ? revisions.withStream({}, objects) : revisions.withTable(objects)).bytes();
            const auto result = service.sign(kPades, SignatureLevel::B_B, authority, document);
            EXPECT_FALSE(result.success);
            EXPECT_EQ(result.failureKind, SignFailureKind::InvalidDocument);
            EXPECT_THAT(result.errorMessage, HasSubstr("encrypted"));
        }
    }
}

// A page may have its size from a node above it.
TEST_F(LongTermEvidence, ASizeThePageInheritsIsNotReplaced)
{
    TestAuthority authority({});
    auto objects = onePageObjects();
    objects[3] = "<< /Type /Page /Parent 2 0 R >>";
    const auto sizeWith = [&](const char* pages) {
        objects[2] = pages;
        const auto result =
            service.sign(kPades, SignatureLevel::B_LT, authority, PdfRevisions().withTable(objects).bytes());
        EXPECT_TRUE(result.success) << result.errorMessage;
        return result.success ? formOf(result.signedDocument).page.get("MediaBox").serialize() : "";
    };
    EXPECT_EQ(sizeWith("<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 595 842] >>"), "null");
    EXPECT_EQ(sizeWith("<< /Type /Pages /Kids [3 0 R] /Count 1 >>"), "[0 0 612 792]");
    EXPECT_EQ(sizeWith("<< /Type /Pages /Kids [3 0 R] /Count 1 /Parent 2 0 R >>"), "[0 0 612 792]");
}
