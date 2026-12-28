// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "native/pdf_dss.h"
#include "native/pdf_form.h"

#include <LibreSCRS/Logging.h>

#include <format>
#include <set>
#include <sstream>
#include <string_view>

namespace libresign {

namespace {

void appendCStr(std::vector<std::uint8_t>& out, std::string_view s)
{
    out.insert(out.end(), s.begin(), s.end());
}

void appendStreamObj(std::vector<std::uint8_t>& out, std::size_t objNum, const std::vector<std::uint8_t>& bytes)
{
    // Emit `N 0 obj << /Length L >> stream\n<bytes>\nendstream\nendobj\n`.
    // No /Filter: PDF/A permits uncompressed streams and the payloads here
    // (DER cert / CRL / OCSP) are already compact binary — avoiding Flate
    // keeps the appended block deterministic and trivially diffable for
    // the oracle smoke test downstream.
    appendCStr(out, std::format("{} 0 obj\n<< /Length {} >>\nstream\n", objNum, bytes.size()));
    out.insert(out.end(), bytes.begin(), bytes.end());
    appendCStr(out, "\nendstream\nendobj\n");
}

/// The references in @p name of @p store that can be read. What cannot is
/// logged.
std::vector<PdfRef> streamRefs(const PdfParser& parser, const PdfValue& store, const char* name)
{
    std::vector<PdfRef> refs;
    std::set<int> seen;
    std::size_t unreadable = 0;
    for (const auto& element :
         existingArray(parser, store.get(name), std::format("/{} of the document's security store", name))) {
        if (element.type() != PdfValueType::Ref) {
            ++unreadable;
            continue;
        }
        const auto ref = element.asRef();
        if (!seen.insert(ref.objNum).second)
            continue;
        if (parser.resolve(element).type() == PdfValueType::Dict)
            refs.push_back(ref);
        else
            ++unreadable;
    }
    if (unreadable > 0)
        LibreSCRS::log::warnf("{} {} in /{} of the document's security store cannot be read and {} not carried over",
                              unreadable, unreadable == 1 ? "entry" : "entries", name, unreadable == 1 ? "is" : "are");
    return refs;
}

} // namespace

PdfDssRefs existingDssRefs(const PdfParser& parser, const PdfValue& catalog)
{
    const auto entry = catalog.get("DSS");
    if (entry.type() == PdfValueType::Null)
        return {};
    const auto store = parser.resolve(entry);
    if (store.type() != PdfValueType::Dict) {
        LibreSCRS::log::warn("The document's security store cannot be read; its evidence is not carried over");
        return {};
    }
    return {streamRefs(parser, store, "Certs"), streamRefs(parser, store, "CRLs"), streamRefs(parser, store, "OCSPs")};
}

std::vector<std::uint8_t> buildDssBlock(const PdfDssMaterial& material, const PdfDssRefs& existing,
                                        std::size_t firstObjNum)
{
    // Empty-material short-circuit: with no certs, CRLs or OCSP responses
    // the DSS dictionary would carry no validation data at all. Returning
    // an empty buffer lets the caller skip both the appended bytes and the
    // /DSS catalog entry, which is the cleanest "no LT data" outcome.
    if (material.certs.empty() && material.crls.empty() && material.ocspResponses.empty())
        return {};

    // Contiguous object-number range:
    //   firstObjNum                     -> DSS dictionary
    //   certBase ... certBase+N-1       -> cert streams
    //   crlBase  ... crlBase+M-1        -> CRL  streams
    //   ocspBase ... ocspBase+K-1       -> OCSP streams
    const std::size_t certBase = firstObjNum + 1;
    const std::size_t crlBase = certBase + material.certs.size();
    const std::size_t ocspBase = crlBase + material.crls.size();

    std::vector<std::uint8_t> out;

    // Indirect-object streams come first; the DSS dictionary that
    // references them follows. Ordering inside an incremental update is
    // immaterial to PDF readers (xref entries point by byte offset), but
    // streams-then-dict matches the textual order in ISO 32000-2 §12.8.4.3
    // examples and keeps human inspection easier.
    for (std::size_t i = 0; i < material.certs.size(); ++i)
        appendStreamObj(out, certBase + i, material.certs[i]);
    for (std::size_t i = 0; i < material.crls.size(); ++i)
        appendStreamObj(out, crlBase + i, material.crls[i]);
    for (std::size_t i = 0; i < material.ocspResponses.size(); ++i)
        appendStreamObj(out, ocspBase + i, material.ocspResponses[i]);

    // The DSS dictionary itself.
    std::ostringstream dss;
    dss << firstObjNum << " 0 obj\n<<\n  /Type /DSS\n";

    auto emitArray = [&dss](const char* name, const std::vector<PdfRef>& carried, std::size_t base, std::size_t count) {
        if (carried.empty() && count == 0)
            return;
        dss << "  /" << name << " [";
        for (const auto& ref : carried)
            dss << ref.objNum << " " << ref.genNum << " R ";
        for (std::size_t i = 0; i < count; ++i)
            dss << (base + i) << " 0 R ";
        dss << "]\n";
    };
    emitArray("Certs", existing.certs, certBase, material.certs.size());
    emitArray("CRLs", existing.crls, crlBase, material.crls.size());
    emitArray("OCSPs", existing.ocspResponses, ocspBase, material.ocspResponses.size());
    dss << ">>\nendobj\n";

    appendCStr(out, dss.str());

    return out;
}

} // namespace libresign
