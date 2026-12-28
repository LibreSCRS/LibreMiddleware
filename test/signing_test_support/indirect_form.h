// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#include "native/pdf_parser.h"
#include "pdf_revisions.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

namespace libresign::test {

/// Which of the values our own signature writes in place are objects of their
/// own, as they are in the documents of most other programs.
struct Indirect
{
    const char* name;
    bool fields;
    bool annotations;
};

inline constexpr Indirect kIndirect[] = {
    {"form", false, false},
    {"form and fields", true, false},
    {"form, fields and annotations", true, true},
};

/// @p document, signed on its first page, with a revision after it that says
/// the same with indirect objects.
inline std::vector<std::uint8_t> withIndirectForm(const std::vector<std::uint8_t>& document, const Indirect& indirect)
{
    PdfParser parser(document);
    EXPECT_TRUE(parser.parse());
    const int root = parser.trailer().get("Root").asRef().objNum;
    const int form = static_cast<int>(parser.trailer().get("Size").asInt());
    const int pageNumber = parser.pageReference(0).objNum;
    auto catalog = parser.readObject(root).asDict();
    auto entries = catalog["AcroForm"].asDict();
    auto page = parser.readObject(pageNumber).asDict();

    PdfRevisions::Objects changed;
    if (indirect.fields) {
        changed[form + 1] = entries["Fields"].serialize();
        entries["Fields"] = PdfValue::ref(form + 1);
    }
    if (indirect.annotations) {
        changed[form + 2] = page["Annots"].serialize();
        page["Annots"] = PdfValue::ref(form + 2);
        changed[pageNumber] = PdfValue::dict(page).serialize();
    }
    changed[form] = PdfValue::dict(entries).serialize();
    catalog["AcroForm"] = PdfValue::ref(form);
    changed[root] = PdfValue::dict(catalog).serialize();
    return PdfRevisions(document, parser.resolvedXrefOffset(), form, root).withTable(changed).bytes();
}

} // namespace libresign::test
