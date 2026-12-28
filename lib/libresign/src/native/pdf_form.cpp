// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "native/pdf_form.h"

#include <LibreSCRS/Logging.h>

#include <cstdint>
#include <format>
#include <utility>

namespace libresign {

namespace {

// SignaturesExist and AppendOnly, ISO 32000-1 Table 219.
constexpr std::int64_t kSignatureFlags = 3;

/// The text of the string @p value, when it is ASCII in any of the encodings a
/// text string may have (ISO 32000-1 §7.9.2.2); otherwise its bytes. The names
/// it is compared with are ASCII.
std::string asciiText(const std::string& value)
{
    if (value.starts_with("\xEF\xBB\xBF"))
        return value.substr(3);
    if (!value.starts_with("\xFE\xFF"))
        return value;
    std::string text;
    for (std::size_t i = 2; i + 1 < value.size(); i += 2) {
        if (value[i] != 0)
            return value;
        text += value[i + 1];
    }
    return text;
}

} // namespace

PdfValue::ArrayType existingArray(const PdfParser& parser, const PdfValue& entry, std::string_view what)
{
    if (entry.type() == PdfValueType::Null)
        return {};
    const auto array = parser.resolve(entry);
    if (array.type() == PdfValueType::Array)
        return array.asArray();
    LibreSCRS::log::warnf("{} cannot be read and is not carried over", what);
    return {};
}

PdfForm::PdfForm(const PdfParser& parser, const PdfValue& catalog)
{
    const auto entry = catalog.get("AcroForm");
    if (entry.type() == PdfValueType::Null)
        return;
    const auto form = parser.resolve(entry);
    if (form.type() != PdfValueType::Dict) {
        LibreSCRS::log::warn("The document's /AcroForm cannot be read and is not carried over");
        return;
    }
    entries = form.asDict();
    // Resolved here, because its bits are added to.
    entries["SigFlags"] = parser.resolve(form.get("SigFlags"));
    fields = existingArray(parser, form.get("Fields"), "The document's /AcroForm /Fields");

    std::set<int> seen;
    for (const auto& element : fields) {
        // One object named many times would be parsed as many times.
        if (element.type() == PdfValueType::Ref && !seen.insert(element.asRef().objNum).second)
            continue;
        const auto field = parser.resolve(element);
        const auto type = parser.resolve(field.get("FT"));
        if (type.type() == PdfValueType::Name && type.asName() == "Sig")
            ++signatures;
        const auto name = parser.resolve(field.get("T"));
        if (name.type() == PdfValueType::String)
            names.insert(asciiText(name.asString()));
    }
}

std::size_t PdfForm::signatureFields() const
{
    return signatures;
}

std::string PdfForm::freeName(std::string_view base, std::size_t number) const
{
    std::string name(base);
    if (number > 1)
        name += std::format("_{}", number);
    while (names.contains(name))
        name = std::format("{}_{}", base, ++number);
    return name;
}

PdfValue PdfForm::withSignature(std::size_t fieldObjNum) const
{
    auto form = entries;
    auto all = fields;
    all.push_back(PdfValue::ref(static_cast<int>(fieldObjNum)));
    form["Fields"] = PdfValue::array(std::move(all));
    const auto& flags = form["SigFlags"];
    form["SigFlags"] = PdfValue::integer((flags.type() == PdfValueType::Int ? flags.asInt() : 0) | kSignatureFlags);
    return PdfValue::dict(std::move(form));
}

} // namespace libresign
