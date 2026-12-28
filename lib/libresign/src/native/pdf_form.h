// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include "native/pdf_parser.h"

#include <cstddef>
#include <set>
#include <string>
#include <string_view>

namespace libresign {

/// @brief The elements of @p entry, an array or a reference to one, as they
///        are. Empty when it is absent; when it is there and is no array that
///        can be read, that is logged under the name @p what.
PdfValue::ArrayType existingArray(const PdfParser& parser, const PdfValue& entry, std::string_view what);

/// @brief The interactive form of a document (ISO 32000-1 §12.7.2), which a
///        signature adds a field to.
///
/// The form and its fields may be written in place or as objects of their own.
/// Every field is kept, one that cannot be read as well: another reader may
/// make sense of it. A form or an array of fields that is none is logged and
/// left out.
class PdfForm
{
public:
    PdfForm(const PdfParser& parser, const PdfValue& catalog);

    /// How many of the fields are signature fields, signed or not.
    [[nodiscard]] std::size_t signatureFields() const;

    /// A name no field has: @p base for @p number 1 and `base_number` above it,
    /// counting on while it is taken.
    [[nodiscard]] std::string freeName(std::string_view base, std::size_t number = 1) const;

    /// The value of /AcroForm with the signature field @p fieldObjNum added.
    [[nodiscard]] PdfValue withSignature(std::size_t fieldObjNum) const;

private:
    PdfValue::DictType entries;
    PdfValue::ArrayType fields;
    std::set<std::string> names;
    std::size_t signatures = 0;
};

} // namespace libresign
