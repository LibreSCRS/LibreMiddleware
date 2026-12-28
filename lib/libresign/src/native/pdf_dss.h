// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include "native/pdf_parser.h"
#include "native/pdf_value.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace libresign {

/// @brief Validation material to embed in a PDF Document Security Store
///        dictionary (ETSI EN 319 142-1 §5.4.2 / ISO 32000-2 §12.8.4.3).
///
/// Each entry is the raw DER encoding of the artefact:
///   - @c certs           : signer + chain X.509 certificates
///   - @c crls            : DER-encoded CertificateList values
///   - @c ocspResponses   : DER-encoded OCSPResponse values
struct PdfDssMaterial
{
    std::vector<std::vector<std::uint8_t>> certs;
    std::vector<std::vector<std::uint8_t>> crls;
    std::vector<std::vector<std::uint8_t>> ocspResponses;
};

/// @brief References to the validation material a document has already.
struct PdfDssRefs
{
    std::vector<PdfRef> certs;
    std::vector<PdfRef> crls;
    std::vector<PdfRef> ocspResponses;
};

/// @brief What the /DSS of @p catalog refers to, for the store that is to
///        take its place: the earlier signatures stand on it.
///
/// The document is not to be trusted. Only references to stream or dictionary
/// objects are taken, each once. A store, an array or an entry that cannot be
/// read is logged and left out, and the rest is taken. Entries other than
/// Certs, CRLs and OCSPs are not carried.
PdfDssRefs existingDssRefs(const PdfParser& parser, const PdfValue& catalog);

/// @brief Build the bytes of a Document Security Store dictionary object plus
///        its referenced indirect-object streams (one per cert/CRL/OCSP),
///        ready to be appended to a PDF incremental update.
///
/// Object numbers are allocated contiguously starting at @p firstObjNum :
///   @c firstObjNum                                  : the DSS dictionary
///   @c firstObjNum + 1 ... + N                      : N cert streams
///   @c firstObjNum + 1 + N ... + N + M              : M CRL streams
///   @c firstObjNum + 1 + N + M ... + N + M + K      : K OCSP streams
/// The caller is responsible for stitching the xref table, trailer and
/// @c startxref marker; this function emits only the indirect objects.
///
/// There is no VRI dictionary: ETSI EN 319 142-1 clause 6.3 says a baseline
/// signature should not use it.
///
/// @param material        validation data to embed
/// @param existing        references the new dictionary lists first
/// @param firstObjNum     first available PDF object number, of the DSS
///                        dictionary
/// @return concatenated indirect-object bytes (DSS + each stream); empty when
///         @p material has no certs, no CRLs and no OCSP responses, in which
///         case the caller should leave the catalog's /DSS entry as it is.
std::vector<std::uint8_t> buildDssBlock(const PdfDssMaterial& material, const PdfDssRefs& existing,
                                        std::size_t firstObjNum);

} // namespace libresign
