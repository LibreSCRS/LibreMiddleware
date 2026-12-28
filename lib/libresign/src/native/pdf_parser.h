// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include "pdf_value.h"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace libresign {

// The PDF inside @p input as it is signed: without the bytes before its
// "%PDF-" header, which has to be within kPdfHeaderScanWindow, and without
// those after its last "%%EOF" and the line end there. Nothing when there is no
// such header. The view is into @p input.
std::optional<std::span<const uint8_t>> pdfWithin(std::span<const uint8_t> input);

// Why a signature cannot be added to @p input, or nothing when no reason shows
// in its structure: it is no PDF, it cannot be read, or it is encrypted, and what
// the signature adds would have to be encrypted too.
std::optional<std::string> pdfRefusal(std::span<const uint8_t> input);

// ---------------------------------------------------------------------------
// PdfParser — lightweight parser for PDF xref tables and xref streams
// ---------------------------------------------------------------------------

class PdfParser
{
public:
    explicit PdfParser(std::span<const uint8_t> data);

    // Parse xref + trailer, build object offset table.
    // Returns false on structural errors instead of throwing.
    bool parse();

    // Read an indirect object by object number.
    // Returns Null if not found.
    PdfValue readObject(int objNum) const;

    // @p value, or the object it refers to. Null when that object is missing,
    // cannot be read, or leads back to a reference over and over.
    PdfValue resolve(const PdfValue& value) const;

    // Accessor for the trailer dictionary.
    const PdfValue& trailer() const;

    // Whether the document is encrypted: whether a section read, the newest
    // or an older one, names an /Encrypt. No update can undo that.
    bool encrypted() const
    {
        return namesEncryption;
    }

    // The entries of the trailer an update says again, ISO 32000-1 §7.5.6,
    // each with a space before it: /Info, and /ID with a second half made of
    // the bytes parsed here (§14.4). An entry the document does not have, or
    // has in another form, is left out.
    std::string carriedTrailerEntries() const;

    // Return the reference to the N-th page (0-based), as the page tree has it.
    // Throws on out-of-range or structural error.
    PdfRef pageReference(int pageIndex) const;

    // Test seam: how many times reading an object stream was attempted, whether
    // or not it succeeded. Not called by the library.
    size_t objectStreamReadsForTest() const
    {
        return objStreamReads;
    }

    // Find the byte offset stored after the last "startxref" keyword.
    // Static overload operates on arbitrary data; instance method delegates to it.
    static size_t findStartXref(std::span<const uint8_t> data);

    // Byte offset of the xref table that was actually parsed successfully by
    // parse(). Usually equals findStartXref() value, but may differ when the
    // Adobe-compatible fallback scan located the table at a different offset
    // (e.g. after a prefix strip changed absolute byte positions). Callers
    // that emit incremental updates should use this for /Prev rather than
    // re-reading the potentially stale startxref value. Returns 0 before
    // parse() succeeds.
    size_t resolvedXrefOffset() const
    {
        return resolvedXref;
    }

    // Encode a UTF-8 string as a PDF string token. Thin forwarder to the
    // free function pdfEscapeString in pdf_value.h, retained for source
    // compatibility with call sites that historically used the
    // PdfParser:: scope.
    static std::string escapeStringForPdf(const std::string& s)
    {
        return pdfEscapeString(s);
    }

    // Compressed object reference for type-2 xref stream entries.
    // The object lives inside an object stream; resolution is deferred.
    struct CompressedRef
    {
        int streamObjNum;
        int indexInStream;
    };

private:
    std::span<const uint8_t> raw;
    PdfValue trailerDict;
    bool namesEncryption = false;
    size_t resolvedXref = 0; // byte offset of xref table actually parsed

    // Where an object is: nowhere (freed), at a byte offset in raw, or in an
    // object stream. The sections are read from the newest back, and the first
    // entry met for a number stands, whatever its kind; a freed object has no
    // value in an older revision either.
    using ObjectLocation = std::variant<std::monostate, size_t, CompressedRef>;
    std::map<int, ObjectLocation> objectLocations;

    // The byte offset of @p objNum; empty when it is freed, unknown or in an
    // object stream.
    std::optional<size_t> plainOffset(int objNum) const;

    // Recursion / cycle guards against attacker-crafted PDFs.
    // parseDepth bounds parseValue → parseArray/parseDict recursion; a PDF
    // with deeply nested [[[[... triggers stack overflow otherwise, which
    // catch(...) cannot intercept. visitedXref prevents /Prev chains that
    // loop back on themselves. A stream read for a hybrid section is not in it
    // yet: a /Prev may name the same stream, and what comes before that stream
    // is read then.
    static constexpr int kMaxParseDepth = 256;
    mutable int parseDepth = 0;
    std::set<size_t> visitedXref;
    std::map<size_t, PdfValue> xrefStreamDicts; // by offset, of the streams read

    // Tokenizer / parser helpers (defined in pdf_tokens.cpp).
    void skipWhitespaceAndComments(size_t& pos) const;
    PdfValue parseValue(size_t& pos) const;
    PdfValue parseNumber(size_t& pos) const;
    PdfValue parseString(size_t& pos) const;
    PdfValue parseHexString(size_t& pos) const;
    PdfValue parseName(size_t& pos) const;
    PdfValue parseArray(size_t& pos) const;
    PdfValue parseDict(size_t& pos) const;

    // xref parsing
    size_t findStartXref() const;
    void parseXrefTable(size_t xrefOffset);
    void parseXrefStream(size_t offset);
    // Read the entries of the xref stream at @p offset, unless they have been
    // read, and return its dictionary.
    const PdfValue& parseXrefStreamSection(size_t offset);
    void parseXrefAt(size_t offset);

    // Adobe-compatible fallback: scan last ~10 KB for a standalone "xref"
    // keyword at line start when the stored startxref offset is stale.
    // Returns offset of the last valid match, or std::string_view::npos if
    // no match is found. Xref streams without the plain-text keyword are
    // not recovered by this fallback (rare; well-formed files are unaffected).
    size_t findXrefKeywordNear() const;
    void decodeXrefStreamEntries(std::span<const uint8_t> data, const std::vector<int>& w,
                                 const std::vector<std::pair<int, int>>& indexPairs);

    // Page tree traversal
    std::optional<PdfRef> resolvePageFromNode(PdfRef nodeRef, int& remaining) const;

    // Object stream support (type-2 xref entries)
    std::vector<uint8_t> extractStreamData(int objNum) const;
    // Throws when the stream does not hold @p objNum at that index.
    PdfValue readFromObjectStream(int objNum, CompressedRef location) const;

    // Cache for decompressed object streams (avoid re-decompressing and re-parsing header)
    struct ObjStreamEntry
    {
        std::vector<uint8_t> data;
        size_t first = 0;                                  // /First byte offset
        std::vector<std::pair<int, size_t>> headerEntries; // (objNum, offset relative to /First)
    };
    ObjStreamEntry loadObjectStream(int streamObjNum) const;
    // Empty for a stream that cannot be read: it is not tried again for every
    // object it is said to hold.
    mutable std::map<int, std::optional<ObjStreamEntry>> objStreamCache;
    mutable size_t objStreamReads = 0;

    // Utility (defined in pdf_tokens.cpp).
    bool matchAt(size_t pos, std::string_view s) const;
};

} // namespace libresign
