// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace libresign::test {

/// A PDF written revision by revision, the way different programs do it.
class PdfRevisions
{
public:
    /// Value by object number.
    using Objects = std::map<int, std::string>;

    PdfRevisions() : pdf("%PDF-1.7\n") {}

    /// Continue @p document, whose newest cross-reference section is at
    /// @p newestXref and whose object numbers end below @p end.
    PdfRevisions(const std::vector<std::uint8_t>& document, std::size_t newestXref, int end, int root)
        : pdf(document.begin(), document.end()), previousXref(newestXref), hasPrevious(true), size(end), rootObj(root)
    {}

    /// @p entries go into the trailer of every revision added from here on.
    PdfRevisions& withTrailer(std::string entries)
    {
        trailerEntries = entries.empty() ? "" : " " + std::move(entries);
        return *this;
    }

    /// Object @p number holds the /Length of the object stream of the next
    /// revision, the way Cairo writes it.
    PdfRevisions& withStreamLengthIn(int number)
    {
        streamLength = number;
        size = std::max(size, number + 1);
        return *this;
    }

    /// Add a revision with a cross-reference table: @p plain objects, and
    /// @p freed object numbers. With @p compressed objects the revision is a
    /// hybrid one: they are in an object stream that only the stream named by
    /// /XRefStm knows of.
    /// @p generations are those of the plain objects that have one other than 0.
    PdfRevisions& withTable(const Objects& plain, const std::set<int>& freed = {}, const Objects& compressed = {},
                            const std::map<int, int>& generations = {})
    {
        pdf += "\n";
        reserve(plain, compressed, freed);
        std::map<int, Entry> entries = writeObjects(plain, generations);
        std::string hybrid;
        if (!compressed.empty()) {
            const auto hidden = writeObjectStream(compressed);
            hybrid = std::format(" /XRefStm {}", writeXrefStream(hidden, {}, /*previous=*/false));
        }
        for (const int obj : freed)
            entries[obj] = {};
        entries[0] = {};
        const auto at = pdf.size();
        pdf += "xref\n";
        for (const auto& [obj, entry] : entries)
            pdf += std::format("{} 1\n{:010} {:05} {} \n", obj, entry.first, entry.type == 0 ? 65535 : entry.second,
                               entry.type == 0 ? 'f' : 'n');
        pdf += std::format("trailer\n<< /Size {} /Root {} 0 R{}{}{} >>\n", size, rootObj, previousEntry(), hybrid,
                           trailerEntries);
        return finish(at);
    }

    /// Add a revision with a cross-reference stream; the @p compressed objects
    /// go into an object stream.
    PdfRevisions& withStream(const Objects& compressed, const Objects& plain = {}, const std::set<int>& freed = {})
    {
        pdf += "\n";
        reserve(plain, compressed, freed);
        auto entries = writeObjects(plain);
        entries.merge(writeObjectStream(compressed));
        return finish(writeXrefStream(entries, freed, /*previous=*/true));
    }

    [[nodiscard]] std::vector<std::uint8_t> bytes() const
    {
        return {pdf.begin(), pdf.end()};
    }

private:
    /// Fields of a cross-reference stream entry; type 0 is a free object.
    struct Entry
    {
        int type = 0;
        std::size_t first = 0;
        int second = 0;
    };

    void reserve(const Objects& plain, const Objects& compressed, const std::set<int>& freed)
    {
        for (const auto* objects : {&plain, &compressed}) {
            if (!objects->empty())
                size = std::max(size, objects->rbegin()->first + 1);
        }
        if (!freed.empty())
            size = std::max(size, *freed.rbegin() + 1);
    }

    std::map<int, Entry> writeObjects(const Objects& objects, const std::map<int, int>& generations = {})
    {
        std::map<int, Entry> entries;
        for (const auto& [obj, value] : objects) {
            const int generation = generations.contains(obj) ? generations.at(obj) : 0;
            entries[obj] = {1, pdf.size(), generation};
            pdf += std::format("{} {} obj\n{}\nendobj\n", obj, generation, value);
        }
        return entries;
    }

    std::map<int, Entry> writeObjectStream(const Objects& objects)
    {
        std::map<int, Entry> entries;
        if (objects.empty())
            return entries;
        const int stream = size++;
        std::string header;
        std::string values;
        int index = 0;
        for (const auto& [obj, value] : objects) {
            header += std::format("{} {} ", obj, values.size());
            values += value + "\n";
            entries[obj] = {2, static_cast<std::size_t>(stream), index++};
        }
        entries[stream] = {1, pdf.size(), 0};
        const auto length = std::to_string(header.size() + values.size());
        const int lengthIn = std::exchange(streamLength, 0);
        pdf += std::format(
            "{} 0 obj\n<< /Type /ObjStm /N {} /First {} /Length {} >>\nstream\n{}{}\nendstream\nendobj\n", stream,
            objects.size(), header.size(), lengthIn != 0 ? std::format("{} 0 R", lengthIn) : length, header, values);
        if (lengthIn != 0)
            entries.merge(writeObjects({{lengthIn, length}}));
        return entries;
    }

    std::size_t writeXrefStream(std::map<int, Entry> entries, const std::set<int>& freed, bool previous)
    {
        const int stream = size++;
        const auto at = pdf.size();
        entries[stream] = {1, at, 0};
        for (const int obj : freed)
            entries[obj] = {};
        std::string index;
        std::string data;
        for (const auto& [obj, entry] : entries) {
            index += std::format("{} 1 ", obj);
            data += static_cast<char>(entry.type);
            for (int shift = 24; shift >= 0; shift -= 8)
                data += static_cast<char>((entry.first >> shift) & 0xFF);
            data += static_cast<char>(entry.second);
        }
        pdf += std::format("{} 0 obj\n<< /Type /XRef /W [1 4 1] /Index [{}] /Size {} /Root {} 0 R{}{} /Length {} >>\n"
                           "stream\n{}\nendstream\nendobj\n",
                           stream, index, size, rootObj, previous ? previousEntry() : "", trailerEntries, data.size(),
                           data);
        return at;
    }

    [[nodiscard]] std::string previousEntry() const
    {
        return hasPrevious ? std::format(" /Prev {}", previousXref) : std::string{};
    }

    PdfRevisions& finish(std::size_t xref)
    {
        pdf += std::format("startxref\n{}\n%%EOF\n", xref);
        previousXref = xref;
        hasPrevious = true;
        return *this;
    }

    std::string trailerEntries;
    std::string pdf;
    std::size_t previousXref = 0;
    bool hasPrevious = false;
    int streamLength = 0; ///< 0 when the length is written in place
    int size = 1;
    int rootObj = 1;
};

/// The one-page document the revision tests start from.
inline const PdfRevisions::Objects& onePageObjects()
{
    static const PdfRevisions::Objects objects{{1, "<< /Type /Catalog /Pages 2 0 R >>"},
                                               {2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
                                               {3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"}};
    return objects;
}

} // namespace libresign::test
