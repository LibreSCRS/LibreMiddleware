// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "ecdsa_signature.h"

#include <ber.h>

#include <algorithm>
#include <cstddef>
#include <utility>

namespace pkcs15 {

namespace {

// The widest field a card's curve has: P-521, 66 bytes.
constexpr std::size_t kMaxFieldBytes = 66;

// A definite length at bytes[pos], in the two forms an ECDSA reply needs:
// short, or 81 xx. The decode is the shared BER one; how much this call site
// accepts is its own. Advances pos past the length.
std::optional<std::size_t> readLength(std::span<const std::uint8_t> bytes, std::size_t& pos)
{
    const auto parsed = LibreSCRS::SmartCard::Internal::tryParseLength(bytes.data(), bytes.size(), pos);
    if (!parsed.ok || parsed.next - pos > 2)
        return std::nullopt;
    pos = parsed.next;
    return parsed.length;
}

// An INTEGER at bytes[pos], its content read as an unsigned big-endian number:
// leading 00 bytes dropped, a set top bit kept as magnitude. Written
// right-aligned into @p out, which is zeroed first. False when it is no
// INTEGER, is empty, overruns @p bytes, or is wider than @p out.
bool readUnsigned(std::span<const std::uint8_t> bytes, std::size_t& pos, std::span<std::uint8_t> out)
{
    if (pos >= bytes.size() || bytes[pos] != 0x02)
        return false;
    ++pos;
    const auto length = readLength(bytes, pos);
    if (!length || *length == 0 || *length > bytes.size() - pos)
        return false;
    auto content = bytes.subspan(pos, *length);
    pos += *length;
    while (!content.empty() && content.front() == 0x00)
        content = content.subspan(1);
    if (content.size() > out.size())
        return false;
    std::fill(out.begin(), out.end(), std::uint8_t{0});
    std::copy(content.begin(), content.end(), out.end() - static_cast<std::ptrdiff_t>(content.size()));
    return true;
}

// The SEQUENCE { r, s } reading of @p reply, as fixed-width r || s.
std::optional<std::vector<std::uint8_t>> readSequence(std::span<const std::uint8_t> reply, std::size_t fieldBytes)
{
    std::size_t pos = 0;
    if (reply.empty() || reply[pos] != 0x30)
        return std::nullopt;
    ++pos;
    const auto length = readLength(reply, pos);
    if (!length || *length != reply.size() - pos)
        return std::nullopt; // the SEQUENCE is the whole reply: nothing trails it
    std::vector<std::uint8_t> raw(2 * fieldBytes);
    const std::span<std::uint8_t> halves(raw);
    if (!readUnsigned(reply, pos, halves.first(fieldBytes)) || !readUnsigned(reply, pos, halves.subspan(fieldBytes)) ||
        pos != reply.size())
        return std::nullopt; // exactly two INTEGERs, and they fill it
    return raw;
}

} // namespace

std::optional<std::vector<std::uint8_t>> ecdsaRawFromCardReply(std::span<const std::uint8_t> reply,
                                                               std::size_t fieldBytes, const EcdsaRawCheck& verifies)
{
    if (fieldBytes == 0 || fieldBytes > kMaxFieldBytes || reply.empty() || !verifies)
        return std::nullopt;
    std::optional<std::vector<std::uint8_t>> accepted;
    std::size_t acceptedCount = 0;
    if (auto fromSequence = readSequence(reply, fieldBytes); fromSequence && verifies(*fromSequence)) {
        accepted = std::move(fromSequence);
        ++acceptedCount;
    }
    if (reply.size() == 2 * fieldBytes) {
        std::vector<std::uint8_t> asRaw(reply.begin(), reply.end());
        // The same bytes from both readings are one candidate, not two.
        if (!(accepted && *accepted == asRaw) && verifies(asRaw)) {
            accepted = std::move(asRaw);
            ++acceptedCount;
        }
    }
    if (acceptedCount != 1)
        return std::nullopt; // nothing verifies, or two readings both claim to
    return accepted;
}

} // namespace pkcs15
