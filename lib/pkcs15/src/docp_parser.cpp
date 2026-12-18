// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0
#include "docp_parser.h"

#include <ber.h>

namespace LibreSCRS::pkcs15 {
namespace {

// One BER-TLV field: tag/length parsed, value located. Short and 1-byte
// long-form lengths (0x81 LL) cover every DOCP field.
struct Tlv
{
    unsigned tag = 0;
    std::uint8_t firstByte = 0; // for constructed-tag detection (bit 0x20)
    std::span<const std::uint8_t> value;
    std::size_t next = 0; // offset just past this field
    bool ok = false;
};

Tlv readTlv(std::span<const std::uint8_t> b, std::size_t pos) noexcept
{
    Tlv t;
    if (pos >= b.size())
        return t;
    t.firstByte = b[pos];

    // The shared decode, in its non-throwing form. This file used to carry its
    // own, and the difference was not only duplication: the local one accepted
    // a long-form length byte it did not understand as a SHORT length (0x82
    // read as 130 bytes, 0x8F as 143), which is a silent misparse rather than a
    // refusal. The shared decode refuses those, and understands 0x82 properly.
    const auto tag = LibreSCRS::SmartCard::Internal::tryParseTag(b.data(), b.size(), pos);
    if (!tag.ok)
        return t;
    // Ceiling kept at the call site: every DOCP field is a short or one-byte
    // long-form length, and widening what a card path accepts is not a
    // deduplication. `next - pos` is 1 for the short form, 2 for 0x81 LL.
    const auto len = LibreSCRS::SmartCard::Internal::tryParseLength(b.data(), b.size(), tag.next);
    if (!len.ok || len.next - tag.next > 2)
        return t;
    if (len.next + len.length > b.size())
        return t;
    t.tag = tag.tag;
    t.value = b.subspan(len.next, len.length);
    t.next = len.next + len.length;
    t.ok = true;
    return t;
}

// Locate the '62' DOCP template, descending through the 70 / BF80xx wrap.
std::span<const std::uint8_t> findDocp(std::span<const std::uint8_t> b) noexcept
{
    for (std::size_t pos = 0; pos < b.size();) {
        const Tlv t = readTlv(b, pos);
        if (!t.ok)
            break;
        if (t.firstByte == 0x62)
            return t.value;
        // Descend into any constructed field (bit 0x20 of the first tag
        // byte): the 70 interindustry template and the multi-byte BF80xx
        // SDO tag both qualify; the 62 DOCP lives inside them.
        if ((t.firstByte & 0x20) != 0) {
            const auto inner = findDocp(t.value);
            if (!inner.empty())
                return inner;
        }
        pos = t.next;
    }
    return {};
}

int signedBE16(std::span<const std::uint8_t> v) noexcept
{
    return static_cast<std::int16_t>((v[0] << 8) | v[1]);
}

} // namespace

::pkcs15::CredentialCounters parseDocpCounters(std::span<const std::uint8_t> resp) noexcept
{
    ::pkcs15::CredentialCounters c;
    const auto docp = findDocp(resp);
    for (std::size_t pos = 0; pos < docp.size();) {
        const Tlv t = readTlv(docp, pos);
        if (!t.ok)
            break;
        switch (t.tag) {
        case 0x99:
            if (t.value.size() == 1)
                c.unblocksLeft = t.value[0];
            break;
        case 0x9A:
            if (t.value.size() == 1)
                c.retriesMax = t.value[0];
            break;
        case 0x9B:
            if (t.value.size() == 1)
                c.retriesLeft = t.value[0];
            break;
        case 0x9C:
            if (t.value.size() == 2)
                c.usesMax = signedBE16(t.value);
            break;
        case 0x9D:
            if (t.value.size() == 2)
                c.usesLeft = signedBE16(t.value);
            break;
        default:
            break;
        }
        pos = t.next;
    }
    return c;
}

namespace {

// The content of the one template an answer for object `orf` carries:
// 70 { BF80<orf> { <templateTag> { ... } } }, each level a single field that
// fills its parent exactly. Anything else is not that object's answer.
std::optional<std::span<const std::uint8_t>> objectTemplate(std::span<const std::uint8_t> response, std::uint8_t orf,
                                                            unsigned templateTag) noexcept
{
    auto level = response;
    for (const unsigned expected : {0x70u, 0xBF8000u | orf, templateTag}) {
        const Tlv t = readTlv(level, 0);
        if (!t.ok || t.tag != expected || t.next != level.size())
            return std::nullopt;
        level = t.value;
    }
    return level;
}

// A field the strict parsers read: taken once, at its own length, or the
// object is refused.
bool takeOnce(bool& seen, const Tlv& t, std::size_t length) noexcept
{
    if (seen || t.value.size() != length)
        return false;
    seen = true;
    return true;
}

// The same for a field whose length is its content's business (a type field,
// an access rule): taken once, at whatever length it has.
bool takeOnce(bool& seen) noexcept
{
    if (seen)
        return false;
    seen = true;
    return true;
}

// The type field: two bytes of type, then what that type puts after them.
// Allocates; running out of memory is "not read", like any other refusal.
bool readTypeField(std::span<const std::uint8_t> v, ::pkcs15::SdoObject& object) noexcept
try {
    if (v.size() < 2)
        return false;
    object.type = static_cast<std::uint16_t>((v[0] << 8) | v[1]);
    switch (object.type) {
    case ::pkcs15::kSdoTypePin: // PIN: the identifier authenticating with it grants
        if (v.size() != 3)
            return false;
        object.authId = v[2];
        return true;
    case ::pkcs15::kSdoTypeAuthState: { // authentication state: identifier it defines, operation, four-byte references
        if (v.size() < 4 || (v.size() - 4) % 4 != 0)
            return false;
        object.authId = v[2];
        object.operation = v[3];
        for (std::size_t at = 4; at < v.size(); at += 4)
            object.crts.push_back({v[at], v[at + 1], v[at + 2], v[at + 3]});
        return true;
    }
    default:
        // Any other type: only the type itself is taken. Whether it is the
        // type that was asked for is the reader's check, not this parser's.
        return true;
    }
} catch (...) {
    return false;
}

} // namespace

std::optional<::pkcs15::SdoObject> parseSdoControl(std::span<const std::uint8_t> response, std::uint8_t orf) noexcept
try {
    const auto control = objectTemplate(response, orf, 0x62);
    if (!control)
        return std::nullopt;

    ::pkcs15::SdoObject object;
    bool type = false, identifier = false, rule = false, lifeCycle = false;
    bool resets = false, triesMax = false, triesLeft = false, usesMax = false, usesLeft = false;
    for (std::size_t pos = 0; pos < control->size();) {
        const Tlv t = readTlv(*control, pos);
        if (!t.ok)
            return std::nullopt;
        bool good = true;
        switch (t.tag) {
        case 0x82:
            good = takeOnce(type) && readTypeField(t.value, object);
            break;
        case 0x83:
            good = takeOnce(identifier, t, 2) && t.value[1] == orf;
            if (good)
                object.sdoId = {t.value[0], t.value[1]};
            break;
        case 0x86:
            good = takeOnce(rule);
            if (good)
                object.acl.assign(t.value.begin(), t.value.end());
            break;
        case 0x8A:
            good = takeOnce(lifeCycle, t, 1);
            if (good)
                object.lifeCycle = t.value[0];
            break;
        case 0x99:
            good = takeOnce(resets, t, 1);
            if (good)
                object.counters.unblocksLeft = t.value[0];
            break;
        case 0x9A:
            good = takeOnce(triesMax, t, 1);
            if (good)
                object.counters.retriesMax = t.value[0];
            break;
        case 0x9B:
            good = takeOnce(triesLeft, t, 1);
            if (good)
                object.counters.retriesLeft = t.value[0];
            break;
        case 0x9C:
            good = takeOnce(usesMax, t, 2);
            if (good)
                object.counters.usesMax = signedBE16(t.value);
            break;
        case 0x9D:
            good = takeOnce(usesLeft, t, 2);
            if (good)
                object.counters.usesLeft = signedBE16(t.value);
            break;
        default:
            break;
        }
        if (!good)
            return std::nullopt;
        pos = t.next;
    }
    // Without its type and its identifier nothing says which object this is.
    if (!type || !identifier)
        return std::nullopt;
    return object;
} catch (...) {
    // The object holds vectors; an allocation that fails is "not read".
    return std::nullopt;
}

std::optional<::pkcs15::SdoObject::PinUsage> parseSdoPinUsage(std::span<const std::uint8_t> response,
                                                              std::uint8_t orf) noexcept
try {
    const auto fields = objectTemplate(response, orf, 0x7F41);
    if (!fields)
        return std::nullopt;

    ::pkcs15::SdoObject::PinUsage usage;
    bool transport = false, longest = false, shortest = false;
    for (std::size_t pos = 0; pos < fields->size();) {
        const Tlv t = readTlv(*fields, pos);
        if (!t.ok)
            return std::nullopt;
        bool good = true;
        switch (t.tag) {
        case 0x40:
            good = takeOnce(transport, t, 1);
            if (good && t.value[0] != 0x00)
                usage.transportAuthId = t.value[0];
            break;
        case 0x80:
            good = takeOnce(longest, t, 1);
            if (good)
                usage.maxLength = t.value[0];
            break;
        case 0x81:
            good = takeOnce(shortest, t, 1);
            if (good)
                usage.minLength = t.value[0];
            break;
        default:
            break;
        }
        if (!good)
            return std::nullopt;
        pos = t.next;
    }
    return usage;
} catch (...) {
    return std::nullopt;
}

} // namespace LibreSCRS::pkcs15
