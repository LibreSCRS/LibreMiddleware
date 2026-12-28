// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif
#pragma once

#include <LibreSCRS/Signing/Enums.h> // LibreSCRS::Signing::SignatureFormat

#include <native/pdf_parser.h>

#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace LibreSCRS::Signing::detail {

// Why @p doc cannot be signed in @p format, as a dev-facing diagnostic, so that
// sign() fails with InvalidDocument before the card is opened and the PIN asked
// for; std::nullopt when nothing speaks against it. The engine refuses a PDF by
// the same function, so the two cannot disagree.
[[nodiscard]] inline std::optional<std::string> documentPrecheck(SignatureFormat format,
                                                                 std::span<const std::uint8_t> doc)
{
    // Only PAdES asks anything of the document. Every other format signs any
    // bytes (ASiC-E packs them into a new ZIP; CAdES, XAdES and JAdES sign over
    // them), so a check there would refuse valid input. An empty document is
    // left to the entry guards.
    return format == SignatureFormat::Pades ? libresign::pdfRefusal(doc) : std::nullopt;
}

} // namespace LibreSCRS::Signing::detail
