// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include "trusted_list_parser.h"
#include "types.h"

#include <LibreSCRS/CancelToken.h>

#include <chrono>
#include <cstddef>
#include <functional>
#include <string>
#include <variant>

namespace libresign {

/// @brief Options controlling a single Trusted-List fetch+verify cycle.
struct FetchOptions
{
    /// @brief Optional cache directory; when empty, no cache is used.
    std::string cacheDirectory;
    /// @brief HTTP(S) timeout for the GET / conditional GET.
    std::chrono::seconds requestTimeout{30};
    /// @brief Cancellation token honoured at coarse-grained checkpoints
    ///        (between fetch and verify, between verify and parse).
    LibreSCRS::CancelToken stop;
    /// @brief Read the lists only from @c cacheDirectory: a list it does not
    ///        hold, or holds past its lifetime, fails without a download.
    bool cacheOnly = false;
};

/// @brief Result of @ref fetchAndVerifyTrustedList.
///
/// Mirrors the SOTA-2026 @c std::expected<T,E> shape (success xor error
/// string) without the C++23 standard-library dependency, since the
/// project ships against C++20. Test it with @c operator bool; on failure
/// @c error carries a human-readable diagnostic.
struct FetchResult
{
    bool ok = false;
    TrustedListInfo info;
    std::string error;

    explicit operator bool() const noexcept
    {
        return ok;
    }

    static FetchResult success(TrustedListInfo i)
    {
        FetchResult r;
        r.ok = true;
        r.info = std::move(i);
        return r;
    }
    static FetchResult failure(std::string e)
    {
        FetchResult r;
        r.ok = false;
        r.error = std::move(e);
        return r;
    }
};

/// @brief Fetch (or read locally), signature-verify, and parse a single
///        Trusted List @p entry. Self-contained: does not recurse into
///        LOTL pointers, does not mutate global engine state.
///
/// @return On success, a @ref FetchResult holding the parsed @ref
///         TrustedListInfo. On failure, @ref FetchResult::error carries a
///         human-readable diagnostic.
///
/// @par Verification cert resolution
///  - If @p entry.signingCertPath is non-empty, that file (DER or PEM)
///    is the verification anchor.
///  - Otherwise the pinned-cert table (@ref pinned_certs::pinnedCertsForUrl)
///    is consulted, each of its certificates in order.
///  - Otherwise every certificate in @p entry.signingCertsDer (named by the
///    LOTL that pointed here) is tried in order; the first that verifies
///    the signature wins.
///  - If no candidate is available, the call fails with a descriptive
///    error message rather than silently accepting.
///
/// @par file:// branch
/// When @p entry.localFileOnly is set and @p entry.url begins with
/// @c "file://", the body is read directly from disk via @c std::ifstream
/// and the cache is bypassed. Defense-in-depth: HttpClient itself
/// continues to reject the @c file:// scheme via @c CURLOPT_PROTOCOLS_STR.
[[nodiscard]] FetchResult fetchAndVerifyTrustedList(const TrustedListEntry& entry, FetchOptions opts);

/// @brief The one way a configured source becomes verified lists: fetch and
///        verify @p root and, when it is a List of Trusted Lists, every list
///        it points to (at most @ref kMaxTslPointers, each URL checked with
///        @ref TrustedListParser::isSafeTslUrl), each verified with the
///        certificates its pointer names.
///
/// @p onList receives every list that verified, the root first. @p onFailure
/// receives every pointed-to list that did not, with the reason; the root's
/// own failure is the return value.
[[nodiscard]] FetchResult
fetchTrustedListTree(const TrustedListEntry& root, const FetchOptions& opts,
                     const std::function<void(const std::string& url, const TrustedListInfo& info)>& onList,
                     const std::function<void(const std::string& url, const std::string& error)>& onFailure);

/// @brief The most lists followed from one List of Trusted Lists.
inline constexpr std::size_t kMaxTslPointers = 64;

} // namespace libresign
