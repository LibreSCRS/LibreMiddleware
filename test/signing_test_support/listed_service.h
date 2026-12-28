// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#include "mock_trusted_list_server.h"
#include "native/native_signing_service.h"
#include "signing_test_support.h"
#include "test_authority.h"

#include <LibreSCRS/Logging.h>

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <unistd.h>

namespace libresign::test {

/// One form of document the engine writes.
struct Shape
{
    const char* name;
    SignatureFormat format;
    SignaturePackaging packaging;
    const char* oracleFormat;
    const char* levelPrefix; // of the level the validator reports
};

inline constexpr Shape kPades{"Pades", SignatureFormat::Pades, SignaturePackaging::Enveloped, "PAdES", "PAdES"};
inline constexpr Shape kCadesDetached{"CadesDetached", SignatureFormat::Cades, SignaturePackaging::Detached, "CAdES",
                                      "CAdES"};
inline constexpr Shape kXadesDetached{"XadesDetached", SignatureFormat::Xades, SignaturePackaging::Detached, "XAdES",
                                      "XAdES"};
inline constexpr Shape kXadesEnveloped{"XadesEnveloped", SignatureFormat::Xades, SignaturePackaging::Enveloped, "XAdES",
                                       "XAdES"};
inline constexpr Shape kJadesDetached{"JadesDetached", SignatureFormat::Jades, SignaturePackaging::Detached, "JAdES",
                                      "JAdES"};
inline constexpr Shape kJadesEnveloped{"JadesEnveloped", SignatureFormat::Jades, SignaturePackaging::Enveloped, "JAdES",
                                       "JAdES"};
/// The signature inside the container is a CAdES one.
inline constexpr Shape kAsicE{"AsicE", SignatureFormat::AsicE, SignaturePackaging::Detached, "ASiC_E", "CAdES"};

inline constexpr Shape kShapes[] = {kPades,         kCadesDetached,  kXadesDetached, kXadesEnveloped,
                                    kJadesDetached, kJadesEnveloped, kAsicE};

inline std::string shapeName(const ::testing::TestParamInfo<Shape>& info)
{
    return info.param.name;
}

inline std::vector<std::uint8_t> documentFor(const Shape& shape)
{
    std::string text = "The contract, in plain text.\n";
    if (shape.format == SignatureFormat::Pades)
        text = buildTestPdf();
    else if (shape.format == SignatureFormat::Xades && shape.packaging == SignaturePackaging::Enveloped)
        text = buildTestXml();
    return {text.begin(), text.end()};
}

inline const char* fileNameFor(const Shape& shape)
{
    if (shape.format == SignatureFormat::Pades)
        return "contract.pdf";
    return shape.format == SignatureFormat::Xades && shape.packaging == SignaturePackaging::Enveloped ? "contract.xml"
                                                                                                      : "contract.txt";
}

/// The service as a host configures it: one list names the certification
/// authority, another the time-stamping one.
class ListedService
{
public:
    ListedService() : cache(std::filesystem::temp_directory_path() / ("librescrs-listed-" + std::to_string(::getpid())))
    {
        std::filesystem::remove_all(cache);
        TrustConfig config;
        for (const auto* list : {&authorities, &timestamping}) {
            TrustedListEntry entry;
            entry.url = list->url();
            entry.isLotl = false;
            entry.eager = true;
            entry.signingCertPath = fixture("test-tl-signing-cert.pem");
            config.trustedLists.push_back(entry);
        }
        config.cacheDirectory = cache.string();
        loaded = service.configure(config);
    }

    ~ListedService()
    {
        std::error_code ec;
        std::filesystem::remove_all(cache, ec);
    }

    SigningResult sign(const Shape& shape, SignatureLevel level, TestAuthority& authority)
    {
        return sign(shape, level, authority, documentFor(shape));
    }

    /// Sign @p document, which may carry signatures already.
    SigningResult sign(const Shape& shape, SignatureLevel level, TestAuthority& authority,
                       std::vector<std::uint8_t> document)
    {
        SigningRequest request;
        request.document = std::move(document);
        request.fileName = fileNameFor(shape);
        request.format = shape.format;
        request.packaging = shape.packaging;
        request.level = level;
        request.tsa.url = authority.tsaUrl();
        return service.sign(request, authority.key());
    }

    bool loaded = false;

private:
    static std::string fixture(const char* name)
    {
        return std::string(CMAKE_SOURCE_DIR) + "/test/fixtures/trust/" + name;
    }

    std::filesystem::path cache;
    MockTrustedListServer authorities{fixture("synthetic-tl.xml")};
    MockTrustedListServer timestamping{fixture("tsa-tl.xml")};
    NativeSigningService service;
};

/// What the library logs as a warning while this lives.
class CapturedWarnings
{
public:
    CapturedWarnings()
    {
        LibreSCRS::log::init([this](LibreSCRS::log::Level level, std::string_view line) {
            const std::lock_guard lock(mutex);
            if (level == LibreSCRS::log::Level::Warn)
                lines.emplace_back(line);
        });
    }

    ~CapturedWarnings()
    {
        LibreSCRS::log::resetForTest();
    }

    CapturedWarnings(const CapturedWarnings&) = delete;
    CapturedWarnings& operator=(const CapturedWarnings&) = delete;

    [[nodiscard]] std::vector<std::string> all() const
    {
        const std::lock_guard lock(mutex);
        return lines;
    }

private:
    mutable std::mutex mutex;
    std::vector<std::string> lines;
};

} // namespace libresign::test
