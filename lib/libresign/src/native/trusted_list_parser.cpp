// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "native/trusted_list_parser.h"
#include "http_client.h"
#include "native_utils.h"

#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xpath.h>
#include <libxml/xpathInternals.h>

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include "xml_raii.h"

namespace libresign {

namespace {

using ::libresign::XmlDocPtr;
using ::libresign::XPathCtxPtr;
using ::libresign::XPathObjPtr;
using native_utils::base64Decode;

const auto* TSL_NS_X = BAD_CAST "http://uri.etsi.org/02231/v2#";
const auto* TSL_PREFIX = BAD_CAST "tsl";

// Every query starts at the document element. The list's signature covers
// the document, and a ds:Signature may legally carry ds:Object content the
// verifier never compares with anything: a descendant-axis query ("//tsl:...")
// would read a provider or a pointer planted there as if the list named it.
#define TSL_ROOT_XPATH "/tsl:TrustServiceStatusList"
#define TSL_SCHEME_XPATH TSL_ROOT_XPATH "/tsl:SchemeInformation"

// Extract text content from an XPath result (first match)
std::string xpathText(xmlXPathContextPtr ctx, const char* expr)
{
    XPathObjPtr obj(xmlXPathEvalExpression(reinterpret_cast<const xmlChar*>(expr), ctx));
    if (!obj || !obj->nodesetval || obj->nodesetval->nodeNr == 0) {
        return {};
    }

    // Use the centralised NUL-rejecting extractor — see
    // native_utils::xmlContentToString for the rationale.
    return native_utils::xmlContentToString(obj->nodesetval->nodeTab[0]);
}

// Extract text content from an XPath relative to a context node
std::string xpathTextRelative(xmlXPathContextPtr ctx, xmlNodePtr contextNode, const char* expr)
{
    xmlNodePtr oldNode = ctx->node;
    ctx->node = contextNode;

    XPathObjPtr obj(xmlXPathEvalExpression(reinterpret_cast<const xmlChar*>(expr), ctx));

    ctx->node = oldNode;

    if (!obj || !obj->nodesetval || obj->nodesetval->nodeNr == 0) {
        return {};
    }

    return native_utils::xmlContentToString(obj->nodesetval->nodeTab[0]);
}

// Get all nodes matching an XPath relative to a context node
XPathObjPtr xpathNodesRelative(xmlXPathContextPtr ctx, xmlNodePtr contextNode, const char* expr)
{
    xmlNodePtr oldNode = ctx->node;
    ctx->node = contextNode;

    XPathObjPtr obj(xmlXPathEvalExpression(reinterpret_cast<const xmlChar*>(expr), ctx));

    ctx->node = oldNode;
    return obj;
}

TrustedListInfo parseDoc(xmlDocPtr doc)
{
    TrustedListInfo info;

    if (!doc) {
        return info;
    }

    XPathCtxPtr ctx(xmlXPathNewContext(doc));
    if (!ctx) {
        return info;
    }

    // Register the TSL namespace
    if (xmlXPathRegisterNs(ctx.get(), TSL_PREFIX, TSL_NS_X) != 0) {
        return info;
    }

    // Extract scheme information
    info.schemeTerritory = xpathText(ctx.get(), TSL_SCHEME_XPATH "/tsl:SchemeTerritory");
    info.schemeName = xpathText(ctx.get(), TSL_SCHEME_XPATH "/tsl:SchemeName/tsl:Name");
    info.issueDate = xpathText(ctx.get(), TSL_SCHEME_XPATH "/tsl:ListIssueDateTime");
    info.nextUpdate = xpathText(ctx.get(), TSL_SCHEME_XPATH "/tsl:NextUpdate/tsl:dateTime");

    // Extract pointers to other TSLs (LOTL), including per-pointer signing certs
    {
        XPathObjPtr pointerObj(xmlXPathEvalExpression(
            reinterpret_cast<const xmlChar*>(TSL_SCHEME_XPATH "/tsl:PointersToOtherTSL/tsl:OtherTSLPointer"),
            ctx.get()));

        if (pointerObj && pointerObj->nodesetval) {
            for (int i = 0; i < pointerObj->nodesetval->nodeNr; ++i) {
                xmlNodePtr pointerNode = pointerObj->nodesetval->nodeTab[i];

                std::string url = xpathTextRelative(ctx.get(), pointerNode, "tsl:TSLLocation");
                if (url.empty())
                    continue;

                TslPointer pointer;
                pointer.url = std::move(url);

                // ETSI TS 119 612: the pointer's identities sit in a
                // ServiceDigitalIdentities wrapper, one per signing key.
                XPathObjPtr certs = xpathNodesRelative(ctx.get(), pointerNode,
                                                       "tsl:ServiceDigitalIdentities/tsl:ServiceDigitalIdentity/"
                                                       "tsl:DigitalId/tsl:X509Certificate");
                if (certs && certs->nodesetval) {
                    for (int c = 0; c < certs->nodesetval->nodeNr; ++c) {
                        auto der = base64Decode(native_utils::xmlContentToString(certs->nodesetval->nodeTab[c]));
                        if (!der.empty())
                            pointer.signingCertsDer.push_back(std::move(der));
                    }
                }

                info.pointersToOtherTSL.push_back(std::move(pointer));
            }
        }
    }

    // Extract trust service providers
    XPathObjPtr providerObj(xmlXPathEvalExpression(
        reinterpret_cast<const xmlChar*>(TSL_ROOT_XPATH "/tsl:TrustServiceProviderList/tsl:TrustServiceProvider"),
        ctx.get()));

    if (!providerObj || !providerObj->nodesetval) {
        return info;
    }

    for (int p = 0; p < providerObj->nodesetval->nodeNr; ++p) {
        xmlNodePtr providerNode = providerObj->nodesetval->nodeTab[p];

        std::string providerName =
            xpathTextRelative(ctx.get(), providerNode, "tsl:TSPInformation/tsl:TSPName/tsl:Name");

        // Get all services for this provider
        XPathObjPtr serviceObj = xpathNodesRelative(ctx.get(), providerNode, "tsl:TSPServices/tsl:TSPService");

        if (!serviceObj || !serviceObj->nodesetval) {
            continue;
        }

        for (int s = 0; s < serviceObj->nodesetval->nodeNr; ++s) {
            xmlNodePtr serviceNode = serviceObj->nodesetval->nodeTab[s];

            TrustedServiceEntry entry;
            entry.providerName = providerName;

            entry.serviceName =
                xpathTextRelative(ctx.get(), serviceNode, "tsl:ServiceInformation/tsl:ServiceName/tsl:Name");

            entry.serviceType =
                xpathTextRelative(ctx.get(), serviceNode, "tsl:ServiceInformation/tsl:ServiceTypeIdentifier");

            entry.status = xpathTextRelative(ctx.get(), serviceNode, "tsl:ServiceInformation/tsl:ServiceStatus");

            std::string certB64 = xpathTextRelative(
                ctx.get(), serviceNode,
                "tsl:ServiceInformation/tsl:ServiceDigitalIdentity/tsl:DigitalId/tsl:X509Certificate");

            if (!certB64.empty()) {
                entry.certDer = base64Decode(certB64);
            }

            info.services.push_back(std::move(entry));
        }
    }

    return info;
}

} // anonymous namespace

TrustedListInfo TrustedListParser::parse(const std::vector<uint8_t>& xmlData)
{
    native_utils::ensureXmlInitialized();
    if (xmlData.empty()) {
        return {};
    }

    // XXE / billion-laughs / external DTD protection: disable network access
    // and external entity resolution. We only need to walk the document, not
    // expand entities.
    // XML_PARSE_NONET: forbid network access (no external DTDs over network)
    // XML_PARSE_NOCDATA: merge CDATA into text nodes
    // We deliberately do NOT set XML_PARSE_NOENT or XML_PARSE_DTDLOAD —
    // entities are kept as references (not expanded) and external DTDs are
    // not loaded, which mitigates XXE and billion-laughs attacks.
    constexpr int kSafeXmlOptions = XML_PARSE_NONET | XML_PARSE_NOCDATA;
    if (xmlData.size() > static_cast<size_t>(INT_MAX)) {
        return {};
    }
    XmlDocPtr doc(xmlReadMemory(reinterpret_cast<const char*>(xmlData.data()), static_cast<int>(xmlData.size()),
                                nullptr, nullptr, kSafeXmlOptions));
    return parseDoc(doc.get());
}

TrustedListParser::FetchResult TrustedListParser::fetchRawConditional(const std::string& url, const std::string& etag,
                                                                      const std::string& lastModified,
                                                                      int timeoutSeconds)
{
    HttpClient client;
    FetchResult result;

    std::vector<std::string> headers;
    if (!etag.empty())
        headers.push_back("If-None-Match: " + etag);
    if (!lastModified.empty())
        headers.push_back("If-Modified-Since: " + lastModified);

    auto response =
        headers.empty() ? client.get(url, timeoutSeconds) : client.getWithHeaders(url, headers, timeoutSeconds);

    if (response.statusCode == 304) {
        result.notModified = true;
        return result;
    }

    if (response.statusCode != 200 || response.body.empty())
        return result;

    result.data = std::vector<uint8_t>(response.body.begin(), response.body.end());

    // Extract response headers for caching
    if (auto it = response.headers.find("etag"); it != response.headers.end())
        result.etag = it->second;
    if (auto it = response.headers.find("last-modified"); it != response.headers.end())
        result.lastModified = it->second;

    return result;
}

namespace {

char asciiLower(char c) noexcept
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

bool isDigit(char c) noexcept
{
    return c >= '0' && c <= '9';
}

bool isHostNameCharacter(char c) noexcept
{
    const char lower = asciiLower(c);
    return (lower >= 'a' && lower <= 'z') || isDigit(c) || c == '.' || c == '-' || c == '_';
}

/// Whether the last label of @p host, lower case, is a decimal or a hexadecimal
/// number. A dot that ends the name is not a label of its own.
bool endsInANumber(std::string_view host) noexcept
{
    if (host.ends_with('.'))
        host.remove_suffix(1);
    const std::string_view last = host.substr(host.rfind('.') + 1);
    if (last.starts_with("0x"))
        return std::ranges::all_of(last.substr(2), [](char c) { return isDigit(c) || (c >= 'a' && c <= 'f'); });
    return !last.empty() && std::ranges::all_of(last, isDigit);
}

/// Whether a number in @p dotted starts with a needless zero. inet_aton reads
/// such a number as octal; whether inet_pton refuses it depends on the system.
bool hasZeroPaddedNumber(std::string_view dotted) noexcept
{
    for (;;) {
        const std::size_t dot = dotted.find('.');
        const std::string_view number = dotted.substr(0, dot);
        if (number.size() > 1 && number.front() == '0')
            return true;
        if (dot == std::string_view::npos)
            return false;
        dotted.remove_prefix(dot + 1);
    }
}

/// Whether the IPv4 address @p a is in none of these ranges: this network,
/// private, shared by a provider's customers, loopback, link-local,
/// benchmarking, multicast and reserved.
bool isPublicIpv4(std::span<const std::uint8_t, 4> a) noexcept
{
    return a[0] != 0 && a[0] != 10 && a[0] != 127 && !(a[0] == 100 && (a[1] & 0xC0) == 64) &&
           !(a[0] == 169 && a[1] == 254) && !(a[0] == 172 && (a[1] & 0xF0) == 16) && !(a[0] == 192 && a[1] == 168) &&
           !(a[0] == 198 && (a[1] & 0xFE) == 18) && a[0] < 224;
}

/// The same for @p host as text. Anything but four decimal numbers is refused.
bool isPublicIpv4(const std::string& host) noexcept
{
    std::array<std::uint8_t, 4> a{};
    return !hasZeroPaddedNumber(host) && inet_pton(AF_INET, host.c_str(), a.data()) == 1 && isPublicIpv4(a);
}

/// Whether @p host is an IPv6 address outside the loopback, link-local,
/// site-local, unique-local, multicast and local translation ranges, and
/// carries no IPv4 address that @ref isPublicIpv4 refuses.
bool isPublicIpv6(const std::string& host) noexcept
{
    std::array<std::uint8_t, 16> a{};
    if (inet_pton(AF_INET6, host.c_str(), a.data()) != 1)
        return false;
    // Only an IPv4 address at the end is written with dots.
    if (host.contains('.') && hasZeroPaddedNumber(std::string_view(host).substr(host.rfind(':') + 1)))
        return false;
    if ((a[0] == 0xFE && a[1] >= 0x80) || (a[0] & 0xFE) == 0xFC || a[0] == 0xFF)
        return false;

    const std::span<const std::uint8_t, 16> all(a);
    constexpr std::array<std::uint8_t, 12> kCompatible{};
    constexpr std::array<std::uint8_t, 12> kMapped{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    constexpr std::array<std::uint8_t, 12> kTranslated{0x00, 0x64, 0xFF, 0x9B};
    const auto prefix = all.first<12>();
    // "::" and "::1" are in the first of these, as 0.0.0.0 and 0.0.0.1.
    if (std::ranges::equal(prefix, kCompatible) || std::ranges::equal(prefix, kMapped) ||
        std::ranges::equal(prefix, kTranslated))
        return isPublicIpv4(all.last<4>());
    constexpr std::array<std::uint8_t, 6> kLocallyTranslated{0x00, 0x64, 0xFF, 0x9B, 0x00, 0x01};
    if (std::ranges::equal(all.first<6>(), kLocallyTranslated))
        return false;
    if (a[0] == 0x20 && a[1] == 0x02) // 6to4
        return isPublicIpv4(all.subspan<2, 4>());
    return true;
}

} // namespace

// LOTL pointers come from signed XML but are still attacker-controllable if
// the signer is compromised or trust is misconfigured — treat them as
// untrusted input. Reject non-https, private/loopback IPs, and cap the
// pointer count (EU LOTL typically lists ~30 member states; 64 is plenty).
bool TrustedListParser::isSafeTslUrl(const std::string& urlStr)
{
    // Trusted-List pointers are https-only.
    return isSafeFetchUrl(urlStr, /*allowPlainHttp=*/false);
}

bool TrustedListParser::isSafeFetchUrl(const std::string& urlStr, bool allowPlainHttp)
{
    constexpr std::string_view kHttpsPrefix = "https://";
    constexpr std::string_view kHttpPrefix = "http://";
    constexpr size_t kMaxHostLength = 253; // per RFC 1035 + safety margin
    if (urlStr.size() > 2048)              // sanity cap on full URL length
        return false;

    // Scheme gate. Trusted Lists are https-only; CRL/OCSP fetches additionally
    // accept plain http because RFC 5280 CRL CDPs and OCSP/AIA endpoints are
    // routinely published over http (the CRL/OCSP payload itself is signature-
    // verified by the caller, so transport confidentiality is not required —
    // only the SSRF host gate below matters).
    size_t hostStart = 0;
    if (urlStr.compare(0, kHttpsPrefix.size(), kHttpsPrefix) == 0)
        hostStart = kHttpsPrefix.size();
    else if (allowPlainHttp && urlStr.compare(0, kHttpPrefix.size(), kHttpPrefix) == 0)
        hostStart = kHttpPrefix.size();
    else
        return false;
    if (urlStr.size() < hostStart + 1)
        return false;

    const std::string_view afterScheme = std::string_view(urlStr).substr(hostStart);
    const std::size_t authorityEnd = std::min(afterScheme.find_first_of("/?#"), afterScheme.size());
    const std::string_view authority = afterScheme.substr(0, authorityEnd);

    if (authority.starts_with('[')) {
        const std::size_t close = authority.find(']');
        if (close == std::string_view::npos)
            return false;
        const std::string_view rest = authority.substr(close + 1);
        return (rest.empty() || rest.starts_with(':')) && isPublicIpv6(std::string(authority.substr(1, close - 1)));
    }

    std::string host(authority.substr(0, authority.find(':')));
    if (host.empty() || host.size() > kMaxHostLength)
        return false;
    // Only what a host name or a dotted address is written with. This refuses
    // user information ("@"), percent-encoding and a backslash, each of which
    // makes the fetch go to another host than the one that reads here.
    if (authority.find('@') != std::string_view::npos || !std::ranges::all_of(host, isHostNameCharacter))
        return false;
    std::ranges::transform(host, host.begin(), asciiLower);

    // A name whose last label is a number is an address to the fetch, in any of
    // the forms inet_aton takes; only the four decimal numbers are accepted.
    if (endsInANumber(host))
        return isPublicIpv4(host);
    if (host.ends_with('.'))
        host.pop_back();
    // Names that resolve to an internal address are not caught here.
    return host != "localhost" && !host.ends_with(".localhost");
}

} // namespace libresign
