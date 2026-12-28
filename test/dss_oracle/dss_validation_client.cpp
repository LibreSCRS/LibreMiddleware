// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "dss_oracle/dss_validation_client.h"
#include "dss_oracle/dss_http.h"

#include <json.hpp>

namespace {

/// The validator needs 80 to 104 s for a signature with a 30 MB CRL, whatever
/// the size of the document that carries it: one container compresses it.
constexpr int kTimeoutSeconds = 240;

} // namespace

ValidationResult DSSValidationClient::validate(std::span<const uint8_t> signedDocument, const std::string& format,
                                               const std::string& packaging, std::span<const uint8_t> originalDocument,
                                               const std::string& originalName)
{
    ValidationResult result;

    // Build JSON metadata
    nlohmann::json meta;
    meta["format"] = format;
    meta["packaging"] = packaging;

    libresign::HttpResponse response;
    try {
        response = libresign::dss_http::postMultipart(socketPath, baseUrl + "/validate", signedDocument, "document",
                                                      meta.dump(), originalDocument, kTimeoutSeconds, originalName);
    } catch (const std::exception& e) {
        result.error = std::string("HTTP request failed: ") + e.what();
        return result;
    }

    if (response.statusCode != 200) {
        result.error = "HTTP " + std::to_string(response.statusCode);
        if (!response.body.empty())
            result.error += ": " + response.body;
        else if (!response.errorMessage.empty())
            result.error += ": " + response.errorMessage;
        return result;
    }

    try {
        auto json = nlohmann::json::parse(response.body);
        auto getStr = [](const nlohmann::json& j, const char* k) -> std::string {
            if (!j.contains(k) || j[k].is_null() || !j[k].is_string())
                return {};
            return j[k].get<std::string>();
        };
        auto getBool = [](const nlohmann::json& j, const char* k) -> bool {
            if (!j.contains(k) || !j[k].is_boolean())
                return false;
            return j[k].get<bool>();
        };
        auto getInt = [](const nlohmann::json& j, const char* k) -> int {
            if (!j.contains(k) || !j[k].is_number_integer())
                return 0;
            return j[k].get<int>();
        };
        auto getStrs = [](const nlohmann::json& j, const char* k) {
            std::vector<std::string> out;
            if (j.contains(k) && j[k].is_array()) {
                for (const auto& e : j[k])
                    if (e.is_string())
                        out.push_back(e.get<std::string>());
            }
            return out;
        };
        result.valid = getBool(json, "valid");
        result.signatureCount = getInt(json, "signatureCount");

        if (json.contains("signatures") && json["signatures"].is_array()) {
            for (const auto& sig : json["signatures"]) {
                ValidationSignatureInfo info;
                info.level = getStr(sig, "level");
                info.valid = getBool(sig, "valid");
                info.indication = getStr(sig, "indication");
                info.subIndication = getStr(sig, "subIndication");

                info.errors = getStrs(sig, "errors");
                info.warnings = getStrs(sig, "warnings");
                if (sig.contains("timestamps") && sig["timestamps"].is_array()) {
                    for (const auto& ts : sig["timestamps"])
                        info.timestamps.push_back({getStr(ts, "indication"), getStr(ts, "subIndication"),
                                                   getStrs(ts, "errors"), getStrs(ts, "warnings")});
                }

                result.signatures.push_back(std::move(info));
            }
        }
    } catch (const nlohmann::json::exception& e) {
        result.error = std::string("JSON parse error: ") + e.what();
    }

    return result;
}
