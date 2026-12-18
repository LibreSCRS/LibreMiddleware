// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include "card_state.h"

#include "apdu_logger.h"

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS_internal/Hex.h>
#include <LibreSCRS_internal/Plugin/CardReadDiagnostics.h>
#include <apdu.h>
#include <session_access.h>

#include <exception>
#include <expected>
#include <format>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>

namespace card_mapper {

namespace {

using LibreSCRS::Plugin::KeyData;
using LibreSCRS::Plugin::KeyProtection;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::SmartCard::CardSession;

constexpr std::string_view kStatePlugin = "pkcs15";

// One wording with the hardware tests for a failed open, a PIN's state and
// a number the card did not give.
using LibreSCRS::Internal::Plugin::openSession;
using LibreSCRS::Internal::Plugin::text;

CardState notRead(std::string why)
{
    CardState state;
    state.whyNotRead = std::move(why);
    return state;
}

std::string pinName(const PinId& id)
{
    auto name = std::format("0x{:02X}", id.reference);
    if (id.scope == PinScope::Application) {
        name += " (application)";
    } else if (id.scope == PinScope::Df) {
        name += " (DF " + LibreSCRS::Internal::hexEncode(id.dfPath) + ")";
    }
    return name;
}

std::string_view yesNo(bool value)
{
    return value ? "yes" : "no";
}

std::string describeAlgorithm(const LibreSCRS::Certificate::PublicKeyInfo& info)
{
    using LibreSCRS::Certificate::PublicKeyAlgorithm;
    std::string family;
    switch (info.algorithm) {
    case PublicKeyAlgorithm::RSA:
        family = "RSA";
        break;
    case PublicKeyAlgorithm::ECDSA:
        family = "EC";
        break;
    case PublicKeyAlgorithm::EdDSA:
        family = "EdDSA";
        break;
    case PublicKeyAlgorithm::Other:
        family = "unknown algorithm";
        break;
    }
    // Zero is the public type's "unknown", not a size.
    auto out = info.bitLength > 0 ? std::format("{} {}-bit", family, info.bitLength) : family + ", size unknown";
    if (!info.curveOid.empty())
        out += ", curve " + info.curveOid;
    return out;
}

} // namespace

CardState readCardState(CardSession& session, const LibreSCRS::Plugin::CardPlugin& plugin)
{
    CardState state;
    state.pins = plugin.getPINList(session);
    state.keys = plugin.readKeys(session);
    // The plugin answers a read that failed under it with an empty list, so
    // two empty lists are a failed read, not a card that holds nothing: a
    // PKCS#15 card the plugin serves has a PIN or a key.
    if (state.pins.empty() && state.keys.empty())
        return notRead("the pkcs15 plugin returned no PIN and no key");
    state.read = true;
    return state;
}

CardState readCardState(CardSession& session, const LibreSCRS::Plugin::CardPluginService& registry, bool trace,
                        Transmit next)
{
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(session);
    ApduLogger logger;
    if (trace) {
        conn.setTransmitFilter(
            [&logger, &conn, next](const LibreSCRS::SmartCard::Internal::APDUCommand& cmd)
                -> std::expected<LibreSCRS::SmartCard::Internal::APDUResponse, LibreSCRS::SmartCard::TransportError> {
                auto resp = next ? next(cmd) : conn.transmitRaw(cmd);
                if (resp)
                    logger.log(cmd, *resp);
                return resp;
            });
    }

    auto state = [&]() -> CardState {
        // The plugin by name, not by asking every plugin whether the card is
        // its own: another plugin's probe sends commands of its own, and can
        // leave the card somewhere the file walk does not expect.
        std::shared_ptr<LibreSCRS::Plugin::CardPlugin> plugin;
        for (const auto& candidate : registry.plugins()) {
            if (candidate->pluginId() == kStatePlugin)
                plugin = candidate;
        }
        if (!plugin)
            // This text goes into the generated document: no local path in it.
            return notRead("no pkcs15 plugin in the build tree's plugin directory");
        if (!plugin->canHandle(session.atr()) && !plugin->canHandleConnection(session.atr(), session))
            return notRead("the pkcs15 plugin does not serve this card");
        // This tool holds no secret to give, so a card that wants one
        // before it can be read stays unread.
        if (plugin->preReadAuth(session) != LibreSCRS::Auth::PreReadAuthMethod::None)
            return notRead("the card asks for a secret before it can be read");
        return readCardState(session, *plugin);
    }();

    if (trace) {
        // The logger ends with this call; the connection goes back to how it was.
        if (next)
            conn.setTransmitFilter(next);
        else
            conn.clearTransmitFilter();
        state.trace = logger.formatTrace();
    }
    return state;
}

CardState readCardState(const std::string& readerName, const std::filesystem::path& pluginDir, bool trace)
{
    try {
        // Declared first: the registry outlives its plugin and the session
        // the plugin worked on.
        const LibreSCRS::Plugin::CardPluginService registry{pluginDir};
        if (registry.size() == 0)
            // This text goes into the generated document: no local path in it.
            return notRead("no plugins found in the build tree's plugin directory");

        auto opened = openSession(readerName);
        if (!opened)
            return notRead(std::string{text(opened.error().kind)});
        CardSession session{std::move(*opened)};
        return readCardState(session, registry, trace);
    } catch (const std::exception& e) {
        return notRead(e.what());
    }
}

std::vector<DataFile> stateTable(const CardState& state)
{
    if (!state.read)
        return {};

    // No row carries a tag: a PIN reference is not a data element's tag.
    const auto row = [](std::string fieldKey, std::string name, std::string type, std::string example) {
        TagInfo tag;
        tag.tagless = true;
        tag.fieldKey = std::move(fieldKey);
        tag.name = std::move(name);
        tag.type = std::move(type);
        tag.example = std::move(example);
        return tag;
    };

    DataFile table;
    table.name = "PIN and key state from the card";
    // The plugin answers a list it could not read with an empty one, so an
    // empty list is not a card without PINs, or without keys.
    if (state.pins.empty())
        table.tags.push_back(row("pin", "-", "state: not read", "the pkcs15 plugin returned no PIN"));
    for (const auto& pin : state.pins) {
        table.tags.push_back(row("pin", pin.label, std::format("state: {}", text(pin.state)),
                                 std::format("ref={}, {}", pinName(pin.id), describePinCounters(pin))));
    }
    if (state.keys.empty())
        table.tags.push_back(row("key", "-", "state: not read", "the pkcs15 plugin returned no key"));
    for (const auto& key : state.keys) {
        table.tags.push_back(
            row("key", key.label, "private key",
                std::format("id={}, {}", LibreSCRS::Internal::hexEncode(key.cardId), describeKey(key))));
    }
    return {table};
}

bool showState(std::vector<AppletInfo>& applets, std::span<const std::size_t> mapped, const CardState& state)
{
    const auto tables = stateTable(state);
    auto line = describeStateSource(state);
    if (!tables.empty())
        line += "; see \"PIN and key state from the card\" below";

    std::vector<std::size_t> into(mapped.begin(), mapped.end());
    // Read, and no directory mapped to show it with: it is still the card's.
    if (into.empty() && !tables.empty() && !applets.empty())
        into.push_back(0);
    for (const auto at : into) {
        applets[at].cardState = line;
        applets[at].dataFiles.insert(applets[at].dataFiles.end(), tables.begin(), tables.end());
    }
    return !tables.empty() && !into.empty();
}

std::string describeKey(const KeyData& key)
{
    auto out = describeAlgorithm(key.keyInfo);
    switch (key.protection) {
    case KeyProtection::Pin:
        out += key.pin ? "; PIN " + pinName(*key.pin) : std::string{"; PIN"};
        break;
    case KeyProtection::None:
        out += "; no PIN";
        break;
    case KeyProtection::Unknown:
        out += "; protection unknown";
        break;
    }
    if (key.activationPending) {
        out += "; activation pending";
        out += key.activatable ? ", the holder can activate it" : ", not activatable here";
    } else {
        out += "; no activation pending";
    }
    return out;
}

std::string describePinCounters(const PinStatusEntry& pin)
{
    auto out = std::format("retries {}/{}", text(pin.retriesLeft), text(pin.retriesMax));
    if (pin.usesLeft || pin.usesMax)
        out += std::format(", uses {}/{}", text(pin.usesLeft), text(pin.usesMax));
    if (pin.unblocksLeft)
        out += std::format(", unblocks left {}", *pin.unblocksLeft);
    if (pin.unblockedBy)
        out += ", unblocked by " + pinName(*pin.unblockedBy);
    out += std::format(", change offered: {}, unblock offered: {}, activation offered: {}", yesNo(pin.canChange),
                       yesNo(pin.unblockable), yesNo(pin.activatable));
    return out;
}

std::string describeStateSource(const CardState& state)
{
    if (state.read)
        return "read from the card through the pkcs15 plugin, without presenting a secret";
    return "not read (" + (state.whyNotRead.empty() ? std::string{"no state phase ran"} : state.whyNotRead) +
           "); the map shows directory records only";
}

std::string joinTraces(const std::string& statePhase, const std::string& fileWalk)
{
    std::string out;
    if (!statePhase.empty())
        out += "-- state phase: the pkcs15 plugin over a card session --\n" + statePhase;
    if (!fileWalk.empty())
        out += "-- file walk: raw connection --\n" + fileWalk;
    return out;
}

} // namespace card_mapper
