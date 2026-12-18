// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#include "output_formatter.h"

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <pcsc_connection.h>

#include <cstddef>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

namespace card_mapper {

// What the pkcs15 plugin reads from the card about its PINs and keys: that
// plugin's answer, the one an application gets when it serves the card. The
// directory files say what was written at personalisation; only this says
// what the card holds now.
struct CardState
{
    bool read = false;
    std::string whyNotRead; // set when read is false
    std::vector<LibreSCRS::Plugin::PinStatusEntry> pins;
    std::vector<LibreSCRS::Plugin::KeyData> keys;
    std::string trace; // every command of the state phase; empty unless a trace was asked for
};

// Lists the PINs and keys of the card in @p session through @p plugin.
// Presents no secret.
CardState readCardState(LibreSCRS::SmartCard::CardSession& session, const LibreSCRS::Plugin::CardPlugin& plugin);

// Where the commands of a traced session go on to. Empty: the card.
using Transmit = LibreSCRS::SmartCard::Internal::PCSCConnection::TransmitFilter;

// The same through the pkcs15 plugin of @p registry, and no other: only that
// plugin is asked whether it serves the card, so nothing another plugin's
// probe would send reaches it. With @p trace every command of the phase is
// kept in the result. @p next is for a scripted connection, whose commands
// are answered by its responder.
CardState readCardState(LibreSCRS::SmartCard::CardSession& session,
                        const LibreSCRS::Plugin::CardPluginService& registry, bool trace = false, Transmit next = {});

// Opens a session on @p readerName, reads the state as above from the
// plugins in @p pluginDir and closes the session again, so that the reader
// is free for the raw connection of the file walk. Anything that keeps the
// state from being read is reported in the result, never thrown.
CardState readCardState(const std::string& readerName, const std::filesystem::path& pluginDir, bool trace);

// The table "PIN and key state from the card": one row per PIN and per key
// the plugin published, as the plugin names them. It stands apart from the
// directory rows and is not matched against them: the directory files say
// what was written at personalisation, this says what the card holds now.
// A list the plugin returned empty is a row saying it was not read; a state
// that was not read at all has no table.
std::vector<DataFile> stateTable(const CardState& state);

// Puts what was read where a reader finds it: the overview line and the
// state table go into the document of every application of @p applets whose
// PKCS#15 directory was mapped (@p mapped, their indices), since each
// document is a file of its own; when none was mapped and the state was
// read, into the first application's. Only a document that carries the table
// points at it. Returns whether any document carries the table.
bool showState(std::vector<AppletInfo>& applets, std::span<const std::size_t> mapped, const CardState& state);

// One key, e.g. "EC 384-bit, curve secp384r1; PIN 0x92 (DF 0DF5); activation
// pending, the holder can activate it". Type, size and curve come from the
// public key the plugin read.
std::string describeKey(const LibreSCRS::Plugin::KeyData& key);

// The counters and offers of one PIN. A counter the card did not give is
// printed as "-", never as a number.
std::string describePinCounters(const LibreSCRS::Plugin::PinStatusEntry& pin);

// Whether the state was read, and if not, why, in one line.
std::string describeStateSource(const CardState& state);

// The trace section of a document: the state phase's commands, then the file
// walk's, each under its own heading. Empty when both are.
std::string joinTraces(const std::string& statePhase, const std::string& fileWalk);

} // namespace card_mapper
