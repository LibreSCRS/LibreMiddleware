// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// What the tests of a card whose state is read from its own objects share:
// the pkcs15 plugin as a host loads it, a rig over the scripted card that
// models the access rules, the measured card with keys that can be named,
// and the lookups into what the plugin publishes. One definition of each,
// for the tests of what the plugin reads and of what it sends.
//
// The including test defines PLUGIN_DIR.

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Secure/String.h>

#include "../fixtures/pkcs15_existing_rows_keys.h"
#include "Pkcs15PluginRig.h"
#include "ScriptedSdoCard.h"

#include <apdu.h>
#include <pcsc_connection.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace LibreSCRS::TestSupport {

using SdoRig = FakeCardRig<ScriptedSdoCard>;

/// The plugin as a host loads it.
struct LoadedPlugin
{
    LibreSCRS::Plugin::CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    std::shared_ptr<LibreSCRS::Plugin::CardPlugin> plugin = loadPkcs15Plugin(registry);
};

/// A rig over the scripted card in the state @p state.
inline SdoRig measuredRig(const std::string& readerName, const ScriptedSdoCard& state = measuredShapeBCard())
{
    return makeRig<ScriptedSdoCard>(readerName, {}, {},
                                    [&state](const std::shared_ptr<ScriptedSdoCard>& card,
                                             LibreSCRS::SmartCard::Internal::PCSCConnection&) { *card = state; });
}

/// Lets a test answer a command in the card's place, or do something when one
/// arrives. What the test answers is in the card's log like any other command.
template <class Card>
void answerInstead(FakeCardRig<Card>& rig, std::function<std::optional<LibreSCRS::SmartCard::Internal::APDUResponse>(
                                               const LibreSCRS::SmartCard::Internal::APDUCommand&)>
                                               instead)
{
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setTransmitFilter(
        [card = rig.card, instead = std::move(instead)](const LibreSCRS::SmartCard::Internal::APDUCommand& cmd) {
            if (auto answer = instead(cmd)) {
                card->log.push_back(cmd);
                return std::move(*answer);
            }
            return (*card)(cmd);
        });
}

/// The ids the PIN list publishes three of the measured card's PINs under.
inline const LibreSCRS::Plugin::PinId kUserPinId{0x86, LibreSCRS::Plugin::PinScope::Global, {}};
inline const LibreSCRS::Plugin::PinId kSignaturePinId{0x92, LibreSCRS::Plugin::PinScope::Df, {0x0D, 0xF5}};
inline const LibreSCRS::Plugin::PinId kUnblockingPinId{0x93, LibreSCRS::Plugin::PinScope::Global, {}};

inline const LibreSCRS::Plugin::PinStatusEntry* entryOf(const std::vector<LibreSCRS::Plugin::PinStatusEntry>& entries,
                                                        const LibreSCRS::Plugin::PinId& id)
{
    const auto at = std::find_if(entries.begin(), entries.end(),
                                 [&](const LibreSCRS::Plugin::PinStatusEntry& e) { return e.id == id; });
    return at == entries.end() ? nullptr : &*at;
}
/// Refused for a list that dies with the call's full expression: the pointer
/// would outlive it.
const LibreSCRS::Plugin::PinStatusEntry* entryOf(std::vector<LibreSCRS::Plugin::PinStatusEntry>&&,
                                                 const LibreSCRS::Plugin::PinId&) = delete;

inline const LibreSCRS::Plugin::KeyData* keyOf(const std::vector<LibreSCRS::Plugin::KeyData>& keys,
                                               const LibreSCRS::Plugin::KeyId& id)
{
    const auto at =
        std::find_if(keys.begin(), keys.end(), [&](const LibreSCRS::Plugin::KeyData& k) { return k.id == id; });
    return at == keys.end() ? nullptr : &*at;
}
/// Refused for a list that dies with the call's full expression: the pointer
/// would outlive it.
const LibreSCRS::Plugin::KeyData* keyOf(std::vector<LibreSCRS::Plugin::KeyData>&&,
                                        const LibreSCRS::Plugin::KeyId&) = delete;

/// Whether a lookup accepts a list of type @p List: a named list yes, a
/// temporary no, so a test written against the temporary does not compile.
template <typename List>
concept PinListLookup = requires(List&& list) { entryOf(std::forward<List>(list), kUserPinId); };
template <typename List>
concept KeyListLookup =
    requires(List&& list, const LibreSCRS::Plugin::KeyId& id) { keyOf(std::forward<List>(list), id); };
static_assert(PinListLookup<std::vector<LibreSCRS::Plugin::PinStatusEntry>&>);
static_assert(!PinListLookup<std::vector<LibreSCRS::Plugin::PinStatusEntry>>);
static_assert(KeyListLookup<std::vector<LibreSCRS::Plugin::KeyData>&>);
static_assert(!KeyListLookup<std::vector<LibreSCRS::Plugin::KeyData>>);

/// The place of a key's activation condition in its rule.
inline constexpr std::size_t kActivationCondition = 11;

/// The public key of a test certificate.
inline LibreSCRS::Plugin::CanonicalPublicKey publicKeyOf(std::span<const std::uint8_t> certificate)
{
    auto key = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(certificate);
    EXPECT_TRUE(key.has_value()) << "the test certificate does not decode";
    return key ? std::move(*key) : LibreSCRS::Plugin::CanonicalPublicKey{};
}

// The two public keys the measured card's keys are described by: made for
// tests, no card ever held them.
inline LibreSCRS::Plugin::CanonicalPublicKey signatureKey()
{
    return publicKeyOf(LibreSCRS::test::fixtures::kEcCertificate);
}

inline LibreSCRS::Plugin::CanonicalPublicKey authenticationKey()
{
    return publicKeyOf(LibreSCRS::test::fixtures::kRsaCertificate);
}

/// The measured card with a public key directory, so that its two keys can be
/// named: the card that was read gave no public key, and a key without one is
/// not described at all. Its signature PIN is in transport mode, its
/// signature key deactivated.
inline ScriptedSdoCard measuredCardWithKeys()
{
    constexpr std::uint16_t applicationDf = 0x5015;
    constexpr std::uint16_t publicKeys = 0x4401, signatureKeyFile = 0x440D, authenticationKeyFile = 0x440E;
    constexpr std::uint8_t signatureKeyRef = 0x46, authenticationKeyRef = 0x47;
    auto card = measuredShapeBCard();
    card.files[0x5031] = joined({{0xA0, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x00},
                                 {0xA1, 0x06, 0x30, 0x04, 0x04, 0x02, 0x44, 0x01},
                                 odfPointingAtAodf()});
    card.files[publicKeys] =
        joined({publicKeyRecord({0x46}, signatureKeyRef, PublicKeyAtPath{{0x3F, 0x00, 0x50, 0x15, 0x44, 0x0D}}),
                publicKeyRecord({0x47}, authenticationKeyRef, PublicKeyAtPath{{0x3F, 0x00, 0x50, 0x15, 0x44, 0x0E}})});
    card.files[signatureKeyFile] = publicKeyFile(signatureKey().spki);
    card.files[authenticationKeyFile] = publicKeyFile(authenticationKey().spki);
    for (const auto fid : {publicKeys, signatureKeyFile, authenticationKeyFile})
        card.parentOf[fid] = applicationDf;
    return card;
}

/// The value the signature PIN of @ref measuredCardWithKeysOutOfTransport
/// holds. Made up.
inline const LibreSCRS::Secure::String kSignaturePinValue{"135790"};

/// That card after its holder left transport mode: the signature PIN in
/// normal mode under @ref kSignaturePinValue, the signature key still
/// deactivated.
inline ScriptedSdoCard measuredCardWithKeysOutOfTransport()
{
    constexpr std::uint8_t signaturePinRef = 0x92;
    auto card = measuredCardWithKeys();
    auto& pin = card.pin(signaturePinRef);
    pin.transportAuthId = 0x00;
    pin.value.assign(kSignaturePinValue.view().begin(), kSignaturePinValue.view().end());
    return card;
}

} // namespace LibreSCRS::TestSupport
