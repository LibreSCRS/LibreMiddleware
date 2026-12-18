// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// What the pkcs15 plugin does on the cards it already knows, and on a card it
// does not know, written down once and compared ever after: for every entry
// point, the result it returns, the records it publishes and every command
// the card receives, with the session plain and under secure messaging.
//
// The expected text was recorded from the code as it stood before any of it
// changed, so a difference here is a change of behaviour on those cards. A
// run with LIBRESCRS_RECORD_GOLDEN=<dir> writes the text of each case to
// <dir>/<case>.txt instead of comparing, and fails: recording is never a
// passing run.

#include <LibreSCRS/Auth/AuthRequirement.h>
#include <LibreSCRS/Certificate/ParsedCertificate.h>
#include <LibreSCRS/LocalizedText.h>
#include <LibreSCRS/Plugin/CardData.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/ReadResult.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <LibreSCRS/SmartCard/SmProtocolRequest.h>
#include <LibreSCRS/SmartCard/TransportError.h>

#include "Pkcs15PluginRig.h"
#include "ScriptedPkcs15Card.h"
#include "fixtures/ec_prkdf_20260820.h"
#include "fixtures/ec_pukdf_20260820.h"
#include "fixtures/pkcs15_existing_rows_keys.h"

#include <apdu.h>
#include <pcsc_connection.h>
#include <session_access.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <expected>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace {

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::KeyId;
using LibreSCRS::Plugin::PinId;
using LibreSCRS::Plugin::PINResult;
using LibreSCRS::Plugin::PinScope;
using LibreSCRS::SmartCard::Internal::APDUCommand;
using LibreSCRS::SmartCard::Internal::APDUResponse;
using LibreSCRS::TestSupport::FakeCardRig;
using LibreSCRS::TestSupport::LifecycleCard;

using Rig = FakeCardRig<LifecycleCard>;
using Secret = LibreSCRS::Secure::String;

// ---------------------------------------------------------------------------
// The expected text of every case, by case name.
// ---------------------------------------------------------------------------

const std::map<std::string_view, std::string_view>& goldenTranscripts()
{
    static const std::map<std::string_view, std::string_view> kGolden = {
#include "fixtures/pkcs15_existing_rows_golden.inc"
    };
    return kGolden;
}

// ---------------------------------------------------------------------------
// Writing values down. An optional that holds nothing is "-"; bytes that are
// there and are none are "empty".
// ---------------------------------------------------------------------------

std::string hex(std::span<const std::uint8_t> bytes)
{
    if (bytes.empty())
        return "empty";
    std::string out;
    char buf[4];
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        std::snprintf(buf, sizeof(buf), i == 0 ? "%02X" : " %02X", bytes[i]);
        out += buf;
    }
    return out;
}

template <class Enum>
std::string numbered(Enum value, std::string_view name)
{
    return std::string(name) + "(" + std::to_string(static_cast<unsigned>(value)) + ")";
}

std::string text(LibreSCRS::Plugin::PINResultOutcome o)
{
    using enum LibreSCRS::Plugin::PINResultOutcome;
    switch (o) {
    case Unspecified:
        return numbered(o, "Unspecified");
    case Ok:
        return numbered(o, "Ok");
    case UserCancelled:
        return numbered(o, "UserCancelled");
    case MissingFields:
        return numbered(o, "MissingFields");
    case InvalidPin:
        return numbered(o, "InvalidPin");
    case Blocked:
        return numbered(o, "Blocked");
    case PluginError:
        return numbered(o, "PluginError");
    case Unsupported:
        return numbered(o, "Unsupported");
    case KeyActivationFailed:
        return numbered(o, "KeyActivationFailed");
    }
    return numbered(o, "?");
}

std::string text(LibreSCRS::Plugin::PinKind k)
{
    using enum LibreSCRS::Plugin::PinKind;
    switch (k) {
    case Unknown:
        return numbered(k, "Unknown");
    case UserPin:
        return numbered(k, "UserPin");
    case SignPin:
        return numbered(k, "SignPin");
    case Puk:
        return numbered(k, "Puk");
    case Can:
        return numbered(k, "Can");
    }
    return numbered(k, "?");
}

std::string text(LibreSCRS::Plugin::PinState s)
{
    using enum LibreSCRS::Plugin::PinState;
    switch (s) {
    case Unknown:
        return numbered(s, "Unknown");
    case Transport:
        return numbered(s, "Transport");
    case Operational:
        return numbered(s, "Operational");
    case NeedsChange:
        return numbered(s, "NeedsChange");
    case Blocked:
        return numbered(s, "Blocked");
    }
    return numbered(s, "?");
}

std::string text(LibreSCRS::Plugin::UnblockStyle s)
{
    using enum LibreSCRS::Plugin::UnblockStyle;
    switch (s) {
    case Unknown:
        return numbered(s, "Unknown");
    case ResetOnly:
        return numbered(s, "ResetOnly");
    case SetsNewPin:
        return numbered(s, "SetsNewPin");
    case UnblockAndChange:
        return numbered(s, "UnblockAndChange");
    }
    return numbered(s, "?");
}

std::string text(LibreSCRS::Plugin::PinRecovery r)
{
    using enum LibreSCRS::Plugin::PinRecovery;
    switch (r) {
    case Unknown:
        return numbered(r, "Unknown");
    case HolderViaPuk:
        return numbered(r, "HolderViaPuk");
    case IssuerProcess:
        return numbered(r, "IssuerProcess");
    case None:
        return numbered(r, "None");
    }
    return numbered(r, "?");
}

std::string text(PinScope s)
{
    switch (s) {
    case PinScope::Global:
        return numbered(s, "Global");
    case PinScope::Application:
        return numbered(s, "Application");
    case PinScope::Df:
        return numbered(s, "Df");
    }
    return numbered(s, "?");
}

std::string text(LibreSCRS::Plugin::KeyProtection p)
{
    using enum LibreSCRS::Plugin::KeyProtection;
    switch (p) {
    case Unknown:
        return numbered(p, "Unknown");
    case None:
        return numbered(p, "None");
    case Pin:
        return numbered(p, "Pin");
    }
    return numbered(p, "?");
}

std::string text(LibreSCRS::Plugin::Pairing p)
{
    using enum LibreSCRS::Plugin::Pairing;
    switch (p) {
    case NoKey:
        return numbered(p, "NoKey");
    case Proven:
        return numbered(p, "Proven");
    case CardDeclared:
        return numbered(p, "CardDeclared");
    case KeyMismatch:
        return numbered(p, "KeyMismatch");
    }
    return numbered(p, "?");
}

std::string text(const PinId& id)
{
    return "{reference=" + hex(std::array<std::uint8_t, 1>{id.reference}) + " scope=" + text(id.scope) +
           " dfPath=" + hex(id.dfPath) + "}";
}

std::string text(const KeyId& id)
{
    return hex(id.bytes);
}

std::string text(const LibreSCRS::LocalizedText& t)
{
    return "{key=\"" + t.key + "\" defaultText=\"" + t.defaultText + "\"}";
}

std::string text(const std::string& s)
{
    return "\"" + s + "\"";
}

std::string text(bool b)
{
    return b ? "true" : "false";
}

std::string text(int n)
{
    return std::to_string(n);
}

std::string text(std::size_t n)
{
    return std::to_string(n);
}

template <class T>
std::string text(const std::optional<T>& value)
{
    return value ? text(*value) : std::string("-");
}

template <class T>
std::string text(const std::vector<T>& values)
{
    std::string out = "[";
    for (std::size_t i = 0; i < values.size(); ++i)
        out += (i == 0 ? "" : ", ") + text(values[i]);
    return out + "]";
}

// Every public field of a result or a record, in the order its header
// declares them.

std::string text(const PINResult& r)
{
    return "retriesLeft=" + text(r.retriesLeft) + " blocked=" + text(r.blocked) + " outcome=" + text(r.outcome);
}

void write(std::ostream& out, const LibreSCRS::Plugin::PinStatusEntry& e)
{
    out << "    id=" << text(e.id) << "\n"
        << "    unblockedBy=" << text(e.unblockedBy) << "\n"
        << "    protects=" << text(e.protects) << "\n"
        << "    label=" << text(e.label) << "\n"
        << "    retriesLeft=" << text(e.retriesLeft) << "\n"
        << "    minLength=" << text(e.minLength) << "\n"
        << "    maxLength=" << text(e.maxLength) << "\n"
        << "    canChange=" << text(e.canChange) << "\n"
        << "    unblockable=" << text(e.unblockable) << "\n"
        << "    blockedGuidance=" << text(e.blockedGuidance) << "\n"
        << "    kind=" << text(e.kind) << "\n"
        << "    state=" << text(e.state) << "\n"
        << "    retriesMax=" << text(e.retriesMax) << "\n"
        << "    usesLeft=" << text(e.usesLeft) << "\n"
        << "    usesMax=" << text(e.usesMax) << "\n"
        << "    unblocksLeft=" << text(e.unblocksLeft) << "\n"
        << "    unblockStyle=" << text(e.unblockStyle) << "\n"
        << "    activatable=" << text(e.activatable) << "\n"
        << "    recovery=" << text(e.recovery) << "\n"
        << "    probeSafe=" << text(e.probeSafe) << "\n";
}

void write(std::ostream& out, const LibreSCRS::Plugin::KeyData& k)
{
    out << "    id=" << text(k.id) << "\n"
        << "    publicKey.size=" << k.publicKey.size() << "\n"
        << "    publicKey=" << hex(k.publicKey) << "\n"
        << "    keyInfo.algorithm=" << static_cast<int>(k.keyInfo.algorithm) << "\n"
        << "    keyInfo.bitLength=" << k.keyInfo.bitLength << "\n"
        << "    keyInfo.algorithmOid=" << text(k.keyInfo.algorithmOid.dottedDecimal) << "\n"
        << "    keyInfo.curveOid=" << text(k.keyInfo.curveOid) << "\n"
        << "    label=" << text(k.label) << "\n"
        << "    cardId=" << hex(k.cardId) << "\n"
        << "    protection=" << text(k.protection) << "\n"
        << "    pin=" << text(k.pin) << "\n"
        << "    activationGuidance=" << text(k.activationGuidance) << "\n"
        << "    canSign=" << text(k.canSign) << "\n"
        << "    canDecipher=" << text(k.canDecipher) << "\n"
        << "    canDerive=" << text(k.canDerive) << "\n"
        << "    canSignPss=" << text(k.canSignPss) << "\n"
        << "    alwaysAuthenticate=" << text(k.alwaysAuthenticate) << "\n"
        << "    activationPending=" << text(k.activationPending) << "\n"
        << "    activatable=" << text(k.activatable) << "\n";
}

void write(std::ostream& out, const LibreSCRS::Plugin::CertificateData& c)
{
    out << "    label=" << text(c.label) << "\n"
        << "    derBytes.size=" << c.derBytes.size() << "\n"
        << "    derBytes=" << hex(c.derBytes) << "\n"
        << "    pairing=" << text(c.pairing) << "\n"
        << "    key=" << text(c.key) << "\n";
}

void write(std::ostream& out, const LibreSCRS::Plugin::CardFieldGroup& g, std::string_view indent)
{
    out << indent << "groupKey=" << text(g.groupKey) << "\n"
        << indent << "groupLabel=" << text(g.groupLabel) << "\n"
        << indent << "fields=" << g.fields.size() << "\n";
    for (const auto& f : g.fields) {
        out << indent << "  field key=" << text(f.key) << " label=" << text(f.label)
            << " type=" << static_cast<int>(f.type) << " value=" << hex(f.value) << "\n";
    }
}

template <class Record>
void writeRecords(std::ostream& out, std::string_view what, const std::vector<Record>& records)
{
    out << "  " << what << "=" << records.size() << "\n";
    for (std::size_t i = 0; i < records.size(); ++i) {
        out << "  " << what << "[" << i << "]\n";
        write(out, records[i]);
    }
}

// One command as the card received it, whole.
std::string text(const APDUCommand& cmd)
{
    const std::array<std::uint8_t, 4> header{cmd.cla, cmd.ins, cmd.p1, cmd.p2};
    return hex(header) + " data=" + hex(cmd.data) + " le=" + (cmd.hasLe ? std::to_string(cmd.le) : std::string("-")) +
           " bytes=" + hex(cmd.toBytes());
}

// ---------------------------------------------------------------------------
// The cards.
// ---------------------------------------------------------------------------

// What a scenario has to know about a card to address it: the PIN it
// changes, the PIN it takes out of transport, the PIN it unblocks and the
// PIN it unblocks with, and how long a value those PINs store. The ids are
// the ones the PIN list publishes for the card; one the card does not have
// stays in the scenario all the same, because a refusal is behaviour too.
// How a card holds its one key.
enum class KeyLayout : std::uint8_t {
    // An EC key in the application's DF, addressed by reference, its PIN
    // wanted for every operation: the private and public key directory
    // records are the hardware-scanned ones.
    ScannedEc,
    // An EC key in the signature DF, protected by the PIN of that DF, its
    // PIN wanted for every operation.
    SignatureDfEc,
    // An RSA key in a file of its own, with a public key directory record.
    Rsa,
    // The same without a public key directory.
    RsaWithoutPublicKeyDirectory,
};

struct CardCase
{
    const char* name;
    Rig (*make)(const std::string& readerName);
    PinId pin;
    PinId transportPin;
    PinId puk;
    std::size_t pinLength;
    KeyLayout key;
    // The PIN the card's key is protected by.
    PinId keyPin;
    bool onlyUnderSecureMessaging = false;
    // The card has no GET DATA at all: it answers 6D00.
    bool getDataUnsupported = false;
    // A card that exists for the probe: it runs that scenario alone, and
    // never under secure messaging when @ref onlyPlain.
    bool onlyProbe = false;
    bool onlyPlain = false;
    // What the card answers a SELECT by AID with, when not what the rig's
    // card would.
    std::optional<std::uint16_t> aidSelectStatus = std::nullopt;
};

const PinId kUserPin{0x86, PinScope::Global, {}};
const PinId kSignaturePin{0x92, PinScope::Df, {0x0D, 0xF5}};
const PinId kPuk{0x93, PinScope::Global, {}};
const PinId kPlainPin{0x01, PinScope::Global, {}};
const PinId kHighReferencePin{0xA6, PinScope::Global, {}};

std::vector<std::uint8_t> capturedPukObject()
{
    const auto& puk = LibreSCRS::test::fixtures::kAppletSuiteGen1PukDocp;
    return {puk.begin(), puk.end()};
}

// The captured answer for the unblocking code, naming another object in its
// own identifier field (83: 00 13 -> 00 14). Served where the captured one
// is.
Rig makeGen1DocpOtherObject(const std::string& readerName)
{
    auto rig = LibreSCRS::TestSupport::makeAppletSuiteGen1RigWithDocp(readerName);
    auto object = capturedPukObject();
    const std::array<std::uint8_t, 4> identifier{0x83, 0x02, 0x00, 0x13};
    const auto at = std::search(object.begin(), object.end(), identifier.begin(), identifier.end());
    EXPECT_NE(at, object.end()) << "the captured object no longer carries the identifier field";
    if (at != object.end())
        *(at + 3) = 0x14;
    rig.card->docpByOrf[0x13] = std::move(object);
    return rig;
}

// The captured answer for the unblocking code up to and including its tries
// left (9B), then a usage field (9C) whose length runs past the end of the
// template. The lengths around it are those of what is really there.
Rig makeGen1DocpOverrun(const std::string& readerName)
{
    using LibreSCRS::TestSupport::derTlv;
    auto rig = LibreSCRS::TestSupport::makeAppletSuiteGen1RigWithDocp(readerName);
    const auto captured = capturedPukObject();
    const std::array<std::uint8_t, 3> triesLeft{0x9B, 0x01, 0x05};
    const auto at = std::search(captured.begin(), captured.end(), triesLeft.begin(), triesLeft.end());
    EXPECT_NE(at, captured.end()) << "the captured object no longer carries its tries left";
    // 70 LL BF 80 13 LL 62 LL: the template's content starts at offset 8.
    std::vector<std::uint8_t> content(captured.begin() + 8, at == captured.end() ? captured.end() : at + 3);
    content.insert(content.end(), {0x9C, 0x05, 0x00, 0x14}); // five bytes announced, two present
    const auto control = derTlv(0x62, content);
    std::vector<std::uint8_t> object{0xBF, 0x80, 0x13, static_cast<std::uint8_t>(control.size())};
    object.insert(object.end(), control.begin(), control.end());
    rig.card->docpByOrf[0x13] = derTlv(0x70, object);
    return rig;
}

// One initialized PIN whose reference has bits above the five the object
// query keeps (A6 -> 06); the answer is served at 06. The probe script would
// say two tries where the object says three.
Rig makeGen1HighReference(const std::string& readerName)
{
    using namespace LibreSCRS::TestSupport;
    auto rig =
        makeRig<LifecycleCard>(readerName,
                               {{0x5031, odfPointingAtAodf()},
                                {0x5032, tokenInfoWithLabel("SSCDv1 PACE MD")},
                                {0x4408, pinRecord("User PIN", {0x06}, 0xA6, kPinFlagInitialized, {0x3F, 0x00})}},
                               {{0xA6, 2}});
    const auto& object = LibreSCRS::test::fixtures::kAppletSuiteGen1UserPinDocp;
    rig.card->docpByOrf = {{0x06, {object.begin(), object.end()}}};
    return rig;
}

Rig makeGen1(const std::string& readerName)
{
    return LibreSCRS::TestSupport::makeAppletSuiteGen1Rig(readerName);
}

Rig makeGen1Docp(const std::string& readerName)
{
    return LibreSCRS::TestSupport::makeAppletSuiteGen1RigWithDocp(readerName);
}

Rig makeGen1Transport(const std::string& readerName)
{
    return LibreSCRS::TestSupport::makeAppletSuiteGen1TransportSignRig(readerName);
}

Rig makeIssuerTool(const std::string& readerName)
{
    return LibreSCRS::TestSupport::makeIssuerToolFamilyRig(readerName);
}

Rig makeNoMarker(const std::string& readerName)
{
    return LibreSCRS::TestSupport::makeUnknownRig(readerName);
}

// The transport card behind a label that is no family's marker.
Rig makeGenericLabel(const std::string& readerName)
{
    return LibreSCRS::TestSupport::makeAppletSuiteGen1TransportSignRig(readerName, "PKCS15 eID");
}

// ---------------------------------------------------------------------------
// The key each card holds. The rigs come without one; it is added here, so
// the rigs stay what their other tests were written against.
// ---------------------------------------------------------------------------

bool isEc(KeyLayout layout)
{
    return layout == KeyLayout::ScannedEc || layout == KeyLayout::SignatureDfEc;
}

std::vector<std::uint8_t> certificateOf(KeyLayout layout)
{
    const auto& ec = LibreSCRS::test::fixtures::kEcCertificate;
    const auto& rsa = LibreSCRS::test::fixtures::kRsaCertificate;
    return isEc(layout) ? std::vector<std::uint8_t>(ec.begin(), ec.end())
                        : std::vector<std::uint8_t>(rsa.begin(), rsa.end());
}

// What the card answers a signature request with: the one signature its key
// made over what this test hands to sign.
std::vector<std::uint8_t> signatureOf(KeyLayout layout)
{
    const auto& ec = LibreSCRS::test::fixtures::kEcSignature;
    const auto& rsa = LibreSCRS::test::fixtures::kRsaSignature;
    return isEc(layout) ? std::vector<std::uint8_t>(ec.begin(), ec.end())
                        : std::vector<std::uint8_t>(rsa.begin(), rsa.end());
}

LibreSCRS::Plugin::CanonicalPublicKey publicKeyOf(KeyLayout layout)
{
    auto key = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(certificateOf(layout));
    EXPECT_TRUE(key.has_value()) << "the test certificate does not decode";
    return key ? std::move(*key) : LibreSCRS::Plugin::CanonicalPublicKey{};
}

constexpr std::uint16_t kPrivateKeyDirectory = 0x4400;
constexpr std::uint16_t kPublicKeyDirectory = 0x4401;
constexpr std::uint16_t kCertificateDirectory = 0x4404;
constexpr std::uint16_t kPublicKeyFile = 0x440D;
constexpr std::uint16_t kCertificateFile = 0x4410;
constexpr std::uint16_t kRsaKeyFile = 0x4B01;

// EF.ODF naming the private key, public key (with @p publicKeys) and
// certificate directories beside the authentication objects the rig's own
// EF.ODF names.
std::vector<std::uint8_t> odfWithKeys(bool publicKeys)
{
    using LibreSCRS::TestSupport::joined;
    const auto entry = [](std::uint8_t tag, std::uint16_t fid) {
        return std::vector<std::uint8_t>{tag,
                                         0x06,
                                         0x30,
                                         0x04,
                                         0x04,
                                         0x02,
                                         static_cast<std::uint8_t>(fid >> 8),
                                         static_cast<std::uint8_t>(fid & 0xFF)};
    };
    return joined({entry(0xA0, kPrivateKeyDirectory),
                   publicKeys ? entry(0xA1, kPublicKeyDirectory) : std::vector<std::uint8_t>{},
                   entry(0xA4, kCertificateDirectory), LibreSCRS::TestSupport::odfPointingAtAodf()});
}

// One EF.CDF record: certificate @p id ("Cert") stored at @p path.
std::vector<std::uint8_t> certificateRecordAt(const std::vector<std::uint8_t>& id,
                                              const std::vector<std::uint8_t>& path)
{
    using LibreSCRS::TestSupport::derTlv;
    using LibreSCRS::TestSupport::joined;
    return derTlv(0x30, joined({derTlv(0x30, {0x0C, 0x04, 0x43, 0x65, 0x72, 0x74}), derTlv(0x30, derTlv(0x04, id)),
                                derTlv(0xA1, derTlv(0x30, derTlv(0x04, path)))}));
}

void addKey(Rig& rig, KeyLayout layout)
{
    using namespace LibreSCRS::TestSupport;
    auto& files = rig.card->files;
    const auto key = publicKeyOf(layout);
    files[0x5031] = odfWithKeys(layout != KeyLayout::RsaWithoutPublicKeyDirectory);
    files[kCertificateFile] = certificateOf(layout);
    files[kPublicKeyFile] = publicKeyFile(key.spki);
    switch (layout) {
    case KeyLayout::ScannedEc: {
        // The scanned records name the key by a 16-byte id, in 3F00/5015,
        // with its public key at 3F00/5015/440D.
        const auto& prkdf = pkcs15::test_vectors::EC_PRKDF_SINGLE_KEY;
        const auto& pukdf = pkcs15::test_vectors::EC_PUKDF_SINGLE_KEY;
        const std::vector<std::uint8_t> id{0x34, 0xB8, 0xBC, 0x40, 0x4A, 0xFC, 0x4C, 0x45,
                                           0xBE, 0x0F, 0x85, 0x24, 0xFC, 0x10, 0xD8, 0x0F};
        EXPECT_NE(std::search(prkdf.begin(), prkdf.end(), id.begin(), id.end()), prkdf.end());
        files[kPrivateKeyDirectory] = prkdf;
        files[kPublicKeyDirectory] = pukdf;
        files[kCertificateDirectory] = certificateRecordAt(id, {0x3F, 0x00, 0x50, 0x15, 0x44, 0x10});
        rig.card->selectableDfs.push_back(0x5015);
        break;
    }
    case KeyLayout::SignatureDfEc:
        files[kPrivateKeyDirectory] =
            ecPrivateKeyRecordWithUsage(0x01, 0x48, {0x92}, 0x0DF5, true, kKeyUsageNonRepudiationOnly);
        files[kPublicKeyDirectory] =
            publicKeyRecord({0x01}, 0x48, PublicKeyAtPath{{0x3F, 0x00, 0x0D, 0xF5, 0x44, 0x0D}});
        files[kCertificateDirectory] = certificateRecordAt({0x01}, {0x3F, 0x00, 0x0D, 0xF5, 0x44, 0x10});
        break;
    case KeyLayout::Rsa:
        files[kPublicKeyDirectory] = rsaPublicKeyRecord({0x01}, 0x01, PublicKeyAtPath{{0x3F, 0x00, 0x44, 0x0D}}, 2048);
        [[fallthrough]];
    case KeyLayout::RsaWithoutPublicKeyDirectory:
        files[kPrivateKeyDirectory] = rsaKeyRecord(0x01, {0x01}, kRsaKeyFile);
        files[kCertificateDirectory] = certificateRecordAt({0x01}, {0x3F, 0x00, 0x44, 0x10});
        rig.card->selectableDfs.push_back(kRsaKeyFile);
        break;
    }
}

// The card without a marker, not answering to the application's AID at all
// (6A82).
Rig makeNoAidSelect(const std::string& readerName)
{
    auto rig = makeNoMarker(readerName);
    rig.card->selectAidSucceeds = false;
    return rig;
}

// ... and holding an EF.DIR whose one record names the application at
// 3F00/5015, which is how the probe then finds it.
Rig makeEfDirOnly(const std::string& readerName)
{
    using LibreSCRS::TestSupport::derTlv;
    using LibreSCRS::TestSupport::joined;
    auto rig = makeNoAidSelect(readerName);
    const std::vector<std::uint8_t> aid{0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35};
    rig.card->files[0x2F00] = derTlv(0x61, joined({derTlv(0x4F, aid), derTlv(0x51, {0x3F, 0x00, 0x50, 0x15})}));
    rig.card->selectableDfs.push_back(0x5015);
    return rig;
}

const std::vector<CardCase>& cardCases()
{
    static const std::vector<CardCase> kCards = {
        {"gen1", &makeGen1, kUserPin, kSignaturePin, kPuk, 6, KeyLayout::ScannedEc, kUserPin},
        {"gen1Docp", &makeGen1Docp, kUserPin, kSignaturePin, kPuk, 6, KeyLayout::ScannedEc, kUserPin},
        {"gen1DocpOtherObject", &makeGen1DocpOtherObject, kUserPin, kSignaturePin, kPuk, 6, KeyLayout::ScannedEc,
         kUserPin},
        {"gen1DocpOverrun", &makeGen1DocpOverrun, kUserPin, kSignaturePin, kPuk, 6, KeyLayout::ScannedEc, kUserPin},
        {"gen1HighRef", &makeGen1HighReference, kHighReferencePin, kHighReferencePin, kPuk, 4, KeyLayout::ScannedEc,
         kHighReferencePin},
        {"gen1Transport", &makeGen1Transport, kSignaturePin, kSignaturePin, kPuk, 4, KeyLayout::SignatureDfEc,
         kSignaturePin},
        {"issuerTool", &makeIssuerTool, kPlainPin, kPlainPin, kPuk, 4, KeyLayout::Rsa, kPlainPin},
        {"noMarker", &makeNoMarker, kPlainPin, kPlainPin, kPuk, 4, KeyLayout::RsaWithoutPublicKeyDirectory, kPlainPin},
        {"genericLabel", &makeGenericLabel, kSignaturePin, kSignaturePin, kPuk, 4, KeyLayout::SignatureDfEc,
         kSignaturePin, true, true},
        // Probe only: the branches of the probe no card above reaches. The
        // first refuses the application's AID until the session is
        // authenticated (6982).
        {"needsPace", &makeNoMarker, kPlainPin, kPlainPin, kPuk, 4, KeyLayout::RsaWithoutPublicKeyDirectory, kPlainPin,
         false, false, true, true, std::uint16_t{0x6982}},
        {"efDir", &makeEfDirOnly, kPlainPin, kPlainPin, kPuk, 4, KeyLayout::RsaWithoutPublicKeyDirectory, kPlainPin,
         false, false, true, true, std::nullopt},
        {"refused", &makeNoAidSelect, kPlainPin, kPlainPin, kPuk, 4, KeyLayout::RsaWithoutPublicKeyDirectory, kPlainPin,
         true, false, true, false, std::nullopt},
    };
    return kCards;
}

// ---------------------------------------------------------------------------
// Secrets. All made up; the card decides by the value it is handed.
// ---------------------------------------------------------------------------

Secret secretOf(char digit, std::size_t length)
{
    const std::string value(length, digit);
    return Secret{std::string_view{value}};
}

constexpr char kCurrentDigit = '1';    // the value the card holds
constexpr char kNewDigit = '2';        // the value it is asked to take
constexpr char kWrongDigit = '9';      // refused: 63C2
constexpr char kExhaustingDigit = '8'; // refused: 6983
constexpr std::size_t kPukLength = 8;

bool startsWith(const std::vector<std::uint8_t>& data, char digit, std::size_t length)
{
    return data.size() >= length &&
           std::all_of(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(length),
                       [digit](std::uint8_t b) { return b == static_cast<std::uint8_t>(digit); });
}

using Wire = std::shared_ptr<std::vector<std::string>>;

// What the card of a case does beyond the scripted card the rig built: it
// judges a presented value, and it activates a key once.
//
// VERIFY with data, CHANGE REFERENCE DATA and RESET RETRY COUNTER that lead
// with the wrong value are refused with 63C2, with the exhausting value with
// 6983. Any other VERIFY with data or RESET RETRY COUNTER is accepted; any
// other CHANGE REFERENCE DATA is the scripted card's to answer, which accepts
// it in the one form (P1) it was told to. ACTIVATE succeeds the first time
// and answers 6985 from then on. MSE SET is accepted, and COMPUTE DIGITAL
// SIGNATURE is answered with the signature of the card's key.
//
// Returns what reached the card, one line for each thing in the order it
// arrived: a command with the way it travelled -- through the channel that
// carries secure messaging or not -- or, for bytes sent past the command
// layer (which a detached connection has no card for), "raw" and the bytes.
// Those are answered with a failure.
Wire installCardBehaviour(Rig& rig, const CardCase& which)
{
    rig.card->acceptedChangeRefP1 = 0x00;
    auto activations = std::make_shared<int>(0);
    auto wire = std::make_shared<std::vector<std::string>>();
    auto& conn = LibreSCRS::SmartCard::Internal::connectionOf(*rig.session);
    conn.setDetachedRawResponder([wire](std::span<const std::uint8_t> bytes)
                                     -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
        wire->push_back("raw " + hex(bytes));
        return std::unexpected(LibreSCRS::SmartCard::TransportError{
            LibreSCRS::SmartCard::TransportError::Kind::ReaderUnavailable, "the scripted card takes no raw bytes"});
    });
    conn.setTransmitFilter([card = rig.card, wire, activations, length = which.pinLength,
                            noGetData = which.getDataUnsupported, aidSelect = which.aidSelectStatus,
                            signature = signatureOf(which.key)](const APDUCommand& cmd)
                               -> std::expected<APDUResponse, LibreSCRS::SmartCard::TransportError> {
        wire->push_back(text(cmd) + (LibreSCRS::TestSupport::arrivedUnderSecureMessaging() ? " via=sm" : " via=plain"));
        const auto answered = [&](std::uint8_t sw1, std::uint8_t sw2) {
            card->log.push_back(cmd);
            return APDUResponse{{}, sw1, sw2};
        };
        const bool presentsValue = (cmd.ins == 0x20 && !cmd.data.empty()) || cmd.ins == 0x24 || cmd.ins == 0x2C;
        if (presentsValue) {
            // A value for the unblocking code is longer than a PIN's, and
            // leads with the same digit all the same.
            if (startsWith(cmd.data, kWrongDigit, length))
                return answered(0x63, 0xC2);
            if (startsWith(cmd.data, kExhaustingDigit, length))
                return answered(0x69, 0x83);
            if (cmd.ins != 0x24)
                return answered(0x90, 0x00);
        }
        if (cmd.ins == 0x44) // ACTIVATE
            return ++*activations == 1 ? answered(0x90, 0x00) : answered(0x69, 0x85);
        if (cmd.ins == 0x22) // MSE SET
            return answered(0x90, 0x00);
        if (cmd.ins == 0x2A && cmd.p1 == 0x9E && cmd.p2 == 0x9A) { // COMPUTE DIGITAL SIGNATURE
            card->log.push_back(cmd);
            return APDUResponse{signature, 0x90, 0x00};
        }
        if (aidSelect && cmd.ins == 0xA4 && cmd.p1 == 0x04)
            return answered(static_cast<std::uint8_t>(*aidSelect >> 8), static_cast<std::uint8_t>(*aidSelect & 0xFF));
        if (noGetData && cmd.ins == 0xCB)
            return answered(0x6D, 0x00);
        return (*card)(cmd);
    });
    return wire;
}

// ---------------------------------------------------------------------------
// The recorder.
// ---------------------------------------------------------------------------

// Runs the entry points of one scenario against one card and writes down, for
// each call in turn: the entry point and everything it returned, what the
// session holds afterwards, then everything that reached the card during the
// call, in the order it arrived.
class Recorder
{
public:
    Recorder(CardPlugin& plugin, Rig& rig, const CardCase& which, Wire wire)
        : plugin(plugin), rig(rig), which(which), wire(std::move(wire))
    {}

    [[nodiscard]] std::string transcript() const
    {
        return out.str();
    }

    [[nodiscard]] const CardCase& card() const
    {
        return which;
    }

    [[nodiscard]] Secret current() const
    {
        return secretOf(kCurrentDigit, which.pinLength);
    }
    [[nodiscard]] Secret fresh() const
    {
        return secretOf(kNewDigit, which.pinLength);
    }
    [[nodiscard]] Secret wrong() const
    {
        return secretOf(kWrongDigit, which.pinLength);
    }
    [[nodiscard]] Secret exhausting() const
    {
        return secretOf(kExhaustingDigit, which.pinLength);
    }

    void getPINList()
    {
        call("getPINList", [&] { writeRecords(out, "pins", plugin.getPINList(*rig.session)); });
    }

    void readKeys()
    {
        call("readKeys", [&] { writeRecords(out, "keys", plugin.readKeys(*rig.session)); });
    }

    void readCertificates()
    {
        call("readCertificates", [&] { writeRecords(out, "certificates", plugin.readCertificates(*rig.session)); });
    }

    void changePIN(std::string_view how, const Secret& oldPin, const Secret& newPin)
    {
        call("changePIN " + std::string(how),
             [&] { result(text(plugin.changePIN(*rig.session, which.pin, oldPin, newPin))); });
    }

    void activateTransportPin(std::string_view how, const Secret& transportValue, const Secret& newPin)
    {
        call("activateTransportPin " + std::string(how), [&] {
            result(text(plugin.activateTransportPin(*rig.session, which.transportPin, transportValue, newPin)));
        });
    }

    void activateSigningKey(std::string_view how, const Secret& signPin)
    {
        call("activateSigningKey " + std::string(how),
             [&] { result(text(plugin.activateSigningKey(*rig.session, namedKey(), signPin))); });
    }

    void unblockPIN(std::string_view how, const Secret& pukValue, const Secret& newPin)
    {
        call("unblockPIN " + std::string(how),
             [&] { result(text(plugin.unblockPIN(*rig.session, which.pin, which.puk, pukValue, newPin))); });
    }

    void setCredentials(std::string_view key, const Secret& value)
    {
        call("setCredentials " + std::string(key), [&] {
            plugin.setCredentials(*rig.session, key, value);
            result("-");
        });
    }

    void depositPin(const Secret& value)
    {
        call("depositPin", [&] { result(text(plugin.depositPin(*rig.session, which.keyPin, value))); });
    }

    void clearCredentials()
    {
        call("clearCredentials", [&] {
            plugin.clearCredentials(*rig.session);
            result("-");
        });
    }

    void sign()
    {
        call("sign", [&] {
            // What the signatures of the test keys were made over.
            const std::vector<std::uint8_t> digest(48, 0xA5);
            const std::vector<std::uint8_t> message{'t', 'o', ' ', 'b', 'e', ' ', 's', 'i', 'g', 'n', 'e', 'd'};
            const auto r =
                isEc(which.key)
                    ? plugin.sign(*rig.session, namedKey(), digest, LibreSCRS::Plugin::SignMechanism::ECDSA_SHA384)
                    : plugin.sign(*rig.session, namedKey(), message, LibreSCRS::Plugin::SignMechanism::RSA_SHA256);
            result("signature.size=" + std::to_string(r.signature.size()) + " signature=" + hex(r.signature) +
                   " outcome=" + std::to_string(static_cast<unsigned>(r.outcome)));
        });
    }

    void decipher()
    {
        call("decipher", [&] {
            const std::vector<std::uint8_t> ciphertext(256, 0x5C);
            const auto r = plugin.decipher(*rig.session, namedKey(), ciphertext,
                                           LibreSCRS::Plugin::DecipherMechanism::RSA_PKCS1_V15);
            result("plaintext.size=" + std::to_string(r.plaintext.size()) + " plaintext=" + hex(r.plaintext) +
                   " outcome=" + std::to_string(static_cast<unsigned>(r.outcome)));
        });
    }

    void canHandleConnection()
    {
        call("canHandleConnection",
             [&] { result(text(plugin.canHandleConnection(std::span<const std::uint8_t>{}, *rig.session))); });
    }

    void preReadAuth()
    {
        call("preReadAuth", [&] { result(std::to_string(static_cast<unsigned>(plugin.preReadAuth(*rig.session)))); });
    }

    void readCard()
    {
        call("readCard", [&] {
            const auto r = plugin.readCard(*rig.session);
            out << "  status=" << static_cast<unsigned>(r.status) << "\n";
            if (!r.data) {
                out << "  data=-\n";
            } else {
                out << "  data.cardType=" << text(r.data->cardType) << "\n"
                    << "  data.groups=" << r.data->groups.size() << "\n";
                for (std::size_t i = 0; i < r.data->groups.size(); ++i) {
                    out << "  data.groups[" << i << "]\n";
                    write(out, r.data->groups[i], "    ");
                }
            }
            out << "  userMessage=" << text(r.userMessage) << "\n"
                << "  diagnosticDetail=" << text(r.diagnosticDetail) << "\n";
        });
    }

    void readTokenInfo()
    {
        call("readTokenInfo", [&] { write(out, plugin.readTokenInfo(*rig.session), "  "); });
    }

private:
    // The card's one key, named as a host names it: by its public key.
    [[nodiscard]] KeyId namedKey() const
    {
        return publicKeyOf(which.key).id;
    }

    void result(const std::string& value)
    {
        out << "  result " << value << "\n";
    }

    void call(const std::string& name, const std::function<void()>& entry)
    {
        const std::size_t mark = wire->size();
        out << "call " << ++calls << " " << name << "\n";
        try {
            entry();
        } catch (const std::exception& ex) {
            out << "  threw " << ex.what() << "\n";
        }
        // What the session holds once the call is over: a call that was
        // served under secure messaging leaves it there.
        const auto protocol = rig.session->activatedProtocol();
        out << "  session secureChannel=" << text(rig.session->hasLiveSecureChannel()) << " protocol="
            << (!protocol                                                              ? "-"
                : std::holds_alternative<LibreSCRS::SmartCard::PaceRequest>(*protocol) ? "pace"
                                                                                       : "other")
            << "\n";
        out << "  commands=" << wire->size() - mark << "\n";
        for (std::size_t i = mark; i < wire->size(); ++i)
            out << "    " << (*wire)[i] << "\n";
    }

    CardPlugin& plugin;
    Rig& rig;
    const CardCase& which;
    Wire wire;
    std::ostringstream out;
    int calls = 0;
};

// ---------------------------------------------------------------------------
// The scenarios.
// ---------------------------------------------------------------------------

struct Scenario
{
    const char* name;
    void (*run)(Recorder&);
};

const Secret kNoValue{std::string_view{}};

Secret pukValue()
{
    return secretOf(kCurrentDigit, kPukLength);
}

// A scenario that changes the card, or tries to, ends by listing what the
// plugin publishes afterwards.
const std::vector<Scenario>& scenarios()
{
    static const std::vector<Scenario> kScenarios = {
        {"list2",
         [](Recorder& r) {
             r.getPINList();
             r.getPINList();
         }},
        {"keys",
         [](Recorder& r) {
             r.readKeys();
             r.readCertificates();
             r.readKeys();
         }},
        {"change",
         [](Recorder& r) {
             r.changePIN("accepted", r.current(), r.fresh());
             r.changePIN("refused", r.wrong(), r.fresh());
             r.changePIN("refused, no tries left", r.exhausting(), r.fresh());
             r.getPINList();
         }},
        {"transport",
         [](Recorder& r) {
             r.activateTransportPin("accepted", r.current(), r.fresh());
             r.activateTransportPin("refused", r.wrong(), r.fresh());
             r.getPINList();
         }},
        {"activateKey",
         [](Recorder& r) {
             r.activateSigningKey("first", r.current());
             r.activateSigningKey("again", r.current());
             r.getPINList();
             r.readKeys();
         }},
        {"unblock",
         [](Recorder& r) {
             r.unblockPIN("with a new value", pukValue(), r.fresh());
             r.unblockPIN("without a new value", pukValue(), kNoValue);
             r.getPINList();
         }},
        {"sign",
         [](Recorder& r) {
             r.setCredentials("pin", r.current());
             r.depositPin(r.current());
             r.sign();
             r.decipher();
             r.getPINList();
             r.readKeys();
         }},
        {"clear",
         [](Recorder& r) {
             r.getPINList();
             r.clearCredentials();
             r.getPINList();
         }},
        {"read",
         [](Recorder& r) {
             r.preReadAuth();
             r.readCard();
             r.readTokenInfo();
             r.getPINList();
         }},
        // The probe a host runs before anything else, then the first calls
        // that follow it.
        {"probe",
         [](Recorder& r) {
             r.canHandleConnection();
             r.preReadAuth();
             r.getPINList();
         }},
        // The one scenario that hands an entry point an empty secret: one
        // empty value per call, every other value made up and not empty.
        {"emptySecret",
         [](Recorder& r) {
             r.changePIN("empty old value", kNoValue, r.fresh());
             r.changePIN("empty new value", r.current(), kNoValue);
             r.activateTransportPin("empty transport value", kNoValue, r.fresh());
             r.activateTransportPin("empty new value", r.current(), kNoValue);
             r.activateSigningKey("empty PIN", kNoValue);
             r.unblockPIN("empty unblocking code", kNoValue, r.fresh());
             r.getPINList();
         }},
    };
    return kScenarios;
}

// Runs @p scenario against @p rig and returns what it did, as text.
std::string transcriptOf(CardPlugin& plugin, Rig& rig, const CardCase& which, Wire wire, const Scenario& scenario)
{
    Recorder recorder(plugin, rig, which, std::move(wire));
    scenario.run(recorder);
    return recorder.transcript();
}

// ---------------------------------------------------------------------------
// The cases: every card, plain and under secure messaging, every scenario.
// ---------------------------------------------------------------------------

struct Case
{
    const CardCase* card;
    bool secureMessaging;
    const Scenario* scenario;

    [[nodiscard]] std::string name() const
    {
        return std::string(card->name) + (secureMessaging ? "_sm_" : "_plain_") + scenario->name;
    }
};

std::vector<Case> allCases()
{
    std::vector<Case> cases;
    for (const auto& card : cardCases()) {
        for (const bool secureMessaging : {false, true}) {
            if ((card.onlyUnderSecureMessaging && !secureMessaging) || (card.onlyPlain && secureMessaging))
                continue;
            for (const auto& scenario : scenarios()) {
                if (card.onlyProbe && std::string_view(scenario.name) != "probe")
                    continue;
                cases.push_back({&card, secureMessaging, &scenario});
            }
        }
    }
    return cases;
}

class Pkcs15ExistingRowsUnchanged : public ::testing::TestWithParam<Case>
{};

} // namespace

TEST_P(Pkcs15ExistingRowsUnchanged, EveryEntryPointAnswersAndSendsWhatItDid)
{
    const Case& c = GetParam();
    const std::string name = c.name();

    CardPluginService registry{std::filesystem::path(PLUGIN_DIR)};
    auto plugin = LibreSCRS::TestSupport::loadPkcs15Plugin(registry);
    ASSERT_NE(plugin, nullptr);

    auto rig = c.card->make("Existing Rows " + name);
    addKey(rig, c.card->key);
    if (c.secureMessaging)
        rig = LibreSCRS::TestSupport::underSecureMessaging(std::move(rig), *plugin);
    const Wire wire = installCardBehaviour(rig, *c.card);
    // A card log that is not empty would not show it: the session has to
    // hold the channel that carries secure messaging before the first call.
    if (c.secureMessaging) {
        const auto protocol = rig.session->activatedProtocol();
        ASSERT_TRUE(protocol.has_value());
        ASSERT_TRUE(std::holds_alternative<LibreSCRS::SmartCard::PaceRequest>(*protocol));
        ASSERT_TRUE(rig.session->hasLiveSecureChannel());
    } else {
        ASSERT_FALSE(rig.session->activatedProtocol().has_value());
    }

    const std::string transcript = transcriptOf(*plugin, rig, *c.card, wire, *c.scenario);

    if (const char* dir = std::getenv("LIBRESCRS_RECORD_GOLDEN"); dir != nullptr && *dir != '\0') {
        std::ofstream file(std::filesystem::path(dir) / (name + ".txt"), std::ios::binary | std::ios::trunc);
        file << transcript;
        file.close();
        EXPECT_TRUE(file.good()) << "could not write the transcript of " << name;
        FAIL() << "recording run";
    }

    const auto& golden = goldenTranscripts();
    const auto expected = golden.find(name);
    ASSERT_NE(expected, golden.end()) << "no recorded transcript for " << name;
    EXPECT_EQ(transcript, std::string(expected->second));
}

INSTANTIATE_TEST_SUITE_P(, Pkcs15ExistingRowsUnchanged, ::testing::ValuesIn(allCases()),
                         [](const ::testing::TestParamInfo<Case>& info) { return info.param.name(); });
