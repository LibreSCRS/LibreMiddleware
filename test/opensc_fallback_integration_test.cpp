// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// OpenSC fallback hardware integration test.
//
// Preconditions for non-trivial tests:
//   1. PKS card inserted in a reader, or -- for the RSASSA-PSS case only -- a
//      PIV card the opensc plugin claims
//   2. OPENSC_CONF pointing to opensc.conf that includes the upstream
//      srbeid driver (OpenSC 0.27.0+)
//
// Every case that presents the PIN hands it over through DEPOSIT_PIN_OR_SKIP
// (test/include/pin_guard.h), in the same process and just before it signs:
// the PIN is sent only when every PIN the key could ask for is known to have
// at least 3 tries left, and otherwise the case latches g_pinFailed and SKIPs.
// No case relies on an earlier one having checked the counter, so the whole
// binary and one case per process (ctest) are equally safe. The two PKCS#1
// cases take the counter from the plugin alone, so on a card whose counter
// the plugin does not report (PIV) they send nothing; the RSASSA-PSS case
// also accepts the operator's reading, below.
//
// Environment:
//   OPENSC_CONF          (required at runtime)
//   LIBRESCRS_TEST_PIN   (optional; the signing tests SKIP if unset)
//   LIBRESCRS_TEST_PIN_TRIES_LEFT
//                        (optional; read by the RSASSA-PSS case only) The
//                        number of tries left on the PIN the signing key
//                        asks for, as the operator read it from the card
//                        without presenting a PIN. Needed for a card whose
//                        retry counter the plugin does not report (PIV): the
//                        case sends no PIN to such a card without it, nor
//                        when it is not a whole number or below 3. It is one
//                        reading: a refused PIN makes it stale, so read the
//                        counter again before every run that sets it. Every
//                        signing case prints the reader, the ATR and every
//                        PIN reference the plugin lists, so the operator
//                        knows which counter to read.

#include <gtest/gtest.h>

#include "pin_guard.h"
#include "signature_verify.h"

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/CardPluginService.h>
#include <LibreSCRS/Plugin/PluginTypes.h>
#include <LibreSCRS/Plugin/ReadResult.h>
#include <LibreSCRS/SmartCard/CardSession.h>
#include <pcsc_connection.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

using LibreSCRS::Plugin::CardPlugin;
using LibreSCRS::Plugin::CardPluginService;
using LibreSCRS::Plugin::PinKind;
using LibreSCRS::Plugin::PinStatusEntry;
using LibreSCRS::Plugin::ReadResult;
using LibreSCRS::Plugin::SignMechanism;
using LibreSCRS::Plugin::SignResult;
using LibreSCRS::Plugin::SignResultOutcome;
using LibreSCRS::SmartCard::CardSession;

// PIN guard: g_pinFailed / SKIP_IF_PIN_FAILED come from the shared
// test/include/pin_guard.h (single source of truth across real-card
// test binaries). Local re-definitions were legacy leftovers.

// ---------------------------------------------------------------------------
// Diagnostics helpers (anonymous namespace).
// ---------------------------------------------------------------------------

namespace {

std::string firstHexBytes(const std::vector<uint8_t>& bytes, size_t n = 32)
{
    static const char* hex = "0123456789abcdef";
    std::string out;
    const size_t count = std::min(n, bytes.size());
    out.reserve(count * 3);
    for (size_t i = 0; i < count; ++i) {
        out.push_back(hex[bytes[i] >> 4]);
        out.push_back(hex[bytes[i] & 0x0F]);
        out.push_back(' ');
    }
    if (!out.empty())
        out.pop_back();
    return out;
}

std::string opensslLastError()
{
    unsigned long e = ERR_get_error();
    if (e == 0)
        return "(no OpenSSL error on stack)";
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    return std::string(buf);
}

// Sign a fixed SHA-256 DigestInfo("test") with @p key through the (now
// bridged) opensc plugin and verify the PKCS#1 v1.5 signature against the
// certificate's RSA public key. Returns an AssertionResult so callers can
// EXPECT_TRUE it inside a loop with a descriptive message. Mirrors Test06's
// single-shot logic; reused by the repeat-no-corruption regression (Test07).
// A refused PIN latches g_pinFailed, as in Test06.
::testing::AssertionResult signVerifyOnce(CardPlugin& plugin, CardSession& session, const LibreSCRS::Plugin::KeyId& key,
                                          const std::vector<std::uint8_t>& certDer)
{
    const std::vector<uint8_t> payload = {'t', 'e', 's', 't'};
    unsigned char digest[32];
    {
        EVP_MD_CTX* md = EVP_MD_CTX_new();
        if (!md)
            return ::testing::AssertionFailure() << "EVP_MD_CTX_new failed";
        unsigned int n = 0;
        const bool ok = EVP_DigestInit_ex(md, EVP_sha256(), nullptr) == 1 &&
                        EVP_DigestUpdate(md, payload.data(), payload.size()) == 1 &&
                        EVP_DigestFinal_ex(md, digest, &n) == 1 && n == 32u;
        EVP_MD_CTX_free(md);
        if (!ok)
            return ::testing::AssertionFailure() << "SHA-256 of payload failed";
    }

    // DigestInfo DER prefix for SHA-256 (RFC 3447 §9.2, table A.2.4).
    static constexpr std::array<uint8_t, 19> kSha256DigestInfoPrefix = {0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60,
                                                                        0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                                                                        0x01, 0x05, 0x00, 0x04, 0x20};
    std::vector<uint8_t> signInput;
    signInput.reserve(kSha256DigestInfoPrefix.size() + 32);
    signInput.insert(signInput.end(), kSha256DigestInfoPrefix.begin(), kSha256DigestInfoPrefix.end());
    signInput.insert(signInput.end(), digest, digest + 32);

    const auto sigResult = plugin.sign(session, key, signInput, SignMechanism::RSA_PKCS);
    if (sigResult.outcome == SignResultOutcome::PinIncorrect || sigResult.outcome == SignResultOutcome::PinBlocked)
        ::LibreSCRS::Tests::E2E::g_pinFailed.store(true, std::memory_order_relaxed);
    if (!sigResult.ok())
        return ::testing::AssertionFailure() << "sign outcome != Ok (" << static_cast<int>(sigResult.outcome) << ")";
    if (sigResult.signature.empty())
        return ::testing::AssertionFailure() << "empty signature despite Ok outcome";

    using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
    using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

    const unsigned char* p = certDer.data();
    X509Ptr x{d2i_X509(nullptr, &p, static_cast<long>(certDer.size())), &X509_free};
    if (!x)
        return ::testing::AssertionFailure() << "d2i_X509 failed";
    EvpPkeyPtr pkey{X509_get_pubkey(x.get()), &EVP_PKEY_free};
    if (!pkey)
        return ::testing::AssertionFailure() << "X509_get_pubkey failed";
    EvpPkeyCtxPtr vctx{EVP_PKEY_CTX_new(pkey.get(), nullptr), &EVP_PKEY_CTX_free};
    if (!vctx || EVP_PKEY_verify_init(vctx.get()) != 1 ||
        EVP_PKEY_CTX_set_rsa_padding(vctx.get(), RSA_PKCS1_PADDING) != 1 ||
        EVP_PKEY_CTX_set_signature_md(vctx.get(), EVP_sha256()) != 1)
        return ::testing::AssertionFailure() << "verify context setup failed: " << opensslLastError();

    const int vres = EVP_PKEY_verify(vctx.get(), sigResult.signature.data(), sigResult.signature.size(), digest, 32);
    if (vres != 1)
        return ::testing::AssertionFailure() << "signature did not verify (sig " << firstHexBytes(sigResult.signature)
                                             << "); OpenSSL: " << opensslLastError();
    return ::testing::AssertionSuccess();
}

const char* pinKindName(PinKind kind)
{
    switch (kind) {
    case PinKind::Unknown:
        return "Unknown";
    case PinKind::UserPin:
        return "UserPin";
    case PinKind::SignPin:
        return "SignPin";
    case PinKind::Puk:
        return "Puk";
    case PinKind::Can:
        return "Can";
    }
    return "?";
}

// The reader, the whole ATR and every entry of the PIN list, on stdout: what
// an operator needs to read a retry counter off the card by hand. None of it
// is secret. The reference is printed as a number -- it is a std::uint8_t,
// which a stream would write as a character.
void printCardIdentity(const CardSession& session, const std::vector<PinStatusEntry>& pins)
{
    const auto& atr = session.atr();
    std::printf("reader = %s\n", session.readerName().c_str());
    std::printf("atr = %s\n", firstHexBytes(atr, atr.size()).c_str());
    for (const auto& entry : pins)
        std::printf("pin label = %s, kind = %s, pin reference = 0x%02X\n", entry.label.c_str(), pinKindName(entry.kind),
                    static_cast<unsigned int>(entry.id.reference));
    std::fflush(stdout);
}

} // namespace

// ---------------------------------------------------------------------------
// Fixture — suite-wide state so Test 6 and Test 7 sign on one card session.
// ---------------------------------------------------------------------------

class OpenSCFallbackPKS : public ::testing::Test
{
protected:
    static void SetUpTestSuite()
    {
        registry = std::make_unique<CardPluginService>(std::filesystem::path(PLUGIN_DIR));
        if (registry->plugins().empty()) {
            registry.reset();
            GTEST_SKIP() << "No plugins loaded from " << PLUGIN_DIR << " — check build";
        }

        const auto readers =
            LibreSCRS::SmartCard::Internal::PCSCConnection::listReaders().value_or(std::vector<std::string>{});
        if (readers.empty()) {
            registry.reset();
            GTEST_SKIP() << "No smart card readers found";
        }

        for (const auto& readerName : readers) {
            auto opened = CardSession::open(readerName);
            if (!opened.has_value())
                continue; // reader without card or transient PC/SC error → keep trying

            // findAllCandidates does the two-phase probe (ATR first, then
            // canHandleConnection AID probe), de-duped and sorted by
            // probePriority ascending. opensc-plugin (priority 800) claims
            // the PKS card via sc_pkcs15_bind through the upstream srbeid
            // driver. This fixture specifically tests the OpenSC fallback
            // path, so we accept only readers where the front candidate is
            // opensc-plugin — other cards (e.g., NAM CL claimed by emrtd
            // for display) are skipped here even if a plugin claims them.
            auto candidates = registry->findAllCandidates(opened->atr(), *opened);
            if (candidates.empty())
                continue;
            if (candidates.front()->pluginId() != "opensc")
                continue;

            session = std::move(*opened);
            plugin = candidates.front();
            return;
        }

        registry.reset();
        GTEST_SKIP() << "No reader returned a card with opensc-plugin as front "
                        "candidate — confirm PKS card is inserted";
    }

    static void TearDownTestSuite()
    {
        // Reset order: session before registry. Plugins owned by the
        // registry's shared_ptrs may hold per-session state via the unwrap
        // detail bridge; destroying the registry first could free the plugin
        // while the session it references is still live.
        session.reset();
        plugin.reset();
        registry.reset();
    }

    // Suite-wide state — initialized by SetUpTestSuite, shared across all
    // TEST_F cases in this fixture.
    static std::unique_ptr<CardPluginService> registry;
    static std::optional<CardSession> session;
    static std::shared_ptr<CardPlugin> plugin;
};

std::unique_ptr<CardPluginService> OpenSCFallbackPKS::registry;
std::optional<CardSession> OpenSCFallbackPKS::session;
std::shared_ptr<CardPlugin> OpenSCFallbackPKS::plugin;

// ---------------------------------------------------------------------------
// Test 1 — registry routed the card to opensc-plugin.
// ---------------------------------------------------------------------------

TEST_F(OpenSCFallbackPKS, Test01RegistryPicksOpenSCPlugin)
{
    ASSERT_NE(plugin, nullptr);
    EXPECT_EQ(plugin->pluginId(), "opensc")
        << "Expected opensc-plugin to claim PKS — got '" << plugin->pluginId() << "'";
}

// ---------------------------------------------------------------------------
// Test 2 — readCard returns populated token info (label).
// PIN state is surfaced via the typed CardPlugin::getPINList() override
// (PinStatusEntry vector), not via the readCard() data groups; this test
// exercises the token-info group only.
// ---------------------------------------------------------------------------

TEST_F(OpenSCFallbackPKS, Test02ReadCardReturnsTokenInfo)
{
    ASSERT_NE(plugin, nullptr);
    ASSERT_TRUE(session.has_value());

    auto result = plugin->readCard(*session);
    ASSERT_EQ(result.status, ReadResult::Status::Ok)
        << "readCard returned non-Ok status (status enum value " << static_cast<int>(result.status) << ")";
    ASSERT_TRUE(result.data.has_value()) << "readCard Status::Ok but data optional empty";

    const auto& data = *result.data;
    EXPECT_EQ(data.cardType, "opensc") << "cardType should identify opensc fallback";

    const auto tokenIt = std::ranges::find(data.groups, "token", &LibreSCRS::Plugin::CardFieldGroup::groupKey);
    ASSERT_NE(tokenIt, data.groups.end()) << "readCard did not produce a 'token' group";
    const auto& tokenGroup = *tokenIt;

    auto fieldByKey = [&](std::string_view key) -> const LibreSCRS::Plugin::CardField* {
        for (const auto& f : tokenGroup.fields) {
            if (f.key == key)
                return &f;
        }
        return nullptr;
    };

    const auto* labelField = fieldByKey("label");
    ASSERT_NE(labelField, nullptr) << "token group missing 'label' field";
    ASSERT_EQ(labelField->type, LibreSCRS::Plugin::FieldType::Text) << "label field is not FieldType::Text";
    EXPECT_FALSE(labelField->value.empty()) << "Token label empty";

    // serial_number is optional in PKCS#15 TokenInfo (PKS cards don't
    // populate it); if the plugin emits it, we still require it be
    // non-empty.
    const auto* serialField = fieldByKey("serial_number");
    if (serialField != nullptr) {
        if (serialField->type == LibreSCRS::Plugin::FieldType::Text) {
            EXPECT_FALSE(serialField->value.empty()) << "Token serial present but empty";
        }
    }
    // else: serial is optional per PKCS#15 spec (PKS cards omit it)
}

// ---------------------------------------------------------------------------
// Test 3 — readCertificates returns parseable X.509 DER.
// ---------------------------------------------------------------------------

TEST_F(OpenSCFallbackPKS, Test03ReadCertificatesReturnsParseableDER)
{
    ASSERT_NE(plugin, nullptr);
    ASSERT_TRUE(session.has_value());

    auto certs = plugin->readCertificates(*session);
    ASSERT_FALSE(certs.empty()) << "readCertificates returned zero certificates";

    for (size_t i = 0; i < certs.size(); ++i) {
        const auto& der = certs[i].derBytes;
        ASSERT_FALSE(der.empty()) << "cert[" << i << "] DER empty";

        const unsigned char* p = der.data();
        X509* x = d2i_X509(nullptr, &p, static_cast<long>(der.size()));
        ASSERT_NE(x, nullptr) << "cert[" << i << "] d2i_X509 failed. "
                              << "First bytes: " << firstHexBytes(der) << ". "
                              << "OpenSSL: " << opensslLastError();

        const X509_NAME* subj = X509_get_subject_name(x);
        ASSERT_NE(subj, nullptr) << "cert[" << i << "] has null subject";
        const int entryCount = X509_NAME_entry_count(subj);
        EXPECT_GT(entryCount, 0) << "cert[" << i << "] subject DN has zero RDN entries";

        X509_free(x);
    }
}

// ---------------------------------------------------------------------------
// Test 4 — PIN tries-left baseline. Refuses to run if already partially used.
// Latches g_pinFailed on failure so tests 6 and 7 SKIP.
// ---------------------------------------------------------------------------

TEST_F(OpenSCFallbackPKS, Test04PinRetryBaseline)
{
    SKIP_IF_PIN_FAILED();
    ASSERT_NE(plugin, nullptr);
    ASSERT_TRUE(session.has_value());

    // The user PIN's entry in the PIN list (the first entry when none is
    // classified as the user PIN).
    const auto pins = plugin->getPINList(*session);
    std::optional<int> triesOpt;
    for (const auto& entry : pins) {
        if (entry.kind == LibreSCRS::Plugin::PinKind::UserPin) {
            triesOpt = entry.retriesLeft;
            break;
        }
    }
    if (!triesOpt && !pins.empty())
        triesOpt = pins.front().retriesLeft;
    if (!triesOpt.has_value()) {
        // A nullopt retry count here is not a card failure (this is a non-PIN
        // GET_INFO read, no lockout): on a dev box with a PKS card seated but
        // OPENSC_CONF unset, the srbeid driver is unwired so the count is
        // simply unreadable. Skip rather than hard-fail — mirrors the effective
        // driver-wiring guard the PIN-consuming Test06/Test07 rely on. When the
        // driver IS wired the count is readable and the assertions below still
        // apply (we do NOT weaken them in that case).
        if (const char* conf = std::getenv("OPENSC_CONF"); !conf || *conf == '\0')
            GTEST_SKIP() << "the PIN list reported no retry count and OPENSC_CONF is unset — "
                            "srbeid driver "
                            "unwired, PIN retry count unreadable; skipping baseline";
        FAIL() << "the PIN list reported no retry count — plugin did not report a PIN retry "
                  "count "
                  "(OPENSC_CONF is set, so the srbeid driver should be wired)";
    }
    if (*triesOpt < 3) {
        ::LibreSCRS::Tests::E2E::g_pinFailed.store(true, std::memory_order_relaxed);
        FAIL() << "PIN tries-left baseline is " << *triesOpt
               << " (expected 3) — card partially used; refusing to run PIN-consuming tests";
    }
    EXPECT_EQ(*triesOpt, 3) << "PKS baseline PIN retry count should be 3";
}

// ---------------------------------------------------------------------------
// Test 6 — sign with the first certificate's key; verify signature against the
// matching cert's public key. The PIN is deposited and presented inside the
// sign's own card transaction; a refused PIN latches g_pinFailed.
// SKIPs if LIBRESCRS_TEST_PIN unset, if g_pinFailed is latched, or if the
// plugin does not report at least 3 tries left (DEPOSIT_PIN_OR_SKIP) -- it
// does not lean on Test04 having run.
//
// OpenSC plugin's sign passes `data` verbatim into sc_pkcs15_compute_signature
// with RSA_PAD_PKCS1 padding, so the caller must hand it a DigestInfo-wrapped
// hash. We compute SHA-256("test"), prepend the SHA-256 DigestInfo DER prefix,
// then sign that. Verification uses EVP_PKEY_verify with RSA_PKCS1_PADDING +
// SHA-256 md, which expects the raw hash and a PKCS#1 v1.5 signature over
// DigestInfo — matching what we just produced.
// ---------------------------------------------------------------------------

TEST_F(OpenSCFallbackPKS, Test06SignRSAAuthKeyProducesValidSignature)
{
    SKIP_IF_PIN_FAILED();
    ASSERT_NE(plugin, nullptr);
    ASSERT_TRUE(session.has_value());

    const auto pins = plugin->getPINList(*session);
    printCardIdentity(*session, pins);

    const char* pin = std::getenv("LIBRESCRS_TEST_PIN");
    if (!pin || *pin == '\0')
        GTEST_SKIP() << "LIBRESCRS_TEST_PIN not set";

    const auto certs = plugin->readCertificates(*session);
    ASSERT_FALSE(certs.empty());
    const auto keys = plugin->readKeys(*session);
    const auto* firstKey = ::LibreSCRS::Tests::E2E::pinProtectedKeyOf(keys, certs.front());
    ASSERT_NE(firstKey, nullptr) << "the first certificate names no key a PIN protects";
    const auto& firstCertDer = certs.front().derBytes;
    DEPOSIT_PIN_OR_SKIP(*plugin, *session, pins, *firstKey->pin, pin, nullptr);

    const std::vector<uint8_t> payload = {'t', 'e', 's', 't'};

    // SHA-256(payload)
    unsigned char digest[32];
    {
        EVP_MD_CTX* md = EVP_MD_CTX_new();
        ASSERT_NE(md, nullptr);
        ASSERT_EQ(EVP_DigestInit_ex(md, EVP_sha256(), nullptr), 1);
        ASSERT_EQ(EVP_DigestUpdate(md, payload.data(), payload.size()), 1);
        unsigned int n = 0;
        ASSERT_EQ(EVP_DigestFinal_ex(md, digest, &n), 1);
        ASSERT_EQ(n, 32u);
        EVP_MD_CTX_free(md);
    }

    // DigestInfo DER prefix for SHA-256 (RFC 3447 §9.2, table A.2.4)
    static constexpr std::array<uint8_t, 19> kSha256DigestInfoPrefix = {0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60,
                                                                        0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                                                                        0x01, 0x05, 0x00, 0x04, 0x20};
    std::vector<uint8_t> signInput;
    signInput.reserve(kSha256DigestInfoPrefix.size() + 32);
    signInput.insert(signInput.end(), kSha256DigestInfoPrefix.begin(), kSha256DigestInfoPrefix.end());
    signInput.insert(signInput.end(), digest, digest + 32);

    const auto sigResult = plugin->sign(*session, firstKey->id, signInput, SignMechanism::RSA_PKCS);
    if (sigResult.outcome == SignResultOutcome::PinIncorrect || sigResult.outcome == SignResultOutcome::PinBlocked) {
        ::LibreSCRS::Tests::E2E::g_pinFailed.store(true, std::memory_order_relaxed);
        FAIL() << "the card refused the PIN; all subsequent PIN-consuming tests will SKIP";
    }
    ASSERT_TRUE(sigResult.ok()) << "sign returned outcome != Ok (outcome enum value "
                                << static_cast<int>(sigResult.outcome) << ")";
    ASSERT_FALSE(sigResult.signature.empty()) << "sign returned empty signature despite Ok outcome";
    EXPECT_EQ(sigResult.signature.size(), 256u)
        << "RSA-2048 signature expected 256 bytes, got " << sigResult.signature.size();

    // Parse cert + extract public key. RAII wrappers ensure the OpenSSL
    // handles are freed even when an intermediate ASSERT triggers an early
    // return from this TEST_F body (gtest's fatal-assertion semantics).
    using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
    using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

    const unsigned char* p = firstCertDer.data();
    X509Ptr x{d2i_X509(nullptr, &p, static_cast<long>(firstCertDer.size())), &X509_free};
    ASSERT_NE(x.get(), nullptr);
    EvpPkeyPtr pkey{X509_get_pubkey(x.get()), &EVP_PKEY_free};
    ASSERT_NE(pkey.get(), nullptr);

    // EVP_PKEY_verify with RSA_PKCS1_PADDING + SHA-256 md expects the raw hash
    // and a PKCS#1 v1.5 signature over the DigestInfo. Matches our signInput.
    EvpPkeyCtxPtr vctx{EVP_PKEY_CTX_new(pkey.get(), nullptr), &EVP_PKEY_CTX_free};
    ASSERT_NE(vctx.get(), nullptr);
    ASSERT_EQ(EVP_PKEY_verify_init(vctx.get()), 1);
    ASSERT_EQ(EVP_PKEY_CTX_set_rsa_padding(vctx.get(), RSA_PKCS1_PADDING), 1);
    ASSERT_EQ(EVP_PKEY_CTX_set_signature_md(vctx.get(), EVP_sha256()), 1);

    const int vres = EVP_PKEY_verify(vctx.get(), sigResult.signature.data(), sigResult.signature.size(), digest, 32);
    EXPECT_EQ(vres, 1) << "Signature did not verify. "
                       << "Signature first bytes: " << firstHexBytes(sigResult.signature) << ". "
                       << "Payload: 'test'. "
                       << "Key: " << firstKey->label << ". "
                       << "OpenSSL: " << opensslLastError();
}

// ---------------------------------------------------------------------------
// Test 7 — single-session bridge regression (2026-06-12 HW smoke).
//
// Before the bridge, the opensc plugin opened its OWN second libopensc
// connection; a raw sign on that path could corrupt pcscd state so EVERY
// subsequent CardSession::open failed ("Could not establish the card channel")
// until pcscd was restarted, and the sign itself intermittently failed because
// nothing serialised the second connection against the agent's held session.
//
// With the bridge there is exactly one connection. This test signs five times
// in a row (each verified against the cert pubkey) and then confirms a FRESH
// CardSession::open on the same reader still succeeds — the direct
// no-session-corruption check. The PIN is deposited as in Test06, under the
// same guard, and the loop stops at the first sign that fails: the deposit
// outlives a refused PIN, so another sign would present it again.
// SKIPs if LIBRESCRS_TEST_PIN unset, if g_pinFailed is latched, or if the
// plugin does not report at least 3 tries left.
// ---------------------------------------------------------------------------

TEST_F(OpenSCFallbackPKS, Test07BridgedSignRepeatsWithoutSessionCorruption)
{
    SKIP_IF_PIN_FAILED();
    ASSERT_NE(plugin, nullptr);
    ASSERT_TRUE(session.has_value());

    const auto pins = plugin->getPINList(*session);
    printCardIdentity(*session, pins);

    const char* pin = std::getenv("LIBRESCRS_TEST_PIN");
    if (!pin || *pin == '\0')
        GTEST_SKIP() << "LIBRESCRS_TEST_PIN not set";

    const auto certs = plugin->readCertificates(*session);
    ASSERT_FALSE(certs.empty());
    const auto keys = plugin->readKeys(*session);
    const auto* firstKey = ::LibreSCRS::Tests::E2E::pinProtectedKeyOf(keys, certs.front());
    ASSERT_NE(firstKey, nullptr) << "the first certificate names no key a PIN protects";
    const std::vector<std::uint8_t> certDer = certs.front().derBytes;
    DEPOSIT_PIN_OR_SKIP(*plugin, *session, pins, *firstKey->pin, pin, nullptr);

    const std::string readerName = session->readerName();

    // Five back-to-back signs, each fully verified. Pre-bridge this loop would
    // wedge the card session partway through.
    for (int i = 0; i < 5; ++i) {
        const auto signedOnce = signVerifyOnce(*plugin, *session, firstKey->id, certDer);
        EXPECT_TRUE(signedOnce) << "bridged sign iteration " << i << " of 5 failed";
        if (!signedOnce)
            break;
    }

    // The card must remain openable — a fresh connection on the same reader
    // succeeds (this is exactly what failed pre-bridge until a pcscd restart).
    auto reopened = CardSession::open(readerName);
    EXPECT_TRUE(reopened.has_value())
        << "CardSession::open('" << readerName
        << "') failed after five signs — session corruption regressed (would need a pcscd restart)";
}

// ---------------------------------------------------------------------------
// RSASSA-PSS over a SHA-256 digest, with the first key the plugin reports as
// signing it (KeyData::canSignPss); the signature is checked with the
// certificate's public key and must carry a salt exactly as long as the hash.
//
// Test04's baseline is one a card without a readable retry counter cannot
// pass, so this case accepts the operator's LIBRESCRS_TEST_PIN_TRIES_LEFT
// where the plugin reports no counter: it sends a PIN only when the tries
// left are known and at least 3 (DEPOSIT_PIN_OR_SKIP), and otherwise latches
// g_pinFailed and SKIPs. It prints what the operator needs before any of
// that, so a run without LIBRESCRS_TEST_PIN shows it.
// SKIPs without a card, without such a key, without LIBRESCRS_TEST_PIN, or
// with g_pinFailed latched.
// ---------------------------------------------------------------------------

TEST_F(OpenSCFallbackPKS, Test08SignRsaPssWithAKeyReportedForIt)
{
    SKIP_IF_PIN_FAILED();
    ASSERT_NE(plugin, nullptr);
    ASSERT_TRUE(session.has_value());

    const auto pins = plugin->getPINList(*session);
    printCardIdentity(*session, pins);

    const auto certs = plugin->readCertificates(*session);
    const auto keys = plugin->readKeys(*session);
    const auto chosen = std::ranges::find_if(certs, [&keys](const LibreSCRS::Plugin::CertificateData& cert) {
        const auto* key = ::LibreSCRS::Tests::E2E::pinProtectedKeyOf(keys, cert);
        return key != nullptr && key->canSignPss;
    });
    if (chosen == certs.end())
        GTEST_SKIP() << "no certificate on this card has a key the plugin signs RSASSA-PSS with";

    const char* pin = std::getenv("LIBRESCRS_TEST_PIN");
    if (!pin || *pin == '\0')
        GTEST_SKIP() << "LIBRESCRS_TEST_PIN not set";

    const std::vector<std::uint8_t> payload = {'t', 'e', 's', 't'};
    std::vector<std::uint8_t> digest(32);
    unsigned int digestLength = 0;
    ASSERT_EQ(EVP_Digest(payload.data(), payload.size(), digest.data(), &digestLength, EVP_sha256(), nullptr), 1);
    ASSERT_EQ(digestLength, 32U);

    using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
    using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    const unsigned char* p = chosen->derBytes.data();
    X509Ptr x{d2i_X509(nullptr, &p, static_cast<long>(chosen->derBytes.size())), &X509_free};
    ASSERT_NE(x.get(), nullptr);
    EvpPkeyPtr pkey{X509_get_pubkey(x.get()), &EVP_PKEY_free};
    ASSERT_NE(pkey.get(), nullptr);

    const auto* chosenKey = ::LibreSCRS::Tests::E2E::pinProtectedKeyOf(keys, *chosen);
    ASSERT_NE(chosenKey, nullptr);
    DEPOSIT_PIN_OR_SKIP(*plugin, *session, pins, *chosenKey->pin, pin, std::getenv("LIBRESCRS_TEST_PIN_TRIES_LEFT"));
    const auto sigResult = plugin->sign(*session, chosenKey->id, digest, SignMechanism::RSA_PSS_SHA256);
    if (sigResult.outcome == SignResultOutcome::PinIncorrect || sigResult.outcome == SignResultOutcome::PinBlocked) {
        ::LibreSCRS::Tests::E2E::g_pinFailed.store(true, std::memory_order_relaxed);
        FAIL() << "the card refused the PIN; all subsequent PIN-consuming tests will SKIP";
    }
    ASSERT_TRUE(sigResult.ok()) << "sign returned outcome != Ok (outcome enum value "
                                << static_cast<int>(sigResult.outcome) << ")";
    EXPECT_EQ(sigResult.signature.size(), static_cast<std::size_t>(EVP_PKEY_get_size(pkey.get())))
        << "an RSASSA-PSS signature is one block of the modulus length";

    EXPECT_TRUE(LibreSCRS::Tests::rsaPssVerify(pkey.get(), EVP_sha256(), EVP_sha256(), RSA_PSS_SALTLEN_DIGEST, digest,
                                               sigResult.signature))
        << "not RSASSA-PSS with a salt as long as the hash. Signature first bytes: "
        << firstHexBytes(sigResult.signature) << ". OpenSSL: " << opensslLastError();
    EXPECT_FALSE(LibreSCRS::Tests::rsaPssVerify(pkey.get(), EVP_sha256(), EVP_sha256(), 0, digest, sigResult.signature))
        << "the check does not tell a salt of the hash's length from none";
}
