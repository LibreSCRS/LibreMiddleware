// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#ifndef LIBRESCRS_INTERNAL_BUILD
#error "This header is internal to LibreMiddleware. Public API: <LibreSCRS/...>"
#endif

#pragma once

#include "ecdsa_signature.h"
#include "pkcs15_types.h"

#include <smartcard/secure_buffer.h>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace LibreSCRS::SecureChannel {
class ISecureChannel;
}

namespace LibreSCRS::SmartCard::Internal {
struct APDUResponse;
}

namespace pkcs15 {

class PKCS15Card
{
public:
    explicit PKCS15Card(LibreSCRS::SecureChannel::ISecureChannel& channel);

    bool probe();        // Try AID SELECT, then EF.DIR fallback
    bool selectApplet(); // Re-select using the method that worked in probe()

    PKCS15Profile readProfile();
    TokenInfo readTokenInfo(); // Lightweight: reads only EF(TokenInfo), no certs/keys/PINs
    /// @brief The certificate one EF.CDF record names, as the card holds it.
    ///
    /// @return The file's bytes; empty when the record names no file (an
    ///         empty path, or one that is not pairs of bytes: no command is
    ///         sent then), or the card does not have the file or yields
    ///         nothing from it. Why an answer is empty is in
    ///         @ref certificateReadStatus.
    /// @throws std::runtime_error when the reader or the channel fails -- a
    ///         failed exchange is not an absent certificate.
    std::vector<uint8_t> readCertificate(const CertificateInfo& cert);
    /// What ended the last @ref readCertificate, read like
    /// @ref publicKeyReadStatus: @c 9000 when it returned the certificate,
    /// sent no command because the record names no file, or the file was
    /// there and held nothing; the card's status word when it refused the
    /// file's SELECT or its first READ BINARY (@c 6A82: the card has no such
    /// file); @c 0 when the application could not be selected. Only @c 9000
    /// and @c 6A82 say the card has no such certificate -- any other refusal
    /// says nothing about it.
    [[nodiscard]] uint16_t certificateReadStatus() const noexcept
    {
        return lastCertificateStatus;
    }
    /// @brief The public key one EF.PuKDF record names, undecoded.
    ///
    /// A record that carries the key itself is answered with
    /// @c PublicKeyInfo::value -- the parser's DER re-encoding of the element
    /// in the record -- with no command sent. Otherwise the file at
    /// @c PublicKeyInfo::path is selected and read to its end, the way
    /// @ref readCertificate reads a certificate, and its bytes are returned as
    /// read. What encoding the card chose is the caller's to find out.
    ///
    /// @return The key's bytes; empty when the record names neither a value
    ///         nor a file (no command is sent then), or the card does not
    ///         have the file (e.g. @c 6A82) or yields nothing from it. Why an
    ///         answer is empty is in @ref publicKeyReadStatus.
    /// @throws std::runtime_error when the reader or the channel fails -- a
    ///         failed exchange is not an absent key.
    [[nodiscard]] std::vector<uint8_t> readPublicKey(const PublicKeyInfo& key);
    /// What ended the last @ref readPublicKey: @c 9000 when it returned the
    /// key, sent no command, or the file was there and held nothing; the
    /// card's status word when it refused the file's SELECT or its first READ
    /// BINARY (@c 6A82: the card has no such file); @c 0 when the application
    /// could not be selected. Only @c 6A82 says the card has no copy -- any
    /// other refusal (@c 6982, @c 6985, @c 6F00 ...) says nothing about it.
    [[nodiscard]] uint16_t publicKeyReadStatus() const noexcept
    {
        return lastPublicKeyStatus;
    }
    /// The path of the PKCS#15 application as the card's EF.DIR gave it to
    /// @ref probe, 3F00 first. Empty when the application is selected by its
    /// AID -- the card was never asked where it lives -- and so always empty
    /// on an object @ref probe was not run on, whatever the card's EF.DIR
    /// holds.
    [[nodiscard]] const std::vector<uint8_t>& applicationPath() const noexcept
    {
        return pkcs15Path;
    }
    PinResult verifyPIN(const PinInfo& pin, std::string_view pinValue);
    PinResult changePIN(const PinInfo& pin, std::string_view oldPin, std::string_view newPin);
    /// @brief RESET RETRY COUNTER (unblock).
    ///
    /// Mirrors changeReferenceData's select/transmit/SW-map shape, swapping
    /// in the RESET RETRY COUNTER builder.
    ///
    /// @param pin    The PUK-protected PIN being unblocked.
    /// @param puk    Current PUK value. NOT run through encodePIN: it
    ///               belongs to a DIFFERENT credential (the PUK) whose
    ///               storedLength/padChar are not carried by @p pin, so
    ///               padding it under the target PIN's own AODF attributes
    ///               would risk corrupting the secret — the raw bytes
    ///               travel as-is.
    /// @param newPin New PIN value; may be empty for reset-only unblock
    ///               styles. Like @p puk, NOT run through encodePIN.
    /// @param p1     RESET RETRY COUNTER P1. Caller-supplied: the
    ///               pkcs15-plugin resolves it from the family quirk
    ///               table's per-unblock-style row — never hardcoded here.
    /// @return The resulting PinResult (retriesLeft attributed to the PUK).
    PinResult resetRetryCounter(const PinInfo& pin, std::string_view puk, std::string_view newPin, uint8_t p1);
    /// @brief CHANGE REFERENCE DATA (transport-PIN activation).
    ///
    /// Shared select/transmit/SW-map body for the ordinary change and the
    /// activation forms — changePIN delegates here with P1=0x00. Unlike
    /// resetRetryCounter, @p oldValue and @p newValue belong to THIS SAME
    /// credential (the transport-born SIGN PIN activating to its holder
    /// value, not a cross-credential PUK/newPin pair), so both run through
    /// encodePIN under @p pin's own storedLength/padChar — exactly like
    /// changePIN's oldPin/newPin.
    ///
    /// @param pin      The transport-born PIN being activated.
    /// @param oldValue Transport PIN value. May be empty for the P1=0x01
    ///                 prior-auth form (the transport value was already
    ///                 consumed by a preceding VERIFY): the old-data block
    ///                 is omitted entirely in that case, NOT padded to
    ///                 storedLength — padding would send a bogus
    ///                 padChar-filled block instead of the ISO command's
    ///                 true "old absent" shape.
    /// @param newValue Holder's new PIN value.
    /// @param p1       CHANGE REFERENCE DATA P1. Caller-supplied: the
    ///                 pkcs15-plugin resolves it from the family quirk
    ///                 table's transportChangeP1 row — never hardcoded
    ///                 here.
    /// @return The resulting PinResult.
    PinResult changeReferenceData(const PinInfo& pin, std::string_view oldValue, std::string_view newValue, uint8_t p1);
    /// @brief ISO ACTIVATE (INS 0x44) for the deactivated SIGN key.
    ///
    /// Mirrors resetRetryCounter/changeReferenceData's select/path/transmit
    /// shape: selects the applet then navigates to @p signPin's own DF —
    /// the SIGN key lives alongside its guarding PIN in the signature DF —
    /// before transmitting.
    ///
    /// @param signPin The SIGN PIN guarding the key's DF (selects the path;
    ///                not itself VERIFYed here — the caller VERIFYs
    ///                separately).
    /// @param p1      ACTIVATE P1. Caller-supplied: the pkcs15-plugin
    ///                resolves it from the family quirk table's
    ///                keyActivate row — never hardcoded here.
    /// @param p2      ACTIVATE P2. Same provenance as @p p1.
    /// @return The resulting PinResult. Unlike
    ///         verifyPIN/changePIN/resetRetryCounter/changeReferenceData,
    ///         ACTIVATE carries no PIN-retry-shaped SW semantics of its own
    ///         (retriesLeft/blocked stay at their sentinel defaults in the
    ///         returned PinResult): @c 9000 is a fresh activation and
    ///         @c 6985 is the idempotent already-active case — BOTH are
    ///         reported as @c success so the caller can map either to an
    ///         already-succeeded outcome; anything else is a failure.
    PinResult activate(const PinInfo& signPin, uint8_t p1, uint8_t p2);
    int getPINTriesLeft(const PinInfo& pin);
    // Read the credential's full DOCP counters. Non-9000 / parse miss ⇒ all
    // absent (graceful). Read-only; never decrements a counter.
    CredentialCounters readCounters(const PinInfo& pin);
    // @p accepts judges every signature the card returns, as the card wrote
    // it: one it refuses is not returned and the next attempt is tried. It is
    // required -- an empty one throws std::invalid_argument before anything
    // reaches the card, so no PIN is presented for a signature nobody checks.
    std::vector<uint8_t> sign(const PrivateKeyInfo& key, std::string_view pin, const PinInfo& pinInfo,
                              const std::vector<uint8_t>& digestInfo, const std::vector<uint8_t>& rawData,
                              SignScheme scheme, const EcdsaRawCheck& accepts);
    // Whether the last sign() tried every attempt, got at least one signature
    // from the card, and its judge accepted none. False after a signature the
    // judge accepted, when the card answered none, and when sign() was cut
    // short -- a refused PIN, a reader failure, a judge that threw.
    [[nodiscard]] bool signatureRefused() const noexcept
    {
        return lastSignatureRefused;
    }
    /// The card's refusal of the PIN the last @ref sign presented: a wrong
    /// PIN (63Cx) or a blocked one (6983). @c std::nullopt when the card
    /// accepted it or never answered with a refusal -- so an empty signature
    /// that carries no refusal is a failure the PIN did not cause.
    [[nodiscard]] const std::optional<PinResult>& pinRefusal() const noexcept
    {
        return lastPinRefusal;
    }

private:
    struct KeyRefInfo
    {
        uint8_t keyTag;
        std::vector<uint8_t> keyRefData;
    };
    static KeyRefInfo resolveKeyRef(const PrivateKeyInfo& key);
    std::vector<uint8_t> tryMsePso(uint8_t sigAlgo, const KeyRefInfo& keyRef, const std::vector<uint8_t>& psoData,
                                   uint16_t expectedSigLen, uint16_t& lastSW);
    /// @brief MSE:Set CT with an OID-style algorithm reference (DO 80 with a
    ///        full BSI TR-03110 / ISO 7816-8 OID instead of the legacy 1-byte
    ///        algo). Required by certain IAS-ECC hash-on-card SSCDs (e.g.
    ///        SCE 8.0-C2V0) and other BSI-aligned QSCD cards which reject
    ///        the single-byte form.
    std::vector<uint8_t> tryMsePsoOid(std::span<const uint8_t> algoOid, const KeyRefInfo& keyRef,
                                      const std::vector<uint8_t>& psoData, uint16_t expectedSigLen, uint16_t& lastSW);
    static LibreSCRS::SmartCard::Internal::SecureBuffer encodePIN(std::string_view pin, const PinInfo& pinInfo);
    // Fold one inline VERIFY answer into lastPinRefusal: a refusal (wrong or blocked PIN) sets it, success clears
    // it, an answer that is no verdict on the PIN leaves it.
    void recordPinRefusal(const LibreSCRS::SmartCard::Internal::APDUResponse& resp);
    // Returns: 1=success, 0=PIN refused (wrong 0x63Cx or blocked 0x6983), -1=other failure
    int verifyPinInline(const PinInfo& pinInfo, const LibreSCRS::SmartCard::Internal::SecureBuffer& pinData);
    // VERIFY on the PIN's reference and, when the card does not know it and
    // the profile allows it, on the reference without the local bit. With
    // @p pinData null it is the status form (no PIN sent). Returns the card's
    // verdict on the PIN, or nothing when neither reference produced one.
    std::optional<PinResult> verifyLadder(const PinInfo& pin,
                                          const LibreSCRS::SmartCard::Internal::SecureBuffer* pinData);
    static std::vector<uint8_t> extractRawHash(const std::vector<uint8_t>& digestInfo);
    bool selectByPath(std::span<const uint8_t> path, uint8_t selectP2 = 0x00);
    std::vector<uint8_t> readSelectedFile();
    bool probeViaEfDir(); // EF.DIR fallback: read MF/2F00, find PKCS#15 path

    LibreSCRS::SecureChannel::ISecureChannel& channel;
    std::vector<uint8_t> pkcs15Path;         // Path discovered from EF.DIR (empty = use AID)
    uint8_t fileSelectP2 = 0x00;             // Discovered during probe/first selectByPath
    std::optional<PinResult> lastPinRefusal; // Set by verifyPinInline; see pinRefusal()
    bool lastSignatureRefused = false;       // Set by sign(); see signatureRefused()
    // The status word that made the last selectByPath fail (0 for a path it
    // could not walk), or cut the last readSelectedFile short; 9000 otherwise.
    uint16_t lastFileStatus = 0x9000;
    uint16_t lastPublicKeyStatus = 0x9000;   // Set by readPublicKey(); see publicKeyReadStatus()
    uint16_t lastCertificateStatus = 0x9000; // Set by readCertificate(); see certificateReadStatus()
};

} // namespace pkcs15
