// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

#include "rsa_test_key.h"
#include "signing_stub_plugin.h"

#include <LibreSCRS/Plugin/KeyData.h>

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <vector>
#include <utility>

namespace LibreSCRS::TestSupport {

/// A PKI card plugin whose one key lives in memory: readCertificates reports
/// its self-signed certificate, readKeys the key under the identity of that
/// certificate's public key, and sign answers with a real RSA PKCS#1 v1.5
/// signature -- over the raw message for RSA_SHA256, over the given DigestInfo
/// for RSA_PKCS -- so a document the signing engine produces through it
/// verifies with that certificate. Every call is still recorded.
///
/// With @ref signsWithAnotherKey set it plays a plugin that is wrong about the
/// card: the certificate and readKeys still describe the one key, and sign
/// answers Ok with a valid signature of a second key.
class SoftKeyPlugin : public SigningStubPlugin
{
    RsaTestKey key; // first: certDer is copied from it

public:
    explicit SoftKeyPlugin(RsaTestKey signer = makeRsaTestKey("Soft Key Signer"))
        : key(std::move(signer)), certDer(key.certDer)
    {
        const auto canonical = LibreSCRS::Plugin::CanonicalPublicKey::fromCertificate(certDer);
        if (!canonical)
            throw std::runtime_error("the soft key's certificate has no canonical key");
        LibreSCRS::Plugin::KeyData described = syntheticKey();
        described.id = canonical->id;
        described.publicKey = canonical->spki;
        described.keyInfo = canonical->info;
        described.label = "Soft Key Signer";
        keys = {described};
        respond = [this](const SignCall& call) { return signWithTheKey(call); };
    }

    /// The one key, as readKeys reports it.
    [[nodiscard]] const LibreSCRS::Plugin::KeyData& keyData() const
    {
        return keys.front();
    }

    std::vector<LibreSCRS::Plugin::CertificateData>
    doReadCertificates(LibreSCRS::SmartCard::CardSession&) const override
    {
        LibreSCRS::Plugin::CertificateData c;
        c.label = "Soft Key Signer";
        c.derBytes = certDer;
        c.pairing = LibreSCRS::Plugin::Pairing::CardDeclared;
        c.key = keys.front().id;
        return {c};
    }

    std::vector<std::uint8_t> certDer;

    /// Sign with a key the certificate and readKeys do not describe.
    bool signsWithAnotherKey = false;

private:
    mutable std::optional<RsaTestKey> anotherKey; // made on first use

    [[nodiscard]] const RsaTestKey& signingKey() const
    {
        if (!signsWithAnotherKey)
            return key;
        if (!anotherKey)
            anotherKey = makeRsaTestKey("Another Key");
        return *anotherKey;
    }

    LibreSCRS::Plugin::SignResult signWithTheKey(const SignCall& call) const
    {
        LibreSCRS::Plugin::SignResult r;
        r.outcome = LibreSCRS::Plugin::SignResultOutcome::NotImplemented;
        if (keys.empty() || call.key != keys.front().id) {
            r.outcome = LibreSCRS::Plugin::SignResultOutcome::PluginError;
            return r;
        }
        if (call.mechanism == LibreSCRS::Plugin::SignMechanism::RSA_SHA256)
            r.signature = signingKey().signPkcs1(EVP_sha256(), call.data);
        else if (call.mechanism == LibreSCRS::Plugin::SignMechanism::RSA_PKCS)
            r.signature = signingKey().signPkcs1(nullptr, call.data);
        else
            return r;
        r.outcome = r.signature.empty() ? LibreSCRS::Plugin::SignResultOutcome::PluginError
                                        : LibreSCRS::Plugin::SignResultOutcome::Ok;
        return r;
    }
};

} // namespace LibreSCRS::TestSupport
