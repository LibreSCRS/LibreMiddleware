# LibreMiddleware Changelog

Notable user-visible changes per release. Format follows
[Keep a Changelog](https://keepachangelog.com/) loosely.

## [Unreleased] — 5.0.0

### Added

- **A card key has one name: the fingerprint of its public key. A PIN has
  one too: its reference and scope.** Until now a host named a key by a
  plugin-defined handle, by the card's own object identifier or by a label,
  and a PIN by its label — names that two keys, two PINs or two cards can
  share. The plugin interface now carries identities instead, in three new
  headers (`<LibreSCRS/Plugin/KeyIdentity.h>`, `<LibreSCRS/Plugin/KeyData.h>`,
  `<LibreSCRS/Plugin/SignatureCheck.h>`):
  - `KeyId` is the SHA-256 of the key's SubjectPublicKeyInfo in one canonical
    encoding. `CanonicalPublicKey` is the one place that encoding is made —
    from a SubjectPublicKeyInfo, a certificate, a PKCS#1 `RSAPublicKey` or an
    EC point with its curve — so the same key gives the same `KeyId` whatever
    form the card stores it in. An input that does not decode, or whose
    algorithm has no canonical form, is a `CanonicalPublicKey::Error`
    (`Malformed` / `UnsupportedAlgorithm`), never a guess.
  - `CardPlugin::readKeys` returns one `KeyData` per key the plugin can name:
    its `KeyId`, public key, algorithm and size, label, how it is protected
    (`KeyProtection`: by a named PIN, by no PIN object, or unknown) and what
    the plugin will do with it (`canSign`, `canDecipher`, `canDerive`,
    `canSignPss`, `alwaysAuthenticate`). A key whose public key cannot be
    obtained has no name and is not listed.
  - `PinId` is the reference byte the card declares for a PIN plus its
    `PinScope` (`Global`, `Application`, or `Df` with the path of that DF),
    so the same reference in two directories is two PINs. Each
    `PinStatusEntry` carries its `id`, the PIN that unblocks it
    (`unblockedBy`) and the keys it protects (`protects`).
  - `Pairing` says how a certificate relates to a key, decided by public key:
    `Proven` when the card holds its own copy of the key's public key and it
    equals the certificate's, `CardDeclared` when the card has no such copy
    and the pair is the one it files together, `KeyMismatch` when the card's
    own copy differs, `NoKey` otherwise. `CertificateData::pairing` carries
    it, `CertificateData::key` the paired `KeyId`, and `offersKey()` is the
    one rule for "this certificate's key can be used".
  - `signatureVerifies` checks a signature in the form `CardPlugin::sign`
    returns against a public key, for every `SignMechanism`.
    `SignResultOutcome::KeyMismatch` (appended) is what `sign` answers when
    the card returned a signature the named key does not verify.
  - `CardPlugin::depositPin` deposits the value of one PIN, by `PinId`, for
    the plugin to present inside a later operation with a key that PIN
    protects (`KeyData::pin`); a plugin presents only the value deposited
    under that id.
  - `CardPlugin::readKeyUse` reads the state of one key and of its PIN
    (`KeyUse`), where `readKeys` and `getPINList` read all of them. A host asks
    it before a signature or a decryption. It answers only when every read
    succeeded; without an answer the host makes the two listings. The OpenSC
    plugin has it for a card of the second applet-suite generation: on contact
    and under PACE alike, 4 commands where the key and its PIN share a
    directory and 5 where they do not. It opens no secure channel and asks for
    no card access number. For every other card and plugin it answers nothing
    and sends nothing.
  - The entry points this release adds name what they work on the same way:
    `CardPlugin::decipher` and `activateSigningKey` take a `KeyId`,
    `activateTransportPin` takes a `PinId`.
  - `Auth::ErrorKeys::publicKeyMalformed` and `publicKeyUnsupported` are the
    messages of the two `CanonicalPublicKey` failures.

- **The PKCS#15 plugin reads the state of PINs and keys from the card.** The
  plugin now recognises a card of the second applet-suite generation, and for
  that card what it publishes about a PIN or a key is what the card's own
  objects and access conditions say, read again on every call:
  - `PinStatusEntry::state` (transport mode included), `retriesLeft`,
    `retriesMax`, `usesLeft`, `usesMax`, `unblocksLeft`, `minLength` and
    `maxLength` come from the PIN's own object; `maxLength` is never above
    the length the card stores for the PIN. `canChange`, `activatable`,
    `unblockable`, `unblockedBy`, `unblockStyle` and `recovery` follow the
    card's access conditions: `activatable` is a PIN read in transport mode
    that the card lets the holder replace, and an unblock is offered only
    where the card shows a PIN of the holder that grants it, or, where it does
    not define what grants it, where its directory names that PIN.
  - `KeyData::activationPending` is set for the first time: `true` for a key
    the card reports as deactivated. `KeyData::activatable` is `true` when
    the card declares that the key's PIN may activate it. `false` in either
    field does not say the key is active. A key whose PIN object the card
    reports as not active has `KeyProtection::Unknown`.
  - `changePIN`, `activateTransportPin`, `unblockPIN` and
    `activateSigningKey` send the commands this card takes: the PIN or the
    unblocking code is presented first, and the change, the reset or the
    activation follows as one sequence in the DF of the object it works on.
    Each call reads the state first and answers `Unsupported` for what that
    state does not offer, before any value is presented, so a refused request
    spends no try. Once the card has accepted the value, a refusal of the
    command that follows carries no `retriesLeft`: it is no verdict on the
    PIN. `activateSigningKey` answers `Ok` only when the key, read again
    after the command, is active, and `KeyActivationFailed` otherwise.
  - Nothing is guessed. What the card did not answer stays unknown
    (`PinState::Unknown`, `false`, an empty counter). A PIN's and a key's own
    object is read again on every call. The objects that define an access
    condition are looked for once in a card session, within a time budget:
    an answer the budget cut short, or one the card refused, stays unproven
    for the rest of that card session, until the card is inserted again.
    Only the answer "referenced data not found" counts as the absence of an
    object; an object the card refuses to show, or an answer that does not
    read as an object, leaves the state unresolved.
  - `changePIN` and `activateTransportPin` present nothing for a PIN whose
    own object the call could not read whole: the answer is `PluginError`
    without `retriesLeft`, and the offer in the PIN list stays, because a
    card that did not answer has not said the PIN cannot change.
  - In `changePIN`, `activateTransportPin`, `unblockPIN` and
    `activateSigningKey` a PIN value is padded only where the card's
    directory record asks for it: it is filled up to the stored length with
    the pad character where the PIN's record sets the needs-padding flag, and
    goes out as given where the flag is clear. A record that sets the flag
    without a pad character or a stored length is refused before anything is
    sent. Signing presents the PIN as it does on every other card.
  - The object reads of one listing select the application once and a DF
    only when it is not the current one.

  The reads were measured on a card. The change, unblock and activation
  sequences follow the applet suite's documentation and have run against a
  scripted card only. A session under secure messaging is not read this way.
  Every other card behaves as before: same commands, same published records.

- **The OpenSC plugin reads the state of PINs and keys of the second applet
  suite from the card, and runs their life cycle steps.** Where the bundled
  OpenSC binds a card through its `srbeid2` driver, the plugin reads the
  card's own security data objects through that driver, on every call and
  without presenting a PIN:
  - `getPINList` publishes `PinStatusEntry::state` (transport mode and
    blocked included), the counters (`retriesLeft`, `retriesMax`, `usesLeft`,
    `usesMax`, `unblocksLeft`) and the lengths the card gives, and derives
    `canChange`, `activatable`, `unblockable`, `unblockedBy`, `unblockStyle`
    and `recovery` from the objects' access conditions by the same rules as
    the PKCS#15 plugin. The number a PIN's unblock condition or a key's
    activation condition names is asked once, in the DF of the object that
    names it, unless a PIN that was read grants it directly; the number of a
    change condition is not asked for. What that does not prove is not offered
    (a change granted only to another PIN keeps the family's answer). A counter the
    card did not give stays empty, and a PIN whose read failed is published
    as not read. The first read of a PIN or a key the card fails ends the
    reads of that call. `maxLength` is never above the directory's
    `storedLength`.
  - `KeyData::activationPending` is `true` for a key the card reports as
    deactivated, and `KeyData::activatable` when the card activates it for
    its PIN in normal mode; `activateSigningKey` runs only while that PIN is
    operational, as through the PKCS#15 plugin. A key
    the card reports as still being initialised, or as terminated, is
    offered for no operation.
  - `changePIN`, `activateTransportPin`, `unblockPIN` and
    `activateSigningKey` read the state afresh and run only what that reading
    offers (`Unsupported` otherwise). A value outside the lengths the card
    takes is refused before any command (`InvalidPin`), by the same rule as
    the PKCS#15 plugin (for a PIN whose record asks for padding, after the
    directory is read). Each is one card transaction: the directory where the
    record asks for padding, the DF of the object, for the activation the
    key's control part (a key that no longer waits for its activation gets no
    VERIFY), VERIFY, then CHANGE REFERENCE DATA with only the new value,
    RESET RETRY COUNTER, or the activation and a read of the key's life cycle
    back; then what the VERIFY granted is cleared. After an accepted VERIFY a
    refusal of the step is `PluginError` (or `KeyActivationFailed`) without
    `retriesLeft`, never a wrong PIN; a failed clearing after a step the card
    accepted does not change its outcome. A change whose PIN object could not
    be read whole is not sent (`PluginError`). A value is filled up to the
    directory's `storedLength` only where the record sets needs-padding, by
    the same rule as the PKCS#15 plugin. None of it writes into the objects
    OpenSC parsed from the card's directory.
  - A PIN object the card reports as not active is left out of the PIN
    list, and a key that names it has `KeyProtection::Unknown` -- through
    this plugin as through the PKCS#15 plugin.
  - Under secure messaging all of this is the same, over one PACE: a channel
    that is live on the session, whichever plugin opened it, carries every
    operation, on a session that began on the contact interface too. The DF
    of a certificate file is selected before the file, so every certificate
    is read. What a VERIFY granted is not cleared after a step. A listing in
    which the channel ends is made once more, without the questions about
    conditions. No step asks for PIN entry on the reader's keypad.
  - An unblock whose condition accepts the PUK is offered also where the
    condition names an alternative that is not read, through both plugins.
    Before, a signature PIN out of transport mode was listed without it.
  - A user PIN whose unblock condition names something the card does not show
    is offered to the PUK its directory record names, through both plugins,
    and the unblock takes a new value. Before, a holder who blocked that PIN
    was offered no way back. A condition the card does define still decides
    alone, and no other card family is affected.
  - A signature or a key agreement with a key behind a PIN is sent only with
    that PIN deposited for it, on both interfaces, as through the PKCS#15
    plugin.

  Where this applies: the driver recognises a card by its contactless ATR,
  and on contact by its ATR together with the applications its EF.DIR lists
  (see "Changed"). The OpenSC plugin, which ranks above the PKCS#15 plugin,
  is the one that now serves the card on both interfaces. On a real card over
  PACE one handshake carried the certificate and key listing, a passport read
  and signatures with both keys, and in a session of its own a PIN change. On
  contact, with no OpenSC configuration, the same ran, with extended reads,
  and so did a reset of a PIN's retry counter with the PUK on a PIN that was
  not blocked. Leaving transport mode and the activation of a key ran on a
  real card with an earlier version of the driver; as they are sent now they
  have run against a scripted card only. So have the fallback to short reads,
  an unblock carried out through the generic PKCS#15 plugin, and a
  first-generation card with the shared ATR. On a real card, on both
  interfaces, a blocked signature PIN was unblocked with the PUK and signed
  with its old value, and a blocked user PIN was unblocked with the PUK and a
  new value, and signed with it.
  For every other card the plugin is unchanged: a scripted characterization
  of those rows holds the commands the plugin sends and the records it
  publishes as they were before this change, apart from the repeated
  selection the probe no longer sends (see "Changed"). The bundled OpenSC
  under them moved to a newer upstream commit in this release (see
  "Changed"). Since that move a PIV card, a health card and
  first-generation identity cards were listed on real hardware, and a
  first-generation identity card signed.

- **No PIN that counts its uses is asked for its state with an empty
  VERIFY.** Asked while it stands verified, a card spends one of its uses on
  that question. The PKCS#15 plugin's fallback for `retriesLeft`, on a family
  whose counter reads are safe, now skips a PIN whose control part shows a
  use counter; `retriesLeft` then stays empty for it. The OpenSC plugin and
  the bundled driver never send that form for the second applet suite.

- **`ParsedCertificate::isQualifiedESignature()`.** True when the certificate
  is a qualified certificate for electronic signatures in the sense of ETSI EN
  319 412-5: its QCStatements extension carries QcCompliance and a QcType that
  lists esign, and its key usage has nonRepudiation. Read from the
  certificate alone, without a trusted-list check. A host uses it to tell the
  holder that a signature with the key is a qualified one.

- **RSA-PSS signatures through the OpenSC plugin:
  `SignMechanism::RSA_PSS_SHA256`, `RSA_PSS_SHA384`, `RSA_PSS_SHA512` and
  `KeyData::canSignPss`.** The three mechanisms are appended to
  `SignMechanism` (values 8, 9 and 10). Unlike `RSA_SHA*`, their input is the
  digest the caller computed (32, 48 or 64 bytes), not the raw message; the
  signature is RSASSA-PSS (RFC 8017) with MGF1 over the same hash and a salt as
  long as the digest, which is what TLS 1.3 client authentication asks for.
  `canSignPss` says, per key, whether the plugin will make such a
  signature with it, so a host offers RSA-PSS only where it will run. The
  OpenSC plugin reports it for an RSA signing key on a card whose driver
  offers the raw RSA operation for the key's size (the OpenSC drivers for the
  Serbian CardEdge eID and for PIV cards declare it): OpenSC builds the PSS
  block on the host and the card only exponentiates. An input of another
  length, a modulus too short for the hash and its salt, and a key on a card
  without raw RSA are refused before the PIN is presented. The PKCS#15 plugin
  and every other plugin report `canSignPss == false` and answer these
  mechanisms with `NotImplemented` -- never with a PKCS#1 v1.5 signature.

- **Large card files are read with extended-length READ BINARY when the card
  supports it.** Photos, SOD and certificates no longer go through many short
  256-byte reads. Before PACE the card's declared limit is read from EF.ATR/INFO;
  without secure messaging the first long read probes the extended encoding.
  Nothing is sent at connect and no plain command is sent while secure messaging
  is established; short APDUs are used when the card refuses or declares less. `CardSession::transmit`
  fits a READ BINARY's Le to what the card accepts, including under secure
  messaging, and repeats once with a shorter Le if the card refuses.

- **Serbian residence permit (`RP`) and official service ID (`EL`) cards.** A
  residence permit now reads as a document of its own, with its document name,
  purpose of stay and note. The official service ID is read through its own
  application, with its personal, service (status, badge number, rank,
  organisational unit, position, service address) and document groups, blood
  group and photograph. Both appear in the plugin's group list, and a new
  `service` group carries the service data. The identity card, identity card
  for foreigners and residence permit also gain `card_number` and
  `state_of_birth_code` where the card has them.

- **Test support for projects built on LibreSCRS:
  `LibreSCRS::SmartCardTesting`** (`<LibreSCRS/SmartCard/testing/CardSessionTesting.h>`).
  A static archive in the development files with
  `Testing::makeDetachedCardSession` — a card session with no reader behind it,
  for tests that route, cache or hand out sessions — and
  `Testing::installStandInChannel`, which places a live, failed or plain
  secure channel on such a session. Link it from your tests with
  `target_link_libraries(... LibreSCRS::SmartCardTesting)`; public headers
  only. It replaces the detached-session factory that the shared library used
  to export for the internal build only. The archive is valid only with the
  shared libraries of the same release, which neither the CMake package nor
  the loader checks: rebuild tests that link it whenever LibreMiddleware is
  upgraded (`docs/SHARED-LIBRARY-CONSUMERS.md`).

- **`CardSession::performChipAuthentication`** (`ChipAuthReport`,
  `ChipAuthOutcome`, `ChipAuthReason` in
  `<LibreSCRS/SmartCard/ChipAuthentication.h>`). Runs eMRTD Chip Authentication
  over the channel the caller holds: on a plain channel it raises the session to
  secure messaging under the derived keys, inside a PACE or BAC tunnel it
  switches the tunnel to them. `Passed` is reported only after a protected
  exchange verified under the new keys; `Failed` means only that the chip
  answered and did not prove its key. A cancel, a refusal on a plain channel, a
  local crypto failure or a reader failure is `NotPerformed` with a
  `ChipAuthReason` (`ReaderError` for the reader), never a clone verdict:
  only the card's own answers (an unverifiable response, a 6987/6988 abort, a
  refusal inside a tunnel) can be `Failed`. The session keys never leave the
  library. The eMRTD plugin uses it instead of running the protocol and
  rotating the keys itself: there, a local crypto failure is now reported as
  not performed instead of failed, and a reader failure during Chip
  Authentication ends the read (`CommunicationError`) instead of being
  reported as a failed check.

- **Byte-level transport on `CardSession`, and the `TransportError` it
  reports.** `transmit`, `transmitRaw`, `reconnect` and `beginTransaction`
  return `std::expected<..., TransportError>`; none throws a reader failure
  (`TransportError`, `<LibreSCRS/SmartCard/TransportError.h>`, has a `kind` and
  an English `detail` for logs). The kinds: `ReaderUnavailable`,
  `NoCardPresent`, `CardReset`, `ProtocolError`, `SessionRefused`,
  `ChannelUnusable`, `IntegrityFailure`, `SecureChannelActive`, `Cancelled`
  and `InvalidCommand`; the enum is append-only. A success is the card's
  answer as data followed by SW1 SW2, whatever the status word: a card's own
  6987, 6988 or 6F00 is an answer, and the library invents no status word of
  its own. The state of a secure channel is reported as a kind. `transmit`
  sends a command through the session's secure-messaging channel when one is
  open; an installed channel that failed or was closed answers
  `ChannelUnusable` (nothing sent), a reader error under secure messaging and
  a response that fails the MAC check (`IntegrityFailure`) fail the channel;
  a fired cancel token is `Cancelled`, and bytes that are no command APDU are
  `InvalidCommand`. `transmitRaw` sends the bytes as given in one exchange and
  answers `SecureChannelActive` (nothing sent) while a secure-messaging
  channel is open, so no caller can desynchronise the card's secure
  messaging, and `ChannelUnusable` while a failed channel is still installed.
  Neither ever drops a failed channel, from any thread: a command meant to be
  protected never goes plain. `discardFailedChannel` removes a failed channel
  where the host starts a new plain interaction;
  `CardPluginService::findAllCandidates` calls it before it probes the plugins,
  every card-plugin operation whose activation profile asks for no secure
  messaging calls it at its start, and activating another channel replaces it.
  A plain `transmit` completes a chained answer as the reader layer does.
  `beginTransaction`, `endTransaction`, `isTransactionHeld` and `reconnect`
  reach the reader; `channelState`, `carriesSecureMessaging` and
  `forgetCurrentApplet` describe and adjust the session's channel; and
  `generation` is the session's identity, which `makeSessionKey` now uses.
  `hasLiveSecureChannel` and `activatedProtocol`, like the new channel queries,
  also answer on the thread that holds the session's `ActiveChannelHolder`,
  where they would deadlock. Channel activation (`activateChannelFor`,
  `activateChannelWithSm`) reports a reader failure as `ReaderError` and a
  fired token as `Cancelled`. `activateChannelWithSm` with an empty application
  takes the open secure-messaging channel where it stands: no command is sent,
  no channel is established and nobody is asked for a secret. Without such a
  channel it answers `Internal` and leaves the session as it was.

- **`TrustStoreService::adoptCachedTrustedLists`** (with
  `TrustStoreService::Sources`). Brings the configured Trusted List sources
  whose anchors are not in the service's store yet into it from the cache
  directory alone, downloading nothing: each list is verified and its anchors
  added; a source that failed in any part is tried again on the next call.
  After each phase of the signing engine's Trusted List loading, whatever its
  outcome, `SigningService::sign` has the service adopt from the cache
  directory the two share: every list the engine verified reaches the store
  -- with a List of Trusted Lists, the lists that verified even when one is
  unreachable -- a list is downloaded once, and a list that failed is tried
  again on a later signature. The anchors reach the store through the service
  that owns it, where the signing engine used to merge them into that store
  itself.
  Without a configured `cacheDirectory` the service keeps a private one for
  its lifetime (a fresh directory under `$TMPDIR`, else `/tmp`, removed with
  the service) and reports it in `config()`.

- **`OpenError::Kind::SessionRefused`.** A card that another client holds, or
  whose session the platform has not granted yet (PC/SC
  `SCARD_E_SHARING_VIOLATION`, the same refusal from CryptoTokenKit), is now
  reported as such instead of as an unavailable reader, so a host can retry
  it rather than treat the reader as gone. Appended to the enum; a `switch`
  over `OpenError::Kind` needs the new case.
- **Sign with a key the host already chose.** `SigningService::sign` takes
  the `CertificateData` the user picked, the `KeyData` of its key and the
  certificates the host read, so one signature reads the card's certificates
  and keys once and one rule decides which key signs.
- **`LibreSCRS::Plugin::ScopedPinDeposit`** (`<LibreSCRS/Plugin/PinDeposit.h>`):
  the PIN of one key (`KeyData::pin`) deposited in a card plugin for one
  operation, erased when the
  scope ends unless kept for the session; an erase the plugin refuses is
  logged as a warning. `SigningService::sign` now documents
  that after a successful signature with an ordinary key the PIN stays
  deposited for the session until `CardPlugin::clearCredentials`.

- **RSA through the card plugins with every digest the PKCS#11 module signs,
  PACE or not.** `SignMechanism` gains `RSA_SHA1`, `RSA_SHA384` and
  `RSA_SHA512` (appended after `RSA_SHA256`, so ABI-additive): PKCS#1 v1.5 over
  that hash of the raw message in `data`. The generic PKCS#15 plugin signed RSA
  only behind PACE and only over SHA-256; it now signs `RSA_PKCS` and every
  `RSA_SHA*` on any card, handing the card the DigestInfo built on the host
  together with the raw message, the scheme ladder the PKCS#11 module runs for
  `CKM_RSA_PKCS` and `CKM_SHA*_RSA_PKCS`: a plain card signs the DigestInfo, a
  card that hashes on-card is reached with its own algorithm reference and the
  message. The OpenSC plugin, which knew only `RSA_PKCS`, hashes on the host for
  the `RSA_SHA*` mechanisms and signs the DigestInfo exactly as the module's
  OpenSC slot does.

- **EC keys: ECDSA through both card plugins, and ECDH key agreement through
  OpenSC.** The generic PKCS#15 plugin now signs with EC keys
  (`SignMechanism::ECDSA_SHA256/384/512`) on any card, and both plugins return what the
  ECDSA mechanisms now promise: the input is the hash, and the signature is raw `r || s`, each half exactly the key's
  field width. A hash longer than the field is signed by its leftmost bytes, as
  FIPS 186-4 prescribes and OpenSC does. The PKCS#15 plugin reads the card's answer — DER, or a
  `SEQUENCE` whose integers are written at the full field width, as some cards
  do — with the width taken from the key's certificate, because such a card's
  key directory records no field size, and checks every signature with that
  certificate's public key before returning it: one that does not verify is a
  `PluginError`, never passed on. On cards without PACE the native plugin now
  attempts ECDSA; a card that lacks plain ECDSA fails with `PluginError` after
  the PIN check rather than `NotImplemented`, and no PIN try is lost. An EC key
  asked for `RSA_SHA256` is `NotImplemented`. The OpenSC plugin accepts a
  driver return of 0 over a filled signature buffer, as OpenSC's own
  `C_Sign` does, and rejects an all-zero `r` or `s`. The OpenSC plugin
  performs ECDH
  (`DecipherMechanism::ECDH_RAW`, appended: the other party's uncompressed
  point in, the raw shared secret Z out) through OpenSC's own derive path,
  with the deposited PIN presented in the same card transaction; a point of
  the wrong length or form is refused before the card sees it.
  `KeyData::canDerive` says when a plugin will run ECDH for a key: the
  card's `derive` usage bit *and* an implementation in that plugin — for the
  OpenSC plugin, a card driver that offers raw ECDH for the key's field. The
  PKCS#15 plugin implements none and leaves it `false`, with one log line when
  the card would allow it.

  **Keys of the generic PKCS#15 plugin.** A key is named by its `KeyId`, and
  the plugin has no key handle to hand out any more. Inside the plugin the
  card command still selects the key the card's own way — the key reference
  when the key directory carries one, otherwise the last two bytes of the
  key's path — but that value never leaves it, so two keys can no longer be
  confused by sharing one. A `KeyId` that names no key of the card, or more
  than one, is refused by `sign` before the PIN is presented, rather than
  guessed.

- **Every release carries a source tarball this project built**, cosigned and
  listed in the signed `SHA256SUMS` manifest like every other asset — so the
  manifest a release publishes is larger than it was. The Arch recipe fetches
  that asset instead of the archive GitHub generates for a tag: the generated
  one omits every submodule tree, and its bytes are not ours to assert, so the
  recipe's `sha256sums` line said nothing about what was actually built. The
  published tarball is a function of the commit — every member carries the
  commit's own timestamp, owner `0/0` and a mode no umask can widen — so a
  packager who rebuilds it gets the same bytes back, up to the gzip
  implementation. It is named so that one file can serve as the `.orig` for
  `dpkg-source`; the `deb` and `rpm` builds still build from the checkout and
  do not consume it yet.

- **Debian and RPM packages, built by the project.** `deb` packages for Debian
  13 and Ubuntu 26.04 LTS and `rpm` packages for Fedora 43, built in the target
  distribution's own container and installed with one command. The middleware
  ships as three packages: the runtime libraries, the card plugins and the
  development files. The direct PKCS#11 module comes with the runtime libraries
  and is not registered with p11-kit, so a machine with the agent has one
  provider per card: the agent's proxy module.

  **Each published file names the distribution it was built for.** Release
  assets are `<package>.<distribution>.<deb|rpm>`: the runtime library package
  arrives as `liblibrescrs5_5.0.0-1_amd64.debian13.deb`, not as
  `liblibrescrs5_5.0.0-1_amd64.deb`. The source changelog carries no
  distribution suffix, so Debian 13 and Ubuntu 26.04 build byte-different files
  under identical names; without the slug one of the two would quietly replace
  the other on the release, with nothing afterwards to say which one survived.
  A consumer fetching packages from a release therefore has to match on that
  slug rather than on the extension alone.

  **Which distributions, and why not the others.** The bundled OpenSSL archive
  contains x86_64 objects only and references symbols that appear in glibc 2.38,
  so Debian 12 and every Ubuntu up to and including 24.04 LTS cannot link these
  binaries at all, and neither can any `arm64` target. Fedora 42 and older ship
  sdbus-c++ 1.5, below the 2.0 the agent requires. Excluding Ubuntu 24.04 LTS is
  a product decision rather than a technicality: it is the largest installed
  base left out.

  **The cryptography is bundled and a bill of materials ships with every
  artefact.** OpenSSL, curl and OpenSC are linked in statically, so a CVE in any
  of them is invisible to every distribution security tracker and every
  container scanner — nothing in the packaging metadata says which versions are
  inside. The SBOM published beside each artefact is the only place they are
  named. These packages are therefore not candidates for the Debian or Fedora
  archives, and `packaging/README-bundling.md` says so in the repository rather
  than hiding it behind lint overrides.

  **There is no update channel.** These packages and the source tarball are
  release assets: a `.deb` or `.rpm` downloaded from a release page never updates
  itself, and no APT, DNF, AUR, Flathub or Homebrew repository serves them. With
  OpenSSL, curl and OpenSC linked in statically, a security fix in any of them is
  a new release and nothing on an installed machine will say so. Watch the
  releases page, or the repository's release feed, and re-download.


- **A logging facade the consumer can redirect: `LibreSCRS::log`**
  (`<LibreSCRS/Logging.h>`). `init(sink, category)` installs a
  `std::function<void(Level, std::string_view)>` that receives every
  diagnostic LibreMiddleware emits without being asked; the built-in sink
  writes to `std::clog`. The exception shields around consumer callbacks in
  `MonitorService` and the reader monitor, the signing provider's failure
  messages and the OpenSC bridge's transport failure now report through it;
  nothing in the libraries writes to standard error any more, except the one
  message printed just before the OpenSC plugin aborts. Until now they called
  `std::fprintf(stderr, ...)` and the source said why — "a defense-in-depth
  fallback because the SDK does not currently inject a logger across the
  public ABI boundary". A library writing to a stream it does not own, with
  no way to redirect it, is a defect rather than a matter of taste, and this
  is the boundary that was missing. The shape is deliberately identical to
  the facade the LibreSCRS agent already ships, so one diagnostic grep reads
  the host layer and the core the same way.
  Diagnostic tracing goes through it too, at a new `Trace` level that is off
  by default: `LIBRESCRS_PCSC_TRACE`, `LIBRESCRS_SIGN_TRACE` and
  `LIBRESCRS_PROBE_TRACE` each switch on one channel, read once per process.
  A trace never carries what a card answered, a PIN or decrypted data — an
  APDU response is traced as its length and status word.
- **Buffer-based signing.** `sign()` accepts an in-memory document as bytes
  and returns the signed document bytes directly; the library reads and
  writes no file.
- **Document name on a signing request.** A request can now carry an
  explicit document name. It names the in-memory document — the only name
  the signing engines get for it — and supplies the ASiC-E container entry
  name and the detached XAdES/JAdES reference basename. Only the final path component
  is kept, so a name can never introduce directory separators into a
  container. Without it, buffer-mode container signing had no name at
  all and ASiC-E packaging failed.
- **AdES long-term signature levels.** B-T (timestamped), B-LT and
  B-LTA (long-term / archival validation material) are produced by
  composing the certificate chain from the Trusted List, extending the
  prior B-B baseline profile.
- **Uniform credential activation across plugins.** Cards protected by a
  Card Access Number (CAN) — such as the contactless NAM vehicle card —
  now share a single credential-activation architecture, so the CAN is
  supplied the same way regardless of plugin.
- **On-card SHA-256 RSA signing** for hash-on-card IAS-ECC cards that
  compute the digest on the card rather than accepting a pre-hashed
  value.
- **On-card RSA decipher** over a single-session libopensc bridge.
- **A signing request can name its key**, so a specific key is targeted
  when a card exposes several: `SigningRequest::Builder::keyId` takes the
  key's `KeyId`, and a request that names another key than the one the host
  passes to `SigningService::sign` is refused.
- **CSCA master-list import API.** New public `LibreSCRS::Trust`
  functions read an ICAO 9303-12 country-signing master list: verify the
  signed object and return the trust anchors it carries, compute the
  fingerprint that pins its publisher, and decide whether a new
  publisher chains to an anchor the previously trusted list already
  carried — the rule that lets a country's key rotation be followed
  without anyone re-pinning by hand. A host that imports master lists no
  longer needs an OpenSSL dependency and a certificate path builder of
  its own. A verified list also comes back with the certificate that
  signed it and, when the list carries one, the instant it was signed
  at, taken from the attribute the signature covers — so a host can put
  the rotation question and refuse a replayed older list without being
  handed, out of band, data that is already inside the file it just
  read.
- **Hosts can tell a plugin where their country-signing certificates
  are.** `CardPluginService::setCscaAnchorDirectory` publishes one
  directory to every plugin it loaded, and the eMRTD plugin judges a
  travel document's passive authentication against what is in it. The
  directory used to be named by the `LIBRESCRS_CSCA_STORE` environment
  variable, which anything running as the person at the keyboard can
  set — so a forged document could be reported as chaining to a
  national authority. That read was removed in 5.0 and, until now,
  nothing replaced it: a host that really
  had imported country signing certificates was still told none were
  configured. Only the path is published; the certificates in it are
  read afresh at each document, so a list imported after startup takes
  effect on the next read. A host that publishes nothing keeps the
  honest "not configured" answer.
- **Arch Linux packaging.** A release-shaped `PKGBUILD` for
  `librescrs-middleware`.
- **Three new public headers**: `ActivationProfile.h` (the declarative
  channel-activation descriptor plugins publish), `PinOutcome.h` (the shared
  verify/change/unblock outcome classifier), and `SessionKey.h` (the
  per-session state-map key plugins use to avoid raw-pointer keying).
  Alongside them, thirteen new public enum values: the new `DecipherMechanism`,
  `DecipherResultOutcome`, `MasterListError`, `PinKind`, `PinState`,
  `PinRecovery` and `UnblockStyle` enums, plus six enumerators appended to
  existing enums — `ChannelActivationError::PaceDowngradeDetected`,
  `PINResultOutcome::KeyActivationFailed` and `SignMechanism::RSA_SHA256`,
  `RSA_SHA1`, `RSA_SHA384` and `RSA_SHA512`.
- **A refused B-LT or B-LTA signature says why.** Every such refusal was
  `SigningResult::Status::SigningEngineError`. Three statuses are appended, each
  with a named factory: `CertificateChainIncomplete` (the signer's issuer is in
  no Trusted List that could be loaded), `RevocationUnavailable` (a certificate
  of the signer's chain is revoked, or its status could not be obtained) and
  `TsaRevocationUnavailable` (the same for the time-stamping service, with
  `Auth::ErrorKeys::tsaRevocationFetchFailed` as its message). A `switch` over
  the statuses needs the three cases.

### Changed

- **Fewer repeated selections while a card is recognised and its state is
  read.**
  - The eMRTD plugin no longer selects its application again at the end of
    its probe.
  - The OpenSC plugin's probe holds one PC/SC transaction from its
    selection of the PKCS#15 application to the end of the binding.
    Another process no longer comes in between, and the driver's identical
    selection that follows at once, without secure messaging, is answered
    with the card's own 9000 instead of being sent again.
  - On a card whose PIN and key states are read from the card's own
    objects, one call reads them in one pass, DF by DF. Each DF is selected
    once per call instead of once per object, and the object of a PIN read
    in the pass is not asked for again for a condition that names it. What
    is published is unchanged. After a failure that says the card can no
    longer be reached, nothing more is sent.

- **The bundled OpenSC is built from the project's OpenSC branch, on a newer
  upstream commit, and carries the driver for the second applet suite.** The
  branch is upstream OpenSC plus two commits:
  - a card control that activates a key delivered deactivated;
  - the `srbeid2` driver, which reads PIN and key state from the card's own
    objects without presenting a PIN. On its contact interface, whose ATR
    cards of the first generation share, it takes the card when EF.DIR lists
    the applet template of the suite and the card selects the PKCS#15
    application. A first-generation card goes on to its own driver as before;
    the one ATR both generations share costs it one command more.

  Everything else the project uses from OpenSC is upstream. With the newer
  upstream commit a PIV key whose certificate does not allow key encipherment
  no longer reports `canDecipher`. On a card of the first generation a
  container map that is listed and cannot be read is an error, no longer taken
  for an empty one, and a certificate without a valid container is listed
  without a key, where a 2048-bit key was made up for it before.
  `thirdparty/README.md` names the branch, the upstream base and the pin.

- **The OpenSC plugin reads a card of the second applet suite with extended
  length.** Where the `srbeid2` driver takes the card, the plugin's reader
  now receives answers of up to 65536 bytes, so a certificate comes in one
  READ BINARY instead of 256-byte pieces. What the reader sends stays at 255
  bytes, so no command is encoded differently.
  Under secure messaging a read asks for what fits the answer the card
  announced, and for 256 bytes where it announced none. Every other card is
  read with short sizes as before. On contact, a card that refuses the
  extended form is read with short APDUs for the rest of its session; the
  certificates are the same either way. On a real card on contact, with no
  OpenSC configuration, the certificates were read with extended reads
  through the OpenSC plugin; the fallback to short reads has run against a
  scripted card only.

- **An interrupted eMRTD read reports why it stopped.** When the link fails
  on a data group after COM, SOD, DG14 and DG15, the groups already read stay
  in the result (status `Ok`, no later group reported as an error), passive
  authentication still runs over them, and the `security_status` group
  carries `read_interrupted`, `read_interrupted_reason`
  (`read.channel-failed`, `read.card-removed` or `read.reader-lost`),
  `read_interrupted_groups` and `annex_skipped`: keys that a host translates.
  Such a read does not claim the document's integrity: `overall_integrity`
  is `NOT_PERFORMED`, while the checks of the groups that were read keep
  their own result. A link failure before any group is read is now
  `CommunicationError`, not an empty `Ok` result; a host must handle it.

- **After a card reset under a held transaction, the command is not sent
  again.** A caller that holds the card transaction sends a sequence that
  builds on what the card had selected. A reset drops that: the root is
  current and no application is selected, so a command sent again was
  answered from there and taken for the answer that was asked for. The
  connection still re-establishes its handle, and now returns the reset error
  for that command; the caller's sequence fails and starts over. Outside a
  held transaction a plain command is still sent once more, as before.

- **The card plugins reach the card only through public `CardSession`
  calls.** A plugin no longer reaches into the session's PC/SC connection,
  its secure channel or a library-internal APDU funnel: its commands go
  through `CardSession::transmit` and `transmitRaw`, and the bytes on the
  wire are the same but for two deliberate differences. A plugin that sent a
  plain command while another plugin's secure-messaging channel was live on
  the same session (a probe, for example) used to end the card's
  secure-messaging session; that command now rides the channel, or is refused
  when the channel has failed, and the session survives. And a SELECT sent
  through the session that leaves the channel's application (the master
  file, another application, a path from the master file) makes the next
  activation select the application again, where it used to reuse the
  channel and read under whatever the card had selected. The shared
  libraries export no internal symbol for plugins any more.

- **The CardEdge signature key asks for its PIN on every use.** On cards with
  the CardEdge applet (the Serbian ID card, the Chamber of Commerce card, the
  health insurance card), the OpenSC plugin now marks the key for qualified
  signatures (the RSA key with the non-repudiation usage) as one that wants its
  PIN for every operation, which PKCS#11 clients see as `CKA_ALWAYS_AUTHENTICATE`.
  The authentication (key exchange) key is unchanged. A signature made with the
  signature key no longer leaves the PIN deposited for the next operation with
  the other (key exchange) key, and a tool that signs in a row is prompted for
  every signature. Signing documents in applications already asked for the PIN
  every time. Other cards are unchanged. The upstream OpenSC emulator omits the
  flag; the plugin sets it until OpenSC does.

  **Сажетак (српски):** На картицама са CardEdge апликацијом (лична карта,
  картица Привредне коморе, здравствена картица) кључ за квалификовани потпис
  сада тражи PIN при свакој операцији (у PKCS#11 клијентима као
  `CKA_ALWAYS_AUTHENTICATE`). Кључ за аутентификацију се не мења. Потпис кључем
  за потпис више не оставља PIN за следећу операцију другим (key exchange)
  кључем, а алат који потписује у низу добија упит за сваки потпис. Потписивање
  докумената у апликацијама је и раније тражило PIN сваки пут. Остале картице
  су непромењене.

- **A PIN for a key is deposited by `PinId`; `setCredentials(session, "pin", …)`
  no longer reaches the card plugins.** The call still compiles, and the
  PKCS#15 and OpenSC plugins now ignore the `"pin"` credential: a signature
  or decryption after it runs as if no PIN had been given. A host deposits the
  value with `CardPlugin::depositPin`, or `ScopedPinDeposit` for one
  operation, under the `PinId` the key names (`KeyData::pin`).
  `setCredentials` keeps its other credentials (the `"can"` of a card that
  needs PACE).

- **`card_type` is the document type.** The Serbian eID plugin reports `ID`,
  `IF`, `RP` or `EL`, taken from the document description of the application
  that answered the select, instead of a generation guess. The ATR does not
  identify the type, so the card is recognised by trying each document's
  application identifier in turn.
- **The Serbian annex of the dual-interface ID reads through the same
  description as the main application.** Its output is unchanged on contact.
  Over PACE it is now read too: its folder is selected before its files. The
  card ended the channel when a file was named first, so the annex was missing
  and the next operation needed a new PACE.

- **A card operation that throws inside a plugin no longer throws at its
  host.** One plugin caught every exception, another let its PIN and
  certificate calls throw and left the host to catch. `CardPlugin` now settles
  it for its twelve wrapped entry points: `changePIN`, `unblockPIN`,
  `getPINList`, `readCertificates`, `readKeys`, `readKeyUse`,
  `activateTransportPin`, `activateSigningKey` and `depositPin` are non-virtual
  wrappers over protected `do…` virtuals, as `readCard`, `sign` and `decipher`
  already were, and every one of these wrappers catches. A throw is logged and
  comes back as the call's failure: `PluginError` for a PIN, signing or
  decryption result, a communication error for a read, `false` for a deposit,
  and an empty result for a list. The other virtuals (`canHandleConnection`,
  `preReadAuth`, `readTokenInfo`, `setCredentials`, …) are still called
  directly and must not throw, as the class documentation says. **Plugin
  authors** override `doChangePIN`, `doReadCertificates` and so on instead of
  the public names; the plugin ABI stays 9, which has not been released.

- **The CMake package no longer requires OpenSSL and PC/SC development files.**
  `find_package(LibreMiddleware)` stopped calling `find_dependency` for them
  (the libraries link both privately and no public header uses either), and
  the `-dev`/`-devel` packages no longer pull them in.

- **Build option `LIBREMIDDLEWARE_WERROR` is now `LIBRESCRS_WERROR`**, the
  name every LibreSCRS project uses for promoting warnings to errors.

- **The tests use the system GoogleTest** (`find_package(GTest)`) instead of
  downloading it at configure time, and `cmake --install` no longer puts
  gtest and gmock into the install prefix. Install your distribution's
  GoogleTest package to build the tests, or configure with
  `-DBUILD_TESTING=OFF`; the `INSTALL_GTEST` option is gone.

- **macOS: card I/O and reader events go through CryptoTokenKit.** An open card
  session holds the card exclusively until it is closed: other applications and
  token drivers wait for it. The process needs the
  `com.apple.security.smartcard` entitlement; without it opening a card fails
  with an error that names the entitlement, and the reader monitor reports one
  error event and nothing else. A second reader is reported as soon as it is
  plugged in. A command that carries a PIN is never sent a second time after
  the card was reset or the session was lost, on any platform. The direct
  PKCS#11 module and its OpenSC provider are not built for macOS, and nothing
  shipped for macOS links PCSC.framework.

- **Card operations take a key and a PIN by identity, and no signature
  leaves a plugin unchecked.**
  - `CardPlugin::sign` takes the `KeyId` of the key (`KeyData::id`) where it
    took a plugin-defined 16-bit key reference. `changePIN` and `unblockPIN`
    take the `PinId` of the PIN (`PinStatusEntry::id`) where they took its
    label, and `unblockPIN` names the unblocking PIN by `PinId` too
    (`PinStatusEntry::unblockedBy`). An identity that names no key or PIN of
    the card, or more than one, is refused before a PIN is presented — there
    is no "default" key or PIN to fall back to.
  - `CardPlugin::unblockPIN` takes an empty new PIN to mean "keep the
    value", and refuses, before any command is sent, a request the card's
    unblock form does not fit and a card family with no confirmed unblock
    command. No card family the PKCS#15 plugin recognises has such a command
    yet, so today its answer is `Unsupported`.
  - The PIN of a signature is not verified in a call of its own any more: it
    is deposited with `CardPlugin::depositPin` under the `PinId` the key
    names and presented inside the operation's own card transaction.
  - A plugin checks every signature the card returns with the public key of
    the key that was named, and returns it only if it verifies; otherwise
    the answer is `SignResultOutcome::KeyMismatch` and no signature. The
    signing service then verifies it once more with the public key of the
    signer's certificate before placing it in a document, in every format,
    and refuses a signer certificate that carries another key than the one
    it was given before the holder is asked for a PIN. An RSA signature is
    returned at exactly the modulus length: a shorter card reply is
    left-padded with zeros.
  - A certificate is paired with a key by public key, not by the card's
    object identifier. A certificate whose key differs from the card's own
    copy of the key filed beside it is reported as `Pairing::KeyMismatch`
    and its key is not offered; a card that files one certificate under two
    keys, with no public key of its own to tell them apart, has neither key
    described.
  - What `KeyData` says a key can do is enforced: `sign` with a key whose
    `canSign` is false, and `decipher` with one whose `canDecipher` or
    `canDerive` is false, are refused before the PIN is presented, as is any
    operation with a key whose protection is `KeyProtection::Unknown`.

  **Hosts** read keys with `readKeys`, pick a certificate whose
  `offersKey(pairing)` is true, take its `key`, deposit the PIN under that
  key's `pin` and pass the `KeyId` to `sign`. **Plugin authors** implement
  `doReadKeys`, publish one `PinId` per PIN and call `signatureVerifies`
  before returning a signature; `docs/CONTRIBUTING-PLUGIN.md` has the rules.
  The plugin ABI stays 9, which has not been released.

- **A document signature uses the session it was given.** The signing service
  signs through the card plugin on the one session the caller already holds:
  no PKCS#11 module is loaded into the signing process, no second connection is
  opened to the card, and no other reader is touched. The signer is the
  certificate and the key the host passes; the service does not choose. A
  request that names a key (`SigningRequest::keyId`, now a `KeyId`) must name
  that same key, and a certificate that names or carries another key than
  the one passed is refused as `InvalidRequest` before the PIN is asked for.
  The card's verdict on the PIN reaches the caller with its own status in
  every format, PAdES, CAdES and ASiC-E included:
  `PinVerificationFailed` for a refused PIN, `CardBlocked` for a blocked one,
  and `UserCancelled` when the card's plugin reports the signature cancelled.

- **The OpenSC card plugin's copy of OpenSC has no PC/SC reader driver, and
  one OpenSC context serves the plugin for its whole life.** Creating that
  context no longer enumerates or connects to any reader; the plugin reaches a
  card only through the session it is handed. The context is created with
  OpenSC's thread callbacks, so its internal locks are real locks. The PKCS#11
  module keeps its own copy of OpenSC with the PC/SC driver.

- **The card now says when a key needs its PIN for every operation, and the
  PKCS#11 module holds clients to it.** A PKCS#15 key whose
  `CommonObjectAttributes` carry a `userConsent` (non-zero, or zero-length,
  which counts as consent: fail-closed) — and an OpenSC key
  with `user_consent`, such as the PIV Digital Signature key (9C) — is reported
  through the new `KeyData::alwaysAuthenticate` and published by the
  middleware's PKCS#11 module with `CKA_ALWAYS_AUTHENTICATE = TRUE`. The module
  implements `C_Login(CKU_CONTEXT_SPECIFIC)` for such a key: the PIN given after
  `C_SignInit` is verified, presented to the card in the same transaction as
  the signature and erased when the operation ends; the PIN of the session
  login is never presented for it, and `C_Sign` without that login returns
  `CKR_USER_NOT_LOGGED_IN`. `userConsent` is now read as a whole INTEGER, with
  or without a label (a value of 256 used to read as absent). The middleware's
  own signing path authorises each signature this way. A plugin given a PIN
  through `CardPlugin::depositPin` presents it in the same card transaction as
  `sign` / `decipher`, which report a refused PIN as `PinIncorrect` or
  `PinBlocked`.

  **Behaviour change for PIV users.** Until now the module re-presented the
  session PIN before every PIV 9C signature, so a client that never sent a
  context-specific login still signed. Such a client now gets
  `CKR_USER_NOT_LOGGED_IN`, as PKCS#11 has always specified for a key marked
  this way.

  **Behaviour change for PKCS#15 clients.** On a PKCS#15 slot of the
  middleware's own module, `C_Login(CKU_USER)` now returns `CKR_PIN_LOCKED`,
  not `CKR_PIN_INCORRECT`, when a wrong PIN spends the last try (the card
  answers `63C0`). A client that tells "try again" from "unblock with the PUK"
  by that return value now takes the second path at that moment, not one call
  later.

  **Behaviour change for hosts of the OpenSC card plugin.** The plugin no
  longer lets OpenSC keep or replay a cached PIN. A host deposits the PIN
  with the operation (`CardPlugin::depositPin`, under the key's
  `KeyData::pin`), so that it is presented
  inside that operation's own card transaction. A key the card
  guards with no PIN, such as the PIV Card Authentication key (9E), runs
  without one whether or not a PIN is deposited.

  **Rebuild the host and its plugins together.** `CertificateData` and
  `PinStatusEntry` change shape, the `CardPlugin` table gains four slots at its
  end and `SignResultOutcome` / `DecipherResultOutcome` gain values, all within
  plugin ABI 9, which has not been released. The registry checks only the ABI
  number, so a host and plugins built on either side of this change load each
  other without complaint while disagreeing on the layout. Rebuild every
  component that loads plugins from the same revision, and do not mix
  installation prefixes built before and after it.

- **The installed CMake package exports one target namespace, `LibreSCRS::`.**
  Up to 4.x the export carried `LibreMiddleware::` and the config file then
  mirrored every target under `LibreSCRS::` so a consumer could write either —
  while the mirror's own comment called `LibreSCRS::` the preferred spelling for
  new code. The preferred spelling is now the export and the mirror is gone.
  `LibreMiddleware` still names the package you ask `find_package` for; it no
  longer names the targets inside it. Consumers linking `LibreMiddleware::Auth`
  and friends must move to `LibreSCRS::Auth`; this is a major release and that
  is the window for it.

- **The PKCS#11 module is no longer registered with p11-kit, and no longer
  published as a release artefact.** One card should offer one provider, and it
  is the agent proxy shipped by the Linux host: the PIN is collected by a
  prompter behind an authorization prompt and a lease, and never enters the
  browser's address space. Shipping this module alongside it offered a second,
  weaker device for the same card and let the choice between two security
  models fall to whichever dialog a user happened to type into. The library is
  still built and installed; only the declaration is gone.
  `-DLIBREMIDDLEWARE_INSTALL_P11KIT_MODULE=ON` restores it for a headless host
  that runs no agent. The macOS replacement — an agent proxy of its own — is
  not in this release, so a macOS user who needs a PKCS#11 provider must build
  this module and register it explicitly.

  **Upgrading.** Three populations, and a package manager cleans only one of
  them. A *package* install heals itself: pacman, dpkg and rpm remove files
  that leave the manifest (derived, not measured — no `librescrs-*` package has
  ever been published, so that install base does not yet exist). A *source*
  install (`cmake --install`) does **not** heal: `install()` overwrites and
  never deletes. A *release-archive* install does not heal either, and it is
  the install base that actually exists, because the published archive is what
  created it — its instructions had you register the module by hand. Remove
  that registration:

  ```
  rm ~/.config/pkcs11/modules/librescrs.module
  ```

- **The PKCS#11 module is found on library directories that are not called
  `lib`.** The lookup spelled the library directory as a literal, so a build
  installing into `lib64` or a Debian multiarch triplet probed beside a
  directory that does not exist there and fell back to a bare name the loader
  could not resolve — signing then failed with an opaque engine error, after
  the PIN had already been collected.


- **The shared objects' SONAME moved to `libLibreSCRS_<Component>.so.5`**
  (and `librescrs-pkcs11.so.5` with them). This release changes the
  in-memory shape of the public surface: four public types changed size,
  and the plugin base class's virtual table gained entries in the middle
  of itself rather than at the end. A program linked against a 4.x build
  cannot load a 5.x one, and the SONAME is what lets the dynamic loader
  say so instead of crashing later. The integer is deliberately **not**
  the release major — it is raised whenever the shape moves, in whatever
  release that happens to be — so packagers should read it off the
  artefact (`readelf -d … | grep SONAME`) rather than derive it from the
  version. The plugin ABI sentinel moves with it, from 6 to v9.
- **The secure channels moved into `libLibreSCRS_SmartCard.so`.** The
  plain, PACE, BAC and Chip Authentication channels only ever ran inside a
  `CardSession`, so `libLibreSCRS_SecureChannel.so` and its
  `LibreSCRS::SecureChannel` CMake target are gone and six shared objects
  ship instead of seven. `<LibreSCRS/SecureChannel/BacParams.h>` and
  `<LibreSCRS/SecureChannel/ChannelErrors.h>` stay where they were and come
  with `LibreSCRS::SmartCard`; a project that linked
  `LibreSCRS::SecureChannel` links `LibreSCRS::SmartCard` instead.
- **`SmProtocolRequest` gained a third alternative** (`ChipAuthRequest`,
  for eMRTD Chip Authentication). The extension is source-compatible —
  the variant is documented append-only — but it changes the C++
  mangling of `CardSession::activateChannelWithSm`, so binaries built
  against older headers must be rebuilt against this release. Source
  consumers (`find_package` / FetchContent) are unaffected. Its mangling
  is one of several shape changes this release; the SONAME entry above
  covers the rest.
- **`Internal::changeReferenceData` gained a fourth parameter** (`p1`,
  defaulting to the ordinary-change value) so transport-PIN activation can
  pass an explicit P1. Internal, not part of the installed headers, but
  another of the shape changes the SONAME move above covers.
- **Invalid input documents fail fast.** Malformed or unsupported input
  documents now surface a distinct `InvalidDocument` outcome instead of
  a generic failure, letting callers tell a bad input apart from a
  signing error.
- **eID SOD signer is pinned** to the MUP document-signer domain,
  rejecting Security Objects signed outside the expected issuer domain.
- **Long-term signing path hardened** — fail-closed behaviour and
  SSRF-resistant fetching when gathering B-LT/B-LTA validation material.
- Signing now **warns when a PKCS#11 module is resolved by bare name**
  rather than an absolute path, flagging a fragile module lookup.

### Fixed

- **A change, an unblock or an activation refused with no tries left reports
  the PIN as blocked.** Some cards answer the wrong value that spends the last try with
  `63C0`, others with `6983`. `changePIN`, `unblockPIN`, `activateTransportPin`
  and `activateSigningKey` reported the first as a wrong PIN, so a client
  offered another try; they now report `Blocked` for both.

- **The PIN list gives the tries left after a PIN was accepted, and as they are
  now.** The OpenSC plugin read the count once, when it opened the card, and
  lost it at the first accepted PIN: the next PIN window on an older identity
  card showed none. It now asks the card before each list, without spending a
  try, on the families whose count is known to be readable. An older identity
  card that answers only that its PIN is verified gets the highest count it
  gave before.

- **The OpenSC plugin lists the signature PIN as one.** On cards that keep it
  in a directory of its own it was listed as a user PIN, and leaving transport
  mode was not offered for it unless the card itself said who may change it.
  Both plugins now take the directory from the same place.

- **An identity card is no longer called invalid because the certificate that
  signed its data has expired.** A card is valid for years after its signer,
  so the end of a signer's validity, or of an authority above it, is not held
  against the card; a changed file still is. Four signers of an older
  authority, with certificates valid between 2013 and 2026, are bundled, and
  each is trusted by itself, because OpenSSL does not load the certificate of
  that authority.

- **A key whose directory record leaves its length out signs with PKCS#1
  v1.5.** The padding was made for a length of zero and the call failed before
  the card was asked. 2048 bits are now assumed, as for PSS.

- **A refusal to make a B-LT or B-LTA signature says which certificate has no
  revocation evidence and why**: that it is revoked, or that no evidence could
  be obtained. It gave only the number of such certificates.

- **A data group a travel document lists and does not give is named in the
  log**, with the reason. The read went on without a word about it. DG3 and DG4
  are left out: they are never open to this reader.

- **Certificates already read are given again without a command to the card**
  under a secure channel too, through the OpenSC plugin.

- **A command with neither data nor an expected length reaches the card under
  secure messaging.** Its MAC was computed over one padding block too many, so
  the card answered `6988` and ended the channel. An unblock with the PUK that
  keeps the PIN's value is such a command: over PACE it spent a use of the PUK
  and left the PIN blocked.

- **`card_mapper --discover` reports a card's keys and PINs as the card
  holds them.** The map described every private key as `RSA-<size>` with the
  size taken from the directory record, so an EC key appeared as `RSA-0`; it
  printed `tries=0` for every PIN from a field nothing ever filled; and it
  labelled the directory's `initialized` flag as the PIN being "initialized"
  or in "transport". Discovery now starts with a short card session in which
  the PKCS#15 plugin, and no other, lists the PINs and keys, and the map
  shows them in a table of its own, "PIN and key state from the card", in
  the document of every application whose PKCS#15 directory was mapped, or
  of the first application found when none was: each key's type, size and
  curve (from the public key the card holds), the PIN that protects it,
  whether its activation is pending and whether the holder can activate it,
  and each PIN's state, counters, unblocking PIN and change, unblock and
  activation offers. A counter the card did not give is printed as `-`,
  never as zero; a list the plugin could not read is shown as not read. The
  directory rows stay what the directory files say and are not merged with
  that table: a key's type is marked `per directory record`, the directory
  flag is printed as `AODF pinFlags initialized`, and a PIN reference is no
  longer printed as a tag. The tool presents no secret. On card families
  known to answer it without using a try, the plugin may ask for a PIN's
  remaining tries with a VERIFY that carries no value, as it does for an
  application; with `--verbose` the trace in the document covers this
  session too, and `tools/card_mapper/README.md` lists what is sent.

- **An empty PIN or PUK value is refused before any PIN command.** Commands
  that carry a PIN are told apart by their data: with one value left out, the
  same header is another command, and a card may accept it. `changePIN`,
  `unblockPIN`, `activateTransportPin` and `activateSigningKey` of a plugin
  that implements them now answer an empty value with `InvalidPin`, without
  `retriesLeft`, and send no PIN command. The value is checked before the PIN
  or the key is looked up, so a call that also names nothing on the card gets
  the same answer. An empty new PIN in `unblockPIN` stays the form of the
  call that sets no new PIN. The exception is a card or a reader that takes
  the PIN on the device itself, through the OpenSC plugin: an empty value
  there asks for that entry, as before. A plugin without the entry point
  still answers `Unsupported`.

- **A certificate or public key in a card file larger than itself is read as
  the object, not as the file.** A card keeps a certificate in a file of a
  fixed size and leaves what the certificate does not reach as zero bytes.
  The PKCS#15 plugin handed out the whole file as
  `CertificateData::derBytes`, and described no key from it; the card's own
  copy of a public key, kept the same way, did not decode either. The plugin
  now takes the object by its own length and drops zero filling behind it.
  What else may follow the object is judged apart for the two kinds:
  - A certificate file that holds anything but zero filling behind the
    certificate is handed out by the PKCS#15 plugin as the card holds it, and
    no key is described from it: what is published as a certificate is never
    a part of a file. The OpenSC plugin keeps OpenSC's reading -- the first
    object, whatever follows -- and now names the certificate in a log
    warning when what follows is not zero filling.
  - A public key copy is only compared with the certificate's key. Both
    plugins take the first object of its file when it decodes, with a log
    warning when what follows is not zero filling, so that a copy which
    contradicts the certificate is never left out because of what follows it.
  The OpenSC plugin now also reads a copy of an EC public key that writes its
  curve out as explicit parameters. It took such a copy for no copy, so a
  certificate over another key was offered with the card's key instead of
  being reported as `KeyMismatch`.

- **The OpenSC plugin holds OpenSC's card lock from VERIFY until the key
  operation returns (PIV Digital Signature key, 9C).** The plugin presented
  the deposited PIN and ran the key operation as two OpenSC calls. Each takes
  and drops OpenSC's card lock, and the PIV driver re-reads the card's
  Discovery Object whenever that lock is first obtained, so a read went
  between VERIFY and GENERAL AUTHENTICATE. NIST SP 800-73-4 requires the PIN
  immediately before the operation with such a key: the card answered 6982
  and the signature failed after a correct PIN. The plugin now takes the lock
  before the VERIFY and holds it across both, for signing, deciphering and
  ECDH, so OpenSC sends nothing between them. Cards without such a key are
  unaffected.

- **A card already seated in a reader that is plugged back in is reported.**
  Re-enumeration reports the slot empty and then the card, milliseconds
  apart, and `MonitorService` cancelled the pair as a transient flap. For a
  reader the subscriber already believed empty the pair is a card arriving,
  so the card stayed unknown to every client; on a dual-interface reader its
  contact side was then left unpowered and the antenna reported the same chip
  as a contactless card. A card-removed event for a reader the subscriber
  already believes empty is now dropped instead of held, so the card-inserted
  that follows is delivered. A removed/inserted flap on a card the subscriber
  knows is present is still suppressed.

- **Reading a Serbian residence permit no longer fails** when the card has no
  address-registration field.
- **Serbian Security Objects bind each file to its own position.** A digest
  found anywhere in the object no longer counts, so a file cannot stand in for
  another. An object of a layout nobody has measured is reported as unknown
  rather than guessed at.

- **Each PACE protocol an EF.CardAccess offers keeps its own domain
  parameters.** When a document advertised the same PACE protocol twice over
  different curves, every entry was given the parameterId of the first one,
  so falling back to the second entry ran PACE with the wrong curve.
- **The system trust store finds the host's certificate authorities.**
  Certificate chain validation asked the bundled OpenSSL for its default
  store, which is empty unless `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, so
  the system trust store added nothing on an ordinary host. Chain validation,
  time-stamp verification and the HTTPS client now share one lookup: those
  two variables when set, otherwise the CA bundle the distribution or macOS
  ships at its usual path
  (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
  `/etc/ssl/cert.pem`, …), found on the host the program runs on rather than
  the one it was built on.
- **A signature made with a card that holds several keys names the right
  signer.** The certificate chain a card-plugin key hands the signature
  formats was every certificate on the card in the card's own order; it is
  now the signing certificate first and then only the certificates that
  verify as its issuers, so JAdES `x5c`, XAdES `KeyInfo` and the long-term
  chain no longer start with, or carry, the holder's other certificates.
- **The Serbian Trusted List verifies again.** The ministry signed its list of
  2026-12-21 with a new certificate, the list no longer verified, and B-LT and
  B-LTA signing failed for want of the issuing CA. Every list signer the
  ministry publishes is now accepted, not one.
- **B-LT and B-LTA signatures reach their level, or are not made.** The European
  Commission's DSS validator graded every one of them B-T.
  - All formats: the evidence covers the time-stamping service as well as the
    signer. **When a certificate of the service is revoked, or its status cannot
    be obtained, B-LT and B-LTA signing now fails** and there is no signature,
    where it used to succeed with a lower level than asked for. This holds for
    the archive time-stamp too. The status is `TsaRevocationUnavailable`; its
    diagnostic detail names the certificate and gives the reason. Use another
    service, or B-T. The signer's key has been used by then, because the
    service's certificate is known only from its answer. A certificate that a
    Trusted List names as the service itself, and whose issuer is not known,
    needs no evidence.
  - All formats: a CRL that covers both the signer and the authority is
    downloaded once and written once.
  - CAdES and ASiC-E: the CRLs and OCSP responses are in `SignedData.crls`,
    where a baseline signature must have them, not in the `revocation-values`
    attribute, which one may not have. A CRL over 16 MB no longer fails.
  - CAdES and ASiC-E B-LTA: the archive time-stamp is an
    `archive-time-stamp-v3` over the imprint ETSI EN 319 122-1 defines, with
    its hash index inside the token. No validator could match the previous one.
  - JAdES: `rVals` holds its values as objects, as the schema asks; the
    members of `etsiU` are base64url strings; the B-LTA imprint is the one
    ETSI TS 119 182-1 defines.
  - JAdES: a signature can be added to a document of up to 128 MiB (was 64),
    which leaves room for two earlier ones with a 30 MB CRL each. One with more
    than 10,000 JSON values, or nested deeper than 64 levels, is refused.
  - XAdES: `ArchiveTimeStamp` is in the XAdES 1.4.1 namespace, the one that
    defines it.
  - PAdES: a second signature keeps the evidence of the first in the document's
    security store, where it used to replace it. The store has no `VRI`
    dictionary, which a baseline signature should not use.

  Signatures made before keep the level they had: sign again where B-LT or
  B-LTA is required.
- **A PDF is signed as its last revision has it.** An object that another
  program had moved into an object stream, or deleted, was read from the
  revision before, so signing could bring back an old page or catalog and drop
  evidence added to the document's security store. A document whose hybrid
  cross-reference section is damaged is refused.
- **A PDF whose object streams keep their length in an object of its own can
  be signed.** Cairo writes PDFs that way; they were refused as having no
  document catalog.
- **Signing a PDF keeps the form, the fields and the annotations it has.** In a
  document whose `/AcroForm` or its `/Fields` is an object of its own, as many
  programs write it, the new form had only our field: the document's other
  fields were lost from it and validators no longer found the earlier
  signatures. All fields and the other entries of the form are kept now. What
  cannot be read as a form, or as an array of fields or annotations, is left out
  and named in the log, and the document is signed; a single field that cannot
  be read is kept.
  - The new field takes a name that no other field has.
  - Text that is not ASCII, and names with escaped characters, are copied
    unchanged into the new revision; they were damaged.
  - A page that inherits its size keeps it; it was given US Letter.
  - A page whose object number has been used before keeps its generation number;
    without it, a reader that checks the number would not find the page.
  - The trailer keeps the document's information dictionary (`/Info`: title,
    author) and its identifier (`/ID`); both were dropped.
  - A page tree whose `/Kids` or `/Count` is an object of its own is read; such a
    document was refused.
- **An encrypted PDF is refused before the PIN is asked for**, with
  `InvalidDocument`. It was signed without its `/Encrypt` entry, and a reader
  could no longer show what it says. A PDF that cannot be read is refused in
  the same way; it was `SigningEngineError`, after the PIN.
- **`SigningService::sign` answers `InvalidRequest` for a fault of the request**:
  signing a CAdES signature or a detached XAdES or JAdES signature again, or
  signing with a certificate that has expired without consent to it, or is not
  valid yet. It answered `SigningEngineError`.
- **A certificate revocation list that has moved, or is large, is fetched.** The
  Serbian ID card authority redirects the CRL address its certificates name, and
  the list is 30 MB; the redirect was not followed and the time limit was 10 s,
  so B-LT and B-LTA signing with the card failed whenever OCSP did not answer.
  Up to three redirects are followed, each address checked as the first one is,
  and a CRL has 30 s. It is fetched only when OCSP gives no evidence, because
  the document then carries all of it.
- **A PDF long-term signature takes a CRL of any size.** The evidence was put
  into the signature as well as the document security store, and a CRL over
  2 MB did not fit there. It is in the store only, and the space kept for the
  signature is 64 KB instead of 2 MB or 4 MB.
- **A certificate OCSP calls revoked is refused for long-term signing** also
  when the CRL does not list it yet.
- **An XML signature with a large CRL takes a second signer.** The document was
  refused as malformed, because the CRL is longer than the text node the parser
  allows by default.
- **An XML document with a very long text is signed whole.** With libxml2 older
  than 2.13, a text over 10 MB could be cut short without an error, for example
  when it has an escaped character or a letter outside ASCII, and the signature
  was made over what was left.
- **A Trusted List is read only where its signature covers it.** The parser
  looked for providers and pointers anywhere in the document, including inside
  the signature element, whose object content an enveloped signature does not
  cover; anyone able to hand over a list could add a trusted CA to it without
  breaking the signature. Every query now starts at the list's root, and a
  list whose signature does not cover the whole document -- one signed over
  its scheme information alone, say -- is refused. The signature verifier
  also puts the signature back where it was between references, so a list
  signed with several references verifies.
- **Passport data groups larger than 32 KiB read correctly.** Past offset
  0x7FFF the reader masked the offset and read the file's beginning again, so
  a large facial image came back with its tail replaced by its head. It now
  uses the extended READ BINARY (ICAO 9303-10), carried over secure messaging,
  and a file the chip cuts short with an error is reported as unreadable
  instead of returned partial. Other card families refuse an offset past
  0x7FFF instead of wrapping.
- **National Trusted Lists reached through the EU List of Trusted Lists
  verify.** The pointer certificates were looked for outside the
  `ServiceDigitalIdentities` element the LOTL actually uses, so no national
  list other than the pinned ones ever verified, and only the first of a
  pointer's certificates would have been tried. Every certificate is now read
  and tried, the signing engine and the trust store load lists through the one
  same path (the trust store now follows a LOTL too), and a list that fails to
  load is logged with its URL and the reason instead of skipped silently.
- **A card with two user PINs no longer has one PIN presented for the other's
  key.** The generic PKCS#15 plugin verified every key with "the first user
  PIN", so on a card with a separate signature PIN one key's signature spent
  the other PIN's tries. A key is now signed with the PIN its `authId` names,
  and a key that names none is refused before the card is touched. Where an
  operation names no PIN, both card plugins pick the user PIN by the same
  rule the PIN list shows. A PIN longer or shorter than the card allows is
  refused before it reaches the card, whether it is verified, changed or used
  to activate a PIN (an issuer's transport value is held only to the length
  the card stores, not to the rule for the PIN the holder sets), a blocked
  PIN reads as zero tries left rather
  than unknown, and the local-bit variant of a PIN reference is tried only
  when no other PIN uses it.
- **A second CAdES signer is added only to the document the first signed.**
  Appending a signer checked nothing about the document handed in; the new
  signature could sit beside one over a different document. The existing
  signers' message digests must now match it.
- **Revocation evidence and chains verify against a Trusted List anchor that is
  not a root.** A list names subordinate CAs as often as roots; an OCSP
  response signed by such an anchor, or a chain ending at one, was rejected
  because OpenSSL looked for a self-signed certificate the store did not hold.
- **Opening a session on an empty reader reports "no card".** The failure was
  classified by words in a message that never contained them, so every open
  failure read as an unavailable reader; it is now classified by the PC/SC
  code, on Linux and macOS alike (`NoCardPresent`, `ProtocolError`,
  `SessionRefused`).
- **A wrong PIN is sent once to a card that does not count the tries.** A card
  may refuse a PIN with `6300`, which does not say how many tries are left. The
  PKCS#15 plugin did not take that for a refusal and sent the same PIN again,
  under another reference or path; each time could cost a try.
- **Card answers and PINs are wiped from transport buffers**, and an OpenSC
  RSA decryption no longer leaves its plaintext in freed memory. The OpenSC
  plugin also finds every key and certificate on a card that holds more than
  eight keys or sixteen certificates.
- **A Trusted List's withdrawn services and a stale list are not trusted.**
  Every CA or timestamping service of a list became an anchor whatever its
  status, so a withdrawn CA stayed trusted; now a withdrawn, deprecated or
  revoked service is skipped, and a list more than a day past its own
  NextUpdate is refused. A cached copy that goes stale before the cache
  would refresh it is fetched again once, so the list is not missing until
  the cache lets go of it.
- **A certificate that is not valid yet is not signed with.** Only the expiry
  was checked.
- **The Trusted List cache no longer grows forever.** Files from an earlier
  naming scheme and entries untouched for thirty lifetimes are removed.
- **Passport dates get the right century on every date of the year and in
  every time zone.** The window was taken from the local clock and a fixed
  2080 cut-off; it now follows the current UTC year by one rule per role.
- **A secure-messaging command is never sent in the clear or resent after a
  reset.** When a card's secure channel had failed or been closed, the next
  command went to the card unprotected, ending its session there; after a
  card reset an SM-wrapped command was sent a second time. Both now fail
  without reaching the card.
- **A response chain longer than 64 KiB is refused**, instead of returned cut
  short under the card's success status.
- **A reader the system denies access to is asked again.** The monitor stopped
  for good after one refusal, so a reader that became accessible later (a
  session that became active) was never watched; it now reports the refusal
  once and retries every 30 seconds. On macOS, where the refusal is final,
  nothing changes.
- **Stopping the reader monitor returns at once.** Unsubscribing the last
  subscriber or destroying the monitor could wait out the one-hour status
  timeout when the stop arrived just before the wait, and a subscriber that
  arrived while the last one was leaving could be left without a running
  monitor.
- **macOS: the reader monitor no longer uses a full core while a reader is
  attached.** It now waits for CryptoTokenKit to report a change instead of
  asking again in a loop.
- **The reader monitor keeps watching after the PC/SC service is lost.** If
  the service did not grant a new context at the first attempt, the monitor
  stopped for good while its subscribers stayed registered; it now asks
  again as it does at start-up. A last subscriber that unsubscribes inside
  its own callback no longer leaves the poll thread running into a
  destroyed service, and one that subscribes again there is told about the
  readers and cards already attached, or that access is refused.
- **A wrong PACE PIN or PUK costs one try, not one per protocol variant.**
  A protocol variant the card turns down before any secret reaches it is
  skipped for the next one the card lists, for every PACE secret; once the
  card has taken one, a failure ends the attempt, so a wrong CAN or MRZ is no
  longer replayed under each variant either. A card that turns down every
  variant it lists now fails as a protocol error instead of asking for the
  secret again.
- **An RSA signature from a PKCS#15 card is checked before it is returned.**
  A card that hashes on card could "accept" a hash where it expected the
  message and return a well-formed signature over the wrong value, which the
  user only learned about from the recipient. The signature is now verified
  with the certificate's key; one that does not verify is never returned.
- **Release packages no longer write every card response to standard error.**
  A build that did not set a build type left the transport's debug dump in, and
  the Fedora packages shipped it: every APDU answer, certificates and personal
  data included, went to the journal of whatever process read a card. The dump
  is gone from the code, an unconfigured build now defaults to
  `RelWithDebInfo`, and the package check refuses any library that carries it.

- **macOS: a crash or hang of a multi-threaded process using cards.** Apple
  PCSC.framework corrupts its in-process handle table when
  `SCardReleaseContext` overlaps any other PC/SC call; on macOS this library
  therefore reaches cards only through CryptoTokenKit.

- **A signature no longer breaks another signature that is already running.**
  Each signing call owned its own PKCS#11 module manager, and nothing counted
  the module across them: the manager whose `C_Initialize` had returned first
  called `C_Finalize` when its call returned, and every PKCS#11 call the other
  one still had to make then failed with `CKR_CRYPTOKI_NOT_INITIALIZED`. The
  signature was reported as an engine error, with nothing in the message to
  suggest that finishing one signature had broken the other.

  A module is now shared by every user of it in the process and finalised only
  after the last of them has let go. Two cases had to be closed, not one: two
  users at the same time, and a user arriving while the previous one's module is
  being finalised — a window a few instructions wide that the first half of the
  fix left open. A module being released now stays listed as such, present but
  spent, for as long as the finalise takes; that finalise runs without holding
  the registry that hands modules out, because it can wait on the card. A call
  arriving in that window therefore finds the module accounted for and waits for
  it — with a time limit, after which that one signature is refused rather than
  held open — instead of loading a second copy underneath the first.

- **PACE key material is zeroed when it is released again.** The ephemeral
  private keys, the x-coordinate of the ECDH shared secret and the decrypted
  nonce exist only as OpenSSL `BIGNUM`s, and their deleter had stopped wiping
  the limb buffer before handing it back — so those bytes stayed readable in a
  core dump, in swap, or in the next allocation of that size. The deleter
  cleanses again, and the behaviour is probed rather than asserted in a comment:
  `test/LibreSCRS_OpenSslPtrTests.cpp` reads the released heap back for the
  pattern the `BIGNUM` held, against a plain `BN_free` control that says whether
  this allocator returns the chunk at all. Restores hardening that shipped in
  4.1.0.
- **PDFs carrying a leading wrapper are no longer refused up front.** The
  fail-fast input check demanded the `%PDF-` header at the very first
  byte, while the PAdES engine itself accepts it anywhere in the first
  1024 bytes — the tolerance Acrobat and friends apply to files wrapped
  by web-form uploads. Documents the engine can sign are no longer
  rejected before signing begins; both sides now read one shared window.
- **PACE-MRZ key derivation** now uses the full 20-byte SHA-1 of the MRZ
  information per BSI/ICAO, fixing PACE with MRZ-derived keys.
- **Cards already present at startup are reported.** Reader monitoring
  now signals cards that were inserted before monitoring began, not only
  those inserted afterwards.
- The PKCS#15 plugin manifest no longer **over-declares `IdentityData`**.
- Error paths are noexcept-safe and a PKCS#11 argument guard was added,
  hardening behaviour under allocation failure and bad arguments.

### Removed

- **Apollo 2008 Serbian eID** — the card is no longer issued or usable.
- **Credential-prompt API nothing read.** `AuthRequirement::forPreRead`,
  `forChangePin` and `forUnblockPin`, with `Purpose::PreRead`, `ChangePin`
  and `UnblockPin`: no host or plugin asked a credential provider for them —
  a PIN change or unblock hands the plugin the secrets directly.
  `AuthRequirement::title()`, which no factory ever set.
  `AuthRequirement::retriesLeft()` and the retry-count parameter of
  `forSigning` and `forPaceSecret`: no host showed it, and signing no longer
  reads the card's PIN counters before asking for the PIN only to fill it.
  `AuthRequirement::paceApplet()` and the applet parameter of
  `forPaceSecret`: the prompt is answered by the secret's kind, whichever
  applet asks. Every `FieldDescriptor` member but `minLength` and
  `maxLength`, with `CredentialFieldType`, and the label argument of
  `forSigning`, which only filled one of them: hosts read the length bounds
  and draw their own prompt. They go before the 5.0 ABI is fixed rather than staying in it until 6.0.

- **Generic message builders nothing produced.** `Auth::ErrorKeys::genericParse`,
  `pinIncorrectWithRetries`, `protocolError`, `registryEmpty`,
  `cardReadFailed`, `noCompatiblePlugin`, `readerUnavailable`, `noCardPresent`
  and `keyAmbiguous`: no plugin, signing path or host
  returned these messages. They are header-inline, so neither ABI baseline
  recorded them.

- **`Secure::String::equalConstantTime`.** No library path and no host
  compared secrets with it: a card checks its own PIN, and nothing else in
  the stack holds a reference secret to compare against.

- **`LocalizedText` placeholders.** `LocalizedText::placeholders`, with
  `Placeholder`, `Placeholder::Type`, `Count`, `Placeholder::formatted()`,
  `LocalizedText::interpolate()` and `LocalizedText::domain()`: no plugin
  and no part of the library filled a placeholder, and no host substituted
  one. A `LocalizedText` is now a catalog key and its English text; brace
  initialisers that passed an empty third element drop it. Every public
  type that carries a `LocalizedText` shrinks with it.

- **`LibreSCRS::Completion`.** The callback alias in `CancelToken.h` named no
  parameter of any library function.

- **Three constants from the public headers.** `Auth::kPaceSecretKindCount`
  sized a cache inside `CardSession`, and `Signing::kMaxAppearanceFontSize`
  and `kAppearanceTextMargin` are settings of the signing engine's layout; no
  host read any of them. They are now internal. `kFloorAppearanceFontSize`
  and `kAppearanceLineLeading` stay public, as the defaults of
  `VisualSignatureLayout`.

- **Certificate accessors nothing read.** `DistinguishedName::stateOrProvince`,
  `locality` and `emailAddress`; `ParsedCertificate::findExtension` and
  `signatureValue`; `PublicKeyInfo::algorithmDescription`. No host and no part
  of the library called them. `DistinguishedName::components` and
  `ParsedCertificate::extensions()` still carry every attribute and extension.

- **`CardSession::markDead` and `isDead`.** Nothing marked a session dead, so
  `isDead` always answered `false` and the activation checks behind it never
  fired. A removed card surfaces as the reader error of the next exchange.

- **`ChannelActivationError::CardRemoved`.** With `CardSession::markDead` gone
  nothing produced it; a removed card surfaces as `ReaderError`. Code that
  switched on it should drop the case.

- **The OID-name lookup export.** `libLibreSCRS_Certificate` no longer
  exports `Certificate::detail::lookupOidName`; it was exported only so a test
  could call it. `ObjectIdentifier::friendlyName()` is the way to the same
  table.

- **`TrustConfig::Builder`, the local Trusted List file and the system-store
  switch.** No host built a `TrustConfig` through the builder, named a Trusted
  List file on disk (`trustedListFile`, `trustedListFileSigningCert`) or
  turned `includeSystemTrustStore` off. A `TrustConfig` is now its Trusted
  List sources and cache directory; the bundled anchors and the system
  certificate store always take part, as they did by default.

- **`TrustStoreService` fetch status and observers.** `status()`,
  `sourceStatuses()`, `waitForEagerFetches()`, `addObserver()` and
  `removeObserver()`, with `SourceStatus`, `AggregateStatus`, `FetchObserver`
  and `ObserverHandle`: no host waited on or watched a fetch. Eager sources are still fetched when the service
  is created; their anchors join `trustStore()` as each list verifies, and a
  list that fails is logged.

- **`Trust::spkiSha256FromCertificateDer`, `VerifiedMasterList::identityChecked`
  and `TrustAnchor::sourceLabel`.** The agent pins a master-list publisher
  with the `signerSpkiSha256` an earlier import reported, and knows whether it
  passed a pin; no host computed a pin from a certificate or read an anchor's
  label. A `TrustAnchor` is now its certificate.

- **`CardPlugin::discoverKeyReferences` and `KeyReference`.** No host listed
  a card's keys this way: `CardPlugin::readKeys` lists them as `KeyData`, and
  the key a certificate pairs with is its `CertificateData::key`, the
  `KeyId` that `sign` and `decipher` take.

- **`CardPlugin::verifyPIN`.** No host verified a PIN in a call of its own:
  a PIN for a signature or a decryption is deposited with
  `CardPlugin::depositPin` and presented inside that operation's card
  transaction. Plugins drop their `doVerifyPIN` overrides.

- **Names of keys and PINs that were not identities.**
  `CertificateData::keyFID`, the plugin-defined key handle: a certificate
  names its key by `CertificateData::key`, and `CardPlugin::sign` takes that
  `KeyId`. `PinStatusEntry::reference`: the reference is part of
  `PinStatusEntry::id`. Naming a PIN by its label in `changePIN` and
  `unblockPIN`: the label stays in `PinStatusEntry::label`, for display.

- **`CardPlugin::readCounters` and the `CredentialCounters` header.** No host
  read a credential's counters this way, and `CredentialCounters.h` is gone:
  the PIN list carries the same counters in each `PinStatusEntry`, and
  signing stopped reading them before the PIN prompt. Plugins drop their
  `doReadCounters` overrides.

- **`CardPlugin::displayName` and the manifest's `displayName`.** No host
  showed a plugin's name: hosts name a card by what was read from it.
  `setIdentity` takes the plugin id and the probe priority, the generated
  manifest header no longer carries `kDisplayName`, and the manifest schema
  refuses the field, so a manifest that still states it fails at build time.
  `CardPlugin` shrinks by one string.

- **`CertificateData::keySizeBits` and `PinStatusEntry::initialized` and
  `blocked`.** No host read them. A key's size is the size of the public key
  in the certificate beside it, and a PIN entry's `state` already says
  whether the PIN is blocked or still holds its transport value.

- **The `CardData` lookup helpers and their `CardDataAccess` header.**
  `CardDataAccess.h` with `Plugin::textValue` and `textValueAt`;
  `CardData::findGroup`, `findField`, `groupAt`, `groupAtUnchecked`,
  `fieldAt` and `fieldAtUnchecked`; and `CardField::textValue()`. No host and
  no plugin looked a field up through them: hosts walk `groups` and `fields`
  and read a field's `type` and `value`. `CardData` is now its card type and
  its groups.

- **`CardPluginService::isUsable()` and the constructor that takes several
  directories.** Every host loads plugins from one directory and reports the
  outcome from `size()` and `loadReport()`; the single-directory constructor
  is the one way to build a registry.

- **`Plugin::statusFromString` and `categoryFromString`, and the
  `acquireChannelForProfile` export.** Plugins write security-check tokens
  with `statusToString` and `categoryToString`; nothing in the card stack
  reads one back, and the agent client decodes them with its own functions.
  The channel acquisition behind an `ActivationProfile` is run by
  `CardPlugin::readCard` and was never called by a plugin, so
  `libLibreSCRS_Plugin` no longer exports it.

- **The PACE parameter types, from the installed headers.**
  `SecureChannel/PaceParams.h` with `PaceParams`, `PaceSecurityInfo`,
  `PaceStandardisedDomainParam` and `parsePaceOidsFromCardAccess` describe
  the PACE handshake `CardSession` runs for a plugin; no host or plugin built
  one or parsed EF.CardAccess itself. The header is now internal to the library.

- **`ReadResult::parseError()` and `ReadResult::Status::ParseError`.** No
  plugin returned a parse error: a card whose data does not match its
  layout is reported as a communication error or an unsupported card. A
  host's `switch` over `ReadResult::Status` drops the case; the enumerators
  after it move up by one, and the plugin interface stays at version 9
  because 5.0 is not yet released.

- **The file-based `SigningService::sign`, the in-memory `sign` without a
  chosen signer, and `SigningService::appendSigner`.** No host signed a file
  through the library, left the choice of key to it, or added a signer through
  a call of its own: the in-memory `sign` that takes the signer the host chose
  is the one entry point. Signing an already-signed PDF, enveloped XAdES or
  JAdES document, or ASiC-E container through it still adds a signature beside
  the ones it carries; a detached XAdES or JAdES signature and a CAdES
  signature, which do not carry the document they sign, are refused as before.

- **The file fields and the key label of `SigningRequest`, and the path of
  `SigningResult`.** `SigningRequest::inputFile` and `outputFile` with their
  builder setters, `Builder::build()`, which required them, and
  `certificateLabel`: with the document signed in memory by the signer the
  host chose, nothing read them. `buildForBufferSign()` builds every request.
  `SigningResult::ok(path)` and `outputPath` go with them; a signature comes
  back in `signedDocumentBytes`.

- **`SigningRequest::contactInfo` and the PDF `/ContactInfo` entry.** No host
  filled it, so no signature carried it; a PAdES signature dictionary keeps
  `/Reason` and `/Location`.

- **`TsaCredentials` and the authenticated time-stamping transport.**
  `TsaRequest::credentials` with HTTP Basic, Bearer, client-certificate (mTLS)
  and extra-header material: no host configured a time-stamping authority that
  needed them, so a TSA request is its URL. The engine's HTTP client no longer
  carries the credential plumbing either.

- **`TsaContext`, `TsaRequest` and the time-stamping callback.** Every
  `TsaProvider` a host built was a fixed URL, and none looked at the format,
  level or time the callback was given. `TsaProvider` is now that URL;
  `staticTsa` and `staticTsaChecked` build it as before, and
  `SigningRequest::hasTsaOverride` goes with the callback. A per-request
  override that names no URL leaves the service's authority in place.

- **`Secure::Buffer(size, fill)`, `Secure::Buffer::operator==` and
  `operator bool`.** Every buffer is built from the bytes it holds (a span or
  a string view), and nothing compared two buffers or tested one for a pimpl;
  `size()` answers whether it holds anything.

- **`SmartCard::CardMap` and `CardMapEntry`.** A per-card cache that nothing
  inside the library filled or read, and that the agent only constructed and
  passed along; no host looked anything up in it.

- **`MonitorService::subscribeReaderList`, `unsubscribeReaderList` and
  `ReaderListCallback`.** No host subscribed to the reader-list snapshot;
  hosts follow readers through the `ReaderAdded` and `ReaderRemoved` events
  of `subscribe`.

- **`MonitorService::listReaders`, `isRunning` and `operator bool`.** No host
  called them. The readers already attached arrive as `ReaderAdded` events
  after the first `subscribe`, which is how the examples now list them; a
  `MonitorService` always holds its state, so `operator bool` was always
  true.

- **`MonitorService::Config`, `Config::fromEnv` and
  `LIBRESCRS_MONITOR_COALESCE_MS`.** No host passed a configuration and
  nothing set the variable, so every monitor ran with the defaults, which
  `MonitorService()` keeps: a card inserted and removed within 250 ms is
  suppressed, and a reader past 20 card events a second is throttled for
  5 s.

- **`SigningResult::Status::Cancelled` and four `SigningResult` factories.**
  No signing path produced `Cancelled` or called `cancelled()`: a refused
  PIN prompt is `UserCancelled`, as before. `invalidRequestDiagnosticOnly`,
  `invalidDocumentDiagnosticOnly` and the `trustStoreUnavailable` overload
  that takes a message had no caller; `invalidRequest`, `invalidDocument`
  and `trustStoreUnavailableDiagnosticOnly` stay. `InvalidDocument` takes
  the value `Cancelled` had.

- **Test seams from the shared libraries.** `MonitorService::publishForTest`,
  `publishReaderListForTest` and `coalesceStateSizeForTest`, and the
  detached-session factory, are no longer exported by
  `libLibreSCRS_SmartCard`; nothing that ships called them. Tests that need a
  detached session use `LibreSCRS::SmartCardTesting` (see Added).

- **Internal secure-channel and connection exports.** `libLibreSCRS_SmartCard`
  no longer exports the PACE, BAC, Chip Authentication and plain channels, the
  Chip Authentication proof exchange and key-replacement seam, the PC/SC
  connection, or the typeinfo of the channel interface and the connection, and
  `libLibreSCRS_Trust` no longer exports the typeinfo of its trust-anchor
  source. None of them was reachable through the public headers. The ABI check
  now fails on any export that names an entity the installed headers do not
  declare.

- **A second copy of the plugin layer in `libLibreSCRS_Signing`.** It
  carried and exported `CardPluginService` and the `CardPlugin` entry points
  that `libLibreSCRS_Plugin` already exports; it now links that library
  instead. A program that constructs or implements plugins links
  `LibreSCRS::Plugin`, also when it links `LibreSCRS::Signing`.

- **`LibreSCRS::Plugin::AutoReaderService` and `CardSession::isConnected()`.**
  Neither had a user: hosts read cards through their own monitor and plugin
  calls, and `isConnected()` was true for every session that existed. They go
  before the 5.0 ABI is fixed rather than staying in it until 6.0.

- **The static build and its options.** `LIBREMIDDLEWARE_BUILD_SHARED`,
  `LIBREMIDDLEWARE_BUILD_PLUGINS` and `LIBRESCRS_INSTALL_SDK_HEADERS` are
  gone: the libraries are always shared, the card plugins are always built,
  and an install always carries the headers and the CMake package. A static
  build could not load the plugins, nothing built it, and its visibility
  check could not pass. Passing one of the old options now only draws
  CMake's unused-variable warning.

- **`BUILD_SIGNING`.** The signing library is part of every build; nothing
  configured it off, and the agent needs it. Passing the option now only
  draws CMake's unused-variable warning.

- **The `LibreSCRS::All` target and the `LIBREMIDDLEWARE_PLUGIN_DIR` cache
  variable.** No consumer linked the umbrella target or read the variable,
  and the build-tree plugin directory it named is not where an installed
  host looks. Link the `LibreSCRS::*` targets whose headers you include;
  the examples now do. The `LIBRESCRS_PLUGIN_MANIFESTS` property, which
  nothing read either, went with them.

- **The optional pre-commit formatting hook script.** Nothing ran it; CI's
  format check is the formatting gate.

- **The `card_mapper` options `--pin`, `--mrz` and `--can`.** They were
  parsed and did nothing: the tool never presented a PIN or ran PACE, and a
  value given this way was readable in the process list. They are now
  unknown options. The README section about `LIBRESCRS_TEST_MRZ_*` and
  `LIBRESCRS_TEST_CAN`, which the tool never read, went with them.

- **The `card_mapper.1` manual page.** No build or package installed it;
  `card_mapper --help` is the reference.

- **`abiVersion` in a plugin's `manifest.json`.** The field said 8 while the
  plugin interface is at 9, and nothing read it: the loader checks
  `card_plugin_abi_version()` against `kCardPluginAbiVersion` in
  `CardPlugin.h`, the one place the number lives. The manifest schema now
  refuses the field, so a plugin author cannot copy a stale number.

- **The DSS test oracle from the signing library.** The manager of the Java
  service the tests check signatures against, and the JSON, multipart and
  Unix-socket HTTP only it used, were compiled into the signing engine although
  nothing that ships calls them. They are now built with the tests, and
  `SIGNING_BACKEND` is a test option: `both` adds the DSS engine to the
  cross-backend tests.

- **The direct PKCS#11 module is no longer part of the release.**
  `librescrs-pkcs11.so` opened the card from inside whatever application
  loaded it — a second connection beside the agent's, which ends a
  contactless card's secure channel, and a second PIN-entry model for the same
  card. Applications use the agent's PKCS#11 provider, which the agent's
  package registers. The `LIBREMIDDLEWARE_INSTALL_P11KIT_MODULE` option, the
  in-process registry the module consulted, and the PC/SC-enabled build of the
  vendored OpenSC go with it; the OpenSC card plugin is unchanged.

- **The PKCS#11 module path resolver of the signing service, and the
  `LIBRESCRS_PKCS11_MODULE` variable it read.** Signing no longer loads a
  module, so nothing is left to find one.

- **The published macOS PKCS#11 archive.** The release no longer produces the
  `librescrs-pkcs11-*-macos-universal.zip` this module used to ship as, and
  nothing replaces it inside this project. (The Linux
  `librescrs-pkcs11-*-linux-x86_64.tar.gz` stopped publishing in the same
  release — see the entry above.) What was published was a *direct* module:
  it opened the card itself, took the PIN inside the loading application's
  address space, and its own instructions
  told the reader to click past Gatekeeper because the file was unsigned. Its
  replacement forwards to the agent instead, so the PIN is collected outside the
  browser and the file is signed rather than excused — and it ships with the
  macOS host, not from here.

  A macOS user whose provider disappears at upgrade reads this rather than
  discovering it: remove the module you registered by hand, and register the one
  the host installs. The Linux half of the same decision is the entry above.
- Malformed and expired MUP certificates were removed from the certificate
  bundle.
- **`CardPlugin::getPINTriesLeft()`** — the last deprecated entry point
  anywhere in the project. Its value has been available from the
  `retriesLeft` of each `getPINList` entry since the credential-lifecycle
  surface landed, and it had no caller left. (The PKCS#15 card class has
  an unrelated method of the same name; that one stays.)
- **`LIBRESCRS_DEPRECATED`** — the deprecation macro is gone from the
  public `include/LibreSCRS/Export.h`, since nothing is marked with it.
- **`PreReadAuthMethod::BacMrz` and `PreReadAuthMethod::PaceCan`** —
  renamed to `Mrz` and `Can`. The old spellings do not exist any more;
  the enumerators name the credential, not the protocol that consumes
  it.

No exported symbol disappeared with any of these: all four were inline
or header-only, which is precisely why the symbol snapshot could not see
them going. The shape baseline (`ci/abi/layout-baseline.txt`) is what
records their departure, and the SONAME moved with it.

- **`tools/migrate-3x-to-4.0.sh`** — an assistant for consumers moving an
  SDK integration from 3.x to 4.0. It shipped in the source archive, nothing
  in this project referenced it, and it still pointed at a documentation URL
  that no longer resolves. A major release is where the previous major's
  migration burden ends, not where it accumulates.
- **`LIBREMIDDLEWARE_HAS_SIGNING`** — a cache variable exported "for
  consumers"; no consumer, in this repository or any other, ever read it.
- **`LIBRESCRS_SIGNING_BACKEND` and `SIGNING_BACKEND=dss`.** An environment
  variable chose the signing implementation at run time, and one of the choices
  silently dropped TSA credentials and the `/ContactInfo` entry — guarded by two
  branches that refused loudly rather than fixing it. The project's own
  packaging scripts already called that backend deprecated while it stayed
  selectable. It remains buildable as the cross-verification oracle the native
  engine is checked against (`SIGNING_BACKEND=both`, `BUILD_DSS_ORACLE=ON`),
  which is what it is for, and stops being something a deployment can turn on by
  accident. `SIGNING_BACKEND=dss` — which used to build the DSS engine *instead
  of* the native one — is now a configure error, like any value other than
  `native` or `both`, rather than a build that compiles and then fails at the
  first signature.

- **Five public symbols nothing can reach.**
  `SecureChannel::ChannelOperationError` and
  `SigningResult::tsaUnreachableDiagnosticOnly()` have no producer inside this
  library, so no consumer could ever have been handed one;
  `LocalizedText::formattedDefault()`, `Auth::ErrorKeys::pinIncorrect()` and
  `Auth::ErrorKeys::pinBlocked()` have no caller in any of the seven
  repositories, and no translation carries their message keys.
  A public symbol can only be removed in a major release, so
  leaving these would have locked them in until the release after this one.
  The symbol and layout baselines are unchanged by their removal: all five are
  header-inline or a type, so neither gate ever recorded them. That is a fact
  about the gates, not evidence of safety.
- **Eleven internal helpers with a declaration, a definition and no third
  occurrence** — among them `berFindBytes`, `PdfValue::asReal`,
  `EIdCard::setCertificateFolderPath` and `TrustStoreInternalAccess::addProvider`.
  None appears in the ABI baseline, and that proves nothing about safety:
  they were never public. Removing the certificate-folder setter also
  removed the state only it could set and the branch that read that state,
  which would otherwise have been dead the moment the setter went.

### Security

- **The check of an address before a revocation or Trusted List fetch
  recognises an internal host in every spelling.** It compared text, so
  `http://2130706433/`, `http://x@127.0.0.1/`, `localhost.` and the long forms
  of an IPv6 loopback address passed. Addresses are now compared as numbers,
  and user information, percent-encoding and an IPv4 address not written as
  four decimal numbers without leading zeros are refused, on every system
  alike. So are the ranges for provider-internal use, benchmarking and
  reserved addresses, and an internal IPv4 address carried inside an IPv6 one.

- **A protected answer without the card's status is refused.** Under secure
  messaging the status travels in a data object of its own; an answer with a
  valid MAC but without that object was handed on with the status `0000`.

- **Fewer copies of a PIN or a key are left in freed memory.** Each of the
  following used to hand a copy back to the heap unwiped and now wipes it
  first:
  - the buffer a PKCS#15 PIN is padded in for VERIFY, CHANGE REFERENCE DATA and
    signing, which reallocated when the PIN was padded to the card's stored
    length;
  - the command data secure messaging pads and encrypts — the PIN, on a PIN
    verb over PACE or BAC;
  - the seed of the eMRTD key-derivation function (K_seed, the agreed secret,
    a PACE CAN or PIN) and the first half of the retail-MAC key;
  - the MRZ information BAC and PACE-MRZ are keyed by, K_seed on a failed
    derivation, and the derived BAC K_enc and K_mac.

  A test replaces the allocator and searches every block freed during each of
  these operations for the secret. Paths not listed here were not changed.
- **Serializing a command that carries data and an Le no longer reallocates.**
  Hardening of a path no secret takes today: no PIN or key command carries an
  Le.
- **A time-stamp token is trusted only when a trusted authority signed it.**
  The token a time-stamping authority returns for a B-T, B-LT or B-LTA
  signature was checked for the nonce and the hash that were asked for, but
  not for who signed it — and both travel in the clear to an `http://`
  authority, so anyone on the path could answer with a token of their own. The
  token's signature, its signing-certificate attribute and an extended key
  usage of time-stamping alone are now verified against the qualified
  time-stamping services of the configured Trusted Lists and the system
  certificate store chain validation and the HTTPS client use; a token nothing there vouches for fails the signature
  as a time-stamp failure. A Trusted List whose fetch is deferred is fetched
  for a time-stamp only when the token does not verify without it.
- **The three statically bundled dependencies move to current releases:
  OpenSSL 3.5.8, curl 8.22.0 and miniz 3.1.2.** These are linked in, so a
  published vulnerability in any of them reaches this project without appearing
  in any distribution's security tracker — which is why the bill of materials
  ships beside every artefact and why this entry exists. What the three close, in
  terms of what this code actually reaches: two of the OpenSSL fixes are on paths
  driven by bytes nothing has authenticated — a heap overflow converting a
  multi-byte ASN.1 string, which happens for every certificate string read off a
  card, and a null dereference on a delta certificate revocation list with no
  list number, which happens on a body fetched over the network. The
  use-after-free in the PKCS#7 verification path is in the same release; it frees
  a buffer this project never passes, so it is fixed rather than reached here.
  curl 8.22.0 clears every published
  advisory affecting the previous pin, two of which are reachable from an
  HTTPS-only client that reuses one handle with client certificates — the shape
  the timestamp, revocation and trusted-list fetches have. miniz 3.1.2 restores
  a guard against an endless loop in the inflate path and replaces a
  central-directory bounds check that an archive could pass by overflowing it;
  that decoder reads the container a user drags into the signing wizard. A
  release cannot carry a partial move: the provenance check reads each bundled
  archive's own build stamp back and refuses a set where one platform's is
  older than the record claims.
- **A container or a card could make the reader allocate whatever it declared.**
  Two paths reserved a declared size before anything had authenticated the
  source. On the container path — the public re-signing entry point, reached by
  dragging a file into the wizard — a few hundred bytes declaring a
  multi-gigabyte entry reached the allocator, and the entry read first was the
  one with no ceiling on it at all. Every extraction now goes through one capped
  reader, and a container whose entry exceeds the ceiling is refused by name
  rather than quietly signed as if it were a new document.
- **A card could set a PIN length the encoding did not carry.** The directory
  parser accumulated an integer wider than the accumulator and then narrowed the
  result to the field it fed, so a card declaring 2^64 + 8 produced a minimum PIN
  length of eight and one declaring 2^32 + 5 produced five. Both widths are
  refused now, at the point where each one is.
- **A long-term signature could pass with no revocation evidence at all.** On a
  card with no Trusted List configured, the on-token certificate fallback
  returned every object with the signer moved to the front, and the revocation
  gate unconditionally exempted the last element of the chain — so the two
  together produced zero revocation evidence and reported zero gaps. A verdict
  4.2 reported as passing could not be relied on. Both halves are fixed: the
  fallback no longer reorders, and the exemption now applies only to a
  self-signed anchor.
- **An eMRTD authenticity badge could read PASSED from the SOD signature
  alone.** The document-signer chain check sat at NOT_PERFORMED while the badge
  already said the document was authentically issued — a verdict 4.2 reported as
  passing could not be relied on. The badge now requires both, and reports the
  chain state separately. Verified against a real document.
- **The expired-signer policy did not run on the append-signer path.** `sign()`
  hands an already-signed XAdES / JAdES / ASiC-E document to the path that adds
  a signer, so a host that only ever calls `sign()` lost the check the moment its input was
  already signed. The policy now runs on both paths.
- **A PIN verify or change could spend the unblocking PIN's retry counter.** The
  verify, change-target and counter-read paths addressed the first PIN object in
  the directory without filtering out the unblocking / security-officer PIN, so
  on a card whose AODF lists its unblocking PIN before the user's, the operation
  consumed the wrong counter — and a PUK driven to zero takes the card's last
  recovery path with it. All three paths now classify the PIN before using it.
- **A malformed EF.CardAccess could send the reader into an endless loop.** Four
  private copies of the BER length decoder checked that the length OCTETS fit the
  buffer and never that the DECODED VALUE did, so `position + length` could
  overflow. EF.CardAccess is read before any key, PIN, CAN or MRZ is involved, so
  the bytes are entirely the chip's choice. Containment is now proved by
  subtraction and covered by self-tests.
- **A chip could make the reader allocate whatever its file header declared.**
  The chunked file read reserved the declared length before anything had
  authenticated the card; a header declaring 4 GiB reached the allocator. Reads
  now carry an explicit byte ceiling.
- **PIN-bearing APDU payloads were not wiped before their buffers were
  released.** Both the command payloads and their wire serialisations are now
  cleansed on every exit path.
- **A secure-messaging SELECT of DG3 killed the whole SM session on one card
  family.** The holder saw a read that "worked" minus their address, issuing data
  and annex — partial data silently presented as complete. The select is now
  driven so the session survives, and a read that cannot complete reports the
  failure instead of returning less.

### Known limitations

- **The direct PKCS#11 module does not notice a card swapped in the same
  reader.** Each reader is probed exactly once for the life of the loaded
  module: there is no thread watching for removal, and `C_WaitForSlotEvent`
  reports `CKR_FUNCTION_NOT_SUPPORTED`, so the slots the first card published
  stay surfaced until `C_Finalize`.

  What stays surfaced is the first card's **identity**, not just its slot: the
  token label, the serial number and the certificate a host reads back are the
  ones the module learned from the card that has gone, while APDUs go to the one
  now in the reader. For two cards of the same family the object identifiers
  match, so the objects rebind silently and a PIN collected for the first card
  is presented to the second — spending its retry counter. Replace the card and
  reload the module, or use the agent, which owns the reader and does watch.
  This affects only a module a host has registered by hand: no package
  registers it.

## [4.2.0] — 2026-05-29

### Added

- **AET SafeSign QSCD signing.** The attestation-locked signing key on
  AET SafeSign cards is now unlocked automatically via the card's
  software-attestation prompt, so signing works out of the box.
- **Reader-list snapshot API.** `MonitorService` exposes a snapshot of
  the current reader list, and `CardDataAccess` gains convenience
  accessors for common field lookups.
- **CardSession same-thread re-entrancy guard.** Re-entrant `open()`
  on the thread that already holds a session fails fast instead of
  deadlocking.

### Changed

- **Cross-reader secure-messaging teardown** was remediated so an SM
  channel established on one reader can no longer leak APDUs onto a
  connection that was repurposed for another reader or applet.
- **Minimal public API surface.** The 4.2 review wave trimmed
  incidental exports and enforces the public-surface policy from CMake;
  internal OpenSSL/OpenSC/PC/SC/dlopen handles moved to RAII wrappers.
- **Vendored component licenses** (OpenSC, OpenSSL, Liberation Sans)
  are declared in the license bundle manifest.
- The vendored OpenSC build **no longer links GIO/GLib** (its notify
  backend is disabled), slimming packaging dependencies.

### Fixed

- The PKCS#15 plugin's SM-wrapped applet probe **rejects foreign
  passports** instead of misclaiming them.
- **Reader monitoring lifecycle hardening:** subscription bootstrap no
  longer races the initial poll, reader-list delivery is consistent,
  and the poll thread's PC/SC context is torn down on all exit paths.

## [4.1.0] — 2026-05-21

### Added

- **PKCS#11 multi-PIN support.** Cards with multiple PIN gates (e.g.
  dual-PIN eID profiles with separate Authentication and Signing (QSCD)
  PINs) now expose each PIN as a distinct PKCS#11 slot. Per-slot
  login state isolates Authentication from Signing without forcing
  a single shared PIN. `C_GetSlotList` returns one slot per
  (card × PIN); single-PIN cards (rs-eid Apollo, plain PKCS#15,
  PIV) keep their single-slot shape unchanged.
- **`PKCS11Card` + `PKCS11Slot` two-tier abstraction** (mirrors
  OpenSC `sc_pkcs11_card` / `sc_pkcs11_slot`). `PKCS11Slot` owns
  per-PIN `mechanisms`, `enumerateObjects`, `signData`,
  `signWithDigestInfo`, `signatureSize`, `isLoggedIn`. Stable
  PKCS#11 slot IDs are derived via FNV-1a over
  `(reader name, PIN id, slot kind)` so the same card in the same
  reader always yields the same slot IDs.
- **Inline RESET-recovery retry-once** via `PKCS11Card::handleReset()`
  in the `C_Sign` / `C_SignFinal` paths, restoring legacy parity
  for transient PCSC `SCARD_W_RESET_CARD` faults.

### Changed

- **PKCS#11 internals refactored.** Legacy
  `smartcard::PKCS11CardProvider` interface and `SlotEntry` struct
  removed; replaced by
  `LibreSCRS::Pkcs11::Internal::PKCS11CardProvider` whose `probe()`
  returns bound `PKCS11Card` instances. C entry points reroute
  through `findSlot(slotID) → PKCS11Slot` virtual dispatch.
- **Per-slot object cache + global object handle map.** Cache is
  invalidated on both `C_Login` and `C_Logout` for symmetric
  private-object visibility on entry to and exit from the
  logged-in state.

## [4.0.0-rc2] — 2026-05-09

### Added

- **Visual signature FILL_BOX layout API.** New public function
  `LibreSCRS::Signing::layoutVisualSignature(textUtf8, box)` returns
  a `VisualSignatureLayout` with auto-fit `fontSize`, `lineHeight`,
  wrapped `lines`, and a `clipped` flag. Single source of truth for
  PAdES native engine and GUI preview surfaces (LibreCelik,
  LibreMac, future LibreKDE) — preview now matches the signed PDF
  exactly. New header
  `<LibreSCRS/Signing/VisualSignatureLayout.h>`.
- **Embedded appearance-font accessor.**
  `LibreSCRS::Signing::embeddedAppearanceFontData()` returns the raw
  bytes of the bundled Liberation Sans Regular TTF as
  `std::span<const std::byte>`. GUI consumers register these bytes
  with their font system to render preview-mode appearance text in
  the same font as the embedded PDF subset.
- Standalone Qt-free example at
  `examples/visual_signature_layout/` demonstrating the layout API.
- Developer guide at
  `docs/dev-guide/visual-signature-layout-{en,sr-Cyrl,sr-Latn}.md`
  (will hand-port to the LibreSCRS.github.io Hugo site).

### Changed

- **Visual signature appearance bytes differ from 4.0.0-rc1.** The
  PAdES native emitter now auto-fits the appearance text to the
  annotation rectangle (FILL_BOX semantics) rather than emitting at
  a fixed 9 pt with no wrap. Both font size and line count are
  computed from the text + box. PDFs signed with rc1 are not
  byte-identical to PDFs signed with rc2 for the same input — this
  is by design and resolves the rc1 symptom of cert-serial overflow
  silently clipping past the annotation right edge.
- The PAdES emitter writes a `q ... re W n ... Q` clipping path
  when the layout reports `clipped == true`, so PDF viewers crop
  cleanly at the annotation rectangle.

### Removed

- Internal constants `kAppearanceFontSize`, `kAppearanceLineHeight`,
  `kAppearanceLeftMargin` in `lib/libresign/src/native/pades_module.cpp`.
  Replaced by the public sentinels in
  `<LibreSCRS/Signing/VisualSignatureLayout.h>`. Internal-only — no
  consumer impact.
