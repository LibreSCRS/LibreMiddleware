# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 hirashix0
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
include(GoogleTest)

# ActivationProfileTests exercises the internal shouldTryFallback predicate
# (hidden visibility, declared only under LIBRESCRS_INTERNAL_BUILD).
# Reaches it by absorbing the CardPlugin_Impl object archive (default
# visibility, build-tree only) and compiling with LIBRESCRS_INTERNAL_BUILD so
# the internal declarations are visible — mirrors ActivatedProtocolTests.
add_executable(ActivationProfileTests ActivationProfileTests.cpp)
target_link_libraries(ActivationProfileTests PRIVATE
    LibreSCRS::Plugin
    $<BUILD_INTERFACE:CardPlugin_Impl>
    LibreSCRS::SmartCard
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(ActivationProfileTests PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_compile_definitions(ActivationProfileTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(ActivationProfileTests)

# PinLifecycleFieldsTests — anchors the credential-lifecycle value contract
# on PinStatusEntry (conservative Unknown/false/nullopt defaults, member-wise
# equality over the appended fields, Unknown == 0 for every lifecycle enum).
# Mirrors the ActivationProfileTests wiring.
add_executable(PinLifecycleFieldsTests PinLifecycleFieldsTests.cpp)
target_link_libraries(PinLifecycleFieldsTests PRIVATE
    LibreSCRS::Plugin
    $<BUILD_INTERFACE:CardPlugin_Impl>
    LibreSCRS::SmartCard
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(PinLifecycleFieldsTests PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_compile_definitions(PinLifecycleFieldsTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(PinLifecycleFieldsTests)

# KeyIdentityTests — anchors the key and PIN identity value types: byte-wise
# KeyId ordering, PinId scope as part of the identity, the conservative
# zero defaults and the single offersKey predicate. Header-only surface.
add_executable(KeyIdentityTests KeyIdentityTests.cpp)
target_link_libraries(KeyIdentityTests PRIVATE
    LibreSCRS::Plugin
    GTest::gtest_main
)
gtest_discover_tests(KeyIdentityTests)

# CanonicalPublicKeyTests — anchors the canonical public key: one key gives
# one KeyId whatever encoding it arrives in. Links the shared library only,
# never CardPlugin_Impl, so it also proves the four factories are exported.
# The internal include path and define are for the header-only OpenSSL
# handle aliases the test key builders use.
add_executable(CanonicalPublicKeyTests CanonicalPublicKeyTests.cpp)
target_link_libraries(CanonicalPublicKeyTests PRIVATE
    LibreSCRS::Plugin
    OpenSSL_Crypto
    GTest::gtest_main
)
target_include_directories(CanonicalPublicKeyTests PRIVATE
    ${PROJECT_SOURCE_DIR}/lib/LibreSCRS/include
    ${PROJECT_SOURCE_DIR}/test/include
)
target_compile_definitions(CanonicalPublicKeyTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(CanonicalPublicKeyTests)

# SignatureCheckTests — anchors the shared signature check: every mechanism's
# own signature verifies under its key and under no other key, input or
# mechanism. Links the shared library only, never CardPlugin_Impl, so it also
# proves the function is exported. The internal include path and define are
# for the header-only helpers the test key builders use.
add_executable(SignatureCheckTests SignatureCheckTests.cpp)
target_link_libraries(SignatureCheckTests PRIVATE
    LibreSCRS::Plugin
    OpenSSL_Crypto
    GTest::gtest_main
)
# sign_mechanism_rules.h (lib/plugin/src): the form an RSA reply is brought to
# before the check, shared by the card plugins.
target_include_directories(SignatureCheckTests PRIVATE
    ${PROJECT_SOURCE_DIR}/lib/LibreSCRS/include
    ${PROJECT_SOURCE_DIR}/lib/plugin/src
    ${PROJECT_SOURCE_DIR}/test/include
)
target_compile_definitions(SignatureCheckTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(SignatureCheckTests)

# ActivatedProtocolTests — anchors the CardSession::activatedProtocol()
# no-channel contract (nullopt on a freshly detached session) that the
# eMRTD plugin's protocol-label fallback relies on. Reaches the LM-internal
# detached-session factory via the injection header, so it links the
# build-tree-only TestHelpers archive (which provides the factory
# definition) and compiles with LIBRESCRS_INTERNAL_BUILD.
add_executable(ActivatedProtocolTests ActivatedProtocolTests.cpp)
target_link_libraries(ActivatedProtocolTests PRIVATE
    LibreSCRS::SmartCard
    LibreSCRS_SmartCard_TestHelpers
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(ActivatedProtocolTests PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_compile_definitions(ActivatedProtocolTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(ActivatedProtocolTests)

# PreReadAuthDerivationTests — anchors that CardPlugin::preReadAuth derives
# the pre-read unlock method from the plugin-published ActivationProfile.
# Needs the public CardPlugin surface (LibreSCRS::Plugin, which absorbs the
# CardPlugin_Impl out-of-line definitions) plus the build-tree-only
# detached-session factory (LibreSCRS_SmartCard_TestHelpers), so it combines
# the link/define wiring of ActivationProfileTests and ActivatedProtocolTests.
add_executable(PreReadAuthDerivationTests PreReadAuthDerivationTests.cpp)
target_link_libraries(PreReadAuthDerivationTests PRIVATE
    LibreSCRS::Plugin
    LibreSCRS::SmartCard
    LibreSCRS_SmartCard_TestHelpers
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(PreReadAuthDerivationTests PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_compile_definitions(PreReadAuthDerivationTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(PreReadAuthDerivationTests)

# DecipherTypesTest — anchors the value-type contract for the raw on-card
# decrypt surface (DecipherResult::ok predicate, DecipherMechanism enum
# closedness). Pure header types, so it needs only the public Plugin surface.
add_executable(DecipherTypesTest DecipherTypesTest.cpp)
target_link_libraries(DecipherTypesTest PRIVATE
    LibreSCRS::Plugin
    GTest::gtest_main
)
target_include_directories(DecipherTypesTest PRIVATE ${PROJECT_SOURCE_DIR}/include)
gtest_discover_tests(DecipherTypesTest)

# CardPluginDecipherDefaultTest — anchors the CardPlugin::decipher NVI default
# (NotImplemented) through the public wrapper, mirroring PreReadAuthDerivation's
# minimal-concrete-plugin shape. Uses the LM-internal detached-session factory
# so the wrapper receives a real (cancellable) CardSession reference.
add_executable(CardPluginDecipherDefaultTest CardPluginDecipherDefaultTest.cpp)
target_link_libraries(CardPluginDecipherDefaultTest PRIVATE
    LibreSCRS::Plugin
    LibreSCRS::SmartCard
    LibreSCRS_SmartCard_TestHelpers
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(CardPluginDecipherDefaultTest PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_compile_definitions(CardPluginDecipherDefaultTest PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(CardPluginDecipherDefaultTest)

# PinLifecycleVirtualsTests — anchors the CardPlugin credential-lifecycle
# base defaults (activateTransportPin / activateSigningKey report
# Unsupported when not overridden), mirroring CardPluginDecipherDefaultTest's
# minimal-concrete-plugin shape. Uses the LM-internal detached-session
# factory so the defaults receive a real CardSession reference.
add_executable(PinLifecycleVirtualsTests PinLifecycleVirtualsTests.cpp)
target_link_libraries(PinLifecycleVirtualsTests PRIVATE
    LibreSCRS::Plugin
    LibreSCRS::SmartCard
    LibreSCRS_SmartCard_TestHelpers
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(PinLifecycleVirtualsTests PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_compile_definitions(PinLifecycleVirtualsTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(PinLifecycleVirtualsTests)

# PinFamilyQuirksTests — anchors the static per-family credential quirk
# table consumed by the lifecycle derivation: conservative rows (no family
# advertises an unverified unblock command form), Unknown family has no
# row. The table lives in an internal header under lib/plugin/src, so the
# test adds that src dir to its include path and compiles with
# LIBRESCRS_INTERNAL_BUILD, absorbing the table definition from the
# CardPlugin_Impl object archive — mirrors the ActivationProfileTests
# wiring.
add_executable(PinFamilyQuirksTests PinFamilyQuirksTests.cpp)
target_link_libraries(PinFamilyQuirksTests PRIVATE
    LibreSCRS::Plugin
    $<BUILD_INTERFACE:CardPlugin_Impl>
    LibreSCRS::SmartCard
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(PinFamilyQuirksTests PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/lib/plugin/src
)
target_compile_definitions(PinFamilyQuirksTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(PinFamilyQuirksTests)

# RefuseEmptySecretTests — the one rule every plugin entry point that takes a
# secret applies first: an empty value is refused as InvalidPin, with no
# retry count. The helper is an internal header under lib/plugin/src, so the
# test adds that src dir to its include path and compiles with
# LIBRESCRS_INTERNAL_BUILD — mirrors the PinFamilyQuirksTests wiring.
add_executable(RefuseEmptySecretTests RefuseEmptySecretTests.cpp)
target_link_libraries(RefuseEmptySecretTests PRIVATE
    LibreSCRS::Plugin
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(RefuseEmptySecretTests PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/lib/plugin/src
)
target_compile_definitions(RefuseEmptySecretTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(RefuseEmptySecretTests)

# PinLifecycleDerivationTests — anchors the credential-lifecycle derivation
# engine (evidence + family quirks → PinStatusEntry): kind classification,
# state precedence, and the conservative unblock rule (chain + verified
# command form + presentable PUK, never advertised otherwise). The engine
# lives in an internal header under lib/plugin/src, so the test adds that
# src dir to its include path and compiles with LIBRESCRS_INTERNAL_BUILD,
# absorbing the definitions from the CardPlugin_Impl object archive —
# mirrors the PinFamilyQuirksTests wiring.
add_executable(PinLifecycleDerivationTests PinLifecycleDerivationTests.cpp)
target_link_libraries(PinLifecycleDerivationTests PRIVATE
    LibreSCRS::Plugin
    $<BUILD_INTERFACE:CardPlugin_Impl>
    LibreSCRS::SmartCard
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(PinLifecycleDerivationTests PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/lib/plugin/src
)
target_compile_definitions(PinLifecycleDerivationTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(PinLifecycleDerivationTests)

# KeyPairingTests — anchors the one rule that pairs certificates with keys:
# by public key, with the card's own iD only finding candidates. The rule is a
# pure function in an internal header under lib/plugin/src, so the wiring
# mirrors PinLifecycleDerivationTests; the test include path and OpenSSL are
# for the shared test key builders.
add_executable(KeyPairingTests KeyPairingTests.cpp)
target_link_libraries(KeyPairingTests PRIVATE
    LibreSCRS::Plugin
    $<BUILD_INTERFACE:CardPlugin_Impl>
    OpenSSL_Crypto
    GTest::gtest_main
)
target_include_directories(KeyPairingTests PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/lib/plugin/src
    ${PROJECT_SOURCE_DIR}/lib/LibreSCRS/include
    ${PROJECT_SOURCE_DIR}/test/include
)
target_compile_definitions(KeyPairingTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(KeyPairingTests)

# CardFileObjectTests — anchors what is taken for the object of a card file:
# the first element by its own length, with nothing but zero filling behind
# it. A header-only rule in an internal header under lib/plugin/src.
add_executable(CardFileObjectTests CardFileObjectTests.cpp)
target_link_libraries(CardFileObjectTests PRIVATE GTest::gtest_main)
# card_file_object.h decodes a length through ber.h (lib/smartcard/src), a
# constexpr body in that header: include paths only, nothing to link.
target_include_directories(CardFileObjectTests PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${PROJECT_SOURCE_DIR}/lib/plugin/src
    ${PROJECT_SOURCE_DIR}/lib/smartcard/src
)
target_compile_definitions(CardFileObjectTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(CardFileObjectTests)

# ProbeOrderTests pins the strict weak ordering probing uses, including the
# tie-break that keeps two equal-priority plugins from reordering with the
# order their .so files were loaded in. Needs the internal probe_order.h from
# lib/plugin/src, hence the extra include directory.
add_executable(ProbeOrderTests ProbeOrderTests.cpp)
target_link_libraries(ProbeOrderTests PRIVATE
    LibreSCRS::Plugin
    $<BUILD_INTERFACE:CardPlugin_Impl>
    LibreSCRS::SmartCard
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(ProbeOrderTests PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../src
)
target_compile_definitions(ProbeOrderTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(ProbeOrderTests)

# CardPluginContainmentTests — anchors the single exception policy of the
# CardPlugin card-operation wrappers: a plugin override that throws (a
# std::exception or anything else) is reported as that call's failure and
# logged once, and nothing reaches the caller. Detached-session factory as
# in CardPluginDecipherDefaultTest.
add_executable(CardPluginContainmentTests CardPluginContainmentTests.cpp)
target_link_libraries(CardPluginContainmentTests PRIVATE
    LibreSCRS::Plugin
    LibreSCRS::SmartCard
    LibreSCRS_SmartCard_TestHelpers
    LibreSCRS::Secure
    GTest::gtest_main
)
target_include_directories(CardPluginContainmentTests PRIVATE ${PROJECT_SOURCE_DIR}/include)
target_compile_definitions(CardPluginContainmentTests PRIVATE LIBRESCRS_INTERNAL_BUILD)
gtest_discover_tests(CardPluginContainmentTests)
