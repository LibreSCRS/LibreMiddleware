# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 hirashix0

# CardPlugin_Impl: registry + ATR matching + plugin loading machinery +
# the PIN lifecycle helpers + the out-of-line ~CardPlugin() key function
# (Itanium C++ ABI §5.1 vtable + typeinfo anchor).
#
# Built as OBJECT so a consumer absorbs every .o directly via
# target_link_libraries(... PRIVATE CardPlugin_Impl), the key function
# included, with no archive-extraction policy or `--whole-archive`.
#
# Who absorbs it, and why that is one owner per exported symbol:
#  - libLibreSCRS_Plugin.so is the only LibreSCRS library that does. Its
#    export patterns publish the plugin layer (CardPluginService, the NVI
#    entry points, vtable + typeinfo for CardPlugin) from there. Any other
#    library that needs the plugin layer links LibreSCRS_Plugin instead;
#    abi-snapshot.sh refuses a function exported by two libraries.
#  - Each card plugin module absorbs it too, hidden: plugins use the
#    Internal:: PIN lifecycle helpers, which libLibreSCRS_Plugin does not
#    export, and they export nothing but their three C entry points. Their
#    copy of the CardPlugin vtable + typeinfo is private to the module, so
#    type identity across the host/plugin boundary is not guaranteed (see
#    ~CardPlugin() in CardPlugin.h).
#  - Test executables absorb it to reach Internal:: code directly.
add_library(CardPlugin_Impl OBJECT
    src/activation_profile.cpp
    src/atr.cpp
    src/canonical_public_key.cpp
    src/card_plugin.cpp
    src/card_plugin_key_function.cpp
    src/card_plugin_registry.cpp
    src/key_pairing.cpp
    src/pin_family_quirks.cpp
    src/pin_lifecycle_derivation.cpp
    src/signature_check.cpp
)
target_compile_definitions(CardPlugin_Impl PRIVATE LIBRESCRS_INTERNAL_BUILD)
# PRIVATE include: public consumers get LibreSCRS/Plugin/*.h via LibreSCRS::Plugin.
# BUILD_INTERFACE-only so even internal LM libs that link CardPlugin_Impl as PUBLIC
# do not re-export the top-level include/ tree into external packages.
target_include_directories(CardPlugin_Impl PRIVATE
    ${PROJECT_SOURCE_DIR}/include
    # The shared internal helpers (Hex.h) for the probe trace.
    ${PROJECT_SOURCE_DIR}/lib/LibreSCRS/include
)
# Internal header tree under lib/plugin/include/LibreSCRS_internal/Plugin/
# (per API-POLICY §6, mirroring lib/SmartCard): exposes the
# LIBRESCRS_INTERNAL_BUILD-only surface (activation accessor, the shared
# profile->pre-read-auth mapping) to in-tree consumers on the BUILD_INTERFACE
# only. External SDK consumers do not see this path.
target_include_directories(CardPlugin_Impl PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/lib/plugin/include>)
target_compile_features(CardPlugin_Impl PUBLIC cxx_std_23)
target_link_libraries(CardPlugin_Impl PUBLIC ${CMAKE_DL_LIBS} SmartCard_Impl)
target_link_libraries(CardPlugin_Impl PUBLIC LibreSCRS_Auth LibreSCRS_SmartCard)
# The canonical public key: its description is a Certificate type, and it is
# decoded and encoded again with OpenSSL. The signature check verifies with
# OpenSSL too.
target_link_libraries(CardPlugin_Impl PUBLIC LibreSCRS_Certificate PRIVATE OpenSSL_Crypto)
# Hidden: only a library that links this archive decides what of it is exported;
# default visibility let every symbol naming LibreSCRS:: through the export glob.
set_target_properties(CardPlugin_Impl PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)

librescrs_warnings_as_errors(CardPlugin_Impl)

if(BUILD_TESTING)
    # Mirrors lib/pkcs15/CMakeLists.txt: the root CMakeLists.txt enables
    # testing AFTER add_subdirectory(lib/plugin), so call enable_testing()
    # here to emit this subdirectory's CTestTestfile.cmake with the
    # add_test() entries from gtest_discover_tests below. Idempotent — a
    # second invocation from the root scope is a no-op.
    enable_testing()
    add_subdirectory(test)
endif()
