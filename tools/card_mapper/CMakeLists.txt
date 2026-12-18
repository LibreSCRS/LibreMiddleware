# SPDX-License-Identifier: LGPL-2.1-or-later

add_executable(card_mapper
    main.cpp
    cli_options.cpp
    output_formatter.cpp
    plugin_mapper.cpp
    card_scanner.cpp
    card_state.cpp
    apdu_logger.cpp
    scaffold_generator.cpp
    cli_options.h
    output_formatter.h
    plugin_mapper.h
    card_scanner.h
    card_state.h
    apdu_logger.h
    scaffold_generator.h
)

target_include_directories(card_mapper PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/rs-eid/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/rs-eid-core/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/rs-health/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/eu-vrc/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/emrtd/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/emrtd-crypto/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/pkcs15/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/smartcard/src
    # <LibreSCRS_internal/Plugin/CardReadDiagnostics.h>
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/LibreSCRS/include
)

# LibreSCRS_SmartCard_TestHelpers supplies PCSCConnection::setTransmitFilter
# and clearTransmitFilter: the arming half of every PCSCConnection seam is
# defined only in that build-tree-only archive so no shipped library exports
# it. card_mapper installs the filter to log the wire, so it links the
# archive like the test binaries do. Neither is installed.
#
# PIN and key state is read through the pkcs15 plugin, the shared object in
# the build tree's plugin directory, over a CardSession: CardPlugin_Impl and
# LibreSCRS_SmartCard supply the registry and the session.
target_link_libraries(card_mapper PRIVATE SmartCard_Impl RsEIdCore EMRTD PKCS15 LibreSCRS_SmartCard_TestHelpers
    LibreSCRS_SmartCard_RawDiagnostic CardPlugin_Impl LibreSCRS_SmartCard)
target_compile_features(card_mapper PRIVATE cxx_std_23)
# LM-internal tool: reaches directly into lib/*/src/ for reflection, so it
# must carry the internal-build marker to satisfy the #error guard on those
# headers.
target_compile_definitions(card_mapper PRIVATE
    CARD_MAPPER_VERSION="${PROJECT_VERSION}"
    PLUGIN_DIR="${LIBREMIDDLEWARE_PLUGIN_OUTPUT_DIR}"
    LIBRESCRS_INTERNAL_BUILD
)
add_dependencies(card_mapper pkcs15-plugin)

# Tests (GTest is found by the root CMakeLists.txt).
if(BUILD_TESTING)
    add_executable(card_mapper_tests
        test/cli_test.cpp
        test/output_formatter_test.cpp
        test/plugin_mapper_test.cpp
        test/card_scanner_test.cpp
        test/card_state_test.cpp
        test/apdu_logger_test.cpp
        test/scaffold_generator_test.cpp
        cli_options.cpp
        output_formatter.cpp
        plugin_mapper.cpp
        card_scanner.cpp
        card_state.cpp
        apdu_logger.cpp
        scaffold_generator.cpp
        cli_options.h
        output_formatter.h
        plugin_mapper.h
        card_scanner.h
        card_state.h
        apdu_logger.h
        scaffold_generator.h
    )
    target_include_directories(card_mapper_tests PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/rs-eid/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/rs-eid-core/src
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/rs-health/src
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/eu-vrc/src
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/emrtd/src
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/emrtd-crypto/src
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/pkcs15/src
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/smartcard/src
        # the scripted card and the plugin rig the state tests reuse
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/smartcard/include
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/SecureChannel/include
        ${CMAKE_CURRENT_SOURCE_DIR}/../../lib/LibreSCRS/include
        ${CMAKE_CURRENT_SOURCE_DIR}/../../test/include
    )
    target_link_libraries(card_mapper_tests PRIVATE GTest::gtest_main SmartCard_Impl RsEIdCore EMRTD PKCS15 LibreSCRS_SmartCard_TestHelpers
        LibreSCRS_SmartCard_RawDiagnostic CardPlugin_Impl LibreSCRS_SmartCard OpenSSL_Crypto Threads::Threads)
    target_compile_features(card_mapper_tests PRIVATE cxx_std_23)
    target_compile_definitions(card_mapper_tests PRIVATE
        CARD_MAPPER_VERSION="${PROJECT_VERSION}"
        PLUGIN_DIR="${LIBREMIDDLEWARE_PLUGIN_OUTPUT_DIR}"
        LIBRESCRS_INTERNAL_BUILD)
    add_dependencies(card_mapper_tests pkcs15-plugin)
    include(GoogleTest)
    gtest_discover_tests(card_mapper_tests)
endif()
