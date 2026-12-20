# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 hirashix0

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(PKCS15 STATIC
    src/pkcs15_parser.cpp
    src/pkcs15_card.cpp
    src/docp_parser.cpp
    src/sdo_conditions.cpp
    src/auth_state_search.cpp
    src/pin_card_facts.cpp
    src/pin_lengths.cpp
    src/pin_reference.cpp
    src/ecdsa_signature.cpp
    src/pkcs15_types.h
    src/pkcs15_parser.h
    src/pkcs15_card.h
    src/docp_parser.h
    src/sdo_conditions.h
    src/auth_state_search.h
    src/pin_card_facts.h
    src/pin_lengths.h
    src/pin_reference.h
    src/ecdsa_signature.h
)

target_compile_definitions(PKCS15 PRIVATE LIBRESCRS_INTERNAL_BUILD)

target_include_directories(PKCS15
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${PROJECT_SOURCE_DIR}/lib/emrtd-crypto/src
        ${PROJECT_SOURCE_DIR}/lib/smartcard/src
        ${PROJECT_SOURCE_DIR}/lib/plugin/src
        ${PROJECT_SOURCE_DIR}/lib/LibreSCRS/include
)

target_link_libraries(PKCS15 PUBLIC SmartCard_Impl LibreSCRS::SmartCard PRIVATE OpenSSL_Crypto EMRTDCrypto LibreSCRS::Secure)

# Hidden: only a library that links this archive decides what of it is exported;
# default visibility let every symbol naming LibreSCRS:: through the export glob.
set_target_properties(PKCS15 PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
)

librescrs_warnings_as_errors(PKCS15)

if(BUILD_TESTING)
    # Root CMakeLists.txt enables testing AFTER add_subdirectory(lib/pkcs15);
    # call enable_testing() here so this subdirectory's CTestTestfile.cmake
    # is emitted with add_test() entries from gtest_discover_tests below.
    # Idempotent — second invocation from the root scope is a no-op.
    enable_testing()
    add_subdirectory(test)
endif()
