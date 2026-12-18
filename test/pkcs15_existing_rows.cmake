# SPDX-License-Identifier: LGPL-2.1-or-later

# The pkcs15 plugin on the cards it already knows (no hardware): one
# parameterised test that runs every entry point against every such card,
# plain and under secure messaging, and compares what it returned, published
# and sent with a recorded transcript. Registered from its own file so the
# test can be built over another revision of the tree.
add_executable(Pkcs15ExistingRowsTests ${CMAKE_CURRENT_LIST_DIR}/Pkcs15ExistingRowsTests.cpp)
target_link_libraries(Pkcs15ExistingRowsTests PRIVATE
    GTest::gtest_main
    CardPlugin_Impl
    LibreSCRS_SmartCard
    LibreSCRS_SmartCard_TestHelpers
    # arms a seam of the session's connection: a test copy of the class
    LibreSCRS_SmartCard_RawDiagnostic
    SmartCard_Impl
)
target_include_directories(Pkcs15ExistingRowsTests PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}/../lib/smartcard/src
    ${CMAKE_CURRENT_LIST_DIR}/include
    ${CMAKE_CURRENT_LIST_DIR}
)
target_compile_definitions(Pkcs15ExistingRowsTests PRIVATE
    PLUGIN_DIR="${LIBREMIDDLEWARE_PLUGIN_OUTPUT_DIR}"
    LIBRESCRS_INTERNAL_BUILD
)
add_dependencies(Pkcs15ExistingRowsTests pkcs15-plugin)
gtest_discover_tests(Pkcs15ExistingRowsTests)
