# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 hirashix0

librescrs_add_plugin(opensc-plugin
    MANIFEST ${CMAKE_CURRENT_SOURCE_DIR}/manifest.json
    SOURCES  src/opensc_card_plugin.cpp src/opensc_reader_bridge.cpp
    INCLUDE_DIRS
        ${PROJECT_SOURCE_DIR}/lib/smartcard/src
        # OpenSslPtr.h (X509Ptr) for extractSubjectCN exception safety.
        ${PROJECT_SOURCE_DIR}/lib/LibreSCRS/include
        # Internal derivation engine + quirk table headers (same
        # consumption pattern as pkcs15-plugin).
        ${PROJECT_SOURCE_DIR}/lib/plugin/src
        # The pkcs15 library's own reading of the card's security data
        # objects (docp_parser.h, sdo_conditions.h, auth_state_search.h,
        # pin_card_facts.h), the directory record a PIN value is filled by
        # (pkcs15_parser.h, PKCS15Card::encodeDeclaredPIN), the length rule a
        # value is held to before it is presented (pin_lengths.h), the reference it
        # is presented under (pin_reference.h), and the standard
        # PKCS#15 AID constant the probe uses (pkcs15_types.h).
        ${PROJECT_SOURCE_DIR}/lib/pkcs15/src
    # The plugin's own copy of OpenSC, built without the PC/SC reader driver:
    # the plugin reaches the card only through its bridge reader.
    LINK_LIBRARIES PKCS15 SmartCard_Impl opensc_plugin_static_with_deps
)
