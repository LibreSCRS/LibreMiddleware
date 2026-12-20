// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The secure messaging state of a card, compiled as the vendored OpenSC is.
#define ENABLE_SM 1

#include "opensc_sm_mode.h"

#include <libopensc/sm.h>

namespace LibreSCRS::TestSupport {

void setSecureMessaging(sc_card_t* card, bool on)
{
    card->sm_ctx.sm_mode = on ? SM_MODE_TRANSMIT : SM_MODE_NONE;
}

bool underSecureMessaging(const sc_card_t* card)
{
    return card->sm_ctx.sm_mode == SM_MODE_TRANSMIT;
}

} // namespace LibreSCRS::TestSupport
