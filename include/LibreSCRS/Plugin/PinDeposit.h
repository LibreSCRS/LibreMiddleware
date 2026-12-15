// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#pragma once

/// @file
/// @brief @ref LibreSCRS::Plugin::ScopedPinDeposit — a signing PIN deposited
///        in a card plugin for one operation, erased when the operation ends.

#include <LibreSCRS/Logging.h>
#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyIdentity.h>
#include <LibreSCRS/Secure/String.h>
#include <LibreSCRS/SmartCard/CardSession.h>

#include <stdexcept>

namespace LibreSCRS::Plugin {

/// @brief Deposits the value of one PIN in a card plugin for @p session
///        (@ref CardPlugin::depositPin) and erases that deposit again when
///        the scope ends, whichever way it ends.
///
/// The one rule every host follows for the PIN of a signature: it lives in
/// the plugin for the operation and no longer -- unless the operation
/// succeeded with a key the card does not want the PIN for every time, and
/// the host chose to keep it for further signatures in the same session
/// (@ref keepForLease). A kept PIN stays deposited until the host erases it
/// or calls @ref CardPlugin::clearCredentials for the session.
///
/// A deposit the plugin does not take is erased and reported as
/// @c std::runtime_error from the constructor: nothing is left half
/// deposited. Erasing never throws out of the destructor; an erase that
/// fails is logged as a warning, since the PIN may then still be in the
/// plugin until its session ends. Only the deposit for the PIN named here is
/// erased; deposits for other PINs stay.
///
/// Header-only: nothing here is an exported symbol.
///
/// @par Thread-safety
/// Not thread-safe: one object belongs to the one operation that made it. The
/// calls it makes on the plugin are the plugin's own
/// (@ref CardPlugin::depositPin).
/// @since 5.0
class ScopedPinDeposit
{
public:
    /// @param plugin  The plugin that keeps the deposit.
    /// @param session The session the deposit is for.
    /// @param pin     The PIN the value belongs to (@ref KeyData::pin of the
    ///                key the operation uses).
    /// @param value   The PIN's value.
    /// @throws std::runtime_error when the plugin does not take the deposit.
    ScopedPinDeposit(CardPlugin& plugin, LibreSCRS::SmartCard::CardSession& session, const PinId& pin,
                     const LibreSCRS::Secure::String& value)
        : plugin(&plugin), session(session), pin(pin)
    {
        if (!plugin.depositPin(session, this->pin, value)) {
            erase();
            throw std::runtime_error("the card plugin did not take the PIN deposit");
        }
    }

    ~ScopedPinDeposit()
    {
        erase();
    }

    /// @brief Keep the PIN deposited past this scope: the operation
    ///        succeeded and the host leases the PIN to the session.
    void keepForLease() noexcept
    {
        plugin = nullptr;
    }

    ScopedPinDeposit(const ScopedPinDeposit&) = delete;
    ScopedPinDeposit& operator=(const ScopedPinDeposit&) = delete;
    ScopedPinDeposit(ScopedPinDeposit&&) = delete;
    ScopedPinDeposit& operator=(ScopedPinDeposit&&) = delete;

private:
    void erase() noexcept
    {
        if (plugin == nullptr)
            return;
        // depositPin contains what its implementation throws; false means the
        // plugin's own session teardown is then what forgets the PIN.
        try {
            if (!plugin->depositPin(session, pin, LibreSCRS::Secure::String{}))
                reportFailedErase();
        } catch (...) {
            reportFailedErase();
        }
        plugin = nullptr;
    }

    // The log call allocates and runs the host's sink, either of which can
    // throw; this runs from the destructor.
    static void reportFailedErase() noexcept
    {
        try {
            LibreSCRS::log::warn("could not erase the PIN deposited in the card plugin");
        } catch (...) {
            // Nothing left to report through.
        }
    }

    CardPlugin* plugin;
    LibreSCRS::SmartCard::CardSession& session;
    PinId pin;
};

} // namespace LibreSCRS::Plugin
