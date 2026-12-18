// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

// The states of a card of the second applet suite, through the pkcs15
// plugin: for every scenario of the shared table, the PIN list and the keys
// the plugin answers are what the table says. The opensc plugin is held to
// the same table, over the same scripted card, in its own tests; what this
// plugin publishes here is what that one has to publish too.
//
// No hardware: the plugin .so through the registry, over the scripted card
// that answers from its own objects.

#include <LibreSCRS/Plugin/CardPlugin.h>
#include <LibreSCRS/Plugin/KeyData.h>
#include <LibreSCRS/Plugin/PinStatusEntry.h>

#include "Pkcs15CardStateRig.h"
#include "SecondSuiteStateScenarios.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <memory>
#include <string>
#include <utility>

namespace {

using LibreSCRS::TestSupport::answeredInsteadIn;
using LibreSCRS::TestSupport::answerInstead;
using LibreSCRS::TestSupport::cardOf;
using LibreSCRS::TestSupport::expectKeysOf;
using LibreSCRS::TestSupport::expectPinsOf;
using LibreSCRS::TestSupport::LoadedPlugin;
using LibreSCRS::TestSupport::measuredRig;
using LibreSCRS::TestSupport::secondSuiteStateScenarios;
using LibreSCRS::TestSupport::StateScenario;

class Pkcs15SecondSuiteScenarios : public testing::TestWithParam<StateScenario>
{};

} // namespace

TEST_P(Pkcs15SecondSuiteScenarios, ThePluginPublishesWhatTheTableSays)
{
    const StateScenario& scenario = GetParam();
    LoadedPlugin host;
    ASSERT_NE(host.plugin, nullptr);
    const auto state = cardOf(scenario);
    auto rig = measuredRig("Scenario Reader (" + scenario.name + ")", state);
    const auto refusals = std::make_shared<std::size_t>(0);
    if (auto instead = answeredInsteadIn(scenario, refusals))
        answerInstead(rig, std::move(instead));

    const auto pins = host.plugin->getPINList(*rig.session);
    const auto keys = host.plugin->readKeys(*rig.session);

    expectPinsOf(scenario, pins);
    expectKeysOf(scenario, keys);
    if (scenario.usageRefusal) {
        EXPECT_GT(*refusals, 0U) << "the refusal of the scenario was never given";
    }
}

INSTANTIATE_TEST_SUITE_P(, Pkcs15SecondSuiteScenarios, testing::ValuesIn(secondSuiteStateScenarios()),
                         [](const testing::TestParamInfo<StateScenario>& info) { return info.param.name; });
