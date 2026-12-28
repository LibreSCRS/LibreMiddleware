// SPDX-License-Identifier: LGPL-2.1-or-later
// SPDX-FileCopyrightText: 2026 hirashix0

#include <gtest/gtest.h>

#include "dss_oracle/dss_service_manager.h"
#include "signing_test_support.h"

#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>

#include <unistd.h>

namespace fs = std::filesystem;

// An archive left from before a source change answers the new requests with
// 404, or judges by the old rules. It has to be named for what it is.
TEST(DssOracleArchive, OneNotBuiltFromTheSourceBesideItIsRefused)
{
    const fs::path project = fs::path(CMAKE_SOURCE_DIR) / "tools" / "dss-service";
    const std::string archive = "dss-service-1.0.0-SNAPSHOT.jar";
    if (!fs::exists(project / "target" / archive)) {
        ASSERT_FALSE(libresign::test::dssOracleIsMandatory()) << "the validator archive is missing";
        GTEST_SKIP() << "the validator archive is missing";
    }

    struct Copy
    {
        fs::path root = fs::absolute("stale-dss-service-" + std::to_string(::getpid()));
        ~Copy()
        {
            std::error_code ec;
            fs::remove_all(root, ec);
        }
    } copy;
    fs::create_directories(copy.root / "target");
    fs::create_symlink(project / "target" / archive, copy.root / "target" / archive);
    fs::copy_file(project / "pom.xml", copy.root / "pom.xml");
    fs::create_directories(copy.root / "src");
    fs::copy(project / "src" / "main", copy.root / "src" / "main", fs::copy_options::recursive);
    const fs::path changed = "src/main/java/io/librescrs/dss/SigningController.java";
    std::ofstream(copy.root / changed, std::ios::app) << "// changed\n";

    libresign::DSSServiceManager::Config config;
    config.jarPath = (copy.root / "target" / archive).string();
    libresign::DSSServiceManager manager(config);
    const auto result = manager.ensureRunning();
    EXPECT_FALSE(result);
    EXPECT_TRUE(result.stale);
    EXPECT_NE(result.error.find(changed.string()), std::string::npos) << result.error;
    EXPECT_NE(result.error.find("mvn"), std::string::npos) << result.error;
    EXPECT_FALSE(manager.isHealthy());
}
